"""Same-origin, bounded and authenticated HTTP adapter for a holder session."""
import json
import mimetypes
from pathlib import Path
import re
import secrets

import falcon
import falcon.asgi
import fiki
from bakobo.errors import BakoboError

from .errors import WalletError

MAX_BODY = 1_048_576
ROOT = Path(__file__).with_name('static')
BASE = '/v1/holder'
HOST = 'e.rule.request.authority.f'
ORIGIN = 'e.rule.request.origin.f'
SIZE = 'e.input.range.body.f'
FORMAT = 'e.input.format.request.fields.f'
MEDIA = 'e.input.format.media.f'
PAIR = 'e.id.invalid.pairing.f'
PAIRED = 'e.state.conflict.controller.f'
MISSING = 'e.id.missing.signature.f'
INVALID = 'e.id.invalid.signature.f'
STALE = 'e.id.expired.signature.f'
DIGEST = 'e.proof.body.digest.f'
COVERAGE = 'e.proof.signature.covered.f'
NOT_FOUND = 'e.state.missing.route.f'
METHOD = 'e.feature.unsupported.method.f'
UNKNOWN = 'e.self.unknown.request.f'
BRAND = 'e.input.format.branding.f'
ISSUERS = 'e.input.format.issuer-names.f'
MAX_ISSUERS = 64
COLORS = {'bg','surface','text','on-surface','muted','primary','on-primary','accent','strong','border'}


def validate_branding(config):
    defaults = json.loads((ROOT / 'branding.json').read_text())
    if config is None:
        return defaults
    if not isinstance(config, dict) or not set(config) <= {'name','logo','colors'}:
        raise WalletError(BRAND, 'Branding must contain only name, logo, and colors.')
    result = defaults | config
    if not isinstance(result['name'], str) or not 1 <= len(result['name']) <= 80:
        raise WalletError(BRAND, 'The display name must contain 1 through 80 characters.')
    logo = result['logo']
    if not isinstance(logo, str) or not re.fullmatch(r'/static/[a-zA-Z0-9_/-]+\.svg', logo) or '..' in logo:
        raise WalletError(BRAND, 'The logo must name an SVG under the static directory.')
    colors = result['colors']
    if not isinstance(colors, dict) or not set(colors) <= COLORS:
        raise WalletError(BRAND, 'Colors must use the supported appearance token names.')
    if any(not isinstance(value, str) or not re.fullmatch(r'#[0-9a-fA-F]{6}', value) for value in colors.values()):
        raise WalletError(BRAND, 'Each color must be a six-digit hexadecimal color.')
    return result


def validate_issuer_names(names):
    """@2jpplxm7: operator-asserted display names for issuer AIDs, public and read-only."""
    if names is None:
        return {}
    if (not isinstance(names, dict) or len(names) > MAX_ISSUERS
            or any(not isinstance(aid, str) or re.fullmatch(r'[BE][A-Za-z0-9_-]{43}', aid) is None
                   for aid in names)
            or any(not isinstance(name, str) or not 1 <= len(name) <= 80
                   or any(ord(char) < 32 or ord(char) == 127 for char in name)
                   for name in names.values())):
        raise WalletError(ISSUERS, f'Issuer names must map at most {MAX_ISSUERS} AIDs to names '
                          'of 1 through 80 printable characters.')
    return dict(names)


def fields(req, schema):
    if req.content_type != 'application/json':
        raise WalletError(MEDIA, 'Send this request as application/json.', 415)
    try:
        data = json.loads(req.context.body)
    except (ValueError, UnicodeError):
        raise WalletError(FORMAT, 'The body must be a JSON object with the required fields.') from None
    if not isinstance(data, dict) or set(data) != set(schema):
        raise WalletError(FORMAT, 'The body must contain exactly the required fields.')
    for name, check in schema.items():
        if not check(data[name]):
            raise WalletError(FORMAT, 'A field has an invalid type, size, or value.')
    return data


def short(value):
    return isinstance(value, str) and 1 <= len(value) <= 256


def canonical_aid(aid):
    """A bare Ed25519 AID, accepted only in its one canonical spelling. CESR leaves pad bits that
    verification ignores, and the key decoder also reads standard base64, so several strings can
    name one key; anything but the canonical one is refused, so no spelling the page's own parser
    rejects can hold controller authority (Codex on #7)."""
    from cryptography.hazmat.primitives import serialization
    key = fiki.verifying_key(aid)
    canonical = fiki.to_aid(key.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw))
    if canonical != aid:
        raise fiki.FikiError('The controller AID is not in its canonical spelling.')
    return canonical


class Boundary:
    def __init__(self, port, code, public, operator=None, allowed_hosts=()):
        # @3pyv09gt: a named *.localhost authority resolves to loopback, so rebinding cannot reach it.
        self.hosts = {f'127.0.0.1:{port}', f'localhost:{port}', *allowed_hosts}
        self.code = code
        self.controller = None
        # @5wy9hskl: an operator controller named at startup, accepted beside the paired page.
        self.operator = canonical_aid(operator) if operator is not None else None
        self.public = public

    def signers(self):
        return {aid for aid in (self.controller, self.operator) if aid is not None}

    async def process_request(self, req, resp):
        resp.set_header('Cache-Control', 'no-store')
        resp.set_header('X-Content-Type-Options', 'nosniff')
        resp.set_header('Referrer-Policy', 'no-referrer')
        resp.set_header('Content-Security-Policy', "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self'; font-src 'self'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'")
        host = req.get_header('Host')
        if host not in self.hosts:
            raise WalletError(HOST, 'The request authority is not an allowed loopback address.', 403)
        origin = req.get_header('Origin')
        if origin is not None and origin != f'http://{host}':
            raise WalletError(ORIGIN, 'The request must come from this wallet origin.', 403)
        # Raw ASGI bytes preserve percent escapes: signatures cover the arrived target.
        target = req.scope.get('raw_path', req.path.encode()).decode('ascii')
        query = req.query_string
        if len(target) > 2048 or len(query) > 2048 or sum(len(k)+len(v) for k,v in req.headers.items()) > 16384:
            raise WalletError(SIZE, 'The request target or headers exceed the supported size.', 413)
        body = await req.stream.read(MAX_BODY + 1)
        if len(body) > MAX_BODY:
            raise WalletError(SIZE, 'The body exceeds the one MiB limit.', 413)
        req.context.body = body
        if (req.method == 'GET' and req.path in self.public) or (req.method == 'POST' and req.path == BASE+'/pair'):
            return
        signers = self.signers()
        if not signers or not req.get_header('Signature'):
            raise WalletError(MISSING, 'Pair this page and sign the request before retrying.', 401)
        try:
            # Verified against the signer's own AID, then that AID must be one this service accepts.
            verdict = fiki.verify_request(method=req.method, url=f'http://{host}{target}'+('?' + query if query else ''),
                                         headers=req.headers, body=body or None,
                                         expected_aid=self.controller if self.operator is None else None,
                                         max_age=60, skew=1)
        except (fiki.errors.SignatureExpired, fiki.errors.SignatureTooOld):
            raise WalletError(STALE, 'The request signature is stale or future-dated. Sign a new request.', 401) from None
        except (fiki.errors.DigestMismatch, fiki.errors.MalformedDigest):
            raise WalletError(DIGEST, 'The received body does not match its signed digest.') from None
        except fiki.FikiError:
            raise WalletError(INVALID, 'The request signature could not authenticate the paired key.', 401) from None
        if verdict.aid not in signers:
            raise WalletError(INVALID, 'The request signature could not authenticate the paired key.', 401)
        required = {'@method','@authority','@path','@query'} | ({'content-digest'} if body else set())
        if not required <= set(verdict.covered):
            raise WalletError(COVERAGE, 'The signature does not cover every required request component.')


class Pairing:
    def __init__(self, boundary):
        self.boundary = boundary

    async def on_post(self, req, resp):
        data = fields(req, {'code': short, 'aid': lambda v: isinstance(v,str) and len(v)==44})
        if self.boundary.controller is not None:
            raise WalletError(PAIRED, 'A controller is already paired. Restart the service to pair another.', 409)
        try:
            aid = canonical_aid(data['aid'])
        except fiki.FikiError:
            raise WalletError(PAIR, 'The pairing code or controller key is invalid.', 401) from None
        if aid == self.boundary.operator:
            raise WalletError(PAIRED, 'A controller is already paired. Restart the service to pair another.', 409)
        if not secrets.compare_digest(data['code'].encode(), self.boundary.code.encode()):
            raise WalletError(PAIR, 'The pairing code or controller key is invalid.', 401)
        self.boundary.controller = aid
        self.boundary.code = ''
        resp.media = {'paired': True}


class Static:
    def __init__(self, data, content_type):
        self.data, self.content_type = data, content_type

    async def on_get(self, req, resp):
        resp.data, resp.content_type = self.data, self.content_type


class Resource:
    def __init__(self, holder):
        self.holder = holder


class Identity(Resource):
    async def on_post(self, req, resp):
        fields(req,{})
        resp.media = await self.holder.identity()


class Registries(Resource):
    async def on_post(self, req, resp):
        data = fields(req,{'count':lambda v:type(v) is int and 1 <= v <= 16})
        resp.media = await self.holder.registries(data['count'])


class Copies(Resource):
    async def on_post(self, req, resp):
        data = fields(req,{'count':lambda v:type(v) is int and 1 <= v <= 16})
        resp.media = await self.holder.copies(data['count'])


class Inbox(Resource):
    async def on_get(self, req, resp):
        resp.media = self.holder.inbox()
    async def on_post(self, req, resp):
        resp.media = {'id':self.holder.receive(req.context.body)}


class Decide(Resource):
    async def on_post(self, req, resp, identifier):
        data = fields(req,{'decision':lambda v:v in ('admit','spurn')})
        resp.media = await self.holder.decide(identifier,data['decision'])


class Credentials(Resource):
    async def on_get(self, req, resp):
        resp.media = self.holder.credentials()


class Detail(Resource):
    async def on_get(self, req, resp, said):
        resp.media = self.holder.detail(said)


class Recheck(Resource):
    async def on_post(self, req, resp, said):
        fields(req,{})
        resp.media = await self.holder.recheck(said)


class Preview(Resource):
    async def on_post(self, req, resp, said):
        data = fields(req,{'level':lambda v:v in ('compact','over-21','photo-without-birthdate','voter-roll'),'recipient':short})
        resp.media = self.holder.preview(said,data['level'],data['recipient'])


class Requests(Resource):
    async def on_post(self, req, resp):
        data = fields(req, {'payload': lambda v: isinstance(v, str) and 1 <= len(v) <= 4096})
        resp.media = await self.holder.take_request(data['payload'])


class RequestPreview(Resource):
    async def on_post(self, req, resp, token):
        data = fields(req, {'said': short})
        resp.media = self.holder.request_preview(token, data['said'])


class RequestAnswer(Resource):
    async def on_post(self, req, resp, token):
        data = fields(req, {'preview': short})
        resp.media = await self.holder.answer(token, data['preview'])


class Present(Resource):
    async def on_post(self, req, resp):
        data = fields(req,{'token':short})
        resp.media = self.holder.present(data['token'])


async def failure(req, resp, ex, params):
    if isinstance(ex, WalletError):
        code, message, status = ex.code, ex.message, ex.status
    elif isinstance(ex, BakoboError):
        code = ex.code
        message = 'The credential operation was refused. Check its evidence and try again as indicated by the code.'
        status = 503 if code.endswith('.r') else 400
    elif isinstance(ex, falcon.HTTPRouteNotFound):
        code, message, status = NOT_FOUND, 'The requested route does not exist.', 404
    elif isinstance(ex, falcon.HTTPMethodNotAllowed):
        code, message, status = METHOD, 'This route does not support that HTTP method.', 405
        resp.set_headers(ex.headers)
    else:
        code, message, status = UNKNOWN, 'The request could not be completed because of an internal failure.', 500
    request_id = secrets.token_hex(16)
    resp.status = status
    resp.content_type = 'application/problem+json'
    resp.set_header('Content-Language','en')
    resp.set_header('Bakobo-Request-Id',request_id)
    resp.data = json.dumps({'code':code,'type':'https://errors.bakobo.com/'+code,'title':message,'detail':message,
                  'args':[],'instance':req.path,'request_id':request_id,'retryable':code.endswith('.r')}).encode()


def create_app(holder, *, port=7433, pairing_code=None, branding=None, operator=None, allowed_hosts=(),
               issuer_names=None):
    brand = validate_branding(branding)
    issuers = validate_issuer_names(issuer_names)
    # @2lyc2feg: the presenter's phone-wallet page, beside the operator page.
    assets = {'/': ROOT/'index.html', '/stage': ROOT/'stage.html'} | {'/static/'+str(p.relative_to(ROOT)):p for p in ROOT.rglob('*') if p.is_file()}
    boundary = Boundary(port, pairing_code or secrets.token_urlsafe(32), set(assets)|{'/branding.json','/issuers.json'},
                        operator=operator, allowed_hosts=allowed_hosts)
    app = falcon.asgi.App(middleware=[boundary])
    app.add_error_handler(Exception, failure)
    app.add_error_handler(falcon.HTTPError, failure)
    for url, path in assets.items():
        app.add_route(url,Static(path.read_bytes(),mimetypes.guess_type(path)[0] or 'application/octet-stream'))
    app.add_route('/branding.json',Static(json.dumps(brand).encode(),'application/json'))
    app.add_route('/issuers.json',Static(json.dumps(issuers).encode(),'application/json'))
    app.add_route(BASE+'/pair',Pairing(boundary))
    for path, resource in [('/identity',Identity),('/registries',Registries),('/copies',Copies),
                           ('/inbox',Inbox),
                           ('/inbox/{identifier}',Decide),('/credentials',Credentials),
                           ('/credentials/{said}',Detail),('/credentials/{said}/recheck',Recheck),
                           ('/credentials/{said}/preview',Preview),('/present',Present),
                           ('/requests',Requests),('/requests/{token}/preview',RequestPreview),
                           ('/requests/{token}/answer',RequestAnswer)]:
        app.add_route(BASE+path,resource(holder))
    return app
