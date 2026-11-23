"""A verifier's signed presentation request, checked, answered and receipted.

The wire shapes are imbu's (imbu docs/presentations.md). The order of the checks is this.i
@79df3rjz's; delivery is @85ywqfgf's; the receipt and the KEL seal are @0kjzhg54's.
"""
import base64
import json
import re
import time
from datetime import datetime, timezone

import httpx
from bakobo.errors import BakoboError
from heti.anchored.consume import Evidence, Segment, verify
from keri.core import serdering
from keri.core.coring import Saider
from keri.kering import KeriError, Kinds

from .errors import WalletError

REQUEST_TYPE = 'bakobo-presentation-request/2'
# bakobo/schema sedi-ballot-receipt 1.0.0 (@zg5v5ip2 there).
RECEIPT_SCHEMA = 'EHgmOzuf8cbn8ApkJthSRpIbHPVRE66EIfbOm7Detc3g'
MAX_PAYLOAD = 4096
MAX_ANSWER = 1_048_576
DELIVERY_TIMEOUT = 30.0
PENDING_LIMIT = 16
PENDING_SECONDS = 600
FIELDS = ('d', 'type', 'verifier', 'url', 'schema', 'ask', 'nonce', 'expires')
# The packet stays in the clerk's store; the request names only the election, and the receipt
# names the packet (imbu docs/presentations.md, version 2).
BALLOT = ('election',)
AID = re.compile(r'(?:[BE][A-Za-z0-9_-]{43})')
SAID = re.compile(r'(?:[EFGHI][A-Za-z0-9_-]{43})')
PRINTED = re.compile(r'[A-Za-z0-9][A-Za-z0-9._-]{0,63}')
LABEL = re.compile(r'[A-Za-z][A-Za-z0-9_]{0,63}')
NONCE = re.compile(r'[0-9a-f]{16}')
"""imbu presentations v2: 64 random bits, printed as 16 lowercase hex digits."""
CODE = re.compile(r'[ew](\.[a-z][a-z0-9-]*)+\.[fr]')

REQUEST_FORMAT = 'e.input.format.presentation-request.f'
REQUEST_SAID = 'e.proof.presentation-request.said.f'
REQUEST_SIGNATURE = 'e.proof.presentation-request.signature.f'
VERIFIER_UNKNOWN = 'e.state.missing.verifier-key-state.r'
SEAL_PENDING = 'e.state.pending.exchange-seal.r'
VERIFIER_UNTRUSTED = 'e.rule.presentation-request.verifier.f'
REQUEST_EXPIRED = 'e.rule.presentation-request.expired.f'
REQUEST_LEVEL = 'e.input.range.presentation-request.level.f'
REQUEST_MISSING = 'e.state.missing.presentation-request.f'
REQUESTS_FULL = 'e.self.resource.presentation-requests.r'
CREDENTIAL_NONE = 'e.state.missing.requested-credential.f'
PREVIEW_MISMATCH = 'e.state.missing.request-preview.f'
HOLDER_OOBI = 'e.state.unsupported.holder-oobi.f'
UNREACHABLE = 'e.env.verifier.unreachable.r'
ANSWER_FORMAT = 'e.env.verifier.answer.f'
REFUSED = 'e.party.verifier.refused.f'
RECEIPT_MISMATCH = 'e.proof.ballot-receipt.f'


def _refuse(code, message, status=400):
    return WalletError(code, message, status)


def parse(payload):
    """Shape and SAID only: no trust, no network (@79df3rjz's first step)."""
    if not isinstance(payload, str) or not 0 < len(payload.encode()) <= MAX_PAYLOAD:
        raise _refuse(REQUEST_FORMAT, f'A request must be 1 through {MAX_PAYLOAD} bytes of text.')
    try:
        document = json.loads(payload)
    except ValueError:
        raise _refuse(REQUEST_FORMAT, 'The request is not JSON.') from None
    if not isinstance(document, dict) or set(document) != {'req', 'sig'}:
        raise _refuse(REQUEST_FORMAT, 'The request must carry exactly a request and a signature.')
    request, signature = document['req'], document['sig']
    if not isinstance(request, dict) or not isinstance(signature, str) or not 0 < len(signature) <= 256:
        raise _refuse(REQUEST_FORMAT, 'The request or its signature has the wrong shape.')
    ballot = 'election' in request
    expected = FIELDS + (BALLOT if ballot else ())
    if tuple(request) != expected:
        raise _refuse(REQUEST_FORMAT, 'The request does not have the expected fields in order.')
    strings = [request[name] for name in expected if name != 'ask']
    if not all(isinstance(value, str) and 0 < len(value) <= 512 for value in strings):
        raise _refuse(REQUEST_FORMAT, 'A request field is not bounded text.')
    labels = request['ask']
    if (request['type'] != REQUEST_TYPE or not AID.fullmatch(request['verifier'])
            or not SAID.fullmatch(request['schema']) or not SAID.fullmatch(request['d'])
            or not NONCE.fullmatch(request['nonce'])
            or not isinstance(labels, list) or not 0 < len(labels) <= 16
            or not all(isinstance(label, str) and LABEL.fullmatch(label) for label in labels)
            or len(set(labels)) != len(labels)
            or (ballot and not all(PRINTED.fullmatch(request[name]) for name in BALLOT))
            or not re.fullmatch(r'https?://[^\s/?#]+/[^\s?#]*', request['url'])):
        raise _refuse(REQUEST_FORMAT, 'A request field has an unsupported value.')
    try:
        _, expected_said = Saider.saidify(sad=dict(request), label='d', kind=Kinds.json)
    except (KeriError, ValueError, TypeError):
        raise _refuse(REQUEST_SAID, 'The request SAID could not be recomputed.') from None
    if expected_said['d'] != request['d']:
        raise _refuse(REQUEST_SAID, 'The request does not match its SAID.')
    return request, signature


def expires_at(request):
    try:
        moment = datetime.strptime(request['expires'], '%Y-%m-%dT%H:%M:%SZ')
    except ValueError:
        raise _refuse(REQUEST_FORMAT, 'The request expiry is not a UTC RFC 3339 time.') from None
    return moment.replace(tzinfo=timezone.utc).timestamp()


async def verified_signature(lockbox, request, signature, configured=None):
    """Check the verifier's signature over the SAID against its current key state (@79df3rjz).

    The key state comes from the OOBI the operator resolved for that verifier when trusting it,
    refreshed now. A request names no OOBI (version 2): until the signature verifies the request
    is anybody's, so nothing it names is fetched (Codex on #2).
    """
    try:
        if configured is not None:
            # The operator's OOBI for this verifier, never the request's, and always it when one
            # is configured, so a stale stored source cannot stand in for it (Codex on #2).
            other = await lockbox.add_other(oobi=configured)
            if other.aid != request['verifier']:
                raise _refuse(VERIFIER_UNKNOWN, "The OOBI configured for that verifier names a "
                              "different AID.", 409) from None
        else:
            other = lockbox.facet(aid=request['verifier'])
            await other.refresh()
    except BakoboError:
        raise _refuse(VERIFIER_UNKNOWN, "This wallet has no current key state for that verifier. "
                      "Resolve its OOBI when configuring it as trusted.", 409) from None
    try:
        verify(aid=request['verifier'], data=request['d'].encode(), signature=signature,
               evidence=Evidence(parts=(Segment(stream=other.kel(), source=None),)))
    except (BakoboError, KeriError, ValueError, TypeError):
        raise _refuse(REQUEST_SIGNATURE, "The request is not signed by the verifier's current key.") from None


def binding(request):
    """The exact grant message that answers ``request`` (imbu binding_message)."""
    return json.dumps({'request': request['d'], 'nonce': request['nonce']}, separators=(',', ':'))


def grant_said(grant, genus):
    return serdering.SerderKERI(raw=grant.removeprefix(genus)).said


async def deliver(request, *, grant, oobi, client=None):
    """POST the frozen grant to the request's signed URL and read the answer (@85ywqfgf)."""
    body = {'request': request['d'], 'grant': base64.b64encode(grant).decode('ascii'), 'oobi': oobi}
    own = client is None
    client = client or httpx.AsyncClient(timeout=DELIVERY_TIMEOUT, follow_redirects=False)
    try:
        async with client.stream('POST', request['url'], json=body) as response:
            raw = b''
            async for chunk in response.aiter_bytes():
                raw += chunk
                if len(raw) > MAX_ANSWER:
                    raise _refuse(ANSWER_FORMAT, 'The verifier answered with more than 1 MiB.', 502)
            status = response.status_code
    except httpx.HTTPError:
        raise _refuse(UNREACHABLE, 'The verifier could not be reached. Retrying may help.', 503) from None
    finally:
        if own:
            await client.aclose()
    try:
        answer = json.loads(raw)
    except ValueError:
        answer = None
    if status != 200:
        code = answer.get('code') if isinstance(answer, dict) else None
        named = code if isinstance(code, str) and CODE.fullmatch(code) else 'an unnamed refusal'
        raise _refuse(REFUSED, f'The verifier refused the presentation: {named}.', 409)
    if not isinstance(answer, dict):
        raise _refuse(ANSWER_FORMAT, 'The verifier answered with something other than JSON.', 502)
    return answer


def conveyed(far, sad_of):
    """The claim values carried with a grant in its far credentials, which travel in full."""
    found = {}
    for acdc, _ in far or ():
        sad = sad_of(acdc)
        found.update(disclosed(sad))
        section = sad.get('a')
        if isinstance(section, dict):
            found.update({name: value for name, value in section.items()
                          if name not in ('d', 'u', 'i', 'rd', 'dt') and isinstance(value, str)})
    return found


def disclosed(sad):
    """The claim values a reduced credential carries, as the page shows them."""
    found = {}
    section = sad.get('a')
    if isinstance(section, dict):
        for name, block in section.items():
            if isinstance(block, dict) and 'value' in block:
                found[name] = block['value']
            elif name == 'primary' and isinstance(block, bool):
                found[name] = block  # a plain field of Sam's Core, so it travels (@ir7w5etd)
    aggregate = sad.get('A')
    if isinstance(aggregate, list):
        for block in aggregate[2:]:
            if isinstance(block, dict):
                for name, value in block.items():
                    if name not in ('d', 'u'):
                        found[name] = value
    return found


def checked_receipt(sad, *, request, holder, exchange):
    """Whether an admitted receipt is this request's, for this grant (@0kjzhg54)."""
    attributes = sad.get('a')
    return (sad.get('s') == RECEIPT_SCHEMA and sad.get('i') == request['verifier']
            and isinstance(attributes, dict) and attributes.get('i') == holder
            and attributes.get('request') == request['d'] and attributes.get('exchange') == exchange
            and attributes.get('election') == request['election']
            and isinstance(attributes.get('packet'), str) and bool(attributes['packet']))


class Pending:
    """Verified requests waiting for a preview and an answer, bounded and expiring."""

    def __init__(self, clock=time.monotonic):
        self.clock = clock
        self.items = {}

    def add(self, token, value):
        self.prune()
        if len(self.items) >= PENDING_LIMIT:
            raise _refuse(REQUESTS_FULL, 'Too many requests are waiting. Answer one or wait.', 409)
        self.items[token] = (self.clock() + PENDING_SECONDS, value)

    def get(self, token):
        self.prune()
        if token not in self.items:
            raise _refuse(REQUEST_MISSING, 'The request is missing, expired, or already answered.', 404)
        return self.items[token][1]

    def pop(self, token):
        value = self.get(token)
        del self.items[token]
        return value

    def prune(self):
        now = self.clock()
        for token, (deadline, _) in list(self.items.items()):
            if deadline <= now:
                del self.items[token]
