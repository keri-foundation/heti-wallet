"""A bounded holder session composing heti's public credential verbs."""
import asyncio
import base64
import re
import secrets
import time

from heti.anchored import produce
from keri.core import Counter, Diger, Noncer, Prefixer, serdering
from keri.kering import KeriError, Version

from . import requests as presentation
from .errors import WalletError

IDENTITY_MISSING = 'e.state.missing.holder-identity.f'
WITNESS_CONFLICT = 'e.state.conflict.holder-witnesses.f'
WITNESS_PENDING = 'e.state.pending.holder-witness-receipts.r'
REGISTRY_COUNT = 'e.input.range.registry-count.f'
GRANT_SIZE = 'e.input.range.received-grant.f'
INBOX_FULL = 'e.self.resource.grant-inbox.r'
DECISION_INVALID = 'e.input.format.grant-decision.f'
INBOX_MISSING = 'e.state.missing.inbox-grant.f'
CREDENTIAL_MISSING = 'e.state.missing.held-credential.f'
RECIPIENT_INVALID = 'e.input.format.presentation-recipient.f'
SECTIONS_UNSUPPORTED = 'e.input.range.disclosure-sections.f'
ISSUEE_UNSUPPORTED = 'e.input.range.disclosure-issuee.f'
PHOTO_MISSING = 'e.input.range.disclosure-photo.f'
CLAIMS_UNSUPPORTED = 'e.input.range.disclosure-claims.f'
AGE_MISSING = 'e.input.range.disclosure-age.f'
INCOMPATIBLE = 'e.input.range.disclosure-level.f'
SCHEMA_UNSUPPORTED = 'e.input.range.disclosure-schema.f'
CORE_PHOTO_UNAVAILABLE = 'e.state.unsupported.core-photo-disclosure.f'
MANAGEMENT_CORE = 'e.rule.disclosure.management-core.f'
FAR_EVIDENCE_MISSING = 'e.state.missing.disclosure-far-evidence.f'
FAR_CLAIMS_UNSUPPORTED = 'e.input.range.disclosure-far-claims.f'
PREVIEWS_FULL = 'e.self.resource.disclosure-previews.r'
PREVIEW_MISSING = 'e.state.missing.disclosure-preview.f'
COPY_COUNT = 'e.input.range.copy-count.f'
COPY_SPENT = 'e.state.missing.unused-copy.f'
COPY_ALIAS = re.compile(r'wallet-copy-(\d{1,6})')
REGISTRYLESS = 'e.state.unsupported.registryless-disclosure.f'
PENDING = 'e.state.pending.grant-endorsements.r'
GENUS = bytes(Counter.makeGVC(version=Version))
ENVELOPE = {'d', 'u', 'i', 'dt'}
AGE_SCHEMA = 'EPqXrwPT6b0_KghrrMuIdmuD68Aytv1XK6jU86EumgJV'
CORE_SCHEMA = 'EN0JtdzBmFuTUzyJG9CXZhtdu-bW0V6L95bsVBzi-cY-'
DEMO_IDENTITY_SCHEMA = 'EJpYQnX52pXO1j6jdDpfDjQqPbS9TNgRdbjjMOu4L-3A'
# Sam Smith's Age and Core at keripy 927c0cb8, the last planned re-pin (@2j2nu8sd; Age's shape
# @ir7w5etd). Each policy's edge names its one link and the operator values it may carry.
AGE_DATES = ('issuedDate', 'expirationDate')
AGE_CLAIMS = (*AGE_DATES, 'over13', 'over14', 'over15', 'over16', 'over18', 'over21', 'over40',
              'over62', 'over65', 'over67', 'over70')
CORE_CLAIMS = ('givenName', 'middleName', 'familyName', 'nameSuffix', 'birthDate',
               'facialImageProof', 'legalPresenceStatus', 'issuedDate', 'expirationDate')
DISCLOSURE_POLICIES = {
    AGE_SCHEMA: {'section': 'A', 'claims': AGE_CLAIMS,
                 'levels': {'compact': (), 'over-21': ('over21',)},
                 'edge': ('coreIdentity', (['E1E', 'NI2I'],))},
    CORE_SCHEMA: {'section': 'a', 'claims': CORE_CLAIMS,
                  'levels': {'compact': (), 'photo-without-birthdate': ('facialImageProof',),
                             'voter-roll': ('givenName', 'familyName', 'birthDate')},
                  'edge': ('utahAgent', ('DI2I', 'I2I'))},
    DEMO_IDENTITY_SCHEMA: {'section': 'a', 'claims': ('givenName', 'familyName',
                            'birthDate', 'facialImageProof'),
                           'levels': {'compact': (), 'photo-without-birthdate': ('facialImageProof',)},
                           'edge': None},
}


def _events(kel):
    """Each key event's fields, in order, from a KEL stream whose attachments are CESR text."""
    position = 0
    while (start := kel.find(b'{"v":"KERI', position)) >= 0:
        serder = serdering.SerderKERI(raw=kel[start:])
        yield serder.sad
        position = start + serder.size


def _sad(acdc):
    return serdering.SerderACDC(raw=acdc.removeprefix(GENUS)).sad


def _withheld(value):
    if not isinstance(value, str):
        return False
    try:
        return Diger(qb64=value).qb64 == value
    except (KeriError, ValueError):
        return False


def _nonce(value):
    if not isinstance(value, str):
        return False
    try:
        return Noncer(qb64=value).qb64 == value
    except (KeriError, ValueError):
        return False


def _flat_agency_far(far):
    if len(far) != 1:
        return False
    sad = _sad(far[0][0])
    section = sad.get('a')
    return (set(sad) == {'v', 't', 'd', 'i', 'rd', 's', 'a'}
            and isinstance(section, dict)
            and set(section) == {'i', 'agency'}
            and isinstance(section['agency'], str))


def _blocks(sad):
    # ~24p7 — retire this reader when heti exposes aggregate blocks.
    if 'A' in sad:
        return [{'name': str(index), 'value': block, 'withheld': _withheld(block)}
                for index, block in enumerate(sad['A'][1:], 1)]
    section = sad['a']
    if isinstance(section, str):
        return [{'name': 'a', 'value': section, 'withheld': True}]
    return [{'name': name, 'value': value, 'withheld': _withheld(value)}
            for name, value in section.items() if name not in ENVELOPE]


def _disclosure_args(schema, sad, level):
    """Select a verified schema's exact disclosure blocks, without signing anything."""
    policy = DISCLOSURE_POLICIES.get(schema)
    if policy is None:
        raise WalletError(SCHEMA_UNSUPPORTED, 'This credential schema has no disclosure policy.')
    selected = policy['levels'].get(level)
    if selected is None:
        raise WalletError(INCOMPATIBLE, 'The disclosure level is incompatible with this credential.')
    # ~35gi — keep Core photo disclosure disabled until its policy is reviewed.
    if schema == CORE_SCHEMA and level == 'photo-without-birthdate':
        raise WalletError(CORE_PHOTO_UNAVAILABLE,
                          'Photo-only disclosure for SEDI Core is not enabled in this wallet yet.')

    edge_policy = policy['edge']
    if edge_policy is None:
        if sad.get('e') or sad.get('r'):
            raise WalletError(SECTIONS_UNSUPPORTED, 'This demo identity policy does not disclose edges or rules.')
    else:
        edge = sad.get('e')
        if not isinstance(edge, dict) or set(edge) != {'d', 'u', edge_policy[0]}:
            raise WalletError(SECTIONS_UNSUPPORTED, 'The credential edge does not match its disclosure policy.')
        link = edge[edge_policy[0]]
        if (not isinstance(link, dict) or set(link) != {'d', 'u', 'n', 's', 'o'}
                or link['o'] not in edge_policy[1]
                or not _withheld(edge['d']) or not _nonce(edge['u'])
                or not all(_withheld(link[key]) for key in ('d', 'n', 's'))
                or not _nonce(link['u'])):
            raise WalletError(SECTIONS_UNSUPPORTED, 'The credential edge does not match its disclosure policy.')
        if schema == AGE_SCHEMA and link['s'] != CORE_SCHEMA:
            raise WalletError(SECTIONS_UNSUPPORTED, 'The age identity edge must name the SEDI Core schema.')
        if not _withheld(sad.get('r')):
            raise WalletError(SECTIONS_UNSUPPORTED, 'The credential rules must be compact before disclosure.')

    if policy['section'] == 'A':
        section = sad.get('A')
        if not isinstance(section, list) or len(section) != len(policy['claims']) + 2 or not isinstance(section[0], str):
            raise WalletError(AGE_MISSING, 'The age credential does not contain the expected aggregate blocks.')
        issuee = section[1]
        if not isinstance(issuee, dict) or set(issuee) != {'d', 'u', 'i'}:
            raise WalletError(ISSUEE_UNSUPPORTED, 'The aggregate issuee block contains unsupported claims.')
        indices = {}
        for index, block in enumerate(section[2:], 2):
            if not isinstance(block, dict) or len(block) != 3 or not {'d', 'u'} <= set(block):
                raise WalletError(AGE_MISSING, 'The age credential has an unexpected aggregate block.')
            claim = next(iter(set(block) - {'d', 'u'}))
            value = block[claim]
            if (claim not in policy['claims'] or claim in indices
                    or (claim in AGE_DATES and not isinstance(value, str))
                    or (claim not in AGE_DATES and type(value) is not bool)):
                raise WalletError(AGE_MISSING, 'The age credential has an unexpected aggregate block.')
            indices[claim] = index
        return {'reveal': [indices[claim] for claim in selected]}

    section = sad.get('a')
    # Sam's Core requires primary; without it a copy cannot be shown to be shareable (@ir7w5etd).
    required_envelope = {'d', 'u', 'i', 'primary'} if schema == CORE_SCHEMA else {'d', 'u', 'i'}
    if not isinstance(section, dict) or not required_envelope <= set(section):
        raise WalletError(CLAIMS_UNSUPPORTED, 'The identity credential has no supported attribute section.')
    # rd is Core's one optional envelope field; primary is required above (@ir7w5etd).
    optional_envelope = {'rd'} if schema == CORE_SCHEMA else set()
    names = set(section) - required_envelope - optional_envelope
    if names != set(policy['claims']):
        raise WalletError(CLAIMS_UNSUPPORTED, 'The identity credential has unexpected claim blocks.')
    if 'rd' in section and not _withheld(section['rd']):
        raise WalletError(CLAIMS_UNSUPPORTED, 'The presentation registry identifier is malformed.')
    if schema == CORE_SCHEMA and type(section['primary']) is not bool:
        raise WalletError(CLAIMS_UNSUPPORTED, 'The primary flag must be true or false.')
    if schema == CORE_SCHEMA and section['primary']:
        # A plain field, so it would travel with any expanded disclosure (@ir7w5etd).
        raise WalletError(MANAGEMENT_CORE, 'This is the management copy of Core, which the State '
                          'issued to your management AID. It is never shown to a verifier.')
    for name in names:
        block = section[name]
        if not isinstance(block, dict) or set(block) != {'d', 'u', 'value'} or not isinstance(block['value'], str):
            code = PHOTO_MISSING if name == 'facialImageProof' else CLAIMS_UNSUPPORTED
            raise WalletError(code, 'The identity credential has an unsupported claim block.')
    if selected:
        return {'conceal': [f'a/{name}' for name in policy['claims'] if name not in selected]}
    return {'conceal': ['a']}


class Holder:
    """One holder facet and process-lifetime inbox and frozen disclosure previews."""

    def __init__(self, lockbox, *, witness_oobis=(), toad=0, verifiers=None, clock=time.time,
                 client=None, verifier_oobis=None):
        self.lockbox = lockbox
        self.witness_oobis = tuple(witness_oobis)
        self.toad = toad
        # @79df3rjz: the operator's list of verifiers this wallet answers, AID to display name.
        self.verifiers = dict(verifiers or {})
        self.verifier_oobis = dict(verifier_oobis or {})
        self.clock = clock
        self.client = client
        self._requests = presentation.Pending()
        self.facet = None
        self._operation_lock = asyncio.Lock()
        self._inbox = {}
        self._previews = {}
        # ~5y6c — heti currently keeps only the near credential after admission.
        self._far = {}

    async def identity(self):
        async with self._operation_lock:
            if self.facet is None:
                found = [facet for facet in self.lockbox.facets() if isinstance(facet, produce.OwnFacet) and facet.alias == 'wallet-holder']
                if found and bool(found[0].key_state.witnesses) != bool(self.witness_oobis):
                    raise WalletError(WITNESS_CONFLICT, 'The stored holder has a different witness posture.', status=409)
                witnesses = tuple([await self.lockbox.learn_witness(oobi=oobi) for oobi in self.witness_oobis])
                if found:
                    state = found[0].key_state
                    if tuple(state.witnesses) != witnesses or state.witness_threshold != self.toad:
                        raise WalletError(WITNESS_CONFLICT, 'The stored holder has different witnesses or a different receipt threshold.', status=409)
                    if witnesses and await found[0].publish() < self.toad:
                        raise WalletError(WITNESS_PENDING, 'The holder is waiting for witness receipts. Retrying may help.', status=409)
                    self.facet = found[0]
                else:
                    self.facet = await self.lockbox.mint(
                        witnesses=witnesses, toad=self.toad, alias='wallet-holder')
            return {'aid': self.facet.aid, 'oobis': list(self.facet.oobis)}

    def _ready(self):
        if self.facet is None:
            raise WalletError(IDENTITY_MISSING, 'Create the holder identity first.', status=409)
        return self.facet

    # --- holder copies (@43nxfelu) ---

    @staticmethod
    def _used(facet):
        """Whether this copy has answered: its KEL anchors a digest-only seal (@43nxfelu).

        Every answer anchors the digest seal of its exchange before the grant leaves, and the
        wallet anchors that shape for nothing else, so the KEL is the record and nothing beside
        the lockbox can be lost or rolled back.
        """
        return any(isinstance(seal, dict) and set(seal) == {'d'}
                   for sad in _events(facet.kel()) if sad.get('t') == 'ixn'
                   for seal in sad.get('a', ()))

    @property
    def used(self):
        return {facet.aid for facet in self._facets() if self._used(facet)}

    def _facets(self):
        """The primary holder and every copy, in the order they were made."""
        primary = self._ready()
        numbered = []
        for facet in self.lockbox.facets():
            match = COPY_ALIAS.fullmatch(facet.alias or '')
            if match and isinstance(facet, produce.OwnFacet):
                numbered.append((int(match.group(1)), facet))
        return [primary, *(facet for _, facet in sorted(numbered, key=lambda pair: pair[0]))]

    def _owner(self, aid):
        for facet in self._facets():
            if facet.aid == aid:
                return facet
        return None

    async def copies(self, count):
        """Mint ``count`` holder AIDs with the primary's witness posture, each with a registry."""
        if type(count) is not int or not 1 <= count <= 16:
            raise WalletError(COPY_COUNT, 'Copy count must be an integer from 1 through 16.')
        async with self._operation_lock:
            primary = self._ready()
            state = primary.key_state
            made = []
            start = len(self._facets())
            for index in range(start, start + count):
                facet = await self.lockbox.mint(witnesses=tuple(state.witnesses),
                                                toad=state.witness_threshold,
                                                alias=f'wallet-copy-{index}')
                registry = await facet.create_registry()
                made.append({'aid': facet.aid, 'oobis': list(facet.oobis),
                             'registry': registry.regid})
            return made

    @staticmethod
    def _recipient(grant):
        try:
            return serdering.SerderKERI(raw=grant.removeprefix(GENUS)).sad.get('ri')
        except (KeriError, ValueError, KeyError, TypeError):
            return None

    async def registries(self, count):
        if type(count) is not int or not 1 <= count <= 16:
            raise WalletError(REGISTRY_COUNT, 'Registry count must be an integer from 1 through 16.')
        facet = self._ready()
        return [(await facet.create_registry()).regid for _ in range(count)]

    def receive(self, grant):
        if not isinstance(grant, bytes) or not 0 < len(grant) <= 1_048_576:
            raise WalletError(GRANT_SIZE, 'A grant must contain 1 through 1048576 bytes.')
        if len(self._inbox) >= 32:
            raise WalletError(INBOX_FULL, 'The inbox is full. Decide on an existing grant first.', status=409)
        identifier = secrets.token_urlsafe(24)
        self._inbox[identifier] = grant
        return identifier

    def inbox(self):
        return [{'id': identifier, 'size': len(grant)} for identifier, grant in self._inbox.items()]

    async def decide(self, identifier, decision):
        async with self._operation_lock:
            facet = self._ready()
            if decision not in ('admit', 'spurn'):
                raise WalletError(DECISION_INVALID, 'The decision must be admit or spurn.')
            if identifier not in self._inbox:
                raise WalletError(INBOX_MISSING, 'The inbox item does not exist.', status=404)
            grant = self._inbox[identifier]
            # The facet the grant is addressed to; heti refuses one addressed to nobody here.
            facet = self._owner(self._recipient(grant)) or facet
            if decision == 'admit':
                result = await facet.admit(grant=grant, recency=0.001)
                if isinstance(result, produce.HeldGrant):
                    raise WalletError(PENDING, 'The grant needs more sender endorsements.', status=409)
                receipt = result.admit
                if result.far:
                    self._far.pop(result.verdict.said, None)
                    self._far[result.verdict.said] = result.far
                    self._far = dict(list(self._far.items())[-32:])
            else:
                receipt = facet.spurn(grant=grant)
            del self._inbox[identifier]
            return {'decision': decision, 'receipt': base64.b64encode(receipt).decode('ascii')}

    def _held(self):
        return [(facet, entry) for facet in self._facets()
                for entry in facet.credentials(role='held')]

    def credentials(self):
        used = self.used
        return [self._render(entry, facet, used) for facet, entry in self._held()]

    def _entry(self, said):
        for _, entry in self._held():
            if entry.said == said:
                return entry
        raise WalletError(CREDENTIAL_MISSING, 'The credential is not held by this wallet.', status=404)

    def _holder_of(self, said):
        for facet, entry in self._held():
            if entry.said == said:
                return facet
        raise WalletError(CREDENTIAL_MISSING, 'The credential is not held by this wallet.', status=404)

    def _render(self, entry, facet, used=None):
        used = self.used if used is None else used
        return {'said': entry.said, 'schema': entry.schema, 'issuer': entry.issuer,
                'issuee': entry.issuee, 'holder': facet.aid, 'used': facet.aid in used,
                'blocks': _blocks(_sad(entry.acdc))}

    def detail(self, said):
        return self._render(self._entry(said), self._holder_of(said))

    async def recheck(self, said):
        entry = self._entry(said)
        # ~7wtv — re-verify retained evidence; unseen revocations require TEL delivery.
        far = self._far.get(said)
        if far:
            verdict = await self.lockbox.verify_acdc(
                acdc=entry.acdc, tel=entry.tel, far=far, recency=0.001)
        else:
            if entry.schema == CORE_SCHEMA:
                raise WalletError(FAR_EVIDENCE_MISSING,
                                  'The verified Core far evidence is unavailable in this wallet session.', status=409)
            verdict = await self._holder_of(said).recheck(said=said, recency=0.001)
        return {'said': verdict.said, 'state': verdict.state}

    def preview(self, said, level, recipient, *, message='', request=None):
        entry = self._entry(said)
        if not isinstance(recipient, str) or not 1 <= len(recipient) <= 128:
            raise WalletError(RECIPIENT_INVALID, 'A verifier AID is required.')
        try:
            canonical = Prefixer(qb64=recipient).qb64
        except (KeriError, ValueError) as failure:
            raise WalletError(RECIPIENT_INVALID, 'A verifier AID is required.') from failure
        if canonical != recipient:
            raise WalletError(RECIPIENT_INVALID, 'A verifier AID is required.')
        if entry.tel is None:
            # @bihiuov3: direct issuance is admitted but is not yet a disclosure path.
            raise WalletError(REGISTRYLESS,
                              'A credential issued without a registry cannot be presented by this wallet yet.',
                              status=409)
        sad = _sad(entry.acdc)
        args = _disclosure_args(entry.schema, sad, level)
        far = self._far.get(said)
        if entry.schema == CORE_SCHEMA and not far:
            raise WalletError(FAR_EVIDENCE_MISSING,
                              'The verified Core far evidence is unavailable in this wallet session.', status=409)
        if entry.schema == CORE_SCHEMA and not _flat_agency_far(far):
            raise WalletError(FAR_CLAIMS_UNSUPPORTED,
                              'The Core far credential has claims this compact policy cannot disclose.')
        reduced = produce.disclose(acdc=entry.acdc, **args)
        self._prune()
        if len(self._previews) >= 32:
            raise WalletError(PREVIEWS_FULL, 'There are too many pending previews. Present one or wait.', status=409)
        grant_args = {'acdc': reduced, 'tel': entry.tel, 'recipient': recipient, 'message': message}
        if far and entry.schema == CORE_SCHEMA:
            grant_args['far'] = far
        grant = self._holder_of(said).grant(**grant_args)
        token = secrets.token_urlsafe(24)
        result = {'token': token, 'said': said, 'level': level, 'recipient': recipient,
                  'grant': base64.b64encode(grant).decode('ascii')}
        if request is not None:
            result['request'] = request
            result['disclosed'] = presentation.disclosed(_sad(reduced))
            # Far credentials travel in full, so their claims leave too; the page shows them.
            result['conveyed'] = presentation.conveyed(grant_args.get('far'), _sad)
        self._previews[token] = (time.monotonic() + 300, result)
        return dict(result)

    def _prune(self):
        now = time.monotonic()
        for token, (expires, _) in list(self._previews.items()):
            if expires <= now:
                del self._previews[token]

    def present(self, token):
        self._prune()
        if token not in self._previews:
            raise WalletError(PREVIEW_MISSING, 'The preview is missing, expired, or already presented.', status=404)
        return self._previews.pop(token)[1]

    # --- answering a verifier's signed request (@79df3rjz, @85ywqfgf, @0kjzhg54) ---

    async def take_request(self, payload):
        """Check a scanned or pasted request in @79df3rjz's order, and hold it for an answer."""
        facet = self._ready()
        request, signature = presentation.parse(payload)
        name = self.verifiers.get(request['verifier'])
        if name is None:
            raise WalletError(presentation.VERIFIER_UNTRUSTED,
                              'This wallet is not configured to answer that verifier.', 403)
        if presentation.expires_at(request) <= self.clock():
            raise WalletError(presentation.REQUEST_EXPIRED, 'The request has expired.', 403)
        level = self._level(request)
        await presentation.verified_signature(self.lockbox, request, signature,
                                              self.verifier_oobis.get(request['verifier']))
        matching = [(holder, entry) for holder, entry in self._held()
                    if entry.schema == request['schema'] and entry.issuee == holder.aid]
        if not matching:
            raise WalletError(presentation.CREDENTIAL_NONE,
                              'This wallet holds no credential the request asks about.', 404)
        # @43nxfelu: only copies never presented in an answer are offered.
        held = [entry.said for holder, entry in matching if holder.aid not in self.used]
        if not held:
            raise WalletError(COPY_SPENT, 'Every copy that could answer has been presented '
                              'before. Ask the State for more copies.', 409)
        token = secrets.token_urlsafe(24)
        self._requests.add(token, {'request': request, 'level': level})
        summary = {'token': token, 'verifier': {'aid': request['verifier'], 'name': name},
                   'schema': request['schema'], 'level': level, 'disclose': request['disclose'],
                   'expires': request['expires'], 'credentials': held}
        for field in presentation.BALLOT:
            if field in request:
                summary[field] = request[field]
        return summary

    def _level(self, request):
        policy = DISCLOSURE_POLICIES.get(request['schema'])
        wanted = set(request['disclose'])
        for level, labels in (policy or {}).get('levels', {}).items():
            if labels and set(labels) == wanted:
                return level
        raise WalletError(presentation.REQUEST_LEVEL,
                          'The request asks for claims this wallet does not disclose together.')

    def request_preview(self, token, said):
        """Freeze the grant that would answer a held request, and say what it discloses."""
        pending = self._requests.get(token)
        request = pending['request']
        if presentation.expires_at(request) <= self.clock():
            raise WalletError(presentation.REQUEST_EXPIRED, 'The request has expired.', 403)
        if self._entry(said).schema != request['schema']:
            raise WalletError(presentation.REQUEST_LEVEL,
                              'That credential is not of the schema the request asks for.')
        if self._holder_of(said).aid in self.used:
            raise WalletError(COPY_SPENT, 'That copy has been presented before. Choose another.', 409)
        return self.preview(said, pending['level'], request['verifier'],
                            message=presentation.binding(request), request=token)

    async def answer(self, token, preview_token):
        """Deliver the frozen grant, then keep any receipt and seal the exchange."""
        async with self._operation_lock:
            self._ready()
            self._prune()
            frozen = self._previews.get(preview_token)
            if frozen is None or frozen[1].get('request') != token:
                raise WalletError(presentation.PREVIEW_MISMATCH,
                                  'Preview this request before answering it.', 404)
            facet = self._holder_of(frozen[1]['said'])
            if facet.aid in self.used:
                raise WalletError(COPY_SPENT, 'That copy has been presented before.', 409)
            pending = self._requests.get(token)
            if presentation.expires_at(pending['request']) <= self.clock():
                raise WalletError(presentation.REQUEST_EXPIRED, 'The request has expired.', 403)
            if not facet.oobis:
                raise WalletError(presentation.HOLDER_OOBI,
                                  'A witnessless holder has no OOBI a verifier could resolve.', 409)
            request = pending['request']
            grant = base64.b64decode(self.present(preview_token)['grant'])
            exchange = presentation.grant_said(grant, GENUS)
            # Sealed, and so spent, before the grant leaves: a failed delivery may still have
            # reached the verifier, and the seal in the copy's KEL is the record (@43nxfelu).
            seal = await self._sealed(facet, exchange)
            answer = await presentation.deliver(request, grant=grant, oobi=facet.oobis[0],
                                                client=self.client)
            if answer.get('request') != request['d'] or answer.get('grant') != exchange:
                raise WalletError(presentation.ANSWER_FORMAT,
                                  'The verifier answered for a different request or grant.', 502)
            result = {'answer': {key: answer.get(key) for key in
                                 ('request', 'presenter', 'grant', 'heldAt', 'disclosed')},
                      'receipt': None}
            if 'packet' in request:
                result['receipt'] = await self._receipt(facet, request, answer, exchange)
            result['seal'] = seal
            # The request itself is spent only once answered and receipted; its copy was spent
            # by the seal above, so a retry has to come from another copy (@43nxfelu).
            self._requests.pop(token)
            return result

    @staticmethod
    async def _sealed(facet, exchange):
        """Anchor a digest seal of the exchange, and prove it landed (@0kjzhg54).

        heti's anchor first settles an earlier event still short of its witnesses and returns
        without writing the new seal, so the KEL is read back and the anchor retried once.
        """
        for _ in range(2):
            state = await facet.anchor(seals=({'d': exchange},))
            if exchange.encode() in facet.kel():
                return {'said': exchange, 'sn': state.sn}
        raise WalletError(presentation.SEAL_PENDING,
                          'The exchange is not sealed in the holder KEL yet. Retrying may help.', 503)

    async def _receipt(self, facet, request, answer, exchange):
        offered = answer.get('receipt')
        try:
            wire = base64.b64decode(offered['grant'], validate=True)
        except (TypeError, KeyError, ValueError):
            raise WalletError(presentation.RECEIPT_MISMATCH,
                              'The verifier did not return a ballot receipt.', 502) from None
        admitted = await facet.admit(grant=wire, recency=0.001)
        if isinstance(admitted, produce.HeldGrant):
            raise WalletError(presentation.RECEIPT_MISMATCH,
                              'The ballot receipt was not fully signed.', 502)
        sad = _sad(admitted.acdc)
        if not presentation.checked_receipt(sad, request=request, holder=facet.aid,
                                            exchange=exchange):
            facet.forget(said=admitted.verdict.said)
            raise WalletError(presentation.RECEIPT_MISMATCH,
                              'The ballot receipt does not match this request and presentation.', 502)
        attributes = sad['a']
        return {'said': admitted.verdict.said, 'issuer': sad['i'],
                **{key: attributes[key] for key in ('election', 'packet', 'heldAt')}}
