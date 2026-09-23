"""A bounded holder session composing heti's public credential verbs."""
import asyncio
import base64
import secrets
import time

from heti.anchored import produce
from keri.core import Counter, Diger, Prefixer, serdering
from keri.kering import KeriError, Version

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
PREVIEWS_FULL = 'e.self.resource.disclosure-previews.r'
PREVIEW_MISSING = 'e.state.missing.disclosure-preview.f'
PENDING = 'e.state.pending.grant-endorsements.r'
GENUS = bytes(Counter.makeGVC(version=Version))
ENVELOPE = {'d', 'u', 'i', 'dt'}


def _sad(acdc):
    return serdering.SerderACDC(raw=acdc.removeprefix(GENUS)).sad


def _withheld(value):
    if not isinstance(value, str):
        return False
    try:
        return Diger(qb64=value).qb64 == value
    except (KeriError, ValueError):
        return False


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


class Holder:
    """One holder facet and process-lifetime inbox and frozen disclosure previews."""

    def __init__(self, lockbox, *, witness_oobis=(), toad=0):
        self.lockbox = lockbox
        self.witness_oobis = tuple(witness_oobis)
        self.toad = toad
        self.facet = None
        self._operation_lock = asyncio.Lock()
        self._inbox = {}
        self._previews = {}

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
            if decision == 'admit':
                result = await facet.admit(grant=grant, recency=0.001)
                if isinstance(result, produce.HeldGrant):
                    raise WalletError(PENDING, 'The grant needs more sender endorsements.', status=409)
                receipt = result.admit
            else:
                receipt = facet.spurn(grant=grant)
            del self._inbox[identifier]
            return {'decision': decision, 'receipt': base64.b64encode(receipt).decode('ascii')}

    def credentials(self):
        return [self._render(entry) for entry in self._ready().credentials(role='held')]

    def _entry(self, said):
        for entry in self._ready().credentials(role='held'):
            if entry.said == said:
                return entry
        raise WalletError(CREDENTIAL_MISSING, 'The credential is not held by this wallet.', status=404)

    @staticmethod
    def _render(entry):
        return {'said': entry.said, 'schema': entry.schema, 'issuer': entry.issuer,
                'issuee': entry.issuee, 'blocks': _blocks(_sad(entry.acdc))}

    def detail(self, said):
        return self._render(self._entry(said))

    async def recheck(self, said):
        self._entry(said)
        # ~7wtv — re-verify retained evidence; unseen revocations require TEL delivery.
        verdict = await self.facet.recheck(said=said, recency=0.001)
        return {'said': verdict.said, 'state': verdict.state}

    def preview(self, said, level, recipient):
        entry = self._entry(said)
        if not isinstance(recipient, str) or not 1 <= len(recipient) <= 128:
            raise WalletError(RECIPIENT_INVALID, 'A verifier AID is required.')
        try:
            canonical = Prefixer(qb64=recipient).qb64
        except (KeriError, ValueError) as failure:
            raise WalletError(RECIPIENT_INVALID, 'A verifier AID is required.') from failure
        if canonical != recipient:
            raise WalletError(RECIPIENT_INVALID, 'A verifier AID is required.')
        sad = _sad(entry.acdc)
        if sad.get('e') or sad.get('r'):
            raise WalletError(SECTIONS_UNSUPPORTED, 'This slice supports credentials without edges or rules.')
        if 'A' in sad and set(sad['A'][1]) != {'d', 'u', 'i'}:
            raise WalletError(ISSUEE_UNSUPPORTED, 'The aggregate issuee block contains unsupported claims.')
        if level == 'compact':
            reduced = produce.disclose(acdc=entry.acdc, **({'conceal': ['a']} if 'a' in sad else {}))
        elif level == 'photo-without-birthdate' and isinstance(sad.get('a'), dict):
            section = sad['a']
            photo = section.get('facialImageProof')
            if not isinstance(photo, dict) or set(photo) != {'d', 'u', 'value'} or not isinstance(photo['value'], str):
                raise WalletError(PHOTO_MISSING, 'This credential has no disclosable photo block.')
            names = [name for name in section if name not in ENVELOPE | {'facialImageProof'}]
            if not names or any(not isinstance(section[name], dict) for name in names):
                raise WalletError(CLAIMS_UNSUPPORTED, 'This credential cannot safely conceal its other claims.')
            reduced = produce.disclose(acdc=entry.acdc, conceal=[f'a/{name}' for name in names])
        elif level == 'over-21' and 'A' in sad:
            indices = [index for index, block in enumerate(sad['A'])
                       if isinstance(block, dict) and set(block) == {'d', 'u', 'over21'}
                       and type(block['over21']) is bool]
            if len(indices) != 1:
                raise WalletError(AGE_MISSING, 'This credential has no unambiguous over-21 block.')
            reduced = produce.disclose(acdc=entry.acdc, reveal=indices)
        else:
            raise WalletError(INCOMPATIBLE, 'The disclosure level is incompatible with this credential.')
        self._prune()
        if len(self._previews) >= 32:
            raise WalletError(PREVIEWS_FULL, 'There are too many pending previews. Present one or wait.', status=409)
        grant = self.facet.grant(acdc=reduced, tel=entry.tel, recipient=recipient)
        token = secrets.token_urlsafe(24)
        result = {'token': token, 'said': said, 'level': level, 'recipient': recipient,
                  'grant': base64.b64encode(grant).decode('ascii')}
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
