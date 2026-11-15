"""A county clerk built on heti, speaking imbu's presentation-request wire (imbu docs/presentations.md).

Real signatures, real IPEX and a real receipt credential; only the transport is an httpx mock, so
the wallet's delivery path runs on the test's own event loop.
"""
import base64
import json
import secrets
from datetime import datetime, timedelta, timezone
from pathlib import Path

import httpx
from keri.core import serdering
from keri.core.coring import Saider
from keri.kering import Kinds
from keri.core import scheming

from heti_wallet.holder import GENUS, _sad
from heti_wallet.requests import REQUEST_TYPE, disclosed
from tests.fixtures import published_schema

RECEIPT = (Path(__file__).parent / 'data' / 'sedi-ballot-receipt.schema.json').read_bytes()
AGENCY_SCHEMA = scheming.Schemer(sed={'$id': '', 'type': 'object', 'properties': {
    'a': {'type': 'object', 'properties': {'agency': {'type': 'string'}},
          'required': ['agency']}}, 'required': ['a']}).raw
CORE_VALUES = {
    'givenName': 'private-core-given', 'middleName': 'private-core-middle',
    'familyName': 'private-core-family', 'nameSuffix': 'private-core-suffix',
    'birthDate': '1988-04-05',
    'facialImageProof': 'private-core-photo', 'legalPresenceStatus': 'private-core-status',
    'issuedDate': '2026-09-21', 'expirationDate': '2027-09-21',
}
ROLL = ['givenName', 'familyName', 'birthDate']
URL = 'http://clerk.test/v1/imbu/presentations'


def request_text(clerk, *, schema, disclose=ROLL, election='UT-2026-GEN', packet='PKT-1',
                 expires=None, signer=None, nonce=None, tamper=None):
    """A signed request as imbu mints it, with knobs a test can turn."""
    expires = expires or datetime.now(timezone.utc) + timedelta(hours=1)
    request = {'d': '', 'type': REQUEST_TYPE, 'verifier': clerk.facet.aid,
               'url': URL, 'schema': schema, 'ask': list(disclose),
               'nonce': secrets.token_hex(8) if nonce is None else nonce,
               'expires': expires.strftime('%Y-%m-%dT%H:%M:%SZ')}
    if packet is not None:
        request.update(election=election)  # the packet stays with the clerk (version 2)
    _, request = Saider.saidify(sad=request, label='d', kind=Kinds.json)
    signature = (signer or clerk.facet).sign(data=request['d'].encode()).decode()
    if tamper:
        tamper(request)
    return json.dumps({'req': request, 'sig': signature}, separators=(',', ':')), request


class Clerk:
    """Verifies an answer the way imbu does, then issues a receipt for a ballot request."""

    def __init__(self, f, *, misreceipt=None, preload=True):
        self.f, self.facet, self.misreceipt = f, f.verifier, misreceipt
        self.oobi = f'http://127.0.0.1:{f.oobi_port}/oobi/{f.verifier.aid}/controller'
        self.answers = []
        self.registry = None
        self.packets = {}
        self.preload = preload

    async def setup(self):
        self.f.kels[self.facet.aid] = self.facet
        self.f.verifier_box.learn_schema(raw=RECEIPT)
        self.f.box.learn_schema(raw=RECEIPT)
        self.registry = await self.facet.create_registry()
        # The operator resolves a verifier's OOBI when trusting it (@79df3rjz).
        if self.preload:
            await self.f.box.add_other(oobi=self.oobi)
        return self

    async def handle(self, request):
        body = json.loads(request.content)
        grant = base64.b64decode(body['grant'])
        exn = serdering.SerderKERI(raw=grant.removeprefix(GENUS))
        result = await self.facet.admit(grant=grant, recency=0.001)
        said = body['request']
        answer = {'request': said, 'presenter': result.presenter, 'grant': exn.said,
                  'heldAt': '2026-11-17T15:04:05Z', 'disclosed': {}, 'receipt': None}
        self.answers.append((json.loads(exn.sad['a']['m']), result))
        sad = _sad(result.acdc)
        answer['disclosed'] = disclosed(sad)
        packet = self.packets.get(said)
        if packet is not None:
            attributes = {'election': packet[0], 'packet': packet[1], 'request': said,
                          'exchange': exn.said, 'heldAt': answer['heldAt'],
                          'basis': sad['s']}
            if self.misreceipt:
                self.misreceipt(attributes)
            issuance = await self.registry.issue(schema=json.loads(RECEIPT)['$id'],
                                                 attributes=attributes, issuee=result.presenter)
            answer['receipt'] = {'said': issuance.said, 'grant': base64.b64encode(
                self.facet.grant(issuance=issuance, recipient=result.presenter)).decode()}
        return httpx.Response(200, json=answer)

    def mint(self, **kwargs):
        text, request = request_text(self, **kwargs)
        if 'election' in request:
            self.packets[request['d']] = (request['election'], kwargs.get('packet', 'PKT-1'))
        return text, request

    def client(self):
        return httpx.AsyncClient(transport=httpx.MockTransport(self.handle))


async def admitted_core(f):
    """Issue a published SEDI Core with its Utah agent DI2I edge, as Sam's vectors and the demo
    carry it, and admit it into the wallet."""
    utah = await f.box.mint(witnesses=(), toad=0)
    agency = f.box.learn_schema(raw=AGENCY_SCHEMA)
    core_schema = f.box.learn_schema(raw=published_schema('sedi-core'))
    agent = await (await utah.create_registry()).issue(schema=agency,
        attributes={'agency': 'Utah Department of Government Operations'}, issuee=f.issuer.aid)
    core = await f.registry.issue(schema=core_schema,
        # Sam Smith's Core (keripy 927c0cb8): a plain primary flag, then one block per claim.
        attributes={'primary': False,
                    **{name: {'value': value} for name, value in CORE_VALUES.items()}},
        issuee=f.wallet.facet.aid,
        edge={'utahAgent': {'n': _sad(agent.acdc)['d'], 's': agency, 'o': 'DI2I'}},
        rules={'l': 'The Core assertion follows SEDI governance rules.'}, compact_rules=True)
    await f.wallet.decide(f.wallet.receive(f.issuer.grant(
        issuance=core, recipient=f.wallet.facet.aid, far=[(agent.acdc, agent.chain)])), 'admit')
    f.kels[utah.aid] = utah
    await f.verifier_box.add_other(
        oobi=f'http://127.0.0.1:{f.oobi_port}/oobi/{utah.aid}/controller')
    f.verifier_box.learn_schema(raw=published_schema('sedi-core'))
    f.verifier_box.learn_schema(raw=AGENCY_SCHEMA)
    return core_schema, _sad(core.acdc)['d']
