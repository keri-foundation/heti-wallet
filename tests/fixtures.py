"""Real edge-free issuance and an HTTP KEL source for isolated verifier stores."""
from contextlib import asynccontextmanager, ExitStack
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from threading import Thread
from types import SimpleNamespace

from heti.anchored import produce
from keri.core import Diger, scheming

VALUES = {'givenName': 'Sam-private-given', 'familyName': 'Smith-private-family',
          'birthDate': '1990-02-03', 'facialImageProof': 'photo-private-proof'}
PASSCODE = '0123456789abcdefghijk'
AGE_DATES = {'issuedDate': '2026-07-14T00:00:00.000000+00:00',
             'expirationDate': '2027-07-14T00:00:00.000000+00:00'}
AGE_AS_OF = AGE_DATES['issuedDate']
AGE_THRESHOLDS = {'over13': True, 'over14': True, 'over15': True, 'over16': True, 'over18': True,
                  'over21': True, 'over40': False, 'over62': False, 'over65': False,
                  'over67': False, 'over70': False}
CORE_SCHEMA_SAID = 'EN0JtdzBmFuTUzyJG9CXZhtdu-bW0V6L95bsVBzi-cY-'
AGE_OPERATORS = ['E1E', 'NI2I']


def age_aggregate(names=None):
    """Sam Smith's Age blocks (keripy 927c0cb8): both dates, then every threshold."""
    names = list(AGE_THRESHOLDS) if names is None else names
    return [*({name: value} for name, value in AGE_DATES.items()),
            *({name: AGE_THRESHOLDS[name]} for name in names)]


def published_schema(name):
    """Exact JSON bytes vendored from bakobo/schema sedi-m1; see data/PROVENANCE.md."""
    return (Path(__file__).parent / 'data' / f'{name}.schema.json').read_bytes()


def identity_schema():
    claim = {'oneOf': [{'type': 'string'}, {'type': 'object', 'properties': {
        'd': {'type': 'string'}, 'u': {'type': 'string'}, 'value': {'type': 'string'}},
        'required': ['d', 'u', 'value']}]}
    return scheming.Schemer(sed={'$id': '', 'type': 'object', 'properties': {
        'a': {'oneOf': [{'type': 'string'}, {'type': 'object', 'properties': {
            'd': {'type': 'string'}, 'u': {'type': 'string'},
            **{key: claim for key in VALUES}}, 'required': list(VALUES)}]}},
        'required': ['a']}).raw


def age_schema():
    return published_schema('sedi-age')


@asynccontextmanager
async def wallet_fixture(path):
    from heti_wallet.holder import Holder
    with ExitStack() as stack:
        box = stack.enter_context(produce.Lockbox.create(path=str(path / 'holder'), passcode=PASSCODE))
        verifier_box = stack.enter_context(produce.Lockbox.create(path=str(path / 'verifier'), passcode=PASSCODE))
        wallet = Holder(box)
        await wallet.identity()
        issuer = await box.mint(witnesses=(), toad=0)
        verifier = await verifier_box.mint(witnesses=(), toad=0)
        registry = await issuer.create_registry()
        identity_raw, age_raw = identity_schema(), age_schema()
        identity_id, age_id = box.learn_schema(raw=identity_raw), box.learn_schema(raw=age_raw)
        verifier_box.learn_schema(raw=identity_raw)
        verifier_box.learn_schema(raw=age_raw)
        identity = await registry.issue(schema=identity_id, attributes={
            key: {'value': value} for key, value in VALUES.items()}, issuee=wallet.facet.aid)
        # Pinned heti does not walk E1E edges. This deliberately orphaned far SAID
        # prevents the test from mislabeling the demo identity as published Core.
        unverified_core_said = Diger(ser=b'unverified-sedi-core-fixture').qb64
        age = await registry.issue(schema=age_id,
            aggregate=age_aggregate(),
            issuee=wallet.facet.aid,
            edge={'coreIdentity': {'n': unverified_core_said, 's': CORE_SCHEMA_SAID,
                                   'o': AGE_OPERATORS}},
            rules={'l': 'The age assertion follows SEDI governance rules.'}, compact_rules=True)
        kels = {issuer.aid: issuer, wallet.facet.aid: wallet.facet}

        class Handler(BaseHTTPRequestHandler):
            def do_GET(self):
                body = kels[self.path.split('/')[2]].kel()
                self.send_response(200)
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *args):
                pass

        server = ThreadingHTTPServer(('127.0.0.1', 0), Handler)
        thread = Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            for aid in kels:
                await verifier_box.add_other(oobi=f'http://127.0.0.1:{server.server_port}/oobi/{aid}/controller')
            yield SimpleNamespace(wallet=wallet, box=box, issuer=issuer, registry=registry,
                identity=identity, age=age, verifier=verifier, verifier_box=verifier_box,
                kels=kels, oobi_port=server.server_port,
                unverified_core_said=unverified_core_said,
                grants=[issuer.grant(issuance=item, recipient=wallet.facet.aid) for item in (identity, age)])
        finally:
            server.shutdown()
            server.server_close()
            thread.join()
