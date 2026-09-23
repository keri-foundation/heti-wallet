"""Real edge-free issuance and an HTTP KEL source for isolated verifier stores."""
from contextlib import asynccontextmanager, ExitStack
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from threading import Thread
from types import SimpleNamespace

from heti.anchored import produce
from keri.core import scheming

VALUES = {'givenName': 'Sam-private-given', 'familyName': 'Smith-private-family',
          'birthDate': '1990-02-03', 'facialImageProof': 'photo-private-proof'}
PASSCODE = '0123456789abcdefghijk'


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
    return scheming.Schemer(sed={'$id': '', 'type': 'object', 'properties': {
        'A': {'type': 'array'}}, 'required': ['A']}).raw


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
        age = await registry.issue(schema=age_id, aggregate=[{'over21': True}, {'secret': 'age-private-secret'}],
                                   issuee=wallet.facet.aid)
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
                grants=[issuer.grant(issuance=item, recipient=wallet.facet.aid) for item in (identity, age)])
        finally:
            server.shutdown()
            server.server_close()
            thread.join()
