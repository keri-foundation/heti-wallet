"""Every registered wallet response keeps the holder's signing seeds private."""

import base64
import json
import logging

import fiki
import httpx
import pytest

from heti_wallet.app import BASE, ROOT, create_app
from heti.anchored import produce

from heti_wallet.holder import AGE_SCHEMA
from tests.clerk import Clerk
from tests.fixtures import wallet_fixture


PORT = 7433
ORIGIN = f'http://127.0.0.1:{PORT}'


def _holder_key_material(box, facet):
    """Reach into the test lockbox only to build a secret-leak oracle."""
    keeper = box._hby.mgr
    situation = keeper.ks.sits.get(facet.aid)
    variants = set()
    example = None
    for public in (*situation.new.pubs, *situation.nxt.pubs):
        signer = keeper.ks.pris.get(keys=public.encode(), decrypter=keeper.decrypter)
        assert signer is not None
        example = signer.qb64
        raw = signer.raw
        variants.update((raw, signer.qb64b, raw.hex().encode(), raw.hex().upper().encode()))
        for encoder in (base64.b64encode, base64.urlsafe_b64encode):
            encoded = encoder(raw)
            variants.update((encoded, encoded.rstrip(b'=')))
    assert variants
    return variants, example


def _registered_responders(app):
    def walk(nodes):
        for node in nodes:
            if node.resource is not None:
                for name in dir(node.resource):
                    if name.startswith('on_') and name[3:].upper() in {
                        'GET', 'HEAD', 'POST', 'PUT', 'PATCH', 'DELETE', 'OPTIONS',
                        'TRACE', 'CONNECT',
                    }:
                        yield node.uri_template, name[3:].upper()
            yield from walk(node.children)

    return set(walk(app._router._roots))


async def test_registered_endpoints_never_expose_holder_keys(tmp_path, caplog, capsys):
    async with wallet_fixture(tmp_path) as fixture:
        caplog.set_level(logging.DEBUG)
        secrets, private_key = _holder_key_material(fixture.box, fixture.wallet.facet)
        app = create_app(fixture.wallet, port=PORT, pairing_code='security-pair-code')
        static = {('/', 'GET'), ('/stage', 'GET'), ('/branding.json', 'GET'), ('/issuers.json', 'GET')} | {
            ('/static/' + str(path.relative_to(ROOT)), 'GET')
            for path in ROOT.rglob('*') if path.is_file()
        }
        api = {
            (BASE + suffix, method) for suffix, method in (
                ('/pair', 'POST'), ('/identity', 'POST'), ('/registries', 'POST'),
                ('/copies', 'POST'),
                ('/inbox', 'GET'), ('/inbox', 'POST'), ('/inbox/{identifier}', 'POST'),
                ('/credentials', 'GET'), ('/credentials/{said}', 'GET'),
                ('/credentials/{said}/recheck', 'POST'),
                ('/credentials/{said}/preview', 'POST'), ('/present', 'POST'),
                ('/requests', 'POST'), ('/requests/{token}/preview', 'POST'),
                ('/requests/{token}/answer', 'POST'),
            )
        }
        assert _registered_responders(app) == static | api

        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url=ORIGIN) as client:
            key = fiki.Key.generate()
            checked = set()

            async def call(template, method='GET', *, path=None, body=None, signed=True,
                           content_type=None):
                target = path or template
                raw = body if isinstance(body, bytes) else (
                    json.dumps(body).encode() if body is not None else b'')
                headers = {}
                if content_type:
                    headers['Content-Type'] = content_type
                if signed:
                    headers.update(fiki.sign_request(key=key, method=method,
                        url=ORIGIN + target, body=raw or None))
                response = await client.request(method, target, content=raw, headers=headers)
                decoded = []
                if response.headers.get('content-type', '').startswith('application/json'):
                    payload = response.json()
                    if isinstance(payload, dict):
                        for field in ('grant', 'receipt'):
                            if isinstance(payload.get(field), str):
                                decoded.append(base64.b64decode(payload[field], validate=True))
                streams = capsys.readouterr()
                observed = response.content + b'\n'.join(decoded) + (
                    streams.out + streams.err).encode('utf-8', errors='replace') + b'\n'.join(
                    caplog.handler.format(record).encode('utf-8', errors='replace')
                    for record in caplog.records)
                for secret in secrets:
                    if secret in observed:
                        pytest.fail(f'Holder signing material escaped through {method} {template}.')
                caplog.clear()
                checked.add((template, method))
                return response

            for template, method in sorted(static):
                assert (await call(template, method, signed=False)).status_code == 200

            pair = await call(BASE + '/pair', 'POST', body={
                'code': 'security-pair-code', 'aid': key.aid}, signed=False,
                content_type='application/json')
            assert pair.status_code == 200
            assert (await call(BASE + '/pair', 'POST', body={
                'code': 'security-pair-code', 'aid': key.aid}, signed=False,
                content_type='application/json')).status_code == 409

            async def post(template, body, *, path=None, content_type='application/json'):
                return await call(template, 'POST', path=path, body=body,
                                  content_type=content_type)

            assert (await post(BASE + '/identity', {})).status_code == 200
            assert (await post(BASE + '/registries', {'count': 1})).status_code == 200
            assert (await post(BASE + '/copies', {'count': 1})).status_code == 200
            assert (await call(BASE + '/inbox')).status_code == 200

            for grant in fixture.grants:
                received = await post(BASE + '/inbox', grant,
                                      content_type='application/octet-stream')
                assert received.status_code == 200
                inbox_id = received.json()['id']
                assert (await post(BASE + '/inbox/{identifier}', {'decision': 'admit'},
                    path=BASE + '/inbox/' + inbox_id)).status_code == 200

            received = await post(BASE + '/inbox', fixture.grants[0],
                                  content_type='application/octet-stream')
            assert (await post(BASE + '/inbox/{identifier}', {'decision': 'spurn'},
                path=BASE + '/inbox/' + received.json()['id'])).status_code == 200

            listed = await call(BASE + '/credentials')
            assert listed.status_code == 200
            assert len(listed.json()) == 2
            for item in listed.json():
                said = item['said']
                detail_path = BASE + '/credentials/' + said
                assert (await call(BASE + '/credentials/{said}', path=detail_path)).status_code == 200
                assert (await post(BASE + '/credentials/{said}/recheck', {},
                    path=detail_path + '/recheck')).status_code == 200
                levels = ['compact']
                if any(block['name'] == 'givenName' for block in item['blocks']):
                    levels.append('photo-without-birthdate')
                else:
                    levels.append('over-21')
                for level in levels:
                    preview = await post(BASE + '/credentials/{said}/preview',
                        {'level': level, 'recipient': fixture.verifier.aid},
                        path=detail_path + '/preview')
                    assert preview.status_code == 200
                    presented = await post(BASE + '/present', {'token': preview.json()['token']})
                    assert presented.status_code == 200

            # A signed request answered end to end, through the same boundary (@79df3rjz).
            clerk = await Clerk(fixture).setup()
            fixture.wallet.verifiers = {clerk.facet.aid: 'Clerk'}
            fixture.wallet.client = clerk.client()
            text, _ = clerk.mint(schema=AGE_SCHEMA, disclose=['over21'], packet=None)
            taken = await post(BASE + '/requests', {'payload': text})
            assert taken.status_code == 200, taken.text
            token = taken.json()['token']
            previewed = await post(BASE + '/requests/{token}/preview',
                {'said': taken.json()['credentials'][0]},
                path=BASE + '/requests/' + token + '/preview')
            assert previewed.status_code == 200
            original_oobis = produce.OwnFacet.oobis
            produce.OwnFacet.oobis = property(lambda self: (
                f'http://127.0.0.1:{fixture.oobi_port}/oobi/{self.aid}/controller',))
            try:
                answered = await post(BASE + '/requests/{token}/answer',
                    {'preview': previewed.json()['token']},
                    path=BASE + '/requests/' + token + '/answer')
            finally:
                produce.OwnFacet.oobis = original_oobis
            assert answered.status_code == 200, answered.text

            # Exercise refusal and unexpected-failure serialization with the same real keys.
            assert (await call(BASE + '/credentials', signed=False)).status_code == 401
            assert (await call(BASE + '/credentials/missing', path=BASE + '/credentials/missing')).status_code == 404
            assert (await call('/missing')).status_code == 404
            assert (await post(BASE + '/identity', {'unexpected': True})).status_code == 400
            assert (await call(BASE + '/credentials', method='DELETE')).status_code == 405
            original_identity = fixture.wallet.identity

            async def broken_identity():
                raise RuntimeError(private_key)

            fixture.wallet.identity = broken_identity
            try:
                assert (await post(BASE + '/identity', {})).status_code == 500
            finally:
                fixture.wallet.identity = original_identity

            assert checked == static | api | {(BASE + '/credentials/missing', 'GET'),
                ('/missing', 'GET'), (BASE + '/credentials', 'DELETE')}
