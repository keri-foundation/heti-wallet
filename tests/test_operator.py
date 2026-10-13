"""An operator controller named by AID (@5wy9hskl) and named *.localhost authorities (@3pyv09gt)."""

from unittest.mock import Mock

import fiki
import pytest
from falcon import testing

from heti_wallet import cli
from heti_wallet.app import create_app

from .test_app import BASE, CODE, PORT, Holder, pair, request

OPERATOR = fiki.Key.generate()
ALIAS = 'sedi-demo-wallet.localhost:8800'


@pytest.fixture
def client():
    return testing.TestClient(create_app(Holder(), port=PORT, pairing_code=CODE,
                                         operator=OPERATOR.aid, allowed_hosts=[ALIAS]))


def at(client, path, method, body, key, host):
    import json
    raw = json.dumps(body).encode() if body is not None else b''
    headers = {'Content-Type': 'application/json'} if body is not None else {}
    if key:
        headers.update(fiki.sign_request(key=key, method=method, url=f'http://{host}{path}',
                                         body=raw or None))
    return client.simulate_request(path=path, method=method, body=raw, headers=headers,
                                   host=host, port=None)


def test_the_operator_is_accepted_before_and_after_the_page_pairs(client):
    assert request(client, BASE + '/credentials', key=OPERATOR).status_code == 200
    page = pair(client)
    assert request(client, BASE + '/credentials', key=OPERATOR).status_code == 200
    assert request(client, BASE + '/credentials', key=page).status_code == 200


def test_the_code_still_pairs_one_page_and_a_stranger_is_refused(client):
    pair(client)
    second = fiki.Key.generate()
    assert request(client, BASE + '/pair', 'POST', {'code': CODE, 'aid': second.aid}).status_code == 409
    assert request(client, BASE + '/credentials', key=second).status_code == 401


def test_the_operator_cannot_be_paired_over_and_does_not_consume_the_code(client):
    assert request(client, BASE + '/pair', 'POST', {'code': CODE, 'aid': OPERATOR.aid}).status_code == 409
    pair(client)


def test_without_an_operator_only_the_paired_page_is_accepted():
    plain = testing.TestClient(create_app(Holder(), port=PORT, pairing_code=CODE))
    assert request(plain, BASE + '/credentials', key=OPERATOR).status_code == 401
    page = pair(plain)
    assert request(plain, BASE + '/credentials', key=page).status_code == 200
    assert request(plain, BASE + '/credentials', key=OPERATOR).status_code == 401


def test_a_named_localhost_authority_is_served_signed_and_paired(client):
    assert at(client, '/', 'GET', None, None, ALIAS).status_code == 200
    page = fiki.Key.generate()
    assert at(client, BASE + '/pair', 'POST', {'code': CODE, 'aid': page.aid}, None,
              ALIAS).status_code == 200
    assert at(client, BASE + '/credentials', 'GET', None, page, ALIAS).status_code == 200


@pytest.mark.parametrize('host', ['other.localhost:8800', 'sedi-demo-wallet.localhost:8801',
                                  'evil.example:8800'])
def test_an_authority_not_named_is_still_refused(client, host):
    assert at(client, '/', 'GET', None, None, host).status_code == 403


def test_a_signature_for_one_authority_does_not_pass_at_another(client):
    page = pair(client)
    import json
    headers = fiki.sign_request(key=page, method='GET', url=f'http://127.0.0.1:{PORT}/v1/holder/credentials')
    r = client.simulate_request(path=BASE + '/credentials', method='GET', headers=headers,
                                host=ALIAS, port=None)
    assert r.status_code == 401


def _run(monkeypatch, tmp_path, *extra):
    monkeypatch.setenv('HETI_WALLET_PASSCODE', 'passcode-' + 'x' * 16)
    made = Mock()
    monkeypatch.setattr(cli, 'Holder', lambda box, **kw: box)
    monkeypatch.setattr(cli, 'create_app', made)
    monkeypatch.setattr(cli.uvicorn, 'run', Mock())
    assert cli.main(['--lockbox', str(tmp_path / 'wallet'), '--create', '--witnessless',
                     *extra]) == 0
    return made.call_args.kwargs


def test_the_cli_passes_the_operator_and_hosts(monkeypatch, tmp_path):
    kwargs = _run(monkeypatch, tmp_path, '--operator', OPERATOR.aid, '--allow-host', ALIAS,
                  '--allow-host', 'b.localhost:1')
    assert kwargs['operator'] == OPERATOR.aid
    assert kwargs['allowed_hosts'] == [ALIAS, 'b.localhost:1']


def test_the_cli_defaults_to_neither(monkeypatch, tmp_path):
    kwargs = _run(monkeypatch, tmp_path)
    assert kwargs['operator'] is None and kwargs['allowed_hosts'] == []


@pytest.mark.parametrize('extra', [
    ['--operator', 'E' + 'A' * 43], ['--operator', 'B' * 10], ['--operator', 'Bnot a key' + 'x' * 34],
    ['--allow-host', 'evil.example:8800'], ['--allow-host', 'localhost:8800'],
    ['--allow-host', 'a.localhost'], ['--allow-host', 'a.localhost:0'],
    ['--allow-host', 'a.localhost:70000'], ['--allow-host', 'A.localhost:1'],
    ['--allow-host', '.localhost:1'], ['--allow-host', 'a..b.localhost:1'],
    ['--allow-host', 'a.localhost:1/x'],
])
def test_a_bad_operator_or_host_is_refused(extra, capsys):
    with pytest.raises(SystemExit) as error:
        cli.main(['--lockbox', 'unused', '--witnessless', *extra])
    assert error.value.code == 2
    assert 'e.input.format.wallet-arguments.f' in capsys.readouterr().err


ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_'


def _alias(aid):
    """Another spelling of the same key: the second character's top two bits are the pad bits
    CESR leaves, which a lenient decoder ignores. fiki 0.8.0 refuses such a spelling itself."""
    return aid[0] + ALPHABET[ALPHABET.index(aid[1]) ^ 0b100000] + aid[2:]


def test_the_wallet_refuses_an_alias_even_from_a_lenient_key_decoder(monkeypatch):
    """canonical_aid compares against to_aid itself, so a decoder that ignored pad bits, as fiki
    did before 0.8.0, still could not hand controller authority to a second spelling (@2j2nu8sd)."""
    from heti_wallet import app as app_module
    key = fiki.Key.generate()
    alias = _alias(key.aid)
    with pytest.raises(fiki.FikiError):
        fiki.verifying_key(alias)
    strict = fiki.verifying_key
    monkeypatch.setattr(app_module.fiki, 'verifying_key',
                        lambda aid: strict(key.aid if aid == alias else aid))
    assert app_module.canonical_aid(key.aid) == key.aid
    with pytest.raises(fiki.FikiError) as caught:
        app_module.canonical_aid(alias)
    assert 'canonical' in str(caught.value)


def _plus(aid):
    """The same key in standard base64, which is not a CESR AID."""
    return aid.replace('-', '+').replace('_', '/') if ('-' in aid or '_' in aid) else None


@pytest.mark.parametrize('spelling', [_alias, _plus])
def test_a_page_may_pair_only_under_its_one_canonical_spelling(client, spelling):
    page = fiki.Key.generate()
    while spelling(page.aid) is None:
        page = fiki.Key.generate()
    assert request(client, BASE + '/pair', 'POST', {'code': CODE, 'aid': spelling(page.aid)}).status_code == 401
    assert request(client, BASE + '/credentials', key=page).status_code == 401
    pair(client)


@pytest.mark.parametrize('spelling', [_alias, _plus])
def test_an_operator_must_be_named_in_its_canonical_spelling(spelling, capsys):
    key = fiki.Key.generate()
    while spelling(key.aid) is None:
        key = fiki.Key.generate()
    with pytest.raises(SystemExit) as error:
        cli.main(['--lockbox', 'unused', '--witnessless', '--operator', spelling(key.aid)])
    assert error.value.code == 2
    with pytest.raises(Exception):
        create_app(Holder(), port=PORT, pairing_code=CODE, operator=spelling(key.aid))


@pytest.mark.parametrize('host', ['a.localhost:80', 'b.localhost:08000', 'c.localhost:0080'])
def test_a_port_a_browser_would_rewrite_is_refused(host, capsys):
    with pytest.raises(SystemExit) as error:
        cli.main(['--lockbox', 'unused', '--witnessless', '--allow-host', host])
    assert error.value.code == 2
