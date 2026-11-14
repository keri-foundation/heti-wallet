"""CLI owns exactly one real lockbox for the server lifetime."""
from unittest.mock import Mock

import pytest
from heti_wallet import cli

PASSCODE = "wallet-cli-test-passcode-long"

@pytest.mark.parametrize("create", [True, False])
def test_real_lockbox_lifetime(tmp_path, monkeypatch, capsys, create):
    path = tmp_path / "wallet"
    if not create:
        cli.Lockbox.create(path=path, passcode=PASSCODE).close()
    monkeypatch.setenv("HETI_WALLET_PASSCODE", PASSCODE)
    seen = []
    monkeypatch.setattr(cli, "Holder", lambda box, **kw: seen.append(box) or box)
    monkeypatch.setattr(cli, "create_app", lambda holder, **kw: (holder, kw))
    def run(app, **kw):
        assert not app[0].closed
        assert kw == dict(host="127.0.0.1", port=7433, access_log=False, log_level="critical")
        assert len(app[1]["pairing_code"]) >= 43
    monkeypatch.setattr(cli.uvicorn, "run", run)
    args = ["--lockbox", str(path), "--witnessless"] + (["--create"] if create else [])
    assert cli.main(args) == 0
    assert seen[0].closed
    output = capsys.readouterr().out
    assert "Pairing code:" in output and PASSCODE not in output


def test_prompt_branding_port(tmp_path, monkeypatch):
    monkeypatch.delenv("HETI_WALLET_PASSCODE", raising=False)
    monkeypatch.setattr(cli.getpass, "getpass", lambda _: PASSCODE)
    brand = tmp_path / "brand.json"
    brand.write_text('{"name":"Demo"}')
    app = Mock()
    monkeypatch.setattr(cli, "Holder", Mock())
    monkeypatch.setattr(cli, "create_app", app)
    monkeypatch.setattr(cli.uvicorn, "run", Mock())
    assert cli.main(["--lockbox", str(tmp_path / "wallet"), "--create", "--witnessless", "--port", "8433", "--branding", str(brand)]) == 0
    assert app.call_args.kwargs["branding"] == {"name": "Demo"}
    assert app.call_args.kwargs["port"] == 8433

@pytest.mark.parametrize("args", [[], ["--lockbox", "x"], ["--lockbox", "x", "--witnessless", "--port", "0"], ["--lockbox", "x", "--witnessless", "--port", "65536"], ["--bad", "private-sentinel"]])
def test_argument_refusals(args, capsys):
    with pytest.raises(SystemExit) as exc:
        cli.main(args)
    assert exc.value.code == 2
    err = capsys.readouterr().err
    assert "e." in err and "private-sentinel" not in err

@pytest.mark.parametrize("payload", [b"x" * 4097, b"[]", b"{", b"\xff"])
def test_bad_branding(tmp_path, monkeypatch, capsys, payload):
    path = tmp_path / "brand"
    path.write_bytes(payload)
    monkeypatch.setenv("HETI_WALLET_PASSCODE", PASSCODE)
    assert cli.main(["--lockbox", str(tmp_path / "wallet"), "--witnessless", "--branding", str(path)]) == 1
    assert "e." in capsys.readouterr().err


def test_failure_redacted(tmp_path, monkeypatch, capsys):
    monkeypatch.setenv("HETI_WALLET_PASSCODE", PASSCODE)
    monkeypatch.setattr(cli.Lockbox, "open", Mock(side_effect=RuntimeError("private-sentinel")))
    assert cli.main(["--lockbox", str(tmp_path / "wallet"), "--witnessless"]) == 1
    output = capsys.readouterr()
    assert "private-sentinel" not in output.err
    assert "retry" in output.err.lower()

@pytest.mark.parametrize("retryable", [False, True])
def test_named_errors_preserve_disposition(tmp_path, monkeypatch, capsys, retryable):
    from bakobo.errors import ErrorCode
    code = "e.state.pending.cli-test.r" if retryable else "e.input.format.cli-test.f"
    error = ErrorCode(code, "Private sentinel.")()
    monkeypatch.setenv("HETI_WALLET_PASSCODE", PASSCODE)
    monkeypatch.setattr(cli.Lockbox, "open", Mock(side_effect=error))
    assert cli.main(["--lockbox", str(tmp_path), "--witnessless"]) == 1
    out = capsys.readouterr().err
    assert code in out and "Private sentinel" not in out
    assert ("may help" in out) == retryable


def test_wallet_error_and_server_failure_close(tmp_path, monkeypatch, capsys):
    from heti_wallet.errors import WalletError
    seen = []
    monkeypatch.setenv("HETI_WALLET_PASSCODE", PASSCODE)
    monkeypatch.setattr(cli, "Holder", lambda box, **kw: seen.append(box) or box)
    monkeypatch.setattr(cli, "create_app", Mock(side_effect=WalletError("e.input.format.brand.f", "Private sentinel")))
    assert cli.main(["--lockbox", str(tmp_path / "wallet"), "--create", "--witnessless"]) == 1
    assert seen[0].closed
    out = capsys.readouterr().err
    assert "e.input.format.brand.f" in out and "Private sentinel" not in out


def test_branding_file_unreadable(tmp_path, capsys):
    assert cli.main(["--lockbox", str(tmp_path / "wallet"), "--witnessless", "--branding", str(tmp_path / "missing")]) == 1
    assert "e.input.format.wallet-branding-file.f" in capsys.readouterr().err


def test_server_failure_closes_lockbox(tmp_path, monkeypatch, capsys):
    seen = []
    monkeypatch.setenv("HETI_WALLET_PASSCODE", PASSCODE)
    monkeypatch.setattr(cli, "Holder", lambda box, **kw: seen.append(box) or box)
    monkeypatch.setattr(cli, "create_app", Mock())
    monkeypatch.setattr(cli.uvicorn, "run", Mock(side_effect=RuntimeError("private-sentinel")))
    assert cli.main(["--lockbox", str(tmp_path / "wallet"), "--create", "--witnessless"]) == 1
    assert seen[0].closed
    assert "private-sentinel" not in capsys.readouterr().err


@pytest.mark.parametrize("args", [
    ["--lockbox", "x", "--witness", "http://127.0.0.1:1234/oobi/Btest/controller"],
    ["--lockbox", "x", "--witness", "http://127.0.0.1:1234/oobi/Btest/controller", "--toad", "0"],
    ["--lockbox", "x", "--witnessless", "--toad", "1"],
    ["--lockbox", "x", "--witnessless", "--witness", "http://127.0.0.1:1234/oobi/Btest/controller"],
])
def test_witness_posture_requires_explicit_consistent_threshold(args, capsys):
    with pytest.raises(SystemExit) as exc:
        cli.main(args)
    assert exc.value.code == 2
    assert 'e.input.format.wallet-arguments.f' in capsys.readouterr().err


def test_witness_mode_wires_oobis_and_threshold(tmp_path, monkeypatch):
    witness_oobi = 'http://127.0.0.1:1234/oobi/Btest/controller'
    monkeypatch.setenv('HETI_WALLET_PASSCODE', PASSCODE)
    constructed = []
    def make_holder(box, *, witness_oobis, toad, verifiers, verifier_oobis):
        constructed.append((witness_oobis, toad))
        assert verifiers == {} and verifier_oobis == {}
        return box
    monkeypatch.setattr(cli, 'Holder', make_holder)
    monkeypatch.setattr(cli, 'create_app', Mock())
    monkeypatch.setattr(cli.uvicorn, 'run', Mock())
    assert cli.main(['--lockbox', str(tmp_path / 'wallet'), '--create', '--witness', witness_oobi, '--toad', '1']) == 0
    assert constructed == [((witness_oobi,), 1)]


@pytest.mark.parametrize('oobi', [
    'http://host/' + 'x' * 2049,
    'ftp://host/oobi/Btest/controller',
    'http:///oobi/Btest/controller',
    'http://user:secret@host/oobi/Btest/controller',
    'http://host/oobi/Btest/controller?secret=x',
    'http://host/oobi/Btest/controller#secret',
    'http://host/elsewhere',
    'http://[invalid/oobi/Btest/controller',
    'http://host/oobi/Btest/controller/extra',
    'http://host/oobi/Btest/controller\n',
])
def test_bad_witness_oobi_is_refused_before_opening_lockbox(oobi, capsys):
    with pytest.raises(SystemExit) as error:
        cli.main(['--lockbox', 'unused', '--witness', oobi, '--toad', '1'])
    assert error.value.code == 2
    assert 'secret' not in capsys.readouterr().err


VERIFIER = 'E' + 'C' * 43


def test_trusted_verifiers_reach_the_holder(tmp_path, monkeypatch):
    monkeypatch.setenv('HETI_WALLET_PASSCODE', PASSCODE)
    made = []
    monkeypatch.setattr(cli, 'Holder', lambda box, **kw: made.append(kw) or box)
    monkeypatch.setattr(cli, 'create_app', Mock())
    monkeypatch.setattr(cli.uvicorn, 'run', Mock())
    assert cli.main(['--lockbox', str(tmp_path / 'wallet'), '--create', '--witnessless',
                     '--trust-verifier', f'{VERIFIER}=Salt Lake County Clerk']) == 0
    assert made == [{'verifiers': {VERIFIER: 'Salt Lake County Clerk'}, 'verifier_oobis': {}}]


def test_a_trusted_verifier_may_carry_its_oobi(tmp_path, monkeypatch):
    monkeypatch.setenv('HETI_WALLET_PASSCODE', PASSCODE)
    made = []
    monkeypatch.setattr(cli, 'Holder', lambda box, **kw: made.append(kw) or box)
    monkeypatch.setattr(cli, 'create_app', Mock())
    monkeypatch.setattr(cli.uvicorn, 'run', Mock())
    oobi = f'http://127.0.0.1:5642/oobi/{VERIFIER}/witness/BW'
    assert cli.main(['--lockbox', str(tmp_path / 'wallet'), '--create', '--witnessless',
                     '--trust-verifier', f'{VERIFIER}=Clerk={oobi}']) == 0
    assert made[0]['verifier_oobis'] == {VERIFIER: oobi}


@pytest.mark.parametrize('spec', [
    'no-equals', f'{VERIFIER}=', 'Ebad=Name', f'{VERIFIER}=' + 'x' * 81, f'{VERIFIER}=bad\nname',
    f'{VERIFIER}=Clerk=ftp://x/oobi/{VERIFIER}', f'{VERIFIER}=Clerk=http://x/oobi/Eother/controller',
    f'{VERIFIER}=Clerk=http://[x/oobi/{VERIFIER}', f'{VERIFIER}=Clerk=http://x/oobi/{VERIFIER}?q=1',
    f'{VERIFIER}=Clerk=http://u:p@x/oobi/{VERIFIER}', f'{VERIFIER}=Clerk=http://x/oobi/{VERIFIER} ',
    f'{VERIFIER}=Clerk=http://x/prefix/oobi/{VERIFIER}/controller',
    f'{VERIFIER}=Clerk=http://x/oobi/{VERIFIER}/../../admin', f'{VERIFIER}=Clerk=http://x/oobi/{VERIFIER}/./w',
    f'{VERIFIER}=Clerk=http://x/oobi/{VERIFIER}/%2e%2e/%2e%2e/admin',
])
def test_a_malformed_trusted_verifier_is_refused(spec, capsys):
    with pytest.raises(SystemExit) as error:
        cli.main(['--lockbox', 'unused', '--witnessless', '--trust-verifier', spec])
    assert error.value.code == 2
    assert 'e.input.format.wallet-arguments.f' in capsys.readouterr().err


def test_a_verifier_trusted_twice_is_refused(capsys):
    with pytest.raises(SystemExit):
        cli.main(['--lockbox', 'unused', '--witnessless', '--trust-verifier', f'{VERIFIER}=A',
                  '--trust-verifier', f'{VERIFIER}=B'])


def test_issuer_names_reach_the_page_configuration(tmp_path, monkeypatch):
    monkeypatch.setenv('HETI_WALLET_PASSCODE', PASSCODE)
    monkeypatch.setattr(cli, 'Holder', lambda box, **kw: box)
    app = Mock()
    monkeypatch.setattr(cli, 'create_app', app)
    monkeypatch.setattr(cli.uvicorn, 'run', Mock())
    other = 'B' + 'D' * 43
    assert cli.main(['--lockbox', str(tmp_path / 'wallet'), '--create', '--witnessless',
                     '--issuer-name', f'{VERIFIER}=State of Utah (demo)',
                     '--issuer-name', f'{other}=Utah County Elections']) == 0
    assert app.call_args.kwargs['issuer_names'] == {VERIFIER: 'State of Utah (demo)',
                                                   other: 'Utah County Elections'}


@pytest.mark.parametrize('names', [
    ['no-equals'], [f'{VERIFIER}='], ['Ebad=Name'], [f'{VERIFIER}=' + 'x' * 81],
    [f'{VERIFIER}=bad\x7fname'], [f'{VERIFIER}=A', f'{VERIFIER}=B'],
])
def test_a_malformed_issuer_name_is_refused(names, capsys):
    argv = ['--lockbox', 'unused', '--witnessless']
    for spec in names:
        argv += ['--issuer-name', spec]
    with pytest.raises(SystemExit) as error:
        cli.main(argv)
    assert error.value.code == 2
    assert 'e.input.format.wallet-arguments.f' in capsys.readouterr().err
