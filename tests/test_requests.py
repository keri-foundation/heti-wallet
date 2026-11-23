"""Answering a verifier's signed request (@79df3rjz, @89dqyj0h, @85ywqfgf, @0kjzhg54)."""
import base64
import json
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace

import httpx
import pytest
from heti.anchored import produce

from heti_wallet import requests as presentation
from heti_wallet.errors import WalletError
from heti_wallet.holder import AGE_SCHEMA, GENUS, _sad
from tests.test_copies import _age_to
from tests.clerk import CORE_VALUES, ROLL, Clerk, admitted_core, request_text
from tests.fixtures import VALUES, wallet_fixture


@pytest.fixture
def reachable(monkeypatch):
    """Give witnessless facets an OOBI on the fixture's KEL server, as a witnessed holder has."""
    port = {}
    monkeypatch.setattr(produce.OwnFacet, 'oobis', property(
        lambda self: (f"http://127.0.0.1:{port['n']}/oobi/{self.aid}/controller",)
        if 'n' in port else ()))
    return port


async def _setup(f, reachable=None, **clerk):
    if reachable is not None:
        reachable['n'] = f.oobi_port
    clerk = await Clerk(f, **clerk).setup()
    f.wallet.verifiers = {clerk.facet.aid: 'Salt Lake County Clerk'}
    f.wallet.client = clerk.client()
    return clerk


def _code(caught):
    return caught.value.code


async def test_the_ballot_flow_discloses_the_roll_keeps_the_receipt_and_seals_the_exchange(
        tmp_path, reachable):
    async with wallet_fixture(tmp_path) as f:
        clerk = await _setup(f, reachable)
        schema, core = await admitted_core(f)
        text, request = clerk.mint(schema=schema)

        summary = await f.wallet.take_request(text)
        assert summary['verifier'] == {'aid': clerk.facet.aid, 'name': 'Salt Lake County Clerk'}
        assert summary['election'] == 'UT-2026-GEN' and 'packet' not in summary
        assert summary['level'] == 'voter-roll' and summary['credentials'] == [core]
        assert summary['disclose'] == ROLL

        preview = f.wallet.request_preview(summary['token'], core)
        # Sam's plain primary travels with the expanded Core, so the page names it (@ir7w5etd).
        assert preview['disclosed'] == {'primary': False,
                                        **{name: CORE_VALUES[name] for name in ROLL}}
        wire = base64.b64decode(preview['grant'])
        for name in ('middleName', 'nameSuffix', 'facialImageProof', 'legalPresenceStatus'):
            assert CORE_VALUES[name].encode() not in wire
        before = f.wallet.facet.key_state.sn

        result = await f.wallet.answer(summary['token'], preview['token'])
        exchange = presentation.grant_said(wire, GENUS)
        message, _ = clerk.answers[0]
        assert message == {'request': request['d'], 'nonce': request['nonce']}
        assert result['answer']['grant'] == exchange
        assert result['answer']['disclosed'] == {'primary': False,
                                                 **{name: CORE_VALUES[name] for name in ROLL}}
        receipt = result['receipt']
        assert (receipt['election'], receipt['packet'], receipt['issuer']) == (
            'UT-2026-GEN', 'PKT-1', clerk.facet.aid)
        assert receipt['said'] in [row['said'] for row in f.wallet.credentials()]
        assert result['seal'] == {'said': exchange, 'sn': before + 1}
        assert exchange.encode() in f.wallet.facet.kel()

        with pytest.raises(WalletError) as spent:
            f.wallet.request_preview(summary['token'], core)
        assert _code(spent) == presentation.REQUEST_MISSING


async def test_an_age_request_answers_without_a_receipt(tmp_path, reachable):
    async with wallet_fixture(tmp_path) as f:
        clerk = await _setup(f, reachable)
        await f.wallet.decide(f.wallet.receive(f.grants[1]), 'admit')
        text, _ = clerk.mint(schema=AGE_SCHEMA, disclose=['over21'], packet=None)
        summary = await f.wallet.take_request(text)
        assert summary['level'] == 'over-21' and 'election' not in summary
        preview = f.wallet.request_preview(summary['token'], summary['credentials'][0])
        assert preview['disclosed'] == {'over21': True}
        result = await f.wallet.answer(summary['token'], preview['token'])
        assert result['receipt'] is None and result['seal']['said'] == result['answer']['grant']


async def test_an_untrusted_verifier_is_refused_before_anything_is_fetched(tmp_path, monkeypatch):
    async with wallet_fixture(tmp_path) as f:
        clerk = await _setup(f)
        f.wallet.verifiers = {}
        fetched = []
        monkeypatch.setattr(f.box, 'add_other', lambda **kw: fetched.append(kw))
        text, _ = clerk.mint(schema=AGE_SCHEMA, disclose=['over21'], packet=None)
        with pytest.raises(WalletError) as caught:
            await f.wallet.take_request(text)
        assert _code(caught) == presentation.VERIFIER_UNTRUSTED and caught.value.status == 403
        assert fetched == []


async def test_an_expired_request_is_refused_before_anything_is_fetched(tmp_path, monkeypatch):
    async with wallet_fixture(tmp_path) as f:
        clerk = await _setup(f)
        fetched = []
        monkeypatch.setattr(f.box, 'add_other', lambda **kw: fetched.append(kw))
        text, _ = clerk.mint(schema=AGE_SCHEMA, disclose=['over21'], packet=None,
                             expires=datetime.now(timezone.utc) - timedelta(seconds=1))
        with pytest.raises(WalletError) as caught:
            await f.wallet.take_request(text)
        assert _code(caught) == presentation.REQUEST_EXPIRED and fetched == []


async def test_a_tampered_request_fails_its_said(tmp_path):
    async with wallet_fixture(tmp_path) as f:
        clerk = await _setup(f)
        text, _ = clerk.mint(schema=AGE_SCHEMA, disclose=['over21'],
                             tamper=lambda request: request.update(election='UT-OTHER'))
        with pytest.raises(WalletError) as caught:
            await f.wallet.take_request(text)
        assert _code(caught) == presentation.REQUEST_SAID


async def test_a_request_signed_by_anyone_but_the_named_verifier_is_refused(tmp_path):
    async with wallet_fixture(tmp_path) as f:
        clerk = await _setup(f)
        forger = await f.verifier_box.mint(witnesses=(), toad=0)
        text, _ = clerk.mint(schema=AGE_SCHEMA, disclose=['over21'], packet=None,
                             signer=forger)
        with pytest.raises(WalletError) as caught:
            await f.wallet.take_request(text)
        assert _code(caught) == presentation.REQUEST_SIGNATURE


async def test_the_request_oobi_is_never_fetched(tmp_path, monkeypatch):
    """Codex on #2: a forged request naming a trusted AID must not make the wallet fetch."""
    async with wallet_fixture(tmp_path) as f:
        clerk = await _setup(f)
        fetched = []
        monkeypatch.setattr(f.box, 'add_other', lambda **kw: fetched.append(kw))
        text, _ = clerk.mint(schema=AGE_SCHEMA, disclose=['over21'], packet=None,
                             signer=await f.verifier_box.mint(witnesses=(), toad=0))
        with pytest.raises(WalletError) as caught:
            await f.wallet.take_request(text)
        assert _code(caught) == presentation.REQUEST_SIGNATURE and fetched == []


async def test_a_trusted_verifier_with_no_key_state_here_is_refused(tmp_path):
    async with wallet_fixture(tmp_path) as f:
        clerk = await _setup(f)
        stranger = await f.verifier_box.mint(witnesses=(), toad=0)
        f.wallet.verifiers[stranger.aid] = 'Unresolved'
        text, request = clerk.mint(schema=AGE_SCHEMA, disclose=['over21'], packet=None,
                                   signer=stranger, tamper=None)
        payload = json.loads(text)
        payload['req']['verifier'] = stranger.aid
        from keri.core.coring import Saider
        from keri.kering import Kinds
        payload['req']['d'] = ''
        _, payload['req'] = Saider.saidify(sad=payload['req'], label='d', kind=Kinds.json)
        payload['sig'] = stranger.sign(data=payload['req']['d'].encode()).decode()
        with pytest.raises(WalletError) as caught:
            await f.wallet.take_request(json.dumps(payload))
        assert _code(caught) == presentation.VERIFIER_UNKNOWN


@pytest.mark.parametrize('disclose,code', [
    (['birthDate'], presentation.REQUEST_LEVEL),
    (['givenName', 'familyName'], presentation.REQUEST_LEVEL)])
async def test_only_an_allowlisted_level_can_be_asked_for(tmp_path, disclose, code):
    async with wallet_fixture(tmp_path) as f:
        clerk = await _setup(f)
        schema, _ = await admitted_core(f)
        text, _ = clerk.mint(schema=schema, disclose=disclose)
        with pytest.raises(WalletError) as caught:
            await f.wallet.take_request(text)
        assert _code(caught) == code


async def test_the_photo_level_is_still_refused_for_core(tmp_path):
    async with wallet_fixture(tmp_path) as f:
        clerk = await _setup(f)
        schema, core = await admitted_core(f)
        text, _ = clerk.mint(schema=schema, disclose=['facialImageProof'])
        summary = await f.wallet.take_request(text)
        with pytest.raises(WalletError) as caught:
            f.wallet.request_preview(summary['token'], core)
        assert _code(caught) == 'e.state.unsupported.core-photo-disclosure.f'


async def test_a_request_for_a_credential_the_wallet_lacks_is_refused(tmp_path):
    async with wallet_fixture(tmp_path) as f:
        clerk = await _setup(f)
        text, _ = clerk.mint(schema=AGE_SCHEMA, disclose=['over21'], packet=None)
        with pytest.raises(WalletError) as caught:
            await f.wallet.take_request(text)
        assert _code(caught) == presentation.CREDENTIAL_NONE


async def test_a_witnessless_holder_cannot_deliver(tmp_path):
    async with wallet_fixture(tmp_path) as f:
        clerk = await _setup(f)
        await f.wallet.decide(f.wallet.receive(f.grants[1]), 'admit')
        text, _ = clerk.mint(schema=AGE_SCHEMA, disclose=['over21'], packet=None)
        summary = await f.wallet.take_request(text)
        preview = f.wallet.request_preview(summary['token'], summary['credentials'][0])
        with pytest.raises(WalletError) as caught:
            await f.wallet.answer(summary['token'], preview['token'])
        assert _code(caught) == presentation.HOLDER_OOBI


async def test_an_answer_needs_a_preview_of_that_request(tmp_path, reachable):
    async with wallet_fixture(tmp_path) as f:
        clerk = await _setup(f, reachable)
        await f.wallet.decide(f.wallet.receive(f.grants[1]), 'admit')
        text, _ = clerk.mint(schema=AGE_SCHEMA, disclose=['over21'], packet=None)
        summary = await f.wallet.take_request(text)
        said = summary['credentials'][0]
        plain = f.wallet.preview(said, 'over-21', clerk.facet.aid)
        for token in ('missing', plain['token']):
            with pytest.raises(WalletError) as caught:
                await f.wallet.answer(summary['token'], token)
            assert _code(caught) == presentation.PREVIEW_MISMATCH


def _answering(status=200, body=None, raw=None, error=None):
    async def handle(request):
        if error is not None:
            raise error
        if raw is not None:
            return httpx.Response(status, content=raw)
        return httpx.Response(status, json=body)
    return httpx.AsyncClient(transport=httpx.MockTransport(handle))


@pytest.mark.parametrize('client,code,status', [
    (lambda: _answering(error=httpx.ConnectError('down')), presentation.UNREACHABLE, 503),
    (lambda: _answering(raw=b'x' * (presentation.MAX_ANSWER + 1)), presentation.ANSWER_FORMAT, 502),
    (lambda: _answering(raw=b'not json'), presentation.ANSWER_FORMAT, 502),
    (lambda: _answering(status=409, body={'code': 'e.state.conflict.presentation.answered.f'}),
     presentation.REFUSED, 409),
    (lambda: _answering(status=500, raw=b'<html>'), presentation.REFUSED, 409),
    (lambda: _answering(body={'request': 'other', 'grant': 'other'}),
     presentation.ANSWER_FORMAT, 502)])
async def test_delivery_failures_are_named_and_the_request_survives(tmp_path, reachable, client,
                                                                    code, status):
    async with wallet_fixture(tmp_path) as f:
        clerk = await _setup(f, reachable)
        await f.wallet.decide(f.wallet.receive(f.grants[1]), 'admit')
        text, _ = clerk.mint(schema=AGE_SCHEMA, disclose=['over21'], packet=None)
        summary = await f.wallet.take_request(text)
        preview = f.wallet.request_preview(summary['token'], summary['credentials'][0])
        f.wallet.client = client()
        with pytest.raises(WalletError) as caught:
            await f.wallet.answer(summary['token'], preview['token'])
        assert (_code(caught), caught.value.status) == (code, status)
        if code == presentation.REFUSED and 'answered' in caught.value.message:
            assert 'e.state.conflict.presentation.answered.f' in caught.value.message
        # The request survives, but the copy is spent: the grant may have reached the verifier
        # (@43nxfelu), so another preview of it is refused rather than re-sent.
        with pytest.raises(WalletError) as spent:
            f.wallet.request_preview(summary['token'], summary['credentials'][0])
        assert _code(spent) == 'e.state.missing.unused-copy.f'


async def test_delivery_through_a_real_client_reaches_the_url(tmp_path, reachable, monkeypatch):
    async with wallet_fixture(tmp_path) as f:
        clerk = await _setup(f, reachable)
        await f.wallet.decide(f.wallet.receive(f.grants[1]), 'admit')
        text, _ = clerk.mint(schema=AGE_SCHEMA, disclose=['over21'], packet=None)
        summary = await f.wallet.take_request(text)
        preview = f.wallet.request_preview(summary['token'], summary['credentials'][0])
        made = []
        original = httpx.AsyncClient

        def factory(**kwargs):
            made.append(kwargs)
            return original(transport=httpx.MockTransport(clerk.handle), **kwargs)
        # Only the wallet's own module sees the factory; heti's KEL fetches keep real httpx.
        monkeypatch.setattr(presentation, 'httpx', SimpleNamespace(
            AsyncClient=factory, HTTPError=httpx.HTTPError))
        f.wallet.client = None
        result = await f.wallet.answer(summary['token'], preview['token'])
        assert result['answer']['grant'] and made == [
            {'timeout': presentation.DELIVERY_TIMEOUT, 'follow_redirects': False}]


@pytest.mark.parametrize('change', [
    lambda a: a.update(election='UT-OTHER'), lambda a: a.update(request='E' + 'B' * 43),
    lambda a: a.update(exchange='E' + 'A' * 43)])
async def test_a_receipt_for_another_packet_or_grant_is_forgotten_and_refused(tmp_path, reachable,
                                                                              change):
    async with wallet_fixture(tmp_path) as f:
        clerk = await _setup(f, reachable, misreceipt=change)
        schema, core = await admitted_core(f)
        text, _ = clerk.mint(schema=schema)
        summary = await f.wallet.take_request(text)
        preview = f.wallet.request_preview(summary['token'], core)
        with pytest.raises(WalletError) as caught:
            await f.wallet.answer(summary['token'], preview['token'])
        assert _code(caught) == presentation.RECEIPT_MISMATCH
        held = {row['schema'] for row in f.wallet.credentials()}
        assert presentation.RECEIPT_SCHEMA not in held


async def test_a_ballot_answer_without_a_receipt_is_refused(tmp_path, reachable):
    async with wallet_fixture(tmp_path) as f:
        clerk = await _setup(f, reachable)
        schema, core = await admitted_core(f)
        text, request = clerk.mint(schema=schema)
        clerk.packets = {}
        summary = await f.wallet.take_request(text)
        preview = f.wallet.request_preview(summary['token'], core)
        with pytest.raises(WalletError) as caught:
            await f.wallet.answer(summary['token'], preview['token'])
        assert _code(caught) == presentation.RECEIPT_MISMATCH


async def test_a_receipt_short_of_its_signatures_is_refused(tmp_path, reachable, monkeypatch):
    async with wallet_fixture(tmp_path) as f:
        clerk = await _setup(f, reachable)
        schema, core = await admitted_core(f)
        text, _ = clerk.mint(schema=schema)
        summary = await f.wallet.take_request(text)
        preview = f.wallet.request_preview(summary['token'], core)
        original = produce.OwnFacet.admit

        async def short(self, **kwargs):
            if self.aid == f.wallet.facet.aid:
                return produce.HeldGrant(said='E', signed=())
            return await original(self, **kwargs)
        monkeypatch.setattr(produce.OwnFacet, 'admit', short)
        with pytest.raises(WalletError) as caught:
            await f.wallet.answer(summary['token'], preview['token'])
        assert _code(caught) == presentation.RECEIPT_MISMATCH


@pytest.mark.parametrize('payload', [
    '', 'x' * 5000, 'not json', '[]', '{"req":{}}', '{"req":[],"sig":"s"}',
    '{"req":{},"sig":""}', '{"request":{},"signature":"s"}',
])
def test_malformed_payloads_are_refused_by_shape(payload):
    with pytest.raises(WalletError) as caught:
        presentation.parse(payload)
    assert _code(caught) == presentation.REQUEST_FORMAT


def _good():
    return {'d': 'E' + 'A' * 43, 'type': presentation.REQUEST_TYPE, 'verifier': 'E' + 'B' * 43,
            'url': 'http://clerk/p', 'schema': 'E' + 'C' * 43,
            'ask': ['givenName'], 'nonce': '0123456789abcdef', 'expires': '2030-01-01T00:00:00Z'}


@pytest.mark.parametrize('change', [
    lambda r: r.update(type='other'), lambda r: r.update(verifier='nope'),
    lambda r: r.update(schema='x'), lambda r: r.update(ask=[]),
    lambda r: r.update(ask=['a', 'a']), lambda r: r.update(ask=['bad label']),
    lambda r: r.update(ask='givenName'), lambda r: r.update(url='ftp://x/y'),
    lambda r: r.update(oobi='http://w/oobi/x'), lambda r: r.update(nonce=7),
    lambda r: r.update(nonce=''), lambda r: r.update(election='bad election'),
    lambda r: r.update(nonce='0' * 15), lambda r: r.update(nonce='0' * 17),
    lambda r: r.update(nonce='0123456789ABCDEF'), lambda r: r.update(nonce='z' * 16),
    lambda r: r.update(election='E', packet='P'), lambda r: r.pop('nonce'),
    lambda r: r.update(extra='x'), lambda r: r.update(d='x'),
    lambda r: r.update(ask=[{}]), lambda r: r.update(ask=[['a']])])
def test_malformed_requests_are_refused_by_shape(change):
    request = _good()
    change(request)
    with pytest.raises(WalletError) as caught:
        presentation.parse(json.dumps({'req': request, 'sig': 'sig'}))
    assert _code(caught) == presentation.REQUEST_FORMAT


def test_a_said_that_cannot_be_recomputed_or_does_not_match_is_refused(monkeypatch):
    request = _good()
    with pytest.raises(WalletError) as caught:
        presentation.parse(json.dumps({'req': request, 'sig': 'sig'}))
    assert _code(caught) == presentation.REQUEST_SAID

    def broken(**kwargs):
        raise ValueError('no')
    monkeypatch.setattr(presentation.Saider, 'saidify', broken)
    with pytest.raises(WalletError) as caught:
        presentation.parse(json.dumps({'req': request, 'sig': 'sig'}))
    assert _code(caught) == presentation.REQUEST_SAID


def test_an_expiry_that_is_not_utc_rfc_3339_is_refused():
    with pytest.raises(WalletError) as caught:
        presentation.expires_at({'expires': '2030-01-01'})
    assert _code(caught) == presentation.REQUEST_FORMAT


def test_pending_requests_are_bounded_and_expire():
    clock = [0.0]
    pending = presentation.Pending(clock=lambda: clock[0])
    for n in range(presentation.PENDING_LIMIT):
        pending.add(str(n), n)
    with pytest.raises(WalletError) as caught:
        pending.add('over', 0)
    assert _code(caught) == presentation.REQUESTS_FULL
    clock[0] = presentation.PENDING_SECONDS + 1
    pending.add('fresh', 1)
    assert pending.pop('fresh') == 1
    with pytest.raises(WalletError):
        pending.get('0')


def test_disclosed_reads_only_expanded_values():
    assert presentation.disclosed({'a': {'d': 'x', 'givenName': {'d': 'y', 'u': 'z', 'value': 'G'},
                                         'birthDate': 'Ewithheld'}}) == {'givenName': 'G'}
    assert presentation.disclosed({'A': ['E', {'i': 'h'}, {'d': 'x', 'u': 'y', 'over21': True},
                                         'Ewithheld']}) == {'over21': True}
    assert presentation.disclosed({'a': 'Ecompact'}) == {}


async def test_a_request_that_expires_while_pending_is_not_delivered(tmp_path, reachable):
    """Codex on #2: expiry is checked again at preview and at answer."""
    async with wallet_fixture(tmp_path) as f:
        clerk = await _setup(f, reachable)
        await f.wallet.decide(f.wallet.receive(f.grants[1]), 'admit')
        text, _ = clerk.mint(schema=AGE_SCHEMA, disclose=['over21'], packet=None)
        summary = await f.wallet.take_request(text)
        preview = f.wallet.request_preview(summary['token'], summary['credentials'][0])
        f.wallet.clock = lambda: presentation.expires_at(
            json.loads(text)['req']) + 1
        with pytest.raises(WalletError) as caught:
            await f.wallet.answer(summary['token'], preview['token'])
        assert _code(caught) == presentation.REQUEST_EXPIRED
        with pytest.raises(WalletError) as caught:
            f.wallet.request_preview(summary['token'], summary['credentials'][0])
        assert _code(caught) == presentation.REQUEST_EXPIRED
        assert clerk.answers == []


async def test_the_core_far_credential_is_shown_as_conveyed(tmp_path):
    """Codex on #2: the page promises to show everything approval sends."""
    async with wallet_fixture(tmp_path) as f:
        clerk = await _setup(f)
        schema, core = await admitted_core(f)
        text, _ = clerk.mint(schema=schema)
        summary = await f.wallet.take_request(text)
        preview = f.wallet.request_preview(summary['token'], core)
        assert preview['conveyed'] == {'agency': 'Utah Department of Government Operations'}


async def test_a_seal_the_first_anchor_did_not_write_is_retried_then_refused(tmp_path, reachable,
                                                                            monkeypatch):
    """Codex on #2: heti's anchor may only settle an earlier event; the seal must be read back."""
    async with wallet_fixture(tmp_path) as f:
        clerk = await _setup(f, reachable)
        await f.wallet.decide(f.wallet.receive(f.grants[1]), 'admit')
        calls = []
        original = produce.OwnFacet.anchor

        async def settles_first(self, **kwargs):
            calls.append(kwargs)
            if len(calls) == 1:
                return self.key_state
            return await original(self, **kwargs)
        monkeypatch.setattr(produce.OwnFacet, 'anchor', settles_first)
        text, _ = clerk.mint(schema=AGE_SCHEMA, disclose=['over21'], packet=None)
        summary = await f.wallet.take_request(text)
        preview = f.wallet.request_preview(summary['token'], summary['credentials'][0])
        result = await f.wallet.answer(summary['token'], preview['token'])
        assert len(calls) == 2 and result['seal']['said'].encode() in f.wallet.facet.kel()

        # The first answer spent the primary copy (@43nxfelu); a fresh copy answers this one.
        monkeypatch.setattr(produce.OwnFacet, 'anchor', original)
        copy, = await f.wallet.copies(1)
        f.kels[copy['aid']] = f.box.facet(aid=copy['aid'])
        await f.verifier_box.add_other(
            oobi=f"http://127.0.0.1:{f.oobi_port}/oobi/{copy['aid']}/controller")
        grant, _ = await _age_to(f, copy['aid'])
        await f.wallet.decide(f.wallet.receive(grant), 'admit')

        async def never(self, **kwargs):
            return self.key_state
        monkeypatch.setattr(produce.OwnFacet, 'anchor', never)
        text, _ = clerk.mint(schema=AGE_SCHEMA, disclose=['over21'], packet=None,
                             nonce='e' * 16)
        summary = await f.wallet.take_request(text)
        preview = f.wallet.request_preview(summary['token'], summary['credentials'][0])
        with pytest.raises(WalletError) as caught:
            await f.wallet.answer(summary['token'], preview['token'])
        assert _code(caught) == presentation.SEAL_PENDING and caught.value.status == 503


def test_conveyed_reads_expanded_far_claims_and_skips_compact_ones():
    sads = {b'one': {'a': {'d': 'x', 'i': 'E', 'agency': 'Utah', 'rd': 'Er'}},
            b'two': {'a': 'Ecompact'}}
    assert presentation.conveyed([(b'one', None), (b'two', b'tel')], sads.__getitem__) == {
        'agency': 'Utah'}
    assert presentation.conveyed(None, sads.__getitem__) == {}


async def test_a_configured_oobi_resolves_a_verifier_the_lockbox_has_not_met(tmp_path):
    """Codex on #2: --trust-verifier AID=name=OOBI is the production path to key state."""
    async with wallet_fixture(tmp_path) as f:
        clerk = await _setup(f, preload=False)
        await f.wallet.decide(f.wallet.receive(f.grants[1]), 'admit')
        text, _ = clerk.mint(schema=AGE_SCHEMA, disclose=['over21'], packet=None)
        with pytest.raises(WalletError) as unknown:
            await f.wallet.take_request(text)
        assert _code(unknown) == presentation.VERIFIER_UNKNOWN
        someone = await f.verifier_box.mint(witnesses=(), toad=0)
        f.kels[someone.aid] = someone
        f.wallet.verifier_oobis = {
            clerk.facet.aid: f'http://127.0.0.1:{f.oobi_port}/oobi/{someone.aid}/controller'}
        with pytest.raises(WalletError) as other:
            await f.wallet.take_request(text)
        assert _code(other) == presentation.VERIFIER_UNKNOWN
        f.wallet.verifier_oobis = {clerk.facet.aid: clerk.oobi}
        assert (await f.wallet.take_request(text))['level'] == 'over-21'


async def test_a_configured_oobi_is_used_even_when_the_verifier_is_already_known(tmp_path,
                                                                                monkeypatch):
    """Codex on #2: the operator's OOBI, not whatever source was stored earlier."""
    async with wallet_fixture(tmp_path) as f:
        clerk = await _setup(f)
        await f.wallet.decide(f.wallet.receive(f.grants[1]), 'admit')
        used = []
        original = f.box.add_other

        async def watched(**kwargs):
            used.append(kwargs['oobi'])
            return await original(**kwargs)
        monkeypatch.setattr(f.box, 'add_other', watched)
        f.wallet.verifier_oobis = {clerk.facet.aid: clerk.oobi}
        text, _ = clerk.mint(schema=AGE_SCHEMA, disclose=['over21'], packet=None)
        await f.wallet.take_request(text)
        assert used == [clerk.oobi]
