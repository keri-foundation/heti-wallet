"""Each answer from a holder copy never presented before (@43nxfelu)."""
import pytest
from heti.anchored import produce

from heti_wallet import requests as presentation
from heti_wallet.errors import WalletError
from heti_wallet.holder import AGE_SCHEMA, Holder
from tests.clerk import Clerk
from tests.fixtures import (AGE_OPERATORS, CORE_SCHEMA_SAID, age_aggregate, age_schema,
                            wallet_fixture)


@pytest.fixture
def reachable(monkeypatch):
    port = {}
    monkeypatch.setattr(produce.OwnFacet, 'oobis', property(
        lambda self: (f"http://127.0.0.1:{port['n']}/oobi/{self.aid}/controller",)
        if 'n' in port else ()))
    return port


async def _age_to(f, aid):
    """An Age issued to holder ``aid``, as the fixture issues one to the primary holder."""
    age = await f.registry.issue(schema=f.box.learn_schema(raw=age_schema()),
        aggregate=age_aggregate(), issuee=aid,
        edge={'coreIdentity': {'n': f.unverified_core_said, 's': CORE_SCHEMA_SAID,
                               'o': AGE_OPERATORS}},
        rules={'l': 'The age assertion follows SEDI governance rules.'}, compact_rules=True)
    return f.issuer.grant(issuance=age, recipient=aid), age.said


async def _spend(f, aid):
    """What an answer leaves in a copy's KEL: one digest seal beyond its registries."""
    from keri.core import Diger
    await f.box.facet(aid=aid).anchor(seals=({'d': Diger(ser=aid.encode()).qb64},))


async def _setup(f, port):
    port['n'] = f.oobi_port
    clerk = await Clerk(f).setup()
    f.wallet.verifiers = {clerk.facet.aid: 'Clerk'}
    f.wallet.client = clerk.client()
    return clerk


async def test_copies_are_new_holder_aids_with_registries_and_admit_to_themselves(tmp_path):
    async with wallet_fixture(tmp_path) as f:
        made = await f.wallet.copies(2)
        aids = [copy['aid'] for copy in made]
        assert len(set(aids)) == 2 and f.wallet.facet.aid not in aids
        assert all(copy['registry'] and copy['oobis'] == [] for copy in made)
        for aid in aids:
            f.kels[aid] = f.box.facet(aid=aid)
            grant, said = await _age_to(f, aid)
            await f.wallet.decide(f.wallet.receive(grant), 'admit')
        held = {row['said']: row for row in f.wallet.credentials()}
        assert {row['holder'] for row in held.values()} == set(aids)
        assert all(row['used'] is False for row in held.values())
        again = await f.wallet.copies(1)
        assert again[0]['aid'] not in aids


@pytest.mark.parametrize('count', [0, 17, True, '1'])
async def test_a_copy_count_out_of_range_is_refused(tmp_path, count):
    async with wallet_fixture(tmp_path) as f:
        with pytest.raises(WalletError) as caught:
            await f.wallet.copies(count)
        assert caught.value.code == 'e.input.range.copy-count.f'


async def test_copies_need_the_primary_identity_first(tmp_path):
    async with wallet_fixture(tmp_path) as f:
        fresh = Holder(f.box)
        with pytest.raises(WalletError) as caught:
            await fresh.copies(1)
        assert caught.value.code == 'e.state.missing.holder-identity.f'


async def test_each_answer_spends_its_copy_and_the_next_uses_another(tmp_path, reachable):
    async with wallet_fixture(tmp_path) as f:
        clerk = await _setup(f, reachable)
        aids = [copy['aid'] for copy in await f.wallet.copies(2)]
        saids = []
        for aid in aids:
            f.kels[aid] = f.box.facet(aid=aid)
            await f.verifier_box.add_other(
                oobi=f'http://127.0.0.1:{f.oobi_port}/oobi/{aid}/controller')
            grant, said = await _age_to(f, aid)
            await f.wallet.decide(f.wallet.receive(grant), 'admit')
            saids.append(said)
        presenters = []
        for n in range(2):
            text, _ = clerk.mint(schema=AGE_SCHEMA, disclose=['over21'], packet=None,
                                 nonce=str(n) * 22)
            summary = await f.wallet.take_request(text)
            offered = summary['credentials']
            preview = f.wallet.request_preview(summary['token'], offered[0])
            result = await f.wallet.answer(summary['token'], preview['token'])
            presenters.append(result['answer']['presenter'])
            assert result['seal']['said'].encode() in f.box.facet(
                aid=result['answer']['presenter']).kel()
        assert sorted(presenters) == sorted(aids), "two answers, two different holder AIDs"
        assert {row['said'] for row in f.wallet.credentials() if row['used']} == set(saids)
        text, _ = clerk.mint(schema=AGE_SCHEMA, disclose=['over21'], packet=None,
                             nonce='z' * 22)
        with pytest.raises(WalletError) as caught:
            await f.wallet.take_request(text)
        assert caught.value.code == 'e.state.missing.unused-copy.f'


async def test_a_used_copy_cannot_be_previewed_for_a_request(tmp_path, reachable):
    async with wallet_fixture(tmp_path) as f:
        clerk = await _setup(f, reachable)
        await f.wallet.decide(f.wallet.receive(f.grants[1]), 'admit')
        aid = f.wallet.facet.aid
        text, _ = clerk.mint(schema=AGE_SCHEMA, disclose=['over21'], packet=None)
        summary = await f.wallet.take_request(text)
        said = summary['credentials'][0]
        await _spend(f, aid)
        with pytest.raises(WalletError) as caught:
            f.wallet.request_preview(summary['token'], said)
        assert caught.value.code == 'e.state.missing.unused-copy.f'


async def test_a_copy_is_spent_before_the_grant_leaves_even_if_delivery_fails(tmp_path,
                                                                              reachable):
    import httpx

    async with wallet_fixture(tmp_path) as f:
        await _setup(f, reachable)
        clerk = await Clerk(f, preload=False).setup()
        await f.wallet.decide(f.wallet.receive(f.grants[1]), 'admit')
        text, _ = clerk.mint(schema=AGE_SCHEMA, disclose=['over21'], packet=None)
        summary = await f.wallet.take_request(text)
        preview = f.wallet.request_preview(summary['token'], summary['credentials'][0])

        async def down(request):
            raise httpx.ConnectError('down')
        f.wallet.client = httpx.AsyncClient(transport=httpx.MockTransport(down))
        with pytest.raises(WalletError):
            await f.wallet.answer(summary['token'], preview['token'])
        assert f.wallet.facet.aid in f.wallet.used, "sealed, and so spent, before sending"


async def test_the_spent_record_is_the_copys_kel_and_survives_a_restart(tmp_path):
    async with wallet_fixture(tmp_path) as f:
        copy, = await f.wallet.copies(1)
        assert f.wallet.used == set(), "a registry's own anchor does not spend a copy"
        await _spend(f, copy['aid'])
        restarted = Holder(f.box)
        await restarted.identity()
        assert restarted.used == {copy['aid']}


async def test_an_alias_that_only_looks_like_a_copy_is_ignored(tmp_path):
    async with wallet_fixture(tmp_path) as f:
        await f.box.mint(witnesses=(), toad=0, alias='wallet-copy-old')
        made, = await f.wallet.copies(1)
        assert [facet.aid for facet in f.wallet._facets()] == [f.wallet.facet.aid, made['aid']]


async def test_a_grant_to_an_aid_this_wallet_does_not_hold_goes_to_the_primary(tmp_path):
    """heti then refuses it by name; the wallet does not guess another facet."""
    from bakobo.errors import BakoboError
    async with wallet_fixture(tmp_path) as f:
        stranger = await f.verifier_box.mint(witnesses=(), toad=0)
        grant = f.issuer.grant(issuance=f.age, recipient=stranger.aid)
        with pytest.raises(BakoboError) as caught:
            await f.wallet.decide(f.wallet.receive(grant), 'admit')
        assert caught.value.code == 'e.proof.grant.recipient.f'
        assert f.wallet._recipient(b'not a grant') is None


async def test_an_unknown_credential_has_no_holder(tmp_path):
    async with wallet_fixture(tmp_path) as f:
        with pytest.raises(WalletError) as caught:
            f.wallet._holder_of('Enothing')
        assert caught.value.code == 'e.state.missing.held-credential.f'


async def test_answer_refuses_a_copy_spent_after_its_preview(tmp_path, reachable):
    async with wallet_fixture(tmp_path) as f:
        clerk = await _setup(f, reachable)
        await f.wallet.decide(f.wallet.receive(f.grants[1]), 'admit')
        text, _ = clerk.mint(schema=AGE_SCHEMA, disclose=['over21'], packet=None)
        summary = await f.wallet.take_request(text)
        preview = f.wallet.request_preview(summary['token'], summary['credentials'][0])
        await _spend(f, f.wallet.facet.aid)
        with pytest.raises(WalletError) as caught:
            await f.wallet.answer(summary['token'], preview['token'])
        assert caught.value.code == 'e.state.missing.unused-copy.f'
        assert clerk.answers == []


async def test_an_interrupted_registry_does_not_unspend_a_copy(tmp_path, monkeypatch):
    """Codex on #4: the spent record is the digest-only seal itself, not an event count."""
    async with wallet_fixture(tmp_path) as f:
        copy, = await f.wallet.copies(1)
        await _spend(f, copy['aid'])
        facet = f.box.facet(aid=copy['aid'])
        monkeypatch.setattr(type(facet), 'registries', lambda self: (1, 2, 3, 4))
        assert copy['aid'] in f.wallet.used


async def test_a_request_preview_must_use_the_requested_schema(tmp_path, reachable):
    """Copilot on #4: a credential of another schema cannot answer under a shared level name."""
    async with wallet_fixture(tmp_path) as f:
        clerk = await _setup(f, reachable)
        await f.wallet.decide(f.wallet.receive(f.grants[1]), 'admit')
        await f.wallet.decide(f.wallet.receive(f.grants[0]), 'admit')
        text, _ = clerk.mint(schema=AGE_SCHEMA, disclose=['over21'], packet=None)
        summary = await f.wallet.take_request(text)
        other = [row['said'] for row in f.wallet.credentials() if row['schema'] != AGE_SCHEMA][0]
        with pytest.raises(WalletError) as caught:
            f.wallet.request_preview(summary['token'], other)
        assert caught.value.code == presentation.REQUEST_LEVEL
