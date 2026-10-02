import base64
import pytest
from tests.fixtures import wallet_fixture, VALUES, AGE_DATES, AGE_THRESHOLDS
from heti_wallet.holder import Holder
from heti_wallet.errors import WalletError


async def test_receive_list_detail_recheck_and_registries(tmp_path):
    async with wallet_fixture(tmp_path) as f:
        identity = await f.wallet.identity()
        assert identity['aid'] == f.wallet.facet.aid
        assert identity['oobis'] == []
        assert len(await f.wallet.registries(2)) == 2
        assert f.wallet.credentials() == []
        for grant in f.grants:
            item = f.wallet.receive(grant)
            assert f.wallet.inbox()[-1]['id'] == item
            result = await f.wallet.decide(item, 'admit')
            assert result['decision'] == 'admit'
        assert f.wallet.inbox() == []
        credentials = f.wallet.credentials()
        assert len(credentials) == 2
        for credential in credentials:
            detail = f.wallet.detail(credential['said'])
            assert detail['blocks']
            assert (await f.wallet.recheck(credential['said']))['state'] == 'issued'
        spurned = f.wallet.receive(f.grants[0])
        assert (await f.wallet.decide(spurned, 'spurn'))['decision'] == 'spurn'


@pytest.mark.parametrize('level,index,revealed', [('compact', 0, []),
    ('photo-without-birthdate', 0, ['facialImageProof']), ('over-21', 1, ['over21'])])
async def test_preview_is_exact_presentation_and_verifier_store_has_no_withheld_values(tmp_path, level, index, revealed):
    async with wallet_fixture(tmp_path) as f:
        item = f.wallet.receive(f.grants[index])
        await f.wallet.decide(item, 'admit')
        said = f.wallet.credentials()[0]['said']
        preview = f.wallet.preview(said, level, f.verifier.aid)
        presented = f.wallet.present(preview['token'])
        assert preview == presented
        wire = base64.b64decode(presented['grant'])
        result = await f.verifier.admit(grant=wire, recency=0.001)
        assert result.verdict.said == said
        for name in revealed:
            if name in VALUES:
                assert VALUES[name].encode() in result.acdc
            else:
                assert b'"over21":true' in result.acdc
        for name, value in VALUES.items():
            if name not in revealed:
                assert value.encode() not in wire
                assert value.encode() not in result.acdc
                for file in (tmp_path / 'verifier').rglob('*'):
                    if file.is_file():
                        assert value.encode() not in file.read_bytes()
        for claim in (*AGE_DATES, *(name for name in AGE_THRESHOLDS if name != 'over21')):
            assert f'"{claim}"'.encode() not in wire
            assert f'"{claim}"'.encode() not in result.acdc
        for date in AGE_DATES.values():
            assert date.encode() not in wire
            assert date.encode() not in result.acdc
        for file in (tmp_path / 'verifier').rglob('*'):
            if file.is_file():
                assert not any(date.encode() in file.read_bytes() for date in AGE_DATES.values())
                for claim, value in AGE_THRESHOLDS.items():
                    if claim != 'over21':
                        assert f'"{claim}":{str(value).lower()}'.encode() not in file.read_bytes()


async def test_photo_rejects_extra_claim_inside_photo(tmp_path, monkeypatch):
    from heti_wallet import holder
    from heti_wallet.errors import WalletError
    async with wallet_fixture(tmp_path) as f:
        await f.wallet.decide(f.wallet.receive(f.grants[0]), 'admit')
        said = f.wallet.credentials()[0]['said']
        original = holder._sad
        def extra(acdc):
            sad = original(acdc)
            sad['a']['facialImageProof']['birthDate'] = VALUES['birthDate']
            return sad
        monkeypatch.setattr(holder, '_sad', extra)
        with pytest.raises(WalletError):
            f.wallet.preview(said, 'photo-without-birthdate', f.verifier.aid)


async def test_boundaries_missing_items_and_one_use_expiring_previews(tmp_path, monkeypatch):
    from heti_wallet import holder
    from heti_wallet.errors import WalletError
    async with wallet_fixture(tmp_path) as f:
        blank = Holder(f.box)
        with pytest.raises(WalletError):
            blank.credentials()
        assert await blank.identity() == await f.wallet.identity()
        for count in (True, 0, 17, '2'):
            with pytest.raises(WalletError):
                await f.wallet.registries(count)
        for grant in (b'', 'abc', b'a' * 1_048_577):
            with pytest.raises(WalletError):
                f.wallet.receive(grant)
        for decision in ('wrong', 'admit'):
            with pytest.raises(WalletError):
                await f.wallet.decide('missing', decision)
        with pytest.raises(WalletError):
            f.wallet.detail('missing')
        for _ in range(32):
            f.wallet.receive(b'not a grant')
        with pytest.raises(WalletError):
            f.wallet.receive(b'over capacity')
        f.wallet._inbox.clear()
        await f.wallet.decide(f.wallet.receive(f.grants[0]), 'admit')
        said = f.wallet.credentials()[0]['said']
        for recipient in ('', None, 'a' * 129):
            with pytest.raises(WalletError):
                f.wallet.preview(said, 'compact', recipient)
        for level in ('wrong', 'over-21'):
            with pytest.raises(WalletError):
                f.wallet.preview(said, level, f.verifier.aid)
        preview = f.wallet.preview(said, 'compact', f.verifier.aid)
        preview['grant'] = 'changed by caller'
        assert f.wallet.present(preview['token'])['grant'] != 'changed by caller'
        with pytest.raises(WalletError):
            f.wallet.present(preview['token'])
        frozen = f.wallet.preview(said, 'compact', f.verifier.aid)
        current = holder.time.monotonic()
        monkeypatch.setattr(holder.time, 'monotonic', lambda: current + 301)
        with pytest.raises(WalletError):
            f.wallet.present(frozen['token'])
        monkeypatch.undo()
        for _ in range(32):
            f.wallet.preview(said, 'compact', f.verifier.aid)
        with pytest.raises(WalletError):
            f.wallet.preview(said, 'compact', f.verifier.aid)


async def test_partial_endorsement_keeps_inbox(tmp_path, monkeypatch):
    from heti.anchored import produce
    from heti_wallet.errors import WalletError
    async with wallet_fixture(tmp_path) as f:
        async def held(**kwargs):
            return produce.HeldGrant(said='pending', signed=())
        monkeypatch.setattr(f.wallet.facet, 'admit', held)
        item = f.wallet.receive(f.grants[0])
        with pytest.raises(WalletError):
            await f.wallet.decide(item, 'admit')
        assert f.wallet.inbox()[0]['id'] == item


async def test_disclosure_shapes_fail_closed_and_compacted_blocks_render(tmp_path, monkeypatch):
    from copy import deepcopy
    from heti_wallet import holder
    from heti_wallet.errors import WalletError
    async with wallet_fixture(tmp_path) as f:
        for grant in f.grants:
            await f.wallet.decide(f.wallet.receive(grant), 'admit')
        entries = f.wallet.facet.credentials(role='held')
        identity = next(e for e in entries if 'a' in holder._sad(e.acdc))
        age = next(e for e in entries if 'A' in holder._sad(e.acdc))
        original = holder._sad
        identity_sad = original(identity.acdc)
        for photo in (None, {'d': 'd', 'u': 'u', 'value': 12}):
            sad = deepcopy(identity_sad)
            sad['a']['facialImageProof'] = photo
            monkeypatch.setattr(holder, '_sad', lambda _: sad)
            with pytest.raises(WalletError):
                f.wallet.preview(identity.said, 'photo-without-birthdate', f.verifier.aid)
        for other in ({}, {'uncompacted': 'sensitive'}):
            sad = deepcopy(identity_sad)
            sad['a'] = {'facialImageProof': sad['a']['facialImageProof'], **other}
            monkeypatch.setattr(holder, '_sad', lambda _: sad)
            with pytest.raises(WalletError):
                f.wallet.preview(identity.said, 'photo-without-birthdate', f.verifier.aid)
        monkeypatch.setattr(holder, '_sad', original)
        compact = f.wallet.preview(age.said, 'compact', f.verifier.aid)
        assert compact['grant']
        assert holder._blocks({'a': 'digest'}) == [{'name': 'a', 'value': 'digest', 'withheld': True}]
        digest = identity_sad['a']['givenName']['d']
        assert holder._blocks({'a': {'d': 'digest', 'claim': digest}})[0]['withheld']
        assert holder._blocks({'A': ['agid', digest]})[0]['withheld']


async def test_recheck_reverifies_but_requires_conveyed_revocation_evidence(tmp_path, monkeypatch):
    from heti.errors import BakoboError
    async with wallet_fixture(tmp_path) as f:
        await f.wallet.decide(f.wallet.receive(f.grants[1]), 'admit')
        said = f.wallet.credentials()[0]['said']
        calls = []
        original = f.wallet.facet.recheck
        async def observed(**kwargs):
            calls.append(kwargs)
            return await original(**kwargs)
        monkeypatch.setattr(f.wallet.facet, 'recheck', observed)
        assert (await f.wallet.recheck(said))['state'] == 'issued'
        revocation = await f.registry.revoke(said=said)
        # The public holder API does not refresh its retained TEL; do not pretend it does.
        assert (await f.wallet.recheck(said))['state'] == 'issued'
        assert len(calls) == 2
        with pytest.raises(BakoboError) as caught:
            await f.box.verify_acdc(acdc=f.age.acdc, tel=revocation.chain, recency=0.001)
        assert 'revoked' in caught.value.code


async def test_disclosure_rejects_out_of_scope_edges_rules_and_extra_issuee_claims(tmp_path, monkeypatch):
    from copy import deepcopy
    from heti_wallet import holder
    from heti_wallet.errors import WalletError
    async with wallet_fixture(tmp_path) as f:
        await f.wallet.decide(f.wallet.receive(f.grants[1]), 'admit')
        said = f.wallet.credentials()[0]['said']
        original = holder._sad(f.wallet._entry(said).acdc)
        for field in ('e', 'r'):
            sad = deepcopy(original)
            sad[field] = {'sensitive': 'must not disclose'}
            monkeypatch.setattr(holder, '_sad', lambda _: sad)
            with pytest.raises(WalletError):
                f.wallet.preview(said, 'compact', f.verifier.aid)
        sad = deepcopy(original)
        sad['A'][1]['birthDate'] = VALUES['birthDate']
        monkeypatch.setattr(holder, '_sad', lambda _: sad)
        with pytest.raises(WalletError):
            f.wallet.preview(said, 'over-21', f.verifier.aid)


def test_block_rendering_distinguishes_plain_strings_from_digest_compaction():
    from heti_wallet.holder import _blocks
    assert _blocks({'a': {'name': 'Sam Smith'}})[0]['withheld'] is False
    from keri.core import Diger
    digest = Diger(ser=b'claim').qb64
    assert _blocks({'a': {'name': digest + 'suffix'}})[0]['withheld'] is False


async def test_identity_never_adopts_other_partys_matching_alias(tmp_path):
    from heti.anchored import produce
    async with wallet_fixture(tmp_path) as f:
        other = f.verifier_box.facet(aid=f.issuer.aid)
        other.rename(alias='wallet-holder')
        wallet = Holder(f.verifier_box)
        identity = await wallet.identity()
        assert identity['aid'] != f.issuer.aid
        assert isinstance(wallet.facet, produce.OwnFacet)


async def test_preview_refuses_malformed_or_noncanonical_recipient_before_signing(tmp_path, monkeypatch):
    from heti_wallet.errors import WalletError
    from heti_wallet.holder import RECIPIENT_INVALID
    async with wallet_fixture(tmp_path) as f:
        await f.wallet.decide(f.wallet.receive(f.grants[0]), 'admit')
        said = f.wallet.credentials()[0]['said']
        def forbidden(**kwargs):
            pytest.fail('A malformed recipient must not reach signing.')
        monkeypatch.setattr(f.wallet.facet, 'grant', forbidden)
        for recipient in ('not-an-aid', f.verifier.aid + 'suffix'):
            with pytest.raises(WalletError) as caught:
                f.wallet.preview(said, 'compact', recipient)
            assert caught.value.code == RECIPIENT_INVALID


async def test_concurrent_identity_requests_mint_exactly_one_owned_facet(tmp_path, monkeypatch):
    import asyncio
    async with wallet_fixture(tmp_path) as f:
        wallet = Holder(f.verifier_box)
        calls = []
        original = f.verifier_box.mint
        async def delayed(**kwargs):
            calls.append(kwargs)
            await asyncio.sleep(0)
            return await original(**kwargs)
        monkeypatch.setattr(f.verifier_box, 'mint', delayed)
        first, second = await asyncio.gather(wallet.identity(), wallet.identity())
        assert first == second
        assert len(calls) == 1


async def test_concurrent_inbox_decisions_produce_exactly_one_receipt(tmp_path, monkeypatch):
    import asyncio
    from types import SimpleNamespace
    from heti_wallet.errors import WalletError
    from heti_wallet.holder import INBOX_MISSING
    async with wallet_fixture(tmp_path) as f:
        item = f.wallet.receive(f.grants[0])
        calls = []
        async def delayed(**kwargs):
            calls.append(kwargs)
            await asyncio.sleep(0)
            return SimpleNamespace(admit=b'signed receipt', far=())
        monkeypatch.setattr(f.wallet.facet, 'admit', delayed)
        first, second = await asyncio.gather(f.wallet.decide(item, 'admit'),
                                             f.wallet.decide(item, 'admit'), return_exceptions=True)
        assert first['decision'] == 'admit'
        assert isinstance(second, WalletError)
        assert second.code == INBOX_MISSING
        assert len(calls) == 1


async def test_explicit_witness_oobis_are_resolved_before_minting():
    from types import SimpleNamespace
    witness_url = 'http://127.0.0.1:1234/oobi/Bwitness/controller'
    witness_aid = 'B' + 'A' * 43
    calls = []
    facet = SimpleNamespace(aid='E' + 'A' * 43, oobis=('http://witness/oobi/holder/witness/w',))
    class Box:
        def facets(self):
            return ()
        async def learn_witness(self, *, oobi):
            calls.append(('learn', oobi))
            return witness_aid
        async def mint(self, **kwargs):
            calls.append(('mint', kwargs))
            return facet
    wallet = Holder(Box(), witness_oobis=(witness_url,), toad=1)
    identity = await wallet.identity()
    assert calls == [('learn', witness_url), ('mint', {'witnesses': (witness_aid,), 'toad': 1, 'alias': 'wallet-holder'})]
    assert identity == {'aid': facet.aid, 'oobis': list(facet.oobis)}


async def test_restored_facet_refuses_different_witness_posture(tmp_path):
    from heti_wallet.errors import WalletError
    async with wallet_fixture(tmp_path) as f:
        other = Holder(f.box, witness_oobis=('http://127.0.0.1:1234/oobi/Bwitness/controller',), toad=1)
        with pytest.raises(WalletError) as error:
            await other.identity()
        assert error.value.code == 'e.state.conflict.holder-witnesses.f'
        assert other.facet is None


@pytest.mark.parametrize('stored_witnesses,stored_toad,receipts,expected_code', [
    (('Bother',), 1, 1, 'e.state.conflict.holder-witnesses.f'),
    (('Bwitness',), 2, 2, 'e.state.conflict.holder-witnesses.f'),
    (('Bwitness',), 1, 0, 'e.state.pending.holder-witness-receipts.r'),
    (('Bwitness',), 1, 1, None),
])
async def test_restored_witnessed_facet_checks_configuration_and_receipts(
        monkeypatch, stored_witnesses, stored_toad, receipts, expected_code):
    from types import SimpleNamespace
    from heti_wallet.errors import WalletError
    from heti_wallet import holder
    calls = []
    class OwnFacet:
        alias = 'wallet-holder'
        aid = 'Eholder'
        oobis = ('http://witness/oobi/holder/witness/w',)
        key_state = SimpleNamespace(witnesses=stored_witnesses,
                                    witness_threshold=stored_toad)
        async def publish(self):
            calls.append('publish')
            return receipts
    facet = OwnFacet()
    class Box:
        def facets(self):
            return (facet,)
        async def learn_witness(self, *, oobi):
            calls.append(('learn', oobi))
            return 'Bwitness'
    monkeypatch.setattr(holder.produce, 'OwnFacet', OwnFacet)
    wallet = Holder(Box(), witness_oobis=('http://127.0.0.1/oobi/Bwitness/controller',), toad=1)
    if expected_code:
        with pytest.raises(WalletError) as error:
            await wallet.identity()
        assert error.value.code == expected_code
        assert wallet.facet is None
    else:
        assert await wallet.identity() == {'aid': facet.aid, 'oobis': list(facet.oobis)}
        assert wallet.facet is facet
    assert calls == [('learn', 'http://127.0.0.1/oobi/Bwitness/controller')] + (
        ['publish'] if stored_witnesses == ('Bwitness',) and stored_toad == 1 else [])


async def test_registryless_credential_is_admitted_but_never_previewed(tmp_path):
    """Codex on #1: direct issuance is not a disclosure path in this step (@bihiuov3)."""
    from tests.fixtures import identity_schema
    async with wallet_fixture(tmp_path) as f:
        schema = f.box.learn_schema(raw=identity_schema())
        direct = await f.issuer.issue_direct(schema=schema, attributes={
            key: {'value': value} for key, value in VALUES.items()}, issuee=f.wallet.facet.aid)
        item = f.wallet.receive(f.issuer.grant(issuance=direct, recipient=f.wallet.facet.aid))
        await f.wallet.decide(item, 'admit')
        said = [row['said'] for row in f.wallet.credentials()][0]
        with pytest.raises(WalletError) as refused:
            f.wallet.preview(said, 'compact', f.verifier.aid)
        assert refused.value.code == 'e.state.unsupported.registryless-disclosure.f'
        assert refused.value.status == 409
