"""The merged substrate must verify real issuee-bound (DI2I or I2I) far evidence for Core admission."""

import base64

import pytest

from heti.anchored.produce import errors
from heti.errors import BakoboError
from keri.core import scheming

from heti_wallet.errors import WalletError
from heti_wallet import holder as holder_module
from heti_wallet.holder import AGE_SCHEMA, Holder, _sad
from tests.fixtures import (AGE_OPERATORS, CORE_SCHEMA_SAID, age_aggregate,
                            published_schema, wallet_fixture)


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
# Sam Smith's Core (keripy 927c0cb8): primary first, a plain boolean, then one block per claim.
CORE_CLAIMS = {'primary': False, **{name: {'value': value} for name, value in CORE_VALUES.items()}}


@pytest.mark.parametrize('operator', ['DI2I', 'I2I'])
async def test_wallet_admits_published_core_with_issued_utah_agent(tmp_path, operator):
    """Sam's vectors and the demo carry DI2I, which heti verifies by resolving delegators;
    an I2I Core stays admissible and disclosable too (@2j2nu8sd)."""
    async with wallet_fixture(tmp_path) as f:
        utah = await f.box.mint(witnesses=(), toad=0)
        agency_schema = f.box.learn_schema(raw=AGENCY_SCHEMA)
        core_schema = f.box.learn_schema(raw=published_schema('sedi-core'))
        assert core_schema == CORE_SCHEMA_SAID
        agency_registry = await utah.create_registry()
        agent = await agency_registry.issue(schema=agency_schema,
            attributes={'agency': 'Utah Department of Government Operations'}, issuee=f.issuer.aid)
        core = await f.registry.issue(schema=core_schema, attributes=CORE_CLAIMS,
            issuee=f.wallet.facet.aid,
            edge={'utahAgent': {'n': _sad(agent.acdc)['d'], 's': agency_schema, 'o': operator}},
            rules={'l': 'The Core assertion follows SEDI governance rules.'}, compact_rules=True)
        verdict = await f.box.verify_acdc(acdc=core.acdc, tel=core.chain,
            far=[(agent.acdc, agent.chain)], recency=0.001)
        assert verdict.walked == (_sad(agent.acdc)['d'],)
        await f.wallet.decide(f.wallet.receive(f.issuer.grant(
            issuance=core, recipient=f.wallet.facet.aid,
            far=[(agent.acdc, agent.chain)])), 'admit')
        assert any(item['said'] == _sad(core.acdc)['d'] for item in f.wallet.credentials())
        assert (await f.wallet.recheck(_sad(core.acdc)['d']))['state'] == 'issued'
        with pytest.raises(WalletError) as caught:
            f.wallet.preview(_sad(core.acdc)['d'], 'photo-without-birthdate', f.verifier.aid)
        assert caught.value.code == 'e.state.unsupported.core-photo-disclosure.f'
        f.kels[utah.aid] = utah
        await f.verifier_box.add_other(
            oobi=f'http://127.0.0.1:{f.oobi_port}/oobi/{utah.aid}/controller')
        f.verifier_box.learn_schema(raw=published_schema('sedi-core'))
        f.verifier_box.learn_schema(raw=AGENCY_SCHEMA)
        compact = f.wallet.preview(_sad(core.acdc)['d'], 'compact', f.verifier.aid)
        wire = base64.b64decode(compact['grant'])
        result = await f.verifier.admit(grant=wire, recency=0.001)
        assert result.verdict.walked == (_sad(agent.acdc)['d'],)
        for value in CORE_VALUES.values():
            assert value.encode() not in wire
            assert value.encode() not in result.acdc
            for file in (tmp_path / 'verifier').rglob('*'):
                if file.is_file():
                    assert value.encode() not in file.read_bytes()
        restarted = Holder(f.box)
        await restarted.identity()
        with pytest.raises(WalletError) as caught:
            restarted.preview(_sad(core.acdc)['d'], 'compact', f.verifier.aid)
        assert caught.value.code == 'e.state.missing.disclosure-far-evidence.f'
        with pytest.raises(WalletError) as caught:
            await restarted.recheck(_sad(core.acdc)['d'])
        assert caught.value.code == 'e.state.missing.disclosure-far-evidence.f'


async def test_issuee_bound_far_evidence_is_required_and_bound_grant_admits(tmp_path):
    async with wallet_fixture(tmp_path) as f:
        utah = await f.box.mint(witnesses=(), toad=0)
        agency_schema = f.box.learn_schema(raw=AGENCY_SCHEMA)
        agent = await (await utah.create_registry()).issue(schema=agency_schema,
            attributes={'agency': 'Utah Department of Government Operations'}, issuee=f.issuer.aid)
        near_schema = f.box.learn_schema(raw=scheming.Schemer(sed={'$id': '', 'type': 'object',
            'properties': {'a': {'type': 'object'}}, 'required': ['a']}).raw)
        near = await f.registry.issue(schema=near_schema, attributes={'name': 'Core stand-in'},
            issuee=f.wallet.facet.aid,
            edge={'utahAgent': {'n': _sad(agent.acdc)['d'], 's': agency_schema, 'o': 'DI2I'}})
        with pytest.raises(BakoboError) as caught:
            await f.box.verify_acdc(acdc=near.acdc, tel=near.chain, far=[], recency=0.001)
        assert caught.value.code == errors.FAR_NODE_MISSING.code
        verdict = await f.box.verify_acdc(acdc=near.acdc, tel=near.chain,
            far=[(agent.acdc, agent.chain)], recency=0.001)
        assert verdict.walked == (_sad(agent.acdc)['d'],)
        item = f.wallet.receive(f.issuer.grant(issuance=near, recipient=f.wallet.facet.aid))
        with pytest.raises(BakoboError) as caught:
            await f.wallet.decide(item, 'admit')
        assert caught.value.code == errors.EDGE_BEARING.code
        assert f.wallet.inbox()[0]['id'] == item
        bound = f.issuer.grant(issuance=near, recipient=f.wallet.facet.aid,
            far=[(agent.acdc, agent.chain)])
        await f.wallet.decide(f.wallet.receive(bound), 'admit')
        assert any(entry['said'] == _sad(near.acdc)['d'] for entry in f.wallet.credentials())


async def test_age_over_21_does_not_forward_full_linked_core(tmp_path):
    async with wallet_fixture(tmp_path) as f:
        utah = await f.box.mint(witnesses=(), toad=0)
        agency_schema = f.box.learn_schema(raw=AGENCY_SCHEMA)
        core_schema = f.box.learn_schema(raw=published_schema('sedi-core'))
        agent = await (await utah.create_registry()).issue(schema=agency_schema,
            attributes={'agency': 'Utah Department of Government Operations'}, issuee=f.issuer.aid)
        core = await f.registry.issue(schema=core_schema, attributes=CORE_CLAIMS,
            issuee=f.wallet.facet.aid,
            edge={'utahAgent': {'n': _sad(agent.acdc)['d'], 's': agency_schema, 'o': 'DI2I'}},
            rules={'l': 'The Core assertion follows SEDI governance rules.'}, compact_rules=True)
        age = await f.registry.issue(schema=AGE_SCHEMA,
            aggregate=age_aggregate(),
            issuee=f.wallet.facet.aid,
            edge={'coreIdentity': {'n': _sad(core.acdc)['d'], 's': CORE_SCHEMA_SAID,
                                   'o': AGE_OPERATORS}},
            rules={'l': 'The age assertion follows SEDI governance rules.'}, compact_rules=True)
        bound = f.issuer.grant(issuance=age, recipient=f.wallet.facet.aid,
            far=[(core.acdc, core.chain), (agent.acdc, agent.chain)])
        await f.wallet.decide(f.wallet.receive(bound), 'admit')
        preview = f.wallet.preview(_sad(age.acdc)['d'], 'over-21', f.verifier.aid)
        wire = base64.b64decode(preview['grant'])
        f.kels[utah.aid] = utah
        await f.verifier_box.add_other(
            oobi=f'http://127.0.0.1:{f.oobi_port}/oobi/{utah.aid}/controller')
        f.verifier_box.learn_schema(raw=published_schema('sedi-core'))
        f.verifier_box.learn_schema(raw=AGENCY_SCHEMA)
        for value in CORE_VALUES.values():
            assert value.encode() not in wire
        result = await f.verifier.admit(grant=wire, recency=0.001)
        for value in CORE_VALUES.values():
            assert value.encode() not in result.acdc
            assert all(value.encode() not in acdc for acdc, _ in result.far)
            for file in (tmp_path / 'verifier').rglob('*'):
                if file.is_file():
                    assert value.encode() not in file.read_bytes()
        assert result.far == ()
        assert result.verdict.unwalked_edges is not None


@pytest.mark.parametrize(('extra_name', 'extra_value'), [
    ('privateNote', 'do-not-send-with-compact-core'),
    ('dt', 'private-date-in-agency-metadata'),
])
async def test_core_compact_refuses_rich_far_claims(tmp_path, extra_name, extra_value):
    async with wallet_fixture(tmp_path) as f:
        utah = await f.box.mint(witnesses=(), toad=0)
        agency_schema = f.box.learn_schema(raw=AGENCY_SCHEMA)
        core_schema = f.box.learn_schema(raw=published_schema('sedi-core'))
        agent = await (await utah.create_registry()).issue(schema=agency_schema,
            attributes={'agency': 'Utah Department of Government Operations',
                        extra_name: extra_value}, issuee=f.issuer.aid)
        core = await f.registry.issue(schema=core_schema, attributes=CORE_CLAIMS,
            issuee=f.wallet.facet.aid,
            edge={'utahAgent': {'n': _sad(agent.acdc)['d'], 's': agency_schema, 'o': 'DI2I'}},
            rules={'l': 'The Core assertion follows SEDI governance rules.'}, compact_rules=True)
        bound = f.issuer.grant(issuance=core, recipient=f.wallet.facet.aid,
            far=[(agent.acdc, agent.chain)])
        await f.wallet.decide(f.wallet.receive(bound), 'admit')
        with pytest.raises(WalletError) as caught:
            f.wallet.preview(_sad(core.acdc)['d'], 'compact', f.verifier.aid)
        assert caught.value.code == 'e.input.range.disclosure-far-claims.f'


@pytest.mark.parametrize(('change', 'count'), [
    ({'privateNote': 'private-top-level'}, 1),
    ({'a': 'compact-claims'}, 1),
    ({'a': {'agency': 42}}, 1),
    ({'a': {'i': 'issuee', 'agency': 'Utah', 'dt': 'private-date'}}, 1),
    ({}, 2),
])
def test_core_compact_far_policy_refuses_non_agency_cargo(monkeypatch, change, count):
    # The policy receives verified ACDC bytes from heti; isolate its final
    # disclosure-shape check so even unusual top-level fields cannot leak.
    sad = {'v': 'ACDC', 't': 'acm', 'd': 'said', 'i': 'issuer',
           'rd': 'registry', 's': 'schema', 'a': {'i': 'issuee', 'agency': 'Utah'}}
    sad.update(change)
    monkeypatch.setattr(holder_module, '_sad', lambda _: sad)
    assert not holder_module._flat_agency_far([(b'acdc', b'tel')] * count)
