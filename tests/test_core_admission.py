"""The merged substrate must verify real I2I far evidence for Core admission."""

import pytest

from heti.anchored.produce import errors
from heti.errors import BakoboError
from keri.core import scheming

from heti_wallet.holder import _sad
from tests.fixtures import CORE_SCHEMA_SAID, published_schema, wallet_fixture


AGENCY_SCHEMA = scheming.Schemer(sed={'$id': '', 'type': 'object', 'properties': {
    'a': {'type': 'object', 'properties': {'agency': {'type': 'string'}},
          'required': ['agency']}}, 'required': ['a']}).raw
CORE_CLAIMS = {name: {'value': '2026-09-23' if name.endswith('Date') else name}
               for name in ('givenName', 'middleName', 'familyName', 'birthDate',
                            'facialImageProof', 'legalPresenceStatus', 'issuedDate',
                            'expirationDate')}


# ~7lta — turn this into a passing admission test when schema and IPEX ports land.
@pytest.mark.xfail(raises=BakoboError, strict=True,
                   reason='Published Core rejects compact nested claims; IPEX admit cannot carry I2I far evidence yet.')
async def test_wallet_admits_published_core_with_issued_utah_agent(tmp_path):
    async with wallet_fixture(tmp_path) as f:
        utah = await f.box.mint(witnesses=(), toad=0)
        agency_schema = f.box.learn_schema(raw=AGENCY_SCHEMA)
        core_schema = f.box.learn_schema(raw=published_schema('sedi-core'))
        assert core_schema == CORE_SCHEMA_SAID
        agency_registry = await utah.create_registry()
        agent = await agency_registry.issue(schema=agency_schema,
            attributes={'agency': 'Utah Department of Government Operations'}, issuee=f.issuer.aid)
        try:
            core = await f.registry.issue(schema=core_schema, attributes=CORE_CLAIMS,
                issuee=f.wallet.facet.aid,
                edge={'utahAgent': {'n': _sad(agent.acdc)['d'], 's': agency_schema, 'o': 'I2I'}},
                rules={'l': 'The Core assertion follows SEDI governance rules.'}, compact_rules=True)
        except BakoboError as failure:
            assert failure.code == errors.SCHEMA_MISMATCH.code
            raise
        verdict = await f.box.verify_acdc(acdc=core.acdc, tel=core.chain,
            far=[(agent.acdc, agent.chain)], recency=0.001)
        assert verdict.walked == (_sad(agent.acdc)['d'],)
        try:
            await f.wallet.decide(f.wallet.receive(f.issuer.grant(
                issuance=core, recipient=f.wallet.facet.aid)), 'admit')
        except BakoboError as failure:
            assert failure.code == errors.EDGE_BEARING.code
            raise
        assert any(item['said'] == _sad(core.acdc)['d'] for item in f.wallet.credentials())


async def test_i2i_verification_refuses_missing_far_credential(tmp_path):
    async with wallet_fixture(tmp_path) as f:
        utah = await f.box.mint(witnesses=(), toad=0)
        agency_schema = f.box.learn_schema(raw=AGENCY_SCHEMA)
        agent = await (await utah.create_registry()).issue(schema=agency_schema,
            attributes={'agency': 'Utah Department of Government Operations'}, issuee=f.issuer.aid)
        near_schema = f.box.learn_schema(raw=scheming.Schemer(sed={'$id': '', 'type': 'object',
            'properties': {'a': {'type': 'object'}}, 'required': ['a']}).raw)
        near = await f.registry.issue(schema=near_schema, attributes={'name': 'Core stand-in'},
            issuee=f.wallet.facet.aid,
            edge={'utahAgent': {'n': _sad(agent.acdc)['d'], 's': agency_schema, 'o': 'I2I'}})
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
