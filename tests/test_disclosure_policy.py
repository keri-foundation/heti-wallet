"""The published SEDI layouts are the authority for disclosure choices."""
import base64
import json
from pathlib import Path

import pytest

from tests.fixtures import (AGE_OPERATORS, AGE_THRESHOLDS, CORE_SCHEMA_SAID, age_aggregate,
                            wallet_fixture)


AGE_SCHEMA_SAID = 'EPqXrwPT6b0_KghrrMuIdmuD68Aytv1XK6jU86EumgJV'
DATA = Path(__file__).parent / 'data'


def _age_sample():
    """Sam Smith's Age vector for Guy, its rules compacted as the wallet requires, and its
    coreIdentity operators the demo's E1E and NI2I: his vector also names DI1I (@2j2nu8sd)."""
    sample = json.loads((DATA / 'sedi-age.example.json').read_text())
    sample['r'] = sample['r']['d']
    sample['e']['coreIdentity']['o'] = list(AGE_OPERATORS)
    return sample


def _core_sample(operator=None):
    """Sam Smith's Core vector for Guy as a shareable copy with compact rules."""
    sample = json.loads((DATA / 'sedi-core.example.json').read_text())
    sample['r'] = sample['r']['d']
    sample['a']['primary'] = False  # Sam's vector is Guy's management copy
    if operator is not None:
        sample['e']['utahAgent']['o'] = operator
    return sample


def test_vendored_schemas_match_published_saids():
    from keri.core import scheming
    assert scheming.Schemer(raw=(DATA / 'sedi-age.schema.json').read_bytes()).said == AGE_SCHEMA_SAID
    assert scheming.Schemer(raw=(DATA / 'sedi-core.schema.json').read_bytes()).said == CORE_SCHEMA_SAID


def test_core_photo_policy_records_target_but_remains_refused():
    from heti_wallet.errors import WalletError
    from heti_wallet.holder import DISCLOSURE_POLICIES, _disclosure_args
    sad = json.loads((DATA / 'sedi-core.example.json').read_text())
    assert sad['s'] == CORE_SCHEMA_SAID
    sad['r'] = sad['r']['d']  # Policy requires compact rules; the published example expands them.
    assert DISCLOSURE_POLICIES[CORE_SCHEMA_SAID]['levels']['photo-without-birthdate'] == ('facialImageProof',)
    with pytest.raises(WalletError) as caught:
        _disclosure_args(CORE_SCHEMA_SAID, sad, 'photo-without-birthdate')
    assert caught.value.code == 'e.state.unsupported.core-photo-disclosure.f'


def test_unknown_schema_is_refused_even_with_a_familiar_claim_layout():
    from heti_wallet.errors import WalletError
    from heti_wallet.holder import _disclosure_args
    sad = json.loads((DATA / 'sedi-core.example.json').read_text())
    with pytest.raises(WalletError) as caught:
        _disclosure_args('E' + 'A' * 43, sad, 'photo-without-birthdate')
    assert caught.value.code == 'e.input.range.disclosure-schema.f'


@pytest.mark.parametrize('section', ['e', 'r'])
def test_legacy_demo_policy_refuses_added_edge_or_rules(section):
    from heti_wallet.errors import WalletError
    from heti_wallet.holder import DEMO_IDENTITY_SCHEMA, _disclosure_args
    with pytest.raises(WalletError) as caught:
        _disclosure_args(DEMO_IDENTITY_SCHEMA, {section: {'secret': 'must-stay-private'}}, 'compact')
    assert caught.value.code == 'e.input.range.disclosure-sections.f'


@pytest.mark.parametrize('fault,expected', [
    ('wrong-operator', 'e.input.range.disclosure-sections.f'),
    ('wrong-edge-schema', 'e.input.range.disclosure-sections.f'),
    ('expanded-rules', 'e.input.range.disclosure-sections.f'),
    ('bare-claim', 'e.input.range.disclosure-age.f'),
    ('wrong-claim-type', 'e.input.range.disclosure-age.f'),
])
def test_age_policy_refuses_unexpected_metadata_or_claims(fault, expected):
    from heti_wallet.errors import WalletError
    from heti_wallet.holder import _disclosure_args
    sample = _age_sample()
    if fault == 'wrong-operator':
        sample['e']['coreIdentity']['o'] = 'E1E'
    elif fault == 'wrong-edge-schema':
        sample['e']['coreIdentity']['s'] = AGE_SCHEMA_SAID
    elif fault == 'expanded-rules':
        sample['r'] = {'d': sample['r'], 'l': 'The holder has another private claim.'}
    elif fault == 'bare-claim':
        sample['A'][2] = sample['A'][2]['d']
    else:
        next(block for block in sample['A'] if isinstance(block, dict)
             and 'over21' in block)['over21'] = 'true'
    with pytest.raises(WalletError) as caught:
        _disclosure_args(AGE_SCHEMA_SAID, sample, 'over-21')
    assert caught.value.code == expected


@pytest.mark.parametrize('path', [('e', 'd'), ('e', 'u'),
    ('e', 'coreIdentity', 'd'), ('e', 'coreIdentity', 'u'), ('e', 'coreIdentity', 'n')])
def test_age_policy_refuses_plaintext_in_required_edge_identifiers(path):
    from heti_wallet.errors import WalletError
    from heti_wallet.holder import _disclosure_args
    sample = _age_sample()
    target = sample
    for part in path[:-1]:
        target = target[part]
    target[path[-1]] = 'private-claim-hidden-in-edge'
    with pytest.raises(WalletError) as caught:
        _disclosure_args(AGE_SCHEMA_SAID, sample, 'over-21')
    assert caught.value.code == 'e.input.range.disclosure-sections.f'


def test_age_policy_refuses_non_string_edge_nonce():
    from heti_wallet.errors import WalletError
    from heti_wallet.holder import _disclosure_args
    sample = _age_sample()
    sample['e']['u'] = None
    with pytest.raises(WalletError) as caught:
        _disclosure_args(AGE_SCHEMA_SAID, sample, 'over-21')
    assert caught.value.code == 'e.input.range.disclosure-sections.f'


def test_core_policy_refuses_missing_claim():
    from heti_wallet.errors import WalletError
    from heti_wallet.holder import _disclosure_args
    sample = json.loads((DATA / 'sedi-core.example.json').read_text())
    sample['r'] = sample['r']['d']
    del sample['a']['birthDate']
    with pytest.raises(WalletError) as caught:
        _disclosure_args(CORE_SCHEMA_SAID, sample, 'compact')
    assert caught.value.code == 'e.input.range.disclosure-claims.f'


@pytest.mark.parametrize('field', ['rd', 'dt'])
def test_demo_photo_policy_refuses_unlisted_attribute_metadata(field):
    from heti_wallet.errors import WalletError
    from heti_wallet.holder import DEMO_IDENTITY_SCHEMA, _disclosure_args
    sample = {'a': {'d': 'digest', 'u': 'nonce', 'i': 'holder', field: 'private-metadata',
        **{name: {'d': 'digest', 'u': 'nonce', 'value': name}
           for name in ('givenName', 'familyName', 'birthDate', 'facialImageProof')}}}
    with pytest.raises(WalletError) as caught:
        _disclosure_args(DEMO_IDENTITY_SCHEMA, sample, 'photo-without-birthdate')
    assert caught.value.code == 'e.input.range.disclosure-claims.f'


def test_core_compact_policy_refuses_non_digest_presentation_registry():
    from heti_wallet.errors import WalletError
    from heti_wallet.holder import _disclosure_args
    sample = json.loads((DATA / 'sedi-core.example.json').read_text())
    sample['r'] = sample['r']['d']
    sample['a']['rd'] = 'private-metadata'
    with pytest.raises(WalletError) as caught:
        _disclosure_args(CORE_SCHEMA_SAID, sample, 'compact')
    assert caught.value.code == 'e.input.range.disclosure-claims.f'


def test_core_compact_policy_accepts_digest_presentation_registry():
    from keri.core import Diger
    from heti_wallet.holder import _disclosure_args
    sample = json.loads((DATA / 'sedi-core.example.json').read_text())
    sample['r'] = sample['r']['d']
    sample['a']['rd'] = Diger(ser=b'presentation registry').qb64
    sample['a']['primary'] = False  # a shareable copy; Sam's vector is Guy's management copy
    assert _disclosure_args(CORE_SCHEMA_SAID, sample, 'compact') == {'conceal': ['a']}


@pytest.mark.parametrize('missing', ['over13', 'over21', 'issuedDate', 'expirationDate'])
def test_age_policy_refuses_missing_published_block(missing):
    from heti_wallet.errors import WalletError
    from heti_wallet.holder import _disclosure_args
    sample = _age_sample()
    sample['A'] = [block for block in sample['A'] if not isinstance(block, dict) or missing not in block]
    with pytest.raises(WalletError):
        _disclosure_args(AGE_SCHEMA_SAID, sample, 'over-21')


async def test_reordered_aggregate_selects_age_over_21_by_label(tmp_path):
    from heti_wallet.holder import _sad
    async with wallet_fixture(tmp_path) as f:
        original = _sad(f.age.acdc)
        names = list(AGE_THRESHOLDS)
        names.remove('over21')
        names.insert(0, 'over21')
        reordered = await f.registry.issue(schema=AGE_SCHEMA_SAID,
            aggregate=age_aggregate(names),
            issuee=f.wallet.facet.aid,
            edge={'coreIdentity': {'n': original['e']['coreIdentity']['n'], 's': CORE_SCHEMA_SAID,
                                   'o': AGE_OPERATORS}},
            rules={'l': 'The age assertion follows SEDI governance rules.'}, compact_rules=True)
        sad = _sad(reordered.acdc)
        selected = next(i for i, block in enumerate(sad['A'])
                        if isinstance(block, dict) and 'over21' in block)
        assert selected == 4  # after the AGID, the issuee and Sam's two date blocks
        await f.wallet.decide(f.wallet.receive(f.issuer.grant(
            issuance=reordered, recipient=f.wallet.facet.aid)), 'admit')
        preview = f.wallet.preview(sad['d'], 'over-21', f.verifier.aid)
        result = await f.verifier.admit(grant=base64.b64decode(preview['grant']), recency=0.001)
        disclosed = _sad(result.acdc)
        assert disclosed['A'][selected]['over21'] is True
        assert all(isinstance(block, str) for i, block in enumerate(disclosed['A'])
                   if i not in (0, 1, selected))


async def test_age_fixture_does_not_label_demo_identity_as_published_core(tmp_path):
    from heti_wallet.holder import _sad
    async with wallet_fixture(tmp_path) as fixture:
        linked_said = _sad(fixture.age.acdc)['e']['coreIdentity']['n']
        assert linked_said != _sad(fixture.identity.acdc)['d']
        assert linked_said == fixture.unverified_core_said


def test_core_primary_is_envelope_and_must_be_a_boolean():
    """Sam Smith's Core carries primary; it is never revealed by a level (@ir7w5etd)."""
    from heti_wallet.errors import WalletError
    from heti_wallet.holder import DISCLOSURE_POLICIES, _disclosure_args
    sample = json.loads((DATA / 'sedi-core.example.json').read_text())
    sample['r'] = sample['r']['d']
    sample['a']['primary'] = False  # a shareable copy
    assert all('primary' not in labels
               for labels in DISCLOSURE_POLICIES[CORE_SCHEMA_SAID]['levels'].values())
    assert _disclosure_args(CORE_SCHEMA_SAID, sample, 'voter-roll')['conceal'][0] == 'a/middleName'
    sample['a']['primary'] = 'yes'
    with pytest.raises(WalletError) as caught:
        _disclosure_args(CORE_SCHEMA_SAID, sample, 'compact')
    assert caught.value.code == 'e.input.range.disclosure-claims.f'


@pytest.mark.parametrize('level', ['compact', 'voter-roll'])
def test_a_management_core_is_never_disclosed(level):
    """Codex on #3: primary is a plain field, so it travels with an expanded Core; a true one is
    the SMAID's management copy, which only the State should see (@ir7w5etd)."""
    from heti_wallet.errors import WalletError
    from heti_wallet.holder import MANAGEMENT_CORE, _disclosure_args
    sample = json.loads((DATA / 'sedi-core.example.json').read_text())
    sample['r'] = sample['r']['d']
    assert sample['a']['primary'] is True  # Sam's vector for Guy is his management copy
    with pytest.raises(WalletError) as caught:
        _disclosure_args(CORE_SCHEMA_SAID, sample, level)
    assert caught.value.code == MANAGEMENT_CORE == 'e.rule.disclosure.management-core.f'


def test_a_core_without_primary_cannot_be_shown_to_be_shareable():
    """Codex on #3: absence is not false; the guard fails closed (@ir7w5etd)."""
    from heti_wallet.errors import WalletError
    from heti_wallet.holder import _disclosure_args
    sample = json.loads((DATA / 'sedi-core.example.json').read_text())
    sample['r'] = sample['r']['d']
    del sample['a']['primary']
    with pytest.raises(WalletError) as caught:
        _disclosure_args(CORE_SCHEMA_SAID, sample, 'voter-roll')
    assert caught.value.code == 'e.input.range.disclosure-claims.f'


def test_the_page_lists_primary_because_it_travels():
    """Codex on #3: a plain primary rides with an expanded Core, so the page names it."""
    from heti_wallet import requests as presentation
    assert presentation.disclosed({'a': {'d': 'E', 'primary': False,
                                         'givenName': {'d': 'E', 'u': 'n', 'value': 'Guy'},
                                         'familyName': 'Ewithheld'}}) == \
        {'primary': False, 'givenName': 'Guy'}


def test_a_wards_core_with_its_guardians_group_is_not_disclosed():
    """The Core policy names only utahAgent; a ward's guardianship links are never disclosed."""
    from heti_wallet.errors import WalletError
    from heti_wallet.holder import _disclosure_args
    sample = json.loads((DATA / 'sedi-core.example.json').read_text())
    sample['r'] = sample['r']['d']
    sample['a']['primary'] = False
    sample['e']['guardians'] = {'d': 'E', 'u': 'n', 'o': 'OR', 'first': {'d': 'E', 'u': 'n',
                                'n': 'E', 's': 'E', 'o': 'NI2I'}}
    with pytest.raises(WalletError) as caught:
        _disclosure_args(CORE_SCHEMA_SAID, sample, 'voter-roll')
    assert caught.value.code == 'e.input.range.disclosure-sections.f'


def test_sams_core_vector_carries_di2i():
    assert json.loads((DATA / 'sedi-core.example.json').read_text())['e']['utahAgent']['o'] == 'DI2I'


@pytest.mark.parametrize('operator', ['DI2I', 'I2I'])
def test_a_core_under_either_issuee_operator_is_disclosed(operator):
    """Sam's vectors and the demo carry DI2I; heti verified either before admission (@2j2nu8sd)."""
    from heti_wallet.holder import _disclosure_args
    assert _disclosure_args(CORE_SCHEMA_SAID, _core_sample(operator), 'compact') == {'conceal': ['a']}


@pytest.mark.parametrize('operator', ['NI2I', 'DI1I', ['DI2I'], ['I2I', 'DI2I'], ''])
def test_a_core_under_any_other_operator_is_not_disclosed(operator):
    from heti_wallet.errors import WalletError
    from heti_wallet.holder import _disclosure_args
    with pytest.raises(WalletError) as caught:
        _disclosure_args(CORE_SCHEMA_SAID, _core_sample(operator), 'compact')
    assert caught.value.code == 'e.input.range.disclosure-sections.f'


def test_sams_own_age_vector_naming_di1i_is_not_disclosed():
    """His Age names DI1I, which nothing implements; the demo's Ages carry E1E and NI2I only."""
    from heti_wallet.errors import WalletError
    from heti_wallet.holder import _disclosure_args
    sample = json.loads((DATA / 'sedi-age.example.json').read_text())
    sample['r'] = sample['r']['d']
    assert sample['e']['coreIdentity']['o'] == ['E1E', 'DI1I', 'NI2I']
    with pytest.raises(WalletError) as caught:
        _disclosure_args(AGE_SCHEMA_SAID, sample, 'over-21')
    assert caught.value.code == 'e.input.range.disclosure-sections.f'


def test_an_age_carrying_a_utah_agent_edge_is_not_disclosed():
    """Sam's Age may carry an optional utahAgent edge; the Age policy names coreIdentity alone."""
    from heti_wallet.errors import WalletError
    from heti_wallet.holder import _disclosure_args
    sample = _age_sample()
    sample['e']['utahAgent'] = {'d': 'E', 'u': 'n', 'n': 'E', 's': 'E', 'o': 'DI2I'}
    with pytest.raises(WalletError) as caught:
        _disclosure_args(AGE_SCHEMA_SAID, sample, 'over-21')
    assert caught.value.code == 'e.input.range.disclosure-sections.f'
