"""The presenter's phone-wallet page at /stage (@2lyc2feg)."""
import asyncio
import json
import re
import socket
from contextlib import asynccontextmanager
from pathlib import Path

from falcon import testing
import pytest
from heti.anchored import produce
from playwright.async_api import async_playwright, expect

from heti_wallet.app import create_app
from heti_wallet.errors import WalletError
from heti_wallet.holder import AGE_SCHEMA
from tests.fixtures import (AGE_OPERATORS, CORE_SCHEMA_SAID, age_aggregate, age_schema,
                            wallet_fixture)

STATIC = Path(__file__).parents[1] / 'src/heti_wallet/static'
CLERK = 'Salt Lake County Clerk'


class Idle:
    """No holder behaviour is needed to serve a static page."""


def test_the_stage_page_is_served_at_its_own_route_and_the_operator_page_is_unchanged():
    client = testing.TestClient(create_app(Idle(), port=7433, pairing_code='code'))
    stage = client.simulate_get('/stage', host='127.0.0.1:7433')
    assert stage.status_code == 200
    assert stage.headers['content-type'].startswith('text/html')
    assert '/static/stage.js' in stage.text
    assert 'Content-Security-Policy' in stage.headers
    operator = client.simulate_get('/', host='127.0.0.1:7433')
    assert operator.text == (STATIC / 'index.html').read_text()


ISSUER = 'E' + 'C' * 43


def test_known_issuer_names_are_public_read_only_configuration():
    client = testing.TestClient(create_app(Idle(), port=7433, pairing_code='code',
                                           issuer_names={ISSUER: 'State of Utah (demo)'}))
    served = client.simulate_get('/issuers.json', host='127.0.0.1:7433')
    assert served.status_code == 200 and served.json == {ISSUER: 'State of Utah (demo)'}
    assert client.simulate_post('/issuers.json', host='127.0.0.1:7433').status_code in (401, 405)
    empty = testing.TestClient(create_app(Idle(), port=7433, pairing_code='code'))
    assert empty.simulate_get('/issuers.json', host='127.0.0.1:7433').json == {}


@pytest.mark.parametrize('names', [
    [], {'Ebad': 'Name'}, {ISSUER: ''}, {ISSUER: 'x' * 81}, {ISSUER: 'bad\nname'}, {ISSUER: 7},
    {('E' + chr(65 + n % 26) * 43): 'Name' for n in range(26)} | {f'E{n:043d}': 'N' for n in range(40)},
])
def test_malformed_issuer_names_are_refused(names):
    with pytest.raises(WalletError) as caught:
        create_app(Idle(), port=7433, pairing_code='code', issuer_names=names)
    assert caught.value.code == 'e.input.format.issuer-names.f'


def test_the_glyphs_carry_their_licences():
    glyphs = STATIC / 'stage/glyphs'
    for name in ('identity', 'identity.address', 'identity.age', 'misc.file'):
        assert (glyphs / f'{name}.svg').is_file()
    assert 'Phosphor' in (glyphs / 'licenses/phosphor.MIT.txt').read_text()
    assert 'Apache License' in (glyphs / 'licenses/material-symbols.Apache-2.0.txt').read_text()
    assert 'Phosphor Icons' in (glyphs / 'ATTRIBUTION.md').read_text()


@asynccontextmanager
async def served(wallet, code, viewport=(1280, 960), issuer_names=None, query=''):
    sock = socket.socket()
    sock.bind(('127.0.0.1', 0))
    port = sock.getsockname()[1]
    import uvicorn
    server = uvicorn.Server(uvicorn.Config(create_app(wallet, port=port, pairing_code=code,
                                                      issuer_names=issuer_names),
                                           host='127.0.0.1', port=port,
                                           log_level='critical', access_log=False))
    task = asyncio.create_task(server.serve(sockets=[sock]))
    try:
        async with async_playwright() as playwright:
            browser = await playwright.chromium.launch()
            page = await browser.new_page(viewport={'width': viewport[0], 'height': viewport[1]})
            await page.goto(f'http://127.0.0.1:{port}/stage{query}')
            await page.locator('#code').fill(code)
            await page.get_by_role('button', name='Pair', exact=True).click()
            await expect(page.locator('#home')).to_be_visible()
            await expect(page.locator('#pair')).to_be_hidden()
            yield page
            await browser.close()
    finally:
        server.should_exit = True
        await task
        sock.close()


async def _age_to(f, aid):
    age = await f.registry.issue(schema=f.box.learn_schema(raw=age_schema()),
        aggregate=age_aggregate(), issuee=aid,
        edge={'coreIdentity': {'n': f.unverified_core_said, 's': CORE_SCHEMA_SAID,
                               'o': AGE_OPERATORS}},
        rules={'l': 'The age assertion follows SEDI governance rules.'}, compact_rules=True)
    return f.issuer.grant(issuance=age, recipient=aid)


async def test_copies_of_one_schema_show_as_one_card_with_a_copies_note(tmp_path):
    async with wallet_fixture(tmp_path) as f:
        await f.wallet.registries(1)
        for copy in await f.wallet.copies(2):
            await f.wallet.decide(f.wallet.receive(await _age_to(f, copy['aid'])), 'admit')
        assert sum(row['schema'] == AGE_SCHEMA for row in f.wallet.credentials()) == 2
        async with served(f.wallet, 'stage-copies', issuer_names={f.issuer.aid: 'State of Utah (demo)'}) as page:
            cards = page.locator('#cards .card')
            await expect(cards).to_have_count(1)
            await expect(cards.first).to_contain_text('Age')
            await expect(cards.first).to_contain_text('2 unlinked permutations')
            await expect(cards.first.locator('.issuer')).to_have_text('Issued by State of Utah (demo)')
            said = f.wallet.credentials()[0]['said']
            pill = await cards.first.locator('.said').text_content()
            assert said not in pill and pill.endswith(said[-4:]) and pill.startswith(said[:6])



async def test_the_stage_url_can_claim_a_larger_pool_of_permutations(tmp_path):
    # @7wq5hppl: the harness asks for 50; a claim below the real count, or not a whole number,
    # is ignored and the true count shows.
    async with wallet_fixture(tmp_path) as f:
        await f.wallet.registries(1)
        for copy in await f.wallet.copies(2):
            await f.wallet.decide(f.wallet.receive(await _age_to(f, copy['aid'])), 'admit')
        for query, shown in (('?pool=50', '50 unlinked permutations'),
                             ('?pool=1', '2 unlinked permutations'),
                             ('?pool=lots', '2 unlinked permutations')):
            async with served(f.wallet, f'stage-claim{len(query)}', query=query) as page:
                await expect(page.locator('#cards .card').first).to_contain_text(shown)

def _qr_png(text):
    import io

    import segno
    out = io.BytesIO()
    segno.make(text, error='m', micro=False).save(out, kind='png', scale=6, border=4)
    return out.getvalue()


async def _upload(page, text, name='packet.png'):
    await page.locator('#more').click()
    async with page.expect_file_chooser() as chooser:
        await page.get_by_role('menuitem', name='Upload QR image').click()
    await (await chooser.value).set_files({'name': name, 'mimeType': 'image/png',
                                           'buffer': _qr_png(text)})


async def test_a_scanned_packet_is_shared_without_a_copy_choice_and_its_receipt_joins_the_stack(
        tmp_path, monkeypatch):
    from tests.clerk import CORE_VALUES, Clerk, admitted_core

    async with wallet_fixture(tmp_path) as f:
        monkeypatch.setattr(produce.OwnFacet, 'oobis', property(lambda self: (
            f'http://127.0.0.1:{f.oobi_port}/oobi/{self.aid}/controller',)))
        clerk = await Clerk(f).setup()
        f.wallet.client = clerk.client()
        schema, _ = await admitted_core(f)
        text, _ = clerk.mint(schema=schema, election='UT-2026-GEN', packet='PKT-417')
        forged, _ = clerk.mint(schema=schema, tamper=lambda request: request.update(election='UT-9'))
        async with served(f.wallet, 'stage-ballot') as page:
            await expect(page.locator('#title')).to_have_text('Wallet')
            await expect(page.locator('#holder')).to_have_text(
                f"{CORE_VALUES['givenName']} {CORE_VALUES['familyName']}")
            await expect(page.locator('#cards .card')).to_have_count(1)
            await expect(page.locator('#cards .card')).to_contain_text('Utah SEDI ID')
            await expect(page.locator('#cards .card')).to_contain_text(CORE_VALUES['birthDate'])
            # A birth date carried as a full timestamp is shown as its date alone (Daniel,
            # 2026-11-14); the credential and what is shared are unchanged.
            assert await page.evaluate(
                "window.stageDate('1990-02-03T00:00:00.000000+00:00')") == '1990-02-03'
            assert await page.evaluate("window.stageDate('1990-02-03')") == '1990-02-03'
            assert await page.evaluate("window.stageDate('not a date')") == 'not a date'
            await expect(page.locator('#cards .card .issuer')).to_have_text(
                f'Issued by {f.issuer.aid[:6]}…{f.issuer.aid[-4:]} · demo')

            # An untrusted verifier: refused before anything is previewed.
            f.wallet.verifiers = {}
            await _upload(page, text)
            sheet = page.locator('#refusal')
            await expect(sheet).to_be_visible()
            await expect(sheet).to_contain_text("This request isn't from an organization your wallet "
                                                'trusts. Nothing was shared.')
            await expect(sheet.locator('.code')).to_have_text('e.rule.presentation-request.verifier.f')
            await sheet.get_by_role('button', name='Close').click()
            await expect(sheet).to_be_hidden()

            f.wallet.verifiers = {clerk.facet.aid: CLERK}
            await _upload(page, forged, 'forged.png')
            await expect(sheet).to_contain_text('This code was altered after it was signed.')
            await sheet.get_by_role('button', name='Close').click()

            # The verifier's refusal is read from its named code, without a live voter mismatch.
            async def voter(route):
                await route.fulfill(status=409, content_type='application/problem+json', body=json.dumps({
                    'code': 'e.party.verifier.refused.f',
                    'title': 'The verifier refused the presentation: e.proof.presentation.voter.f.',
                    'detail': 'The verifier refused the presentation: e.proof.presentation.voter.f.'}))
            await page.route('**/answer', voter)
            await _upload(page, text)
            request = page.locator('#request')
            await expect(request).to_be_visible()
            await request.get_by_role('button', name='Share').click()
            await expect(sheet).to_contain_text(f'{CLERK} refused: this packet was mailed to a '
                                                'different voter. Nothing was recorded for this packet.')
            await sheet.get_by_role('button', name='Close').click()
            await page.unroute('**/answer')

            await _upload(page, text)
            await expect(request).to_be_visible()
            await expect(request).to_contain_text(f'{CLERK} asks for')
            await expect(request).to_contain_text('from your Utah SEDI ID')
            await expect(request).to_contain_text('Ballot packet for election UT-2026-GEN')
            for label, name in (('Given name', 'givenName'), ('Family name', 'familyName'),
                                ('Date of birth', 'birthDate')):
                await expect(request).to_contain_text(label)
                await expect(request).to_contain_text(CORE_VALUES[name])
            for name in ('middleName', 'nameSuffix', 'facialImageProof', 'legalPresenceStatus'):
                await expect(request).not_to_contain_text(CORE_VALUES[name])
            assert await page.locator('select').count() == 0
            await page.screenshot(path='/tmp/subagent-stagepage-request.png')
            await request.get_by_role('button', name='Share').click()
            done = page.locator('#done')
            await expect(done).to_contain_text(f'Shared with {CLERK}. Receipt saved.')
            await done.get_by_role('button', name='Done').click()
            receipt = page.locator('#cards .card', has_text='Ballot packet receipt')
            await expect(receipt).to_have_count(1)
            await expect(receipt).to_contain_text('PKT-417')
            await expect(receipt).to_contain_text('UT-2026-GEN')
            # The ID the receipt rests on steps back, so the two read as two cards (Daniel).
            sedi = page.locator('#cards .card', has_text='Utah SEDI ID')
            await expect(sedi).to_have_class(re.compile(r'\breceded\b'))
            await expect(receipt).not_to_have_class(re.compile(r'\breceded\b'))
            widths = await page.evaluate('''() => [...document.querySelectorAll('#cards .card')]
                .map(card => [card.textContent.includes('Ballot packet receipt'),
                              card.textContent.includes('Utah SEDI ID'),
                              card.getBoundingClientRect().width])''')
            receipt_width = next(w for is_receipt, _, w in widths if is_receipt)
            sedi_width = next(w for _, is_sedi, w in widths if is_sedi)
            assert abs(sedi_width / receipt_width - 0.9) < 0.02
            await page.screenshot(path='/tmp/heti-wallet-stage-receipt.png')
        assert len(clerk.answers) == 1


async def _inside(page, selector, frame):
    box, outer = await page.locator(selector).bounding_box(), await page.locator(frame).bounding_box()
    view = page.viewport_size
    assert box is not None and box['height'] > 0, selector
    for edge in (outer, {'x': 0, 'y': 0, 'width': view['width'], 'height': view['height']}):
        assert edge['x'] <= box['x'] and box['x'] + box['width'] <= edge['x'] + edge['width'], (selector, box, edge)
        assert edge['y'] <= box['y'] and box['y'] + box['height'] <= edge['y'] + edge['height'], (selector, box, edge)


@pytest.mark.parametrize('viewport', [(390, 844), (1280, 720), (1280, 960)])
async def test_the_request_sheet_keeps_its_buttons_on_the_phone_screen(tmp_path, monkeypatch, viewport):
    from tests.clerk import Clerk, admitted_core

    async with wallet_fixture(tmp_path) as f:
        monkeypatch.setattr(produce.OwnFacet, 'oobis', property(lambda self: (
            f'http://127.0.0.1:{f.oobi_port}/oobi/{self.aid}/controller',)))
        clerk = await Clerk(f).setup()
        f.wallet.verifiers = {clerk.facet.aid: 'Utah County Elections'}
        f.wallet.client = clerk.client()
        schema, _ = await admitted_core(f)
        text, _ = clerk.mint(schema=schema, election='UT-2026-GEN', packet='PKT-417')
        async with served(f.wallet, 'stage-fit', viewport) as page:
            await expect(page.locator('#cards .card')).to_have_count(1)
            await _inside(page, '#scan', '.screen')
            await _upload(page, text)
            await expect(page.locator('#request')).to_be_visible()
            await page.wait_for_timeout(400)  # past the sheet's rise
            for selector in ('#share', '#decline', '#request-heading'):
                await _inside(page, selector, '.screen')
            await page.screenshot(path=f'/tmp/subagent-stagepage-request-{viewport[0]}x{viewport[1]}.png')
            # Longer content than any demo request carries still leaves the buttons reachable.
            await page.evaluate('''() => {
                const more = document.getElementById('request-more'); more.open = true;
                for (let n = 0; n < 24; n++) {
                    const dt = document.createElement('dt'); dt.textContent = 'Carried ' + n;
                    const dd = document.createElement('dd'); dd.textContent = 'a long carried value ' + n;
                    document.getElementById('request-carried').append(dt, dd);
                }
            }''')
            for selector in ('#share', '#decline', '#request-heading'):
                await _inside(page, selector, '.screen')
            await page.screenshot(path=f'/tmp/subagent-stagepage-request-{viewport[0]}x{viewport[1]}-overflow.png')


def test_the_residence_card_is_styled_as_secondary():
    # Daniel, 2026-11-14: the Residence card should read as a different credential we are not
    # focused on: greyer, about 80% as wide and centred, in a smaller font.
    from pathlib import Path
    root = Path(__file__).resolve().parents[1] / "src" / "heti_wallet" / "static"
    css = (root / "stage.css").read_text()
    rule = css[css.index(".card.secondary {"):].split("}", 1)[0]
    for needed in ("left: 10%", "right: 10%", "font-size"):
        assert needed in rule, needed
    assert "secondary: true" in (root / "stage.js").read_text()
