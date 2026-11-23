"""Real-browser integration, including five independent controller sessions."""
from pathlib import Path


def test_static_page_exists():
    root = Path(__file__).parents[1] / 'src/heti_wallet/static'
    assert (root / 'index.html').is_file()
    assert (root / 'wallet.js').is_file()
    assert (root / 'fiki/index.js').is_file()
    assert 'id="blocks"' in (root / 'index.html').read_text()

import asyncio
import base64
import socket

import pytest
import uvicorn
from playwright.async_api import async_playwright, expect
from tests.fixtures import wallet_fixture


@pytest.mark.parametrize('cold_start', range(5))
async def test_browser_cold_start(tmp_path, cold_start):
    from heti_wallet.app import create_app
    async with wallet_fixture(tmp_path) as fixture:
        sock = socket.socket()
        sock.bind(('127.0.0.1', 0))
        port = sock.getsockname()[1]
        code = f'browser-pairing-code-{cold_start}'
        app = create_app(fixture.wallet, port=port, pairing_code=code,
                         branding={'name': 'Demo wallet', 'logo': '/static/brand/logo.svg',
                                   'colors': {'primary': '#ef8b57'}})
        server = uvicorn.Server(uvicorn.Config(app, host='127.0.0.1', port=port,
                                             log_level='critical', access_log=False))
        task = asyncio.create_task(server.serve(sockets=[sock]))
        try:
            async with async_playwright() as playwright:
                browser = await playwright.chromium.launch()
                page = await browser.new_page()
                await page.add_init_script('''
                    const generate = crypto.subtle.generateKey.bind(crypto.subtle);
                    crypto.subtle.generateKey = async (...args) => {
                        const pair = await generate(...args);
                        window.keyProbe = {extractable: pair.privateKey.extractable};
                        try {
                            await crypto.subtle.exportKey('pkcs8', pair.privateKey);
                            window.keyProbe.exported = true;
                        } catch (error) { window.keyProbe.exported = false; }
                        return pair;
                    };
                ''')
                await page.goto(f'http://127.0.0.1:{port}')
                await expect(page.locator('#brand-name')).to_have_text('Demo wallet')
                await page.locator('#code').fill(code)
                await page.get_by_role('button', name='Pair wallet', exact=True).click()
                await expect(page.locator('#wallet')).to_be_visible()
                assert await page.evaluate('window.keyProbe') == {'extractable': False, 'exported': False}
                assert await page.evaluate('localStorage.length + sessionStorage.length') == 0
                await page.locator('#registries').click()
                for number, grant in enumerate(fixture.grants):
                    await page.locator('#grant').set_input_files({'name': f'grant-{number}.cesr',
                        'mimeType': 'application/octet-stream', 'buffer': grant})
                    await page.locator('#receive').click()
                    await page.get_by_role('button', name='Admit', exact=True).click()
                await expect(page.locator('#credentials button')).to_have_count(2)
                held = fixture.wallet.credentials()
                identity = next(c['said'] for c in held if any(b['name'] == 'givenName' for b in c['blocks']))
                age = next(c['said'] for c in held if c['said'] != identity)
                for level, said in [('compact', identity), ('over-21', age),
                                    ('photo-without-birthdate', identity)]:
                    await page.locator('#credentials').get_by_role('button', name=said, exact=True).click()
                    await expect(page.locator('#detail-panel')).to_be_visible()
                    await expect(page.locator('#blocks article').first).to_be_visible()
                    await page.locator('#level').select_option(level)
                    await page.locator('#recipient').fill(fixture.verifier.aid)
                    await expect(page.locator('#present')).to_be_disabled()
                    async with page.expect_response(lambda r: r.url.endswith('/preview')) as response:
                        await page.locator('#preview').click()
                    preview = await (await response.value).json()
                    await expect(page.locator('#preview-bytes')).not_to_be_empty()
                    async with page.expect_response(lambda r: r.url.endswith('/present')) as response:
                        await page.locator('#present').click()
                    presented = await (await response.value).json()
                    assert preview['grant'] == presented['grant']
                    assert await page.locator('#preview-bytes').text_content() == await page.locator('#presented-bytes').text_content()
                    await fixture.verifier.admit(grant=base64.b64decode(presented['grant']), recency=0.001)
                if cold_start == 0:
                    reached, release = asyncio.Event(), asyncio.Event()
                    async def delayed_preview(route):
                        response = await route.fetch()
                        reached.set()
                        await release.wait()
                        await route.fulfill(response=response)
                    await page.route('**/preview', delayed_preview)
                    await page.locator('#preview').click()
                    await reached.wait()
                    await page.locator('#recipient').fill('changed-recipient')
                    release.set()
                    await expect(page.locator('#preview')).to_be_enabled()
                    await expect(page.locator('#present')).to_be_disabled()
                    await expect(page.locator('#preview-bytes')).to_be_empty()
                    await page.unroute('**/preview')
                    async def withheld_detail(route):
                        await route.fulfill(json={'said': identity, 'blocks': [
                            {'name': '<img src=x onerror=alert(1)>', 'value': 'commitment', 'withheld': True}]})
                    await page.route(f'**/credentials/{identity}', withheld_detail)
                    await page.locator('#credentials').get_by_role('button', name=identity, exact=True).click()
                    await expect(page.locator('#blocks')).to_contain_text('Withheld')
                    await expect(page.locator('#blocks img')).to_have_count(0)
                    await page.unroute(f'**/credentials/{identity}')
                await page.screenshot(path=f'/tmp/heti-wallet-browser-{cold_start}.png', full_page=True)
                await browser.close()
        finally:
            server.should_exit = True
            await task
            sock.close()


def _qr_png(text):
    import io

    import segno
    out = io.BytesIO()
    segno.make(text, error='m', micro=False).save(out, kind='png', scale=6, border=4)
    return out.getvalue()


async def test_the_ballot_packet_is_read_from_an_image_and_answered_in_the_browser(
        tmp_path, monkeypatch):
    """Act 4c's wallet half (@7d02ufq3): the QR arrives as an uploaded image, as the harness feeds it."""
    from heti.anchored import produce
    from heti_wallet.app import create_app
    from tests.clerk import CORE_VALUES, ROLL, Clerk, admitted_core

    async with wallet_fixture(tmp_path) as fixture:
        monkeypatch.setattr(produce.OwnFacet, 'oobis', property(lambda self: (
            f'http://127.0.0.1:{fixture.oobi_port}/oobi/{self.aid}/controller',)))
        clerk = await Clerk(fixture).setup()
        fixture.wallet.verifiers = {clerk.facet.aid: 'Salt Lake County Clerk'}
        fixture.wallet.client = clerk.client()
        schema, core = await admitted_core(fixture)
        text, _ = clerk.mint(schema=schema, election='UT-2026-GEN', packet='PKT-417')
        forged, _ = clerk.mint(schema=schema, tamper=lambda request: request.update(election='UT-9'))
        sock = socket.socket()
        sock.bind(('127.0.0.1', 0))
        port = sock.getsockname()[1]
        app = create_app(fixture.wallet, port=port, pairing_code='ballot-pairing-code')
        server = uvicorn.Server(uvicorn.Config(app, host='127.0.0.1', port=port,
                                             log_level='critical', access_log=False))
        task = asyncio.create_task(server.serve(sockets=[sock]))
        try:
            async with async_playwright() as playwright:
                browser = await playwright.chromium.launch()
                page = await browser.new_page()
                await page.goto(f'http://127.0.0.1:{port}')
                await page.locator('#code').fill('ballot-pairing-code')
                await page.get_by_role('button', name='Pair wallet', exact=True).click()
                await expect(page.locator('#wallet')).to_be_visible()

                await page.locator('#qr-image').set_input_files({'name': 'forged.png',
                    'mimeType': 'image/png', 'buffer': _qr_png(forged)})
                await expect(page.locator('#status')).to_contain_text('e.proof.presentation-request.said.f')
                await expect(page.locator('#request-panel')).to_be_hidden()

                await page.locator('#qr-image').set_input_files({'name': 'packet.png',
                    'mimeType': 'image/png', 'buffer': _qr_png(text)})
                await expect(page.locator('#request-panel')).to_be_visible()
                await expect(page.locator('#request-verifier')).to_contain_text('Salt Lake County Clerk')
                await expect(page.locator('#request-election')).to_have_text('UT-2026-GEN')
                await expect(page.locator('#request-asks')).to_have_text(', '.join(ROLL))
                await page.locator('#request-preview').click()
                await expect(page.locator('#request-disclosure')).to_be_visible()
                disclosed = await page.locator('#request-disclosed').text_content()
                for name in ROLL:
                    assert CORE_VALUES[name] in disclosed
                for name in ('middleName', 'nameSuffix', 'facialImageProof', 'legalPresenceStatus'):
                    assert CORE_VALUES[name] not in disclosed
                await page.locator('#approve').click()
                await expect(page.locator('#answer-summary')).to_contain_text('receipted packet PKT-417')
                await expect(page.locator('#answer-summary')).to_contain_text('sealed in your key history')
                await page.screenshot(path='/tmp/heti-wallet-ballot.png', full_page=True)
                await browser.close()
            assert len(clerk.answers) == 1
        finally:
            server.should_exit = True
            await task
            sock.close()
