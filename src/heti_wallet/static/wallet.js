import {Key, signRequest} from './fiki/index.js';

const $ = id => document.getElementById(id);
let key, selected, preview;
let disclosureVersion = 0;
const FILE_ERROR = 'e.input.wallet.file.f';
const encoder = new TextEncoder();
const show = (id, value) => { $(id).textContent = typeof value === 'string' ? value : JSON.stringify(value, null, 2); };
const invalidate = () => { disclosureVersion += 1; preview = null; $('present').disabled = true; show('preview-bytes', ''); show('presented-bytes', ''); };
async function api(path, method = 'GET', data, raw = false) {
  const url = new URL(`/v1/holder/${path}`, location.origin).href;
  const body = data === undefined ? undefined : raw ? data : encoder.encode(JSON.stringify(data));
  const headers = await signRequest({key, method, url, body});
  if (body) headers['Content-Type'] = raw ? 'application/octet-stream' : 'application/json';
  const response = await fetch(url, {method, headers, body, redirect: 'error'});
  const result = await response.json();
  if (!response.ok) throw new Error(`${result.code || result.title}: ${result.description || result.message || 'The request was refused.'}`);
  return result;
}
function action(id, fn) {
  $(id).addEventListener('click', async () => {
    $(id).disabled = true;
    try { await fn(); show('status', 'Ready.'); }
    catch (error) { show('status', error.message); }
    finally { $(id).disabled = id === 'present' ? !preview : false; }
  });
}
function button(label, handler) {
  const element = document.createElement('button'); element.textContent = label;
  element.addEventListener('click', async () => {
    element.disabled = true;
    try { await handler(); show('status', 'Ready.'); }
    catch (error) { show('status', error.message); }
    finally { element.disabled = false; }
  });
  return element;
}
function renderCredential(credential) {
  show('detail', credential);
  $('blocks').replaceChildren();
  for (const block of credential.blocks) {
    const article = document.createElement('article');
    const heading = document.createElement('h3'); heading.textContent = block.name;
    const value = document.createElement('pre');
    value.textContent = block.withheld ? 'Withheld — this block contains a commitment only.' : JSON.stringify(block.value, null, 2);
    article.append(heading, value); $('blocks').append(article);
  }
}
async function refresh() {
  const inbox = await api('inbox');
  $('inbox').replaceChildren();
  for (const item of inbox.items || inbox.inbox || inbox) {
    const row = document.createElement('div'); row.textContent = item.id;
    for (const decision of ['admit', 'spurn']) row.append(button(decision === 'admit' ? 'Admit' : 'Spurn', async () => {
      await api(`inbox/${encodeURIComponent(item.id)}`, 'POST', {decision}); await refresh();
    }));
    $('inbox').append(row);
  }
  const credentials = await api('credentials');
  $('credentials').replaceChildren();
  for (const item of credentials.credentials || credentials) {
    const said = typeof item === 'string' ? item : item.said;
    const row = document.createElement('div');
    $('credentials').append(row);
    row.append(button(said, async () => {
      selected = said; invalidate(); renderCredential(await api(`credentials/${encodeURIComponent(said)}`)); $('detail-panel').hidden = false;
    }));
    if (item.used) {
      const note = document.createElement('span'); note.textContent = ' (copy presented before)';
      row.append(note);
    }
  }
}
$('pair').addEventListener('submit', async event => {
  event.preventDefault();
  try {
    key ||= await Key.generate();
    await api('pair', 'POST', {code: $('code').value, aid: key.aid});
    $('code').value = ''; $('pair').hidden = true; $('wallet').hidden = false;
    show('status', 'Paired. Your session key stays in this page.');
    await refresh();
  } catch (error) { show('status', error.message); }
});
action('identity', async () => show('identity-result', await api('identity', 'POST', {})));
action('copies', async () => show('copies-result', await api('copies', 'POST', {count: Number($('copy-count').value)})));
action('registries', async () => show('identity-result', await api('registries', 'POST', {count: Number($('count').value)})));
action('receive', async () => {
  const file = $('grant').files[0];
  if (!file || file.size > 1048576) throw new Error(`${FILE_ERROR}: Choose a grant file no larger than 1 MiB.`);
  await api('inbox', 'POST', new Uint8Array(await file.arrayBuffer()), true); await refresh();
});
action('refresh', refresh);
action('recheck', async () => show('detail', await api(`credentials/${encodeURIComponent(selected)}/recheck`, 'POST', {})));
$('level').addEventListener('change', invalidate);
$('recipient').addEventListener('input', invalidate);
action('preview', async () => {
  invalidate();
  const version = disclosureVersion;
  const result = await api(`credentials/${encodeURIComponent(selected)}/preview`, 'POST', {level: $('level').value, recipient: $('recipient').value});
  if (version !== disclosureVersion) return;
  preview = result; show('preview-bytes', atob(result.grant)); $('present').disabled = false;
});
action('present', async () => {
  const current = preview; preview = null;
  const result = await api('present', 'POST', {token: current.token});
  show('presented-bytes', atob(result.grant));
});

// --- answering a verifier's signed request (this.i @79df3rjz, @7d02ufq3) ---
// Whatever is decoded here is untrusted text; the holder service bounds and verifies it.
let request, requestPreview, stream, scanning = false;
const canvas = document.createElement('canvas');
const detector = 'BarcodeDetector' in window ? new window.BarcodeDetector({formats: ['qr_code']}) : null;
async function decode(source, width, height) {
  if (detector) {
    try { const found = await detector.detect(source); if (found.length) return found[0].rawValue; }
    catch (error) { /* fall through to jsQR */ }
  }
  canvas.width = width; canvas.height = height;
  const context = canvas.getContext('2d', {willReadFrequently: true});
  context.drawImage(source, 0, 0, width, height);
  const pixels = context.getImageData(0, 0, width, height);
  const found = window.jsQR(pixels.data, width, height, {inversionAttempts: 'attemptBoth'});
  return found ? found.data : null;
}
function stopCamera() {
  scanning = false;
  if (stream) for (const track of stream.getTracks()) track.stop();
  stream = null; $('camera').hidden = true; $('stop-scan').hidden = true; $('scan').hidden = false;
}
function definition(term, value) {
  const dt = document.createElement('dt'); dt.textContent = term;
  const dd = document.createElement('dd'); dd.textContent = typeof value === 'string' ? value : JSON.stringify(value);
  $('request-disclosed').append(dt, dd);
}
async function readRequest(text) {
  stopCamera();
  request = null; requestPreview = null;
  $('request-panel').hidden = true; $('request-disclosure').hidden = true; $('answer-panel').hidden = true;
  const summary = await api('requests', 'POST', {payload: text});
  request = summary;
  $('request-verifier').textContent = `${summary.verifier.name} (${summary.verifier.aid})`;
  $('request-packet').hidden = !summary.packet;
  $('request-election').textContent = summary.election || '';
  $('request-packet-id').textContent = summary.packet || '';
  $('request-asks').textContent = summary.disclose.join(', ');
  $('request-credential').replaceChildren(...summary.credentials.map(said => {
    const option = document.createElement('option'); option.value = said; option.textContent = said; return option;
  }));
  $('request-panel').hidden = false;
  show('status', 'The request is signed by a verifier you trust. Review what it asks for.');
}
async function scanFrame() {
  if (!scanning) return;
  const video = $('camera');
  if (video.readyState >= 2 && video.videoWidth) {
    const text = await decode(video, video.videoWidth, video.videoHeight);
    if (text) { try { await readRequest(text); } catch (error) { show('status', error.message); } return; }
  }
  setTimeout(scanFrame, 200);
}
action('scan', async () => {
  stream = await navigator.mediaDevices.getUserMedia({video: {facingMode: 'environment'}, audio: false});
  $('camera').srcObject = stream; $('camera').hidden = false; await $('camera').play();
  $('scan').hidden = true; $('stop-scan').hidden = false; scanning = true;
  show('status', 'Hold the code up to the camera.'); scanFrame();
});
action('stop-scan', async () => stopCamera());
$('qr-image').addEventListener('change', async () => {
  const file = $('qr-image').files[0];
  try {
    if (!file || file.size > 8388608) throw new Error(`${FILE_ERROR}: Choose an image no larger than 8 MiB.`);
    const bitmap = await createImageBitmap(file);
    const text = await decode(bitmap, bitmap.width, bitmap.height);
    if (!text) throw new Error(`${FILE_ERROR}: No QR code could be read from that image.`);
    await readRequest(text);
  } catch (error) { show('status', error.message); }
});
action('read-request', async () => readRequest($('request-text').value.trim()));
$('request-credential').addEventListener('change', () => { requestPreview = null; $('request-disclosure').hidden = true; });
action('request-preview', async () => {
  requestPreview = null; $('request-disclosure').hidden = true;
  const result = await api(`requests/${encodeURIComponent(request.token)}/preview`, 'POST', {said: $('request-credential').value});
  requestPreview = result;
  $('request-disclosed').replaceChildren();
  for (const [name, value] of Object.entries(result.disclosed)) definition(name, value);
  for (const [name, value] of Object.entries(result.conveyed || {})) definition(`${name} (carried with it, from the issuer's own credential)`, value);
  $('request-disclosure').hidden = false;
});
action('approve', async () => {
  const current = requestPreview; requestPreview = null; $('request-disclosure').hidden = true;
  const result = await api(`requests/${encodeURIComponent(request.token)}/answer`, 'POST', {preview: current.token});
  $('answer-summary').textContent = result.receipt
    ? `The clerk receipted packet ${result.receipt.packet} at ${result.receipt.heldAt}. The exchange is sealed in your key history at event ${result.seal.sn}.`
    : `Presented. The exchange is sealed in your key history at event ${result.seal.sn}.`;
  show('answer-detail', result); $('answer-panel').hidden = false;
  await refresh();
});

// Branding is public configuration. It carries no controller authority.
const brand = await (await fetch('/branding.json', {redirect: 'error'})).json();
if (typeof brand.name === 'string') { show('brand-name', brand.name); document.title = brand.name; }
if (typeof brand.logo === 'string' && brand.logo.startsWith('/static/') && !brand.logo.includes('..')) {
  $('brand-logo').src = brand.logo; $('brand-logo').alt = brand.name || 'Wallet';
}
const colorTokens = ['bg', 'surface', 'text', 'on-surface', 'muted', 'primary', 'on-primary', 'accent', 'strong', 'border'];
for (const token of colorTokens) {
  const color = brand.colors?.[token];
  if (typeof color === 'string' && /^#[0-9a-f]{6}$/i.test(color)) document.documentElement.style.setProperty(`--bk-${token}`, color);
}
