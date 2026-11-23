// The presenter's phone-wallet page (this.i @2lyc2feg). It pairs and signs exactly as wallet.js
// does (@zo63aclz, @gmpwnlzf); everything the service returns is rendered with textContent.
import {Key, signRequest} from './fiki/index.js';

const $ = id => document.getElementById(id);
const encoder = new TextEncoder();
let key;

const CORE = 'EN0JtdzBmFuTUzyJG9CXZhtdu-bW0V6L95bsVBzi-cY-';
const RESIDENCE = 'EH5hn7CbtDFxhS3IKioC8P-e4YyZoxqzhRpr4X_e32BD';
const AGE = 'EPqXrwPT6b0_KghrrMuIdmuD68Aytv1XK6jU86EumgJV';
const RECEIPT = 'EHgmOzuf8cbn8ApkJthSRpIbHPVRE66EIfbOm7Detc3g'; // bakobo/schema sedi-ballot-receipt
const TYPES = {
  [CORE]: {title: 'Utah SEDI ID', category: 'identity', glyph: 'identity', rank: 4},
  [AGE]: {title: 'Age', category: 'identity-age', glyph: 'identity.age', rank: 3},
  [RESIDENCE]: {title: 'Utah Residence', category: 'identity-address', glyph: 'identity.address', rank: 2, secondary: true},
  [RECEIPT]: {title: 'Ballot packet receipt', category: 'receipt', glyph: 'misc.file', rank: 0},
};
const OTHER = {title: 'Credential', category: 'other', glyph: 'misc.file', rank: 1};
const LABELS = {givenName: 'Given name', familyName: 'Family name', birthDate: 'Date of birth',
                middleName: 'Middle name', nameSuffix: 'Name suffix', primary: 'Primary copy',
                facialImageProof: 'Photo', over21: 'Over 21', agency: 'Issuing agency'};
const HEADLINE = ['givenName', 'familyName', 'birthDate', 'facialImageProof', 'over21'];

const VERIFIER_UNTRUSTED = 'e.rule.presentation-request.verifier.f';
const REQUEST_SAID = 'e.proof.presentation-request.said.f';
const REQUEST_SIGNATURE = 'e.proof.presentation-request.signature.f';
const REQUEST_EXPIRED = 'e.rule.presentation-request.expired.f';
const REFUSED = 'e.party.verifier.refused.f';
const VOTER = 'e.proof.presentation.voter.f';
const ANSWERED = 'e.state.conflict.presentation.answered.f';
const PAIR_INVALID = 'e.id.invalid.pairing.f';
const PAIRED = 'e.state.conflict.controller.f';
const FILE_ERROR = 'e.input.wallet.file.f';
const NAMED = /\b[ew](?:\.[a-z][a-z0-9-]*)+\.[fr]\b/;

class Refusal extends Error {
  constructor(code, detail) { super(detail); this.code = code; this.detail = detail; }
}

async function api(path, method = 'GET', data) {
  const url = new URL(`/v1/holder/${path}`, location.origin).href;
  const body = data === undefined ? undefined : encoder.encode(JSON.stringify(data));
  const headers = await signRequest({key, method, url, body});
  if (body) headers['Content-Type'] = 'application/json';
  const response = await fetch(url, {method, headers, body, redirect: 'error'});
  let result;
  try { result = await response.json(); } catch { result = null; }
  // A 200 whose body is not a JSON object proves nothing (the hostile pass on #9, p1.1).
  if (response.ok && (result === null || typeof result !== 'object')) throw new Refusal(
    'e.self.unknown.response.f', 'The holder service answered with something that is not JSON.');
  result ||= {};
  if (!response.ok) throw new Refusal(String(result.code || 'e.self.unknown.response.f'),
    String(result.detail || result.title || 'The holder service refused the request.'));
  return result;
}

let issuers = {};
const short = said => typeof said === 'string' && said.length > 12 ? `${said.slice(0, 6)}…${said.slice(-4)}` : String(said ?? '');
const text = (tag, value, className) => {
  const element = document.createElement(tag); element.textContent = value;
  if (className) element.className = className;
  return element;
};
const when = value => {
  const moment = typeof value === 'string' && /^\d{4}-\d{2}-\d{2}T/.test(value) ? new Date(value) : null;
  return moment && !Number.isNaN(moment.getTime())
    ? `${moment.toLocaleString('en-US', {dateStyle: 'medium', timeStyle: 'short', timeZone: 'UTC'})} UTC` : value;
};
const shown = value => value === true ? 'Yes' : value === false ? 'No' : typeof value === 'string' ? value : JSON.stringify(value);
// A birth date the credential carries as a full timestamp reads as its date alone. Display only:
// the credential, and what is shared, keep the issuer's exact value.
const stageDate = value => typeof value === 'string' && /^\d{4}-\d{2}-\d{2}T/.test(value) ? value.slice(0, 10) : value;
window.stageDate = stageDate;

// --- reading blocks ---------------------------------------------------------------------
// A block's value is a claim object {d, u, value}, a plain value, or a digest when withheld.
function claims(credential) {
  const found = {};
  for (const block of credential.blocks || []) {
    if (block.withheld) continue;
    const value = block.value;
    if (value && typeof value === 'object' && !Array.isArray(value)) {
      if ('value' in value) found[block.name] = value.value;
      else for (const [name, inner] of Object.entries(value)) if (name !== 'd' && name !== 'u') found[name] = inner;
    } else found[block.name] = value;
  }
  return found;
}

// --- the card stack ---------------------------------------------------------------------
let order = [];   // schema SAIDs, back to front
let groups = new Map();

function group(credentials) {
  const result = new Map();
  for (const credential of credentials) {
    const entry = result.get(credential.schema) || {schema: credential.schema, items: []};
    entry.items.push(credential); result.set(credential.schema, entry);
  }
  return result;
}

const CLAIMED = (value => /^[0-9]+$/.test(value) && Number.isSafeInteger(Number(value)) ? Number(value) : 0)(
  new URLSearchParams(location.search).get('pool') || '');

function face(entry) {
  const type = TYPES[entry.schema] || OTHER;
  const unspent = entry.items.filter(item => !item.used);
  const receipt = entry.schema === RECEIPT;
  const top = receipt ? entry.items[entry.items.length - 1] : (unspent[0] || entry.items[0]);
  const values = claims(top);
  const card = document.createElement('article');
  // Once a receipt is held it is the news, so the credential it rests on steps back: narrower and
  // greyer, so the two read as two credentials (Daniel, 2026-11-14).
  const receded = !receipt && !type.secondary && groups.has(RECEIPT);
  card.className = `card ${type.category}${type.secondary ? ' secondary' : ''}${receded ? ' receded' : ''}`; card.tabIndex = 0;
  card.dataset.schema = entry.schema;
  const glyph = document.createElement('span'); glyph.className = 'glyph'; glyph.setAttribute('aria-hidden', 'true');
  glyph.style.setProperty('--glyph', `url("/static/stage/glyphs/${type.glyph}.svg")`);
  const head = document.createElement('div'); head.className = 'card-head';
  head.append(glyph, text('h3', type.title));
  const body = document.createElement('dl'); body.className = 'card-body';
  const row = (term, value) => { if (value !== undefined && value !== null && value !== '') body.append(text('dt', term), text('dd', shown(value))); };
  if (receipt) {
    row('Election', values.election); row('Packet', values.packet); row('Held', when(values.heldAt));
  } else {
    const name = [values.givenName, values.familyName].filter(part => typeof part === 'string').join(' ');
    row('Name', name); row('Date of birth', stageDate(values.birthDate));
    if ('over21' in values) row('Over 21', values.over21);
  }
  const foot = document.createElement('div'); foot.className = 'card-foot';
  foot.append(text('span', Object.hasOwn(issuers, top.issuer) ? `Issued by ${issuers[top.issuer]}` : `Issued by ${short(top.issuer)} · demo`, 'issuer'), text('span', short(top.said), 'said'));
  card.append(head, body);
  // @7wq5hppl: /stage?pool=N claims a pool of N, less the copies already presented.
  const pool = Math.max(unspent.length, CLAIMED - (entry.items.length - unspent.length));
  const note = receipt ? (entry.items.length > 1 ? `${entry.items.length} receipts` : '')
    : unspent.length === 0 ? 'Every copy has been presented'
    : pool > 1 ? `${pool} unlinked permutations` : '';
  if (note) card.append(text('p', note, 'copies'));
  card.append(foot);
  const front = () => { order = [...order.filter(schema => schema !== entry.schema), entry.schema]; layout(); };
  card.addEventListener('click', front);
  card.addEventListener('keydown', event => { if (event.key === 'Enter' || event.key === ' ') { event.preventDefault(); front(); } });
  return card;
}

const PEEK = 56;
function layout() {
  const cards = new Map([...$('cards').children].map(card => [card.dataset.schema, card]));
  order.forEach((schema, index) => {
    const card = cards.get(schema);
    card.style.top = `${index * PEEK}px`; card.style.zIndex = String(index + 1);
    card.classList.toggle('front', index === order.length - 1);
    card.setAttribute('aria-current', index === order.length - 1 ? 'true' : 'false');
  });
  const height = order.length ? (order.length - 1) * PEEK + 232 : 0;
  $('cards').style.height = `${height}px`;
}

async function refresh() {
  const listed = await api('credentials');
  groups = group(Array.isArray(listed) ? listed : listed.credentials || []);
  const rank = schema => (TYPES[schema] || OTHER).rank;
  const kept = order.filter(schema => groups.has(schema));
  const fresh = [...groups.keys()].filter(schema => !kept.includes(schema)).sort((a, b) => rank(a) - rank(b));
  // On first load the identity card is in front; anything new afterwards arrives in front.
  order = kept.length ? [...kept, ...fresh] : fresh;
  $('cards').replaceChildren(...order.map(schema => face(groups.get(schema))));
  layout();
  $('empty').hidden = groups.size > 0;
  const core = groups.get(CORE);
  const values = core ? claims(core.items[0]) : {};
  $('holder').textContent = [values.givenName, values.familyName].filter(part => typeof part === 'string').join(' ');
}

// --- sheets -----------------------------------------------------------------------------
const SHEETS = ['request', 'done', 'refusal'];
function sheet(id) {
  for (const other of SHEETS) $(other).hidden = other !== id;
  $('scrim').hidden = !id;
  if (id) $(id).querySelector('button.primary')?.focus();
}
function busy(on) { $('busy').hidden = !on; for (const id of ['scan', 'share', 'decline']) $(id).disabled = on; }

function explain(error, verifier) {
  const who = verifier || 'The verifier';
  const named = error.code === REFUSED ? (String(error.detail).match(NAMED) || [])[0] : undefined;
  switch (error.code) {
    case VERIFIER_UNTRUSTED: return ["This request isn't from an organization your wallet trusts. Nothing was shared.", '', error.code];
    case REQUEST_SAID: return ['This code was altered after it was signed. Nothing was shared.', '', error.code];
    case REQUEST_SIGNATURE: return ["This code's signature doesn't match its sender. Nothing was shared.", '', error.code];
    case REQUEST_EXPIRED: return ['This request has expired. Nothing was shared.', '', error.code];
  }
  if (named === VOTER) return [`${who} refused: this packet was mailed to a different voter. Nothing was recorded for this packet.`, '', named];
  if (named === ANSWERED) return ['This packet has already been answered.', '', named];
  if (error.code === REFUSED) return [`${who} refused this presentation.`, error.detail, named || error.code];
  return ["Your wallet couldn't complete this request.", error.detail, error.code];
}
function refuse(error, verifier) {
  const [headline, detail, code] = explain(error, verifier);
  $('refusal-heading').textContent = headline;
  $('refusal-detail').textContent = detail; $('refusal-detail').hidden = !detail;
  $('refusal-code').textContent = code;
  sheet('refusal');
}

// --- answering a request ----------------------------------------------------------------
let pending = null;
function entryRow(term, value, list) { list.append(text('dt', LABELS[term] || term), text('dd', shown(term === 'birthDate' ? stageDate(value) : value))); }

async function readRequest(payload) {
  stopCamera(); closeMenu(); sheet(null); pending = null; busy(true);
  let verifier;
  try {
    const summary = await api('requests', 'POST', {payload});
    verifier = summary.verifier.name;
    // Every offered copy is unspent and of the requested schema, so the first one answers (@2lyc2feg).
    const preview = await api(`requests/${encodeURIComponent(summary.token)}/preview`, 'POST', {said: summary.credentials[0]});
    pending = {summary, preview};
    $('request-verifier').textContent = verifier;
    $('request-source').textContent = (TYPES[summary.schema] || OTHER).title;
    const disclosed = preview.disclosed || {};
    $('request-disclosed').replaceChildren(); $('request-carried').replaceChildren();
    for (const name of HEADLINE) if (name in disclosed) entryRow(name, disclosed[name], $('request-disclosed'));
    // The page never shows less than leaves (@ir7w5etd): the rest is one tap away.
    for (const [name, value] of Object.entries(disclosed)) if (!HEADLINE.includes(name)) entryRow(name, value, $('request-carried'));
    for (const [name, value] of Object.entries(preview.conveyed || {})) entryRow(name, value, $('request-carried'));
    $('request-more').hidden = !$('request-carried').children.length;
    $('request-packet').hidden = !summary.election;
    $('request-election').textContent = summary.election || '';
    sheet('request');
  } catch (error) { refuse(error, verifier); }
  finally { busy(false); }
}

$('share').addEventListener('click', async () => {
  const current = pending; pending = null;
  if (!current) return;
  const name = current.summary.verifier.name;
  busy(true);
  try {
    const result = await api(`requests/${encodeURIComponent(current.summary.token)}/answer`, 'POST', {preview: current.preview.token});
    // Shared means the holder service delivered a grant; anything less is not a share.
    if (!result.answer || typeof result.answer.grant !== 'string') throw new Refusal(
      'e.self.unknown.response.f', 'The holder service did not say the presentation was delivered.');
    $('done-heading').textContent = result.receipt ? `Shared with ${name}. Receipt saved.` : `Shared with ${name}.`;
    $('done-detail').textContent = result.receipt ? `Packet ${result.receipt.packet} was held at ${when(result.receipt.heldAt)}.` : '';
    sheet('done');
  } catch (error) { refuse(error, name); }
  finally {
    busy(false);
    try { await refresh(); } catch { /* the cards stay as they were */ }
  }
});
$('decline').addEventListener('click', () => { pending = null; sheet(null); });
$('done-close').addEventListener('click', () => sheet(null));
$('refusal-close').addEventListener('click', () => sheet(null));
$('scrim').addEventListener('click', () => { if ($('request').hidden) sheet(null); });
document.addEventListener('keydown', event => { if (event.key === 'Escape') { closeMenu(); if (!$('scrim').hidden) { pending = null; sheet(null); } } });

// --- scanning (as wallet.js does, this.i @7d02ufq3) -------------------------------------
let stream, scanning = false;
const canvas = document.createElement('canvas');
const detector = 'BarcodeDetector' in window ? new window.BarcodeDetector({formats: ['qr_code']}) : null;
async function decode(source, width, height) {
  if (detector) {
    try { const found = await detector.detect(source); if (found.length) return found[0].rawValue; }
    catch { /* fall through to jsQR */ }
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
  stream = null; $('camera-view').hidden = true;
}
async function scanFrame() {
  if (!scanning) return;
  const video = $('camera');
  if (video.readyState >= 2 && video.videoWidth) {
    const found = await decode(video, video.videoWidth, video.videoHeight);
    if (found) { await readRequest(found); return; }
  }
  setTimeout(scanFrame, 200);
}
$('scan').addEventListener('click', async () => {
  closeMenu();
  try {
    stream = await navigator.mediaDevices.getUserMedia({video: {facingMode: 'environment'}, audio: false});
    $('camera').srcObject = stream; $('camera-view').hidden = false; await $('camera').play();
    scanning = true; scanFrame();
  } catch (error) {
    stopCamera();
    refuse(new Refusal('e.env.camera.unavailable.f', 'The camera could not be opened. Use Upload QR image from the ⋯ menu instead.'));
  }
});
$('stop-scan').addEventListener('click', stopCamera);

function closeMenu() { $('menu').hidden = true; $('more').setAttribute('aria-expanded', 'false'); }
$('more').addEventListener('click', event => {
  event.stopPropagation();
  const open = $('menu').hidden; $('menu').hidden = !open; $('more').setAttribute('aria-expanded', String(open));
});
document.addEventListener('click', event => { if (!$('menu').contains(event.target)) closeMenu(); });
$('upload').addEventListener('click', () => { closeMenu(); $('qr-image').value = ''; $('qr-image').click(); });
$('qr-image').addEventListener('change', async () => {
  const file = $('qr-image').files[0];
  try {
    if (!file || file.size > 8388608) throw new Refusal(FILE_ERROR, 'Choose an image no larger than 8 MiB.');
    const bitmap = await createImageBitmap(file);
    // A small file can still decode to a huge bitmap; bound the pixels before any canvas work.
    if (bitmap.width * bitmap.height > MAX_QR_PIXELS) {
      bitmap.close();
      throw new Refusal(FILE_ERROR, 'Choose an image no larger than 16 megapixels.');
    }
    const found = await decode(bitmap, bitmap.width, bitmap.height);
    if (!found) throw new Refusal(FILE_ERROR, 'No QR code could be read from that image.');
    await readRequest(found);
  } catch (error) { refuse(error instanceof Refusal ? error : new Refusal(FILE_ERROR, 'That image could not be read.')); }
});

const MAX_QR_PIXELS = 4096 * 4096;

// --- pairing ----------------------------------------------------------------------------
$('pair').addEventListener('submit', async event => {
  event.preventDefault();
  const status = $('pair-status');
  try {
    key ||= await Key.generate();
    await api('pair', 'POST', {code: $('code').value, aid: key.aid});
    $('code').value = '';
    $('pair-view').hidden = true; $('home').hidden = false;
    // The pairing code works once; a reload would leave the page with no way back in.
    window.addEventListener('beforeunload', leaving => { leaving.preventDefault(); leaving.returnValue = ''; });
    // Paired already, so a failed first load is shown on the home view, never the hidden pair view.
    try { await refresh(); } catch (error) { refuse(error instanceof Refusal ? error : new Refusal(
      'e.env.holder.unreachable.r', 'The wallet paired, but its credentials could not be loaded. Restart the holder service and pair again.')); }
  } catch (error) {
    status.textContent = error.code === PAIR_INVALID ? "That pairing code isn't right. Check it and try again."
      : error.code === PAIRED ? 'This wallet is already paired. Restart the holder service to pair again.'
      : error.detail || error.message;
  }
});

// Issuer names are public configuration the operator chose at startup (@2jpplxm7).
try {
  const listed = await (await fetch('/issuers.json', {redirect: 'error'})).json();
  if (listed && typeof listed === 'object') issuers = Object.fromEntries(
    Object.entries(listed).filter(([aid, name]) => typeof aid === 'string' && typeof name === 'string'));
} catch { issuers = {}; }
