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
    $('credentials').append(button(said, async () => {
      selected = said; invalidate(); renderCredential(await api(`credentials/${encodeURIComponent(said)}`)); $('detail-panel').hidden = false;
    }));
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
