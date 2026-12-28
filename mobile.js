'use strict';
// The phone app (mobile.py): open problems, devices with quick actions, and alerts on
// this phone. It signs in through the console's page and keeps nothing but the ids below.
const $ = id => document.getElementById(id);
const esc = v => String(v ?? '').replace(/[&<>"']/g, c => `&#${c.charCodeAt(0)};`);
const ICONS = {
  back:'M15 6l-6 6 6 6', right:'M9 6l6 6-6 6',
  refresh:'M3 10a9 9 0 0 1 16-4l2 3m0-6v6h-6M21 14A9 9 0 0 1 5 18l-2-3m0 6v-6h6',
  alerts:'M6 16V11a6 6 0 0 1 12 0v5l2 2H4zM10 21h4',
  devices:'M2 4h20v6H2zM2 14h20v6H2zM5 7h2m-2 10h2',
  settings:'M4 6h5m4 0h7M4 18h11m4 0h1M4 12h1m4 0h11M9 4h4v4H9zM5 10h4v4H5zm10 6h4v4h-4z',
  check:'M22 12a10 10 0 1 1-20 0 10 10 0 0 1 20 0ZM7 12l4 4 6-8'
};
const icon = name => `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="${ICONS[name]}"/></svg>`;
const KINDS = {device:'Devices down', connector:'Stratum Sensors down', port:'Ports down'};
const STATUS = {online:['up','Online'], partial:['warn','Partly read'], stale:['warn','No recent data'], error:['down','Unreachable'], pending:['','Waiting for first poll'], ignored:['','Marked offline']};
const store = {
  get:k => { try { return localStorage.getItem('stratum.app.' + k) || '' } catch { return '' } },
  set:(k, v) => { try { v ? localStorage.setItem('stratum.app.' + k, v) : localStorage.removeItem('stratum.app.' + k) } catch { /* Private browsing. */ } }
};
let org = store.get('org'), site = store.get('site'), home = null, phones = null, drawn = 0;

class Failure extends Error { constructor(text, status) { super(text); this.status = status } }
async function api(path, data, as = org) {
  const headers = {};
  if (data) Object.assign(headers, {'Content-Type':'application/json', 'X-Stratum':'1'});
  if (as) headers['X-Stratum-Organization'] = as;
  if (site && as === org) headers['X-Stratum-Site'] = encodeURIComponent(site);
  let r;
  try {
    r = await fetch('./' + path, {method:data ? 'POST' : 'GET', headers, body:data && JSON.stringify(data), signal:AbortSignal.timeout(20000)});
  } catch { throw new Failure('Cannot reach Stratum. Check this phone\'s connection or VPN.', 0) }
  if (r.status === 401) {
    // The console's page signs in, with every method it offers, and comes back here (app.js).
    try { sessionStorage.setItem('stratum.return', 'app' + location.hash) } catch { /* Opens the console instead. */ }
    location.assign('./');
    return new Promise(() => {});
  }
  const body = await r.json().catch(() => null);
  if (r.status === 403 && body?.confirm) { await signin.confirm(); return api(path, data, as) }
  if (!r.ok) throw new Failure(typeof body?.detail === 'string' ? body.detail : 'Stratum could not answer. Try again.', r.status);
  return body;
}

const ago = stamp => {
  const s = Math.max(0, Date.now() / 1000 - stamp);
  return s < 60 ? 'just now' : s < 3600 ? `${Math.floor(s / 60)} min ago` : s < 86400 ? `${Math.floor(s / 3600)} h ago`
    : new Date(stamp * 1000).toLocaleString(undefined, {dateStyle:'medium', timeStyle:'short'});
};
const span = s => s >= 86400 ? `${Math.floor(s / 86400)} d ${Math.floor(s % 86400 / 3600)} h` : `${Math.floor(s / 3600)} h ${Math.floor(s % 3600 / 60)} min`;
const label = p => typeof platformRegistry !== 'undefined' && platformRegistry[p]?.name || p;
const isAdmin = () => home?.user.role === 'admin';

// ------------------------------------------------------------------ routes

function route() {
  const [path, query = ''] = location.hash.replace(/^#\/?/, '').split('?');
  const [page = 'alerts', id = ''] = path.split('/');
  let name = '';
  try { name = decodeURIComponent(id) } catch { /* A broken link: the page says it was not found. */ }
  return {page:page || 'alerts', id:name, q:new URLSearchParams(query)};
}
const PAGES = {alerts:alertsPage, devices:devicesPage, device:devicePage, settings:settingsPage};

async function show(quiet) {
  const turn = ++drawn, r = route(), page = PAGES[r.page] ? r.page : 'alerts';
  // A notification names its organization and site.
  if (r.q.get('org')) {
    org = r.q.get('org'); store.set('org', org);
    if (r.q.get('site')) { site = r.q.get('site'); store.set('site', site) }
  }
  for (const a of document.querySelectorAll('nav a'))
    a.toggleAttribute('aria-current', a.dataset.tab === (page === 'device' ? 'devices' : page));
  $('back').hidden = page !== 'device';
  $('refresh').classList.add('busy');
  if (!quiet) $('view').innerHTML = '<p class="empty">Loading…</p>';
  try {
    try { home = await api('mobile/home') } catch (e) {
      if (e.status !== 403 || !org) throw e;
      // No longer a member of the organization used last.
      org = site = ''; store.set('org', ''); store.set('site', '');
      home = await api('mobile/home');
    }
    if (turn !== drawn) return;
    org = home.user.tenant;
    count();
    $('where').textContent = [home.user.organizations.find(o => o.id === org)?.name, home.user.scope].filter(Boolean).join(' · ');
    await PAGES[page](r, () => turn === drawn);
    message('');
  } catch (e) {
    if (turn !== drawn) return;
    message(e.message);
    // Without access to anything there is no Settings page to sign out on.
    if (!quiet || e.status === 403) $('view').innerHTML = `<p class="empty">Nothing to show yet.</p>${e.status === 403 ? '<button type="button" class="wide" data-do="signout">Sign out</button>' : ''}`;
  } finally { if (turn === drawn) $('refresh').classList.remove('busy') }
}
function message(text) { $('offline').textContent = text; $('offline').hidden = !text }
function count() {
  const n = home.problems.filter(p => !p.acknowledged && !p.muted && !shown(p)).length + home.threats.filter(waits).length;
  $('count').textContent = n > 99 ? '99+' : n;
  $('count').hidden = !n;
  if (navigator.setAppBadge) (n ? navigator.setAppBadge(n) : navigator.clearAppBadge()).catch(() => {});
}
const title = text => { $('title').textContent = text; document.title = text + ' · Stratum' };

// Buttons call these by name, so the page needs no inline script.
const actions = {};
document.addEventListener('click', async e => {
  const b = e.target.closest('[data-do]');
  if (!b || b.disabled) return;
  b.disabled = true;
  try { await actions[b.dataset.do](b) } catch (err) { message(err.message); if ($('sheet').open) sheetError(err.message) }
  finally { b.disabled = false }
});

// ------------------------------------------------------------------ alerts

const problemCard = (p, linked) => `<article class="card problem ${p.acknowledged || p.muted ? 'seen' : ['device', 'connector'].includes(p.kind) ? '' : 'warn'} ${linked ? 'linked' : ''}" ${linked ? 'id="linked"' : ''}>
  <h3>${esc(p.message)}</h3>
  <small>${esc(p.site)} · ${ago(p.stamp)}${p.muted ? ' · muted by maintenance' : ''}</small>
  ${p.acknowledged ? `<p><small>${esc(p.acknowledged.by)} is on it, ${ago(p.acknowledged.stamp)}</small></p>` : ''}
  <div class="actions">${!p.acknowledged && !home.user.monitor_only ? `<button type="button" class="primary" data-do="acknowledge" data-ref="${esc(p.ref)}" data-site="${esc(p.site)}">Acknowledge</button>` : ''}
  ${p.device && route().page !== 'device' ? `<button type="button" data-do="device" data-id="${esc(p.device)}" data-port="${esc(p.port || '')}">Open ${p.port ? 'port' : 'device'}</button>` : ''}</div></article>`;

// A client Stratum recommends to quarantine (auto_quarantine.py). Its card replaces the alert.
const waits = x => x.state !== 'held';
const shown = p => p.advice && home.threats.some(x => x.id === p.advice);
const threatName = x => x.name || x.ip || x.mac;
const spot = x => x.place ? [x.place.device_name, x.place.port].filter(Boolean).join(' · ') : '';
const threatCard = (x, linked) => `<article class="card problem ${x.state === 'held' ? 'seen' : x.severity === 'high' ? '' : 'warn'} ${linked ? 'linked' : ''}" ${linked ? 'id="linked"' : ''}>
  <h3>${esc(x.title)}: ${esc(threatName(x))}</h3><p>${esc(x.summary)}</p>
  <small>${[x.site, spot(x), ago(x.last_seen)].filter(Boolean).map(esc).join(' · ')}</small>
  ${x.state === 'held' ? `<p><small>${x.auto ? 'Stratum quarantined it by itself. ' : ''}${esc(heldText(x.quarantine))}</small></p>` : x.state === 'acting' ? '<p><small>Stratum is quarantining it now.</small></p>' : ''}
  <div class="actions">${x.state === 'open' && x.method ? `<button type="button" class="danger" data-do="hold" data-id="${esc(x.id)}">Quarantine</button>` : ''}
  ${x.quarantine?.can_release ? `<button type="button" data-do="release" data-id="${esc(x.id)}">Release</button>` : ''}
  <button type="button" data-do="why" data-id="${esc(x.id)}">Why?</button></div></article>`;
const heldText = q => !q ? '' : q.state === 'waiting' ? 'Waits for a second administrator.' : q.state === 'applying' ? 'Being quarantined.' : q.state === 'releasing' ? 'Being released.'
  : `In quarantine${q.ends ? ' until ' + new Date(q.ends * 1000).toLocaleString(undefined, {dateStyle:'short', timeStyle:'short'}) : ''}${q.actor && q.actor !== 'stratum' ? ', by ' + q.actor : ''}.`;

async function alertsPage(r) {
  title('Alerts');
  const ref = r.q.get('ref');
  // Two sites can have the same ref.
  const opened = home.problems.find(p => p.ref === ref && (!r.q.get('site') || p.site === r.q.get('site')));
  const linked = opened?.advice;
  const open = home.problems.filter(p => !shown(p)).sort((a, b) => !!(a.acknowledged || a.muted) - !!(b.acknowledged || b.muted));
  const covered = Object.keys(KINDS).some(k => home.covered[k]);
  $('view').innerHTML = `<div id="ask"></div><div id="ask-passkey"></div>
    ${ref && !opened ? '<div class="card note"><p>The problem you opened is already over.</p></div>' : ''}
    ${home.threats.length ? `<h2>Recommended for quarantine</h2>${home.threats.map(x => threatCard(x, x.id === linked)).join('')}${open.length ? '<h2>Open alerts</h2>' : ''}` : ''}
    ${open.length || home.threats.some(waits) ? open.map(p => problemCard(p, p === opened)).join('') : `<div class="card good">${icon('check')}<div><h3>No open alerts</h3><small>${covered ? 'Everything your alert rules watch is up.' : 'No alert rule sends to phones yet.'}</small></div></div>`}
    ${home.recent.length ? `<h2>Last 7 days</h2><ul class="list">${home.recent.map(e => `<li><div><i class="dot ${e.state === 'down' ? 'down' : e.state === 'up' ? 'up' : ''}"></i><span class="text"><b>${esc(e.message)}</b><small>${esc(e.site)} · ${ago(e.stamp)}</small></span></div></li>`).join('')}</ul>` : ''}`;
  $('linked')?.scrollIntoView({block:'center'});
  ask(covered);
  askPasskey();
}
// Offered once: opening the app with a face or fingerprint instead of a password.
async function askPasskey() {
  if (!signin.supported || store.get('no-passkey') === '1') return;
  const me = await api('account').catch(() => null);
  if (!me || !me.passkeys_offered || me.passkeys.length) return store.set('no-passkey', me ? '1' : '');
  if ($('ask-passkey')) $('ask-passkey').innerHTML = `<div class="card note"><h3>Sign in without a password</h3><p><small>Use ${esc(signin.name)} the next time Stratum asks who you are.</small></p>
      <div class="actions"><button type="button" class="primary" data-do="passkey">Set up</button><button type="button" data-do="nopasskey">Not now</button></div></div>`;
}
actions.nopasskey = () => { store.set('no-passkey', '1'); $('ask-passkey').innerHTML = '' };
actions.passkey = async () => { await signin.add(); store.set('no-passkey', '1'); await show(true) };
actions.unpasskey = async b => { await api('account/passkeys/remove', {id:b.dataset.id}); await show(true) };
actions.endsession = async b => { await api('account/sessions/end', {id:b.dataset.id}); await show(true) };
// What is missing before alerts reach this phone.
async function ask(covered) {
  const state = await phoneState().catch(() => '');
  if (!state || !$('ask')) return;
  $('ask').innerHTML = state !== 'on' && store.get('later') !== '1' ? `<div class="card note"><h3>Get alerts on this phone</h3><p><small>A notification when something goes down, and when it is back.</small></p>
      <div class="actions"><button type="button" class="primary" data-do="settings">Set up</button><button type="button" data-do="later">Not now</button></div></div>`
    : state === 'on' && !covered && isAdmin() ? `<div class="card note"><h3>No rule sends to phones yet</h3><p><small>Turn on alerts for devices and Stratum Sensors that go down at ${home.sites.length === 1 ? 'your site' : `all ${home.sites.length} sites`}. You can change this under Alerts in the console.</small></p>
      <div class="actions"><button type="button" class="primary" data-do="rules">Turn on</button></div></div>` : '';
}
actions.later = () => { store.set('later', '1'); $('ask').innerHTML = '' };
actions.settings = () => { location.hash = '#/settings' };
actions.rules = async () => { home = await api('mobile/rules', {kinds:['device', 'connector']}); show(true) };
actions.acknowledge = async b => { await api('mobile/acknowledge', {ref:b.dataset.ref, site:b.dataset.site}); await show(true) };
actions.device = b => { location.hash = `#/device/${encodeURIComponent(b.dataset.id)}${b.dataset.port ? '?port=' + encodeURIComponent(b.dataset.port) : ''}` };

// ------------------------------------------------------------------ devices

const find = {q:'', status:'', cursor:'', turn:0};
async function devicesPage(r, current) {
  title('Devices');
  if (!$('search')) $('view').innerHTML = `<input type="search" id="search" placeholder="Search name, address or site" aria-label="Search devices" autocomplete="off" value="${esc(find.q)}">
    <div class="chips" role="group" aria-label="Filter">${[['', 'All'], ['error', 'Unreachable'], ['stale', 'No recent data'], ['partial', 'Partly read']].map(([k, v]) => `<button type="button" data-do="filter" data-status="${k}" aria-pressed="${find.status === k}">${v}</button>`).join('')}</div>
    <ul class="list" id="devices"></ul><button type="button" class="wide" id="more" data-do="more" hidden>Show more</button>`;
  let timer;
  $('search').oninput = e => { find.q = e.target.value; clearTimeout(timer); timer = setTimeout(() => loadDevices().catch(err => message(err.message)), 250) };
  if (current()) await loadDevices();
}
async function loadDevices(more) {
  const turn = ++find.turn, q = new URLSearchParams({limit:'50', q:find.q, status:find.status});
  if (more) q.set('cursor', find.cursor);
  const data = await api('inventory/devices?' + q);
  if (turn !== find.turn || !$('devices')) return;
  const rows = data.devices.map(d => { const s = STATUS[d.status] || STATUS.pending; return `<li><button type="button" data-do="device" data-id="${esc(d.id)}"><i class="dot ${s[0]}"></i><span class="text"><b>${esc(d.name)}</b><small>${s[1]} · ${esc(d.site)} · ${esc(label(d.platform))}</small></span>${icon('right')}</button></li>` }).join('');
  if (more) $('devices').insertAdjacentHTML('beforeend', rows);
  else $('devices').innerHTML = rows || `<li class="empty">${find.q || find.status ? 'No device matches.' : 'No devices yet.'}</li>`;
  find.cursor = data.next_cursor || '';
  $('more').hidden = !find.cursor;
}
actions.filter = b => {
  find.status = b.dataset.status;
  for (const x of document.querySelectorAll('.chips button')) x.setAttribute('aria-pressed', x === b);
  return loadDevices();
};
actions.more = () => loadDevices(true);

let device = null;
const portUp = p => ['up', 'connected'].includes(String(p.state).toLowerCase());
const portDot = p => portUp(p) ? 'up' : /err/i.test(p.state) ? 'down' : '';
async function devicePage(r, current) {
  const d = await api('mobile/devices/' + encodeURIComponent(r.id));
  if (!current()) return;
  const old = device?.id === d.id && $('port-search')?.value || '';
  device = d;
  title(d.name);
  const s = STATUS[d.status] || STATUS.pending, muted = d.muted > Date.now() / 1000;
  $('view').innerHTML = `<div class="card"><h3><i class="dot ${s[0]}" style="display:inline-block"></i> ${s[1]}</h3>
      <small>${[d.site, d.model || label(d.platform), d.release].filter(Boolean).map(esc).join(' · ')}</small>
      <p><small>${d.stamp ? 'Last read ' + ago(d.stamp) : 'Not read yet'}${Number.isInteger(d.uptime) && d.status !== 'error' ? ' · up ' + span(d.uptime) : ''}</small></p>
      ${muted ? `<p><small>Alerts muted until ${new Date(d.muted * 1000).toLocaleString(undefined, {dateStyle:'short', timeStyle:'short'})}</small></p>` : ''}
      ${isAdmin() && !muted && d.status !== 'ignored' ? '<div class="actions"><button type="button" data-do="mute" data-minutes="60">Mute 1 hour</button><button type="button" data-do="mute" data-minutes="240">Mute 4 hours</button></div>' : ''}</div>
    ${d.problems.map(p => problemCard(p)).join('')}
    ${d.ports.length ? `<h2>Ports · ${d.ports.filter(portUp).length} of ${d.ports.length} up</h2>
      <input type="search" id="port-search" placeholder="Search ports" aria-label="Search ports" autocomplete="off" value="${esc(old)}"><ul class="list" id="ports" style="margin-top:10px"></ul>` : ''}`;
  if (d.ports.length) { drawPorts(); $('port-search').oninput = drawPorts }
  const wanted = r.q.get('port');
  if (wanted) {
    history.replaceState(null, '', '#/device/' + encodeURIComponent(d.id));
    if (d.ports.some(p => p.port === wanted)) portSheet(wanted);
  }
}
function drawPorts() {
  const q = $('port-search').value.trim().toLowerCase();
  const found = device.ports.filter(p => !q || `${p.port} ${p.description || ''} ${p.neighbor || ''}`.toLowerCase().includes(q));
  $('ports').innerHTML = found.map(p => `<li><button type="button" data-do="port" data-port="${esc(p.port)}"><i class="dot ${portDot(p)}"></i><span class="text"><b>${esc(p.port)}</b><small>${[p.state, p.description, p.neighbor].filter(Boolean).map(esc).join(' · ')}</small></span>${icon('right')}</button></li>`).join('') || '<li class="empty">No port matches.</li>';
}
actions.mute = async b => {
  await api('alerts/maintenance', {name:`${device.name} muted from the app`.slice(0, 120), devices:[device.id], minutes:Number(b.dataset.minutes)});
  await show(true);
};

// ------------------------------------------------------------------ a port

function sheet(html) {
  $('sheet-body').innerHTML = html + '<p class="error" role="alert" id="sheet-error"></p>';
  if (!$('sheet').open) $('sheet').showModal();
  $('sheet').scrollTop = 0;
}
const sheetError = text => { if ($('sheet-error')) $('sheet-error').textContent = text };
const close = '<button type="button" class="wide" data-do="close">Close</button>';
actions.close = () => $('sheet').close();
$('sheet').onclick = e => { if (e.target === $('sheet')) $('sheet').close() };

function portSheet(name) {
  const p = device.ports.find(x => x.port === name);
  const rows = [['State', p.state], ['Description', p.description], ['Speed', p.speed], ['VLAN', p.vlan], ['Connected to', p.neighbor]].filter(x => x[1] || x[1] === 0);
  sheet(`<h2 id="sheet-title">${esc(name)}</h2><small>${esc(device.name)}</small>
    <dl>${rows.map(([k, v]) => `<dt>${k}</dt><dd>${esc(v)}</dd>`).join('')}</dl>
    ${p.bounce ? `<button type="button" class="primary wide" data-do="bounce" data-port="${esc(name)}">${powers() ? 'Restart power (PoE)' : 'Bounce port'}</button>` : device.blocked ? `<p><small>${esc(device.blocked)}</small></p>` : ''}${close}`);
}
// A UniFi controller restarts the power of a port, not the port itself.
const powers = () => device.platform === 'unifi-device';
actions.port = b => portSheet(b.dataset.port);
actions.bounce = async b => {
  const {plan} = await api(`devices/${encodeURIComponent(device.id)}/port-bounce`, {port:b.dataset.port});
  sheet(`<h2 id="sheet-title">${powers() ? 'Restart the power of' : 'Bounce'} ${esc(b.dataset.port)}?</h2><small>${esc(device.name)} ${powers() ? 'turns the PoE power of this port off and on' : 'shuts the port down and turns it back on after a few seconds'}.</small>
    <ul>${plan.warnings.map(w => `<li>${esc(w)}</li>`).join('')}</ul><div id="loses" role="status"></div>
    ${plan.approval ? '<p>Your organization asks a second administrator to approve this first.</p><label class="setting">Reason<input id="reason" maxlength="300"></label>' : ''}
    <button type="button" class="danger wide" data-do="confirm" data-port="${esc(b.dataset.port)}">${plan.approval ? 'Ask for approval' : powers() ? 'Restart power' : 'Bounce port'}</button><button type="button" class="wide" data-do="close">Cancel</button>`);
  // What goes with it (impact.py). The bounce does not wait for the answer.
  const box = $('loses');
  api('impact', {targets:[{device:device.id, port:b.dataset.port}], effect:'bounce'})
    .then(r => {
      const lists = [['services', 'Services'], ['networks', 'Networks'], ['ports', 'Ports'], ['devices', 'Downstream devices'], ['access_points', 'Access points'], ['phones', 'Phones'], ['machines', 'Virtual machines'], ['clients', 'Clients']].filter(([k]) => r[k].total);
      box.innerHTML = `<p><b>${esc(r.summary)}</b></p>${r.alerts.map(a => `<p class="error">${esc(a)}</p>`).join('')}
        ${lists.length ? `<details><summary>Change impact</summary><dl>${lists.map(([k, label]) => `<dt>${label}</dt><dd>${r[k].total}: ${esc(r[k].items.slice(0, 5).map(i => i.name).join(', '))}${r[k].total > 5 ? '…' : ''}</dd>`).join('')}</dl></details>` : ''}`;
    })
    .catch(() => {});
};
actions.confirm = async b => {
  const port = b.dataset.port, uid = device.id;
  const sent = await api(`devices/${encodeURIComponent(uid)}/port-bounce`, {port, confirm:true, reason:$('reason')?.value || ''});
  if (sent.asked) return sheet(`<h2 id="sheet-title">Waiting for approval</h2><p>It happens as soon as a second administrator approves it.</p>${close}`);
  sheet(`<h2 id="sheet-title">${powers() ? 'Restarting' : 'Bouncing'} ${esc(port)}…</h2><p role="status">This takes about 15 seconds. It goes on if you close this.</p>${close}`);
  const marker = $('sheet-error'), id = sent.job.id;
  let undoing = false;
  for (let i = 0; i < (undoing ? 750 : 150); i++) {
    await new Promise(done => setTimeout(done, 2000));
    if (!$('sheet').open || $('sheet-error') !== marker) return;
    let job;
    try { job = (await api(`devices/${encodeURIComponent(uid)}/port-config?port=${encodeURIComponent(port)}`)).job } catch (e) { if (e.status) throw e; continue }
    if (job?.id === id && ['queued', 'sending'].includes(job.state)) {
      // Contact was lost while the port was down. The switch turns it back on by itself.
      if (job.code === 'undoing' && !undoing) { undoing = true; $('sheet').querySelector('[role="status"]').textContent = job.message }
      continue;
    }
    const mine = job?.id === id;
    sheet(`<h2 id="sheet-title">${mine && job.state === 'done' ? esc(port) + ' is done' : esc(port) + ' needs a look'}</h2><p ${mine && job.state === 'done' ? '' : 'class="error"'}>${esc(mine ? job.message : 'Another change ran on this port since. Check it in the console.')}</p>${close}`);
    show(true);
    return;
  }
  sheetError('Still waiting for the switch. The result is on the port in the console.');
};

// ------------------------------------------------------------------ quarantine

const threat = id => home.threats.find(x => x.id === id);
const pause = ms => new Promise(done => setTimeout(done, ms));
const rows = list => `<dl>${list.map(([k, v]) => `<dt>${esc(k)}</dt><dd>${esc(v)}</dd>`).join('')}</dl>`;
actions.why = async b => {
  const x = await api('quarantine/advice/' + encodeURIComponent(b.dataset.id));
  const names = x.listed.flatMap(l => l.lists.map(h => [l.value, `${h.name}: ${h.category}`]));
  sheet(`<h2 id="sheet-title">${esc(x.title)}: ${esc(threatName(x))}</h2><p>${esc(x.summary)}</p>
    ${rows([['MAC address', x.mac], ...(x.ip ? [['IP address', x.ip]] : []), ...(spot(x) ? [['Connected to', spot(x)]] : []), ['Site', x.site], ['Last seen', ago(x.last_seen)]])}
    <h3>What Stratum saw</h3>${rows([...x.reasons, ...names])}
    ${x.traffic.length ? `<h3>Last 24 hours</h3><ul>${x.traffic.slice(0, 8).map(t => `<li>${ago(t.at)}: ${esc(t.to)}, ${esc(t.port)}, ${t.hits} times${t.blocked ? ', blocked' : ''}</li>`).join('')}</ul>` : ''}
    ${x.messages.length ? `<h3>Switch messages</h3><ul>${x.messages.slice(0, 5).map(m => `<li>${ago(m.at)}: <small>${esc(m.text)}</small></li>`).join('')}</ul>` : ''}
    <h3>Why it matters</h3><p>${esc(x.danger)}</p><h3>When it is harmless</h3><p>${esc(x.harmless)}</p>
    ${x.refused ? `<h3>It cannot be quarantined here</h3><p>${esc(x.refused)}</p>` : ''}${x.alone ? `<p><small>${esc(x.alone)}</small></p>` : ''}
    ${x.state === 'open' && x.method ? `<button type="button" class="danger wide" data-do="hold" data-id="${esc(x.id)}">Quarantine</button>` : ''}
    ${x.state === 'open' ? `<button type="button" class="wide" data-do="dismiss" data-id="${esc(x.id)}">Not a threat</button>` : ''}${close}`);
};
actions.dismiss = async b => { await api(`quarantine/advice/${encodeURIComponent(b.dataset.id)}/dismiss`, {}); $('sheet').close(); await show(true) };

// The switch port is read first, then the exact change is shown. The next tap sends it.
let holding = null;
const about = x => api('clients/quarantine/about', {site:x.site, mac:x.mac});
const still = marker => $('sheet').open && $('sheet-error') === marker;
actions.hold = async b => {
  const x = threat(b.dataset.id);
  if (!x) throw Error('This is already dealt with.');
  if (x.method === 'vlan' && !x.vlan) throw Error('Set the quarantine VLAN of this site in the console first, under Security › Quarantine.');
  sheet(`<h2 id="sheet-title">Quarantine ${esc(threatName(x))}?</h2><p role="status">${['block', 'firewall'].includes(x.method) ? 'Preparing the change…' : 'Reading the switch port. Nothing is changed yet.'}</p>${close}`);
  const marker = $('sheet-error');
  const known = await about(x), wall = x.method === 'firewall' ? known.firewalls[0] : null, place = wall ? {device:wall.id} : known.place;
  if (!place || known.methods[x.method]) throw Error(known.methods[x.method] || 'Stratum does not know where this client is now.');
  const port = ['block', 'firewall'].includes(x.method) ? '' : place.port;
  let revision = '';
  if (port) {
    const base = `devices/${encodeURIComponent(place.device)}/port-config`, view = `${base}?port=${encodeURIComponent(port)}`;
    await api(base + '/read', {port}).catch(e => { if (!e.message.includes('on its way')) throw e });
    let job;
    for (let i = 0; i < 90; i++) {
      await pause(1500);
      if (!still(marker)) return;
      try { job = (await api(view)).job } catch (e) { if (e.status) throw e; continue }
      if (job && !['queued', 'sending'].includes(job.state)) break;
    }
    if (job?.code !== 'read') throw Error(job?.message || 'The switch did not answer. Try again.');
    revision = job.id;
  }
  if (!still(marker)) return;
  holding = {x, request:{site:x.site, mac:x.mac, method:x.method, device:place.device, port, vlan:x.method === 'vlan' ? x.vlan : null, revision, hours:24,
    save:!!known.can_save && !!port, restart_link:x.method === 'vlan', reason:x.title}};
  await review();
};
async function review() {
  const {x, request} = holding, {plan} = await api('clients/quarantine', request);
  holding.digest = plan.digest;
  const what = {vlan:`Its port moves to VLAN ${request.vlan}.`, shut:'Its switch port is shut down.', block:'Its controller refuses it.', firewall:'The firewall blocks its traffic.'}[request.method];
  sheet(`<h2 id="sheet-title">Quarantine ${esc(threatName(x))}?</h2><p>${esc(what)}</p>
    ${rows([['On', [plan.device_name, request.port].filter(Boolean).join(' · ')], ...plan.changes.map(c => [c.label, `${c.before} → ${c.after}`])])}
    ${plan.warnings.length ? `<ul>${plan.warnings.map(w => `<li>${esc(w)}</li>`).join('')}</ul>` : ''}
    <label class="setting">Release it<select id="hold-hours">${[['4', 'After 4 hours'], ['24', 'After 1 day'], ['168', 'After 1 week'], ['', 'When someone releases it']].map(([k, v]) => `<option value="${k}" ${String(request.hours ?? '') === k ? 'selected' : ''}>${v}</option>`).join('')}</select></label>
    ${plan.approval ? '<p>Your organization asks a second administrator to approve this first.</p>' : ''}
    <button type="button" class="danger wide" data-do="holdnow">${plan.approval ? 'Ask for approval' : 'Quarantine now'}</button><button type="button" class="wide" data-do="close">Cancel</button>`);
  $('hold-hours').onchange = e => { request.hours = e.target.value ? Number(e.target.value) : null; review().catch(err => sheetError(err.message)) };
}
actions.holdnow = async () => {
  const {x, request, digest} = holding;
  const {quarantine:q} = await api('clients/quarantine', {...request, approve:digest, confirm:true});
  await follow(x, q.id, 'Quarantining');
};
actions.release = async b => {
  const x = threat(b.dataset.id);
  if (!x?.quarantine) throw Error('This client is not in quarantine any more.');
  await api(`quarantine/${encodeURIComponent(x.quarantine.id)}/release`, {});
  await follow(x, x.quarantine.id, 'Releasing');
};
async function follow(x, id, doing) {
  sheet(`<h2 id="sheet-title">${doing} ${esc(threatName(x))}…</h2><p role="status">This goes on if you close it.</p>${close}`);
  const marker = $('sheet-error');
  let q;
  for (let i = 0; i < 90; i++) {
    await pause(1500);
    try { q = (await about(x)).quarantines.find(v => v.id === id) } catch (e) { if (e.status) throw e; continue }
    if (!still(marker)) return show(true);
    if (q && !['applying', 'releasing'].includes(q.state)) break;
  }
  const [head, text] = q?.state === 'active' && !q.stuck && !q.asked ? [`${threatName(x)} is in quarantine`, ''] : q?.state === 'released' ? [`${threatName(x)} is released`, '']
    : q?.state === 'waiting' || q?.asked ? ['Sent for approval', 'Nothing changes until a second administrator approves it.'] : q?.state === 'failed' || q?.stuck ? ['It did not work', q.result] : ['Still on its way', 'The result shows on the alert.'];
  sheet(`<h2 id="sheet-title">${esc(head)}</h2><p>${esc(text)}</p>${close}`);
  await show(true);
}

// ------------------------------------------------------------------ this phone

const same = (buffer, text) => buffer && btoa(String.fromCharCode(...new Uint8Array(buffer))).replaceAll('+', '-').replaceAll('/', '_').replaceAll('=', '') === text;
const bytes = text => Uint8Array.from(atob(text.replaceAll('-', '+').replaceAll('_', '/')), c => c.charCodeAt(0));
const apple = /iPhone|iPad|iPod/.test(navigator.userAgent) || (navigator.platform === 'MacIntel' && navigator.maxTouchPoints > 1);
const installed = matchMedia('(display-mode: standalone)').matches || navigator.standalone === true;
const supported = 'serviceWorker' in navigator && 'PushManager' in window && 'Notification' in window;
const worker = supported ? navigator.serviceWorker.register('./mobile_worker.js').then(() => navigator.serviceWorker.ready).catch(() => null) : Promise.resolve(null);
const mine = () => phones?.phones.find(p => p.id === store.get('phone'));

// on, off, denied, or why this browser cannot: insecure, install, unsupported.
let saving = Promise.resolve();
async function phoneState() {
  await saving;
  const before = saving;
  phones = await api('mobile/phones?phone=' + encodeURIComponent(store.get('phone')));
  if (!isSecureContext) return 'insecure';
  if (!supported) return apple && !installed ? 'install' : 'unsupported';
  if (Notification.permission === 'denied') return 'denied';
  const reg = await worker, held = await reg?.pushManager.getSubscription(), phone = mine();
  if (!reg) return 'unsupported';
  // Turned on meanwhile, for example while the phone asked for permission: look again.
  if (saving !== before) return phoneState();
  if (!phone) {
    // Removed elsewhere, or somebody else signed in on this phone. Alerts of the account
    // that turned them on must not keep arriving here.
    await held?.unsubscribe().catch(() => {});
    if (store.get('phone')) { store.set('phone', ''); store.set('later', '') }
    return 'off';
  }
  if (!held || !same(held.options.applicationServerKey, phones.key)) {
    // The browser renewed or dropped its address: give Stratum the new one.
    if (Notification.permission !== 'granted') return 'off';
    try { await held?.unsubscribe(); await save(phone); } catch { return 'off' }
  }
  return 'on';
}
function phoneName() {
  const ua = navigator.userAgent;
  const what = /iPad/.test(ua) ? 'iPad' : /iPhone/.test(ua) ? 'iPhone' : /Android/.test(ua) ? 'Android phone' : /Mac/.test(ua) ? 'Mac' : /Windows/.test(ua) ? 'Windows' : 'Browser';
  const browser = /Edg/.test(ua) ? 'Edge' : /Firefox|FxiOS/.test(ua) ? 'Firefox' : /SamsungBrowser/.test(ua) ? 'Samsung Internet' : /Chrome|CriOS/.test(ua) ? 'Chrome' : 'Safari';
  return `${what}, ${browser}`;
}
// One at a time: phoneState waits for it.
const save = settings => { const done = keep(settings); saving = done.catch(() => {}); return done };
async function keep({level = 'all', everywhere, tenant} = {}) {
  const reg = await worker;
  const sub = await reg.pushManager.getSubscription() || await reg.pushManager.subscribe({userVisibleOnly:true, applicationServerKey:bytes(phones.key)});
  const {endpoint, keys} = sub.toJSON(), before = store.get('phone');
  const result = await api('mobile/phones', {subscription:{endpoint, keys}, label:phoneName(), level, everywhere:everywhere ?? tenant === null},
    // The organization the alerts are for, which need not be the one in view.
    tenant || org);
  phones.phones = result.phones;
  store.set('phone', result.id);
  if (before && before !== result.id && phones.phones.some(p => p.id === before)) phones.phones = (await api('mobile/phones/remove', {id:before})).phones;
}

const WHY = {
  insecure:'<p>Notifications need an https:// address with a certificate this phone trusts. Open Stratum at its secure address.</p>',
  install:'<p>On an iPhone or iPad, add Stratum to the Home Screen first:</p><ol><li>In Safari, tap <b>Share</b>.</li><li>Choose <b>Add to Home Screen</b>, then <b>Add</b>.</li><li>Open Stratum from the Home Screen and come back here.</li></ol>',
  unsupported:'<p>This browser cannot receive notifications. Use Chrome, Edge, Firefox or Samsung Internet on Android, or Safari on iOS 16.4 or later.</p>',
  denied:'<p>Notifications from Stratum are blocked on this phone. Allow them in the settings of the browser or phone, then come back.</p>'
};
async function settingsPage(r, current) {
  title('Settings');
  const [state, me] = await Promise.all([phoneState(), api('account')]);
  if (!current()) return;
  const phone = mine(), many = home.user.organizations.length > 1, orgName = home.user.organizations.find(o => o.id === home.user.tenant)?.name;
  const picks = (name, text, list, value) => `<label class="setting">${text}<select data-set="${name}">${list.map(([k, v]) => `<option value="${esc(k)}" ${k === value ? 'selected' : ''}>${esc(v)}</option>`).join('')}</select></label>`;
  const theme = (() => { try { return localStorage.getItem('stratum.theme') || 'stratum' } catch { return 'stratum' } })();
  $('view').innerHTML = `<section class="card"><h3>Alerts on this phone</h3>
      ${state === 'on' ? `<p><small>On. Alerts come from the rules that send to phones, for sites you can open.</small></p>
        ${phone.problem ? `<p class="error">${esc(phone.problem)}</p>` : ''}
        ${picks('level', 'Send', [['all', 'Every alert'], ['outages', 'Only devices and Stratum Sensors that go down']], phone.level)}
        ${many ? picks('everywhere', 'For', [...(phone.tenant && phone.tenant !== home.user.tenant ? [[phone.tenant, 'Only ' + phone.organization]] : []), [home.user.tenant, 'Only ' + orgName], ['', 'Every organization I can open']], phone.tenant || '') : ''}
        <div class="actions"><button type="button" data-do="test">Send a test</button><button type="button" data-do="off">Turn off</button></div><p role="status" id="tested"></p>`
      : state === 'off' ? '<p><small>A notification when something goes down, and when it is back.</small></p><button type="button" class="primary wide" data-do="on">Turn on</button>' : WHY[state]}</section>
    ${state !== 'install' && !installed && !apple ? '<section class="card"><h3>Install the app</h3><p><small>Open the browser menu and choose <b>Install app</b> or <b>Add to Home screen</b>.</small></p></section>' : ''}
    ${phones?.phones.some(p => p !== phone) ? `<h2>Your other phones</h2><ul class="list">${phones.phones.filter(p => p !== phone).map(p => `<li><div><span class="text"><b>${esc(p.label)}</b><small>${esc(p.organization || 'Every organization')} · ${p.problem ? esc(p.problem) : p.delivered ? 'last alert ' + ago(p.delivered) : 'since ' + ago(p.created)}</small></span><button type="button" data-do="remove" data-id="${esc(p.id)}">Remove</button></div></li>`).join('')}</ul>` : ''}
    <h2>View</h2><section class="card">
      ${many ? picks('org', 'Organization', home.user.organizations.map(o => [o.id, o.name]), home.user.tenant) : ''}
      ${home.user.sites?.length > 1 ? picks('site', 'Site', home.user.sites.map(s => [s, s]), home.user.scope) : ''}
      ${picks('theme', 'Colors', [['system', 'Match the phone'], ['stratum', 'Dark'], ['daylight', 'Light'], ['contrast', 'High contrast'], ...(['system', 'stratum', 'daylight', 'contrast'].includes(theme) ? [] : [[theme, 'As chosen in the console']])], theme)}
    </section>
    <h2>Signed in as ${esc(home.user.name)}</h2>
    ${signin.supported && me.passkeys_offered || me.passkeys.length ? `<section class="card"><h3>Passkeys</h3><p><small>${me.passkeys.length ? 'Sign in with your face, fingerprint or screen lock.' : `Sign in with ${esc(signin.name)} instead of a password.`}</small></p>
      ${me.passkeys.map(k => `<div class="row"><span class="text"><b>${esc(k.label)}</b><small>${k.used ? 'used ' + ago(k.used) : 'added ' + ago(k.created)}</small></span><button type="button" data-do="unpasskey" data-id="${esc(k.id)}">Remove</button></div>`).join('')}
      ${signin.supported && me.passkeys_offered ? `<button type="button" class="wide ${me.passkeys.length ? '' : 'primary'}" data-do="passkey">${me.passkeys.length ? 'Add another passkey' : 'Set up'}</button>` : ''}</section>` : ''}
    <section class="card"><h3>Where you are signed in</h3>
      ${me.devices.map(d => `<div class="row"><span class="text"><b>${esc(d.label)}</b><small>${d.current ? 'This device' : 'Used ' + ago(d.seen)}${d.kept ? ' · until ' + new Date(d.ends * 1000).toLocaleDateString(undefined, {dateStyle:'medium'}) : ''}</small></span>${d.current ? '' : `<button type="button" data-do="endsession" data-id="${esc(d.id)}">Sign out</button>`}</div>`).join('')}</section>
    <button type="button" class="wide" data-do="console">Open the full console</button>
    <button type="button" class="wide" data-do="signout">Sign out</button>
    ${state === 'on' ? '<p><small>Signing out also turns off alerts on this phone. If you are signed out after a while without use, alerts keep coming.</small></p>' : ''}`;
  for (const s of document.querySelectorAll('[data-set]')) s.onchange = () => setters[s.dataset.set](s.value).catch(e => message(e.message));
}
const setters = {
  level:async v => { await save({...mine(), level:v}) },
  everywhere:async v => { await save({...mine(), tenant:v || null}); await show(true) },
  org:async v => { org = v; site = ''; store.set('org', v); store.set('site', ''); await show(true) },
  site:async v => { site = v; store.set('site', v); await show(true) },
  theme:async v => { try { localStorage.setItem('stratum.theme', v) } catch { /* Private browsing. */ } location.reload() }
};
actions.console = () => location.assign('./');
actions.on = async () => {
  // iOS shows the question only right after the tap, so nothing is fetched first.
  if (await Notification.requestPermission() !== 'granted') return show(true);
  try { await save({everywhere:home.user.organizations.length > 1}) } catch (e) {
    throw e instanceof Failure ? e : Error('This browser could not reach its notification service. Check the connection and try again.');
  }
  store.set('later', '');
  await show(true);
};
actions.test = async () => {
  $('tested').textContent = 'Sending…';
  const r = await api('mobile/phones/test', {id:mine().id});
  $('tested').textContent = r.sent ? 'Sent. It should arrive in a few seconds.' : r.problem;
};
async function turnOff() {
  const id = store.get('phone');
  try { if (id) await api('mobile/phones/remove', {id}) }
  catch (e) { if (e.status !== 404) throw e } // Already removed elsewhere.
  finally {
    // Without its address nothing reaches this phone, whatever the server answered.
    await (await (await worker)?.pushManager.getSubscription())?.unsubscribe().catch(() => {});
  }
  store.set('phone', '');
}
actions.off = async () => { await turnOff(); await show(true) };
actions.remove = async b => { await api('mobile/phones/remove', {id:b.dataset.id}); await show(true) };
actions.signout = async () => {
  await turnOff().catch(() => {}); // Signing out never waits for it.
  store.set('phone', '');
  const out = await api('logout', {});
  store.set('org', ''); store.set('site', '');
  if (navigator.clearAppBadge) navigator.clearAppBadge().catch(() => {});
  try { sessionStorage.setItem('stratum.return', 'app') } catch { /* Opens the console instead. */ }
  location.assign(out?.access_logout || './');
};

// ------------------------------------------------------------------ start

$('back').innerHTML = icon('back');
$('refresh').innerHTML = icon('refresh');
for (const a of document.querySelectorAll('nav a')) a.insertAdjacentHTML('afterbegin', icon(a.dataset.tab));
$('back').onclick = () => { location.hash = '#/devices' };
$('refresh').onclick = () => show(true);
window.onhashchange = () => { $('sheet').close(); window.scrollTo(0, 0); show() };
if (supported) navigator.serviceWorker.onmessage = e => {
  if (typeof e.data?.open !== 'string') return;
  if (location.hash === e.data.open) show(true); else location.hash = e.data.open;
};
// Fresh when the app comes back to the front, and once a minute while it is there.
document.addEventListener('visibilitychange', () => { if (!document.hidden) show(true) });
setInterval(() => { if (!document.hidden && !$('sheet').open && route().page === 'alerts') show(true) }, 60000);
show();
