'use strict';

// Security › Exposure scan: what is open to the internet at a site, and which devices and
// weak spots a scan of its network finds. The server side is site_scans.py.
// See docs/site-scanning.md.
const exposureView = (() => {
  const {esc, options} = opUI;
  const fresh = () => ({address:'', vantage:'', ports:'common', mine:false, networks:null, skip:''});
  const state = {site:'', form:fresh(), severity:'', handled:false, error:{}, busy:'', timer:0, open:new Set(), all:false};
  const tones = {high:'error', medium:'partial', low:'stale'}, words = {high:'Serious', medium:'Medium', low:'Low'};
  const plural = (n, one, many = one + 's') => `${formatCount(n)} ${n === 1 ? one : many}`;
  const ago = at => { const s = Math.max(0, now() - at); return s < 120 ? 'just now' : s < 5400 ? Math.round(s / 60) + ' min ago' : s < 172800 ? Math.round(s / 3600) + ' h ago' : date(at) };
  const day = at => new Date(at * 1000).toLocaleDateString([], {month:'short', day:'numeric'});
  const badge = (tone, text) => `<span class="badge ${tone}">${esc(text)}</span>`;
  const live = s => s.state === 'queued' || s.state === 'running';
  const again = () => { $('operations-view').key = null; return showOperation() };
  const failures = {
    waiting:'Nothing picked up this scan. An older Stratum Sensor can scan after it has updated itself to this version.',
    lost:'The connection to the scanner dropped before it finished. Start it again.',
    blocked:'This address or network no longer belongs to the site, so nothing was scanned.',
    failed:'The scan stopped on an unexpected error.'
  };
  const every = [['0','Never'],['1','Every day'],['7','Every week'],['30','Every 30 days']];
  const hours = Array.from({length:24}, (_, h) => [String(h), new Date(2000, 0, 1, h).toLocaleTimeString([], {hour:'numeric', minute:'2-digit'})]);
  const post = (path, body) => preview() ? window.previewData('site-scans/demo?' + new URLSearchParams({path, body:JSON.stringify(body)}), tenant) : api('site-scans' + path, body);

  // ---------------------------------------------------------------- the first line

  function verdict(data, groups) {
    // Counts what the list below shows: one weakness on many devices is one thing.
    const done = data.scans.filter(s => s.state === 'done'), n = {high:0, medium:0, low:0};
    for (const g of groups) n[g.severity]++;
    if (!done.length) return data.scans.some(live) ? ''
      : '<div class="ids-verdict part"><strong>Nothing scanned yet</strong><p>Start with the public address: it shows what strangers can reach. Then scan the network to see every device and its weak spots.</p></div>';
    const [tone, title, text] = n.high ? ['bad', `${plural(n.high, 'serious finding')}`, 'Start with the first one below.' + (n.medium + n.low ? ` ${plural(n.medium + n.low, 'other')} can wait.` : '')]
      : n.medium || n.low ? ['part', `${plural(n.medium + n.low, 'thing')} to look at`, 'Nothing serious. Go through them when you have time.']
      : ['good', 'No weak spots found', 'A scan sees only what answers it, so keep devices updated as well.'];
    return `<div class="ids-verdict ${tone}" role="status"><strong>${title}</strong><p>${text}</p></div>`;
  }

  // ---------------------------------------------------------------- scan cards

  function progress(s) {
    const p = s.progress, part = p && p.total ? p.done / p.total : 0;
    const what = s.state === 'queued' ? 'Waiting for the scanner'
      : !p ? 'Starting' : p.phase === 'devices' ? `Looking for devices: ${formatCount(p.done)} of ${formatCount(p.total)} addresses`
      : s.kind === 'public' ? `${formatCount(p.done)} of ${formatCount(p.total)} ports` : `Checking devices: ${formatCount(p.done)} of ${formatCount(p.total)}`;
    return `<div class="scan-live" role="status"><span>${what}</span><progress max="1" ${s.state === 'queued' || !p ? '' : `value="${part}"`} aria-label="Progress of the scan"></progress>
      <button type="button" data-stop="${esc(s.id)}">Stop</button></div>`;
  }

  function last(data, kind) {
    const s = data.scans.find(x => x.kind === kind && !live(x));
    if (!s) return '';
    const from = s.kind === 'public' ? ` from ${s.runner ? esc(s.connector || 'another Stratum Sensor') : 'the Stratum server'}` : '';
    if (s.state === 'failed') return `<p class="speed-error">${esc(failures[s.error] || failures.failed)}</p>`;
    if (s.state === 'stopped') return `<p class="speed-note">The last scan was stopped ${esc(ago(s.finished))}.</p>`;
    if (s.trust === 'same') return `<p class="speed-error">The last scan proves nothing. The Stratum server uses this same public address, so it looked at the site from behind its own firewall. Scan from a Stratum Sensor at another site instead.</p>`;
    return `<p class="speed-note">Last scan ${esc(ago(s.finished))}${from}${s.kind === 'network' ? `: ${plural(s.found, 'device')} on ${plural(s.scanned || 0, 'address', 'addresses')}` : ''}.${s.trust === 'unknown' && s.kind === 'public' ? ' The server could not find out its own public address. If it stands at this site, the result says little.' : ''}${s.cut ? ' It stopped after an hour, before the end. Scan fewer subnets at a time.' : ''}</p>`;
  }

  function plan(data, kind) {
    const p = data.plans[kind];
    const text = !p ? 'Does not repeat' : `Repeats ${{1:'every day', 7:'every week', 30:'every 30 days'}[p.every]}, next ${esc(date(p.due))}`;
    return `<p class="scan-plan"><span>${text}</span> <button type="button" class="link" data-plan="${kind}">${p ? 'Change' : 'Repeat it'}</button></p>`;
  }

  function publicCard(data) {
    const f = state.form, running = data.scans.filter(s => s.kind === 'public' && live(s));
    if (!data.public.some(a => a.address === f.address)) f.address = data.public[0]?.address || '';
    const a = data.public.find(x => x.address === f.address);
    if (!a) return `<section class="op-box"><h2>From the internet</h2><p>Stratum does not know this site's public address yet. It learns it from the site's Stratum Sensor or firewall, usually within minutes.</p></section>`;
    if (!a.vantages.some(v => v.id === f.vantage)) f.vantage = '';
    const busy = state.busy === 'public' || running.some(s => s.target === a.address);
    return `<section class="op-box"><h2>From the internet</h2>
      <p>Checks what answers at the site's public address, as a stranger would see it.</p>
      <form data-kind="public"><div class="cap-fields">
        <label>Public address<select name="address" id="scan-address">${options(data.public.map(x => [x.address, x.address + (x.provider ? ` · ${x.provider}` : '')]), a.address)}</select></label>
        <label>Look from<select name="vantage" id="scan-vantage">${options([['', 'The Stratum server'], ...a.vantages.map(v => [v.id, `${v.name} at ${v.site}`])], f.vantage)}</select></label>
        <label>Check<select name="ports" id="scan-ports">${options([['common', 'The usual ports (a minute)'], ['all', 'Every port (about 10 minutes)']], f.ports)}</select></label></div>
        ${a.confirmed ? '' : `<label class="inline scan-mine"><input type="checkbox" name="mine" id="scan-mine" ${f.mine ? 'checked' : ''}> ${esc(a.address)} belongs to this site, and I may have it scanned</label>`}
        <div class="cap-start"><button type="submit" class="primary" ${busy ? 'disabled' : ''}>${busy ? 'Scanning…' : 'Scan public address'}</button>
        <p>The firewall may take this for an attack and block ${f.vantage ? 'the other site' : 'the Stratum server'} for a while.${f.vantage ? '' : ' If the site reaches Stratum over the same address, allow it there first.'}</p></div></form>
      ${running.map(progress).join('')}
      ${state.error.public ? `<p class="speed-error" role="alert">${esc(state.error.public)}</p>` : ''}${last(data, 'public')}${plan(data, 'public')}</section>`;
  }

  // Everything the site may scan is chosen at first. Known subnets inside a wider network
  // are listed one by one, so that a guest network can be left out.
  const allowed = data => data.subnets.filter(s => s.allowed);
  const chosen = data => state.form.networks || (allowed(data).length ? allowed(data).map(s => s.prefix) : []);

  function networkCard(data) {
    const f = state.form, running = data.scans.filter(s => s.kind === 'network' && live(s));
    const busy = state.busy === 'network' || running.length;
    const picked = new Set(chosen(data)), size = allowed(data).filter(s => picked.has(s.prefix)).reduce((n, s) => n + s.size, 0);
    const over = size > data.limit, outside = data.subnets.filter(s => !s.allowed);
    const from = data.remote ? data.connector : 'The Stratum server';
    const list = allowed(data).map(s => `<label class="inline"><input type="checkbox" name="net" value="${esc(s.prefix)}" ${picked.has(s.prefix) ? 'checked' : ''}> <span>${esc(s.prefix)}</span>${s.name ? `<small>${esc(s.name)}</small>` : ''}</label>`).join('');
    const body = data.problem ? `<p>${esc(data.problem)}</p>`
      : !list ? '<p>Give this site its management networks first, in Site settings. A scan stays inside them.</p>'
      : `<form data-kind="network"><fieldset class="scan-nets"><legend>Subnets</legend>${list}</fieldset>
        <div class="cap-fields"><label>Leave out<input name="skip" id="scan-skip" maxlength="1000" autocomplete="off" placeholder="10.0.0.40/32, 10.0.8.0/24" value="${esc(f.skip)}"></label></div>
        <div class="cap-start"><button type="submit" class="primary" ${busy || over || !picked.size ? 'disabled' : ''}>${busy ? 'Scanning…' : 'Scan network'}</button>
        <p>${over ? `<b>That is ${formatCount(size)} addresses. Choose at most ${formatCount(data.limit)} at a time.</b>` : `${esc(from || 'The Stratum Sensor')} asks each address gently and never signs in. Leave out machines that must not be disturbed.`}</p></div></form>`;
    return `<section class="op-box"><h2>Inside the network</h2>
      <p>Finds the devices at the site, what is open on them, and what is weak about it.</p>${body}
      ${outside.length ? `<p class="speed-note">Not scanned, because they are outside the site's management networks: ${outside.slice(0, 6).map(s => esc(s.prefix)).join(', ')}${outside.length > 6 ? ` and ${outside.length - 6} more` : ''}. Add them in Site settings to include them.</p>` : ''}
      ${running.map(progress).join('')}
      ${state.error.network ? `<p class="speed-error" role="alert">${esc(state.error.network)}</p>` : ''}${last(data, 'network')}${data.problem || !list ? '' : plan(data, 'network')}</section>`;
  }

  // ---------------------------------------------------------------- new devices

  function newcomers(found) {
    if (!found.new.length) return '';
    const rows = found.new.map(d => [`${esc(d.name || d.vendor || 'Unnamed device')}<small>${esc(d.vendor && d.name ? d.vendor : '')}</small>`, esc(d.address), `<span class="mono">${esc(d.mac)}</span>`, esc(ago(d.first_seen)),
      `<span class="cap-actions"><button type="button" data-know="${esc(d.mac)}" aria-label="${esc(d.name || d.mac)} belongs here">Belongs here</button></span>`]);
    return `<section class="op-box scan-table"><div class="op-row"><h2>New on the network ${badge('partial', String(found.new.length))}</h2>${found.new.length > 1 ? '<button type="button" data-know="">All of them belong here</button>' : ''}</div>
      <p>Not there when these subnets were scanned before. Phones and laptops that make up a new hardware address are left out.</p>
      ${table(['Device', 'Address', 'Hardware address', 'First seen', ''], rows)}</section>`;
  }

  // ---------------------------------------------------------------- findings

  // The same weakness on many devices is one thing to deal with.
  function grouped(hosts, handled = state.handled) {
    const out = new Map();
    for (const h of hosts) for (const f of h.trust === 'same' ? [] : h.findings) {
      if (!!f.accepted !== handled) continue;
      const key = [h.kind, f.code, f.title, f.severity].join('|');
      if (!out.has(key)) out.set(key, {...f, key, kind:h.kind, where:[]});
      out.get(key).where.push({host:h, finding:f});
    }
    const rank = {high:0, medium:1, low:2};
    return [...out.values()].sort((a, b) => rank[a.severity] - rank[b.severity] || (a.kind !== 'public') - (b.kind !== 'public') || b.where.length - a.where.length);
  }
  const named = h => h.kind === 'public' ? h.address : h.name ? `${h.name} (${h.address})` : h.address;

  function finding(g, i) {
    const many = g.where.length, key = 'f' + g.key, note = many === 1 && g.where[0].finding.accepted;
    const place = ({host, finding:f}) => `${esc(named(host))} · port ${f.port}${f.proto === 'udp' ? ' UDP' : ''}${f.new ? ' ' + badge('partial', 'New') : ''}`;
    const cves = (g.cves || []).map(c => `<li><a href="https://nvd.nist.gov/vuln/detail/${encodeURIComponent(c.id)}" target="_blank" rel="noopener noreferrer">${esc(c.id)}</a>${c.score ? ` · score ${esc(c.score)}` : ''}${c.kev ? ' · used in attacks' : ''}<br>${esc(c.summary)}</li>`).join('');
    return `<li class="ids-finding ${g.severity}"><h3>${esc(g.title)}</h3>${badge(tones[g.severity], words[g.severity])}
      <p>${esc(g.why)}</p><p><b>What to do:</b> ${esc(g.fix)}</p>
      ${many === 1 ? `<small>${place(g.where[0])}</small>` : `<details data-keep="${esc(key)}" ${state.open.has(key) ? 'open' : ''}><summary>${plural(many, 'place')}</summary><ul class="scan-places">${g.where.map(w => `<li>${place(w)}</li>`).join('')}</ul></details>`}
      ${cves ? `<details data-keep="${esc(key)}c" ${state.open.has(key + 'c') ? 'open' : ''}><summary>${g.count > g.cves.length ? `The ${g.cves.length} worst of ${formatCount(g.count)}` : plural(g.count, 'vulnerability', 'vulnerabilities')}</summary><ol>${cves}</ol></details>` : ''}
      ${note ? `<small>Accepted by ${esc(note.actor)} on ${esc(date(note.created))}${note.note ? `: ${esc(note.note)}` : ''}</small>` : ''}
      <div class="ids-actions"><button type="button" data-accept="${i}">${state.handled ? 'Open again' : 'This is meant to be so…'}</button></div></li>`;
  }

  function findings(found, groups) {
    if (!found.hosts.length) return '';
    const rows = groups.filter(g => !state.severity || g.severity === state.severity);
    const count = k => groups.filter(g => !k || g.severity === k).length;
    const pick = [['', 'All'], ...Object.entries(words)];
    return `<section class="panel hist flows"><div class="hist-head"><div class="segmented" role="group" aria-label="Severity">${pick.map(([k, w]) => `<button type="button" data-severity="${k}" aria-pressed="${k === state.severity}">${w} ${formatCount(count(k))}</button>`).join('')}</div></div>
      <div class="flow-tables ids-found">${rows.length ? `<ul class="ids-findings">${rows.map(g => finding(g, groups.indexOf(g))).join('')}</ul>` : `<p class="net-quiet">${state.handled ? 'Nothing was accepted.' : state.severity ? 'Nothing of this severity.' : 'Nothing found.'}</p>`}</div>
      ${state.handled ? '<p class="net-note">These were marked as meant to be so. <button type="button" class="link" data-handled>Back to what is open</button></p>' : found.counts.accepted ? `<p class="net-note">${plural(found.counts.accepted, 'finding')} marked as meant to be so. <button type="button" class="link" data-handled>Show</button></p>` : ''}
      ${found.lookup ? '' : '<p class="net-note">This server may not look up known vulnerabilities, because threat intelligence is turned off in its settings. Findings about versions are missing.</p>'}</section>`;
  }

  // ---------------------------------------------------------------- devices and history

  function devices(found) {
    if (!found.hosts.length) return '';
    const shown = state.all ? found.hosts : found.hosts.slice(0, 50);
    const worst = h => ['high', 'medium', 'low'].find(k => h.findings.some(f => f.severity === k && !f.accepted));
    const port = s => `<li${s.new ? ' class="new"' : ''} title="${esc([s.banner, s.http?.title, s.http?.server, s.tls?.subject && 'Certificate: ' + s.tls.subject].filter(Boolean).join(' · '))}"><b>${s.port}</b> ${esc(s.name)}</li>`;
    const rows = shown.map(h => {
      const w = h.trust === 'same' ? null : worst(h);
      return [`${esc(h.name || (h.kind === 'public' ? 'Public address' : 'Unnamed'))}<small>${esc([h.kind === 'public' ? '' : h.what, h.vendor].filter(Boolean).join(' · '))}</small>`,
        `${esc(h.address)}${h.new ? ' ' + badge('partial', 'New') : ''}${h.mac ? `<small class="mono">${esc(h.mac)}</small>` : ''}`,
        h.services.length ? `<ul class="scan-ports">${h.services.map(port).join('')}</ul>${h.open > h.services.length ? `<small>${formatCount(h.open)} ports are open in all</small>` : ''}` : '<small>Nothing open</small>',
        h.trust === 'same' ? '<small>Not from outside</small>' : w ? badge(tones[w], words[w]) : badge('online', 'Fine'), esc(ago(h.at))];
    });
    return `<section class="op-box scan-table"><h2>What is there</h2>${table(['Device', 'Address', 'Open', 'Findings', 'Scanned'], rows)}
      ${shown.length < found.hosts.length ? `<p class="speed-note"><button type="button" class="link" data-all>Show all ${formatCount(found.hosts.length)}</button></p>` : ''}</section>`;
  }

  function history(data) {
    if (!data.scans.length) return '';
    const words_ = {queued:['pending', 'Waiting'], running:['pending', 'Running'], done:['online', 'Done'], stopped:['stale', 'Stopped'], failed:['error', 'Failed']};
    const rows = data.scans.slice(0, 20).map(s => {
      const [tone, word] = s.trust === 'same' && s.state === 'done' ? ['partial', 'Proves nothing'] : words_[s.state];
      return [esc(date(s.created)), s.kind === 'public' ? 'From the internet' : 'Inside the network', `<span class="scan-target">${esc(s.target.replaceAll(',', ', '))}</span>${s.ports === 'all' ? '<small>Every port</small>' : ''}`,
        esc(s.runner ? s.connector || 'Stratum Sensor' : 'Stratum server'), s.planned ? 'Schedule' : esc(s.actor), badge(tone, word)];
    });
    return `<details class="op-box scan-table" data-keep="history" ${state.open.has('history') ? 'open' : ''}><summary>Past scans</summary>${table(['Time', 'Kind', 'Scanned', 'From', 'Started by', 'Result'], rows)}</details>`;
  }

  // ---------------------------------------------------------------- actions

  async function act(kind, work) {
    state.busy = kind; state.error[kind] = '';
    try { await work() } catch (error) { state.error[kind] = error.message }
    state.busy = '';
    if (page === 'exposure') await again();
  }

  function start(kind, data) {
    const f = state.form, site = $('site').value;
    const body = kind === 'public' ? {site, kind, address:f.address, vantage:f.vantage, ports:f.ports, mine:f.mine}
      : {site, kind, networks:chosen(data).join(','), skip:f.skip};
    return act(kind, () => post('', body));
  }

  function repeat(kind, data) {
    const p = data.plans[kind], f = state.form, site = $('site').value;
    const picked = p?.target || (f.networks ? chosen(data).join(', ') : ''), skip = p ? p.skip : f.skip;
    opUI.panel(kind === 'public' ? 'Repeat the scan from the internet' : 'Repeat the network scan',
      `<label>Repeat<select name="every">${options(every, String(p?.every ?? 7))}</select></label>
      <label>Start at<select name="hour">${options(hours, String(p?.hour ?? 2))}</select></label>
      <p>In the site's own time (${esc(data.timezone)}).</p>
      ${kind === 'network' ? `<label>Subnets<input name="networks" maxlength="1000" value="${esc(picked)}" placeholder="All of the site's management networks"></label>
        <label>Leave out<input name="skip" maxlength="1000" value="${esc(skip)}"></label>`
        : `<label>Check<select name="ports">${options([['common', 'The usual ports'], ['all', 'Every port']], p?.ports || 'common')}</select></label>
        <p>It runs from the Stratum server, and only to an address that was confirmed here.</p>`}
      <p>Turn on “Serious finding in an exposure scan” and “New device on the network” under Alerts to hear about changes.</p>
      <footer>${opUI.action('Save', true)}</footer>`,
      async v => {
        await post('/plan', {site, kind, every:+v.every, hour:+v.hour, ...(kind === 'network' ? {networks:v.networks, skip:v.skip} : {ports:v.ports})});
        $('guide').close();
        again();
      });
  }

  function accept(g) {
    const site = $('site').value, send = async (accepted, note = '') => {
      for (const w of g.where) await post('/accept', {site, finding:w.finding.id, note, accepted});
    };
    if (state.handled) return act('', () => send(false));
    const all = g.where.length > 1 ? ` This covers all ${g.where.length} places.` : '';
    opUI.panel('Mark as meant to be so', `<p><b>${esc(g.title)}</b></p><p>It no longer counts as a finding here and raises no alert.${all} A new version or another port counts again.</p>
      <label>Why (optional)<input name="note" maxlength="300" placeholder="Customer website"></label><footer>${opUI.action('Mark', true)}</footer>`,
      async v => { await send(true, v.note); $('guide').close(); again() });
  }

  // ---------------------------------------------------------------- the page

  function wire(root, data, found, groups) {
    const on = (selector, work) => root.querySelectorAll(selector).forEach(e => { e.onclick = () => work(e) });
    for (const form of root.querySelectorAll('form[data-kind]')) {
      form.oninput = e => { const t = e.target; if (t.name !== 'net' && t.name in state.form) state.form[t.name] = t.type === 'checkbox' ? t.checked : t.value };
      form.onchange = e => {
        if (e.target.name === 'net') state.form.networks = [...form.querySelectorAll('[name=net]:checked')].map(x => x.value);
        if (['net', 'address', 'vantage'].includes(e.target.name)) again();
      };
      form.onsubmit = e => { e.preventDefault(); form.querySelector('[type=submit]').disabled = true; start(form.dataset.kind, data) };
    }
    on('[data-stop]', e => { e.disabled = true; act('', () => post(`/${encodeURIComponent(e.dataset.stop)}/stop`, {})) });
    on('[data-plan]', e => repeat(e.dataset.plan, data));
    on('[data-know]', e => { e.disabled = true; act('', () => post('/devices', {site:$('site').value, macs:e.dataset.know ? [e.dataset.know] : found.new.map(d => d.mac)})) });
    on('[data-severity]', e => { state.severity = e.dataset.severity; again() });
    on('[data-handled]', () => { state.handled = !state.handled; state.severity = ''; again() });
    on('[data-accept]', e => accept(groups[+e.dataset.accept]));
    on('[data-all]', () => { state.all = true; again() });
    root.querySelectorAll('[data-keep]').forEach(e => { e.ontoggle = () => state.open[e.open ? 'add' : 'delete'](e.dataset.keep) });
  }

  async function view(root, current) {
    clearTimeout(state.timer);
    const site = $('site').value;
    if (!site) { root.innerHTML = '<section class="op-box"><p>Choose one site at the top. A scan belongs to one site.</p></section>'; return }
    if (state.site !== tenant + '|' + site) Object.assign(state, {site:tenant + '|' + site, form:fresh(), severity:'', handled:false, error:{}, busy:'', all:false});
    const query = '?site=' + encodeURIComponent(site);
    const [data, found] = await Promise.all([api('site-scans' + query), api('site-scans/results' + query)]);
    if (!current()) return;
    if (data.scans.some(live)) state.timer = setTimeout(() => { if (page === 'exposure' && !document.hidden) showOperation() }, 2000);
    // The console refreshes on its own: only a difference draws again.
    const {stamp, ...rest} = data;
    const key = JSON.stringify([rest, found, state.severity, state.handled, state.error, state.busy, state.all]);
    if (root.key === key && root.children.length) return;
    root.key = key;
    const focus = root.contains(document.activeElement) ? document.activeElement.id : '';
    const groups = grouped(found.hosts);
    root.innerHTML = `${verdict(data, state.handled ? grouped(found.hosts, false) : groups)}<div id="exposure-scans"><div class="scan-cards">${publicCard(data)}${networkCard(data)}</div>${state.error[''] ? `<p class="speed-error" role="alert">${esc(state.error[''])}</p>` : ''}${newcomers(found)}${findings(found, groups)}${devices(found)}${history(data)}</div>`;
    if (focus) $(focus)?.focus();
    wire(root, data, found, groups);
  }
  document.addEventListener('visibilitychange', () => { if (!document.hidden && page === 'exposure' && !$('shell').hidden) showOperation() });
  return {view};
})();
operationsPages.exposure = exposureView.view;
