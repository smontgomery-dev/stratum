'use strict';

// Stratum Deception (decoys.py), a plugin: fake services beside a site's connector that
// nobody has a reason to touch. Shows who did and what each visit looked like, whether the
// decoys really listen, and which scanners are approved. What somebody typed into a decoy
// is never known here.
const decoysView = (() => {
  const {esc, panel, action} = opUI;
  const LABELS = {share:'File share', web:'Sign-in page', telnet:'Telnet'};
  const ABOUT = {share:'Looks like a Windows file server', web:'A plain page that asks for a user name and password', telnet:'An old text sign-in, as on forgotten equipment'};
  const BADGES = {running:['online','Listening'], partial:['partial','Partly listening'], starting:['stale','Starting'], command:['partial','One step left'], failed:['error','Not working'], waiting:['pending','Waiting'], offline:['error','Stratum Sensor offline'], unsupported:['pending','Not possible here'], off:['stale','Off']};
  const channels = {email:'email', push:'the phone app', webhook:'the webhook', teams:'Microsoft Teams'};
  const ways = list => list.map(x => channels[x] || x).join(', ');
  const plural = (n, one, many = one + 's') => `${formatCount(n)} ${n === 1 ? one : many}`;
  const mono = value => `<span class="mono">${esc(value)}</span>`;
  const seen = at => `<span title="${esc(date(at))}">${ago(at)} ago</span>`;
  const words = list => Object.keys(LABELS).filter(s => list.includes(s)).map(s => s === 'telnet' ? 'Telnet' : LABELS[s].toLowerCase()).join(', ').replace(/, ([^,]*)$/, ' and $1');
  const state = {note:'', open:new Set(), who:null};
  const again = () => { $('operations-view').decoyKey = null; return showOperation() };
  const done = () => { $('guide').close(); state.note = ''; again() };
  const every = () => !$('site').value;

  // ------------------------------------------------------------ who touched one

  const sites = list => list.length > 2 ? plural(list.length, 'other site') : list.map(esc).join(' and ');
  const title = x => x.signins ? 'tried to sign in to a decoy' : 'connected to a decoy';
  const check = x => x.accounts.length ? 'Find the device and ask who uses it. If nobody there did this, disconnect the device and change that account\'s password.'
    : 'Find the device and ask who uses it. If it is your own scanner, approve it. If nobody can explain it, disconnect the device.';
  const facing = x => x.name ? `<b>${esc(x.name)}</b> ${mono(x.source)}` : `<b class="mono">${esc(x.source)}</b>`;

  function card(x, i) {
    const body = [
      `It reached the ${esc(words(x.services))}${x.hits ? ` with ${plural(x.hits, 'connection')}` : ''}, last ${seen(x.last_seen)}.`,
      x.signins ? `${plural(x.signins, 'sign-in was', 'sign-ins were')} tried${x.accounts.length ? ` with the Windows account ${x.accounts.map(mono).join(', ')}` : ''}.` : '',
      x.computer ? `It calls itself ${mono(x.computer)}.` : '',
      x.listed ? '' : 'The address is outside this site\'s networks, so the decoy did not answer it.',
    ].filter(Boolean).join(' ');
    const signs = [...x.signs, ...(x.elsewhere.length ? [`The same visitor or account was also at ${sites(x.elsewhere)}.`] : [])];
    return `<article class="ip-conflict ${x.severity === 'high' ? '' : 'soft'}"><div>${icon('warning')}<span>${facing(x)} <strong>${title(x)}</strong>${every() ? ` <small>${esc(x.site)}</small>` : ''}
      <p>${body}</p>${signs.length ? `<ul class="decoy-signs">${signs.map(t => `<li>${x.elsewhere.length && t === signs.at(-1) ? t : esc(t)}</li>`).join('')}</ul>` : ''}</span></div><span class="lan-actions">
      <button type="button" data-who="${i}">See every visit</button><button type="button" data-handled="${i}">Mark as handled</button></span></article>`;
  }

  // ------------------------------------------------------------ one visitor

  function did(v) {
    if (!v.answered) return 'Got no answer';
    const parts = [v.signins ? `${v.signins === 1 ? 'Tried to sign in' : `Tried to sign in ${formatCount(v.signins)} times`}${v.account ? ` as ${mono(v.account)}` : ''}` : '', ...v.did.map(esc)].filter(Boolean);
    if (!parts.length) return v.silent ? 'Connected and said nothing, as a check for open ports does' : 'Talked to the decoy without signing in';
    const text = parts.join(', ');
    return text[0].toUpperCase() + text.slice(1);
  }

  function visitor(root, x) {
    const where = x.place && [x.place.device, x.place.port].filter(Boolean).map(esc).join(' · ');
    const facts = historyView.facts([
      ['Connections', formatCount(x.hits)], ['Sign-ins tried', formatCount(x.signins)],
      ['First seen', esc(day(x.first_seen)), esc(new Date(x.first_seen * 1000).toLocaleTimeString([], {hour:'numeric', minute:'2-digit'}))],
      ['Last seen', `${ago(x.last_seen)} ago`]]);
    const known = [
      ['Address', mono(x.source)], ['MAC address', x.mac ? mono(x.mac) : 'Not known'],
      ['Connected at', where ? `${where}${x.place.vlan ? ` <small>VLAN ${esc(x.place.vlan)}, ${ago(x.place.last_seen)} ago</small>` : ` <small>${ago(x.place.last_seen)} ago</small>`}` : 'Not known'],
      x.computers.length && ['Calls itself', x.computers.map(mono).join(', ')],
      x.systems.length && ['System it reports', x.systems.map(esc).join(', ')],
      x.tools.length && ['Program', x.tools.map(esc).join(', ')],
      x.accounts.length && ['Accounts tried', x.accounts.map(mono).join(', ')],
    ].filter(Boolean);
    const reason = {account:'the same account', computer:'the same computer name', device:'the same network card'};
    root.innerHTML = `<div class="ipam lan-threats decoy-visitor"><button type="button" class="link" data-back>${icon('left')}All visitors</button>
      <section class="panel"><div class="ip-head"><h2>${facing(x)}</h2><div class="op-row"><button type="button" data-find>Find device</button>${x.mac && quarantineView.can(x) ? '<button type="button" data-hold>Quarantine</button>' : ''}${x.approved ? '' : '<button type="button" data-approve>It is our scanner</button>'}${x.approved ? '<span class="badge online">Approved scanner</span>' : x.open ? '<button type="button" class="primary" data-handled>Mark as handled</button>' : '<button type="button" data-reopen>Open again</button>'}</div></div>
        ${state.note ? `<p class="wclient-meta" role="status">${esc(state.note)}</p>` : ''}
        <p class="wclient-meta">${esc(x.site)}. This device ${title(x)}.</p>
        ${x.signs.length ? `<ul class="decoy-signs wide">${x.signs.map(t => `<li>${esc(t)}</li>`).join('')}</ul>` : ''}
        ${x.approved || !x.open ? '' : `<p class="wclient-meta"><b>What to do:</b> ${check(x)}</p>`}
        ${facts}
        <dl class="decoy-known">${known.map(([k, v]) => `<div><dt>${k}</dt><dd>${v}</dd></div>`).join('')}</dl>
        ${x.computers.length || x.systems.length || x.tools.length ? '<p class="wclient-meta">The computer name, system and program are what the visitor says about itself. It can lie.</p>' : ''}
        ${x.incident ? `<p class="wclient-meta">Part of the incident <button type="button" class="link" data-incident>${esc(x.incident.title)}</button>.</p>` : ''}</section>
      ${x.elsewhere.length ? `<section class="panel"><div class="panel-title"><h2>Also seen elsewhere</h2></div><div class="ip-table">${table(['Site','Address','Recognized by',''], x.elsewhere.map((e, i) => [esc(e.site), mono(e.source), `${reason[e.kind]}, ${mono(e.name)}`, `<button type="button" data-other="${i}">See visits</button>`]))}</div></section>` : ''}
      <section class="panel"><div class="panel-title"><h2>Every visit</h2></div>
        ${x.visits.length ? `<div class="ip-table">${table(['When','Decoy','What it did','How long','Stratum Sensor'], x.visits.map(v => [`<span title="${ago(v.at)} ago">${esc(date(v.at))}</span>`, `${LABELS[v.service]}`, `${did(v)}${v.tool || v.computer ? `<small class="port-sub">${[v.tool, v.computer].filter(Boolean).map(esc).join(' · ')}</small>` : ''}`, v.seconds < 1 ? 'Under 1 s' : `${v.seconds} s`, esc(v.connector || '–')]))}</div>
          ${x.described > x.visits.length ? `<p class="wclient-meta">The newest ${x.visits.length} of ${formatCount(x.described)} described visits.</p>` : ''}
          ${x.hits > x.described ? `<p class="wclient-meta">${plural(x.hits - x.described, 'more connection was', 'more connections were')} counted without details: only the first ones of a burst are described.</p>` : ''}`
          : '<p class="wclient-meta">Only the number of connections is known. The Stratum Sensor describes single visits once its install is updated.</p>'}</section></div>`;
    const bind = (query, run) => root.querySelectorAll(query).forEach(b => b.onclick = () => run(b));
    const back = () => { state.who = null; state.note = ''; again() };
    bind('[data-back]', back);
    bind('[data-find]', () => clientDetail.openFor({site:x.site, ip:x.source, name:x.name}));
    bind('[data-hold]', () => quarantineView.open({site:x.site, mac:x.mac}));
    bind('[data-approve]', () => approve(x));
    bind('[data-handled]', b => send(b, 'decoys/handled', {site:x.site, source:x.source}));
    bind('[data-reopen]', b => send(b, 'decoys/handled', {site:x.site, source:x.source, handled:false}));
    bind('[data-incident]', () => navigate('incidents'));
    bind('[data-other]', b => { const e = x.elsewhere[b.dataset.other]; state.who = {site:e.site, source:e.source, from:$('site').value}; again() });
  }

  // ------------------------------------------------------------ figures

  const range = d => { const end = Math.floor(d.generated / 86400) * 86400 + 86400; return {start:end - d.days * 86400, end, step:86400} };
  // Two bars per day on one scale: one connection can try several sign-ins.
  function bars(d) {
    const r = range(d), at = new Map(d.timeline.map(p => [p.at, p]));
    const points = Array.from({length:d.days}, (_, i) => at.get(r.start + i * 86400) || {at:r.start + i * 86400, hits:0, signins:0, sources:0});
    const high = Math.max(1, ...points.flatMap(p => [p.hits, p.signins]));
    const part = n => `${(100 * n / high).toFixed(2)}%`;
    const html = `<div class="net-charts hist-chart decoy-chart" tabindex="0" role="group" aria-label="Visits to decoys per day. Use the arrow keys to read values."><div class="vm-legend"><span><i></i>Connections</span><span><i class="tried"></i>Sign-ins tried</span></div>
      <div class="net-area"><span class="net-top">${formatCount(high)}</span><div class="decoy-bars" aria-hidden="true">${points.map(p => `<i><b style="height:${part(p.hits)}" ${p.hits ? '' : 'hidden'}></b><b class="tried" style="height:${part(p.signins)}" ${p.signins ? '' : 'hidden'}></b></i>`).join('')}</div></div>
      <div class="net-axis">${[0, .25, .5, .75, 1].map(f => `<span>${esc(new Date((r.start + Math.min(d.days - 1, f * d.days | 0) * 86400) * 1000).toLocaleDateString([], {month:'short', day:'numeric', timeZone:'UTC'}))}</span>`).join('')}</div>
      <div class="net-cursor" hidden></div><div class="net-tip" role="status" hidden></div></div>`;
    return {html, points, range:r};
  }

  function accounts(d) {
    if (!d.accounts.length) return '';
    return `<section class="panel"><div class="panel-title"><h2>Accounts somebody tried</h2></div>
      <p class="wclient-meta">Windows accounts used against the file share. If one of them is real, somebody has its password or is guessing it: change it.</p>
      <div class="ip-table">${table(['Account','Tried by','Last time'], d.accounts.map(a => [mono(a.account), a.by.slice(0, 4).map(b => `<button type="button" class="link mono" data-visitor="${esc(b.source)}" data-site="${esc(b.site)}">${esc(b.source)}</button>${every() ? ` <small>${esc(b.site)}</small>` : ''}`).join(', ') + (a.by.length > 4 ? ` and ${a.by.length - 4} more` : ''), seen(a.last)]))}</div></section>`;
  }

  // ------------------------------------------------------------ the sites

  // One connector: a tile per decoy that says whether it listens, and when it was last touched.
  function box(b) {
    const tiles = b.decoys.filter(x => x.chosen).map(x => {
      const [tone, word] = x.addresses.length ? ['online', 'Listening'] : x.trouble ? ['error', 'Not open'] : ['pending', 'Closed'];
      return `<div class="decoy-tile"><b>${LABELS[x.service]}</b><span class="badge ${tone}">${word}</span><small>${x.addresses.length ? esc(x.addresses.map(a => `${a}:${x.port}`).join(', ')) : x.trouble ? esc(x.trouble[0].toUpperCase() + x.trouble.slice(1)) : `TCP ${x.port}`}</small><small>${x.last ? `Last visit ${ago(x.last)} ago` : 'No visit yet'}</small></div>`;
    }).join('');
    const fine = ['running','partial'].includes(b.state);
    return `<div class="decoy-box"><p><b>${esc(b.name)}</b>${fine ? '' : ' ' + esc(b.text)}</p>${fine ? `<div class="decoy-tiles">${tiles}</div>` : ''}
      ${b.counts ? '<p class="wclient-meta">These decoys count connections only. What single visits did shows once this Stratum Sensor\'s install is updated.</p>' : ''}</div>`;
  }

  function siteBlock(s) {
    const [tone, word] = BADGES[s.state] || BADGES.failed;
    const outside = s.boxes.reduce((n, b) => n + (b.outside?.count || 0), 0);
    const button = !s.connector ? '' : `<button type="button" data-setup="${esc(s.site)}" class="${s.enabled ? '' : 'primary'}">${s.enabled ? 'Change' : 'Turn on'}</button>${s.enabled ? `<button type="button" data-off="${esc(s.site)}">Turn off</button>` : ''}`;
    return `<article class="flow-site decoy-site"><div class="op-row"><b>${esc(s.site)}</b><span class="badge ${tone}">${word}</span>${button}</div>
      ${!s.connector ? '<p>Decoys run beside a Stratum Sensor. This site has none.</p>' : !s.enabled ? '' : `<p>Visitors see a computer named ${mono(s.name)}.</p>
      ${s.boxes.map(box).join('') || '<p>No Stratum Sensor of this site is paired.</p>'}
      ${s.command ? `<div class="cap-command"><code>${esc(s.command)}</code><button type="button" data-copy>Copy</button></div>` : ''}
      ${outside ? `<p class="ids-note">${plural(outside, 'connection')} came from the internet and got no answer. Something forwards a decoy's port to the Stratum Sensor: check the port forwards of this site's firewall.</p>` : ''}
      <p>${s.alerts.on.length ? `Contacts are sent by ${esc(ways(s.alerts.on))}. <button type="button" class="link" data-alerts>Change</button>`
        : s.alerts.ready.length ? `<span class="ids-note">Nobody is told when a decoy is touched.</span> <button type="button" data-tell="${esc(s.site)}">Send it by ${esc(ways(s.alerts.ready))}</button>`
        : '<span class="ids-note">Nobody is told when a decoy is touched.</span> <button type="button" data-alerts>Set up alerts</button>'}</p>`}</article>`;
  }

  function verdict(d) {
    const on = d.sites.filter(s => s.enabled), live = on.filter(s => ['running','partial'].includes(s.state));
    if (d.open) return '';
    if (!on.length) return '<p class="wclient-meta">No decoys yet. Turn them on for a site below, or choose more sites under Plugins. Nobody has a reason to touch one, so a single connection is worth a look.</p>';
    if (live.length < on.length) return `<p class="wclient-meta">${icon('warning')} ${live.length ? `Decoys listen at ${live.length} of ${plural(on.length, 'site')}.` : 'No decoy listens yet.'} An empty list does not mean that nobody is looking around.</p>`;
    return `<p class="wclient-meta">Nobody touched a decoy${on.length > 1 ? ` at ${on.length} sites` : ''} in the last ${d.days} days, apart from what is listed below as handled or approved.</p>`;
  }

  // ------------------------------------------------------------ the page

  function draw(root, d) {
    const here = $('site').value;
    if (here && !hasPlugin('deception', here)) {
      root.innerHTML = `<section class="panel">${empty('shield', 'Not installed at this site', `Stratum Deception runs at ${plural(pluginSites.deception.length, 'other site')}, not at ${here}.`, `<button type="button" class="primary" data-plugins>Open Plugins</button>`)}</section>`;
      root.querySelector('[data-plugins]').onclick = () => navigate('plugins');
      return;
    }
    const waiting = d.sources.map((x, i) => [x, i]).filter(([x]) => x.open && !x.approved);
    const past = d.sources.map((x, i) => [x, i]).filter(([x]) => !x.open || x.approved);
    const listening = d.sites.flatMap(s => s.boxes).filter(b => ['running','partial'].includes(b.state)).length, all = d.sites.reduce((n, s) => n + s.boxes.length, 0);
    const graph = d.timeline.length ? bars(d) : null;
    const tile = (label, value, bad) => `<div class="metric ${bad ? 'weak' : ''}"><span>${label}</span><strong>${typeof value === 'number' ? formatCount(value) : value}</strong></div>`;
    root.innerHTML = `<div class="ipam lan-threats">
      <section class="panel"><div class="wclient-stats">${tile('To look into', d.open, d.open)}${tile('Tried to sign in', d.high, d.high)}${tile(`Visitors in ${d.days} days`, d.total)}${tile('Stratum Sensors listening', `${formatCount(listening)} <small>of ${formatCount(all)}</small>`, all && listening < all)}</div>
        ${state.note ? `<p class="wclient-meta" role="status">${esc(state.note)}</p>` : ''}${verdict(d)}
        ${waiting.map(([x, i]) => card(x, i)).join('')}
        ${d.total > d.sources.length ? `<p class="wclient-meta">The newest ${d.sources.length} of ${formatCount(d.total)} addresses.</p>` : ''}
        ${past.length ? `<details class="ip-group" data-keep="past" ${state.open.has('past') ? 'open' : ''}><summary>Handled or approved <b>${formatCount(past.length)}</b></summary><div class="ip-table">${table(['Device', ...(every() ? ['Site'] : []), 'Decoys', 'What it did', 'Last seen', ''], past.map(([x, i]) => [`${x.name ? `${esc(x.name)}<small class="port-sub mono">${esc(x.source)}</small>` : mono(x.source)}`, ...(every() ? [esc(x.site)] : []), esc(words(x.services)), x.signins ? 'Tried to sign in' : 'Connected', seen(x.last_seen), `<span class="op-row">${x.approved ? '<span class="badge online">Approved scanner</span>' : `<button type="button" data-reopen="${i}">Open again</button>`}<button type="button" data-who="${i}">See visits</button></span>`]))}</div></details>` : ''}</section>
      ${graph ? `<section class="panel"><div class="panel-title"><h2>Visits per day</h2></div>${graph.html}</section>` : ''}
      ${accounts(d)}
      <section class="panel"><div class="panel-title"><h2>Decoys</h2><button type="button" data-plugins>Choose sites</button></div>
        <p class="wclient-meta">A decoy is a fake service on the Stratum Sensor's computer. It leads nowhere, and runs apart from the Stratum Sensor and its data. It answers this site's own networks only, never the internet.</p>
        ${d.sites.map(siteBlock).join('') || '<p class="wclient-meta">No site yet.</p>'}</section>
      <section class="panel"><div class="panel-title"><h2>Approved scanners</h2><button type="button" data-add>${icon('plus')}Approve a scanner</button></div>
        <p class="wclient-meta">Stratum's own network scans never count. Add other programs that look at every address, such as a vulnerability scanner, an inventory tool or a monitoring server.</p>
        ${d.scanners.length ? `<div class="ip-table">${table(['Address', ...(every() ? ['Site'] : []), 'Note', 'Approved by', ''], d.scanners.map(s => [mono(s.network.replace(/\/32$/, '')), ...(every() ? [esc(s.site)] : []), esc(s.note || '–'), `${esc(s.actor)}<small class="port-sub">${esc(day(s.created))}</small>`, `<button type="button" data-remove="${esc(s.id)}">Remove</button>`]))}</div>` : ''}</section></div>`;
    const bind = (query, run) => root.querySelectorAll(query).forEach(b => b.onclick = () => run(b));
    const site = name => d.sites.find(s => s.site === name);
    bind('[data-setup]', b => setup(site(b.dataset.setup), d.ports));
    bind('[data-off]', b => off(site(b.dataset.off)));
    bind('[data-tell]', b => send(b, 'decoys/settings', {site:b.dataset.tell, enabled:true, alert:true}));
    bind('[data-alerts]', () => navigate('alerts'));
    bind('[data-copy]', async b => { await navigator.clipboard.writeText(b.previousElementSibling.textContent); b.textContent = 'Copied' });
    if (graph) historyView.hover(root.querySelector('.decoy-chart'), graph.points, graph.range, p => [['Sign-ins tried', formatCount(p.signins)], ['Connections', formatCount(p.hits)], ['Visitors', formatCount(p.sources)]]);
    const look = (site, source) => { state.who = {site, source}; state.note = ''; again().then(() => scrollTo({top:0})) };
    bind('[data-who]', b => { const x = d.sources[b.dataset.who]; look(x.site, x.source) });
    bind('[data-visitor]', b => look(b.dataset.site, b.dataset.visitor));
    bind('[data-plugins]', () => navigate('plugins'));
    bind('[data-handled]', b => { const x = d.sources[b.dataset.handled]; send(b, 'decoys/handled', {site:x.site, source:x.source}) });
    bind('[data-reopen]', b => { const x = d.sources[b.dataset.reopen]; send(b, 'decoys/handled', {site:x.site, source:x.source, handled:false}) });
    bind('[data-add]', () => approve(null));
    bind('[data-remove]', b => send(b, `decoys/scanners/${encodeURIComponent(b.dataset.remove)}/delete`, {}));
    root.querySelectorAll('[data-keep]').forEach(x => x.ontoggle = () => state.open[x.open ? 'add' : 'delete'](x.dataset.keep));
  }
  async function send(button, path, body) {
    button.disabled = true;
    try { await api(path, body); state.note = '' } catch (error) { state.note = error.message }
    again();
  }

  function setup(s, ports) {
    const tell = !s.alerts.on.length && s.alerts.ready.length;
    panel(`${s.enabled ? 'Decoys' : 'Turn on decoys'} · ${s.site}`, `<p>These services are fake. Any connection to one shows here${s.enabled ? '' : ' and can raise an alert'}.</p>
      ${Object.keys(LABELS).map(k => `<label class="inline"><input type="checkbox" name="${k}" ${s.services.includes(k) ? 'checked' : ''}><span>${LABELS[k]} <small>TCP ${ports[k]}. ${ABOUT[k]}</small></span></label>`).join('')}
      <label>Name it shows<input name="title" maxlength="15" required pattern="[A-Za-z0-9]([A-Za-z0-9\\-]*[A-Za-z0-9])?" value="${esc(s.name)}" autocomplete="off"><small>Choose one that fits your other servers.</small></label>
      <label>Other networks of this site<input name="networks" maxlength="1000" value="${esc(s.networks)}" placeholder="For example 10.20.0.0/16, 10.30.0.0/16" autocomplete="off"><small>Decoys answer ${esc(s.base || 'the site\'s management networks')}. Add the networks of your clients, so that decoys answer there too. A connection from any other private address is still reported.</small></label>
      ${tell ? `<label class="inline"><input type="checkbox" name="alert" checked> Tell me by ${esc(ways(s.alerts.ready))}, like this site's other alerts</label>` : ''}
      <p><small>What somebody types into a decoy is thrown away at the site. Stratum keeps the address, the time, the decoy, that a sign-in was tried, and the name of a Windows account.</small></p><footer>${action(s.enabled ? 'Save' : 'Turn on', true)}</footer>`,
      async v => {
        const services = Object.keys(LABELS).filter(k => v[k] === 'on');
        if (!services.length) throw new Error('Choose at least one decoy, or turn decoys off.');
        await api('decoys/settings', {site:s.site, enabled:true, services, name:v.title.trim(), networks:v.networks, alert:v.alert === 'on'});
        done();
      });
  }
  function off(s) {
    panel(`Turn off decoys · ${s.site}`, `<p>The fake services at ${esc(s.site)} close within a few seconds. What was noticed so far stays.</p><footer>${action('Turn off', true)}</footer>`,
      async () => { await api('decoys/settings', {site:s.site, enabled:false}); done() });
  }
  function approve(x) {
    const site = x?.site || $('site').value;
    panel(x ? `Approve ${x.source}` : 'Approve a scanner', `<p>${x ? `Contacts from this address at ${esc(site)} raise nothing from now on, and earlier ones count as explained.` : 'Contacts from this address raise nothing.'} Whoever takes over that device goes unnoticed too, so approve only what you know.</p>
      ${site ? '' : opUI.field('site', 'Site', locations.map(s => s.name))}<label>Address<input name="network" required maxlength="18" value="${esc(x?.source || '')}" ${x ? 'readonly' : ''} placeholder="10.1.2.3, or a network up to /24" autocomplete="off"></label>
      <label>What it is<input name="note" maxlength="200" placeholder="Optional, for example: vulnerability scanner" autocomplete="off"></label><footer>${action('Approve', true)}</footer>`,
      async v => { await api('decoys/scanners', {site:site || v.site, network:v.network.trim(), note:v.note || ''}); done() });
  }

  async function show(root, current) {
    // The visitor belongs to the site that was chosen when it was opened.
    if (state.who && $('site').value && state.who.site !== $('site').value && state.who.from !== $('site').value) state.who = null;
    let data, who = null;
    try {
      [data, who] = await Promise.all([api('decoys?site=' + encodeURIComponent($('site').value)),
        state.who && api(`decoys/visitor?site=${encodeURIComponent(state.who.site)}&source=${encodeURIComponent(state.who.source)}`)]);
    } catch (error) {
      if (!current()) return;
      if (state.who) { state.who = null; state.note = error.message; return show(root, current) }
      root.innerHTML = `<section class="panel">${empty('warning', 'This page is unavailable', error.message)}</section>`; root.decoyKey = null;
      return;
    }
    if (!current()) return;
    const count = $('decoy-count');
    count.hidden = !data.open; count.textContent = String(data.open); count.title = plural(data.open, 'address', 'addresses') + ' to look into';
    const key = JSON.stringify([state.note, $('site').value, {...data, generated:0}, who]);
    if (key === root.decoyKey && root.children.length) return;
    root.decoyKey = key;
    if (who) visitor(root, who); else draw(root, data);
  }
  // One line on the Features tab of a connector (connector_features.js).
  connectorFeatures.add({key:'decoys', page:'decoys', name:'Stratum Deception', line:'Fake services that nobody has a reason to touch, so whoever does stands out.',
    async state(name) {
      if (!hasPlugin('deception', name)) return {badge:['pending','Not added'], text:'A plugin. Add it for this site first.', actions:[['Add', () => pluginsView.add('deception'), true]]};
      const d = await api('decoys?site=' + encodeURIComponent(name)), s = d.sites.find(x => x.site === name);
      if (!s) return null;
      return {badge:BADGES[s.state] || BADGES.failed, text:!s.enabled ? '' : d.open ? `${plural(d.open, 'address', 'addresses')} to look into.` : 'Nothing to look into.',
        actions:!s.connector ? [] : !s.enabled ? [['Turn on', () => setup(s, d.ports), true]] : [['Change', () => setup(s, d.ports)], ['Turn off', () => off(s)]]};
    }});
  return {page:show};
})();
operationsPages.decoys = decoysView.page;
