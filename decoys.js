'use strict';

// Security › Decoys (decoys.py): fake services beside a site's connector that nobody has a
// reason to touch. Shows who did, whether the decoys really listen, and which scanners are
// approved. What somebody typed into a decoy is never known here.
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
  const state = {note:'', open:new Set()};
  const again = () => { $('operations-view').decoyKey = null; return showOperation() };
  const done = () => { $('guide').close(); state.note = ''; again() };
  const every = () => !$('site').value;

  // ------------------------------------------------------------ who touched one

  function card(x, i) {
    const who = x.name ? `<b>${esc(x.name)}</b> ${mono(x.source)}` : `<b class="mono">${esc(x.source)}</b>`;
    const title = x.signins ? 'tried to sign in to a decoy' : 'connected to a decoy';
    const body = [
      `It reached the ${esc(words(x.services))}${x.hits ? ` with ${plural(x.hits, 'connection')}` : ''}, first ${esc(date(x.first_seen))}, last ${seen(x.last_seen)}.`,
      x.signins ? `${plural(x.signins, 'sign-in was', 'sign-ins were')} tried${x.accounts.length ? ` with the Windows account ${x.accounts.map(mono).join(', ')}` : ''}. The password was not kept.` : '',
      x.mac ? `MAC address ${mono(x.mac)}.` : '',
      x.listed ? '' : 'The address is outside this site\'s networks, so the decoy did not answer it.',
    ].filter(Boolean).join(' ');
    const check = x.accounts.length ? 'Find the device and ask who uses it. If nobody there did this, disconnect the device and change that account\'s password.'
      : 'Find the device and ask who uses it. If it is your own scanner, approve it. If nobody can explain it, disconnect the device.';
    return `<article class="ip-conflict ${x.severity === 'high' ? '' : 'soft'}"><div>${icon('warning')}<span>${who} <strong>${title}</strong>${every() ? ` <small>${esc(x.site)}</small>` : ''}
      <p>${body}</p><p><b>What to do:</b> ${check}</p></span></div><span class="lan-actions">
      <button type="button" data-find="${i}">Find device</button>${x.mac && quarantineView.can(x) ? `<button type="button" data-hold="${i}">Quarantine</button>` : ''}<button type="button" data-approve="${i}">It is our scanner</button><button type="button" data-handled="${i}">Mark as handled</button></span></article>`;
  }

  // ------------------------------------------------------------ the sites

  function siteBlock(s) {
    const [tone, word] = BADGES[s.state] || BADGES.failed;
    const outside = s.boxes.reduce((n, b) => n + (b.outside?.count || 0), 0);
    const button = !s.connector ? '' : `<button type="button" data-setup="${esc(s.site)}" class="${s.enabled ? '' : 'primary'}">${s.enabled ? 'Change' : 'Turn on'}</button>${s.enabled ? `<button type="button" data-off="${esc(s.site)}">Turn off</button>` : ''}`;
    return `<article class="flow-site decoy-site"><div class="op-row"><b>${esc(s.site)}</b><span class="badge ${tone}">${word}</span>${button}</div>
      ${!s.connector ? '<p>Decoys run beside a Stratum Sensor. This site has none.</p>' : !s.enabled ? '' : `<p>${esc(s.services.map(x => LABELS[x]).join(', '))}, under the name ${mono(s.name)}.</p>
      ${s.boxes.map(b => `<p><b>${esc(b.name)}</b> ${esc(b.text)}</p>`).join('') || '<p>No Stratum Sensor of this site is paired.</p>'}
      ${s.command ? `<div class="cap-command"><code>${esc(s.command)}</code><button type="button" data-copy>Copy</button></div>` : ''}
      ${outside ? `<p class="ids-note">${plural(outside, 'connection')} came from the internet and got no answer. Something forwards a decoy's port to the Stratum Sensor: check the port forwards of this site's firewall.</p>` : ''}
      <p>${s.alerts.on.length ? `Contacts are sent by ${esc(ways(s.alerts.on))}. <button type="button" class="link" data-alerts>Change</button>`
        : s.alerts.ready.length ? `<span class="ids-note">Nobody is told when a decoy is touched.</span> <button type="button" data-tell="${esc(s.site)}">Send it by ${esc(ways(s.alerts.ready))}</button>`
        : '<span class="ids-note">Nobody is told when a decoy is touched.</span> <button type="button" data-alerts>Set up alerts</button>'}</p>`}</article>`;
  }

  function verdict(d) {
    const on = d.sites.filter(s => s.enabled), live = on.filter(s => ['running','partial'].includes(s.state));
    if (d.open) return '';
    if (!on.length) return '<p class="wclient-meta">No decoys yet. Turn them on for a site below. Nobody has a reason to touch one, so a single connection is worth a look.</p>';
    if (live.length < on.length) return `<p class="wclient-meta">${icon('warning')} ${live.length ? `Decoys listen at ${live.length} of ${plural(on.length, 'site')}.` : 'No decoy listens yet.'} An empty list does not mean that nobody is looking around.</p>`;
    return `<p class="wclient-meta">Nobody touched a decoy${on.length > 1 ? ` at ${on.length} sites` : ''} in the last ${d.days} days, apart from what is listed below as handled or approved.</p>`;
  }

  // ------------------------------------------------------------ the page

  function draw(root, d) {
    const waiting = d.sources.map((x, i) => [x, i]).filter(([x]) => x.open && !x.approved);
    const past = d.sources.map((x, i) => [x, i]).filter(([x]) => !x.open || x.approved);
    const on = d.sites.filter(s => s.enabled).length;
    const tile = (label, value, bad) => `<div class="metric ${bad ? 'weak' : ''}"><span>${label}</span><strong>${formatCount(value)}</strong></div>`;
    root.innerHTML = `<div class="ipam lan-threats">
      <section class="panel"><div class="wclient-stats">${tile('To look into', d.open, d.open)}${tile('Tried to sign in', d.high, d.high)}${tile('Sites with decoys', on)}${tile('Approved scanners', d.scanners.length)}</div>
        ${state.note ? `<p class="wclient-meta" role="status">${esc(state.note)}</p>` : ''}${verdict(d)}
        ${waiting.map(([x, i]) => card(x, i)).join('')}
        ${d.total > d.sources.length ? `<p class="wclient-meta">The newest ${d.sources.length} of ${formatCount(d.total)} addresses.</p>` : ''}
        ${past.length ? `<details class="ip-group" data-keep="past" ${state.open.has('past') ? 'open' : ''}><summary>Handled or approved <b>${formatCount(past.length)}</b></summary><div class="ip-table">${table(['Device', ...(every() ? ['Site'] : []), 'Decoys', 'What it did', 'Last seen', ''], past.map(([x, i]) => [`${x.name ? `${esc(x.name)}<small class="port-sub mono">${esc(x.source)}</small>` : mono(x.source)}`, ...(every() ? [esc(x.site)] : []), esc(words(x.services)), x.signins ? 'Tried to sign in' : 'Connected', seen(x.last_seen), x.approved ? '<span class="badge online">Approved scanner</span>' : `<button type="button" data-reopen="${i}">Open again</button>`]))}</div></details>` : ''}</section>
      <section class="panel"><div class="panel-title"><h2>Sites</h2></div>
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
    bind('[data-find]', b => { const x = d.sources[b.dataset.find]; clientDetail.openFor({site:x.site, ip:x.source, name:x.name}) });
    bind('[data-hold]', b => { const x = d.sources[b.dataset.hold]; quarantineView.open({site:x.site, mac:x.mac}) });
    bind('[data-handled]', b => { const x = d.sources[b.dataset.handled]; send(b, 'decoys/handled', {site:x.site, source:x.source}) });
    bind('[data-reopen]', b => { const x = d.sources[b.dataset.reopen]; send(b, 'decoys/handled', {site:x.site, source:x.source, handled:false}) });
    bind('[data-approve]', b => approve(d.sources[b.dataset.approve]));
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
    let data;
    try { data = await api('decoys?site=' + encodeURIComponent($('site').value)) }
    catch (error) {
      if (!current()) return;
      root.innerHTML = `<section class="panel">${empty('warning', 'This page is unavailable', error.message)}</section>`; root.decoyKey = null;
      return;
    }
    if (!current()) return;
    const count = $('decoy-count');
    count.hidden = !data.open; count.textContent = String(data.open); count.title = plural(data.open, 'address', 'addresses') + ' to look into';
    const key = JSON.stringify([state.note, $('site').value, {...data, generated:0}]);
    if (key === root.decoyKey && root.children.length) return;
    root.decoyKey = key;
    draw(root, data);
  }
  // One line on the Features tab of a connector (connector_features.js).
  connectorFeatures.add({key:'decoys', page:'decoys', name:'Decoys', line:'Fake services that nobody has a reason to touch, so whoever does stands out.',
    async state(name) {
      const d = await api('decoys?site=' + encodeURIComponent(name)), s = d.sites.find(x => x.site === name);
      if (!s) return null;
      return {badge:BADGES[s.state] || BADGES.failed, text:!s.enabled ? '' : d.open ? `${plural(d.open, 'address', 'addresses')} to look into.` : 'Nothing to look into.',
        actions:!s.connector ? [] : !s.enabled ? [['Turn on', () => setup(s, d.ports), true]] : [['Change', () => setup(s, d.ports)], ['Turn off', () => off(s)]]};
    }});
  return {page:show};
})();
operationsPages.decoys = decoysView.page;
