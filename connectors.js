'use strict';

// Relays: every connector of the organization on three pages.
//   All relays (connectors)       what is wrong first, then the list. A name opens its page (sensor.js).
//   Stock (connector-stock)       boxes that are not at a site yet (connector_stock.js).
//   Updates (connector-updates)   how far a release is, and the test group that takes it first.
// Pairing, updates and removal stay in the site's connector dialog (manageConnectors in
// app.js), which the list and the button open.
const connectorsView = (() => {
  const esc = escapeText;
  const states = {connected:['online','Connected'], offline:['error','Offline'], pending:['pending','Waiting to be installed'], expired:['stale','Setup code expired']};
  const runtimes = {docker:'Docker', windows:'Windows', native:'Linux service'};
  // What is left to do, in the words of the site's own window (updateStates in app.js).
  const updates = {updating:'Updating', requested:'Patch requested', queued:'Update queued', available:'Update available', rolled_back:'Update rolled back',
    installer:'Installer needed once', incompatible:'Needs reinstall', blocked:'Cannot update', unknown:'Version unknown'};
  const byHand = ['installer','incompatible','blocked','unknown']; // no button can do it, so the row says what to do
  const waits = {1:'1 hour', 4:'4 hours', 24:'1 day', 72:'3 days', 168:'1 week'};
  const modes = {test:'Test group', manual:'Manual updates'};
  let find = '', picking = false, onUpdates = false;

  const update = c => ['available','queued','rolled_back'].includes(c.update) && !preview()
    ? `<button data-update="${esc(c.id)}" aria-label="Update ${esc(c.name)}" title="${esc(c.update_note || '')}">${c.update==='rolled_back' ? 'Retry update' : 'Update'}</button>` : '';
  function row(c) {
    const [tone, label] = states[c.state];
    const hour = c.hour && c.state === 'connected' ? `<br><small class="muted" title="About the last hour">${formatCount(c.hour.lines)} messages<br>${formatCount(c.hour.polls)} readings</small>` : '';
    const seen = c.state === 'connected' ? 'Now'+hour : c.last_seen ? esc(date(c.last_seen)) : c.expires ? (c.state === 'expired' ? 'Expired ' : 'Valid until ') + esc(date(c.expires)) : '—';
    const behind = updates[c.update] ? `<br><small class="muted" style="white-space:normal" title="${esc(c.update_note || '')}">${updates[c.update]}${byHand.includes(c.update) && c.update_note ? '. '+esc(c.update_note) : ''}</small>` : '';
    const name = `${c.last_seen ? `<button type="button" class="cell-link" data-box="${esc(c.id)}" title="Open its system status">${esc(c.name)}</button>` : `<b>${esc(c.name)}</b>`}${c.address ? `<br><small class="muted mono">${esc(c.address)}</small>` : ''}`;
    const badge = `<span class="badge ${tone}">${label}</span>`;
    const version = (c.version ? esc(c.version) : '—') + behind;
    const actions = `<span class="row-actions"><button data-manage="${esc(c.site)}" aria-label="Manage ${esc(c.name)}">Manage</button></span>`;
    const made = [{physical:'Mini PC', virtual:'Virtual machine'}[c.machine], runtimes[c.runtime] || c.runtime].filter(Boolean)[0];
    const serial = (c.serial ? `<span class="mono">${esc(c.serial)}</span>` : '—')+(made ? `<br><small class="muted">${esc(made)}</small>` : '');
    return [badge, name, `${esc(c.site)}${modes[c.policy] ? `<br><small class="muted">${modes[c.policy]}</small>` : ''}`, health(c), version, seen, serial, actions];
  }

  function hubNote(data) {
    return data.setup?.hub === 'down' || data.setup?.hub === 'off' ? `<p class="alert" role="status">${data.setup.hub === 'down'
      ? 'Stratum Relays cannot reach this server right now: its Stratum Relay service is not running.' : 'This server has no address for Stratum Relays yet.'}
      ${platformAdmin ? 'Choose Add Stratum Relay to see how to fix it.' : 'Ask a platform administrator to fix it.'}</p>` : '';
  }
  const tally = (rows, state) => rows.filter(c => c.state === state).length;

  // What somebody has to look at, over all sites, the worst first.
  function attention(rows, rollout) {
    const out = [];
    for (const c of rows) {
      const add = (bad, text) => out.push({bad, text, c});
      if (c.state === 'offline') add(true, `Offline since ${date(c.last_seen)}`);
      for (const p of c.health?.problems || []) add(p.severity === 'high', p.text);
      if (c.state === 'expired') add(false, 'Its setup code ran out before it connected');
      if (['rolled_back','installer','incompatible','blocked'].includes(c.update)) add(c.update !== 'installer', c.update_note || updates[c.update]);
    }
    out.sort((a, b) => b.bad - a.bad);
    const held = rollout?.state === 'problem' ? `<li><span class="badge error">Updates</span><span>${esc(rollout.release)} does not go to the other sites. ${esc(rollout.text)} <button type="button" class="cell-link" data-go="connector-updates">Open updates</button></span></li>` : '';
    if (!out.length && !held) return '';
    return `<section class="panel sensor-problems fleet-problems"><div class="panel-title"><h2>Needs attention</h2></div><ul>${held}${out.slice(0, 8).map(({bad, text, c}) =>
      `<li><span class="badge ${bad ? 'error' : 'partial'}">${bad ? 'High' : 'Medium'}</span><span>${c.last_seen ? `<button type="button" class="cell-link" data-box="${esc(c.id)}">${esc(c.name)}</button>` : `<b>${esc(c.name)}</b>`} <small class="muted">${esc(c.site)}</small> ${esc(text.replace(/\.$/, ''))}.</span></li>`).join('')}</ul>
      ${out.length > 8 ? `<p class="sensor-note">${formatCount(out.length-8)} more. The list below shows them all.</p>` : ''}</section>`;
  }

  // Which sites update first, how far the current version is, and what an
  // administrator can decide about it (connector_rollout.py).
  function rollout(r, rows) {
    if (!r) return '';
    const known = rows.filter(c => c.version), behind = known.filter(c => c.update !== 'current').length;
    const group = r.sites.filter(s => s.mode === 'test'), version = esc(r.release);
    const [tone, label, words] = !r.enabled ? ['stale','Off','Automatic updates are turned off on this server.']
      : r.state === 'held' ? ['partial','Held back',`${version} goes no further. ${esc(r.by || 'An administrator')} held it back.`]
      : known.length && !behind ? ['online','Everywhere',`Every Stratum Relay runs ${version}.`]
      : r.state === 'off' ? ['pending','No test group',`${version} goes to every automatic site at once. Choose one or two sites that get updates first, for example your own office.`]
      : r.state === 'problem' ? ['error','Stopped',`${version} does not go to the other sites. ${esc(r.text)}`]
      : r.state === 'waiting' ? ['pending','Waiting for the test group',`${version} goes to the test group first. ${esc(r.text)}`]
      : r.state === 'testing' ? ['pending','On trial',`The test group runs ${version}. The other sites follow from ${esc(date(r.until))} if nothing goes wrong.`]
      : ['online','Going out',`${version} goes to the other automatic sites, one Stratum Relay at a time at each.`];
    const act = (what, text) => `<button type="button" data-rollout="${what}">${text}</button>`;
    const buttons = preview() || !r.enabled || known.length && !behind && r.state !== 'held' ? '' : r.state === 'held' ? act('resume','Continue')+act('release','Release to all sites now')
      : ['problem','waiting','testing'].includes(r.state) ? act('hold','Hold back')+act('release','Release to all sites now') : r.state === 'open' ? act('hold','Hold back') : '';
    const sites = r.sites.map(s => `<label><input type="checkbox" data-test-site="${esc(s.name)}" data-mode="${s.mode}" ${s.mode==='test' ? 'checked' : ''} ${preview() ? 'disabled' : ''}>
      <span>${esc(s.name)}<small class="muted">${s.sensors} Stratum Relay${s.sensors===1 ? '' : 's'}${s.mode==='manual' ? ', updates only when you choose Update' : ''}</small></span></label>`).join('');
    return `<section class="panel fleet-rollout"><div class="panel-title"><h2>New versions</h2><span class="badge ${tone}">${label}</span><span class="row-actions">${buttons}</span></div>
      <p class="sensor-note">${words}</p>
      <div class="fleet-rules"><details${picking ? ' open' : ''}><summary id="fleet-group">Test group: ${group.length ? group.map(s => esc(s.name)).join(', ') : 'none'}</summary>
        <div class="fleet-sites">${sites || '<p>No site has a Stratum Relay yet.</p>'}</div></details>
      <label>The other sites follow after <select id="rollout-wait" ${preview() ? 'disabled' : ''}>${Object.entries(waits).map(([h,name]) => `<option value="${h}"${+h===r.hours ? ' selected' : ''}>${name}</option>`).join('')}</select> without a problem</label></div></section>`;
  }

  const note = '<p class="alert" id="sensor-update-error" role="alert" hidden></p>';
  function fleet(data) {
    const rows = data.connectors, up = tally(rows, 'connected'), down = tally(rows, 'offline');
    const behind = rows.filter(c => c.version && c.update !== 'current').length;
    return `<div class="sensor-head">${sensorLogo()}<p>The programs that watch your sites from the inside. Click one to see what it does, or Manage to change or replace it.</p></div>${hubNote(data)}${note}
      ${rows.length ? summaryTiles([['Stratum Relays', rows.length], ['Connected', up, 'online'], ['Offline', down, down ? 'attention' : ''], ['Not up to date', behind, behind ? 'attention' : '']]) : ''}
      ${attention(rows, data.rollout)}
      <section class="panel org-table fleet-list"><div class="panel-title"><div class="records-label"><h2>Stratum Relays</h2><span>${formatCount(rows.length)}</span></div>
        <input type="search" class="filter" id="fleet-find" placeholder="Name, site, serial number or version" aria-label="Find a Stratum Relay">
        ${preview() ? '' : `<button id="org-downloads">${icon('download')}Download</button>`}</div>
        ${rows.length ? table(['Status','Stratum Relay','Site','Health','Version','Last seen','Serial number',''], rows.map(row))+'<p class="sensor-note" id="fleet-none" hidden>No Stratum Relay matches.</p>'
          : empty('desktop','No Stratum Relays yet','Add one for each site that this server cannot reach by itself.')}</section>
      ${connectorSelf.old(data)}
      ${data.lately?.length ? `<section class="panel"><div class="panel-title"><h2>Lately</h2><small class="muted">Last 7 days</small></div>${sensorView.log(data.lately, true)}</section>` : ''}${connectorSelf.gone(data)}`;
  }
  // Updates: the release, then every connector, those that are behind first.
  function versions(data) {
    const known = data.connectors.filter(c => c.version), old = c => c.update !== 'current';
    const rows = [...known.filter(old), ...known.filter(c => !old(c))];
    return `${note}${rollout(data.rollout, data.connectors)}
      <section class="panel org-table fleet-versions"><div class="panel-title"><div class="records-label"><h2>Installed versions</h2><span>${formatCount(rows.length)}</span></div></div>
      ${rows.length ? table(['Version','Stratum Relay','Site','State',''], rows.map(c => [esc(c.version), `<button type="button" class="cell-link" data-box="${esc(c.id)}">${esc(c.name)}</button>`,
        `${esc(c.site)}${modes[c.policy] ? `<br><small class="muted">${modes[c.policy]}</small>` : ''}`,
        old(c) ? `${esc(updates[c.update] || c.update)}${c.update_note ? `<br><small class="muted" style="white-space:normal">${esc(c.update_note)}</small>` : ''}` : '<span class="badge online">Up to date</span>',
        `<span class="row-actions">${update(c)}</span>`])) : empty('desktop','Nothing to update yet','Versions show here once a Stratum Relay has connected.')}</section>`;
  }
  function narrow(root) {
    const words = find.trim().toLowerCase().split(/\s+/), rows = [...root.querySelectorAll('.fleet-list tbody tr')];
    for (const tr of rows) tr.hidden = !words.every(w => tr.textContent.toLowerCase().includes(w));
    const none = root.querySelector('#fleet-none');
    if (none) none.hidden = rows.some(tr => !tr.hidden);
  }

  // The worst thing wrong with it, or how busy its computer is.
  function health(c) {
    const h = c.health;
    if (h?.problems.length) return `<span class="badge ${h.problems.some(p => p.severity==='high') ? 'error' : 'partial'}">${esc(h.problems[0].text)}</span>${h.problems.length > 1 ? `<br><small class="muted">and ${h.problems.length-1} more</small>` : ''}`;
    if (h?.cpu == null && h?.disk == null) return '—';
    const part = (name,n) => n == null ? '' : `${name} ${Math.round(n)}%`;
    return `<span class="badge online">Good</span><br><small class="muted">${[part('CPU',h.cpu),part('memory',h.memory),part('disk',h.disk)].filter(Boolean).join(' · ')}</small>`;
  }

  // Sends one change and draws the page again, or says why it was refused.
  async function send(path, body, root, current) {
    try {
      await api(path, body);
      root.key = null;
      if (current()) await page(root, current);
      return true;
    } catch (error) {
      root.key = null; // what was chosen did not take: the next refresh shows what is true
      const note = root.querySelector('#sensor-update-error');
      if (note) { note.textContent = error.message; note.hidden = false }
      return false;
    }
  }
  async function install(button, root, current) {
    button.disabled = true;
    if (!await send('connectors/'+encodeURIComponent(button.dataset.update)+'/update', {}, root, current)) button.disabled = false;
  }
  const questions = {
    release:v => `Update every automatic site to ${v} now, without waiting for the test group?`,
    hold:v => `Hold ${v} back? No other site takes it until you choose Continue. Sites that already have it keep it.`};
  async function decide(action, release, root, current) {
    if (questions[action] && !confirm(questions[action](release))) return;
    await send('connectors/rollout', {action, release}, root, current);
  }
  async function chooseTest(box, root, current) {
    const name = box.dataset.testSite;
    if (box.dataset.mode === 'manual' && !confirm(name+' updates only when you choose Update. In the test group it takes every update by itself, before all others. Continue?')) { box.checked = false; return }
    picking = true;
    if (!await send('connectors/updates', {site:name, mode:box.checked ? 'test' : 'auto'}, root, current)) box.checked = !box.checked;
  }

  // A new one belongs to a site, so the button asks for it.
  function add() {
    if (!locations.length) return editSite();
    if (locations.length === 1) return manageConnectors(locations[0]);
    opUI.panel('Add Stratum Relay', `<label>Site<select name="site">${opUI.options(locations.map(s => [s.name, s.name]), locations.find(s => !s.remote)?.name || locations[0].name)}</select></label><footer>${opUI.action('Continue', true)}</footer>`,
      async v => { $('guide').close(); manageConnectors(locations.find(s => s.name === v.site)) });
  }

  // Draws All relays or Updates. page runs again after every change (send).
  async function page(root, current, updating = onUpdates) {
    onUpdates = updating;
    if (!updating && await sensorView.page(root, current)) return;
    $('create').hidden = updating;
    $('create').innerHTML = icon('plus') + (locations.length ? 'Add Stratum Relay' : 'Add site');
    $('create').onclick = add;
    const data = await api('connectors/overview');
    if (!current() || !data || !updating && sensorView.current()) return;
    const html = updating ? versions(data) : locations.length ? fleet(data) : `<div class="panel">${empty('pin','No sites yet','Add a site first, then its Stratum Relay.')}</div>`;
    if (root.key === html && root.children.length) return;
    const focused = root.contains(document.activeElement) && document.activeElement, spot = focused && focused.id === 'fleet-find' ? focused.selectionStart : null;
    const again = focused && (focused.id ? '#'+focused.id : focused.dataset.testSite ? `[data-test-site="${CSS.escape(focused.dataset.testSite)}"]` : '');
    root.key = html;
    root.innerHTML = `<div class="connectors-page">${html}</div>`;
    const search = root.querySelector('#fleet-find');
    if (search) { search.value = find; narrow(root) }
    if (again) root.querySelector(again)?.focus();
    if (search && spot != null) search.setSelectionRange(spot, spot);
    root.oninput = e => { if (e.target.id === 'fleet-find') { find = e.target.value; narrow(root) } };
    root.onchange = e => {
      if (e.target.id === 'rollout-wait') return send('connectors/rollout/wait', {hours:Number(e.target.value)}, root, current);
      if (e.target.dataset.testSite) return chooseTest(e.target, root, current);
    };
    root.onclick = e => {
      if (e.target.closest('#org-downloads')) return downloadConnectors();
      if (connectorSelf.cleaned(e.target, () => { root.key = null; return current() && page(root, current) }, error => {
        const note = root.querySelector('#sensor-update-error');
        if (note) { note.textContent = error.message; note.hidden = false; note.scrollIntoView({block:'nearest'}) }
      })) return;
      const go = e.target.closest('[data-go]');
      if (go) return navigate(go.dataset.go);
      if (e.target.closest('.fleet-rules summary')) { picking = !e.target.closest('details').open; return }
      const decided = e.target.closest('[data-rollout]');
      if (decided) return decide(decided.dataset.rollout, data.rollout.release, root, current);
      const box = e.target.closest('[data-box]');
      if (box) return updating ? navigate('connectors', '', {box:box.dataset.box}) : sensorView.open(box.dataset.box);
      const update = e.target.closest('[data-update]');
      if (update) return install(update, root, current);
      const manage = e.target.closest('[data-manage]');
      if (manage) manageConnectors(locations.find(s => s.name === manage.dataset.manage));
    };
  }
  // Sites whose connectors are all gone quiet, next to the page's name in the menu.
  function badge() {
    const n = accessible('connectors') ? locations.filter(s => s.remote && !s.connected).length : 0;
    $('connectors-count').hidden = !n;
    $('connectors-count').textContent = String(n);
    $('connectors-count').title = n + (n === 1 ? ' site has' : ' sites have') + ' no Stratum Relay connected';
  }
  return {page, badge};
})();
operationsPages.connectors = (root, current) => connectorsView.page(root, current, false);
operationsPages['connector-updates'] = (root, current) => connectorsView.page(root, current, true);
