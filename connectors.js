'use strict';

// Overview › Connectors: the connectors of the selected site, and "Add connector".
// Pairing, updates and removal stay in the site's connector dialog (manageConnectors
// in app.js), which the list and the button open. All sites in the site selector covers every site.
const connectorsView = (() => {
  const esc = escapeText;
  const states = {connected:['online','Connected'], offline:['error','Offline'], pending:['pending','Waiting to be installed'], expired:['stale','Setup code expired']};
  const runtimes = {docker:'Docker', windows:'Windows', native:'Linux service'};
  // What is left to do, in the words of the site's own window (updateStates in app.js).
  const updates = {updating:'Updating', requested:'Patch requested', queued:'Update queued', available:'Update available', rolled_back:'Update rolled back',
    installer:'Installer needed once', incompatible:'Needs reinstall', blocked:'Cannot update', unknown:'Version unknown'};
  const byHand = ['installer','incompatible','blocked','unknown']; // no button can do it, so the row says what to do
  const chosen = () => locations.find(s => s.name === $('site').value);

  function render(data, site) {
    const rows = data.connectors.filter(c => c.site === site.name), up = rows.filter(c => c.state === 'connected').length;
    const down = rows.filter(c => c.state === 'offline').length;
    const list = rows.length ? table(['Status','Stratum Sensor','Health','Runs on','Version','Last seen',''], rows.map(c => {
      const [tone, label] = states[c.state];
      const seen = c.state === 'connected' ? 'Now' : c.last_seen ? esc(date(c.last_seen)) : c.expires ? (c.state === 'expired' ? 'Expired ' : 'Valid until ') + esc(date(c.expires)) : '—';
      const behind = updates[c.update] ? `<br><small class="muted" style="white-space:normal" title="${esc(c.update_note || '')}">${updates[c.update]}${byHand.includes(c.update) && c.update_note ? '. '+esc(c.update_note) : ''}</small>` : '';
      const update = ['available','queued','rolled_back'].includes(c.update) && !preview()
        ? `<button data-update="${esc(c.id)}" aria-label="Update ${esc(c.name)}" title="${esc(c.update_note || '')}">${c.update==='rolled_back' ? 'Retry update' : 'Update'}</button>` : '';
      return [`<span class="badge ${tone}">${label}</span>`, `${c.last_seen ? `<button type="button" class="cell-link" data-box="${esc(c.id)}" title="Open its system status">${esc(c.name)}</button>` : `<b>${esc(c.name)}</b>`}${c.address ? `<br><small class="muted mono">${esc(c.address)}</small>` : ''}`,
        health(c), c.runtime ? esc(runtimes[c.runtime] || c.runtime) : '—', (c.version ? esc(c.version) : '—') + behind, seen,
        `<span class="row-actions">${update}<button data-manage aria-label="Manage ${esc(c.name)}">Manage</button></span>`];
    })) : empty('desktop','No Stratum Sensors at this site', site.remote ? 'Its Stratum Sensor was removed, so nothing watches this site. Add a Stratum Sensor.'
      : devices.some(d => d.site === site.name) ? 'This server watches the site itself. Add a Stratum Sensor if it cannot reach the devices there.'
        : 'Add one if this server cannot reach the site by itself.');
    const hub = data.setup?.hub === 'down' || data.setup?.hub === 'off' ? `<p class="alert" role="status">${data.setup.hub === 'down'
      ? 'Stratum Sensors cannot reach this server right now: its Stratum Sensor service is not running.' : 'This server has no address for Stratum Sensors yet.'}
      ${platformAdmin ? 'Choose Add Stratum Sensor to see how to fix it.' : 'Ask a platform administrator to fix it.'}</p>` : '';
    return `<div class="sensor-head">${sensorLogo()}<p>The programs that watch ${esc(site.name)} from the inside. Click one to see its system status, or Manage to update, replace or remove it.</p></div>${hub}
      <p class="alert" id="sensor-update-error" role="alert" hidden></p>
      ${summaryTiles([['Stratum Sensors', rows.length], ['Connected', up, 'online'], ['Offline', down, down ? 'attention' : '']])}
      <section class="panel org-table"><div class="panel-title"><div class="records-label"><h2>Stratum Sensors</h2><span>${formatCount(rows.length)}</span></div>
        ${preview() ? '' : `<button id="org-downloads">${icon('download')}Download Stratum Sensor</button>`}</div>${list}</section>`;
  }

  // The worst thing wrong with it, or how busy its computer is.
  function health(c) {
    const h = c.health;
    if (h?.problems.length) return `<span class="badge ${h.problems.some(p => p.severity==='high') ? 'error' : 'partial'}">${esc(h.problems[0].text)}</span>${h.problems.length > 1 ? `<br><small class="muted">and ${h.problems.length-1} more</small>` : ''}`;
    if (h?.cpu == null && h?.disk == null) return '—';
    const part = (name,n) => n == null ? '' : `${name} ${Math.round(n)}%`;
    return `<span class="badge online">Good</span><br><small class="muted">${[part('CPU',h.cpu),part('memory',h.memory),part('disk',h.disk)].filter(Boolean).join(' · ')}</small>`;
  }

  async function install(button, root, current) {
    button.disabled = true;
    try {
      await api('connectors/'+encodeURIComponent(button.dataset.update)+'/update',{});
      root.key = null;
      if (current()) await page(root, current);
    } catch (error) {
      button.disabled = false;
      const note = root.querySelector('#sensor-update-error');
      if (!note) return;
      note.textContent = error.message;
      note.hidden = false;
    }
  }

  async function page(root, current) {
    if (await sensorView.page(root, current)) return;
    const site = chosen();
    $('create').hidden = false;
    $('create').innerHTML = icon('plus') + (site ? 'Add Stratum Sensor' : 'Add site');
    $('create').onclick = () => site ? manageConnectors(site) : editSite();
    const data = site && await api('connectors/overview');
    if (!current() || site && !data) return;
    const html = site ? render(data, site) : `<div class="panel">${empty('pin','No sites yet','Add a site first, then its Stratum Sensor.')}</div>`;
    if (root.key === html && root.children.length) return connectorStock.show();
    root.key = html;
    root.innerHTML = `<div class="connectors-page">${html}<div id="connector-stock"></div></div>`;
    connectorStock.show();
    root.onclick = e => {
      if (e.target.closest('#org-downloads')) return downloadConnectors();
      const box = e.target.closest('[data-box]');
      if (box) return sensorView.open(box.dataset.box);
      const update = e.target.closest('[data-update]');
      if (update) return install(update, root, current);
      if (e.target.closest('[data-manage]')) manageConnectors(chosen());
    };
  }
  // Sites whose connectors are all gone quiet, next to the page's name in the menu:
  // the selected site, or every site on an organization page.
  function badge() {
    const site = $('site').value;
    const n = accessible('connectors') ? locations.filter(s => (!site || s.name === site) && s.remote && !s.connected).length : 0;
    $('connectors-count').hidden = !n;
    $('connectors-count').textContent = String(n);
    $('connectors-count').title = n + (n === 1 ? ' site has' : ' sites have') + ' no Stratum Sensor connected';
  }
  return {page, badge};
})();
operationsPages.connectors = connectorsView.page;
