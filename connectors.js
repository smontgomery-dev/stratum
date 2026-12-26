'use strict';

// Overview › Connectors: the connectors of the selected site, and "Add connector".
// Pairing, updates and removal stay in the site's connector dialog (manageConnectors
// in app.js), which the list and the button open. All sites in the site selector covers every site.
const connectorsView = (() => {
  const esc = escapeText;
  const states = {connected:['online','Connected'], offline:['error','Offline'], pending:['pending','Waiting to be installed'], expired:['stale','Setup code expired']};
  const runtimes = {docker:'Docker', windows:'Windows', native:'Linux service'};
  const chosen = () => locations.find(s => s.name === $('site').value);

  function render(data, site) {
    const rows = data.connectors.filter(c => c.site === site.name), up = rows.filter(c => c.state === 'connected').length;
    const down = rows.filter(c => c.state === 'offline').length;
    const list = rows.length ? table(['Status','Stratum Sensor','Runs on','Version','Last seen',''], rows.map(c => {
      const [tone, label] = states[c.state];
      const seen = c.state === 'connected' ? 'Now' : c.last_seen ? esc(date(c.last_seen)) : c.expires ? (c.state === 'expired' ? 'Expired ' : 'Code valid until ') + esc(date(c.expires)) : '—';
      const behind = c.update && !['current','unknown'].includes(c.update) ? '<br><small class="muted">Update pending</small>' : '';
      return [`<span class="badge ${tone}">${label}</span>`, `<b>${esc(c.name)}</b>${c.address ? `<br><small class="muted mono">${esc(c.address)}</small>` : ''}`,
        c.runtime ? esc(runtimes[c.runtime] || c.runtime) : '—', c.version ? esc(c.version) + behind : '—', seen,
        `<span class="row-actions"><button data-manage aria-label="Manage ${esc(c.name)}">Manage</button></span>`];
    })) : empty('desktop','No Stratum Sensors at this site', site.remote ? 'Its Stratum Sensor was removed, so nothing watches this site. Add a Stratum Sensor.'
      : devices.some(d => d.site === site.name) ? 'This server watches the site itself. Add a Stratum Sensor if it cannot reach the devices there.'
        : 'Add one if this server cannot reach the site by itself.');
    const hub = data.setup?.hub === 'down' || data.setup?.hub === 'off' ? `<p class="alert" role="status">${data.setup.hub === 'down'
      ? 'Stratum Sensors cannot reach this server right now: its Stratum Sensor service is not running.' : 'This server has no address for Stratum Sensors yet.'}
      ${platformAdmin ? 'Choose Add Stratum Sensor to see how to fix it.' : 'Ask a platform administrator to fix it.'}</p>` : '';
    return `<div class="sensor-head">${sensorLogo()}<p>The programs that watch ${esc(site.name)} from the inside. Open one to update, replace or remove it.</p></div>${hub}
      ${summaryTiles([['Stratum Sensors', rows.length], ['Connected', up, 'online'], ['Offline', down, down ? 'attention' : '']])}
      <section class="panel org-table"><div class="panel-title"><div class="records-label"><h2>Stratum Sensors</h2><span>${formatCount(rows.length)}</span></div>
        ${preview() ? '' : `<button id="org-downloads">${icon('download')}Download Stratum Sensor</button>`}</div>${list}</section>`;
  }

  async function page(root, current) {
    const site = chosen();
    $('create').hidden = false;
    $('create').innerHTML = icon('plus') + (site ? 'Add Stratum Sensor' : 'Add site');
    $('create').onclick = () => site ? manageConnectors(site) : editSite();
    const data = site && await api('connectors/overview');
    if (!current() || site && !data) return;
    const html = site ? render(data, site) : `<div class="panel">${empty('pin','No sites yet','Add a site first, then its Stratum Sensor.')}</div>`;
    if (root.key === html && root.children.length) return;
    root.key = html;
    root.innerHTML = `<div class="connectors-page">${html}</div>`;
    root.onclick = e => {
      if (e.target.closest('#org-downloads')) return downloadConnectors();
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
