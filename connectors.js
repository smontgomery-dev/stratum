'use strict';

// Overview › Connectors: every site connector of the organization in one list, and
// "Add connector". Pairing, updates and removal stay in one site's connector dialog
// (manageConnectors in app.js), which both the list and the button open.
const connectorsView = (() => {
  const esc = escapeText;
  const states = {connected:['online','Connected'], offline:['error','Offline'], pending:['pending','Waiting to be installed'], expired:['stale','Setup code expired']};
  let known = [];  // Connectors as last read, to suggest a site that has none.
  const runtimes = {docker:'Docker', windows:'Windows', native:'Linux service'};
  // Which sites need one most: assigned to a connector that is gone, then sites without devices.
  const without = rows => locations.filter(s => !rows.some(c => c.site === s.name))
    .sort((a, b) => Number(!!b.remote) - Number(!!a.remote));

  // One site goes straight to its dialog. With more, choose the site first.
  function add(name) {
    const chosen = locations.find(s => s.name === name) || (locations.length === 1 ? locations[0] : null);
    if (chosen) return manageConnectors(chosen);
    if (!locations.length) return editSite();
    editor('Add connector','A connector is a small program on a computer at the site. It reads the devices there and connects out to Stratum.',
      dropdown('Which site is it for?','site',[...locations.map(s => [s.name, s.name + (s.location ? ' · ' + s.location : '')]), ['','A new site…']],
        (without(known).find(s => !devices.some(d => d.site === s.name)) || without(known)[0] || locations[0]).name),
      async () => {},'Continue',({site}) => site ? manageConnectors(locations.find(s => s.name === site)) : editSite());
  }

  function render(data) {
    const rows = data.connectors, rest = without(rows), up = rows.filter(c => c.state === 'connected').length;
    const down = rows.filter(c => c.state === 'offline').length;
    const manage = c => `<span class="row-actions"><button data-connectors-of="${esc(c.site)}" aria-label="Manage ${esc(c.name)}">Manage</button></span>`;
    const list = rows.length ? table(['Status','Connector','Site','Runs on','Version','Last seen',''], rows.map(c => {
      const [tone, label] = states[c.state];
      const seen = c.state === 'connected' ? 'Now' : c.last_seen ? esc(date(c.last_seen)) : c.expires ? (c.state === 'expired' ? 'Expired ' : 'Code valid until ') + esc(date(c.expires)) : '—';
      const behind = c.update && !['current','unknown'].includes(c.update) ? '<br><small class="muted">Update pending</small>' : '';
      return [`<span class="badge ${tone}">${label}</span>`, `<b>${esc(c.name)}</b>${c.address ? `<br><small class="muted mono">${esc(c.address)}</small>` : ''}`,
        esc(c.site), c.runtime ? esc(runtimes[c.runtime] || c.runtime) : '—', c.version ? esc(c.version) + behind : '—', seen, manage(c)];
    })) : empty('desktop','No connectors yet','Add one for each site this server cannot reach by itself.');
    const sites = rest.length ? `<section class="panel org-table"><div class="panel-title"><div class="records-label"><h2>Sites without a connector</h2><span>${formatCount(rest.length)}</span></div></div>
      ${table(['Site','Location','Watched by',''], rest.map(s => [esc(s.name), esc(s.location || '—'),
        s.remote ? '<span class="badge error">Nothing: its connector was removed</span>' : devices.some(d => d.site === s.name) ? 'This server' : '<span class="muted">No devices yet</span>',
        `<span class="row-actions"><button data-connectors-of="${esc(s.name)}">${icon('plus')}Add connector</button></span>`]))}</section>` : '';
    const hub = data.setup?.hub === 'down' || data.setup?.hub === 'off' ? `<p class="alert" role="status">${data.setup.hub === 'down'
      ? 'Connectors cannot reach this server right now: its connector service is not running.' : 'This server has no address for connectors yet.'}
      ${platformAdmin ? 'Choose Add connector to see how to fix it.' : 'Ask a platform administrator to fix it.'}</p>` : '';
    return `<p>The programs that watch your sites from the inside. Open one to update, replace or remove it.</p>${hub}
      ${summaryTiles([['Connectors', rows.length], ['Connected', up, 'online'], ['Offline', down, down ? 'attention' : ''], ['Sites without one', rest.length]])}
      <section class="panel org-table"><div class="panel-title"><div class="records-label"><h2>Connectors</h2><span>${formatCount(rows.length)}</span></div>
        ${preview() ? '' : `<button id="org-downloads">${icon('download')}Download connector</button>`}</div>${list}</section>${sites}`;
  }

  async function page(root, current) {
    $('create').hidden = false;
    $('create').innerHTML = icon('plus') + (locations.length ? 'Add connector' : 'Add site');
    $('create').onclick = () => add();
    const data = await api('connectors/overview');
    if (!current() || !data) return;
    known = data.connectors;
    const html = render(data);
    if (root.key === html && root.children.length) return;
    root.key = html;
    root.innerHTML = `<div class="connectors-page">${html}</div>`;
    root.onclick = e => {
      if (e.target.closest('#org-downloads')) return downloadConnectors();
      const b = e.target.closest('[data-connectors-of]');
      if (b) add(b.dataset.connectorsOf);
    };
  }
  // Sites whose connectors are all gone quiet, next to the page's name in the menu.
  function badge() {
    const n = accessible('connectors') ? locations.filter(s => s.remote && !s.connected).length : 0;
    $('connectors-count').hidden = !n;
    $('connectors-count').textContent = String(n);
    $('connectors-count').title = n + (n === 1 ? ' site has' : ' sites have') + ' no connector connected';
  }
  return {page, add, badge};
})();
operationsPages.connectors = connectorsView.page;
