'use strict';

// Network › VPN tunnels: every site-to-site tunnel the site's firewalls report
// (vpn_tunnels.py on the hub). Cisco ASA, Firepower and WatchGuard list only tunnels that
// are up, so a tunnel Stratum saw before and that is missing now shows as down from that
// poll on. FortiGate reports each tunnel's state; Palo Alto's tunnel.N interfaces follow
// their tunnel. The list contacts no firewall. "Connect two firewalls" builds a tunnel
// (site_vpn.js), and the tunnels Stratum built are listed above the others.
const vpnView = (() => {
  const esc = escapeText;
  const state = {show:'all', q:''};
  const number = n => Number(n || 0).toLocaleString();
  const bytes = n => {
    if (n == null) return '—';
    n = Number(n);
    if (!n) return '0 B';
    const units = ['B','KB','MB','GB','TB','PB'];
    const i = Math.min(units.length - 1, Math.floor(Math.log(n) / Math.log(1024)));
    return (n / 1024 ** i).toFixed(i ? 1 : 0) + ' ' + units[i];
  };
  const span = s => {
    if (!Number.isFinite(s) || s < 0) return '—';
    const d = Math.floor(s/86400), h = Math.floor(s%86400/3600), m = Math.floor(s%3600/60);
    return d ? `${d} d ${h} h` : h ? `${h} h ${m} min` : `${Math.max(m, 1)} min`;
  };
  const kinds = {auto:'Auto VPN', ipsec:'IPsec', interface:'Tunnel interface'};
  const vendorNote = {
    asa:'Lists only tunnels that are up', ftd:'Lists only tunnels that are up', watchguard:'Lists only tunnels that are up',
    fortigate:'Reports each tunnel as up or down', panos:'Tunnel interface state',
    sonicwall:'Lists only tunnels that are up', sophos:'Reports each connection as up or down', checkpoint:'Reports each tunnel as up or down', srx:'Tunnel interface state (st0)',
    'meraki-mx':'Reports each Auto VPN and IPsec peer as reachable or not',
  };

  function row(t, firewall) {
    const tone = t.stale ? 'stale' : t.status === 'up' ? 'online' : 'error';
    const word = t.stale ? (t.status === 'up' ? 'Up at last poll' : 'Down at last poll') : t.status === 'up' ? 'Up' : 'Down';
    const time = t.status === 'up'
      ? (t.uptime != null ? (t.uptime_at_least ? 'Up at least ' : 'Up ')+span(t.uptime) +
          (t.uptime_observed ? `<br><small>${t.uptime_at_least ? 'Up when Stratum first polled it' : 'Counted by Stratum'} · since ${esc(date(t.since))}</small>` : '')
        : 'Up since '+date(t.since))
      : 'Down since '+date(t.since) + (t.last_up ? '<br><small>Last up '+esc(date(t.last_up))+'</small>' : '');
    const selectors = t.selectors ? `${t.selectors_up != null ? number(t.selectors_up)+' of ' : ''}${number(t.selectors)}` : '—';
    return `<tr class="${t.status === 'down' ? 'vpn-down' : ''}">
      <td><span class="badge ${tone}">${esc(word)}</span></td>
      <td><b>${esc(t.name)}</b>${t.description ? `<br><small>${esc(t.description)}</small>` : ''}</td>
      <td><button class="link vpn-firewall" data-device="${esc(t.device)}">${firewallVendors.badge(firewall?.platform)}<span>${esc(t.firewall)}</span></button><br><small>${esc(t.site)}</small></td>
      <td>${t.peer ? `<code>${esc(t.peer)}</code>` : '—'}</td>
      <td>${esc(kinds[t.kind] || t.kind)}</td>
      <td>${time}</td>
      <td>${t.in_bytes == null && t.out_bytes == null ? '—' : `${bytes(t.in_bytes)} in<br><small>${bytes(t.out_bytes)} out</small>`}</td>
      <td>${selectors}</td></tr>`;
  }

  // The tunnels Stratum built between two firewalls, whatever their state.
  function built(vpns) {
    const word = v => v.state==='building' ? ['stale','Not finished'] : v.state!=='active' ? ['stale','Being removed'] :
      v.sides.some(s=>s.status==='down') ? ['error','Down'] : v.sides.some(s=>s.status==='up') ? ['online','Up'] : ['stale','Not polled yet'];
    return vpns.length ? `<h2>Built by Stratum</h2><ul class="sv-list">${vpns.map(v=>{
      const [tone,text] = word(v), far = v.other ? [{name:v.other.name,networks:v.other.networks}] : [];
      return `<li><span class="badge ${tone}">${text}</span><div><b>${[...v.sides,...far].map(s=>esc(s.name)).join(' and ')}</b>
        <small>${esc(v.name)} · ${[...v.sides,...far].map(s=>esc(s.networks.join(', '))).join(' to ')}</small>${v.error ? `<small>${esc(v.error)}</small>` : ''}</div>
        ${admin ? `<div class="actions">${v.state==='active' ? `<button data-sv-test="${v.id}">Test</button><button class="danger" data-sv-remove="${v.id}">Remove</button>` : `<button class="primary" data-sv-go="${v.id}">Continue</button>${v.state==='building' ? `<button class="danger" data-sv-remove="${v.id}">Remove</button>` : ''}`}</div>` : ''}</li>`;
    }).join('')}</ul>` : '';
  }

  async function page(root, current) {
    if (preview()) { root.innerHTML = demoOnly('VPN tunnels','VPN tunnels are read from firewalls: over SNMP through a Stratum Relay, or from the Meraki dashboard.'); return }
    const site = $('site').value;
    const [data, own] = await Promise.all([api('vpn/tunnels' + (site ? '?site=' + encodeURIComponent(site) : '')), api('site-vpn')]);
    const vpns = own.vpns.filter(v => !site || v.sides.some(s => s.site === site));
    if (!current()) return;
    const key = JSON.stringify([data, vpns, state]);
    if (root.key === key && root.children.length) return;
    root.key = key;
    const firewalls = Object.fromEntries(data.firewalls.map(f => [f.id, f]));
    const polled = devices.filter(d => isGateway(d) && !isMxSnmp(d) && (!site || d.site === site));
    const all = data.tunnels;
    const up = all.filter(t => t.status === 'up').length, down = all.length - up;
    const q = state.q.trim().toLowerCase();
    const shown = all.filter(t => (state.show === 'all' || t.status === state.show) &&
      (!q || [t.name, t.peer, t.firewall, t.site, t.description].some(v => String(v || '').toLowerCase().includes(q))))
      .sort((a, b) => (a.status === b.status ? 0 : a.status === 'down' ? -1 : 1) || a.site.localeCompare(b.site) || a.firewall.localeCompare(b.firewall) || a.name.localeCompare(b.name));
    const tile = (label, value, tone='') => `<article class="op-box"><small>${label}</small><b class="${tone}" style="font-size:26px;display:block">${value}</b></article>`;
    const sources = polled.map(d => {
      const f = firewalls[d.id];
      const ok = ['online','partial'].includes(status(d));
      return `<li>${firewallVendors.badge(d.platform)}<span><b>${esc(d.name)}</b> <small>${esc(platformRegistry[d.platform]?.label || d.platform)} · ${esc(d.site)}</small><br>
        <small>${ok ? esc(vendorNote[d.platform] || 'Reads tunnels when the firewall reports them') : 'Not answering: '+esc(d.latest?.reason || 'no poll yet')}${f ? '' : ok ? ' · no tunnels reported' : ''}</small></span></li>`;
    }).join('');
    const empty = !polled.length
      ? `<section class="op-box"><p>No firewall at ${site ? 'this site' : 'any site'} is read yet. Add one on Devices (Add device, Firewall: Cisco Meraki, Cisco ASA or Firepower, Palo Alto Networks, WatchGuard Firebox or FortiGate) and its VPN tunnels appear here after the first poll.</p>
         ${admin ? '<button class="primary" data-goto="devices">Open Devices</button>' : ''}</section>`
      : !all.length ? '<section class="op-box"><p>The polled firewalls report no VPN tunnels.</p></section>' : '';
    root.innerHTML = `<div class="op-row" style="justify-content:space-between"><p>Site-to-site VPN tunnels read from your firewalls at each poll.</p>
        ${admin ? `<button class="primary" id="vpn-connect">${icon('plug')}Connect two firewalls</button>` : ''}</div>
      ${built(vpns)}
      <div class="fw-tiles" style="display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:12px;margin:12px 0">
        ${tile('Tunnels up', number(up), up ? 'online' : '')}${tile('Tunnels down', number(down), down ? 'error' : '')}${tile('Firewalls polled', number(polled.length))}</div>
      ${empty}
      ${all.length ? `<div class="op-row" style="justify-content:space-between">
        <div class="segmented" role="group">${[['all','All'],['down','Down'],['up','Up']].map(([k,v]) => `<button data-show="${k}" aria-pressed="${state.show===k}">${v}</button>`).join('')}</div>
        <label>Search <input id="vpn-search" type="search" value="${esc(state.q)}" placeholder="Tunnel, peer or firewall"></label></div>
      <div class="table-scroll"><table class="vpn-table"><thead><tr><th>Status</th><th>Tunnel</th><th>Firewall</th><th>Peer</th><th>Type</th><th>Time</th><th>Traffic</th><th>Phase 2</th></tr></thead>
      <tbody>${shown.map(t => row(t, firewalls[t.device])).join('') || '<tr><td colspan="8">No tunnel matches.</td></tr>'}</tbody></table></div>` : ''}
      ${sources ? `<h2>Firewalls</h2><ul class="vpn-sources">${sources}</ul>` : ''}`;
    const connect = root.querySelector('#vpn-connect');
    if (connect) connect.onclick = () => siteVpn.open();
    for (const [name, act] of [['svTest','details'],['svRemove','remove'],['svGo','resume']])
      for (const b of root.querySelectorAll(`[data-${name.replace(/[A-Z]/g, x => '-' + x.toLowerCase())}]`)) b.onclick = () => siteVpn[act](vpns.find(v => v.id === b.dataset[name]));
    for (const b of root.querySelectorAll('[data-show]')) b.onclick = () => { state.show = b.dataset.show; root.key = null; showOperation() };
    const search = root.querySelector('#vpn-search');
    if (search) search.oninput = () => {
      state.q = search.value; root.key = null;
      const at = search.selectionStart;
      showOperation().then(() => { const s = root.querySelector('#vpn-search'); if (s) { s.focus(); s.setSelectionRange(at, at) } });
    };
    for (const b of root.querySelectorAll('.vpn-firewall')) b.onclick = () => inspect(b.dataset.device, true);
    for (const b of root.querySelectorAll('[data-goto]')) b.onclick = () => navigate(b.dataset.goto);
  }
  return {page};
})();
operationsPages.vpn = vpnView.page;
// The dialog has built or removed a tunnel.
window.vpnChanged = () => { if (page === 'vpn') showOperation() };
