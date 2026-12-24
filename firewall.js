'use strict';

// Firewall insight: traffic, DNS, DHCP and security events from firewall syslog.
// The firewall sends syslog to its site connector (UDP 514 unless changed, or TLS 6514); the
// connector forwards it inside its encrypted hub link and the hub keeps only
// counts per 10-minute window, DHCP leases and short event lines. Nothing here
// contacts the firewall.
const firewallView = (() => {
  const esc = escapeText;
  const vendorNames = {
    auto:'Detect automatically', pfsense:'pfSense', opnsense:'OPNsense', unifi:'UniFi gateway', fortigate:'FortiGate',
    paloalto:'Palo Alto Networks', asa:'Cisco ASA or Firepower', watchguard:'WatchGuard Firebox', sonicwall:'SonicWall', sophos:'Sophos Firewall',
    meraki:'Cisco Meraki MX', mikrotik:'MikroTik RouterOS', linux:'Linux (iptables or nftables)', other:'Other',
    // Polled firewalls, by device platform.
    checkpoint:'Check Point', juniper:'Juniper SRX',
    ftd:'Cisco Firepower Threat Defense', panos:'Palo Alto Networks', srx:'Juniper SRX', barracuda:'Barracuda CloudGen Firewall', firewall:'Firewall'};
  // A firewall that sends logs, as the device platform to poll it with.
  const pollAs = {fortigate:'fortigate', asa:'asa', paloalto:'panos', watchguard:'watchguard', sonicwall:'sonicwall', sophos:'sophos',
    pfsense:'pfsense', opnsense:'opnsense', mikrotik:'mikrotik', checkpoint:'checkpoint', juniper:'srx'};
  const state = {hours:'24', firewall:'', tab:'traffic'};
  const options = (list, value) => list.map(([k,v]) => `<option value="${esc(k)}" ${String(value)===String(k)?'selected':''}>${esc(v)}</option>`).join('');
  const number = n => Number(n || 0).toLocaleString();
  const bytes = n => {
    n = Number(n || 0);
    if (!n) return '—';
    const units = ['B','KB','MB','GB','TB'];
    const i = Math.min(units.length - 1, Math.floor(Math.log(n) / Math.log(1024)));
    return (n / 1024 ** i).toFixed(i ? 1 : 0) + ' ' + units[i];
  };
  const query = extra => {
    const p = new URLSearchParams(extra);
    if ($('site').value) p.set('site', $('site').value);
    return p.toString();
  };
  const table = (head, rows, empty) => rows.length
    ? `<div class="table-scroll"><table><thead><tr>${head.map(h => `<th>${esc(h)}</th>`).join('')}</tr></thead><tbody>${rows.join('')}</tbody></table></div>`
    : `<p>${esc(empty)}</p>`;

  // `at` is where the connector receives: {address, port} from intakePorts.
  function setupHint(vendor, at) {
    const ip = at?.address ? esc(at.address) : '&lt;connector-ip&gt;';
    const port = Number(at?.port) || 514;
    const hints = {
      pfsense: `Status &gt; System Logs &gt; Settings &gt; Remote Logging Options: tick <b>Send log messages to remote syslog server</b>, enter <code>${ip}:${port}</code> and choose <b>Firewall Events</b>, <b>DHCP service events</b> and <b>General System Events</b> (DNS Resolver). Turn on logging for the rules you want to see.`,
      opnsense: `System &gt; Settings &gt; Logging &gt; Remote: add a destination, transport UDP(4), host <code>${ip}</code>, port ${port}, applications <b>filter (filterlog)</b>, <b>dhcpd</b> and <b>unbound</b>.`,
      unifi: `In UniFi Network, turn on remote syslog (Activity Logging / SIEM server, or Remote Syslog Server on older releases) with <code>${ip}</code> port ${port}, and enable logging on the firewall rules you care about.`,
      fortigate: `<pre><code>config log syslogd setting\n    set status enable\n    set server "${ip}"\n    set mode udp\n    set port ${port}\nend</code></pre>Set <b>Log Allowed Traffic</b> on the policies you want to see; DNS and DHCP events follow the syslog filter.`,
      paloalto: `Device &gt; Server Profiles &gt; Syslog: add <code>${ip}</code>, UDP ${port}, BSD format. Then Objects &gt; Log Forwarding: send Traffic, Threat and GlobalProtect logs to that profile and attach it to your security rules.`,
      asa: `<pre><code>logging enable\nlogging timestamp\nlogging trap informational\nlogging host &lt;interface&gt; ${ip}${port === 514 ? '' : ` udp/${port}`}</code></pre>On Firepower Threat Defense, add the same host with UDP ${port} under Devices &gt; Platform Settings &gt; Syslog in the management center.`,
      watchguard: `Fireware Web UI: System &gt; Logging &gt; Syslog Server: tick <b>Send log messages to these syslog servers</b>, add <code>${ip}</code> port ${port}, format <b>Syslog</b>, with the Traffic and Event types. Turn on <b>Send a log message</b> (Logging) in the policies you want to see.`,
      sonicwall: `Device &gt; Log &gt; Syslog: add a syslog server <code>${ip}</code>, port ${port}, and choose the default syslog format.`,
      sophos: `System services &gt; Log settings: add a syslog server <code>${ip}</code>, UDP ${port}, then tick Firewall, DHCP, DNS and IPS logs for it.`,
      meraki: `Network-wide &gt; General &gt; Reporting: add a syslog server <code>${ip}</code> port ${port} with roles <b>Flows</b>, <b>Event Log</b> and <b>Security events</b>.`,
      mikrotik: `<pre><code>/system logging action add name=stratum target=remote remote=${ip} remote-port=${port}\n/system logging add topics=firewall action=stratum\n/system logging add topics=dhcp action=stratum\n/system logging add topics=dns action=stratum</code></pre>Add <code>log=yes</code> to the filter rules you want to see.`,
      linux: `rsyslog: add <code>*.* @${ip}:${port}</code> to a file in <code>/etc/rsyslog.d/</code> and restart rsyslog. Add a <code>LOG</code> (iptables) or <code>log</code> (nftables) action to the rules you want to see; dnsmasq and ISC dhcpd logs are read too.`,
    };
    return hints[vendor] || `Point the firewall's remote syslog at <code>${ip}</code> on UDP ${port} (or TLS 6514 with the certificate from Syslog and traps). Stratum reads common firewall, DHCP and DNS formats.`;
  }

  // The syslog step: the connector's port and the firewall commands that use it.
  // Used by Add firewall, by Syslog setup of an added firewall and by Add device.
  function logSetup(box, site, vendor) {
    box.innerHTML = '<h3>Syslog</h3><div data-editor></div><div data-hint></div>';
    const hint = box.querySelector('[data-hint]');
    let at = null, edit = null, shown = '';
    const draw = () => {
      const waiting = !at ? '' : at.unsaved ? `UDP ${at.port} is not saved yet.` : at.ready ? '' : at.text;
      const next = JSON.stringify([vendor, at?.address, at?.port, waiting, !!at]);
      if (shown === next) return; // leave a selection or a closed section alone
      shown = next;
      hint.innerHTML = (waiting ? `<p class="error" role="status"><b>Do not use these steps yet.</b> ${esc(waiting)}</p>`
        : at ? `<p role="status">The connector is ready on UDP ${esc(at.port)}.</p>` : '') +
        `<details open><summary>How to point it here${waiting ? ' (after the connector is ready)' : ''}</summary><p>${setupHint(vendor, at)}</p></details>`;
    };
    const start = () => {
      edit?.stop(); at = null; draw();
      edit = intakePorts.editor(box.querySelector('[data-editor]'), {site, changed:v => { at = v; draw() }});
    };
    start();
    return {
      vendor:v => { vendor = v; draw() },
      site:v => { if (v !== site) { site = v; start() } },
      store:() => edit.store(), stop:() => edit.stop(),
    };
  }

  function setupPanel(f, added=false) {
    const {panel, action} = opUI;
    const form = panel((added ? 'Added · ' : 'Syslog setup · ') + f.name,
      (added ? `<p>${esc(f.name)} is added. Now point its syslog at the connector.</p>` : '') +
      `<div data-logs></div><footer>${action('Done', true)}</footer>`,
      async () => { await logs.store(); logs.stop(); $('guide').close(); showOperation() });
    const logs = logSetup(form.querySelector('[data-logs]'), f.site, f.vendor);
  }

  function addForm(sites, vendors) {
    const {panel, field, action} = opUI;
    const form = panel('Add firewall',
      field('site', 'Site', sites.map(s => [s, s]), $('site').value || sites[0] || '') +
      `<label>Name<input name="name" maxlength="64" required pattern="[\\w .()/\\-]{1,64}" placeholder="Main firewall"></label>
       <label>Address the firewall sends syslog from<input name="address" maxlength="15" required placeholder="192.168.1.1" inputmode="decimal"></label>` +
      field('vendor', 'Make', vendors.map(v => [v, vendorNames[v] || v]), 'auto') +
      `<div data-logs></div>
       <p>The address must be inside the site's management networks. Its messages count against a larger allowance at the connector, and only traffic, DNS, DHCP and security lines are kept. The connector picks the change up within a minute, with no restart.</p>` +
      `<footer>${action('Add', true)}</footer>`,
      async values => {
        // The port first: when it is refused, nothing is added and the form stays as typed.
        await logs.store();
        await api('firewalls', values);
        logs.stop();
        showOperation();
        setupPanel(values, true);
      });
    const {site, vendor} = form.elements;
    const logs = logSetup(form.querySelector('[data-logs]'), site.value, vendor.value);
    vendor.onchange = () => logs.vendor(vendor.value);
    site.onchange = () => logs.site(site.value);
  }

  function firewallsBlock(list, ports) {
    const receiver = site => {
      const c = ports?.connectors.find(x => x.site === site);
      return c && {address:c.address, port:intakePorts.target(c.syslog)};
    };
    const rows = list.firewalls.map(f => {
      const fresh = f.last_seen && now() - f.last_seen < 900;
      const badge = !f.connector ? '<span class="badge error">No connector at this site</span>'
        : fresh ? '<span class="badge online">Receiving</span>'
        : f.last_seen ? `<span class="badge stale">Last message ${esc(date(f.last_seen))}</span>` : '<span class="badge partial">Waiting for first message</span>';
      return `<article><div class="op-row"><span class="fw-firewalls-logo">${firewallVendors.badge(f.vendor)}</span><b>${esc(f.name)}</b><span>${esc(f.address)} · ${esc(vendorNames[f.vendor] || f.vendor)} · ${esc(f.site)}</span>${badge}
        ${admin && f.connector ? `<button data-logs-for="${esc(f.id)}">Syslog setup</button>` : ''}${admin ? `<button data-remove="${esc(f.id)}">Remove</button>` : ''}</div>
        <p><small>${number(f.messages)} messages · traffic ${number(f.traffic)} · DNS ${number(f.dns)} · DHCP ${number(f.dhcp)} · events ${number(f.events)}</small></p>
        ${!f.last_seen ? `<details><summary>How to point it here</summary><p>${setupHint(f.vendor, receiver(f.site))}</p></details>` : ''}</article>`;
    }).join('');
    return rows || `<p>No firewall added yet. ${admin ? 'Add one, then point its remote syslog at the connector of its site.' : 'An administrator can add one.'}</p>`;
  }

  function trafficTab(s) {
    const names = s.clients_named || {};
    const who = ip => names[ip] ? `${esc(names[ip])} <small>${esc(ip)}</small>` : esc(ip);
    const allowed = s.totals.find(t => t.action === 'allow') || {};
    const blocked = s.totals.find(t => t.action === 'block') || {};
    const tile = (label, value, tone='') => `<article class="op-box"><small>${label}</small><b class="${tone}" style="font-size:26px;display:block">${value}</b></article>`;
    const peak = Math.max(1, ...s.timeline.map(t => Number(t.hits)));
    const buckets = [...new Set(s.timeline.map(t => t.bucket))];
    const bar = b => {
      const a = s.timeline.find(t => t.bucket === b && t.action === 'allow')?.hits || 0;
      const k = s.timeline.find(t => t.bucket === b && t.action === 'block')?.hits || 0;
      return `<span title="${esc(date(b))}: ${number(a)} allowed, ${number(k)} blocked" style="display:flex;flex-direction:column-reverse;flex:1;min-width:2px;height:60px">
        <i style="display:block;height:${(a / peak) * 100}%;background:var(--accent,#2f6fde)"></i><i style="display:block;height:${(k / peak) * 100}%;background:var(--danger,#c0392b)"></i></span>`;
    };
    return `<div class="op-grid">${tile('Allowed connections', number(allowed.hits))}${tile('Blocked connections', number(blocked.hits), blocked.hits ? 'partial' : '')}
        ${tile('Data logged', bytes(allowed.bytes))}${tile('Active clients', number(allowed.sources))}</div>
      ${buckets.length > 1 ? `<div aria-label="Connections over time, allowed and blocked" style="display:flex;gap:1px;align-items:flex-end;margin:12px 0">${buckets.map(bar).join('')}</div>` : ''}
      <h2>Top clients</h2>${table(['Client','Connections','Data','Blocked','Destinations'],
        s.clients.map(c => `<tr><td>${who(c.address)}</td><td>${number(c.hits)}</td><td>${bytes(c.bytes)}</td><td>${number(c.blocked)}</td><td>${number(c.destinations)}</td></tr>`),
        'No traffic lines in this window. Turn on logging for allowed traffic to see clients here.')}
      <h2>Top destinations</h2>${table(['Destination','Connections','Data','Clients'],
        s.destinations.map(d => `<tr><td>${who(d.address)}</td><td>${number(d.hits)}</td><td>${bytes(d.bytes)}</td><td>${number(d.clients)}</td></tr>`), 'Nothing yet.')}
      <h2>Top services</h2>${table(['Protocol','Port','Connections','Data'],
        s.ports.map(p => `<tr><td>${esc(p.proto)}</td><td>${esc(p.port || '—')}</td><td>${number(p.hits)}</td><td>${bytes(p.bytes)}</td></tr>`), 'Nothing yet.')}
      <h2>Most blocked</h2>${table(['Source','Destination','Protocol','Port','Times'],
        s.blocked.map(b => `<tr><td>${who(b.src)}</td><td>${who(b.dst)}</td><td>${esc(b.proto)}</td><td>${esc(b.port || '—')}</td><td>${number(b.hits)}</td></tr>`), 'Nothing blocked in this window.')}`;
  }

  function dnsTab(s) {
    const names = s.clients_named || {};
    return `<h2>Most looked-up names</h2>${table(['Name','Lookups','Clients',''],
        s.domains.map(d => `<tr><td><code>${esc(d.name)}</code></td><td>${number(d.hits)}</td><td>${number(d.clients)}</td><td>${d.blocked ? '<span class="badge partial">Blocked</span>' : ''}</td></tr>`),
        'No DNS lines in this window. Send the firewall\'s DNS resolver logs (Unbound, dnsmasq, FortiGate DNS) to see names here.')}
      <h2>Blocked names</h2>${table(['Name','Lookups','Clients'],
        s.blocked_domains.map(d => `<tr><td><code>${esc(d.name)}</code></td><td>${number(d.hits)}</td><td>${number(d.clients)}</td></tr>`), 'Nothing blocked in this window.')}
      <h2>Busiest DNS clients</h2>${table(['Client','Lookups','Names'],
        s.dns_clients.map(c => `<tr><td>${names[c.address] ? esc(names[c.address]) + ' ' : ''}<small>${esc(c.address)}</small></td><td>${number(c.hits)}</td><td>${number(c.names)}</td></tr>`), 'Nothing yet.')}`;
  }

  function dhcpTab(s) {
    return `<p>Leases seen in DHCP log lines. They also name clients on the Traffic and DNS tabs.</p>${table(['Host name','IP address','MAC address','Site','First seen','Last seen','State'],
      s.leases.map(l => `<tr><td>${esc(l.hostname || '—')}</td><td>${esc(l.ip || '—')}</td><td><code>${esc(l.mac)}</code></td><td>${esc(l.site)}</td>
        <td>${esc(date(l.first_seen))}</td><td>${esc(date(l.last_seen))}</td><td>${esc(l.state || '')}</td></tr>`),
      'No DHCP lines yet. Send the firewall\'s DHCP server logs to see leases here.')}`;
  }

  function eventsTab(s) {
    const tone = {threat:'error', auth:'partial', vpn:'online', admin:'stale', dhcp:'stale', system:'stale'};
    return table(['Time','Site','Kind','Message'],
      s.events.map(e => `<tr><td>${esc(date(e.stamp))}</td><td>${esc(e.site)}</td><td><span class="badge ${tone[e.category] || 'stale'}">${esc(e.category)}</span></td><td><code>${esc(e.message)}</code></td></tr>`),
      'No VPN, sign-in, threat or admin events in this window.');
  }

  async function page(root, current) {
    if (preview()) { root.innerHTML = demoOnly('Firewall logs','Firewall logs need a Stratum server and a site connector that receives the firewall\'s syslog.'); return }
    const [list, summary, ports] = await Promise.all([
      api('firewalls?' + query({})),
      api('firewalls/summary?' + query({hours:state.hours, firewall:state.firewall})),
      admin ? intakePorts.load($('site').value).catch(() => null) : null,
    ]);
    if (!current()) return;
    const key = JSON.stringify([list, summary, ports, state]);
    if (root.key === key && root.children.length) return;
    root.key = key;
    if (state.firewall && !list.firewalls.some(f => f.id === state.firewall)) state.firewall = '';
    const maxHours = 24 * (list.days || 7);
    const windows = [['1','Last hour'],['6','6 hours'],['24','24 hours'],['168','7 days'],['720','30 days'],['2160','90 days'],['8760','1 year']].filter(([h]) => Number(h) <= maxHours);
    const tabs = {traffic:'Traffic', dns:'DNS', dhcp:'DHCP', events:'Events'};
    const body = {traffic:trafficTab, dns:dnsTab, dhcp:dhcpTab, events:eventsTab}[state.tab](summary);
    const sites = locations.map(s => s.name).filter(n => !$('site').value || n === $('site').value);
    // First run: one explanation and one button, not four empty tabs.
    if (!list.firewalls.length) {
      root.innerHTML = `<section class="panel">${empty('shield', 'No firewall yet',
        `Add a firewall and point its syslog at the connector of its site. Stratum then shows client traffic, DNS lookups, DHCP leases and security events, kept for ${list.days} days.`,
        admin && sites.length ? '<button id="firewall-add" class="primary">Add firewall</button>' : '')}</section>`;
      const first = root.querySelector('#firewall-add');
      if (first) first.onclick = () => addForm(sites, list.vendors);
      return;
    }
    root.innerHTML = `<p>Point a firewall's syslog at the connector of its site to see client traffic, DNS lookups, DHCP leases and security events.
        Stratum keeps counts per 10 minutes, not individual packets, for ${list.days} days.</p>
      <h2>Firewalls</h2>${firewallsBlock(list, ports)}${admin && sites.length ? '<button id="firewall-add" class="primary">Add firewall</button>' : ''}
      <div class="op-row" style="justify-content:space-between;margin-top:16px">
        <div class="segmented" role="group">${Object.entries(tabs).map(([k,v]) => `<button data-tab="${k}" aria-pressed="${state.tab===k}">${v}</button>`).join('')}</div>
        <span style="display:flex;gap:12px;align-items:flex-end;flex-wrap:wrap"><label>Firewall <select id="firewall-pick">${options([['','All firewalls'], ...list.firewalls.map(f => [f.id, f.name])], state.firewall)}</select></label>
        <label>Window <select id="firewall-hours">${options(windows, state.hours)}</select></label></span></div>
      ${body}`;
    root.querySelector('#firewall-hours').onchange = e => { state.hours = e.target.value; root.key = null; showOperation() };
    root.querySelector('#firewall-pick').onchange = e => { state.firewall = e.target.value; root.key = null; showOperation() };
    for (const b of root.querySelectorAll('[data-tab]')) b.onclick = () => { state.tab = b.dataset.tab; root.key = null; showOperation() };
    const add = root.querySelector('#firewall-add');
    if (add) add.onclick = () => addForm(sites, list.vendors);
    for (const b of root.querySelectorAll('[data-logs-for]')) b.onclick = () => setupPanel(list.firewalls.find(f => f.id === b.dataset.logsFor));
    for (const b of root.querySelectorAll('[data-remove]')) b.onclick = async () => {
      b.disabled = true;
      try { await api(`firewalls/${encodeURIComponent(b.dataset.remove)}/remove`, {}); root.key = null; showOperation() }
      finally { b.disabled = false }
    };
  }
  // Network-wide: who moved the most traffic, where to and with which applications,
  // over the last day. Hidden until a firewall at the site has sent traffic logs.
  let topKey = '', topAt = 0, topData = null;
  async function top(box) {
    const key = tenant+'|'+$('site').value;
    if (key !== topKey || Date.now()-topAt > 60000) {
      topKey = key; topAt = Date.now();
      try { topData = await api('firewalls/summary?' + query({hours:24})) } catch { topData = null }
      if (key !== topKey) return;
    }
    const d = topData;
    if (!d || !(d.talkers?.length || d.applications?.length)) { box.hidden = true; return }
    const names = d.clients_named || {}, places = d.destination_names || {};
    const sized = [...d.talkers, ...d.top_destinations].some(r => r.bytes > 0);
    const value = r => sized ? bytes(r.bytes) : number(r.hits);
    const list = (rows, label, sub, art) => {
      if (!rows.length) return '';
      const most = Math.max(1, ...rows.map(r => sized ? r.bytes : r.hits));
      return `<ol class="top-list">${rows.slice(0, 8).map(r => `<li>${art(r)}<span class="top-name">${label(r)}</span><small>${sub(r)}</small>
        <b>${value(r)}</b><i style="width:${Math.max(2, Math.round(100*(sized ? r.bytes : r.hits)/most))}%"></i></li>`).join('')}</ol>`;
    };
    const named = d.applications.some(a => a.source === 'app');
    const apps = d.applications.length ? list(d.applications, a => esc(a.name), a => `${number(a.hits)} sessions`, a => appIcons.app(a.name)) +
        (named ? '' : '<p><small>Named by service and port. For real application names, turn on Application Control on the firewall policy.</small></p>')
      : '<p><small>The firewall logs do not name applications yet. On a FortiGate, add an Application Control profile to the policy and log all sessions.</small></p>';
    box.hidden = false;
    box.innerHTML = `<div class="panel-title"><h2>Internet traffic</h2><small>From firewall logs, last 24 hours${sized ? '' : ', by connections'}</small>
        <button id="top-more">Firewall logs</button></div>
      <div class="top-grid">
        <div><h3>Top talkers</h3>${list(d.talkers, r => names[r.address] ? esc(names[r.address]) : `<code>${esc(r.address)}</code>`, r => `${names[r.address] ? esc(r.address)+' · ' : ''}${number(r.destinations)} destinations`, () => appIcons.device())}</div>
        <div><h3>Top destinations</h3>${list(d.top_destinations, r => places[r.address] ? esc(places[r.address]) : `<code>${esc(r.address)}</code>`, r => `${places[r.address] ? esc(r.address)+' · ' : ''}${number(r.clients)} ${r.clients === 1 ? 'client' : 'clients'}`, r => appIcons.host(places[r.address]))}</div>
        <div><h3>Top applications</h3>${apps}</div>
      </div>`;
    box.querySelector('#top-more').onclick = () => navigate('firewall');
  }
  // Devices: every firewall at the site as a card, whether Stratum polls it over SNMP,
  // receives its logs, or both. A card opens the device, or its logs when it is not polled.
  let stripKey = '', stripAt = 0, stripData = null;
  const recent = t => t && now() - t < 900;
  // A firewall's logs can come from another of its addresses than the one polled, so the name pairs them too.
  const same = (f, d) => f.site === d.site && (f.address === d.address || f.name === d.name);
  async function strip(box) {
    const key = tenant+'|'+$('site').value;
    if (key !== stripKey || Date.now()-stripAt > 30000) {
      stripKey = key; stripAt = Date.now();
      try { stripData = (await api('firewalls?' + query({}))).firewalls } catch { stripData = [] }
      if (key !== stripKey || box.dataset.page !== 'devices') return;
    }
    const polled = devices.filter(d => isFirewall(d) && (!$('site').value || d.site === $('site').value));
    const logs = stripData || [];
    const cards = polled.map(d => ({d, log:logs.find(f => same(f, d))}))
      .concat(logs.filter(f => !polled.some(d => same(f, d))).map(log => ({log})));
    if (!cards.length) { box.hidden = true; return }
    box.hidden = false;
    box.innerHTML = `<div class="fw-strip">${cards.map(({d, log}) => {
      const up = d && ['online','partial'].includes(status(d)), sending = recent(log?.last_seen);
      const tone = d ? (up ? 'online' : status(d) === 'pending' ? 'stale' : sending ? 'partial' : 'error') : sending ? 'online' : 'error';
      const word = d ? (up ? 'Online' : status(d) === 'pending' ? 'First poll pending' : sending ? 'SNMP failing, logs arriving' : 'Not answering')
        : sending ? 'Receiving logs' : log.last_seen ? 'No logs since '+date(log.last_seen) : 'No logs yet';
      const h = d?.latest?.health || {};
      const facts = d && up ? [h.cpu != null && 'CPU '+h.cpu+'%', h.memory != null && 'Memory '+h.memory+'%', h.sessions != null && number(h.sessions)+' sessions'].filter(Boolean).join(' · ')
        : log ? number(log.messages)+' log lines received' : '';
      return `<article class="fw-card" tabindex="0" role="button" ${d ? `data-device="${esc(d.id)}"` : `data-logs="${esc(log.id)}"`}>
        ${firewallVendors.badge(d ? d.platform : log.vendor)}<div><b>${esc(d?.name || log.name)}</b><small>${esc(d ? platformRegistry[d.platform]?.label || vendorNames[d.platform] || 'Firewall' : vendorNames[log.vendor] || 'Firewall')} · ${esc(d?.address || log.address)} · ${esc(d?.site || log.site)}</small>
        <small>${esc(facts)}</small></div>
        <span class="badge ${tone}">${esc(word)}</span>
        ${!d && admin ? `<button data-poll-firewall="${esc(log.id)}">Add SNMP polling</button>` : ''}</article>`;
    }).join('')}</div>`;
    const open = card => card.dataset.device ? inspect(card.dataset.device,true) : (state.firewall = card.dataset.logs, navigate('firewall'));
    for (const card of box.querySelectorAll('.fw-card')) {
      card.onclick = e => { if (!e.target.closest('button')) open(card) };
      card.onkeydown = e => { if (e.key === 'Enter' && e.target === card) open(card) };
    }
    for (const b of box.querySelectorAll('[data-poll-firewall]')) b.onclick = () => {
      const f = logs.find(x => x.id === b.dataset.pollFirewall);
      enroll(false, {platform:pollAs[f.vendor] || 'firewall', site:f.site, address:f.address,
        name:f.name.replace(/[^\w.-]+/g,'-').replace(/^-+|-+$/g,''),
        note:f.name+' already sends logs. Add its SNMP details so Stratum can also show its health and interfaces.'});
    };
  }
  // The health block in a firewall's device panel.
  function health(d) {
    const h = d.latest?.health;
    const log = (stripData || []).find(f => same(f, d));
    const item = (label, value, tone='') => value == null ? '' : `<div class="fw-stat"><small>${label}</small><b class="${tone}">${value}</b></div>`;
    const load = n => n == null ? '' : n >= 90 ? 'error' : n >= 75 ? 'partial' : '';
    const stats = h ? item('CPU', h.cpu == null ? null : h.cpu+'%', load(h.cpu)) + item('Memory', h.memory == null ? null : h.memory+'%', load(h.memory)) +
      item('Disk', h.disk == null ? null : h.disk+'%', load(h.disk)) + item('Sessions', h.sessions == null ? null : number(h.sessions)) +
      item('New sessions', h.session_rate == null ? null : number(h.session_rate)+' /s') + item('VPN tunnels up', h.tunnels == null ? null : number(h.tunnels)) +
      item('VPN tunnels down', h.tunnels_down ? number(h.tunnels_down) : null, 'error') + item('Remote VPN users', h.remote_users == null ? null : number(h.remote_users)) +
      item('High availability', h.ha ? ({standalone:'Standalone','active-active':'Active-active','active-passive':'Active-passive'})[h.ha] +
        (h.ha_role ? ' · '+({active:'active','standby':'standby',passive:'passive','active-primary':'active primary','active-secondary':'active secondary'})[h.ha_role] : '') : null) : '';
    const tunnels = h && (h.tunnels != null || h.tunnels_down != null) ? `<p class="report-note"><button class="link" data-goto-vpn>Open VPN tunnels</button></p>` : '';
    const users = h?.remote_users != null || ['panos','fortigate','asa','ftd','checkpoint','watchguard'].includes(d.platform) ? '<p class="report-note"><button class="link" data-goto-vpn-clients>See who is connected to the client VPN</button></p>' : '';
    const logs = log ? `<p class="report-note">${recent(log.last_seen) ? 'Receiving its logs' : log.last_seen ? 'Last log '+date(log.last_seen) : 'No logs received yet'} · ${number(log.messages)} lines.
      <button class="link" data-firewall-logs="${esc(log.id)}">Open firewall logs</button></p>` : '';
    return (stats ? `<div class="fw-stats">${stats}</div>` : '') + restApi(d) + tunnels + users + logs;
  }
  // FortiGate: how the optional read-only REST API read (routing) went.
  // What the REST API token brought in, and what to change when something is missing.
  function managed(d) {
    const f = d.latest?.fortinet, state = d.latest?.api_read?.devices;
    const children = typeof devices === 'undefined' ? [] : devices.filter(x => x.parent === d.id);
    const count = (n, up, one) => `${n} ${one}${n === 1 ? '' : one.endsWith('ch') ? 'es' : 's'} (${up} online)`;
    const found = f ? [f.switches ? count(f.switches, f.switches_online, 'FortiSwitch') : '', f.aps ? count(f.aps, f.aps_online, 'FortiAP') : ''].filter(Boolean) : [];
    if (found.length) return `<h3>FortiSwitches and FortiAPs</h3><p>${esc(found.join(' and '))}</p><div class="device-links">${children.map(x => deviceLink(x)).join('')}</div>`;
    const why = {ok:'This FortiGate manages no FortiSwitches or FortiAPs.',
      denied:'The REST API token cannot read them. Give its profile Read on WiFi & Switch, or Read/Write to configure switch ports.',
      unavailable:'The FortiGate gave no answer for them.', unreachable:'The FortiGate\'s HTTPS API did not answer in time.'}[state];
    return why ? `<p class="report-note"><b>FortiSwitches and FortiAPs:</b> ${esc(why)}</p>` : '';
  }
  function restApi(d) {
    if (d.platform === 'panos') return panosApi(d);
    if (d.platform !== 'fortigate') return '';
    return managed(d) + routingApi(d);
  }
  // Trust the certificate of a firewall's HTTPS API: untold names what waits for it.
  function trustApi(d, a, name, untold) {
    const pin = a.fingerprint.match(/../g).join(':').toUpperCase();
    return `<div class="trust-certificate"><p>${a.state === 'changed' ? `The ${name}'s HTTPS certificate changed since it was trusted.` : `The ${name}'s HTTPS certificate is not trusted yet, so the API key was not sent.`} ${untold}</p>
        <p>SHA-256 fingerprint</p><code class="fingerprint">${esc(pin)}</code>
        <p>To compare, open https://${esc(d.address)} in a browser on the same network and view the certificate's SHA-256 fingerprint.</p>
        ${typeof admin !== 'undefined' && admin ? `<button type="button" class="primary" data-api-trust="${esc(a.fingerprint)}" data-api-device="${esc(d.id)}">Trust this certificate and poll again</button>` : '<p>An administrator can trust it.</p>'}</div>`;
  }
  // Palo Alto: how reading the GlobalProtect users with the optional API key went.
  function panosApi(d) {
    const a = d.latest?.api_read;
    if (!a) return typeof admin !== 'undefined' && admin ? '<p class="report-note">Add a PAN-OS API key under Edit to see who is connected to GlobalProtect. SNMP only gives the number of users.</p>' : '';
    if ((a.state === 'untrusted' || a.state === 'changed') && a.fingerprint) return trustApi(d, a, 'firewall', 'The names of GlobalProtect users are not read until you trust it.');
    const why = {ok:'GlobalProtect users are read with the PAN-OS API key.',
      denied:'The firewall refused the API key. Check the key and that its admin role allows Operational Requests in the XML API.',
      unreachable:'The site connector could not reach the HTTPS management interface. Check its permitted addresses and the API port.',
      unavailable:'The firewall answered without a list of GlobalProtect users. Check that its admin role allows Operational Requests in the XML API.',
      untrusted:'The firewall\'s HTTPS certificate could not be read.',changed:'The firewall\'s HTTPS certificate could not be read.'}[a.state];
    return why ? `<p class="report-note"><b>API:</b> ${esc(why)}</p>` : '';
  }
  function routingApi(d) {
    const a = d.latest?.api_read;
    if (!a) return typeof admin !== 'undefined' && admin ? `<p class="report-note">Add a REST API token under Edit to bring in the FortiSwitches and FortiAPs this FortiGate manages, and its full routing table and neighbors. Without it, routing is read over SNMP, which on FortiOS leaves out OSPF and often BGP neighbors.</p>` : '';
    if (a.state === 'ok') return `<p class="report-note">Routing is read over the FortiOS REST API.</p>`;
    if ((a.state === 'untrusted' || a.state === 'changed') && a.fingerprint) return trustApi(d, a, 'FortiGate', 'Routing is read over SNMP until you trust it.');
    const why = {denied:'The FortiGate refused the REST API token (check the token, its trusted hosts and that its profile can read Network, Router).',
      unreachable:'The FortiGate\'s HTTPS API could not be reached from the site connector (check HTTPS administrative access on that interface and the API port).',
      unavailable:'The FortiGate answered, but returned no routing monitors for this token.',
      untrusted:'The FortiGate\'s HTTPS certificate could not be read.',changed:'The FortiGate\'s HTTPS certificate could not be read.'}[a.state];
    return why ? `<p class="report-note"><b>REST API:</b> ${why} Routing falls back to SNMP.</p>` : '';
  }
  document.addEventListener('click', e => {
    if (e.target.closest('[data-goto-vpn-clients]')) { $('detail').close(); navigate('vpn-clients'); return }
    if (e.target.closest('[data-goto-vpn]')) { $('detail').close(); navigate('vpn'); return }
    const trust = e.target.closest('[data-api-trust]');
    if (trust) {
      trust.disabled = true;
      api('devices/'+trust.dataset.apiDevice+'/certificate',{fingerprint:trust.dataset.apiTrust}).then(()=>sync())
        .catch(err => { trust.disabled = false; message('detail-error', err.message) });
      return;
    }
    const b = e.target.closest('[data-firewall-logs]');
    if (!b) return;
    state.firewall = b.dataset.firewallLogs;
    $('detail').close();
    navigate('firewall');
  });
  return {page, top, strip, health, logSetup};
})();
operationsPages.firewall = firewallView.page;
