'use strict';

// Firewall insight from its syslog: traffic, security events, VPN, sign-ins and changes, DNS and DHCP.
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
  const state = {hours:'24', firewall:'', tab:'overview'};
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
      unifi: `In UniFi Network, search the settings for <b>Activity Logging</b> (<b>Remote Syslog Server</b> on older releases), choose <b>SIEM Server</b>, enter <code>${ip}</code> port ${port}, and send the <b>Security</b> events. Then turn on logging in the firewall policies you want to see. To notice port scans, Stratum needs the connections that are blocked from the zone External to the zone Gateway: if UniFi's own block policy there cannot log, add one of your own below the ones that allow, with logging on.`,
      fortigate: `<pre><code>config log syslogd setting\n    set status enable\n    set server "${ip}"\n    set mode udp\n    set port ${port}\nend</code></pre>Set <b>Log Allowed Traffic</b> to <b>All Sessions</b> on the policies you want to see. Security events come from the security profiles on those policies (IPS, antivirus, web filter, application control, DNS filter). In the DNS filter profile, turn on <b>Log all DNS queries and responses</b>: without it Stratum sees only a few of the names your clients look up. VPN, sign-ins and configuration changes are sent as they are.`,
      paloalto: `Device &gt; Server Profiles &gt; Syslog: add <code>${ip}</code>, UDP ${port}, BSD format. Then Objects &gt; Log Forwarding: send Traffic, Threat and GlobalProtect logs to that profile and attach it to your security rules.`,
      asa: `<pre><code>logging enable\nlogging timestamp\nlogging trap informational\nlogging host &lt;interface&gt; ${ip}${port === 514 ? '' : ` udp/${port}`}</code></pre>On Firepower Threat Defense, add the same host with UDP ${port} under Devices &gt; Platform Settings &gt; Syslog in the management center.`,
      watchguard: `Fireware Web UI: System &gt; Logging &gt; Syslog Server: tick <b>Send log messages to these syslog servers</b>, add <code>${ip}</code> port ${port}, format <b>Syslog</b>, with the Traffic, Alarm and Event types. Turn on <b>Send a log message</b> (Logging) in the policies you want to see. To notice port scans, Stratum needs what the Firebox denies: keep logging on for unhandled packets in Firewall &gt; Default Packet Handling, and turn it on for blocked sites in Firewall &gt; Blocked Sites &gt; Settings.`,
      sonicwall: `Device &gt; Log &gt; Syslog: add a syslog server <code>${ip}</code>, port ${port}, and choose the default syslog format.`,
      sophos: `System services &gt; Log settings: add a syslog server <code>${ip}</code>, UDP ${port}, then tick Firewall, DHCP, DNS and IPS logs for it.`,
      meraki: `Network-wide &gt; General &gt; Reporting: add a syslog server <code>${ip}</code> port ${port} with roles <b>Appliance event log</b>, <b>Appliance flows</b> and <b>Security events</b>. Turn on <b>Syslog</b> logging for the rules you want to see under Security &amp; SD-WAN &gt; Configure &gt; Firewall.`,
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
        : at ? `<p role="status">The Stratum Relay is ready on UDP ${esc(at.port)}.</p>` : '') +
        `<details open><summary>How to point it here${waiting ? ' (after the Stratum Relay is ready)' : ''}</summary><p>${setupHint(vendor, at)}</p></details>`;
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
    // An MX read from the dashboard gets its syslog and SNMP from the guided setup.
    const parent = f.device && devices.find(d => d.id === f.device)?.parent;
    if (parent) return merakiNetworks.reporting(parent);
    const {panel, action} = opUI;
    const form = panel((added ? 'Added · ' : 'Syslog setup · ') + f.name,
      (added ? `<p>${esc(f.name)} is added. Now point its syslog at the Stratum Relay.</p>` : '') +
      `<div data-logs></div><footer>${action('Done', true)}</footer>`,
      async () => { await logs.store(); logs.stop(); $('guide').close(); showOperation() });
    const logs = logSetup(form.querySelector('[data-logs]'), f.site, f.vendor);
  }

  function addForm(sites, vendors) {
    const {panel, field, action} = opUI;
    const form = panel('Receive logs of a firewall',
      field('site', 'Site', sites.map(s => [s, s]), $('site').value || sites[0] || '') +
      `<label>Name<input name="name" maxlength="64" required pattern="[\\w .()/\\-]{1,64}" placeholder="Main firewall"></label>
       <label>Address the firewall sends syslog from<input name="address" maxlength="15" required placeholder="192.168.1.1" inputmode="decimal"></label>` +
      field('vendor', 'Make', vendors.map(v => [v, vendorNames[v] || v]), 'auto') +
      `<div data-logs></div>
       <p>The address must be inside the site's management networks. Its messages count against a larger allowance at the Stratum Relay, and only traffic, DNS, DHCP and security lines are kept. The Stratum Relay picks the change up within a minute, with no restart.</p>` +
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
    const cloud = document.createElement('p');
    cloud.hidden = true;
    cloud.innerHTML = '<b>A Meraki MX starts with an API key.</b> The setup then guides you through syslog and SNMP. <button type="button" class="primary">Set up Cisco Meraki</button>';
    cloud.lastElementChild.onclick = () => { logs.stop(); $('guide').close(); merakiNetworks.open(site.value) };
    if (!currentUser.scope) vendor.closest('label').after(cloud);
    const logs = logSetup(form.querySelector('[data-logs]'), site.value, vendor.value);
    vendor.onchange = () => { logs.vendor(vendor.value); cloud.hidden = vendor.value !== 'meraki' };
    site.onchange = () => logs.site(site.value);
  }

  function firewallsBlock(list, ports) {
    const receiver = site => {
      const c = ports?.connectors.find(x => x.site === site);
      return c && {address:c.address, port:intakePorts.target(c.syslog)};
    };
    const rows = list.firewalls.map(f => {
      const fresh = f.last_seen && now() - f.last_seen < 900;
      const badge = recent(f.cloud_read) ? `<span class="badge online">${fresh ? 'Dashboard and syslog' : 'From the dashboard'}</span>`
        : f.device && !f.last_seen ? `<span class="badge stale">${f.cloud_read ? 'Last read '+esc(date(f.cloud_read)) : 'Waiting for the dashboard'}</span>`
        : !f.connector ? '<span class="badge error">No Stratum Relay at this site</span>'
        : fresh ? '<span class="badge online">Receiving</span>'
        : f.last_seen ? `<span class="badge stale">Last message ${esc(date(f.last_seen))}</span>` : '<span class="badge partial">Waiting for first message</span>';
      return `<article><div class="op-row"><span class="fw-firewalls-logo">${firewallVendors.badge(f.vendor)}</span><b>${esc(f.name)}</b><span>${f.cloud ? '' : esc(f.address)+' · '}${esc(vendorNames[f.vendor] || f.vendor)} · ${esc(f.site)}</span>${badge}
        ${admin && (f.device ? !currentUser.scope : f.connector) ? `<button data-logs-for="${esc(f.id)}">${f.device ? 'Syslog and SNMP' : 'Syslog setup'}</button>` : ''}${admin && !f.device ? `<button data-remove="${esc(f.id)}">Remove</button>` : ''}</div>
        <p><small>${f.device && !f.last_seen ? `Security events ${number(f.events)}. Connections and sign-ins need its syslog.${admin && !currentUser.scope ? ' Choose Syslog and SNMP to set it up.' : ''}` : `${number(f.messages)} messages · traffic ${number(f.traffic)} · DNS ${number(f.dns)} · DHCP ${number(f.dhcp)} · events ${number(f.events)}`}</small>${reports(f)}</p>
        ${!f.last_seen && !f.device ? `<details><summary>How to point it here</summary><p>${setupHint(f.vendor, receiver(f.site))}</p></details>` : ''}</article>`;
    }).join('');
    return rows || `<p>No firewall added yet. ${admin ? 'Add one, then point its remote syslog at the Stratum Relay of its site.' : 'An administrator can add one.'}</p>`;
  }

  // What a FortiGate's security profiles sent (firewall_logs._note_profiles): {name: [lines, last seen]}.
  const profileName = {'app-ctrl':'application control', webfilter:'web filter', dns:'DNS filter', ips:'IPS', virus:'antivirus', ssl:'SSL inspection', anomaly:'DoS policy',
    'file-filter':'file filter', dlp:'data loss prevention', emailfilter:'email filter', waf:'web application firewall', ssh:'SSH inspection', voip:'VoIP'};
  const profiles = f => Object.entries(f.profiles || {}).filter(([k]) => k !== 'unread').sort((a, b) => b[1][0] - a[1][0]);
  function reports(f) {
    const list = profiles(f).map(([k, [n]]) => `${esc(profileName[k] || k)} ${number(n)}`), unread = f.profiles?.unread?.[0];
    return (list.length ? `<br><small>Lines from security profiles: ${list.join(' · ')}</small>` : '') + (unread ? `<br><small>${number(unread)} lines that Stratum does not use</small>` : '');
  }
  const words = list => list.length < 2 ? list.join('') : list.slice(0, -1).join(', ') + ' and ' + list.at(-1);
  const profileSteps = `<details data-keep="profile-steps"><summary>What to turn on in the FortiGate</summary><ol>
      <li><b>Policy &amp; Objects › Firewall Policy</b>: open the policy that lets your clients out to the internet.</li>
      <li>Under <b>Security Profiles</b>, turn on AntiVirus, Web Filter, DNS Filter, Application Control and IPS.</li>
      <li>Set <b>Log Allowed Traffic</b> to <b>All Sessions</b>.</li></ol></details>`;
  // Why no security event is listed, one line per firewall in view.
  function whyQuiet(list) {
    const since = now() - Number(state.hours) * 3600;
    const seen = list.firewalls.filter(f => !state.firewall || f.id === state.firewall);
    let steps = false;
    const lines = seen.map(f => {
      const name = `<b>${esc(f.name)}</b>`;
      if (recent(f.cloud_read)) return `${name} is working: the Meraki dashboard lists no security event in this window. They need the Advanced Security license, with intrusion prevention and malware protection turned on.`;
      if (!f.last_seen) return `${name} has not sent any log yet.`;
      if (f.last_seen < since) return `${name} has sent nothing in this window. Its last message came ${esc(date(f.last_seen))}.`;
      const forti = f.vendor === 'fortigate' || profiles(f).length;
      if (!forti) return `${name} reported no threat. Its security events come from intrusion prevention, antivirus, web filter and application control, when they are on and logged.`;
      if (!f.profiles) return `${name} sends logs. Stratum has not read a new one since it was updated, so it cannot say yet which security profiles report.`;
      const active = profiles(f).filter(([, [, last]]) => last >= since).map(([k]) => profileName[k] || k);
      if (active.length) return `${name} is working: its ${esc(words(active))} sent logs in this window, and none of them blocked anything or found a threat.`;
      steps = true;
      return `${name} sends logs, but none from a security profile in this window. Either no profile is on in its policies, or nothing they log has happened.`;
    });
    return `<div class="net-note">${lines.map(l => `<p>${l}</p>`).join('')}${steps ? profileSteps : ''}</div>`;
  }

  const count = (n, one, many=one+'s') => `${number(n)} ${n === 1 ? one : many}`;
  const badge = (tone, text) => `<span class="badge ${tone}">${esc(text)}</span>`;
  const pills = (list, chosen, name, label) => `<div class="auth-kinds" role="group" aria-label="${esc(label)}">${list.map(([k, text, n]) =>
    `<button type="button" data-set="${name}" data-value="${esc(k)}" aria-pressed="${k === chosen}">${esc(text)}${n == null ? '' : ` <small>${number(n)}</small>`}</button>`).join('')}</div>`;
  const search = (view, placeholder) => `<div class="hist-tools"><form class="auth-seek" data-seek role="search"><input name="q" type="search" maxlength="120" aria-label="Search" placeholder="${esc(placeholder)}" value="${esc(view.q)}">
    <button type="submit">${icon('search')}Search</button></form></div>
    ${view.q ? `<div class="op-row flow-filters"><span>Showing only</span><button type="button" data-set="q" data-value="">${esc(view.q)} ${icon('close')}</button></div>` : ''}`;
  const panelOf = (title, sub, body) => `<section class="panel hist auth-panel fwlog-panel"><div class="hist-head"><div class="hist-title"><h2>${esc(title)}</h2><span>${esc(sub)}</span></div></div>${body}</section>`;
  const total = (d, one, many) => d.capped ? `More than ${number(d.total)} ${many || one+'s'}` : count(d.total, one, many);
  const more = d => d.next == null ? '' : `<p class="auth-more"><button type="button" data-more>Show more</button> <small>${number(d.rows.length)} shown, newest first.</small></p>`;
  const quiet = text => `<p class="net-quiet net-note">${esc(text)}</p>`;
  // An address, with its host name when DHCP or the firewall gave one. A click searches for it.
  const find = (ip, names, port, tab='') => !ip ? '—' : `<button type="button" class="link${names[ip] ? '' : ' mono'}" data-find="${esc(ip)}" ${tab ? `data-in="${tab}"` : ''} title="Show only ${esc(ip)}">${esc(names[ip] || ip)}</button>${names[ip] || port ? `<small class="mono">${names[ip] ? esc(ip) : ''}${port ? (names[ip] ? ' ' : '')+'port '+esc(port) : ''}</small>` : ''}`;
  const severityTone = {critical:'error', high:'error', medium:'partial', low:'muted', info:'muted'};
  const severityName = {critical:'Critical', high:'High', medium:'Medium', low:'Low', info:'Information'};
  const typeName = {ips:'Intrusion', virus:'Malware', webfilter:'Website', app:'Application', dns:'DNS lookup', botnet:'Botnet and command servers', anomaly:'Scans and floods',
    file:'File and data', email:'Email', waf:'Web server protection', ssl:'Encrypted traffic', threat:'Threat', other:'Other',
    'ssl-vpn':'SSL VPN', ipsec:'IPsec', vpn:'VPN', signin:'Sign-in', config:'Configuration', ha:'High availability', routing:'Routing', wireless:'Wireless', system:'System', admin:'Admin', dhcp:'DHCP'};
  const named = t => typeName[t] || t;
  const outcome = {block:['online','Blocked'], allow:['partial','Not blocked'], failed:['error','Failed'], ok:['online','OK']};
  const clock = t => new Date(t * 1000).toLocaleTimeString([], {hour:'numeric', minute:'2-digit', second:'2-digit'});
  const dayOf = t => new Date(t * 1000).toLocaleDateString([], {weekday:'long', month:'long', day:'numeric'});
  function byDay(rows, at, draw) {
    const days = [];
    for (const r of rows) { const name = dayOf(at(r)); if (days.at(-1)?.name !== name) days.push({name, rows:[]}); days.at(-1).rows.push(r) }
    return days.map(d => `<h3 class="auth-day">${esc(d.name)}</h3>${draw(d.rows)}`).join('');
  }

  function overviewTab(s) {
    const names = s.clients_named || {}, places = s.destination_names || {};
    const allowed = s.totals.find(t => t.action === 'allow') || {}, blocked = s.totals.find(t => t.action === 'block') || {};
    const risk = Object.fromEntries((s.security || []).map(r => [r.severity, Number(r.hits)]));
    const serious = (risk.critical || 0) + (risk.high || 0), events = Object.values(risk).reduce((a, b) => a + b, 0);
    const tile = (label, value, sub, tab, set='', tone='') => `<button type="button" class="fwlog-tile" data-open="${tab}" ${set}><small>${label}</small><b class="${tone}">${value}</b><span>${sub}</span></button>`;
    const times = [...new Set(s.timeline.map(t => Number(t.bucket)))], hits = {};
    for (const t of s.timeline) hits[t.bucket+t.action] = Number(t.hits);
    // Long windows hold thousands of ten-minute steps: draw at most 96 bars.
    const first = Math.min(...times), step = Math.max(600, Math.ceil((Math.max(...times) - first + 600) / 96 / 600) * 600), bars = [];
    for (const t of times) {
      const i = Math.floor((t - first) / step);
      bars[i] ||= {at:first + i * step, allow:0, block:0};
      bars[i].allow += hits[t+'allow'] || 0; bars[i].block += hits[t+'block'] || 0;
    }
    const peak = Math.max(1, ...bars.filter(Boolean).map(b => b.allow + b.block));
    const chart = times.length > 1 ? `<div class="fwlog-chart" role="img" aria-label="Connections over time, allowed and blocked">${Array.from(bars, b => b
        ? `<span title="${esc(date(b.at))}: ${number(b.allow)} allowed, ${number(b.block)} blocked"><i class="is-blocked" style="height:${100 * b.block / peak}%"></i><i style="height:${100 * b.allow / peak}%"></i></span>` : '<span></span>').join('')}</div>
      <p class="fwlog-legend"><span>Allowed</span><span class="is-blocked">Blocked</span></p>` : '';
    const top = (title, rows, value, label, sub, empty) => {
      const most = Math.max(1, ...rows.map(r => Number(value(r))));
      return `<div><h3>${title}</h3>${rows.length ? `<ol class="top-list auth-top">${rows.slice(0, 8).map(r => `<li><span class="top-name">${label(r)}</span><small>${sub(r)}</small><b>${number(value(r))}</b><i style="width:${Math.max(1, Math.round(100 * value(r) / most))}%"></i></li>`).join('')}</ol>` : `<p><small>${esc(empty)}</small></p>`}</div>`;
    };
    const link = (ip, text) => `<button type="button" class="link" data-find="${esc(ip)}" data-in="traffic">${esc(text)}</button>`;
    const size = r => r.bytes > 0 ? ' · ' + bytes(r.bytes) : '';
    return `<div class="fwlog-tiles">
        ${tile('Security events', number(events), events ? serious ? `${number(serious)} critical or high` : 'None critical or high' : 'Nothing reported', 'security', '', serious ? 'error' : '')}
        ${tile('Blocked connections', number(blocked.hits), 'Stopped by a firewall rule', 'traffic', 'data-with="block"')}
        ${tile('Allowed connections', number(allowed.hits), `${number(allowed.sources)} active clients`, 'traffic', 'data-with="allow"')}
        ${tile('Data', bytes(allowed.bytes), 'As the firewall logged it', 'traffic')}</div>
      <section class="panel fwlog-panel"><div class="panel-title"><h2>Connections</h2></div>${chart || quiet('No traffic lines in this window. Turn on logging for allowed traffic to see it here.')}
        <div class="top-grid">
          ${top('Top clients', s.clients, r => r.hits, r => link(r.address, names[r.address] || r.address), r => `${count(Number(r.destinations), 'destination')}${size(r)}`, 'Nothing yet.')}
          ${top('Top destinations', s.destinations, r => r.hits, r => link(r.address, places[r.address] || names[r.address] || r.address), r => `${count(Number(r.clients), 'client')}${size(r)}`, 'Nothing yet.')}
          ${top('Top applications', s.applications, r => r.hits, r => `<button type="button" class="link" data-find="${esc(r.name)}" data-in="traffic">${esc(r.name)}</button>`, r => bytes(r.bytes), 'The logs name no applications.')}
        </div></section>
      <section class="panel fwlog-panel"><div class="panel-title"><h2>Rules and blocks</h2></div><div class="top-grid">
          ${top('Busiest rules', s.rules || [], r => r.hits, r => `<button type="button" class="link" data-find="${esc(r.name)}" data-in="traffic">${esc(r.name)}</button>`, r => `${number(r.blocked)} blocked${size(r)}`, 'The logs name no rules yet.')}
          ${top('Most blocked', s.blocked, r => r.hits, r => link(r.src, names[r.src] || r.src), r => `to ${esc(names[r.dst] || r.dst)}${r.port ? ' port '+esc(r.port) : ''} · ${esc(r.proto)}`, 'Nothing blocked in this window.')}
          ${top('Top ports', s.ports, r => r.hits, r => `${esc(r.proto.toUpperCase())}${r.port ? ' '+esc(r.port) : ''}`, r => bytes(r.bytes), 'Nothing yet.')}
        </div></section>`;
  }

  function trafficTab(d, view) {
    const many = new Set(d.rows.map(r => r.site)).size > 1;
    const row = r => `<tr><td><time title="Ten minutes from ${esc(date(r.bucket))}">${esc(new Date(r.bucket * 1000).toLocaleTimeString([], {hour:'numeric', minute:'2-digit'}))}</time>${many ? `<small>${esc(r.site)}</small>` : ''}</td>
      <td>${r.action === 'block' ? badge('error', 'Blocked') : badge('online', 'Allowed')}</td><td>${find(r.src, d.names)}</td><td>${find(r.dst, d.names, r.dport)}</td>
      <td>${esc(r.app || '—')}<small>${esc(r.proto.toUpperCase())}</small></td><td>${esc(r.rule || '—')}</td><td>${number(r.hits)}</td><td>${bytes(r.bytes)}</td></tr>`;
    const head = ['From','Result','Source','Destination','Application','Rule','Connections','Data'];
    return panelOf('Traffic log', total(d, 'entry', 'entries'), `${search(view, 'IP address, host name, port, application or rule')}
      ${pills([['','All'],['allow','Allowed'],['block','Blocked']], view.action, 'action', 'Which connections')}
      ${d.rows.length ? byDay(d.rows, r => r.bucket, rows => `<div class="table-scroll"><table class="hist-table auth-table"><thead><tr>${head.map(h => `<th>${h}</th>`).join('')}</tr></thead><tbody>${rows.map(row).join('')}</tbody></table></div>`)
        : quiet(view.q || view.action ? 'No connection in this window fits.' : 'No traffic lines in this window. Turn on logging for allowed traffic on the firewall to see it here.')}
      ${more(d)}<p class="net-note">Connections between the same two addresses on the same port are added up per ten minutes. Rule and application are the last ones the firewall named.</p>`);
  }

  const about = {
    security:{title:'Security events', hint:'Threat, website, IP address, host name or rule', kinds:'Which kind',
      empty:'No security events in this window. They come from the firewall\'s security profiles.', note:'Websites, applications and lookups that the firewall let through are listed only when it calls them dangerous. The others are under Traffic log and DNS.'},
    vpn:{title:'VPN', hint:'User, IP address, tunnel or message', kinds:'Which VPN',
      empty:'No VPN messages in this window.', note:'Who is connected now is on Network › Client VPN, and the state of each tunnel on Network › VPN tunnels.'},
    admin:{title:'Admin and system', hint:'User, IP address, setting or message', kinds:'Which kind',
      empty:'No sign-ins, configuration changes or system messages in this window.', note:'For a configuration change the log names what was changed. New values are left out because they can hold passwords.'},
  };
  function eventLine(r, d, group) {
    const [tone, word] = outcome[r.action] || [];
    const place = [r.src && `from ${d.names[r.src] || r.src}`, r.dst && `to ${d.names[r.dst] || r.dst}`].filter(Boolean).join(' ');
    const sub = [named(r.type), place, r.account && `user ${r.account}`, group === 'security' && r.rule].filter(Boolean).join(' · ');
    const facts = [['When', esc(date(r.stamp))], ['Severity', esc(severityName[r.severity] || r.severity)], word && ['Result', esc(word)], r.src && ['Source', find(r.src, d.names)],
      r.dst && ['Destination', find(r.dst, d.names, r.dport)], r.account && ['User', esc(r.account)], r.rule && [group === 'vpn' ? 'Tunnel' : 'Rule', esc(r.rule)],
      r.hits > 1 && ['Seen', `${number(r.hits)} times`], ['Message', esc(r.message)], ['Site', esc(r.site)]].filter(Boolean);
    return `<li><details class="auth-line" data-keep="${esc(r.id)}"><summary><time title="${esc(date(r.stamp))}">${esc(clock(r.stamp))}</time>
      ${badge(severityTone[r.severity] || 'stale', severityName[r.severity] || r.severity)}
      <span><b>${esc(r.name || r.message)}${r.hits > 1 ? `, ${number(r.hits)} times` : ''}</b>${word ? ` ${badge(tone, word)}` : ''}<small>${esc(sub)}</small></span>${icon('down')}</summary>
      <div><dl>${facts.map(([k, v]) => `<dt>${k}</dt><dd>${v}</dd>`).join('')}</dl>
      ${r.src ? `<p class="op-row"><button type="button" data-find="${esc(r.src)}">Only this address</button><button type="button" data-find="${esc(r.src)}" data-in="traffic">Its traffic</button></p>` : ''}</div></details></li>`;
  }
  function eventsTab(d, view, group, firewalls) {
    const a = about[group], sum = list => list.reduce((n, r) => n + Number(r.hits), 0);
    const levels = ['critical','high','medium','low','info'].map(k => d.severities.find(r => r.name === k)).filter(Boolean);
    const list = (title, rows, label) => { const most = Math.max(1, ...rows.map(r => r.hits)); return `<div><h3>${title}</h3><ol class="top-list auth-top">${rows.map(r => `<li><span class="top-name"><button type="button" class="link" data-find="${esc(r.name)}">${esc(label(r))}</button></span><small>${Number(r.blocked) >= Number(r.hits) ? 'All blocked' : Number(r.blocked) ? `${number(r.blocked)} blocked` : 'Not blocked'}</small><b>${number(r.hits)}</b><i style="width:${Math.max(1, Math.round(100 * r.hits / most))}%"></i></li>`).join('')}</ol></div>` };
    return panelOf(a.title, total(d, 'entry', 'entries'), `${search(view, a.hint)}
      ${pills([['', 'All', sum(d.types)], ...d.types.map(r => [r.name, named(r.name), r.hits])], view.type, 'type', a.kinds)}
      <div class="fwlog-filters">${levels.length > 1 || view.severity ? pills([['', 'Any severity'], ...levels.map(r => [r.name, severityName[r.name], r.hits])], view.severity, 'severity', 'Which severity') : ''}
      ${group === 'security' ? pills([['', 'Any result'], ['block', 'Blocked'], ['allow', 'Not blocked']], view.action, 'action', 'Which result') : group === 'admin' ? pills([['', 'Any result'], ['failed', 'Failed']], view.action, 'action', 'Which result') : ''}</div>
      ${group === 'security' && d.top?.length ? `<div class="top-grid fwlog-top">${list('Most seen', d.top.slice(0, 5), r => r.name)}${d.sources?.length ? list('Where from', d.sources.slice(0, 5), r => d.names[r.name] || r.name) : ''}</div>` : ''}
      ${d.rows.length ? byDay(d.rows, r => r.stamp, rows => `<ol class="auth-log-list">${rows.map(r => eventLine(r, d, group)).join('')}</ol>`)
        : group === 'security' && !sum(d.types) ? whyQuiet(firewalls)
        : quiet(view.q || view.type || view.severity || view.action ? 'No event in this window fits.' : a.empty)}
      ${more(d)}${a.note ? `<p class="net-note">${esc(a.note)}</p>` : ''}`);
  }

  function dnsTab(s) {
    const names = s.clients_named || {};
    return `<h2>Most looked-up names</h2>${table(['Name','Lookups','Clients',''],
        s.domains.map(d => `<tr><td><code>${esc(d.name)}</code></td><td>${number(d.hits)}</td><td>${number(d.clients)}</td><td>${d.blocked ? '<span class="badge partial">Blocked</span>' : ''}</td></tr>`),
        'No DNS lines in this window. Send the firewall\'s DNS resolver logs (Unbound, dnsmasq) to see names here. On a FortiGate, use a DNS filter profile that logs all queries.')}
      ${quiet('A FortiGate logs every lookup only when its DNS filter profile has “Log all DNS queries and responses” on. Clients that ask a DNS server inside your network do not pass the firewall: add a DHCP/DNS agent on that server.')}
      <h2>Blocked names</h2>${table(['Name','Lookups','Clients'],
        s.blocked_domains.map(d => `<tr><td><code>${esc(d.name)}</code></td><td>${number(d.hits)}</td><td>${number(d.clients)}</td></tr>`), 'Nothing blocked in this window.')}
      <h2>Busiest DNS clients</h2>${table(['Client','Lookups','Names'],
        s.dns_clients.map(c => `<tr><td>${names[c.address] ? esc(names[c.address]) + ' ' : ''}<small>${esc(c.address)}</small></td><td>${number(c.hits)}</td><td>${number(c.names)}</td></tr>`), 'Nothing yet.')}`;
  }

  function dhcpTab(s) {
    return `<p>Leases seen in DHCP log lines. They also name clients on the other tabs.</p>${table(['Host name','IP address','MAC address','Site','First seen','Last seen','State'],
      s.leases.map(l => `<tr><td>${esc(l.hostname || '—')}</td><td>${esc(l.ip || '—')}</td><td><code>${esc(l.mac)}</code></td><td>${esc(l.site)}</td>
        <td>${esc(date(l.first_seen))}</td><td>${esc(date(l.last_seen))}</td><td>${esc(l.state || '')}</td></tr>`),
      'No DHCP lines yet. Send the firewall\'s DHCP server logs to see leases here.')}`;
  }

  const tabs = {overview:'Overview', traffic:'Traffic log', security:'Security events', vpn:'VPN', admin:'Admin and system', dns:'DNS', dhcp:'DHCP'};
  const isLog = tab => ['traffic','security','vpn','admin'].includes(tab);
  const fresh = () => ({q:'', action:'', type:'', severity:''});
  const views = {traffic:fresh(), security:fresh(), vpn:fresh(), admin:fresh()};
  let forced = false, held = null; // held: rows added with Show more, kept until a filter changes
  const logPath = (tab, extra={}) => {
    const filled = Object.entries({hours:state.hours, firewall:state.firewall, ...views[tab], ...extra}).filter(([, v]) => v !== '' && v != null);
    return (tab === 'traffic' ? 'firewalls/traffic?' : `firewalls/events/${tab}?`) + query(Object.fromEntries(filled));
  };
  const redraw = () => { forced = true; held = null; return showOperation() };

  async function page(root, current) {
    if (preview()) { root.innerHTML = demoOnly('Firewall logs','Firewall logs need Stratum Core, and a Stratum Relay that receives the firewall\'s syslog or a Meraki API key.'); return }
    const active = document.activeElement, typing = root.contains(active) && active.matches('input,select');
    const mine = root.querySelector('.fwlog');
    // The page refreshes itself: leave it alone while someone types or reads older rows.
    const scope = [tenant, $('site').value, state.firewall].join('|');
    if (held && held.scope !== scope) held = null;
    if (mine && !forced && (typing || held)) return;
    const tab = state.tab, asked = isLog(tab) ? logPath(tab) : '';
    const [list, data, ports] = await Promise.all([
      api('firewalls?' + query({})),
      // Monitor-only accounts may not see clients: say so on the tab, and keep the others.
      asked ? api(asked).catch(error => ({error:error.message})) : api('firewalls/summary?' + query({hours:state.hours, firewall:state.firewall})),
      admin ? intakePorts.load($('site').value).catch(() => null) : null,
    ]);
    if (!current() || tab !== state.tab) return;
    if (state.firewall && !list.firewalls.some(f => f.id === state.firewall)) { state.firewall = ''; return redraw() }
    draw(root, {list, data, ports, tab, scope});
  }

  function draw(root, shown) {
    const {list, data, ports, tab} = shown;
    const key = JSON.stringify([list, data, ports, state, views[tab]], (k, v) => k === 'until' ? undefined : v);
    if (root.key === key && root.querySelector('.fwlog,.fwlog-none') && !forced) return;
    const typed = root.contains(document.activeElement) && document.activeElement.name === 'q';
    const open = new Set([...root.querySelectorAll('details[data-keep][open]')].map(e => e.dataset.keep));
    const folded = root.querySelector('#fwlog-firewalls')?.open;
    root.key = key; forced = false;
    const maxHours = 24 * (list.days || 7);
    const windows = [['1','Last hour'],['6','6 hours'],['24','24 hours'],['168','7 days'],['720','30 days'],['2160','90 days'],['8760','1 year']].filter(([h]) => Number(h) <= maxHours);
    const body = data.error ? `<p class="error" role="alert">${esc(data.error)}</p>` : tab === 'traffic' ? trafficTab(data, views.traffic)
      : isLog(tab) ? eventsTab(data, views[tab], tab, list) : {overview:overviewTab, dns:dnsTab, dhcp:dhcpTab}[tab](data);
    const sites = locations.map(s => s.name).filter(n => !$('site').value || n === $('site').value);
    const add = () => addFirewall.open({site:sites.length === 1 ? sites[0] : ''}, () => addForm(sites, list.vendors));
    // First run: one explanation and one button, not empty tabs.
    if (!list.firewalls.length) {
      root.innerHTML = `<section class="panel fwlog-none">${empty('shield', 'No firewall yet',
        `Add a firewall and point its syslog at the Stratum Relay of its site. Stratum then shows its traffic, security events, VPN, sign-ins and changes, DNS lookups and DHCP leases, kept for ${list.days} days.`,
        admin && sites.length ? '<button id="firewall-add" class="primary">Add firewall</button>' : '')}</section>`;
      const first = root.querySelector('#firewall-add');
      if (first) first.onclick = () => add();
      return;
    }
    const receiving = list.firewalls.filter(f => recent(f.last_seen) || recent(f.cloud_read)).length, all = list.firewalls.length;
    const well = receiving === all;
    root.innerHTML = `<div class="fwlog auth"><details id="fwlog-firewalls" ${(folded ?? !well) ? 'open' : ''}><summary><b>Firewalls</b> ${badge(well ? 'online' : 'partial', `${receiving} of ${all} receiving`)}</summary>
        ${firewallsBlock(list, ports)}${admin && sites.length ? '<button id="firewall-add" class="primary">Add firewall</button>' : ''}
        <p><small>Kept for ${list.days} days. Settings › History changes that.</small></p></details>
      <div class="fwlog-bar"><div class="segmented" role="group" aria-label="Which log">${Object.entries(tabs).map(([k, v]) => `<button type="button" data-open="${k}" aria-pressed="${tab === k}">${v}</button>`).join('')}</div>
        <span>${all > 1 ? `<label>Firewall <select id="firewall-pick">${options([['','All firewalls'], ...list.firewalls.map(f => [f.id, f.name])], state.firewall)}</select></label>` : ''}
        <label>Time <select id="firewall-hours">${options(windows, state.hours)}</select></label></span></div>
      ${body}</div>`;
    for (const e of root.querySelectorAll('details[data-keep]')) e.open = open.has(e.dataset.keep);
    if (typed) root.querySelector('[name=q]')?.focus();
    const on = (selector, act) => { for (const b of root.querySelectorAll(selector)) b.onclick = () => act(b) };
    root.querySelector('#firewall-hours').onchange = e => { state.hours = e.target.value; redraw() };
    const pick = root.querySelector('#firewall-pick');
    if (pick) pick.onchange = e => { state.firewall = e.target.value; redraw() };
    on('[data-open]', b => {
      state.tab = b.dataset.open;
      // A tile opens its log with that filter; the tab itself keeps the last one.
      if (b.matches('.fwlog-tile')) views[state.tab] = {...fresh(), action:b.dataset.with || ''};
      redraw();
    });
    on('[data-set]', b => { views[tab][b.dataset.set] = b.dataset.value; redraw() });
    on('[data-find]', b => { state.tab = b.dataset.in || tab; views[state.tab] = {...fresh(), q:b.dataset.find}; redraw() });
    on('[data-more]', async b => {
      b.disabled = true;
      try {
        const next = await api(logPath(tab, {offset:data.next, until:data.until}));
        if (!b.isConnected) return;
        const grown = {...data, rows:[...data.rows, ...next.rows], names:{...data.names, ...next.names}, next:next.next};
        held = {scope:shown.scope};
        draw(root, {...shown, data:grown});
      } catch (error) { b.disabled = false; b.nextElementSibling.textContent = error.message }
    });
    const seek = root.querySelector('[data-seek]');
    if (seek) seek.onsubmit = e => { e.preventDefault(); views[tab].q = seek.elements.q.value.trim(); redraw() };
    const another = root.querySelector('#firewall-add');
    if (another) another.onclick = () => add();
    on('[data-logs-for]', b => setupPanel(list.firewalls.find(f => f.id === b.dataset.logsFor)));
    on('[data-remove]', async b => {
      b.disabled = true;
      try { await api(`firewalls/${encodeURIComponent(b.dataset.remove)}/remove`, {}); redraw() }
      finally { b.disabled = false }
    });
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
  const same = (f, d) => f.device ? f.device === d.id : f.site === d.site && (f.address === d.address || f.name === d.name);
  async function strip(box) {
    const key = tenant+'|'+$('site').value;
    if (key !== stripKey || Date.now()-stripAt > 30000) {
      stripKey = key; stripAt = Date.now();
      try { stripData = (await api('firewalls?' + query({}))).firewalls } catch { stripData = [] }
      if (key !== stripKey || box.dataset.page !== 'devices') return;
    }
    const polled = devices.filter(d => isGateway(d) && !isMxSnmp(d) && (!$('site').value || d.site === $('site').value));
    const logs = stripData || [];
    const cards = polled.map(d => ({d, log:logs.find(f => same(f, d))}))
      .concat(logs.filter(f => !polled.some(d => same(f, d))).map(log => ({log})));
    if (!cards.length) { box.hidden = true; return }
    box.hidden = false;
    box.innerHTML = `<div class="fw-strip">${cards.map(({d, log}) => {
      const up = d && ['online','partial'].includes(status(d)), sending = recent(log?.last_seen);
      const tone = d ? (up ? 'online' : !inUse(d) ? 'pending' : status(d) === 'pending' ? 'stale' : sending ? 'partial' : 'error') : sending ? 'online' : 'error';
      const word = d ? (up ? 'Online' : !inUse(d) ? labels.ignored : status(d) === 'pending' ? 'First poll pending' : sending ? 'SNMP failing, logs arriving' : 'Not answering')
        : sending ? 'Receiving logs' : log.last_seen ? 'No logs since '+date(log.last_seen) : 'No logs yet';
      const h = d?.latest?.health || {};
      const facts = d && up ? [h.cpu != null && 'CPU '+h.cpu+'%', h.memory != null && 'Memory '+h.memory+'%', h.sessions != null && number(h.sessions)+' sessions',
        h.tunnels != null && h.tunnels+h.tunnels_down > 0 && `${number(h.tunnels)} of ${number(h.tunnels+h.tunnels_down)} VPN tunnels up`].filter(Boolean).join(' · ')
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
    const mx = d.platform === 'meraki-mx';
    const logs = mx ? merakiLogs(d, log) : log ? `<p class="report-note">${recent(log.last_seen) ? 'Receiving its logs' : log.last_seen ? 'Last log '+date(log.last_seen) : 'No logs received yet'} · ${number(log.messages)} lines.
      <button class="link" data-firewall-logs="${esc(log.id)}">Open firewall logs</button></p>` : '';
    return (stats ? `<div class="fw-stats">${stats}</div>` : '') + restApi(d) + watchguardSetup.link(d) + tunnels + users + logs;
  }
  // An MX: security events come from its dashboard, connections only from its syslog.
  function merakiLogs(d, log) {
    const read = d.latest?.meraki_member?.security_read;
    const events = read === 'unavailable' ? 'The Meraki dashboard gives no security events for this MX. They need the Advanced Security license.' :
      read === 'ok' ? 'Security events are read from the Meraki dashboard.' : '';
    const sending = recent(log?.last_seen) ? ' Syslog arrives.' : log?.last_seen ? ' Last syslog line '+date(log.last_seen)+'.' : ' No syslog yet.';
    const twin = mxSnmp(d), up = twin && ['online','partial'].includes(status(twin));
    const snmp = !twin ? 'SNMP is not set up.' : up ? 'SNMP is read from the site.' : twin.latest?.reason ? 'SNMP: '+twin.latest.reason : 'Waiting for the first SNMP answer.';
    return `<p class="report-note">${esc(events+sending)} ${log ? `<button class="link" data-firewall-logs="${esc(log.id)}">Open firewall logs</button>` : ''}
      </p><p class="report-note">${esc(snmp)} ${twin ? `<button class="link" data-device="${esc(twin.id)}">Interfaces and traffic</button>` : ''}
      ${admin && d.parent && !currentUser.scope && !(twin && recent(log?.last_seen)) ? `<button class="link" data-mk-reporting="${esc(d.parent)}">Set up syslog and SNMP</button>` : ''}
      ${admin && d.parent && !currentUser.scope ? `<button class="link" data-mk-access="${esc(d.parent)}">Access</button>` : ''}</p>`;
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
    return snmpSilent(d) + managed(d) + routingApi(d);
  }
  // Read over the REST API because SNMP gave no answer: SNMP is a problem of its own.
  const restOnly = d => d.latest?.status === 'partial' && !!d.latest.api_read && /^Read over the REST API only/.test(d.latest.reason || '');
  function snmpSilent(d) {
    if (!restOnly(d)) return '';
    return `<p class="alert" role="status">${esc(d.latest.reason)}. VPN tunnels and high availability need SNMP.</p>${polledFrom(d.latest)}`;
  }
  // Trust the certificate of a firewall's HTTPS API: untold names what waits for it.
  function trustApi(d, a, name, untold) {
    const pin = a.fingerprint.match(/../g).join(':').toUpperCase();
    return `<div class="trust-certificate"><p>${a.state === 'changed' ? `The ${name}'s HTTPS certificate changed since it was trusted.` : `The ${name}'s HTTPS certificate is not trusted yet, so the API key was not sent.`} ${untold}</p>
        <p>SHA-256 fingerprint</p><code class="fingerprint">${esc(pin)}</code>
        <p>To compare, open https://${esc(d.address)} in a browser on the same network and view the certificate's SHA-256 fingerprint.</p>
        ${typeof admin !== 'undefined' && admin ? `<button type="button" class="primary" data-api-trust="${esc(a.fingerprint)}" data-api-device="${esc(d.id)}">Trust this certificate and poll again</button>` : '<p>An administrator can trust it.</p>'}</div>`;
  }
  // The API is only read after SNMP answers, so a failed poll says nothing about a stored key.
  function apiUnread(d, key) {
    return typeof admin !== 'undefined' && admin ? `<p class="report-note">The ${key} is used only after SNMP answers, so this poll did not try it. One saved under Edit is kept.</p>` : '';
  }
  // Palo Alto: how reading the GlobalProtect users with the optional API key went.
  function panosApi(d) {
    const a = d.latest?.api_read;
    if (!a && d.latest?.status === 'error') return apiUnread(d, 'PAN-OS API key');
    if (!a) return typeof admin !== 'undefined' && admin ? '<p class="report-note">Add a PAN-OS API key under Edit to see who is connected to GlobalProtect. SNMP only gives the number of users.</p>' : '';
    if ((a.state === 'untrusted' || a.state === 'changed') && a.fingerprint) return trustApi(d, a, 'firewall', 'The names of GlobalProtect users are not read until you trust it.');
    const why = {ok:'GlobalProtect users are read with the PAN-OS API key.',
      denied:'The firewall refused the API key. Check the key and that its admin role allows Operational Requests in the XML API.',
      unreachable:'The Stratum Relay could not reach the HTTPS management interface. Check its permitted addresses and the API port.',
      unavailable:'The firewall answered without a list of GlobalProtect users. Check that its admin role allows Operational Requests in the XML API.',
      untrusted:'The firewall\'s HTTPS certificate could not be read.',changed:'The firewall\'s HTTPS certificate could not be read.'}[a.state];
    return why ? `<p class="report-note"><b>API:</b> ${esc(why)}</p>` : '';
  }
  function routingApi(d) {
    const a = d.latest?.api_read;
    if (!a && d.latest?.status === 'error') return typeof admin !== 'undefined' && admin ? '<p class="report-note">With a REST API token under Edit, Stratum reads this FortiGate, its FortiSwitches and its FortiAPs even while SNMP does not answer. One already saved is kept, and is used once the Stratum Relay has updated itself.</p>' : '';
    if (!a) return typeof admin !== 'undefined' && admin ? `<p class="report-note">Add a REST API token under Edit to bring in the FortiSwitches and FortiAPs this FortiGate manages, and its full routing table and neighbors. Without it, routing is read over SNMP, which on FortiOS leaves out OSPF and often BGP neighbors.</p>` : '';
    if (a.state === 'ok') return `<p class="report-note">Routing is read over the FortiOS REST API.</p>`;
    if ((a.state === 'untrusted' || a.state === 'changed') && a.fingerprint) return trustApi(d, a, 'FortiGate', d.latest.status === 'error' ? 'SNMP does not answer either, so nothing is read until you trust it.' : 'Routing is read over SNMP until you trust it.');
    const why = {denied:'The FortiGate refused the REST API token (check the token, its trusted hosts and that its profile can read Network, Router).',
      unreachable:'The FortiGate\'s HTTPS API could not be reached from the Stratum Relay (check HTTPS administrative access on that interface and the API port).',
      unavailable:'The FortiGate answered, but returned no routing monitors for this token.',
      untrusted:'The FortiGate\'s HTTPS certificate could not be read.',changed:'The FortiGate\'s HTTPS certificate could not be read.'}[a.state];
    const instead = d.latest.status === 'error' || restOnly(d) ? '' : ' Routing falls back to SNMP.';
    return why ? `<p class="report-note"><b>REST API:</b> ${why}${instead}</p>` : '';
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
  const focus = () => { state.tab = 'overview'; state.firewall = ''; forced = true; held = null };
  return {page, top, strip, health, logSetup, focus};
})();
operationsPages.firewall = firewallView.page;
