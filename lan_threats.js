'use strict';

// Security › DHCP and ARP (lan_threats.py): DHCP servers nobody approved, devices that
// answer for a gateway or another client, and switches nobody knows (lan_switches.py).
// Stratum puts it together from what a site connector hears on its own port (lan_box.py),
// switch logs, ARP tables, DHCP requests and traffic records. Nothing changes a device.
const lanThreatsView = (() => {
  const {esc, panel, action} = opUI;
  const state = {all:false, ignored:false, vlans:false, note:''};
  const plural = (n, one, many = one + 's') => `${formatCount(n)} ${n === 1 ? one : many}`;
  const mono = value => `<span class="mono">${esc(value)}</span>`;
  const seen = at => at ? `<span title="${esc(date(at))}">${ago(at)} ago</span>` : 'Never';
  const again = () => { $('operations-view').lanKey = null; return showOperation() };
  const roles = {gateway:'gateway', device:'managed device', dhcp:'DHCP server', dns:'DNS server'};

  // ------------------------------------------------------------ pieces

  const spot = p => p ? `${p.name}${p.port ? ` ${p.port}` : ''}${p.vlan ? `, VLAN ${p.vlan}` : ''}` : '';
  function place(p) {
    if (!p) return '<span class="muted">Not found on a switch</span>';
    const crowd = p.others > 3 ? `<small class="port-sub">${plural(p.others, 'other device')} on this port, so it is probably behind an uplink</small>` : '';
    return `<button type="button" class="link" data-open="${esc(p.device)}" data-port="${esc(p.port || '')}">${esc(spot(p))}</button>${crowd}`;
  }
  function card({soft, title, lead, site, body, check, buttons}) {
    return `<article class="ip-conflict ${soft ? 'soft' : ''}"><div>${icon('warning')}<span>${lead ? `<b class="mono">${esc(lead)}</b> ` : ''}<strong>${esc(title)}</strong>${site && !$('site').value ? ` <small>${esc(site)}</small>` : ''}
      <p>${body}</p><p><b>What to do:</b> ${esc(check)}</p></span></div><span class="lan-actions">${buttons}</span></article>`;
  }
  const hold = x => quarantineView.can(x) ? `<button type="button" data-hold="${esc(x.mac)}" data-hold-site="${esc(x.site)}">Quarantine</button>` : '';
  const open = p => p?.port ? `<button type="button" data-open="${esc(p.device)}" data-port="${esc(p.port)}">Open port</button>` : '';

  function serverCard(s) {
    const only = s.blocked && !s.heard.length;
    const body = [
      only ? `${esc(s.blocked.by || 'A switch')} stopped DHCP answers from this device ${s.blocked.times === 1 ? 'once' : `${formatCount(s.blocked.times)} times`} in the last 24 hours, so clients behind that switch are protected.`
        : s.clients ? `${plural(s.clients, 'client')} took an address from this server in the last 24 hours. It can send them to a false gateway or DNS server.`
        : 'This device sends DHCP answers. It can send clients to a false gateway or DNS server.',
      !only && s.blocked ? `${esc(s.blocked.by || 'A switch')} also blocked some of its answers.` : '',
      s.offers ? `The Stratum Sensor ${esc(s.offers.via || '')} heard it${s.offers.vlan ? ` in VLAN ${s.offers.vlan}` : ''}${s.offers.router ? `. It names ${mono(s.offers.router)} as the gateway` : ''}${s.offers.dns?.length ? `${s.offers.router ? ' and' : '. It names'} ${s.offers.dns.map(mono).join(', ')} for DNS` : ''}.` : '',
      s.place ? `It is on ${esc(spot(s.place))}.` : 'Stratum has not found its switch port yet.',
      s.mac ? `MAC address ${mono(s.mac)}.` : '',
    ].filter(Boolean).join(' ');
    return card({title:'Unknown DHCP server', lead:s.ip || '', site:s.site, soft:only, body,
      check:'If this is your own server, trust it. If not, unplug it or shut the port. It is often a home router somebody plugged in.',
      buttons:open(s.place) + hold(s) + (admin ? `<button type="button" data-trust="${esc(s.id)}">Trust</button>` : '')});
  }
  function threatCard(x) {
    const at = x.place ? ` It is on ${esc(spot(x.place))}.` : '';
    let title, body, check, lead = '';
    if (x.kind === 'claim') {
      lead = x.ip;
      title = `Another device answers for ${x.role === 'gateway' ? 'the gateway' : `${{dhcp:'DHCP server ', dns:'DNS server '}[x.role] || ''}${x.label}`}`;
      body = `${mono(x.mac)} claims this address. ${x.expected ? `It belongs to ${mono(x.expected)}${x.both ? ', which still answers too' : ''}.` : 'Two devices answer for it, and Stratum has not learned which one is right.'}${at}`
        + (x.own?.length ? ` The same device also uses ${x.own.map(mono).join(', ')}.` : '')
        + (x.blocked ? ` ${esc(x.logged_by || 'A switch')} dropped its packets.` : x.logged_by ? ` ${esc(x.logged_by)} logged a duplicate address${x.times > 1 ? ` ${formatCount(x.times)} times` : ''}.` : '');
      check = `If you replaced this ${roles[x.role] || 'device'}, choose “It was replaced”. If not, unplug the device: it may be reading other people's traffic.`;
    } else if (x.kind === 'shared') {
      title = 'One device answers for other clients';
      body = `${mono(x.mac)} answers for ${plural(x.count, 'address', 'addresses')} of other clients: ${x.taken.slice(0, 5).map(([ip]) => mono(ip)).join(', ')}${x.count > 5 ? ' and more' : ''}.${at}`;
      check = 'Find the device. A Wi-Fi extender or a bridge does this too, and then you can ignore it. On a PC it points to an attack tool.';
    } else {
      const many = x.severity !== 'low';
      title = many ? 'Forged ARP packets blocked' : 'ARP packets blocked';
      body = `${esc(x.logged_by || 'A switch')} dropped ${plural(x.times, 'ARP packet')} from ${mono(x.mac)}, which claimed ${x.count === 1 ? mono(x.addresses[0]) : `${formatCount(x.count)} addresses`}.${at}`;
      check = many ? 'Find the device. Claiming several addresses is what an attack tool does.' : 'This is usually a client with a typed-in address. Give it a DHCP reservation, or allow it on the switch.';
    }
    const buttons = open(x.place) + (x.ignored ? '' : hold(x)) + (!admin ? '' : (x.kind === 'claim' && !x.ignored ? `<button type="button" data-arp="${esc(x.id)}" data-do="accept">It was replaced</button>` : '')
      + `<button type="button" data-arp="${esc(x.id)}" data-do="${x.ignored ? 'watch' : 'ignore'}">${x.ignored ? 'Watch again' : 'Ignore'}</button>`);
    return card({title, lead, site:x.site, soft:x.severity !== 'high', body, check, buttons});
  }

  // ------------------------------------------------------------ switches

  const switchName = s => s.name || s.ip || s.mac || (s.how === 'crowd' ? 'No name' : 'Without a name');
  const switchPlace = s => s.place ? place(s.place) : `<span>Heard by ${esc(s.box || 'a Stratum Sensor')}</span>${s.port ? `<small class="port-sub">Its end of the cable: ${esc(s.port)}</small>` : s.leads ? '<small class="port-sub">It leads the spanning tree</small>' : ''}`;
  function switchCard(s) {
    const crowd = s.how === 'crowd';
    const body = crowd ? `${plural(s.clients, 'client')} ${s.clients === 1 ? 'is' : 'are'} connected at once to ${esc(spot(s.place) || 'one port')}, a port for one device. A small switch or hub is probably plugged in there.`
      : [s.place ? `It is connected to ${esc(spot(s.place))}.` : s.leads ? `It leads the spanning tree that the Stratum Sensor ${esc(s.box)} hears, so traffic between your switches can pass through it.` : `The Stratum Sensor ${esc(s.box)} is plugged into it${s.port ? ` (${esc(s.port)})` : ''}.`,
        s.model ? `It calls itself ${esc(s.model.slice(0, 80))}.` : '', s.mac && s.name ? `MAC address ${mono(s.mac)}.` : '', 'It is not in Stratum.'].filter(Boolean).join(' ');
    return card({title:crowd ? 'Possible unknown switch' : 'Unknown switch', lead:crowd ? '' : switchName(s), site:s.site, soft:crowd, body,
      check:'If it is yours, add it on Devices or mark it as known. If not, unplug it or shut the port.',
      buttons:open(s.place) + (admin ? `<button type="button" data-known="${esc(s.id)}">Mark as known</button>` : '')});
  }

  // ------------------------------------------------------------ what is watched

  const SILENT = {
    windows:'cannot listen, because Windows does not allow it. A Stratum Sensor on Linux can',
    system:'cannot listen on this system. A Stratum Sensor on Linux can',
    permission:'may not listen. Turn on packet capture for this Stratum Sensor (Configuration › Stratum Sensors)',
    old:'has a packet capture service from before this feature. Install the Stratum Sensor again to renew it',
    interface:'has no network card that is connected to the site’s network',
    running:'is already listened to by another Stratum Sensor on the same computer',
    silent:'has not reported for 15 minutes',
    starting:'is starting to listen',
    off:'is not listening yet',
  };
  function boxes(data) {
    if (!data.boxes.length) return '';
    const lines = data.boxes.map(b => {
      const on = b.code === 'listening';
      const text = on ? `listens on ${b.cards.join(', ')}${b.neighbor ? `, connected to ${b.neighbor.name}${b.neighbor.port ? ` ${b.neighbor.port}` : ''}` : ''}` : b.code === null ? 'has not said whether it can listen. It may still run an older version' : SILENT[b.code] || 'could not listen. Stratum tries again every minute';
      return `<li class="${on ? 'on' : ''}"><i aria-hidden="true">${on ? '✓' : '–'}</i><span><b>${esc(b.name)}</b><small>${$('site').value ? '' : `${esc(b.site)}: `}${esc(text)}.</small></span></li>`;
    });
    const sees = {box:['online', 'Yes', 'The Stratum Sensor hears it itself'], tables:['stale', 'Partly', 'ARP tables only: a second DHCP server can go unseen'], no:['error', 'No', 'Nothing reports from here']};
    const every = !$('site').value, blind = data.vlans.filter(v => v.sees !== 'box');
    const list = state.vlans ? data.vlans : data.vlans.slice(0, 12);
    const rows = list.map(v => [v.vlan ? `VLAN ${v.vlan}` : 'No VLAN number', ...(every ? [esc(v.site)] : []), `${esc(v.name || '')}${v.prefix ? `<small class="port-sub mono">${esc(v.prefix)}</small>` : ''}` || '–',
      `<span class="badge ${sees[v.sees][0]}">${sees[v.sees][1]}</span>`, esc(sees[v.sees][2])]);
    const site = $('site').value, quiet = data.quiet.includes(site);
    return `<section class="panel"><div class="panel-title"><h2>What the Stratum Sensor hears itself</h2>${admin && site ? `<button type="button" data-ask="${quiet ? 1 : 0}">${quiet ? 'Let it ask' : 'Only listen'}</button>` : ''}</div>
      <p class="wclient-meta">A Stratum Sensor on Linux hears DHCP servers, false gateways and switches on its own network port, without syslog from a switch. ${quiet ? 'At this site it only listens.' : 'Every 10 minutes it asks which DHCP servers are there, and every minute who has the protected addresses. It never accepts an address.'}</p>
      <ul class="lan-sources">${lines.join('')}</ul>
      ${data.vlans.length ? `${blind.length ? `<p class="wclient-meta">${icon('warning')} The Stratum Sensor does not hear ${plural(blind.length, 'VLAN')}. To add ${blind.length === 1 ? 'it' : 'them'}, tag ${blind.length === 1 ? 'that VLAN' : 'those VLANs'} on the switch port of the Stratum Sensor. The Stratum Sensor needs no address there.</p>` : '<p class="wclient-meta">The Stratum Sensor hears every VLAN Stratum knows here.</p>'}
        <div class="ip-table">${table(['VLAN', ...(every ? ['Site'] : []), 'Network', 'Heard', 'What that means'], rows)}</div>
        ${data.vlans.length > list.length ? `<p class="wclient-meta"><button type="button" class="link" data-vlans>Show all ${formatCount(data.vlans.length)}</button></p>` : ''}` : ''}</section>`;
  }

  function coverage(c) {
    const traffic = c.firewalls + c.flows;
    const rows = [
      ['Stratum Sensors', c.boxes, `${plural(c.boxes, 'connector')} ${c.boxes === 1 ? 'listens' : 'listen'} on the site’s own network`, 'No Stratum Sensor listens on its network port. It takes a Stratum Sensor on Linux with packet capture turned on.'],
      ['ARP tables', c.arp, `${plural(c.arp, 'address', 'addresses')} read in the last hour`, 'No switch reports client addresses. ARP spoofing then shows only in the VLANs a Stratum Sensor hears.'],
      ['Switch logs', c.logs, `${plural(c.logs, 'switch', 'switches')} ${c.logs === 1 ? 'sends' : 'send'} syslog. Turn on DHCP snooping and ARP inspection there to catch and block both attacks at once`, `No switch sends syslog. With DHCP snooping on, a switch names the port of a false DHCP server.${c.firewalls ? ' Firewall logs count under Traffic records.' : ''}`],
      ['Client DHCP requests', c.requests, `${plural(c.requests, 'client')} heard in the last 24 hours`, 'Not received. Point an extra IP helper address at the Stratum Sensor to see which server each client uses.'],
      ['Traffic records', traffic, [c.firewalls ? `${plural(c.firewalls, 'firewall')} ${c.firewalls === 1 ? 'sends' : 'send'} logs` : '', c.flows ? `${plural(c.flows, 'device')} ${c.flows === 1 ? 'sends' : 'send'} flow records` : ''].filter(Boolean).join(', '), 'No firewall logs or flow records.'],
      ['Your DHCP servers', c.agents, `${plural(c.agents, 'server')} ${c.agents === 1 ? 'is' : 'are'} trusted automatically, because the DHCP/DNS agent there confirms the DHCP role`, 'No DHCP/DNS agent on a DHCP server reports. Trust your own servers in the list as they appear.'],
    ];
    const dhcp = c.logs || c.requests || traffic || c.boxes, arp = c.arp || c.boxes;
    return `<section class="panel"><div class="panel-title"><h2>What Stratum can see</h2></div>
      ${arp && dhcp ? '' : `<p class="wclient-meta">${icon('warning')} ${!arp && !dhcp ? 'Nothing here can be detected yet.' : arp ? 'A rogue DHCP server cannot be detected yet.' : 'ARP spoofing cannot be detected yet.'} An empty list does not mean the network is clean.</p>`}
      <ul class="lan-sources">${rows.map(([name, n, on, off]) => `<li class="${n ? 'on' : ''}"><i aria-hidden="true">${n ? '✓' : '–'}</i><span><b>${name}</b><small>${n ? on + '.' : off}</small></span></li>`).join('')}</ul></section>`;
  }

  // ------------------------------------------------------------ the page

  function draw(root, data) {
    const every = !$('site').value;
    const rogue = data.servers.filter(s => s.status === 'unknown' && s.active);
    const strange = data.switches.filter(s => s.status === 'unknown' && s.active);
    const live = data.threats.filter(x => !x.ignored), off = data.threats.filter(x => x.ignored);
    const tile = (label, value, bad) => `<div class="metric ${bad ? 'weak' : ''}"><span>${label}</span><strong>${formatCount(value)}</strong></div>`;
    const how = s => [s.agent ? `Its own agent${s.agent.scopes ? `, ${plural(s.agent.scopes, 'scope')}` : ''}` : '', s.clients ? `${plural(s.clients, 'client')} in 24 h` : '', s.blocked ? `Answers blocked by ${s.blocked.by || 'a switch'}` : '', s.offers ? `Stratum Sensor ${s.offers.via || ''}`.trim() : '', s.heard.includes('firewall') ? 'Firewall log' : '', s.heard.includes('flows') ? 'Flow records' : ''].filter(Boolean).join(' · ') || 'Not heard yet';
    const automatic = role => `<span class="badge online">Trusted</span><small class="port-sub">Automatically: its agent confirms the ${role} role</small>`;
    const who = s => `${s.ip ? mono(s.ip) : '<span class="muted">No address yet</span>'}${s.agent ? `<small class="port-sub">${esc(s.agent.name)}</small>` : ''}${s.mac ? `<small class="port-sub mono">${esc(s.mac)}</small>` : ''}`;
    const badge = s => s.status === 'unknown' ? `<span class="badge ${s.active ? 'error' : 'stale'}">Unknown</span>`
      : s.status === 'trusted' ? `<span class="badge online">Trusted</span><small class="port-sub">By ${esc(s.trusted_by)}${s.note ? `: ${esc(s.note)}` : ''}</small>`
      : s.agent ? automatic('DHCP')
      : `<span class="badge online">Yours</span><small class="port-sub">${esc(s.why)}</small>`;
    const stuck = data.servers.filter(s => s.status !== 'unknown' && s.active && s.blocked);
    const servers = data.servers.map(s => [who(s),
      ...(every ? [esc(s.site)] : []), badge(s), place(s.place), esc(how(s)), seen(s.last_seen),
      ...(admin ? [s.status === 'trusted' ? `<button type="button" data-untrust="${esc(s.id)}">Stop trusting</button>` : s.status === 'unknown' ? `<button type="button" data-trust="${esc(s.id)}">Trust</button>` : ''] : [])]);
    const dns = data.dns.map(s => [who(s), ...(every ? [esc(s.site)] : []), automatic('DNS'), place(s.place),
      s.names ? plural(s.names, 'name') : 'None read', seen(s.last_seen)]);
    const switches = data.switches.map(s => [`${s.how === 'crowd' ? `<span>Probably a small switch</span><small class="port-sub">${plural(s.clients, 'client')} on one port</small>` : `<b>${esc(switchName(s))}</b>`}${s.model ? `<small class="port-sub">${esc(s.model.slice(0, 80))}</small>` : ''}${s.mac && s.name ? `<small class="port-sub mono">${esc(s.mac)}</small>` : ''}`,
      ...(every ? [esc(s.site)] : []), s.status === 'known' ? `<span class="badge online">Known</span><small class="port-sub">By ${esc(s.accepted_by)}${s.note ? `: ${esc(s.note)}` : ''}</small>` : s.status === 'before' ? '<span class="badge stale">Was there before</span>' : `<span class="badge ${s.active ? 'error' : 'stale'}">Unknown</span>`,
      switchPlace(s), seen(s.first_seen), seen(s.last_seen),
      ...(admin ? [s.status === 'known' ? `<button type="button" data-unknown="${esc(s.id)}">Remove mark</button>` : `<button type="button" data-known="${esc(s.id)}">Mark as known</button>`] : [])]);
    const list = state.all ? data.protected : data.protected.slice(0, 10);
    root.innerHTML = `<div class="ipam lan-threats">
      <section class="panel"><div class="wclient-stats">${tile('Unknown DHCP servers', data.counts.servers, data.counts.servers)}${tile('ARP spoofing findings', data.counts.arp, data.counts.arp)}${tile('Unknown switches', data.counts.switches, data.counts.switches)}${tile('DHCP servers seen', data.servers.filter(s => s.active).length)}${tile('Protected addresses', data.protected_total)}</div>
        ${state.note ? `<p class="wclient-meta" role="status">${esc(state.note)}</p>` : ''}
        ${rogue.length || live.length || strange.length ? rogue.map(serverCard).join('') + live.map(threatCard).join('') + strange.map(switchCard).join('') : `<p class="wclient-meta">No unknown DHCP server, no ARP spoofing and no unknown switch found.</p>`}
        ${off.length ? `<details class="ip-group" data-group="ignored" ${state.ignored ? 'open' : ''}><summary>Ignored <b>${formatCount(off.length)}</b></summary>${off.map(threatCard).join('')}</details>` : ''}</section>
      ${boxes(data)}${coverage(data.coverage)}
      <section class="panel"><div class="panel-title"><h2>DHCP servers</h2>${admin ? `<button type="button" data-add>${icon('plus')}Trust a server</button>` : ''}</div>
        ${stuck.map(s => `<p class="wclient-meta">${icon('warning')} ${esc(s.blocked.by || 'A switch')} drops answers from your own DHCP server ${esc(s.ip || s.mac)}. Make the port towards that server trusted for DHCP snooping.</p>`).join('')}
        ${servers.length ? `<div class="ip-table">${table(['Server', ...(every ? ['Site'] : []), 'Status', 'Where', 'Heard from', 'Last seen', ...(admin ? [''] : [])], servers)}</div>` : '<p class="wclient-meta">No DHCP server yet. A Windows DHCP server appears here by itself when it has a DHCP/DNS agent (All sites in the site selector, then ⋯ › DHCP/DNS agents). Others appear when they are heard.</p>'}</section>
      <section class="panel"><div class="panel-title"><h2>DNS servers</h2></div>
        ${dns.length ? `<div class="ip-table">${table(['Server', ...(every ? ['Site'] : []), 'Status', 'Where', 'Names', 'Last seen'], dns)}</div>` : '<p class="wclient-meta">No DNS server yet. A Windows DNS server appears here by itself when it has a DHCP/DNS agent (All sites in the site selector, then ⋯ › DHCP/DNS agents).</p>'}</section>
      <section class="panel"><div class="panel-title"><h2>Switches outside Stratum</h2></div>
        <p class="wclient-meta">Switches that a managed switch or a Stratum Sensor sees, but that are not on Devices. The ones that were there when Stratum first looked raise no alert.</p>
        ${switches.length ? `<div class="ip-table">${table(['Switch', ...(every ? ['Site'] : []), 'Status', 'Where', 'First seen', 'Last seen', ...(admin ? [''] : [])], switches)}</div>` : '<p class="wclient-meta">None found.</p>'}</section>
      <section class="panel"><div class="panel-title"><h2>Protected addresses</h2></div>
        <p class="wclient-meta">Stratum remembers the MAC address of every gateway, managed device, DHCP server and DNS server, and warns when another device answers for it.${data.waiting ? ` ${plural(data.waiting, 'more address was', 'more addresses were')} not in an ARP table yet.` : ''}</p>
        ${list.length ? `<div class="ip-table">${table(['Address', ...(every ? ['Site'] : []), 'What it is', 'MAC address', 'Known since', 'Last seen'], list.map(p => [mono(p.ip), ...(every ? [esc(p.site)] : []),
          `${{gateway:'Gateway', device:'Managed device', dhcp:'DHCP server', dns:'DNS server'}[p.role]}<small class="port-sub">${esc(p.label)}</small>`, mono(p.mac), `${esc(day(p.learned))}${p.actor ? `<small class="port-sub">Confirmed by ${esc(p.actor)}</small>` : ''}`, seen(p.last_seen)]))}</div>
          ${data.protected.length > list.length ? `<p class="wclient-meta"><button type="button" class="link" data-all>Show all ${formatCount(data.protected.length)}</button></p>` : ''}` : ''}</section></div>`;
    const on = (query, run) => root.querySelectorAll(query).forEach(b => b.onclick = () => run(b));
    on('[data-open]', b => inspect(b.dataset.open, b.dataset.port));
    on('[data-hold]', b => quarantineView.open({site:b.dataset.holdSite, mac:b.dataset.hold}));
    on('[data-all]', () => { state.all = true; draw(root, data) });
    on('[data-trust]', b => trust(data.servers.find(s => s.id === b.dataset.trust)));
    on('[data-untrust]', b => send(b, `lan-threats/servers/${encodeURIComponent(b.dataset.untrust)}`, {trusted:false}));
    on('[data-arp]', b => b.dataset.do === 'accept' ? replaced(data.threats.find(x => x.id === b.dataset.arp)) : send(b, `lan-threats/arp/${encodeURIComponent(b.dataset.arp)}`, {action:b.dataset.do}));
    on('[data-add]', () => add());
    on('[data-vlans]', () => { state.vlans = true; draw(root, data) });
    on('[data-known]', b => known(data.switches.find(s => s.id === b.dataset.known)));
    on('[data-unknown]', b => send(b, `lan-threats/switches/${encodeURIComponent(b.dataset.unknown)}`, {known:false}));
    on('[data-ask]', b => send(b, 'lan-threats/box', {site:$('site').value, ask:b.dataset.ask === '1'}));
    root.querySelectorAll('[data-group]').forEach(d => d.ontoggle = () => { state.ignored = d.open });
  }
  async function send(button, path, body) {
    button.disabled = true;
    try { await api(path, body); state.note = '' } catch (error) { state.note = error.message }
    again();
  }
  const done = () => { $('guide').close(); state.note = ''; again() };
  const noteField = '<label>Note <input name="note" maxlength="200" placeholder="What it is, optional"></label>';

  function trust(s) {
    panel(`Trust ${s.ip || s.mac || 'this server'}`, `<p>Stratum stops warning about this DHCP server at ${esc(s.site)}. It warns again if a device with another MAC address uses its address.</p>${noteField}${action('Trust', true)}`,
      async v => { await api(`lan-threats/servers/${encodeURIComponent(s.id)}`, {trusted:true, note:v.note}); done() });
  }
  function known(s) {
    panel(`Mark ${s.how === 'crowd' ? 'this switch' : switchName(s)} as known`, `<p>Stratum keeps it in the list at ${esc(s.site)} and raises no alert about it.</p>${noteField}${action('Mark as known', true)}`,
      async v => { await api(`lan-threats/switches/${encodeURIComponent(s.id)}`, {known:true, note:v.note}); done() });
  }
  function add() {
    const site = $('site').value;
    panel('Trust a DHCP server', `<p>Add a server Stratum has not heard yet. Managed devices, gateways and servers with a DHCP/DNS agent need no entry.</p>
      ${site ? '' : opUI.field('site', 'Site', locations.map(s => s.name))}<label>IP address <input name="ip" required maxlength="15" inputmode="decimal" autocomplete="off"></label>${noteField}${action('Trust', true)}`,
      async v => { await api('lan-threats/servers', {site:site || v.site, ip:v.ip.trim(), note:v.note}); done() });
  }
  function replaced(x) {
    panel(`Use the new MAC address for ${x.ip}`, `<p>Only do this if you replaced the ${esc(roles[x.role] || 'device')} yourself. Stratum then expects ${mono(x.mac)}${x.expected ? ` instead of ${mono(x.expected)}` : ''} and warns about any other device.</p>${action('Use the new address', true)}`,
      async () => { await api(`lan-threats/arp/${encodeURIComponent(x.id)}`, {action:'accept'}); done() });
  }

  async function show(root, current) {
    let data;
    try { data = await api('lan-threats?site=' + encodeURIComponent($('site').value)) }
    catch (error) {
      if (!current()) return;
      root.innerHTML = `<section class="panel">${empty('warning', 'This page is unavailable', error.message)}</section>`; root.lanKey = null;
      return;
    }
    if (!current()) return;
    const count = $('lan-count'), n = data.counts.servers + data.counts.arp + data.counts.switches;
    count.hidden = !n; count.textContent = String(n); count.title = plural(n, 'finding');
    const key = JSON.stringify([admin, state.note, $('site').value, {...data, generated:0}]);
    if (key === root.lanKey && root.children.length) return;
    root.lanKey = key;
    draw(root, data);
  }
  return {page:show};
})();
operationsPages['lan-threats'] = lanThreatsView.page;
