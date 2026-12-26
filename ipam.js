'use strict';

// Network › IP addresses (ipam.py): the subnets of a site, how full they and their DHCP
// scopes are, and addresses that more than one device uses. Stratum finds subnets in
// routing tables and DHCP scopes. An administrator can add others and note what an
// address is for. Nothing here changes a device or a DHCP server.
const ipamView = (() => {
  const {esc, field, panel, action} = opUI;
  const state = {open:'', show:'all', q:'', find:'', only:'used', start:0, ignored:false, days:30, note:''};
  const rows = 50, mapLimit = 1024, W = 1000;
  let shown = null, charts = {};
  const plural = (n, one, many = one + 's') => `${formatCount(n)} ${n === 1 ? one : many}`;
  const again = () => { const root = $('operations-view'); root.ipamKey = null; return showOperation() };
  const number = ip => String(ip).split('.').reduce((n, p) => n * 256 + Number(p), 0);
  const dotted = n => [24, 16, 8, 0].map(s => Math.floor(n / 2 ** s) % 256).join('.');
  const isIp = text => /^\d{1,3}(\.\d{1,3}){3}$/.test(text) && text.split('.').every(p => Number(p) < 256);
  const holds = (prefix, ip) => {
    const [base, bits] = prefix.split('/'), size = 2 ** (32 - Number(bits));
    return Math.floor(number(base) / size) === Math.floor(number(ip) / size);
  };
  const seen = at => at ? `<span title="${esc(date(at))}">${ago(at)} ago</span>` : '—';
  const span = s => !s ? 'Unlimited' : s >= 86400 ? plural(Math.round(s / 86400), 'day') : s >= 3600 ? plural(Math.round(s / 3600), 'hour') : plural(Math.round(s / 60), 'minute');
  const share = n => n == null ? '—' : `${n > 0 && n < 1 ? '<1' : Math.round(n)}%`;

  // ------------------------------------------------------------ pieces

  function meter(value, text, full = false) {
    return `<span class="ip-meter${full ? ' full' : ''}"><b>${share(value)}</b><span class="ip-bar" role="img" aria-label="${share(value)} in use"><i style="width:${Math.min(100, Math.max(value ? 1.5 : 0, value || 0))}%"></i></span>
      <small>${full ? '<strong>Almost full</strong> · ' : ''}${text}</small></span>`;
  }
  const scopeMeter = s => !s.active ? `<span class="ip-meter"><small>Scope is turned off on ${esc(s.server_name)}</small></span>`
    : s.percent == null ? `<span class="ip-meter"><small>${esc(s.server_name)} does not report its use</small></span>`
    : meter(s.percent, `${formatCount(s.free)} of ${formatCount(s.size)} left · ${esc(s.server_name)}${s.current ? '' : ' (not reporting)'}`, s.full);

  // What happened and what to do about it, in one or two sentences.
  function why(c) {
    const d = c.detail || {}, by = d.used_by ? ` It calls itself ${d.used_by}.` : '';
    if (c.kind === 'declined') return `${d.server} wanted to lease this address, but something already answers on it.${by} Find that device and give it a reservation or an address outside the range.`;
    if (c.kind === 'duplicate') return d.how === 'alternating'
      ? 'This address keeps moving between two MAC addresses. Two devices probably have it configured. A failover pair can look the same.'
      : 'Two devices use this address at the same time. Change one of them.';
    if (c.kind === 'mismatch') return `The DHCP server leased this address to ${d.leased_to || 'one client'}, but another device uses it.${by} It probably has the address typed in.`;
    if (c.kind === 'reported') return `${d.device} logged a duplicate address${d.times > 1 ? ` ${formatCount(d.times)} times` : ''} in the last 24 hours.`;
    return `${d.device ? `${d.device} has` : 'A device has'} this address without a lease, inside the range ${d.server} hands out.${d.device ? '' : by} Exclude or reserve it before the server gives it to someone else.`;
  }
  function conflictRow(c, site) {
    return `<article class="ip-conflict ${c.kind === 'static' ? 'soft' : ''}"><div>${icon('warning')}<span><b class="mono">${esc(c.ip)}</b> <strong>${esc(c.title)}</strong>${site ? ` <small>${esc(c.site)}</small>` : ''}
      <p>${esc(why(c))}</p><small>${c.macs.length ? `<span class="mono">${c.macs.map(esc).join(', ')}</span> · ` : ''}Since ${esc(date(c.first_seen))}${c.ignored ? ` · Ignored by ${esc(c.ignored_by)}` : ''}</small></span></div>
      ${admin ? `<button type="button" data-ignore="${esc(c.ip)}" data-kind="${esc(c.kind)}" data-at="${esc(c.site)}" data-on="${c.ignored ? '' : '1'}">${c.ignored ? 'Watch again' : 'Ignore'}</button>` : ''}</article>`;
  }
  function conflictPanel(list, site) {
    const open = list.filter(c => !c.ignored), off = list.filter(c => c.ignored);
    const hard = open.filter(c => c.kind !== 'static'), soft = open.filter(c => c.kind === 'static');
    if (!list.length) return '';
    const group = (title, items, unfold) => items.length ? `<details class="ip-group" ${unfold ? 'open' : ''} data-group="${title}"><summary>${title} <b>${formatCount(items.length)}</b></summary>${items.slice(0, 100).map(c => conflictRow(c, site)).join('')}${items.length > 100 ? `<p>${formatCount(items.length - 100)} more. Open a subnet to see its own.</p>` : ''}</details>` : '';
    return `<section class="panel ip-conflicts">${group('Address conflicts', hard, true)}${group('Static addresses in DHCP ranges', soft, !hard.length && soft.length <= 5)}${group('Ignored', off, false)}</section>`;
  }

  // ------------------------------------------------------------ every subnet

  // The DHCP/DNS agents are where leases, reservations, scope use and DNS names come from.
  const agentStates = {reporting:['online', 'Reporting'], starting:['pending', 'Paired, waiting for its first report'], quiet:['error', 'Not reporting'], waiting:['pending', 'Waiting for setup']};
  const listed = names => names.length > 1 ? `${names.slice(0, -1).join(', ')} and ${names.at(-1)}` : names[0];
  const agentButton = (site, words) => admin ? ` <button type="button" class="link" data-agents="${esc(site)}">${words}</button>` : '';
  function agentNote(servers, site) {
    const paired = servers.filter(s => s.state !== 'waiting'), quiet = paired.filter(s => s.state === 'quiet'), old = paired.filter(s => s.old && s.current);
    if (!paired.length) return servers.length
      ? `<p class="wclient-meta">${icon('warning')} The DHCP/DNS agent ${esc(listed(servers.map(s => s.name)))} is not set up yet, so leases, scope use and DNS names are missing.${agentButton(site, 'Finish setup')}</p>`
      : `<p class="wclient-meta">${icon('warning')} No DHCP/DNS agent reports ${site ? `at ${esc(site)}` : 'yet'}, so leases, reservations, scope use and DNS names are missing.${agentButton(site, 'Add a DHCP/DNS agent')}</p>`;
    return `<p class="wclient-meta">${quiet.length ? `${icon('warning')} ${esc(listed(quiet.map(s => s.name)))} ${quiet.length === 1 ? 'has' : 'have'} stopped reporting, so its figures may be old. ` : ''}Leases, reservations, scope use and DNS names come from the DHCP/DNS ${paired.length === 1 ? 'agent' : 'agents'} ${esc(listed(paired.map(s => s.name)))}.${old.length ? ` ${esc(listed(old.map(s => s.name)))} must update before scope use shows. It does so by itself through the Stratum Sensor.` : ''}${agentButton(site, 'Manage agents')}</p>`;
  }
  function agentPanel(data, every) {
    const without = [...new Set(data.subnets.map(s => s.site))].filter(site => !data.servers.some(s => s.site === site));
    if (!data.servers.length) return '';
    const cells = data.servers.map(s => [`<b>${esc(s.name)}</b>${s.hostname && s.hostname.toLowerCase() !== s.name.toLowerCase() ? `<small class="port-sub">${esc(s.hostname)}</small>` : ''}`, ...(every ? [esc(s.site)] : []),
      `<span class="badge ${agentStates[s.state][0]}">${agentStates[s.state][1]}</span>${s.problem ? `<small class="port-sub">${esc(s.problem)}</small>` : ''}`,
      s.old ? 'After its update' : formatCount(s.scopes), formatCount(s.leases), formatCount(s.names), seen(s.last_seen)]);
    return `<section class="panel"><div class="panel-title"><h2>DHCP and DNS servers</h2>${admin ? `<button type="button" data-agents="${esc($('site').value)}">DHCP/DNS agents</button>` : ''}</div>
      <div class="ip-table">${table(['Agent', ...(every ? ['Site'] : []), 'State', 'Scopes', 'Leases', 'DNS names', 'Last report'], cells)}</div>
      ${every && without.length ? `<p class="wclient-meta">No agent at ${esc(listed(without.slice(0, 8)))}${without.length > 8 ? ` and ${formatCount(without.length - 8)} more sites` : ''}, so leases and DNS names are missing there.</p>` : ''}</section>`;
  }
  function drawAll(root, data) {
    const every = !$('site').value, q = state.q.trim().toLowerCase();
    const scopes = data.subnets.flatMap(s => s.scopes);
    const filters = {all:() => true, dhcp:s => s.scopes.length, full:s => s.scopes.some(x => x.full), conflict:s => s.conflicts};
    const match = s => !q || (isIp(q) ? holds(s.prefix, q) : [s.prefix, s.name, s.site, s.note, s.gateway, s.vlan && 'vlan ' + s.vlan, ...s.routers, ...s.scopes.map(x => x.server_name)].join(' ').toLowerCase().includes(q));
    const list = data.subnets.filter(s => filters[state.show](s) && match(s));
    const open = data.conflicts.filter(c => !c.ignored), hard = open.filter(c => c.kind !== 'static');
    const tile = (label, value, weak) => `<div class="metric ${weak ? 'weak' : ''}"><span>${label}</span><strong>${formatCount(value)}</strong></div>`;
    const heads = ['Subnet', ...(every ? ['Site'] : []), 'VLAN', 'Gateway', 'Addresses in use', 'DHCP scope', 'Conflicts'];
    const cells = list.slice(0, 500).map(s => [
      `<button class="link" data-subnet="${esc(s.id)}"><span class="mono">${esc(s.prefix)}</span></button><small class="port-sub">${esc(s.name || 'No name')}${s.within ? ` · in ${esc(s.within)}` : ''}</small>`,
      ...(every ? [esc(s.site)] : []), s.vlan ? esc(s.vlan) : '—',
      s.gateway ? `<span class="mono">${esc(s.gateway)}</span>` : '—',
      meter(s.percent, `${formatCount(s.used)} of ${formatCount(s.size)}`),
      s.scopes.length ? s.scopes.map(scopeMeter).join('') : '<span class="muted">No DHCP scope</span>',
      s.conflicts ? `<span class="badge error">${formatCount(s.conflicts)}</span>` : '—']);
    root.innerHTML = `<div class="ipam">${conflictPanel(data.conflicts, every)}
      <section class="panel"><div class="panel-title"><h2>Subnets</h2>${admin ? `<button type="button" class="primary" data-add>${icon('plus')}Add subnet</button>` : ''}</div>
      <div class="wclient-stats">${tile('Subnets', data.subnets.length)}${tile('DHCP scopes', scopes.length)}${tile('Scopes almost full', scopes.filter(s => s.full).length, scopes.some(s => s.full))}${tile('Address conflicts', hard.length, hard.length)}</div>
      ${agentNote(data.servers, $('site').value)}
      ${data.subnets.length ? `<div class="wclient-tools"><div class="field filter">${icon('search')}<input id="ip-search" type="search" maxlength="120" autocomplete="off" value="${esc(state.q)}" aria-label="Search subnets" placeholder="Subnet, name, VLAN or an IP address"></div>
        <div class="segmented" role="group" aria-label="Show">${[['all', 'All'], ['dhcp', 'With DHCP'], ['full', 'Almost full'], ['conflict', 'With conflicts']].map(([k, t]) => `<button type="button" data-show="${k}" aria-pressed="${state.show === k}">${t}</button>`).join('')}</div></div>
        <p class="wclient-meta" role="status">${esc(state.note || (list.length > 500 ? `The first 500 of ${formatCount(list.length)}. Search to narrow the list.` : `${plural(list.length, 'subnet')}. Addresses count as in use when they are leased, reserved, noted or were seen in the last 24 hours.`))}</p>
        ${cells.length ? `<div class="ip-table">${table(heads, cells)}</div>` : empty('search', 'No subnet matches', 'Try another search or filter.')}`
        : empty('routing', 'No subnets yet', 'Stratum finds them in the routing tables of your switches and firewalls and in the scopes of a DHCP server within a few minutes. You can also add one yourself.')}</section>${agentPanel(data, every)}</div>`;
    on(root, '[data-subnet]', b => openSubnet(b.dataset.subnet));
    on(root, '[data-show]', b => { state.show = b.dataset.show; drawAll(root, data) });
    on(root, '[data-add]', () => editSubnet());
    on(root, '[data-agents]', b => clientDetail.manage(b.dataset.agents));
    typing(root, '#ip-search', 'q', () => drawAll(root, data));
    conflicts(root);
  }

  // ------------------------------------------------------------ one subnet

  const label = {conflict:'Conflict', risk:'Static in DHCP range', gateway:'Gateway', device:'Managed device', leased:'DHCP lease', reserved:'DHCP reservation', noted:'Noted', seen:'In use, no lease', pool:'Free, handed out by DHCP', dns:'Not in use, has a DNS name', free:'Free'};
  const kindOf = a => a.conflicts?.some(k => k !== 'static') ? 'conflict' : a.conflicts ? 'risk' : ['gateway', 'device', 'leased', 'reserved', 'noted', 'seen'].find(k => a.states.includes(k)) || '';
  const idle = (data, a, n) => inPool(data, n) ? 'pool' : a?.dns ? 'dns' : 'free';
  const tone = {conflict:'conflict', risk:'risk', gateway:'used', device:'used', leased:'used', seen:'used', reserved:'held', noted:'held', pool:'pool', dns:'', free:''};
  const nameOf = a => a.label || a.name || a.dns || '';
  function inPool(data, n) {
    return data.scopes.some(s => s.active && n >= number(s.first_ip) && n <= number(s.last_ip) && !s.excluded.some(([a, b]) => n >= number(a) && n <= number(b)));
  }
  function everyAddress(data) {
    const known = new Map(data.addresses.map(a => [number(a.ip), a])), out = [];
    for (let n = number(data.first); n <= number(data.last); n++) {
      const a = known.get(n);
      const kind = a && kindOf(a) || idle(data, a, n);
      out.push({...(a || {ip:dotted(n), states:[]}), n, kind});
    }
    return out;
  }
  function map(list) {
    const cell = a => `<button type="button" class="${tone[a.kind]}" data-ip="${esc(a.ip)}" tabindex="-1" title="${esc([a.ip, label[a.kind], nameOf(a)].filter(Boolean).join(' · '))}">${tone[a.kind] === 'conflict' || tone[a.kind] === 'risk' ? '!' : a.n % 256}</button>`;
    const key = [['used', 'In use'], ['held', 'Reserved or noted'], ['pool', 'Free, handed out by DHCP'], ['', 'Free'], ['risk', 'Static in DHCP range'], ['conflict', 'Conflict']];
    const count = t => list.filter(a => tone[a.kind] === t).length;
    return `<div class="ip-map" aria-label="Address map. The list below has the same addresses.">${list.map(cell).join('')}</div>
      <p class="ip-key">${key.filter(([t]) => count(t)).map(([t, words]) => `<span><i class="${t}">${t === 'conflict' || t === 'risk' ? '!' : ''}</i>${words} <b>${formatCount(count(t))}</b></span>`).join('')}</p>`;
  }
  // How many addresses were in use, over time, under the size of the scope.
  function chart(s, data) {
    if (!data) return '<p class="net-note">Reading how full it was…</p>';
    const p = data.points;
    if (p.length < 2) return '<p class="net-note">The chart starts once there are two hours of figures.</p>';
    const top = Math.max(...p.map(x => Math.max(x.size, x.used)), 1), x = at => ((at - data.start) / (data.end - data.start) * W).toFixed(1), y = v => (100 - v / top * 97).toFixed(2);
    const line = key => p.map((v, i) => `${i && v.at - p[i - 1].at <= data.step * 3 ? 'L' : 'M'}${x(v.at)} ${y(v[key])}`).join('');
    const words = at => new Date(at * 1000).toLocaleDateString([], {month:'short', day:'numeric'});
    return `<div class="net-charts ip-chart" data-chart="${esc(s.server + '/' + s.scope)}" tabindex="0" role="group" aria-label="Addresses in use over time. Use the arrow keys to read values.">
      <div class="net-area" style="height:110px"><span class="net-top">${formatCount(top)} addresses · dashed: size of the scope</span><svg viewBox="0 0 ${W} 100" preserveAspectRatio="none" aria-hidden="true"><path class="net-grid" d="M0 50H${W}M0 99.5H${W}"/><path class="ip-size" d="${line('size')}"/><path class="net-line" d="${line('used')}"/></svg></div>
      <div class="net-axis"><span>${words(data.start)}</span><span>${words((data.start + data.end) / 2)}</span><span>Now</span></div><div class="net-cursor" hidden></div><div class="net-tip" role="status" hidden></div></div>`;
  }
  function hover(box, data) {
    const tip = box.querySelector('.net-tip'), cursor = box.querySelector('.net-cursor'), area = box.querySelector('.net-area'), p = data.points;
    let at = null;
    const show = i => {
      at = Math.max(0, Math.min(p.length - 1, i));
      const v = p[at], left = area.offsetLeft + area.offsetWidth * (v.at - data.start) / (data.end - data.start);
      cursor.hidden = tip.hidden = false; cursor.style.left = left + 'px';
      tip.innerHTML = `<b>${esc(data.step < 86400 ? date(v.at) : new Date(v.at * 1000).toLocaleDateString())}</b><span>In use <b>${formatCount(v.used)} of ${formatCount(v.size)}</b></span>`;
      tip.style.left = Math.max(8, Math.min(box.offsetWidth - tip.offsetWidth - 8, left > box.offsetWidth / 2 ? left - tip.offsetWidth - 12 : left + 12)) + 'px';
    };
    const hide = () => { cursor.hidden = tip.hidden = true; at = null };
    box.onpointermove = e => {
      const r = area.getBoundingClientRect(), t = data.start + (e.clientX - r.left) / r.width * (data.end - data.start);
      show(p.reduce((best, v, i) => Math.abs(v.at - t) < Math.abs(p[best].at - t) ? i : best, 0));
    };
    box.onpointerleave = box.onblur = hide;
    box.onkeydown = e => {
      if (e.key === 'Escape') return hide();
      const by = {ArrowLeft:-1, ArrowRight:1}[e.key];
      if (by) { e.preventDefault(); show((at ?? p.length) + by) }
    };
  }
  function scopeCard(s) {
    const facts = [['Range', `<span class="mono">${esc(s.first_ip)} – ${esc(s.last_ip)}</span>`],
      ['Excluded', s.excluded.length ? `<span class="mono">${s.excluded.slice(0, 6).map(([a, b]) => esc(a === b ? a : `${a} – ${b}`)).join('<br>')}</span>${s.excluded.length > 6 ? `<br>and ${s.excluded.length - 6} more` : ''}` : 'None'],
      ['Lease time', span(s.lease_seconds)], ['Reservations', formatCount(s.reservations)],
      ...(s.superscope ? [['Superscope', esc(s.superscope)]] : []), ...(s.partner ? [['Failover partner', esc(s.partner)]] : []), ['Read by the DHCP/DNS agent', `${esc(s.server_name)}, ${seen(s.updated)}`]];
    return `<section class="panel ip-scope"><div class="panel-title"><h2>DHCP scope ${esc(s.name || s.scope)}</h2><div class="segmented" role="group" aria-label="Period">${[[7, '7 days'], [30, '30 days'], [365, '1 year']].map(([d, t]) => `<button type="button" data-days="${d}" aria-pressed="${d === state.days}">${t}</button>`).join('')}</div></div>
      <div class="ip-scope-now">${scopeMeter(s)}</div>${s.percent == null ? '' : chart(s, charts[`${s.server}/${s.scope}/${state.days}`])}
      <dl class="net-facts slim">${facts.map(([k, v]) => `<div><dt>${k}</dt><dd>${v}</dd></div>`).join('')}</dl></section>`;
  }
  function drawOne(root, data) {
    const small = data.size <= mapLimit;
    const list = small ? everyAddress(data) : data.addresses.map(a => ({...a, n:number(a.ip), kind:kindOf(a) || idle(data, a, number(a.ip))}));
    const q = state.find.trim().toLowerCase();
    const picks = {used:a => a.states.length || a.conflicts, free:a => !a.states.length && !a.conflicts, all:() => true};
    const found = list.filter(a => picks[small ? state.only : 'all'](a) && (!q || [a.ip, a.label, a.name, a.dns, a.note, a.mac, label[a.kind]].join(' ').toLowerCase().includes(q)));
    if (state.start >= found.length) state.start = 0;
    const part = found.slice(state.start, state.start + rows);
    const facts = [['In use', `${share(data.percent)} <small>${formatCount(data.used)} of ${formatCount(data.size)}</small>`],
      ['Next free static address', data.next_free ? `<span class="mono">${esc(data.next_free)}</span>` : 'None <small>outside DHCP</small>'],
      ['Gateway', data.gateway ? `<span class="mono">${esc(data.gateway)}</span>` : '—'], ['VLAN', data.vlan ? esc(data.vlan) : '—']];
    const cells = part.map(a => [`<button class="link mono" data-ip="${esc(a.ip)}">${esc(a.ip)}</button>`,
      `<span class="ip-state"><i class="${tone[a.kind]}">${['conflict', 'risk'].includes(a.kind) ? '!' : ''}</i>${label[a.kind]}</span>`,
      nameOf(a) ? `${esc(nameOf(a))}${a.note ? `<small class="port-sub">${esc(a.note)}</small>` : ''}` : a.last_name ? `<span class="muted">Was ${esc(a.last_name)}</span>` : '—',
      a.mac ? `<span class="mono">${esc(a.mac)}</span>` : '—', seen(a.seen), a.dns ? esc(a.dns) : '—']);
    root.innerHTML = `<div class="ipam"><section class="panel"><div class="ip-head"><button type="button" data-back>${icon('left')}All subnets</button><h2><span class="mono">${esc(data.prefix)}</span> ${esc(data.name || '')}</h2>
        ${admin ? '<span class="op-row"><button type="button" data-edit>Edit</button><button type="button" data-remove>Remove</button></span>' : ''}</div>
      <p class="wclient-meta">${esc([data.site, data.within && `Part of ${data.within}`, data.routers.length && `Routed by ${data.routers.join(', ')}`, data.note].filter(Boolean).join(' · '))}</p>
      ${agentNote(data.servers, data.site)}
      <dl class="net-facts">${facts.map(([k, v]) => `<div><dt>${k}</dt><dd>${v}</dd></div>`).join('')}</dl></section>
      ${conflictPanel(data.conflicts, false)}${data.scopes.map(scopeCard).join('')}
      <section class="panel"><div class="panel-title"><h2>Addresses</h2><button type="button" data-csv>${icon('download')}CSV</button></div>
      ${small ? map(list) : ''}
      <div class="wclient-tools"><div class="field filter">${icon('search')}<input id="ip-find" type="search" maxlength="120" autocomplete="off" value="${esc(state.find)}" aria-label="Search addresses" placeholder="Address, name or MAC"></div>
        ${small ? `<div class="segmented" role="group" aria-label="Show">${[['used', 'In use'], ['free', 'Free'], ['all', 'All']].map(([k, t]) => `<button type="button" data-only="${k}" aria-pressed="${state.only === k}">${t}</button>`).join('')}</div>` : ''}
        ${admin && !small ? '<button type="button" data-note>Note an address</button>' : ''}</div>
      <p class="wclient-meta" role="status">${esc(state.note || (data.total > data.addresses.length ? `The first ${formatCount(data.addresses.length)} of ${formatCount(data.total)} addresses.` : admin ? 'Choose an address to note what it is for.' : ''))}</p>
      ${cells.length ? `<div class="ip-table">${table(['Address', 'State', 'Name', 'MAC address', 'Last seen', 'DNS name'], cells)}</div>` : empty('search', 'No address matches', 'Try another search or filter.')}
      <div class="discovery-foot" ${found.length > rows ? '' : 'hidden'}><small>${state.start + 1}–${Math.min(state.start + rows, found.length)} of ${formatCount(found.length)}</small>
        <button data-step="-1" ${state.start ? '' : 'disabled'}>Previous</button><button data-step="1" ${state.start + rows < found.length ? '' : 'disabled'}>Next</button></div></section></div>`;
    const redraw = () => drawOne(root, data);
    on(root, '[data-back]', () => { state.open = ''; state.note = ''; again() });
    on(root, '[data-edit]', () => editSubnet(data));
    on(root, '[data-remove]', () => removeSubnet(data));
    on(root, '[data-agents]', b => clientDetail.manage(b.dataset.agents));
    on(root, '[data-only]', b => { state.only = b.dataset.only; state.start = 0; redraw() });
    on(root, '[data-step]', b => { state.start += Number(b.dataset.step) * rows; redraw() });
    on(root, '[data-days]', b => { state.days = Number(b.dataset.days); redraw(); readCharts(root, data) });
    on(root, '[data-ip]', b => address(data, list.find(a => a.ip === b.dataset.ip)));
    on(root, '[data-note]', () => address(data, null));
    on(root, '[data-csv]', () => csv(data, list));
    for (const box of root.querySelectorAll('[data-chart]')) hover(box, charts[`${box.dataset.chart}/${state.days}`]);
    typing(root, '#ip-find', 'find', () => { state.start = 0; redraw() });
    conflicts(root);
  }
  async function readCharts(root, data) {
    const days = state.days, wanted = data.scopes.filter(s => s.percent != null && !charts[`${s.server}/${s.scope}/${days}`]);
    if (!wanted.length) return;
    await Promise.all(wanted.map(async s => {
      const key = `${s.server}/${s.scope}/${days}`;
      try { charts[key] = await api(`ipam/usage?${new URLSearchParams({server:s.server, scope:s.scope, days})}`) }
      catch { charts[key] = {points:[]} }
    }));
    if (page === 'ipam' && state.open === data.id && state.days === days && shown === data) drawOne(root, data);
  }
  function csv(data, list) {
    // A leading =, +, - or @ would run as a formula in a spreadsheet.
    const cell = v => { const s = String(v ?? ''); return `"${(/^[=+\-@\t\r]/.test(s) ? "'" + s : s).replaceAll('"', '""')}"` };
    const lines = [['Address', 'State', 'Name', 'Note', 'MAC address', 'DNS name', 'DHCP server', 'Last seen'], ...list.map(a => [a.ip, label[a.kind], nameOf(a), a.note, a.mac, a.dns, a.dhcp, a.seen ? new Date(a.seen * 1000).toISOString() : ''])];
    const link = document.createElement('a');
    link.href = URL.createObjectURL(new Blob(['\ufeff' + lines.map(l => l.map(cell).join(',')).join('\r\n')], {type:'text/csv'}));
    link.download = `addresses-${data.prefix.replace('/', '-')}.csv`;
    link.click();
    setTimeout(() => URL.revokeObjectURL(link.href), 1000);
  }

  // ------------------------------------------------------------ changes

  function editSubnet(s = null) {
    const typed = s?.typed || {}, sites = locations.map(l => l.name), found = (key, name) => s && !typed[key] && s[key] ? `${name} (found: ${s[key]})` : name;
    const form = panel(s ? `Edit ${s.prefix}` : 'Add subnet', (s ? '' : field('site', 'Site', sites, $('site').value || sites[0]) + field('prefix', 'Subnet, for example 10.1.2.0/24'))
      + field('name', found('name', 'Name'), null, typed.name || '', true) + field('vlan', found('vlan', 'VLAN'), null, typed.vlan || '', true) + field('gateway', found('gateway', 'Gateway'), null, typed.gateway || '', true)
      + field('note', 'Note', null, typed.note || '', true) + '<p>This only changes the list in Stratum, not your network.</p>' + action(s ? 'Save' : 'Add subnet', true), async v => {
      if (v.vlan && !/^\d{1,4}$/.test(v.vlan.trim())) throw new Error('The VLAN is a number from 1 to 4094.');
      const saved = await api('ipam/subnets', {id:s?.id || '', site:s?.site || v.site, prefix:s?.prefix || v.prefix, name:v.name, vlan:v.vlan ? Number(v.vlan) : null, gateway:v.gateway, note:v.note});
      $('guide').close();
      state.open = saved.id; state.note = 'Saved.';
      again();
    });
    return form;
  }
  async function removeSubnet(s) {
    if (!confirm(`Remove ${s.prefix} from the list? ${s.source === 'found' ? 'It stays away even though Stratum still finds it, until you add it again.' : ''} Your network and the notes on its addresses do not change.`)) return;
    try { await api(`ipam/subnets/${encodeURIComponent(s.id)}/remove`, {}); state.open = ''; state.note = `${s.prefix} removed.` }
    catch (error) { state.note = error.message }
    again();
  }
  function address(data, a) {
    const lines = a ? [['State', label[a.kind]], ['Name', a.name], ['DNS name', a.dns && a.dns + (a.dns_from ? ` (from ${a.dns_from})` : '')], ['DHCP server', a.dhcp], ['MAC address', a.mac], ['Last seen', a.seen && date(a.seen)], ['Lease ends', a.expires && date(a.expires)], ['Last used by', !a.mac && [a.last_name, a.last_mac].filter(Boolean).join(' · ')]].filter(([, v]) => v) : [];
    const change = admin ? (a ? '' : field('ip', 'IP address')) + field('name', 'What is it for?', null, a?.label || '', true) + field('note', 'Note', null, a?.note || '', true)
      + '<p>Only a note in Stratum. It counts as in use and is not offered as free. Clear both fields to remove it.</p>' + action('Save', true) : '';
    const form = panel(a?.ip || 'Note an address', `<dl class="net-facts slim">${lines.map(([k, v]) => `<div><dt>${k}</dt><dd>${esc(v)}</dd></div>`).join('')}</dl>${(a?.conflicts || []).map(k => data.conflicts.find(c => c.ip === a.ip && c.kind === k)).filter(Boolean).map(c => `<p><b>${esc(c.title)}</b><br>${esc(why(c))}</p>`).join('')}
      ${a?.mac || a?.states.includes('leased') ? '<button type="button" data-client>Everything about this client</button>' : ''}${a?.device ? '<button type="button" data-device>Open device</button>' : ''}${change}`, admin ? async v => {
      const ip = a?.ip || v.ip.trim();
      if (!isIp(ip) || !holds(data.prefix, ip)) throw new Error(`Give an address in ${data.prefix}.`);
      await api('ipam/addresses', {site:data.site, ip, name:v.name, note:v.note});
      $('guide').close();
      state.note = `${ip} ${v.name.trim() ? 'saved' : 'cleared'}.`;
      again();
    } : null);
    on(form, '[data-client]', () => { $('guide').close(); clientDetail.open({site:data.site, mac:a.mac, ip:a.ip, name:nameOf(a), kind:'dhcp'}) });
    on(form, '[data-device]', () => { $('guide').close(); inspect(a.device) });
  }
  function conflicts(root) {
    on(root, '[data-ignore]', async b => {
      b.disabled = true;
      try { await api('ipam/conflicts', {site:b.dataset.at, ip:b.dataset.ignore, kind:b.dataset.kind, ignored:!!b.dataset.on}); state.note = '' }
      catch (error) { state.note = error.message }
      again();
    });
  }

  // ------------------------------------------------------------ page

  function on(root, selector, run) { for (const el of root.querySelectorAll(selector)) el.onclick = () => run(el) }
  function typing(root, selector, key, redraw) {
    const input = root.querySelector(selector);
    if (input) input.oninput = () => {
      const at = input.selectionStart;
      state[key] = input.value; state.note = '';
      redraw();
      const next = root.querySelector(selector);
      next.focus(); next.setSelectionRange(at, at);
    };
  }
  function openSubnet(id) { Object.assign(state, {open:id, find:'', only:'used', start:0, note:''}); charts = {}; again(); scrollTo({top:0}) }
  async function show(root, current) {
    if (preview()) { root.innerHTML = demoOnly('IP addresses','It needs the Stratum server, which compares routing tables, DHCP scopes and client reports.'); return }
    const scope = tenant + '|' + $('site').value;
    if (root.ipamScope !== scope) { Object.assign(state, {open:'', q:'', find:'', start:0, note:''}); root.ipamScope = scope; root.ipamKey = null; charts = {} }
    const wanted = state.open;
    if (!root.children.length) root.innerHTML = `<section class="panel">${empty('activity', 'Reading IP addresses', 'Comparing subnets, scopes and clients.')}</section>`;
    let data;
    try { data = await api(wanted ? 'ipam/subnets/' + encodeURIComponent(wanted) : 'ipam?site=' + encodeURIComponent($('site').value)) }
    catch (error) {
      if (!current() || wanted !== state.open) return;
      if (wanted) { state.open = ''; state.note = error.message; return again() }
      root.innerHTML = `<section class="panel">${empty('warning', 'IP addresses are unavailable', error.message)}</section>`; root.ipamKey = null;
      return;
    }
    if (!current() || wanted !== state.open) return;
    // Drawn again only when something other than the time of reading changed.
    const key = JSON.stringify([wanted, admin, state.note, {...data, generated:0}]);
    if (key === root.ipamKey && root.children.length) return;
    root.ipamKey = key;
    shown = data;
    const focus = document.activeElement?.id, at = document.activeElement?.selectionStart;
    const folded = Object.fromEntries([...root.querySelectorAll('[data-group]')].map(d => [d.dataset.group, d.open]));
    (wanted ? drawOne : drawAll)(root, data);
    for (const d of root.querySelectorAll('[data-group]')) if (d.dataset.group in folded) d.open = folded[d.dataset.group];
    if (['ip-search', 'ip-find'].includes(focus) && $(focus)) { $(focus).focus(); $(focus).setSelectionRange(at, at) }
    if (wanted) readCharts(root, data);
  }
  return {page:show};
})();
operationsPages.ipam = ipamView.page;
