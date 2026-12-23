'use strict';

// Network › Search (netsearch.py): one box for a MAC address, IP address, host name or
// VLAN. It answers where the client is, where it was before, and which switches and
// subnets carry a VLAN, over every site the account may see. The same answers appear
// in the Ctrl+K box while typing. What is typed stays in the page: it is sent with POST
// and never goes into the URL, a log or the browser's storage.
const netSearch = (() => {
  const esc = escapeText;
  const state = {q:'', data:null, asked:'', at:0, error:'', busy:false, scope:'', open:null};
  let generation = 0, timer = 0;
  const plural = (n, one, many = one + 's') => `${formatCount(n)} ${n === 1 ? one : many}`;
  const ask = (q, limit) => preview()
    ? Promise.resolve(window.previewData('search?q=' + encodeURIComponent(q), tenant))
    : api('search', limit ? {q, limit} : {q});

  // ------------------------------------------------------------ words

  function span(seconds) {
    if (seconds < 90) return 'a moment';
    if (seconds < 5400) return Math.round(seconds / 60) + ' min';
    if (seconds < 172800) return plural(Math.round(seconds / 3600), 'hour');
    return plural(Math.round(seconds / 86400), 'day');
  }
  const ago = at => `<time title="${esc(date(at))}">${span(Math.max(0, now() - at))} ago</time>`;
  const moment = at => new Date(at * 1000).toLocaleString([], {month:'short', day:'numeric', year:now() - at > 300 * 86400 ? 'numeric' : undefined, hour:'numeric', minute:'2-digit'});
  const title = c => c.nickname || c.name || c.dns[0] || c.ip || c.mac;
  const portName = s => s.kind === 'wired' ? shortPort(s.port) : s.port;
  const where = s => [s.kind === 'wireless' ? s.port : s.device_name || 'A removed device', s.kind === 'wireless' ? '' : portName(s)].filter(Boolean).join(' · ');
  // What the place means, in the words the Clients page uses for the same evidence.
  const how = {
    learned:['learned', 'Learned here', 'The only MAC address on this access port.'],
    advertised:['advertised', 'Advertised here', 'It sent LLDP or CDP from this port.'],
    switch:['learned', 'On this switch', 'The switch does not say on which port.'],
    shared:['shared', 'Shared port', 'Several MAC addresses are on this port. A phone, hub or small switch may sit between.'],
    behind:['behind', 'Behind a neighbor', 'It is connected through the device on this port.'],
    uplink:['uplink', 'Seen through an uplink', 'It is further along: no switch closer to it reports it.'],
    transit:['transit', 'Seen on a trunk', 'It is further along: no switch closer to it reports it.'],
    wireless:['learned', 'Wi-Fi', ''],
    virtual:['learned', 'Virtual machine', '']
  };
  function sign(s) {
    const [tone, label, reason] = how[s.how] || ['', s.how, ''];
    const text = s.how === 'behind' && s.detail ? 'Behind ' + s.detail : label;
    return `<span class="observation ${tone}" title="${esc(reason)}">${esc(text)}</span>`;
  }
  // Opens the port, the access point or the host.
  function link(s) {
    const text = `<span>${esc(where(s))}</span>`;
    const d = devices.find(x => x.id === s.device);
    if (!d) return text;
    if (s.kind === 'wireless') {
      const point = d.latest.access_points?.find(p => p.name === s.port);
      return point?.id ? `<button type="button" class="ap-link" data-ap="${esc(point.id)}" data-controller="${esc(d.id)}">${text}${icon('right')}</button>` : text;
    }
    return `<button type="button" class="ap-link" data-device="${esc(d.id)}" ${s.kind === 'wired' && s.port ? `data-interface="${esc(s.port)}"` : ''}>${text}${icon('right')}</button>`;
  }
  const network = s => [s.vlan ? 'VLAN ' + s.vlan : '', s.how === 'behind' ? '' : s.detail].filter(Boolean).join(' · ');

  // ------------------------------------------------------------ one client

  function stays(c, limited) {
    const rows = c.stays.map(s => `<li class="${s.current ? 'now' : ''} ${limited && s.match ? 'match' : ''}">
      <div class="ns-when">${s.current ? '<b>Now</b>' : `<b>${esc(moment(s.last_seen))}</b>`}<small>${s.current ? 'since' : 'from'} ${esc(moment(s.since))} · ${span(s.last_seen - s.since)}</small></div>
      <div class="ns-where">${link(s)} ${sign(s)}<small>${esc([network(s), s.ip, s.name].filter(Boolean).join(' · ') || 'No IP address or VLAN reported')}</small></div></li>`);
    return `<ol class="ns-stays">${rows.join('')}</ol>${c.more ? '<p class="ns-note">Only the newest places are listed.</p>' : ''}`;
  }
  function card(c, data, i, open) {
    const s = c.stays[0], limited = ['ip', 'vlan', 'network'].includes(data.kind);
    // It answers to the address or VLAN only in the past: say when.
    const then = limited && !c.match_now && c.stays.find(x => x.match);
    const what = {ip:'this address', vlan:'this VLAN', network:'this network'}[data.kind];
    const place = !s ? '<b>Not seen on a managed switch or access point</b>'
      : `<b>${c.current ? '' : 'Last on '}${esc(where(s))}</b>`;
    const live = c.current ? '<span class="badge online">Now</span>' : `<span class="ns-ago">${c.last_seen ? ago(c.last_seen) : 'No date'}</span>`;
    const facts = [c.nickname && c.name ? c.name : '', c.dns.find(n => n !== c.name) || '', c.os].filter(Boolean).join(' · ');
    return `<details class="ns-client" data-client="${i}" ${open ? 'open' : ''}><summary>
        <span class="ns-who"><strong>${esc(title(c))}</strong><small><span class="mono">${esc(c.mac)}</span>${facts ? ' · ' + esc(facts) : ''}</small></span>
        <span class="ns-place">${place}<small>${esc([c.site, s && network(s)].filter(Boolean).join(' · '))}</small></span>
        <span class="ns-ip"><span class="mono">${esc(c.ip || 'No IP address')}</span>${then ? `<small>Had ${what} until ${esc(moment(then.last_seen))}</small>` : ''}</span>
        ${live}</summary>
      <div class="ns-body">${c.stays.length ? stays(c, limited) : `<p class="ns-note">${c.lease ? `Known from a DHCP lease for ${esc(c.lease.ip)}, last reported ${ago(c.lease.last_seen)}.` : 'Known by name only.'} It may sit behind a device Stratum does not manage.</p>`}
        ${c.current || !c.stays.length ? `<button type="button" data-drill="${i}">Everything about this client</button>` : ''}</div></details>`;
  }
  function drill(c) {
    const s = c.stays[0], row = {site:c.site, mac:c.mac, ip:c.ip, name:c.name, nickname:c.nickname, stamp:c.last_seen, kind:s?.kind || 'dhcp'};
    if (s) Object.assign(row, {where:where(s), detail:network(s), device:s.device, port:s.port, hostName:s.device_name || ''});
    clientDetail.open(siteClients.find?.(row.site,row.mac,row.ip) || row);
  }

  // ------------------------------------------------------------ the answer

  function vlans(data) {
    if (!data.vlans.length) return '';
    return `<section class="panel"><div class="panel-title"><h2>VLAN ${esc(data.text.replace(/\D/g, ''))} by site</h2></div>${table(['Site', 'Name', 'Subnet', 'Switches with access ports', 'Clients now', 'Earlier clients'], data.vlans.map(v => {
      const nets = data.subnets.filter(s => s.site === v.site);
      const names = [...new Set([...v.names, ...nets.map(s => s.name).filter(Boolean)])];
      return [esc(v.site), esc(names.join(', ') || '—'),
        nets.map(s => `<span class="mono">${esc(s.prefix)}</span>`).join('<br>') || '—',
        v.devices.slice(0, 6).map(d => `<button type="button" class="ap-link" data-device="${esc(d.id)}" data-interface="${esc(d.first[0])}" title="${esc(d.first.map(shortPort).join(', ') + (d.ports > d.first.length ? ' and more' : ''))}"><span>${esc(d.name)} · ${plural(d.ports, 'port')}</span></button>`).join('') + (v.devices.length > 6 ? `<small>and ${formatCount(v.devices.length - 6)} more</small>` : '') || '—',
        data.clients ? formatCount(v.clients) : '—', data.clients ? formatCount(v.earlier) : '—'];
    }))}</section>`;
  }
  function around(data) {
    const items = [];
    for (const n of data.notes || []) items.push(`<li>${icon('user')}<span><b>${esc(n.name)}</b><small>Noted for this address at ${esc(n.site)}${n.note ? ' · ' + esc(n.note) : ''}</small></span></li>`);
    for (const d of data.devices) items.push(`<li>${icon('switch')}<span><button type="button" class="ap-link" data-device="${esc(d.id)}"><span>${esc(d.name)}</span>${icon('right')}</button><small>Device in Stratum · <span class="mono">${esc(d.address)}</span> · ${esc(d.site)}</small></span></li>`);
    if (data.kind !== 'vlan') for (const s of data.subnets) items.push(`<li>${icon('topology')}<span><b class="mono">${esc(s.prefix)}</b><small>${esc(['Subnet', s.name, s.vlan && 'VLAN ' + s.vlan, s.gateway && 'gateway ' + s.gateway, s.site].filter(Boolean).join(' · '))}</small></span></li>`);
    return items.length ? `<section class="panel"><div class="panel-title"><h2>${data.subnets.length && data.kind !== 'vlan' ? data.devices.length ? 'Devices and subnets' : 'Subnets' : data.devices.length ? 'Devices' : 'Notes'}</h2></div><ul class="ns-around">${items.join('')}</ul></section>` : '';
  }
  function reach(data) {
    const since = data.recorded;
    if (!data.clients) return '';
    if (!since) return 'Stratum records places from now on. The first ones appear a few minutes after a switch or controller reports.';
    return `Checked every 2 minutes and kept for ${plural(data.days, 'day')}.${now() - since < data.days * 86400 ? ` Recorded since ${esc(moment(since))}.` : ''}`;
  }
  // Never claims more than the time places have been recorded for.
  function none(data) {
    const since = data.recorded && now() - data.recorded < data.days * 86400 ? `since ${moment(data.recorded)}` : `in the last ${plural(data.days, 'day')}`;
    return `No client with this ${{mac:'MAC address', ip:'IP address', vlan:'VLAN', network:'network'}[data.kind] || 'name'} was seen ${data.recorded ? since : 'yet'}.`;
  }
  function answer(data) {
    if (data.short) return `<p class="ns-note">Type at least two characters.</p>`;
    const list = data.clients || [];
    const other = data.devices.length + data.subnets.length + data.vlans.length + (data.notes?.length || 0) + (data.written?.length || 0);
    const count = data.total > list.length ? `The first ${formatCount(list.length)} of ${plural(data.total, 'client')}. Type more to narrow it down.` : plural(list.length, 'client');
    const clients = !data.clients ? `<section class="panel"><p class="ns-note">Clients need an administrator account, because the answers hold full MAC addresses and where people were. Devices, VLANs and subnets are shown.</p></section>`
      : list.length ? `<section class="panel"><div class="panel-title"><h2>Clients</h2><span class="ns-count">${count}</span></div><div class="ns-clients">${list.map((c, i) => card(c, data, i, state.open ? state.open.has(c.site + c.mac) : list.length === 1)).join('')}</div></section>`
      : other ? `<p class="ns-note">${esc(none(data))}</p>` : `<section class="panel">${empty('search', 'Nothing found', none(data))}</section>`;
    // The VLAN itself comes before the clients on it.
    const written = notesView.section(data.written);
    return data.kind === 'vlan' ? vlans(data) + written + clients + around(data) : list.length ? clients + around(data) + written : around(data) + written + clients;
  }

  // ------------------------------------------------------------ the page

  const form = `<div class="netsearch"><form class="ns-box" role="search"><label class="field">${icon('search')}<input type="search" id="ns-query" maxlength="120" autocomplete="off" spellcheck="false" aria-label="Search the network" placeholder="MAC address, IP address, host name or VLAN"></label><button type="submit" class="primary">Search</button></form>
    <p class="ns-hint">Every site at once. Part of a MAC address or name is enough, and <span class="mono">10.1.2.0/24</span> finds a whole network.</p><div id="ns-answer" aria-live="polite"></div><p class="ns-reach"></p></div>`;
  function draw(root) {
    const box = root.querySelector('#ns-answer');
    if (!box) return;
    const html = state.error ? `<section class="panel">${empty('warning', 'The search did not work', state.error)}</section>`
      : state.data ? answer(state.data) : state.busy ? '<p class="ns-note">Searching…</p>' : '';
    box.classList.toggle('busy', state.busy);
    if (box.held !== html) {
      box.held = html;
      box.innerHTML = html;
      for (const d of box.querySelectorAll('[data-client]')) d.ontoggle = () => {
        state.open = new Set([...box.querySelectorAll('[data-client][open]')].map(x => { const c = state.data.clients[x.dataset.client]; return c.site + c.mac }));
      };
      notesView.links(box, state.data?.written);
      for (const b of box.querySelectorAll('[data-drill]')) b.onclick = () => drill(state.data.clients[b.dataset.drill]);
    }
    root.querySelector('.ns-reach').innerHTML = state.data && !state.error ? reach(state.data) : '';
  }
  async function find(root, quiet = false) {
    clearTimeout(timer);
    const q = state.q.trim(), id = ++generation;
    if (!quiet) state.open = null;
    if (!q) { Object.assign(state, {data:null, asked:'', error:'', busy:false}); return draw(root) }
    state.busy = !quiet;
    draw(root);
    let data = null, error = '';
    try {
      const [found, written] = await Promise.all([ask(q), notesView.matching(q)]);
      data = found && {...found, written};
    } catch (e) { error = e.message }
    if (id !== generation) return;
    // A refresh that fails leaves the answer that is on the screen.
    if (!quiet || data) Object.assign(state, {data, error});
    Object.assign(state, {asked:q, at:Date.now(), busy:false});
    if (page === 'search') draw(root);
  }
  async function show(root) {
    if (state.scope !== tenant) { generation++; Object.assign(state, {data:null, asked:'', error:'', busy:false, scope:tenant, open:null}) }
    if (!root.querySelector('.netsearch')) {
      root.innerHTML = form;
      const input = root.querySelector('#ns-query');
      input.value = state.q;
      input.oninput = () => { state.q = input.value; clearTimeout(timer); timer = setTimeout(() => find(root), 350) };
      root.querySelector('form').onsubmit = e => { e.preventDefault(); find(root) };
      root.querySelector('#ns-answer').held = null;
      input.focus({preventScroll:true});
      draw(root);
    }
    if (state.q.trim() !== state.asked && !state.busy) return find(root);
    if (state.asked && Date.now() - state.at > 60000) return find(root, true);
  }
  function open(q) {
    state.q = q;
    if (page === 'search' && $('ns-query')) { $('ns-query').value = q; return find($('operations-view')) }
    navigate('search');
  }

  // ------------------------------------------------------------ the Ctrl+K box

  let quick = 0;
  function entry(glyph, text, hint, run) {
    const b = document.createElement('button');
    b.innerHTML = icon(glyph) + `<span>${esc(text)}</span><small>${esc(hint)}</small>`;
    b.onclick = () => { $('palette').close(); run() };
    return b;
  }
  // Adds to the commands and devices that already fit: up to five clients, then the page.
  function suggest(list, q) {
    const id = ++quick;
    if (!q || !accessible('search')) return false;
    const every = entry('search', `Search the network for “${q}”`, 'MAC, IP, name or VLAN', () => open(q));
    list.append(every);
    if (q.length < 3 || !(admin || preview())) return true;
    setTimeout(async () => {
      if (id !== quick || !$('palette').open) return;
      let data;
      try { data = await ask(q, 5) } catch { return }
      if (id !== quick || !every.isConnected || !data?.clients) return;
      for (const c of data.clients.slice(0, 5)) {
        const s = c.stays[0];
        every.before(entry(s?.kind === 'wireless' ? 'wifi' : 'user', title(c),
          s ? `${c.current ? '' : 'Last on '}${where(s)} · ${c.site}` : `${c.ip || c.mac} · ${c.site}`, () => open(c.mac)));
      }
      // The first client answers the question better than the link to the page.
      if (every.classList.contains('current') && every !== list.firstElementChild) {
        every.classList.remove('current');
        list.firstElementChild.classList.add('current');
      }
    }, 250);
    return true;
  }
  // One client opened from somewhere else (Operations › Notes), with where it is now.
  async function client(site, mac, name) {
    const data = preview() ? null : await ask(mac, 5).catch(() => null);
    const found = data?.clients?.find(c => c.site === site);
    return found ? drill(found) : clientDetail.open({site, mac, name, kind:'dhcp'});
  }
  return {page:show, open, suggest, client};
})();
operationsPages.search = netSearch.page;
