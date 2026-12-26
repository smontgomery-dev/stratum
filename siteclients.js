'use strict';

// Clients: the one place for every client, wired and wireless, at the chosen site.
// Wired rows come from the switches' latest MAC tables (GET /wired, administrators only);
// wireless rows come from the controllers' latest AP reports (GET /wireless/clients).
// One row per MAC: a station that a controller reports is listed as wireless, even though
// its MAC is also learned on the AP's switch port. A wired MAC seen on several ports keeps
// the most direct sighting (monitor.explain ranks them).
// DHCP and DNS servers (GET /clients/identities, client_identity.py) fill in missing IP
// addresses and names, add a likely device type, and list leased clients no managed switch
// or AP reports. Clicking a client opens its drill-down (clientdetail.js), where site
// administrators can give it a nickname. Nicknames (client_aliases, keyed by site and MAC)
// come with the identities; they show above the reported name and match in the search.
// POST /clients/facts (client_profile.py) adds who made each client, from its MAC address,
// and the user signed in on it, from the Authentication section.
// Running virtual machines come from the virtualization hosts (virtualView.hosts), one row per
// connected network adapter. The host knows the machine, so its row replaces the wired
// sighting of the same MAC on the physical switch.
// The search term stays in the page: MACs and hostnames never go into the URL.
const siteClients = (() => {
  const esc = escapeText;
  const size = 50;
  const state = {q:'',kind:'',ssid:'',sort:'name'};
  let data = null, key = '', loading = null, start = 0, held = '', tried = '', triedAt = 0;
  const mayReadWired = () => admin || preview();
  const flat = mac => String(mac || '').toLowerCase().replace(/[^0-9a-f]/g,'');
  const view = () => $('site-clients-view');
  const switches = () => scoped().filter(d=>!isController(d) && !isHost(d));
  const controllers = () => scoped().filter(isController);
  const fresh = d => ['online','partial'].includes(status(d));
  const scopeKey = () => JSON.stringify([tenant,$('site').value,admin,scoped().map(d=>d.id+':'+d.latest.stamp)]);
  // Sort IPv4 numerically and keep clients without an address last.
  function ipKey(ip) {
    if (!ip) return '~';
    const parts = String(ip).split('.');
    return parts.length===4 && parts.every(p=>/^\d{1,3}$/.test(p)) ? parts.map(p=>p.padStart(3,'0')).join('.') : String(ip).toLowerCase();
  }
  const quality = rssi => !Number.isInteger(rssi) ? 'unknown' : rssi >= -67 ? 'good' : rssi >= -75 ? 'fair' : 'weak';
  const bars = rssi => !Number.isInteger(rssi) || rssi >= -67 ? 3 : rssi >= -75 ? 2 : 1;

  // Connection status: an Ethernet cable for wired clients, Wi-Fi arcs for wireless ones.
  // The arcs fill with the reported signal; without a reading all three are lit.
  function badge(r) {
    if (r.kind==='dhcp') return `<span class="conn dhcp" title="${esc('Reported only by the DHCP server. It may sit behind an unmanaged switch, a phone or another network.')}">
      <svg viewBox="0 0 24 24" aria-hidden="true" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round">
        <path d="M4 4h16v6H4zM4 14h16v6H4zM8 7h.01M8 17h.01"/></svg><span>DHCP</span></span>`;
    if (r.kind==='virtual') return `<span class="conn virtual" title="${esc('Virtual machine on '+r.hostName)}">
      <svg viewBox="0 0 24 24" aria-hidden="true" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round">
        <path d="M3 4h18v13H3zM8 21h8M12 17v4"/><path d="m12 6.500 3.500 1.900v3.900L12 14.200l-3.500-1.900V8.400zM8.500 8.400l3.500 1.900 3.500-1.900M12 10.300v3.900"/></svg><span>Virtual</span></span>`;
    if (r.kind==='wired') return `<span class="conn wired" title="${esc('Wired · '+r.why.label+'. '+r.why.reason)}">
      <svg viewBox="0 0 24 24" aria-hidden="true" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round">
        <path d="M7 3h10v7l-2 2H9l-2-2z"/><path d="M9.5 3v3M12 3v3M14.5 3v3"/><path d="M12 12v4c0 3-2 5-5 5H4"/></svg><span>Wired</span></span>`;
    const n = bars(r.rssi), tone = quality(r.rssi);
    const arcs = ['M8.8 14.8a4.5 4.5 0 0 1 6.4 0','M5.6 11.6a9 9 0 0 1 12.8 0','M2.4 8.4a13.5 13.5 0 0 1 19.2 0'];
    const label = 'Wireless'+(r.ssid ? ' · '+r.ssid : '')+(Number.isInteger(r.rssi) ? ' · '+r.rssi+' dBm' : '');
    return `<span class="conn wireless ${tone}" title="${esc(label)}">
      <svg viewBox="0 0 24 24" aria-hidden="true" fill="none" stroke-width="2" stroke-linecap="round">
        <circle cx="12" cy="18.5" r="1.6" fill="currentColor" stroke="none"/>
        ${arcs.map((d,i)=>`<path d="${d}" stroke="currentColor" ${i<n?'':'opacity=".25"'}/>`).join('')}</svg><span>Wireless</span></span>`;
  }

  const place = () => JSON.stringify([tenant,$('site').value,admin]);
  // The network diagram draws the same rows. It gets them once they belong to the open site,
  // and asks again when a device reports, or at the next refresh after a failed read.
  function snapshot() {
    const k = scopeKey();
    if (k!==key && (k!==tried || Date.now()-triedAt>refreshEvery-1000)) { tried = k; triedAt = Date.now(); load() }
    return data && held===place() ? data : null;
  }
  async function load() {
    const k = scopeKey(), at = place();
    if (k===key && (data || loading)) return;
    key = k;
    const site = encodeURIComponent($('site').value);
    const readWired = mayReadWired() && switches().length>0;
    const request = loading = Promise.allSettled([
      controllers().length ? api('wireless/clients?site='+site) : Promise.resolve({clients:[],total:0,controllers:[]}),
      readWired ? api('wired?site='+site) : Promise.resolve({}),
      api('clients/identities?site='+site),virtualView.hosts()]);
    const [wireless,wired,known,hosts] = await request;
    if (loading!==request) return;
    loading = null;
    held = at;
    data = combine(wireless.status==='fulfilled' ? wireless.value : null, wired.status==='fulfilled' ? wired.value : null,readWired,hosts.value ?? null);
    enrich(data,known.status==='fulfilled' ? known.value : null);
    nicknames(data,known.status==='fulfilled' ? known.value?.aliases : null);
    if (wireless.status==='rejected' || wired.status==='rejected' || !hosts.value) key = '';
    if (page==='site-clients') draw();
    if (page==='diagram') diagramPage();
    facts(data);
  }
  // Who made each client and who is signed in on it (client_profile.py). The list is
  // already on screen: these fill in when they arrive. Vendors come from full MAC
  // addresses, so viewers (shortened addresses) get users only.
  async function facts(result) {
    const macs = [...new Set(result.rows.map(r=>r.mac).filter(m=>m && !String(m).startsWith('••')))].slice(0,5000);
    let known;
    try {
      known = preview() ? window.previewData('clients/facts?q='+encodeURIComponent(JSON.stringify(macs)),tenant) : await api('clients/facts',{site:$('site').value,macs});
    } catch { return }
    if (data!==result || !known) return;
    const users = new Map(), byIp = new Map();
    for (const u of known.users || []) {
      users.set(aliasKey(u.site,u.mac),u);
      if (u.ip && u.active) byIp.set(u.site+'|'+u.ip,u);
    }
    const held = new Set((known.quarantined || []).map(q=>aliasKey(q.site,q.mac)));
    for (const r of result.rows) {
      const site = r.site || $('site').value;
      r.held = !!r.mac && held.has(aliasKey(site,r.mac));
      // The maker of the device when something names it, else of its network adapter.
      const v = (r.mac && known.vendors?.[r.mac]) || {};
      r.vendor = v.name || (v.adapter ? v.adapter+' adapter' : null);
      r.vendorNote = v.name ? vendorHow[v.source]+(v.level==='possible' ? '. A weak clue: it may be wrong' : '')+(v.private ? '. Its MAC address is private (randomized)' : '')
        : v.adapter ? 'Who made the network adapter. Nothing says who made the device around it' : '';
      r.vendorUnsure = !!v.name && v.level==='possible';
      r.privateMac = !!v.private;
      const u = (r.mac && users.get(aliasKey(site,r.mac))) || (r.ip && byIp.get(site+'|'+r.ip)) || null;
      r.user = u?.user || null;
      r.userActive = !!u?.active;
      r.search += ' '+[r.vendor,r.privateMac ? 'private randomized' : null,r.user].filter(Boolean).join(' ').toLowerCase();
    }
    result.users = result.rows.some(r=>r.user);
    if (page==='site-clients') draw();
  }
  const vendorHow = {mac:'From its MAC address, in the IEEE registry',dhcp:'From how it names itself to the DHCP server',system:'From the operating system it behaves like',
    hostname:'From its host name',advertised:'From what it tells the switch over CDP or LLDP',host:'From its virtualization host'};
  // The row of a client that is in the list, for a profile opened from somewhere else.
  function find(site,mac,ip) {
    if (!data || held!==place()) return null;
    const full = mac && !String(mac).startsWith('••');
    return data.rows.find(r=>(!site || !r.site || r.site===site) && (full ? flat(r.mac)===flat(mac) : ip && r.ip===ip)) || null;
  }

  function combine(wireless,wired,readWired,hosts) {
    const rows = [];
    const seen = new Set();
    for (const c of wireless?.clients || []) {
      if (c.mac && !c.mac.startsWith('••')) seen.add(flat(c.mac));
      rows.push({kind:'wireless',name:c.hostname,ip:c.ip,mac:c.mac,site:c.site,stamp:c.stamp,ssid:c.ssid,rssi:c.rssi,
        where:c.ap_name || 'Access point',
        detail:[c.ssid,[c.band,c.channel ? 'ch '+c.channel : null].filter(Boolean).join(' '),Number.isInteger(c.rssi) ? c.rssi+' dBm' : null].filter(Boolean).join(' · '),
        ap:c.ap_id,controller:c.controller,station:c.id,down:c.tx_bps ?? null,up:c.rx_bps ?? null,
        search:[c.hostname,c.ip,c.mac,flat(c.mac),c.ssid,c.band,c.ap_name,c.controller_name,c.site,'wireless wi-fi wifi'].join(' ').toLowerCase()});
    }
    for (const h of hosts || []) for (const vm of h.current && h.report?.vms || []) {
      if (vm.power!=='on') continue;
      for (const n of vm.nics) {
        const full = n.mac && !n.mac.startsWith('••');
        // A machine that is moving can be reported by two hosts.
        if (!n.connected || full && seen.has(flat(n.mac))) continue;
        if (full) seen.add(flat(n.mac));
        const vlan = virtualView.vlanName(n.vlan);
        rows.push({kind:'virtual',name:vm.name,ip:n.ips.find(i=>!i.includes(':')) || n.ips[0] || (vm.nics.length===1 ? vm.ip : null),mac:n.mac,site:h.site,stamp:h.stamp,
          where:h.name+(n.switch ? ' · '+n.switch : ''),
          detail:[n.portgroup,vlan === n.portgroup ? null : vlan,vm.nics.length>1 ? n.label : null].filter(Boolean).join(' · '),
          host:h.id,hostName:h.name,vm:vm.id,nic:n.key,vlan:n.vlan,vlanLabel:vlan || n.portgroup,guest:vm.guest,down:n.rx_bps ?? null,up:n.tx_bps ?? null,
          search:[vm.name,vm.hostname,vm.ip,...n.ips,n.mac,flat(n.mac),vm.guest,h.name,h.site,n.switch,n.portgroup,vlan,'virtual machine vm'].join(' ').toLowerCase()});
      }
    }
    const best = new Map();
    const list = switches();
    const missing = [];
    let reporting = 0;
    for (const d of list) {
      const report = wired?.[d.id];
      if (!monitor.valid(d,report)) {
        missing.push(d);
        continue;
      }
      reporting++;
      const ports = new Map((d.latest.ports || []).map(p=>[p.port,p]));
      for (const e of report.entries || []) {
        const id = flat(e.mac);
        if (!id || seen.has(id)) continue;
        const why = monitor.explain(d,ports.get(e.port),e);
        const held = best.get(id);
        if (!held || why.rank<held.why.rank) best.set(id,{d,e,p:ports.get(e.port),why});
      }
    }
    // A switch counts traffic per port, so a port with several clients has only a shared rate.
    // What the port sends is what the client downloads.
    const onPort = new Map(), slot = (d,e) => JSON.stringify([d.id,e.port]);
    for (const {d,e} of best.values()) onPort.set(slot(d,e),(onPort.get(slot(d,e)) || 0)+1);
    for (const {d,e,p,why} of best.values()) {
      const port = e.port==null ? '' : shortPort(e.port);
      const direct = ['learned','advertised','switch'].includes(why.kind);
      rows.push({kind:'wired',name:e.name,ip:e.ip,mac:e.mac,site:d.site,stamp:d.latest.stamp,
        where:d.name+(port ? ' · '+port : ''),
        detail:[e.vlan!=null && e.vlan!=='' ? 'VLAN '+e.vlan : null,p?.description,direct ? null : why.label].filter(Boolean).join(' · '),
        device:d.id,port:e.port,vlan:e.vlan,why,down:p?.tx_bps ?? null,up:p?.rx_bps ?? null,
        shared:Math.max(onPort.get(slot(d,e)),p?.mac_count || 0),
        search:[e.name,e.ip,e.mac,flat(e.mac),d.name,d.site,e.port,port,'vlan '+e.vlan,p?.description,why.label,'wired ethernet'].join(' ').toLowerCase()});
    }
    return {rows,wireless:!!wireless,wired:!!wired,readWired,reporting,missing,switches:list.length,
      hosts,hostCount:scoped().filter(isHost).length,
      controllers:(wireless?.controllers || []),total:wireless?.total ?? 0,shown:wireless?.clients?.length ?? 0};
  }

  // Add what the site's DHCP and DNS servers know. A row keeps what its switch or controller
  // reported; DHCP only fills gaps. Matched by MAC, or by IP for viewers (shortened MACs).
  function enrich(result,known) {
    result.dhcp = known;
    if (!known) return;
    const byMac = new Map(), byIp = new Map();
    for (const i of known.identities || []) {
      if (i.mac && !i.mac.startsWith('••')) byMac.set(i.site+'|'+flat(i.mac),i);
      if (i.ip && i.active) byIp.set(i.site+'|'+i.ip,i);
    }
    const used = new Set();
    for (const r of result.rows) {
      const site = r.site || $('site').value;
      const i = (r.mac && !String(r.mac).startsWith('••') && byMac.get(site+'|'+flat(r.mac))) || (r.ip && byIp.get(site+'|'+r.ip));
      if (!i) continue;
      used.add(i);
      if (!r.ip && i.ip) { r.ip = i.ip; r.ipFrom = 'DHCP' }
      if (!r.name && (i.hostname || i.dns)) { r.name = i.hostname || i.dns; r.nameFrom = 'DHCP' }
      Object.assign(r,{dns:i.dns,os:i.os,category:i.category,confidence:i.confidence});
      r.search += ' '+[i.hostname,i.dns,i.ip,i.os,i.category].filter(Boolean).join(' ').toLowerCase();
    }
    // Leased clients that no managed switch or AP reports. Only when every source could be
    // read, so a client is never shown as DHCP-only just because a report was missing.
    const complete = (!result.switches || (result.readWired && result.wired && !result.missing.length)) && (result.wireless || !controllers().length) &&
      (!result.hostCount || (result.hosts?.length===result.hostCount && result.hosts.every(h=>h.current && h.report?.vms)));
    if (!complete) return;
    const seen = new Set(result.rows.map(r=>flat(r.mac)).filter(Boolean));
    for (const i of known.identities || []) {
      if (used.has(i) || !i.active || (i.mac && seen.has(flat(i.mac)))) continue;
      if ($('site').value && i.site!==$('site').value) continue;
      result.rows.push({kind:'dhcp',name:i.hostname || i.dns,ip:i.ip,mac:i.mac,site:i.site,stamp:i.last_seen,dns:i.dns,
        os:i.os,category:i.category,confidence:i.confidence,where:'Not on a managed switch or access point',
        detail:'DHCP lease'+(i.state ? ' · '+i.state : ''),
        search:[i.hostname,i.dns,i.ip,i.mac,flat(i.mac),i.os,i.category,i.site,'dhcp lease'].filter(Boolean).join(' ').toLowerCase()});
    }
  }

  // Viewers get shortened MACs for both the rows and the nicknames, so the last three
  // bytes still pair them up; administrators match on the full address.
  const aliasKey = (site,mac) => (site || '')+'|'+flat(mac);
  function nicknames(result,aliases) {
    const named = new Map((aliases || []).map(a=>[aliasKey(a.site,a.mac),a.name]));
    for (const r of result.rows) r.nickname = r.mac ? named.get(aliasKey(r.site || $('site').value,r.mac)) || null : null;
  }
  // After a save in the drill-down: update the rows in place, no reload needed.
  function setNickname(site,mac,name) {
    for (const r of data?.rows || []) if (r.mac && aliasKey(r.site || $('site').value,r.mac)===aliasKey(site,mac)) r.nickname = name || null;
    if (page==='site-clients') draw();
  }
  const searchText = r => r.nickname ? r.search+' '+r.nickname.toLowerCase() : r.search;

  function filtered() {
    const q = state.q.trim().toLowerCase();
    const rows = (data?.rows || []).filter(r=>(!state.kind || (state.kind==='noip' ? !r.ip : state.kind==='held' ? r.held : r.kind===state.kind)) &&
      (!state.ssid || r.ssid===state.ssid) && (!q || monitor.matches(searchText(r),q)));
    const label = r => r.nickname || r.name || r.ip || r.mac || '';
    const by = {
      name:(a,b)=>(!(a.nickname || a.name)-!(b.nickname || b.name)) || collator.compare(label(a),label(b)),
      ip:(a,b)=>collator.compare(ipKey(a.ip),ipKey(b.ip)) || by.name(a,b),
      mac:(a,b)=>collator.compare(flat(a.mac),flat(b.mac)),
      vendor:(a,b)=>(!a.vendor-!b.vendor) || collator.compare(a.vendor || '',b.vendor || '') || by.name(a,b),
      user:(a,b)=>(!a.user-!b.user) || collator.compare(a.user || '',b.user || '') || by.name(a,b),
      where:(a,b)=>collator.compare(a.where,b.where) || by.name(a,b),
      signal:(a,b)=>(a.kind==='wireless' ? a.rssi ?? -999 : 1)-(b.kind==='wireless' ? b.rssi ?? -999 : 1) || by.name(a,b)
    };
    return rows.sort(by[state.sort]);
  }
  const option = (value,label,current) => `<option value="${esc(value)}" ${value===current?'selected':''}>${esc(label)}</option>`;
  function notes() {
    if (!data) return 'Reading switch and controller reports…';
    const out = [];
    if (data.switches) {
      if (!data.readWired) out.push('Wired clients need an administrator account.');
      else if (!data.wired) out.push('Could not read switch MAC tables. Retrying on refresh.');
      else {
        out.push(`${data.reporting} of ${data.switches} ${data.switches===1?'switch':'switches'} reporting a MAC table.`);
        // Say why a switch adds no wired clients, so an empty list is never a mystery.
        const why = data.missing.slice(0,3).map(d=>d.name+' ('+(!fresh(d) ? 'no current poll' : d.latest.learned_count==null ? 'its last poll returned no MAC table' : 'report not ready yet')+')');
        if (why.length) out.push('No wired clients from '+why.join(', ')+(data.missing.length>3 ? ' and '+(data.missing.length-3)+' more' : '')+'.');
      }
    }
    const list = controllers();
    if (list.length) {
      const current = data.controllers.filter(c=>c.current).length;
      out.push(!data.wireless ? 'Could not read controller reports.' :
        `${current} of ${list.length} ${list.length===1?'controller':'controllers'} reporting`+
        (current<list.length ? '. Wireless clients appear after the controller’s next successful poll.' : '.'));
    }
    if (data.hostCount) {
      const current = (data.hosts || []).filter(h=>h.current && h.report?.vms).length;
      out.push(!data.hosts ? 'Could not read the virtual hosts. Retrying on refresh.' :
        `${current} of ${data.hostCount} virtual ${data.hostCount===1?'host':'hosts'} reporting. Virtual machines are listed while they run.`);
    }
    if (data.total>data.shown) out.push(`Wireless list shows the first ${formatCount(data.shown)} of ${formatCount(data.total)}.`);
    if (!admin && !preview() && data.wireless) out.push('MAC addresses are shortened for viewers.');
    const servers = data.dhcp?.servers || 0;
    if (servers) out.push(`IP addresses, names and device types also come from ${servers} DHCP/DNS ${servers===1?'agent':'agents'}.`);
    if (data.rows.some(r=>r.kind==='wired' && !r.ip)) out.push('Wired IP addresses come from the switch ARP tables, '+(servers ? 'the DHCP server' : 'a DHCP/DNS agent once installed (Overview › Stratum Sensors)')+' and the firewall DHCP log (Security → Firewall logs). A switch that does not route knows only its gateway.');
    return out.join(' ');
  }
  function draw() {
    const root = view();
    if (!scoped().length) {
      root.innerHTML = `<div class="panel">${empty('ports','No devices in this view','Clients appear after switches or wireless controllers are enrolled and polled.')}</div>`;
      return;
    }
    const all = data?.rows || [];
    const rows = filtered();
    if (start>=rows.length) start = 0;
    const count = k => all.filter(r=>r.kind===k).length;
    const stats = [['','Clients',all.length],['wired','Wired',count('wired')],['wireless','Wireless',count('wireless')],
      ...(count('virtual') ? [['virtual','Virtual machines',count('virtual')]] : []),
      ...(count('dhcp') ? [['dhcp','DHCP only',count('dhcp')]] : []),['noip','No IP reported',all.filter(r=>!r.ip).length],...(all.some(r=>r.held) ? [['held','In quarantine',all.filter(r=>r.held).length]] : [])];
    const ssids = [...new Set(all.map(r=>r.ssid).filter(Boolean))].sort(collator.compare);
    if (state.ssid && data && !ssids.includes(state.ssid)) state.ssid = '';
    const site = $('site').value;
    const showSite = !site;
    const html = `<section class="panel wclients site-clients">
      <div class="panel-title"><h2>${objectIcon('clients')} ${esc(site ? 'Clients at '+site : 'Clients at every site')}</h2></div>
      <div class="wclient-stats">${stats.map(([k,label,n])=>`<button class="metric" data-skind="${k}" aria-pressed="${!!k && state.kind===k}"><span>${esc(label)}</span><strong>${formatCount(data ? n : null)}</strong></button>`).join('')}</div>
      <div class="wclient-tools">
        <div class="field filter">${icon('search')}<input id="sclient-search" type="search" maxlength="120" autocomplete="off"
          aria-label="Search clients" placeholder="Nickname, name, user, IP${admin||preview()?', MAC, vendor':''}, device type, switch, port, AP or SSID"></div>
        <select id="sclient-kind" aria-label="Kind of client">${[['','All clients'],['wired','Wired only'],['wireless','Wireless only'],['virtual','Virtual machines only'],['dhcp','DHCP only'],['noip','No IP reported'],['held','In quarantine']].map(([k,v])=>option(k,v,state.kind)).join('')}</select>
        ${ssids.length ? `<select id="sclient-ssid" aria-label="Filter by SSID">${option('','All SSIDs',state.ssid)}${ssids.map(s=>option(s,s,state.ssid)).join('')}</select>` : ''}
        <select id="sclient-sort" aria-label="Sort clients">${[['name','Sort by name'],['ip','Sort by IP address'],['mac','Sort by MAC address'],...(admin||preview() ? [['vendor','Sort by vendor']] : []),...(data?.users ? [['user','Sort by user']] : []),['where','Sort by connection'],['signal','Weakest signal first']].map(([k,v])=>option(k,v,state.sort)).join('')}</select>
      </div>
      <p class="wclient-meta" role="status">${esc(notes())}</p>
      <div class="wclient-list"></div>
      <div class="discovery-foot" ${rows.length>size?'':'hidden'}><small>${start+1}–${Math.min(start+size,rows.length)} of ${formatCount(rows.length)}</small>
        <button data-spage="-1" ${start?'':'disabled'}>Previous</button><button data-spage="1" ${start+size<rows.length?'':'disabled'}>Next</button></div>
    </section>`;
    const focus = document.activeElement?.id;
    if (root.dataset.html!==html) {
      root.dataset.html = html;
      root.innerHTML = html;
      const input = $('sclient-search');
      input.value = state.q;
      if (focus==='sclient-search') { input.focus(); input.setSelectionRange(input.value.length,input.value.length) }
    }
    const batch = rows.slice(start,start+size);
    // Wired rows open the switch port; wireless rows open the client's signal history.
    const open = r => r.kind==='wired'
      ? `data-device="${esc(r.device)}" ${r.port==null?'':`data-interface="${esc(r.port)}"`}`
      : r.station ? `data-station="${esc(r.station)}" data-controller="${esc(r.controller)}"` : '';
    const where = r => r.kind==='dhcp' ? `<span>${esc(r.where)}</span><small>${esc(r.detail || null)}</small>` : (r.kind==='virtual'
      ? `<button class="ap-link" data-goto-vm="${esc(r.vm)}" data-vm-host="${esc(r.host)}"><span>${esc(r.where)}</span></button>` : r.kind==='wired'
      ? `<button class="ap-link" ${open(r)}><span>${esc(r.where)}</span></button>`
      : r.ap ? `<button class="ap-link" data-ap="${esc(r.ap)}" data-controller="${esc(r.controller)}"><span>${esc(r.where)}</span></button>` : `<span>${esc(r.where)}</span>`)+
      `<small>${esc(r.detail || null)}</small>`;
    // The client opens its drill-down; "Connected to" still opens the switch port or AP.
    const kind = r => r.guest ? `<small class="client-kind" title="Guest system reported by the virtual host">${esc(r.guest)}</small>` : r.os ? `<small class="client-kind" title="${esc('Likely '+r.os+(r.confidence ? ' ('+r.confidence+'% sure)' : ''))}">${esc(r.os)}</small>` : '';
    const noted = r => r.mac ? notesView.mark('client',r.site || $('site').value,r.mac) : '';
    // A nickname leads; the name the network reports stays underneath it.
    const label = r => r.nickname
      ? `<button class="ap-link client-open" data-drill="${start+batch.indexOf(r)}"><span class="client-nickname" title="Nickname">${esc(r.nickname)}</span>${noted(r)}${icon('right')}</button>`+
        `<small class="client-reported" title="Name the network reports">${esc(r.name || 'No name reported')}</small>${kind(r)}`
      : `<button class="ap-link client-open" data-drill="${start+batch.indexOf(r)}"><span>${esc(r.name || 'No name reported')}</span>${noted(r)}${icon('right')}</button>${kind(r)}`;
    const name = r => label(r)+(r.held ? '<span class="badge error client-held">In quarantine</span>' : '');
    // The vendor sits under the MAC address it comes from. A private address has none.
    const mac = r => r.mac ? `<button class="ap-link mono" data-drill="${start+batch.indexOf(r)}">${esc(r.mac)}</button>`+
      (r.vendor ? `<small class="client-vendor" title="${esc(r.vendorNote)}">${esc(r.vendor)}${r.vendorUnsure ? ' (possibly)' : ''}${r.privateMac ? ' · private address' : ''}</small>`
        : r.privateMac ? '<small class="client-vendor" title="The device made this address up for this network, so it does not name a manufacturer">Private address</small>' : '')
      : `<span class="mono">${esc(null)}</span>`;
    const user = r => r.user ? `<span class="client-user">${esc(r.user)}</span><small class="client-vendor">${r.userActive ? 'Signed in' : 'Last to sign in'}</small>` : '<span class="mono">—</span>';
    const withUsers = !!data?.users;
    const body = !data ? '' : batch.length ? table(['Connection','Client',...(withUsers?['User']:[]),'IP address','MAC address','Connected to',...(showSite?['Site']:[]),'Last poll'],batch.map(r=>[
      badge(r),name(r),...(withUsers?[user(r)]:[]),`<span class="mono" ${r.ipFrom ? 'title="From the DHCP server"' : ''}>${esc(r.ip || null)}</span>`,mac(r),
      `<span class="client-where">${where(r)}</span>`,...(showSite?[esc(r.site)]:[]),`<time title="${date(r.stamp)}">${date(r.stamp)}</time>`
    ])) : empty('search',all.length ? 'No matching clients' : 'No clients reported',
      all.length ? 'Try a different search or filter.' : 'Clients appear once a switch reports its MAC table or a controller reports its stations. The note above says which devices have not reported yet.');
    const area = root.querySelector('.wclient-list');
    if (area.dataset.html!==body) { area.dataset.html = body; area.innerHTML = body }
  }
  function show() {
    draw();
    load();
  }
  // Old links to Wired clients and Wireless › Clients open here with that filter.
  function preset(kind) {
    state.kind = kind;
    start = 0;
  }
  view().addEventListener('input',e=>{
    if (e.target.id==='sclient-search') { state.q = e.target.value; start = 0; draw() }
  });
  view().addEventListener('change',e=>{
    const field = {'sclient-kind':'kind','sclient-ssid':'ssid','sclient-sort':'sort'}[e.target.id];
    if (field) { state[field] = e.target.value; start = 0; draw() }
  });
  view().addEventListener('click',e=>{
    // A client's name, its MAC or anywhere else on its row opens the drill-down.
    const row = !e.target.closest('button,a,input,select,label') && !getSelection().toString() ? e.target.closest('.wclient-list tbody tr') : null;
    const drill = (e.target.closest('[data-drill]') || row?.querySelector('[data-drill]'))?.dataset.drill;
    if (drill!==undefined) {
      const r = filtered()[Number(drill)];
      if (r) clientDetail.open(r);
      return;
    }
    const step = e.target.closest('[data-spage]')?.dataset.spage;
    if (step) { start = Math.max(0,start+Number(step)*size); draw(); view().querySelector('.wclient-list').scrollIntoView({block:'nearest'}) }
    const k = e.target.closest('[data-skind]')?.dataset.skind;
    if (k!==undefined) {
      state.kind = state.kind===k ? '' : k;
      start = 0;
      draw();
    }
  });
  // Read again, for example after a DHCP server is added or removed.
  function refresh() {
    key = '';
    if (page==='site-clients') load();
  }
  return {page:show,preset,refresh,setNickname,snapshot,find,refreshFacts:()=>{ if (data) facts(data) }};
})();
