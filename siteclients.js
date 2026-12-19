'use strict';

// Clients: the one place for every client, wired and wireless, at the chosen site.
// Wired rows come from the switches' latest MAC tables (GET /wired, administrators only);
// wireless rows come from the controllers' latest AP reports (GET /wireless/clients).
// One row per MAC: a station that a controller reports is listed as wireless, even though
// its MAC is also learned on the AP's switch port. A wired MAC seen on several ports keeps
// the most direct sighting (monitor.explain ranks them).
// The search term stays in the page: MACs and hostnames never go into the URL.
const siteClients = (() => {
  const esc = escapeText;
  const size = 50;
  const state = {q:'',kind:'',ssid:'',sort:'name'};
  let data = null, key = '', loading = null, start = 0;
  const mayReadWired = () => admin || preview();
  const flat = mac => String(mac || '').toLowerCase().replace(/[^0-9a-f]/g,'');
  const view = () => $('site-clients-view');
  const switches = () => scoped().filter(d=>!isController(d));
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

  async function load() {
    const k = scopeKey();
    if (k===key && (data || loading)) return;
    key = k;
    const site = encodeURIComponent($('site').value);
    const readWired = mayReadWired() && switches().length>0;
    const request = loading = Promise.allSettled([
      controllers().length ? api('wireless/clients?site='+site) : Promise.resolve({clients:[],total:0,controllers:[]}),
      readWired ? api('wired?site='+site) : Promise.resolve({})]);
    const [wireless,wired] = await request;
    if (loading!==request) return;
    loading = null;
    data = combine(wireless.status==='fulfilled' ? wireless.value : null, wired.status==='fulfilled' ? wired.value : null,readWired);
    if (wireless.status==='rejected' || wired.status==='rejected') key = '';
    if (page==='site-clients') draw();
  }

  function combine(wireless,wired,readWired) {
    const rows = [];
    const seen = new Set();
    for (const c of wireless?.clients || []) {
      if (c.mac && !c.mac.startsWith('••')) seen.add(flat(c.mac));
      rows.push({kind:'wireless',name:c.hostname,ip:c.ip,mac:c.mac,site:c.site,stamp:c.stamp,ssid:c.ssid,rssi:c.rssi,
        where:c.ap_name || 'Access point',
        detail:[c.ssid,[c.band,c.channel ? 'ch '+c.channel : null].filter(Boolean).join(' '),Number.isInteger(c.rssi) ? c.rssi+' dBm' : null].filter(Boolean).join(' · '),
        ap:c.ap_id,controller:c.controller,station:c.id,
        search:[c.hostname,c.ip,c.mac,flat(c.mac),c.ssid,c.band,c.ap_name,c.controller_name,c.site,'wireless wi-fi wifi'].join(' ').toLowerCase()});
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
    for (const {d,e,p,why} of best.values()) {
      const port = e.port==null ? '' : shortPort(e.port);
      const direct = ['learned','advertised','switch'].includes(why.kind);
      rows.push({kind:'wired',name:e.name,ip:e.ip,mac:e.mac,site:d.site,stamp:d.latest.stamp,
        where:d.name+(port ? ' · '+port : ''),
        detail:[e.vlan!=null && e.vlan!=='' ? 'VLAN '+e.vlan : null,p?.description,direct ? null : why.label].filter(Boolean).join(' · '),
        device:d.id,port:e.port,why,
        search:[e.name,e.ip,e.mac,flat(e.mac),d.name,d.site,e.port,port,'vlan '+e.vlan,p?.description,why.label,'wired ethernet'].join(' ').toLowerCase()});
    }
    return {rows,wireless:!!wireless,wired:!!wired,readWired,reporting,missing,switches:list.length,
      controllers:(wireless?.controllers || []),total:wireless?.total ?? 0,shown:wireless?.clients?.length ?? 0};
  }

  function filtered() {
    const q = state.q.trim().toLowerCase();
    const rows = (data?.rows || []).filter(r=>(!state.kind || (state.kind==='noip' ? !r.ip : r.kind===state.kind)) &&
      (!state.ssid || r.ssid===state.ssid) && (!q || monitor.matches(r.search,q)));
    const label = r => r.name || r.ip || r.mac || '';
    const by = {
      name:(a,b)=>(!a.name-!b.name) || collator.compare(label(a),label(b)),
      ip:(a,b)=>collator.compare(ipKey(a.ip),ipKey(b.ip)) || by.name(a,b),
      mac:(a,b)=>collator.compare(flat(a.mac),flat(b.mac)),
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
    if (data.total>data.shown) out.push(`Wireless list shows the first ${formatCount(data.shown)} of ${formatCount(data.total)}.`);
    if (!admin && !preview() && data.wireless) out.push('MAC addresses are shortened for viewers.');
    if (data.rows.some(r=>r.kind==='wired' && !r.ip)) out.push('Wired IP addresses come from the switch ARP tables and from the firewall DHCP log (Security → Firewall logs). A switch that does not route knows only its gateway, so send the firewall log to fill these in.');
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
      ['noip','No IP reported',all.filter(r=>!r.ip).length]];
    const ssids = [...new Set(all.map(r=>r.ssid).filter(Boolean))].sort(collator.compare);
    if (state.ssid && data && !ssids.includes(state.ssid)) state.ssid = '';
    const site = $('site').value;
    const showSite = !site;
    const html = `<section class="panel wclients site-clients">
      <div class="panel-title"><h2>${objectIcon('clients')} ${esc(site ? 'Clients at '+site : 'Clients at every site')}</h2></div>
      <div class="wclient-stats">${stats.map(([k,label,n])=>`<button class="metric" data-skind="${k}" aria-pressed="${!!k && state.kind===k}"><span>${esc(label)}</span><strong>${formatCount(data ? n : null)}</strong></button>`).join('')}</div>
      <div class="wclient-tools">
        <div class="field filter">${icon('search')}<input id="sclient-search" type="search" maxlength="120" autocomplete="off"
          aria-label="Search clients" placeholder="Name, IP${admin||preview()?', MAC':''}, switch, port, AP or SSID"></div>
        <select id="sclient-kind" aria-label="Wired or wireless">${[['','Wired and wireless'],['wired','Wired only'],['wireless','Wireless only'],['noip','No IP reported']].map(([k,v])=>option(k,v,state.kind)).join('')}</select>
        ${ssids.length ? `<select id="sclient-ssid" aria-label="Filter by SSID">${option('','All SSIDs',state.ssid)}${ssids.map(s=>option(s,s,state.ssid)).join('')}</select>` : ''}
        <select id="sclient-sort" aria-label="Sort clients">${[['name','Sort by name'],['ip','Sort by IP address'],['mac','Sort by MAC address'],['where','Sort by connection'],['signal','Weakest signal first']].map(([k,v])=>option(k,v,state.sort)).join('')}</select>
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
    const where = r => (r.kind==='wired'
      ? `<button class="ap-link" ${open(r)}><span>${esc(r.where)}</span></button>`
      : r.ap ? `<button class="ap-link" data-ap="${esc(r.ap)}" data-controller="${esc(r.controller)}"><span>${esc(r.where)}</span></button>` : `<span>${esc(r.where)}</span>`)+
      `<small>${esc(r.detail || null)}</small>`;
    const name = r => open(r) ? `<button class="ap-link client-open" ${open(r)}><span>${esc(r.name || 'No name reported')}</span>${icon('right')}</button>` : esc(r.name || 'No name reported');
    const mac = r => open(r) && r.mac ? `<button class="ap-link mono" ${open(r)}>${esc(r.mac)}</button>` : `<span class="mono">${esc(r.mac || null)}</span>`;
    const body = !data ? '' : batch.length ? table(['Connection','Client','IP address','MAC address','Connected to',...(showSite?['Site']:[]),'Last poll'],batch.map(r=>[
      badge(r),name(r),`<span class="mono">${esc(r.ip || null)}</span>`,mac(r),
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
    const step = e.target.closest('[data-spage]')?.dataset.spage;
    if (step) { start = Math.max(0,start+Number(step)*size); draw(); view().querySelector('.wclient-list').scrollIntoView({block:'nearest'}) }
    const k = e.target.closest('[data-skind]')?.dataset.skind;
    if (k!==undefined) {
      state.kind = state.kind===k ? '' : k;
      start = 0;
      draw();
    }
  });
  return {page:show,preset};
})();
