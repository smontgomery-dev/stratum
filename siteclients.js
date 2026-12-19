'use strict';

// Every client at the chosen site, wired and wireless, with its IP and MAC address.
// Wired rows come from the switches' latest MAC tables (GET /wired, administrators only);
// wireless rows come from the controllers' latest AP reports (GET /wireless/clients).
// One row per MAC: a station that a controller reports is listed as wireless, even though
// its MAC is also learned on the AP's switch port. A wired MAC seen on several ports keeps
// the most direct sighting (monitor.explain ranks them).
// The search term stays in the page: MACs and hostnames never go into the URL.
const siteClients = (() => {
  const esc = escapeText;
  const size = 50;
  const state = {q:'',kind:'',sort:'name'};
  let data = null, key = '', loading = null, start = 0;
  const mayReadWired = () => admin || preview();
  const flat = mac => String(mac || '').toLowerCase().replace(/[^0-9a-f]/g,'');
  const view = () => $('site-clients-view');
  const switches = () => scoped().filter(d=>!isController(d));
  const controllers = () => scoped().filter(isController);
  const scopeKey = () => JSON.stringify([tenant,$('site').value,admin,scoped().map(d=>d.id+':'+d.latest.stamp)]);
  // Sort IPv4 numerically and keep clients without an address last.
  function ipKey(ip) {
    if (!ip) return '~';
    const parts = String(ip).split('.');
    return parts.length===4 && parts.every(p=>/^\d{1,3}$/.test(p)) ? parts.map(p=>p.padStart(3,'0')).join('.') : String(ip).toLowerCase();
  }

  async function load() {
    const k = scopeKey();
    if (k===key && (data || loading)) return;
    key = k;
    const site = encodeURIComponent($('site').value);
    const readWired = mayReadWired() && switches().some(d=>d.latest.learned_count!=null);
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
      rows.push({kind:'wireless',name:c.hostname,ip:c.ip,mac:c.mac,site:c.site,stamp:c.stamp,
        where:c.ap_name || 'Access point',detail:[c.ssid,c.band].filter(Boolean).join(' · '),
        ap:c.ap_id,controller:c.controller,station:c.id,
        search:[c.hostname,c.ip,c.mac,flat(c.mac),c.ssid,c.band,c.ap_name,c.controller_name,c.site,'wireless wi-fi wifi'].join(' ').toLowerCase()});
    }
    const best = new Map();
    let reporting = 0;
    const list = switches();
    for (const d of list) {
      const report = wired?.[d.id];
      if (!monitor.valid(d,report)) continue;
      reporting++;
      const ports = new Map((d.latest.ports || []).map(p=>[p.port,p]));
      for (const e of report.entries || []) {
        const id = flat(e.mac);
        if (!id || seen.has(id)) continue;
        const p = ports.get(e.port);
        const why = monitor.explain(d,p,e);
        const held = best.get(id);
        if (!held || why.rank<held.why.rank) best.set(id,{d,e,p,why});
      }
    }
    for (const {d,e,p,why} of best.values()) {
      const port = e.port==null ? '' : shortPort(e.port);
      rows.push({kind:'wired',name:e.name,ip:e.ip,mac:e.mac,site:d.site,stamp:d.latest.stamp,
        where:d.name+(port ? ' · '+port : ''),detail:[e.vlan!=null && e.vlan!=='' ? 'VLAN '+e.vlan : null,p?.description].filter(Boolean).join(' · '),
        device:d.id,port:e.port,why,
        search:[e.name,e.ip,e.mac,flat(e.mac),d.name,d.site,e.port,port,'vlan '+e.vlan,p?.description,why.label,'wired ethernet'].join(' ').toLowerCase()});
    }
    return {rows,wireless:!!wireless,wired:!!wired || !readWired,readWired,reporting,switches:list.length,
      controllers:(wireless?.controllers || []),total:wireless?.total ?? 0,shown:wireless?.clients?.length ?? 0};
  }

  function filtered() {
    const q = state.q.trim().toLowerCase();
    const rows = (data?.rows || []).filter(r=>(!state.kind || (state.kind==='noip' ? !r.ip : r.kind===state.kind)) && (!q || monitor.matches(r.search,q)));
    const label = r => r.name || r.ip || r.mac || '';
    const by = {
      name:(a,b)=>(!a.name-!b.name) || collator.compare(label(a),label(b)),
      ip:(a,b)=>collator.compare(ipKey(a.ip),ipKey(b.ip)) || by.name(a,b),
      mac:(a,b)=>collator.compare(flat(a.mac),flat(b.mac)),
      where:(a,b)=>collator.compare(a.where,b.where) || by.name(a,b)
    };
    return rows.sort(by[state.sort]);
  }
  const option = (value,label,current) => `<option value="${esc(value)}" ${value===current?'selected':''}>${esc(label)}</option>`;
  function notes() {
    if (!data) return 'Reading switch and controller reports…';
    const out = [];
    const current = data.controllers.filter(c=>c.current).length;
    // readWired is false both for viewers and when no switch has reported a MAC table yet.
    if (data.switches) out.push(!data.readWired ? (mayReadWired() ? `0 of ${data.switches} ${data.switches===1?'switch':'switches'} reporting MAC tables yet.` : 'Wired clients need an administrator account.') :
      !data.wired ? 'Could not read switch reports.' : `${data.reporting} of ${data.switches} ${data.switches===1?'switch':'switches'} reporting MAC tables.`);
    if (data.controllers.length || controllers().length) out.push(!data.wireless ? 'Could not read controller reports.' :
      `${current} of ${controllers().length} ${controllers().length===1?'controller':'controllers'} reporting.`);
    if (data.total>data.shown) out.push(`Wireless list shows the first ${formatCount(data.shown)} of ${formatCount(data.total)}.`);
    if (!admin && !preview() && data.wireless) out.push('MAC addresses are shortened for viewers.');
    if (data.rows.some(r=>r.kind==='wired')) out.push('Wired IP addresses come from the switch ARP tables and can be blank.');
    return out.join(' ');
  }
  function draw() {
    const root = view();
    if (!$('site').value && !scoped().length) {
      root.innerHTML = `<div class="panel">${empty('ports','No devices in this view','Clients appear after switches or wireless controllers are enrolled and polled.')}</div>`;
      return;
    }
    const all = data?.rows || [];
    const rows = filtered();
    if (start>=rows.length) start = 0;
    const count = k => all.filter(r=>r.kind===k).length;
    const noIp = all.filter(r=>!r.ip).length;
    const stats = [['','Clients',data ? all.length : null],['wired','Wired',data ? count('wired') : null],
      ['wireless','Wireless',data ? count('wireless') : null],['noip','No IP reported',data ? noIp : null]];
    const site = $('site').value;
    const showSite = !site;
    const html = `<section class="panel wclients site-clients">
      <div class="panel-title"><h2>${objectIcon('clients')} ${esc(site ? 'Clients at '+site : 'Clients at every site')}</h2></div>
      <div class="wclient-stats">${stats.map(([k,label,n])=>`<button class="metric" data-skind="${k}" aria-pressed="${!!k && state.kind===k}"><span>${esc(label)}</span><strong>${formatCount(n)}</strong></button>`).join('')}</div>
      <div class="wclient-tools">
        <div class="field filter">${icon('search')}<input id="sclient-search" type="search" maxlength="120" autocomplete="off"
          aria-label="Search clients" placeholder="Name, IP${admin||preview()?', MAC':''}, switch, port, AP or SSID"></div>
        <select id="sclient-kind" aria-label="Wired or wireless">${[['','Wired and wireless'],['wired','Wired only'],['wireless','Wireless only'],['noip','No IP reported']].map(([k,v])=>option(k,v,state.kind)).join('')}</select>
        <select id="sclient-sort" aria-label="Sort clients">${[['name','Sort by name'],['ip','Sort by IP address'],['mac','Sort by MAC address'],['where','Sort by connection']].map(([k,v])=>option(k,v,state.sort)).join('')}</select>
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
    const kindTag = r => r.kind==='wired'
      ? `<span class="client-kind wired" title="${esc(r.why.reason)}">${icon('ports')}Wired</span>`
      : `<span class="client-kind wireless">${icon('wifi')}Wireless</span>`;
    const where = r => r.kind==='wired'
      ? `<button class="ap-link" data-device="${esc(r.device)}" ${r.port==null?'':`data-interface="${esc(r.port)}"`}><span>${esc(r.where)}</span></button>`+
        `<small>${esc([r.detail,r.why.kind==='learned' || r.why.kind==='advertised' ? null : r.why.label].filter(Boolean).join(' · ') || null)}</small>`
      : (r.ap ? `<button class="ap-link" data-ap="${esc(r.ap)}" data-controller="${esc(r.controller)}"><span>${esc(r.where)}</span></button>` : `<span>${esc(r.where)}</span>`)+
        `<small>${esc(r.detail || null)}</small>`;
    const name = r => r.kind==='wireless' && r.station
      ? `<button class="ap-link station-link" data-station="${esc(r.station)}" data-controller="${esc(r.controller)}"><span>${esc(r.name || 'No hostname reported')}</span>${icon('right')}</button>`
      : esc(r.name || 'No name reported');
    const body = !data ? '' : batch.length ? table(['Client','IP address','MAC address','Type','Connected to',...(showSite?['Site']:[]),'Last poll'],batch.map(r=>[
      name(r),`<span class="mono">${esc(r.ip || null)}</span>`,`<span class="mono">${esc(r.mac || null)}</span>`,kindTag(r),
      `<span class="client-where">${where(r)}</span>`,...(showSite?[esc(r.site)]:[]),`<time title="${date(r.stamp)}">${date(r.stamp)}</time>`
    ])) : empty('search',all.length ? 'No matching clients' : 'No clients reported',
      all.length ? 'Try a different search or filter.' : 'Clients appear once a switch reports its MAC table or a controller reports its stations.');
    const area = root.querySelector('.wclient-list');
    if (area.dataset.html!==body) { area.dataset.html = body; area.innerHTML = body }
  }
  function show() {
    draw();
    load();
  }
  view().addEventListener('input',e=>{
    if (e.target.id==='sclient-search') { state.q = e.target.value; start = 0; draw() }
  });
  view().addEventListener('change',e=>{
    const field = {'sclient-kind':'kind','sclient-sort':'sort'}[e.target.id];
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
  return {page:show};
})();
