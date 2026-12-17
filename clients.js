'use strict';

// Every station associated through the authorized controllers, from their latest polls.
// The search term stays in the page: MACs and hostnames never go into the URL.
const wirelessClients = (() => {
  const esc = escapeText;
  const size = 50;
  let data = null, key = '', loading = null, start = 0, failed = '';
  const state = {q:'',ssid:'',band:'',signal:'',sort:'name'};
  const quality = rssi => !Number.isInteger(rssi) ? 'unknown' : rssi >= -67 ? 'good' : rssi >= -75 ? 'fair' : 'weak';
  const qualityText = {good:'Good',fair:'Fair',weak:'Weak',unknown:'No reading'};
  function signal(rssi) {
    if (!Number.isInteger(rssi)) return '<span class="no-reading">—</span>';
    const level = rssi >= -55 ? 4 : rssi >= -67 ? 3 : rssi >= -75 ? 2 : 1;
    return `<span class="signal ${quality(rssi)}"><svg aria-hidden="true" viewBox="0 0 20 16">
      ${[1,2,3,4].map(i=>`<rect x="${(i-1)*5}" y="${16-i*4}" width="3" height="${i*4}" rx=".8" fill="${i<=level?'currentColor':'var(--border)'}"/>`).join('')}</svg>${rssi} dBm</span>`;
  }
  const controllers = () => scoped().filter(isController);
  const scopeKey = () => JSON.stringify([tenant,$('site').value,controllers().map(d=>d.id+':'+d.latest.stamp)]);

  async function load() {
    const k = scopeKey();
    if (k===key && (data || loading)) return;
    key = k;
    const request = loading = api('wireless/clients?site='+encodeURIComponent($('site').value));
    try {
      const result = await request;
      if (loading!==request) return;
      data = result;
      failed = '';
    } catch(e) {
      if (loading!==request) return;
      failed = e.message;
      key = '';
    } finally {
      if (loading===request) loading = null;
    }
    if (page==='clients') draw();
  }
  function filtered() {
    const q = state.q.trim().toLowerCase();
    let rows = (data?.clients || []).filter(c=>(!state.ssid || c.ssid===state.ssid) && (!state.band || c.band===state.band) &&
      (!state.signal || quality(c.rssi)===state.signal) &&
      (!q || [c.hostname,c.ip,c.mac,c.mac?.replaceAll(':',''),c.ssid,c.ap_name,c.controller_name,c.site].join(' ').toLowerCase().includes(q)));
    const by = {
      name:(a,b)=>(!a.hostname-!b.hostname) || collator.compare(a.hostname || a.ip || a.mac || '',b.hostname || b.ip || b.mac || ''),
      signal:(a,b)=>(a.rssi ?? -999)-(b.rssi ?? -999),
      ap:(a,b)=>collator.compare(a.ap_name || '',b.ap_name || '') || by.name(a,b),
      ssid:(a,b)=>collator.compare(a.ssid || '',b.ssid || '') || by.name(a,b)
    };
    return rows.sort(by[state.sort]);
  }
  function tally(rows,field) {
    const m = new Map();
    for (const r of rows) if (r[field]) m.set(r[field],(m.get(r[field])||0)+1);
    return [...m].sort((a,b)=>b[1]-a[1]);
  }
  const option = (value,label,current) => `<option value="${esc(value)}" ${value===current?'selected':''}>${esc(label)}</option>`;
  function tabs() {
    const list = controllers();
    const aps = list.filter(d=>status(d)!=='stale' && Array.isArray(d.latest.access_points)).reduce((n,d)=>n+d.latest.access_points.length,0);
    return `<div class="view-tabs" role="group" aria-label="Wireless inventory">
      <button data-page="wireless" aria-pressed="false">Controllers <small>${formatCount(list.length)}</small></button>
      <button data-page="aps" aria-pressed="false">Access points <small>${formatCount(aps)}</small></button>
      <button data-page="ssids" aria-pressed="false">SSIDs</button>
      <button data-page="clients" aria-pressed="true">Clients <small>${data ? formatCount(data.total) : '…'}</small></button></div>`;
  }
  function draw() {
    const view = $('clients-view');
    const list = controllers();
    if (!list.length) {
      view.innerHTML = tabs()+`<div class="panel">${empty('wifi','No wireless controllers in this view',
        admin && enrollmentEnabled ? 'Add a Cisco Catalyst 9800 from Wireless to list its clients.' : 'Clients appear after a controller is enrolled and polled.')}</div>`;
      return;
    }
    const all = data?.clients || [];
    const rows = filtered();
    if (start >= rows.length) start = 0;
    const current = (data?.controllers || []).filter(c=>c.current).length;
    const bands = tally(all,'band'), ssids = tally(all,'ssid');
    const weak = all.filter(c=>quality(c.rssi)==='weak').length;
    const stats = [[formatCount(data?.total ?? null),'Clients'],...bands.slice(0,3).map(([b,n])=>[formatCount(n),b]),
      [formatCount(weak),'Weak signal','weak']];
    const reporting = !data ? 'Reading controller reports…' :
      `${current} of ${list.length} ${list.length===1?'controller':'controllers'} reporting`+
      (current<list.length ? '. Clients of the others are not listed until their next poll.' : '.')+
      (data.total>data.clients.length ? ` Showing the first ${formatCount(data.clients.length)} of ${formatCount(data.total)}. Choose a site to narrow the list.` : '');
    const showSite = !$('site').value;
    const html = tabs()+`<section class="panel wclients">
      <div class="wclient-stats">${stats.map(([n,label,tone])=>`<button class="metric ${tone||''}" data-wfilter="${esc(label)}"><span>${esc(label)}</span><strong>${n}</strong></button>`).join('')}</div>
      <div class="wclient-tools">
        <div class="field filter">${icon('search')}<input id="wclient-search" type="search" maxlength="120" autocomplete="off"
          aria-label="Search wireless clients" placeholder="Name, IP${admin?', MAC':''}, AP or SSID"></div>
        <select id="wclient-ssid" aria-label="Filter by SSID">${option('','All SSIDs',state.ssid)}${ssids.map(([s,n])=>option(s,`${s} · ${n}`,state.ssid)).join('')}</select>
        <select id="wclient-band" aria-label="Filter by band">${option('','All bands',state.band)}${bands.map(([b,n])=>option(b,`${b} · ${n}`,state.band)).join('')}</select>
        <select id="wclient-signal" aria-label="Filter by signal">${option('','Any signal',state.signal)}${Object.entries(qualityText).map(([k,v])=>option(k,v,state.signal)).join('')}</select>
        <select id="wclient-sort" aria-label="Sort clients">${[['name','Sort by name'],['signal','Weakest signal first'],['ap','Sort by access point'],['ssid','Sort by SSID']].map(([k,v])=>option(k,v,state.sort)).join('')}</select>
      </div>
      <p class="wclient-meta" role="status">${esc(failed ? 'Could not read client reports. '+failed : reporting)}${!admin && data ? ' MAC addresses are shortened for viewers.' : ''}</p>
      <div class="wclient-list"></div>
      <div class="discovery-foot" ${rows.length>size?'':'hidden'}><small>${start+1}–${Math.min(start+size,rows.length)} of ${formatCount(rows.length)}</small>
        <button data-wpage="-1" ${start?'':'disabled'}>Previous</button><button data-wpage="1" ${start+size<rows.length?'':'disabled'}>Next</button></div>
    </section>`;
    const focus = document.activeElement?.id;
    if (view.dataset.html !== html) {
      view.dataset.html = html;
      view.innerHTML = html;
      const input = $('wclient-search');
      input.value = state.q;
      if (focus==='wclient-search') { input.focus(); input.setSelectionRange(input.value.length,input.value.length) }
    }
    const batch = rows.slice(start,start+size);
    const body = !data ? '' : batch.length ? table(['Client','SSID','Band','Signal','Access point','Controller',...(showSite?['Site']:[]),'Last poll'],batch.map(c=>[
      c.id ? `<button class="ap-link station-link" data-station="${esc(c.id)}" data-controller="${esc(c.controller)}">
        <span>${esc(c.hostname || c.ip || c.mac)}<small>${esc([c.hostname ? c.ip : null,c.hostname || c.ip ? c.mac : null].filter(Boolean).join(' · ') || 'No hostname reported')}</small></span>${icon('right')}</button>` : esc(c.hostname || c.mac),
      esc(c.ssid),esc([c.band,c.channel ? 'ch '+c.channel : null].filter(Boolean).join(' · ') || null),signal(c.rssi),
      c.ap_id ? `<button class="ap-link" data-ap="${esc(c.ap_id)}" data-controller="${esc(c.controller)}"><span>${esc(c.ap_name || 'Access point')}</span>${icon('right')}</button>` : esc(c.ap_name),
      `<button class="ap-link" data-device="${esc(c.controller)}"><span>${esc(c.controller_name)}</span></button>`,
      ...(showSite?[esc(c.site)]:[]),`<time title="${date(c.stamp)}">${date(c.stamp)}</time>`
    ])) : empty('search',all.length ? 'No matching clients' : 'No clients connected',
      all.length ? 'Try a different search or filter.' : current ? 'The reporting controllers have no associated clients.' : 'Waiting for a current controller report.');
    const area = view.querySelector('.wclient-list');
    if (area.dataset.html !== body) { area.dataset.html = body; area.innerHTML = body }
  }
  function show() {
    draw();
    load();
  }
  $('clients-view').addEventListener('input',e=>{
    if (e.target.id==='wclient-search') { state.q = e.target.value; start = 0; draw() }
  });
  $('clients-view').addEventListener('change',e=>{
    const field = {'wclient-ssid':'ssid','wclient-band':'band','wclient-signal':'signal','wclient-sort':'sort'}[e.target.id];
    if (field) { state[field] = e.target.value; start = 0; draw() }
  });
  $('clients-view').addEventListener('click',e=>{
    const step = e.target.closest('[data-wpage]')?.dataset.wpage;
    if (step) { start = Math.max(0,start+Number(step)*size); draw(); $('clients-view').querySelector('.wclient-list').scrollIntoView({block:'nearest'}) }
    const f = e.target.closest('[data-wfilter]')?.dataset.wfilter;
    if (f!==undefined) {
      if (f==='Clients') Object.assign(state,{ssid:'',band:'',signal:''});
      else if (f==='Weak signal') state.signal = state.signal==='weak' ? '' : 'weak';
      else state.band = state.band===f ? '' : f;
      start = 0;
      draw();
    }
  });
  return {page:show};
})();
