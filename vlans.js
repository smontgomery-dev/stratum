'use strict';

// VLANs at the chosen site and their subnets, built from the clients the site's switches
// and wireless controllers report. Nothing here is read from or sent to a device directly.
//  - Wired clients come from the switches' latest MAC tables (GET /wired, administrators
//    only). Each MAC keeps its most direct sighting (monitor.explain ranks them).
//  - Wireless clients come from the controllers' latest AP reports (GET /wireless/clients).
//    Controllers do not report a client VLAN, so a station takes the VLAN its MAC was
//    learned on by a switch, else the VLAN whose gateway subnet holds its IP address.
//  - A subnet is "Gateway" when a switch has a connected route on that VLAN's interface
//    (Vlan105, vlan105, irb.105) in its routing snapshot (GET /devices/{id}/routing).
//    A UniFi site and a matched Meraki network list their VLANs and subnets themselves.
//    Client IPs outside every gateway subnet add a /24 marked "From client addresses".
// The search term stays in the page: MACs and hostnames never go into the URL.
const siteVlans = (() => {
  const esc = escapeText;
  const state = {q:'',open:null,sort:'vlan',start:0};
  const size = 12;  // clients per page in a VLAN's dropdown
  let data = null, key = '', loading = null;
  const UNKNOWN = 'unknown';
  const mayReadWired = () => admin || preview();
  const flat = mac => String(mac || '').toLowerCase().replace(/[^0-9a-f]/g,'');
  const view = () => $('vlans-view');
  const switches = () => scoped().filter(d=>!isController(d));
  const controllers = () => scoped().filter(isController);
  const scopeKey = () => JSON.stringify([tenant,$('site').value,admin,scoped().map(d=>d.id+':'+d.latest.stamp)]);

  // IPv4 helpers. IPv6 clients are listed but do not form inferred subnets.
  function ip4(text) {
    const parts = String(text || '').split('.');
    if (parts.length!==4 || !parts.every(p=>/^\d{1,3}$/.test(p) && Number(p)<256)) return null;
    return parts.reduce((n,p)=>n*256+Number(p),0);
  }
  function network(prefix) {
    const [addr,bits] = String(prefix || '').split('/');
    const n = ip4(addr), len = Number(bits);
    if (n==null || !Number.isInteger(len) || len<0 || len>32) return null;
    const size = 2**(32-len);
    return {prefix:`${addr}/${len}`,start:Math.floor(n/size)*size,size,len};
  }
  const inside = (net,ip) => { const n = ip4(ip); return n!=null && n>=net.start && n<net.start+net.size };
  const dotted = n => [24,16,8,0].map(s=>Math.floor(n/2**s)%256).join('.');
  const slash24 = ip => { const n = ip4(ip); return n==null ? null : dotted(Math.floor(n/256)*256)+'/24' };
  const vlanKey = v => v===UNKNOWN ? 99999 : Number(v);
  // Vlan105, vlan105, Vl105, VLAN 105, irb.105, vlan.105, BVI105 → 105
  function sviVlan(name) {
    const m = String(name || '').trim().match(/^(?:vlan|vl|irb|bvi)[\s.]?(\d{1,4})$/i);
    const n = m ? Number(m[1]) : null;
    return n>=1 && n<=4094 ? n : null;
  }

  async function routesFor(d) {
    if (preview()) return typeof sampleRoutes==='function' ? sampleRoutes(d) : null;
    return api('devices/'+encodeURIComponent(d.id)+'/routing');
  }

  async function load() {
    const k = scopeKey();
    if (k===key && (data || loading)) return;
    key = k;
    const site = encodeURIComponent($('site').value);
    const list = switches();
    const readWired = mayReadWired() && list.some(d=>d.latest.learned_count!=null);
    const request = loading = Promise.allSettled([
      controllers().length ? api('wireless/clients?site='+site) : Promise.resolve({clients:[],total:0,controllers:[]}),
      readWired ? api('wired?site='+site) : Promise.resolve({}),
      Promise.allSettled(list.map(routesFor))]);
    const [wireless,wired,routes] = await request;
    if (loading!==request) return;
    loading = null;
    data = combine(wireless.status==='fulfilled' ? wireless.value : null,
      wired.status==='fulfilled' ? wired.value : null,readWired,
      list.map((d,i)=>[d,routes.value?.[i]?.status==='fulfilled' ? routes.value[i].value : null]));
    if (wireless.status==='rejected' || wired.status==='rejected') key = '';
    if (page==='vlans') draw();
  }

  function combine(wireless,wired,readWired,routes) {
    const vlans = new Map();
    const vlan = id => {
      if (!vlans.has(id)) vlans.set(id,{id,gateways:[],inferred:new Map(),clients:[],switches:new Set(),ssids:new Set()});
      return vlans.get(id);
    };
    // Gateway subnets from connected routes on VLAN interfaces.
    let routed = 0;
    for (const [d,snapshot] of routes) {
      const rows = snapshot?.tables?.IPv4 || [];
      if (snapshot?.stamp) routed++;
      for (const r of rows) {
        const id = r.protocol==='Connected' ? sviVlan(r.interface) : null;
        const net = id ? network(r.prefix) : null;
        if (!net) continue;
        const v = vlan(id);
        if (!v.gateways.some(g=>g.prefix===net.prefix && g.device===d.id))
          v.gateways.push({...net,device:d.id,name:d.name,iface:r.interface,vrf:r.vrf && r.vrf!=='default' ? r.vrf : null});
      }
    }
    // A UniFi site or a matched Meraki network lists its VLANs with their subnets.
    for (const d of controllers()) for (const n of d.latest.meraki?.vlans || d.latest.unifi?.networks || []) {
      const id = Number(n.vlan), net = Number.isInteger(id) && id>0 && id<4095 ? network(n.subnet) : null;
      if (net && !vlan(id).gateways.some(g=>g.prefix===net.prefix))
        vlan(id).gateways.push({...net,prefix:dotted(net.start)+'/'+net.len,device:d.id,name:d.name,iface:n.name || '',vrf:null});
    }
    const bySubnet = ip => {
      for (const v of vlans.values()) if (v.gateways.some(g=>inside(g,ip))) return v.id;
      return null;
    };
    // Wired: best sighting per MAC.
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
        if (!id) continue;
        const p = ports.get(e.port);
        const why = monitor.explain(d,p,e);
        const held = best.get(id);
        if (!held || why.rank<held.why.rank) best.set(id,{d,e,p,why});
      }
    }
    const learned = new Map();
    for (const [id,{e}] of best) {
      const n = Number(e.vlan);
      if (Number.isInteger(n) && n>=1 && n<=4094) learned.set(id,n);
    }
    const stations = new Set();
    for (const c of wireless?.clients || []) {
      const id = c.mac && !c.mac.startsWith('••') ? flat(c.mac) : '';
      if (id) stations.add(id);
      const from = learned.has(id) ? 'switch' : bySubnet(c.ip)!=null ? 'subnet' : null;
      const v = vlan(from==='switch' ? learned.get(id) : from==='subnet' ? bySubnet(c.ip) : UNKNOWN);
      if (c.ssid) v.ssids.add(c.ssid);
      v.clients.push({kind:'wireless',name:c.hostname,ip:c.ip,mac:c.mac,from,
        where:[c.ap_name || 'Access point',c.ssid].filter(Boolean).join(' · ')});
    }
    for (const [id,{d,e}] of best) {
      if (stations.has(id)) continue;
      const v = vlan(learned.get(id) ?? (bySubnet(e.ip) ?? UNKNOWN));
      v.switches.add(d.name);
      v.clients.push({kind:'wired',name:e.name,ip:e.ip,mac:e.mac,from:learned.has(id) ? 'switch' : null,
        where:d.name+(e.port==null ? '' : ' · '+shortPort(e.port))});
    }
    // Client addresses outside every gateway subnet of their VLAN.
    for (const v of vlans.values()) {
      if (v.id===UNKNOWN) continue;
      for (const c of v.clients) {
        if (!c.ip || v.gateways.some(g=>inside(g,c.ip))) continue;
        const net = slash24(c.ip);
        if (net) v.inferred.set(net,(v.inferred.get(net) || 0)+1);
      }
    }
    const rows = [...vlans.values()].map(v=>({...v,
      wired:v.clients.filter(c=>c.kind==='wired').length,
      wireless:v.clients.filter(c=>c.kind==='wireless').length,
      search:[v.id===UNKNOWN ? 'unknown not reported' : 'vlan '+v.id,String(v.id),...v.gateways.flatMap(g=>[g.prefix,g.name,g.iface]),
        ...v.inferred.keys(),...v.ssids,...v.switches,...v.clients.flatMap(c=>[c.name,c.ip,c.mac,flat(c.mac)])].join(' ').toLowerCase()}));
    return {rows,wireless:!!wireless,wired:!!wired || !readWired,readWired,reporting,routed,switches:list.length,
      controllers:(wireless?.controllers || []),total:wireless?.total ?? 0,shown:wireless?.clients?.length ?? 0};
  }

  function filtered() {
    const q = state.q.trim().toLowerCase();
    const rows = (data?.rows || []).filter(r=>!q || monitor.matches(r.search,q));
    const by = {
      vlan:(a,b)=>vlanKey(a.id)-vlanKey(b.id),
      clients:(a,b)=>b.clients.length-a.clients.length || by.vlan(a,b),
      subnet:(a,b)=>((a.gateways[0]?.start ?? network([...a.inferred.keys()][0])?.start ?? Infinity)-
        (b.gateways[0]?.start ?? network([...b.inferred.keys()][0])?.start ?? Infinity)) || by.vlan(a,b)
    };
    return rows.sort(by[state.sort]);
  }
  const option = (value,label,current) => `<option value="${esc(value)}" ${value===current?'selected':''}>${esc(label)}</option>`;
  function notes() {
    if (!data) return 'Reading switch, controller and routing reports…';
    const out = [];
    const current = data.controllers.filter(c=>c.current).length;
    if (data.switches) {
      out.push(!data.readWired ? 'Wired clients need an administrator account.' :
        !data.wired ? 'Could not read switch reports.' : `${data.reporting} of ${data.switches} ${data.switches===1?'switch':'switches'} reporting MAC tables.`);
      out.push(`${data.routed} of ${data.switches} with a current routing snapshot.`);
    }
    if (data.controllers.length || controllers().length) out.push(!data.wireless ? 'Could not read controller reports.' :
      `${current} of ${controllers().length} ${controllers().length===1?'controller':'controllers'} reporting.`);
    if (data.total>data.shown) out.push(`Wireless list shows the first ${formatCount(data.shown)} of ${formatCount(data.total)}.`);
    return out.join(' ');
  }
  const vlanLabel = id => id===UNKNOWN ? 'VLAN not reported' : 'VLAN '+id;
  function subnets(r) {
    // One line per gateway prefix; several switches with the same SVI (HSRP, VRRP, vPC) share it.
    const groups = new Map();
    for (const g of r.gateways) {
      const k = g.prefix+'|'+(g.vrf || '');
      if (!groups.has(k)) groups.set(k,{...g,on:[]});
      groups.get(k).on.push(g.name+' '+g.iface);
    }
    const gw = [...groups.values()].map(g=>{
      const names = g.on.sort(collator.compare);
      const shown = names.length>2 ? names.slice(0,2).join(', ')+` +${names.length-2}` : names.join(', ');
      return `<span class="vlan-subnet" title="${esc(names.join(', '))}"><span class="mono">${esc(g.prefix)}</span><small>Gateway · ${esc(shown)}${g.vrf ? ' · VRF '+esc(g.vrf) : ''}</small></span>`;
    });
    const seen = [...r.inferred].sort((a,b)=>network(a[0]).start-network(b[0]).start)
      .map(([net,n])=>`<span class="vlan-subnet inferred"><span class="mono">${esc(net)}</span><small>From ${formatCount(n)} client ${n===1?'address':'addresses'}</small></span>`);
    return [...gw,...seen].join('') || '<span class="muted">No IP addresses reported</span>';
  }
  function detail(r) {
    if (!r) return '';
    const from = c => c.from==='switch' ? '' : c.from==='subnet' ? 'VLAN from its IP address' : c.kind==='wireless' ? 'No switch has learned this MAC' : '';
    const all = [...r.clients].sort((a,b)=>(ip4(a.ip) ?? Infinity)-(ip4(b.ip) ?? Infinity) || collator.compare(a.name || a.mac || '',b.name || b.mac || ''));
    if (state.start>=all.length) state.start = 0;
    const sorted = all.slice(state.start,state.start+size);
    return `<section class="vlan-detail" aria-label="${esc(vlanLabel(r.id))} clients">
      <div class="panel-title"><h2>${esc(vlanLabel(r.id))} · ${formatCount(r.clients.length)} ${r.clients.length===1?'client':'clients'}</h2>
        <button data-vclose aria-label="Close">${icon('close')}</button></div>
      ${r.id===UNKNOWN ? '<p class="wclient-meta">These clients have no VLAN in any switch MAC table, and their IP address is outside every gateway subnet Stratum has read.</p>' : '<section data-notes aria-label="Notes on this VLAN" hidden></section>'}
      ${sorted.length ? table(['Client','IP address','MAC address','Type','Connected to'],sorted.map(c=>[
        esc(c.name || 'No name reported'),`<span class="mono">${esc(c.ip || null)}</span>`,`<span class="mono">${esc(c.mac || null)}</span>`,
        c.kind==='wired' ? `<span class="client-kind wired">${icon('ports')}Wired</span>` : `<span class="client-kind wireless">${icon('wifi')}Wireless</span>`,
        `<span class="client-where"><span>${esc(c.where)}</span>${from(c) ? `<small>${esc(from(c))}</small>` : ''}</span>`]))
        : empty('ports','No clients on this VLAN','The VLAN has a gateway on a switch, but no client was reported on it.')}
      <div class="discovery-foot" ${all.length>size?'':'hidden'}><small>${state.start+1}–${Math.min(state.start+size,all.length)} of ${formatCount(all.length)}</small>
        <button data-vpage="-1" ${state.start?'':'disabled'}>Previous</button><button data-vpage="1" ${state.start+size<all.length?'':'disabled'}>Next</button></div>
    </section>`;
  }
  function draw() {
    const root = view();
    if (!$('site').value && !scoped().length) {
      root.innerHTML = `<div class="panel">${empty('ports','No devices in this view','VLANs appear after switches or wireless controllers are enrolled and polled.')}</div>`;
      return;
    }
    const all = data?.rows || [];
    const rows = filtered();
    const known = all.filter(r=>r.id!==UNKNOWN);
    const stats = [['VLANs',data ? known.length : null],['Subnets',data ? new Set(known.flatMap(r=>[...r.gateways.map(g=>g.prefix),...r.inferred.keys()])).size : null],
      ['Clients',data ? all.reduce((n,r)=>n+r.clients.length,0) : null],['VLAN not reported',data ? all.find(r=>r.id===UNKNOWN)?.clients.length || 0 : null]];
    const site = $('site').value;
    if (state.open!=null && !all.some(r=>r.id===state.open)) state.open = null;
    const html = `<section class="panel wclients site-vlans">
      <div class="panel-title"><h2>${objectIcon('vlans')} ${esc(site ? 'VLANs at '+site : 'VLANs at every site')}</h2></div>
      <div class="wclient-stats">${stats.map(([label,n])=>`<div class="metric"><span>${esc(label)}</span><strong>${formatCount(n)}</strong></div>`).join('')}</div>
      <div class="wclient-tools">
        <div class="field filter">${icon('search')}<input id="vlan-search" type="search" maxlength="120" autocomplete="off"
          aria-label="Search VLANs" placeholder="VLAN, subnet, SSID, switch or client IP${admin||preview()?' or MAC':''}"></div>
        <select id="vlan-sort" aria-label="Sort VLANs">${[['vlan','Sort by VLAN'],['subnet','Sort by subnet'],['clients','Sort by clients']].map(([k,v])=>option(k,v,state.sort)).join('')}</select>
      </div>
      <p class="wclient-meta" role="status">${esc(notes())}</p>
      <div class="vlan-list"></div>
    </section>`;
    const focus = document.activeElement?.id;
    if (root.dataset.html!==html) {
      root.dataset.html = html;
      root.innerHTML = html;
      const input = $('vlan-search');
      input.value = state.q;
      if (focus==='vlan-search') { input.focus(); input.setSelectionRange(input.value.length,input.value.length) }
    }
    const body = !data ? '' : rows.length ? table(['VLAN','Subnets','Clients','Wired','Wireless','SSIDs','Switches'],rows.map(r=>[
      `<button class="ap-link" data-vlan="${esc(r.id)}" aria-expanded="false"><span>${esc(vlanLabel(r.id))}</span>${r.id===UNKNOWN ? '' : notesView.mark('vlan',site,r.id)}${icon('right')}</button>`,
      `<span class="vlan-subnets">${subnets(r)}</span>`,formatCount(r.clients.length),formatCount(r.wired),formatCount(r.wireless),
      esc([...r.ssids].sort(collator.compare).join(', ') || null),esc([...r.switches].sort(collator.compare).join(', ') || null)
    ])) : empty('search',all.length ? 'No matching VLANs' : 'No VLANs reported',
      all.length ? 'Try a different search.' : 'VLANs appear once a switch reports its MAC table or routing table, or a controller reports its stations.');
    const area = root.querySelector('.vlan-list');
    const fresh = area.dataset.html!==body;
    if (fresh) { area.dataset.html = body; area.innerHTML = body }
    drop(area,all.find(r=>r.id===state.open),fresh);
  }
  // The open VLAN's clients unfold in a row of their own, right under that VLAN.
  // The row is kept out of the cached table HTML so it can animate in and out.
  function drop(area,r,fresh) {
    const open = r ? String(r.id) : '';
    for (const b of area.querySelectorAll('[data-vlan]')) {
      const on = b.dataset.vlan===open;
      b.setAttribute('aria-expanded',String(on));
      b.closest('tr').classList.toggle('vlan-open',on);
    }
    let row = area.querySelector('tr.vlan-drop:not(.closing)');
    if (row && row.dataset.for!==open) {
      const old = row;
      old.classList.add('closing');
      old.classList.remove('open');
      setTimeout(()=>old.remove(),340);
      row = null;
    }
    if (!r) return;
    const anchor = [...area.querySelectorAll('[data-vlan]')].find(b=>b.dataset.vlan===open)?.closest('tr');
    if (!anchor) return;
    if (!row) {
      row = document.createElement('tr');
      row.className = 'vlan-drop';
      row.dataset.for = open;
      row.innerHTML = `<td colspan="${anchor.children.length}"><div class="vlan-drop-wrap"><div class="vlan-drop-inner"></div></div></td>`;
      anchor.after(row);
      // A redraw of the whole table (new poll, sort, search) puts it back open at once.
      if (fresh) row.classList.add('open','still');
      else requestAnimationFrame(()=>requestAnimationFrame(()=>row.classList.add('open')));
    }
    const inner = row.querySelector('.vlan-drop-inner');
    // A wide VLAN table scrolls sideways. The dropdown stays as wide as what is visible.
    row.querySelector('.vlan-drop-wrap').style.width = (area.querySelector('.scroll')?.clientWidth || area.clientWidth)+'px';
    const more = detail(r);
    if (inner.dataset.html!==more) { inner.dataset.html = more; inner.innerHTML = more;
      const at = $('site').value;
      notesView.mount(inner.querySelector('[data-notes]'),at ? {kind:'vlan',site:at,ref:open} : null) }
  }
  function show() {
    draw();
    load();
  }
  view().addEventListener('input',e=>{
    if (e.target.id==='vlan-search') { state.q = e.target.value; draw() }
  });
  view().addEventListener('change',e=>{
    if (e.target.id==='vlan-sort') { state.sort = e.target.value; draw() }
  });
  view().addEventListener('click',e=>{
    if (e.target.closest('[data-vclose]')) { state.open = null; draw(); return }
    const step = e.target.closest('[data-vpage]')?.dataset.vpage;
    if (step) { state.start = Math.max(0,state.start+Number(step)*size); draw(); return }
    const id = e.target.closest('[data-vlan]')?.dataset.vlan;
    if (id===undefined) return;
    const value = id===UNKNOWN ? UNKNOWN : Number(id);
    state.open = state.open===value ? null : value;
    state.start = 0;
    draw();
    if (state.open!=null) setTimeout(()=>{
      const row = view().querySelector('tr.vlan-drop.open:not(.closing)');
      // Keep the VLAN's own row in sight when its clients run past the window.
      if (row && row.getBoundingClientRect().bottom>innerHeight) row.previousElementSibling?.scrollIntoView({block:'start',behavior:'smooth'});
    },360);
  });
  return {page:show,sviVlan,network};
})();
