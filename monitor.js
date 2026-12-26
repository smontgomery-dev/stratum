'use strict';

// Never persist wired identities, including the search term, in URL or preferences.
const monitor = (() => {
  const esc=escapeText;
  const mayRead=()=>admin || preview();
  const fresh=d=>['online','partial'].includes(status(d));
  const available=d=>fresh(d) && d.latest.learned_count!=null;
  const key=()=>JSON.stringify([currentUser.name,tenant,$('site').value]);
  const valid=(d,r)=>available(d) && r && (preview() || r.stamp===d.latest.stamp);
  const index=e=>[e.mac,e.mac.replaceAll(':',''),e.name,e.ip,e.port,shortPort(e.port),e.vlan].join(' ').toLowerCase();
  function matches(text,q) {
    if (!text) return false;
    const flat=q.replace(/[.:\s-]/g,'');
    return text.includes(q) || (/^[a-f0-9]{3,12}$/.test(flat) && text.includes(flat));
  }

  const roleNames={telephone:'Phone','access-point':'Access point',bridge:'Bridge',station:'Station',router:'Router',docsis:'DOCSIS',repeater:'Repeater'};
  const roles=peer=>(peer.capabilities||[]).map(c=>roleNames[c]).filter(Boolean).join(' · ');
  const peerName=n=>n.remote_name || n.remote_address || 'Unnamed neighbor';
  const lookupPort=(d,name)=>name && d.latest.ports?.find(p=>shortPort(p.port).toLowerCase()===shortPort(name).toLowerCase());
  function includesPort(p,report,filter) {
    switch (filter) {
      case 'locked': return p.security_locked===true;
      case 'secured': return p.secure_count>0;
      case 'connected': return connected(p);
      case 'other': return !connected(p);
      case 'peers': return report.peers.has(p.port);
      case 'learned': return report.current && p.mac_count>0;
      case 'multi': return report.current && p.mac_count>1;
      case 'quiet': return report.current && p.mac_count===0;
      default:return true;
    }
  }
  function identity(p,report) {
    const peers=report.peers.get(p.port), rows=report.rows.get(p.port);
    let title='';
    if (peers) title=peerName(peers[0])+(peers.length>1?' +'+(peers.length-1):'');
    else if (report.current && p.mac_count>1) title=formatCount(p.mac_count)+' MACs';
    else if (rows) title=rows[0].name || rows[0].ip || rows[0].mac;
    if (!title) return '—';
    return `<span class="learned-name" title="${esc(title)}">${esc(title)}</span>`;
  }
  async function forDevice(d) {
    const result={state:'unavailable',current:available(d),search:new Map(),rows:new Map(),peers:new Map(),secure:new Map()};
    const add=(map,k,v,text)=>{
      if (!map.has(k)) map.set(k,[]);
      map.get(k).push(v);
      result.search.set(k,(result.search.get(k)||'')+' '+text.toLowerCase());
    };
    if (fresh(d)) for (const n of d.latest.neighbors||[]) {
      add(result.peers,n.port,n,[n.remote_name,n.remote_address,n.remote_port,n.protocol,n.platform,roles(n)].join(' '));
    }
    const security=fresh(d) && d.latest.ports?.some(p=>p.secure_count>0);
    if (!mayRead() || (!result.current && !security)) return result;
    try {
      const r=(await api('wired?device='+encodeURIComponent(d.id)))?.[d.id];
      if (r && (preview() || r.stamp===d.latest.stamp)) {
        result.state=r.stamp;
        if (result.current) for (const e of r.entries) add(result.rows,e.port,e,index(e));
        if (security) for (const e of r.secure||[]) add(result.secure,e.port,e,index(e));
      }
    } catch { result.state='failed' }
    return result;
  }

  // One explanation per observation. The port panel, Wired clients, Trace MAC and the
  // diagram search all use it, so the same sighting reads the same everywhere.
  // A forwarding entry says where a frame arrived, not where a cable ends.
  const samePort=(a,b)=>!!a && !!b && shortPort(a).toLowerCase()===shortPort(b).toLowerCase();
  const peersOf=(d,p)=>(fresh(d) && Array.isArray(d.latest.neighbors) ? d.latest.neighbors : []).filter(n=>samePort(n.port,p.port));
  const lookups=new Map();
  function siteLookup(d) {
    const stamp=devices.map(o=>o.id+o.latest.stamp).join();
    const hit=lookups.get(d.site);
    if (hit?.stamp===stamp) return hit.find;
    const find=neighborLookup(devices.filter(o=>o.site===d.site));
    lookups.set(d.site,{stamp,find});
    return find;
  }
  function explain(d,p,e) {
    if (!p && e && e.port==null) return {kind:'switch',label:'Connected to this switch',rank:1,
      reason:'UniFi reports the switch this client connects through, but not the port.'};
    if (!p) return {kind:'unknown',label:'Unmatched port',rank:7,
      reason:'This port is not in the switch’s latest interface list, so the sighting cannot be placed.'};
    const here=shortPort(p.port);
    if (e?.name) return {kind:'advertised',label:'Advertised here',rank:0,
      reason:`Sent LLDP or CDP from this MAC on ${here}. The switch matched the source MAC to the local port.`};
    const peers=peersOf(d,p);
    const find=peers.length ? siteLookup(d) : null;
    for (const n of peers) {
      const peer=find(n);
      if (peer && peer!==d) {
        const reporting=available(peer);
        return {kind:'uplink',label:'Seen through uplink',rank:5,peer,peerPort:n.remote_port,
          reason:`${here} connects to ${peer.name}, a managed switch. The client is attached further along.`+
            (reporting ? '' : ` Evidence ends here: ${peer.name} has no current client report.`)};
      }
    }
    if (/^(po|port-channel|ae|bond)\d/i.test(p.port)) return {kind:'transit',label:'Aggregate',rank:6,
      reason:`Learned on ${here}, a link aggregate. The client is beyond this ${isFirewall(d)?'firewall':'switch'}.`};
    if (peers.length) {
      const n=peers[0], what=roles(n), caps=n.capabilities||[];
      const via=caps.includes('telephone')?'phone':caps.includes('access-point')?'access point':
        caps.some(c=>['bridge','router'].includes(c))?'unmanaged switch':'neighbor';
      return {kind:'behind',label:'Behind '+via,rank:2,through:peerName(n),
        reason:`Learned through ${peerName(n)}${what?' ('+what+')':''}, which advertises itself on ${here}. This MAC is a separate device.`+
          (via==='unmanaged switch'?` Evidence ends here: Stratum does not manage ${peerName(n)}.`:'')};
    }
    if (/trunk/i.test(p.vlan)) return {kind:'transit',label:'Trunk',rank:6,
      reason:`Learned on trunk ${here} with no neighbor report. Evidence ends at this port.`};
    if (p.mac_count>1) return {kind:'shared',label:'Shared port',rank:3,
      reason:`One of ${formatCount(p.mac_count)} MACs on ${here}. A phone, hub or unmanaged switch may sit between.`};
    return {kind:'learned',label:'Learned here',rank:1,
      reason:`The only MAC on access port ${here}. Direct attachment is likely but not confirmed.`};
  }
  const tag=x=>`<span class="observation ${x.kind}" title="${esc(x.reason)}">${esc(x.label)}</span>`;
  // Name switches whose evidence is missing so a trace never implies full coverage.
  function coverage(switches,reported) {
    const missing=switches.filter(s=>!reported.has(s.id));
    if (!missing.length) return `All ${switches.length} switches at this site reported.`;
    const names=missing.slice(0,4).map(s=>s.name+' ('+(fresh(s)?(s.latest.learned_count==null?'no client table':'report expired'):labels[status(s)].toLowerCase())+')');
    return `${switches.length-missing.length} of ${switches.length} switches reported. No evidence from ${names.join(', ')}${missing.length>4?' and '+(missing.length-4)+' more':''}.`;
  }
  const caution='A learned MAC can be behind an uplink, phone or access point.';
  function port(p,report,d) {
    const peers=report.peers.get(p.port)||[], rows=report.rows.get(p.port)||[];
    const resolve=peers.length ? neighborLookup(devices.filter(other=>other.site===d.site && other!==d)) : null;
    const cards=peers.map(n=>{
      const peer=resolve(n);
      const name=esc(peerName(n));
      const target=peer && lookupPort(peer,n.remote_port);
      const title=peer?`<button class="peer-jump" ${link(peer,target?.port||'')}>${name}${icon('arrow')}</button>`:`<b>${name}</b>`;
      const detail=[n.platform,roles(n),n.remote_name && n.remote_address,n.remote_port && 'Port '+n.remote_port].filter(Boolean);
      return `<div class="peer-info">${icon('topology')}<div>${title}${detail.length?`<small>${esc(detail.join(' · '))}</small>`:''}</div>
        <span>${esc(n.protocol||'Neighbor')}</span></div>`;
    }).join('');
    let body='';
    if (!report.current) body=isFirewall(d)?'No current MAC table from this firewall. Wired clients come from switches at the site.':'No current MAC table for this switch.';
    else if (!mayRead()) body=`${p.mac_count} learned · Sign in as an administrator for addresses.`;
    else if (typeof report.state!=='number') body='Client report unavailable. Waiting for the next refresh.';
    else if (rows.length) {
      const term=$('port-search').value.trim().toLowerCase();
      const matching=term?rows.filter(e=>matches(index(e),term)):[];
      const visible=matching.length?matching:rows;
      const notes=new Map(rows.map(e=>[e,explain(d,p,e)]));
      const kinds=[...new Set([...notes.values()].map(x=>x.kind))];
      const lead=kinds.length===1 ? notes.get(rows[0]).reason : `${rows.length} records with different explanations. Hover a label for the reason.`;
      body=`<p class="observation-lead">${esc(lead)}</p>`+
        table(['MAC address','VLAN','Advertised name','IP address','Observation','Site lookup'],visible.slice(0,50).map(e=>[
          esc(e.mac),esc(e.vlan),esc(e.name),esc(e.ip),tag(notes.get(e)),
          `<button class="trace-link" data-mac="${esc(e.mac)}" data-vlan="${esc(e.vlan)}">${icon('search')}Trace MAC</button>`]))+
        (visible.length>50 || visible.length!==rows.length?`Showing ${Math.min(visible.length,50)} of ${rows.length}. Search by MAC to narrow the list.`:'');
    } else body='No dynamic MACs learned.';
    return `<div class="port-clients">${cards}<div class="learned-head"><b>Wired clients</b><span>RX ${rate(p[rx])} · TX ${rate(p[tx])}</span></div>${body}</div>`;
  }

  // A forwarding table is a set of observations, not a confirmed physical path.
  // Filter in memory so a client MAC never appears in a URL, log or bookmark.
  let traceId=0;
  const traceDialog=$('mac-trace'), traceResults=$('trace-results');
  traceDialog.onclose=()=>{traceId++;traceResults.replaceChildren()};
  async function trace(d,mac,vlan) {
    if (!mayRead() || !available(d)) return;
    const request=++traceId, owner=tenant;
    traceResults.textContent='Reading current switch reports…';
    traceDialog.showModal();
    const local=devices.filter(s=>s.site===d.site && !isController(s));
    try {
      const reports=await api('wired?site='+encodeURIComponent(d.site));
      if (request!==traceId || owner!==tenant || !traceDialog.open || !reports) return;
      const seen=[], reported=new Set();
      for (const s of local) {
        const report=reports[s.id];
        if (!valid(s,report)) continue;
        reported.add(s.id);
        for (const e of report.entries) {
          if (e.mac!==mac || String(e.vlan)!==vlan) continue;
          const p=lookupPort(s,e.port);
          seen.push({s,e,p,why:explain(s,p,e)});
        }
      }
      // Most direct evidence first. Each sighting keeps its own poll time.
      seen.sort((a,b)=>a.why.rank-b.why.rank || collator.compare(a.s.name,b.s.name));
      const best=seen[0]?.why;
      const verdict=!seen.length ? '' : best.kind==='advertised' ? `Advertised on ${seen[0].s.name} ${shortPort(seen[0].e.port)}.` :
        best.kind==='learned' ? `Most likely attached at ${seen[0].s.name} ${shortPort(seen[0].e.port)}. Not confirmed by a neighbor report.` :
        best.kind==='behind' ? `Connected through ${best.through} on ${seen[0].s.name} ${shortPort(seen[0].e.port)}.` :
        'No access-port sighting. The client may sit behind a device Stratum does not manage.';
      traceResults.innerHTML=`<div class="trace-meta"><b>${esc(mac)}</b> · VLAN ${esc(vlan)} · ${esc(d.site)}</div>
        ${verdict?`<p class="trace-verdict">${esc(verdict)}</p>`:''}
        <p>${esc(coverage(local,reported))} Other VLANs, sites and organizations are excluded.</p>`+
        (seen.length?seen.map(({s,e,p,why})=>{
          const here=s.id===d.id && e.port===$('ports')?.dataset.selected;
          const onward=why.peer ? `<span class="trace-onward">Managed peer <button class="ap-link" ${link(why.peer,lookupPort(why.peer,why.peerPort)?.port||'')}>${esc(why.peer.name)}${why.peerPort?' · '+esc(shortPort(why.peerPort)):''}</button></span>` : '';
          return `<div class="trace-row"><button class="trace-hop" ${link(s,e.port)} ${here || !p?'disabled':''}>
            ${icon('switch')}<span><b>${esc(s.name)} · ${esc(shortPort(e.port))}</b> ${tag(why)}
            <small>${esc(why.reason)}</small>
            <small>${esc([e.name,e.ip,'Polled '+date(s.latest.stamp)].filter(Boolean).join(' · '))}</small></span>
            ${here?'Selected':p?icon('right'):''}</button>${onward}</div>`;
        }).join(''):'No current sightings of this MAC on the same VLAN.');
    } catch {
      if (request===traceId) traceResults.textContent='Could not read site reports. Close and retry.';
    }
  }
  function jump(button) {
    const d=devices.find(s=>s.id===button.dataset.device);
    if (!d || d.site!==devices.find(s=>s.id===selected)?.site) return;
    if (traceDialog.open) traceDialog.close();
    inspect(d.id,button.dataset.interface || undefined);
  }
  traceResults.onclick=e=>{
    const b=e.target.closest('button[data-device]');
    if (b) jump(b);
  };
  $('inspection').addEventListener('click',e=>{
    const b=e.target.closest('.port-clients button');
    if (!b) return;
    const d=devices.find(s=>s.id===selected);
    if (d && b.dataset.mac) trace(d,b.dataset.mac,b.dataset.vlan);
    else if (b.dataset.device) jump(b);
  });
  function link(d,name) {
    return `data-device="${esc(d.id)}" data-interface="${esc(name)}"`;
  }

  let panelKey='',panelQuery='';
  function diagram() {
    const toggle=$('map-clients'), panel=$('map-client-list');
    if (!toggle) return;
    function show(open) {
      panel.hidden=!open;
      toggle.setAttribute('aria-pressed',String(open));
      if (open) clients(panel,true);
      else {
        panel.replaceChildren();
        document.querySelectorAll('.tnode.located').forEach(el=>el.classList.remove('located'));
      }
    }
    toggle.onclick=()=>{
      panelKey=panel.hidden?key():'';
      panelQuery='';
      show(!!panelKey);
      topoApply(true);
      panel.querySelector('input')?.focus();
    };
    show(panelKey===key());
  }

  async function clients(view,map=false) {
    const scope=key();
    if (!mayRead()) {
      view.innerHTML='<p class="panel discovery-note">Full addresses require an administrator account. Select a switch to view counts by port.</p>';
      return;
    }
    if (view.dataset.scope!==scope || !view.querySelector('input')) {
      view.dataset.scope=scope;
      view.innerHTML=`<div class="panel discovery">
        <div class="discovery-head"><h2>${map?'Find a client':'Learned addresses'}</h2>
        <input type="search" maxlength="160" autocomplete="off" aria-label="Search wired clients" placeholder="MAC, IP, name, port or VLAN"></div>
        <p class="discovery-meta" role="status">Reading latest reports…</p><div class="discoveries"></div>
        <div class="discovery-foot"><small></small><button data-prev>Previous</button><button data-next>Next</button></div>
        </div>`;
      if (map) view.querySelector('input').value=panelQuery;
    }
    const field=view.querySelector('input'), meta=view.querySelector('.discovery-meta');
    const list=view.querySelector('.discoveries'), foot=view.querySelector('.discovery-foot');
    const request=view.requestId=(view.requestId||0)+1;
    const switches=scoped().filter(d=>!isController(d));
    let reports;
    try {
      reports=switches.some(available) ? await api('wired?site='+encodeURIComponent($('site').value)) : {};
    } catch { reports=null }
    if (view.requestId!==request || scope!==key() || !field.isConnected) return;
    const rows=[];
    let reporting=0;
    for (const d of switches) {
      const report=reports?.[d.id];
      if (!valid(d,report)) continue;
      reporting++;
      const ports=new Map(d.latest.ports?.map(p=>[p.port,p]));
      for (const entry of report.entries) {
        const p=ports.get(entry.port);
        const search=index(entry)+' '+[d.name,d.site,p?.description].join(' ').toLowerCase();
        const why=explain(d,p,entry);
        rows.push({d,entry,search:search+' '+why.label.toLowerCase(),why});
      }
    }
    // Keep every observation, placing direct evidence before possible transit links.
    rows.sort((a,b)=>a.why.rank-b.why.rank);
    const size=map?12:30;
    let start=Number(field.dataset.start||0) || 0;
    function update() {
      const q=field.value.trim().toLowerCase();
      if (map) panelQuery=field.value;
      const hits=q ? rows.filter(r=>matches(r.search,q)) : rows;
      if (map) {
        const found=new Set(hits.map(r=>r.d.id));
        view.parentElement.querySelectorAll('.tnode[data-node]').forEach(el=>el.classList.toggle('located',!!q && found.has(el.dataset.node)));
      }
      meta.textContent=!reports ? 'Could not load client reports. Retrying on refresh.' :
        `${formatCount(hits.length)} ${hits.length===1?'record':'records'} · ${reporting} of ${switches.length} switches reporting. ${caution}`;
      if (start>=hits.length) start=0;
      field.dataset.start=start;
      const batch=hits.slice(start,start+size);
      if (!batch.length) list.innerHTML=`<p class="discovery-note">${reporting ? 'No matching addresses.' : 'No current reports. Check the release, table permissions and collector access.'}</p>`;
      else if (map) list.innerHTML=batch.map(({d,entry:e,why})=>`<button ${link(d,e.port)} title="${esc(why.reason)}">
          <strong>${esc(e.mac)}</strong><span>${esc(d.name)} · ${esc(shortPort(e.port))}</span>
          <small>${esc([e.name,e.ip].filter(Boolean).join(' · ') || why.label)} · VLAN ${esc(e.vlan)}</small></button>`).join('');
      else list.innerHTML=table(['MAC address','Advertised name','IP address','VLAN','Switch','Port','Observation','Last poll'],
        batch.map(({d,entry:e,why})=>[
          `<button class="ap-link" ${link(d,e.port)}>${esc(e.mac)}</button>`,esc(e.name),esc(e.ip),esc(e.vlan),
          esc(d.name),`<button class="ap-link" ${link(d,e.port)}>${esc(shortPort(e.port))}</button>`,
          `${tag(why)}<small class="observation-why">${esc(why.reason)}</small>`,date(d.latest.stamp)]));
      foot.hidden=hits.length<=size;
      foot.querySelector('small').textContent=`${start+1}–${start+batch.length} of ${formatCount(hits.length)}`;
      foot.querySelector('[data-prev]').disabled=!start;
      foot.querySelector('[data-next]').disabled=start+size>=hits.length;
    }
    field.oninput=()=>{start=0;update()};
    foot.querySelector('[data-prev]').onclick=()=>{start-=size;update();list.scrollTop=0};
    foot.querySelector('[data-next]').onclick=()=>{start+=size;update();list.scrollTop=0};
    update();
  }

  // A rate reported as zero is a measurement. An absent rate stays missing.
  const rx='rx_bps', tx='tx_bps';
  function rate(n) {
    if (!Number.isFinite(n)) return '—';
    const i=n>=1e12?4:n>=1e9?3:n>=1e6?2:n>=1e3?1:0;
    return Number((n/1000**i).toPrecision(3))+' '+['bps','Kbps','Mbps','Gbps','Tbps'][i];
  }
  function pair(p) { return rate(p[rx])+' / '+rate(p[tx]) }
  const physical=s=>(s?.ports||[]).filter(p=>(/^(?:Gi|Te|Twe|Fo|Hu|Eth|Fa|FastEthernet|TwoGigabitEthernet|FiveGigabitEthernet|(?:ge|xe|et)-)\d+(?:\/\d+)*$/i.test(shortPort(p.port)) || /^Port \d+$/.test(p.port)) && !/^Gi0\/0$/i.test(shortPort(p.port)));
  const measured=p=>Number.isFinite(p[rx]) || Number.isFinite(p[tx]);
  const traffic=p=>(p[rx]||0)+(p[tx]||0);
  const busiest=s=>physical(s).filter(measured).sort((a,b)=>traffic(b)-traffic(a));
  // An API key gives no rate per UniFi port, but it does give the rate of the switch's uplink.
  const uplinkOf=s=>s?.unifi_member && measured(s.unifi_member) ? s.unifi_member : null;
  function total(sample,uplink=false) {
    const ports=physical(sample);
    // A port without a link carries nothing, so its missing rate leaves no gap in the total.
    const out={size:ports.length,missing:ports.filter(p=>connected(p) && !(Number.isFinite(p[rx]) && Number.isFinite(p[tx]))).length};
    for (const dir of [rx,tx]) {
      const values=ports.map(p=>p[dir]).filter(Number.isFinite);
      out[dir]=uplink?uplinkOf(sample)?.[dir]??null:values.length?values.reduce((a,b)=>a+b,0):null;
      out[dir+'Count']=values.length;
    }
    return out;
  }
  // Why a switch shows no rate per port, in the terms of its own platform.
  function noRates(d,uplink) {
    if (d.platform==='iosxe') return 'No physical port rates reported. Check IOS XE interface statistics.';
    if (d.platform!=='unifi-device') return 'This switch reports no traffic per port.';
    // Another switch of the same console with rates means that the sign-in is not the reason.
    const others=devices.some(o=>o.parent===d.parent && o!==d && busiest(o.latest).length);
    const why=others?'':unifiDetail(devices.find(o=>o.id===d.parent));
    return (uplink?'UniFi reports no traffic per port for this switch, so this is the traffic of its uplink.':'UniFi reports no traffic for this switch.')+
      (why && ' '+why.replace('them','the traffic per port'));
  }
  const clock=t=>new Date(t*1000).toLocaleTimeString([],{hour:'2-digit',minute:'2-digit'});
  function chart(samples,large=false) {
    const peak=Math.max(0,...samples.flatMap(p=>[p[rx]||0,p[tx]||0]));
    if (!samples.some(measured)) return '<span class="no-rates">No reported rates in this window</span>';
    const first=samples[0].stamp, last=samples.at(-1).stamp;
    const gaps=samples.slice(1).map((s,i)=>s.stamp-samples[i].stamp).sort((a,b)=>a-b);
    const interval=gaps[Math.floor((gaps.length-1)/2)];
    const w=large?800:320,h=large?142:70;
    function line(dir) {
      const paths=[];
      let path=[];
      for (const [i,p] of samples.entries()) {
        if (!Number.isFinite(p[dir]) || (i && p.stamp-samples[i-1].stamp>interval*2.5)) path=[];
        if (!Number.isFinite(p[dir])) continue;
        if (!path.length) paths.push(path);
        const x=first===last?w:w*(p.stamp-first)/(last-first);
        path.push([x.toFixed(1),(h-p[dir]*h/(peak||1)).toFixed(1)]);
      }
      return paths.map(points=>`<polyline class="${dir}" vector-effect="non-scaling-stroke" points="${points.join(' ')} ${points.at(-1)}"/>`).join('');
    }
    return `<span class="trend"><svg viewBox="-3 -5 ${w+6} ${h+10}" preserveAspectRatio="none" aria-hidden="true">${line(tx)}${line(rx)}</svg>
      <span class="trend-labels"><span>${clock(first)}</span><span>Peak ${rate(peak)}</span><span>${clock(last)}</span></span></span>`;
  }
  // Use the actual sample timestamps for the cursor, including irregular polling.
  function bindTrend(container,points) {
    const trend=container.querySelector('.trend');
    if (!trend) return;
    const svg=trend.querySelector('svg');
    const control=container.matches('button')?container:trend;
    if (control===trend) {
      trend.tabIndex=0;
      trend.setAttribute('role','group');
      trend.setAttribute('aria-label','Switch traffic. Use the arrow keys to inspect a poll.');
    }
    const cursor=document.createElement('span');
    cursor.className='trend-cursor';
    cursor.hidden=true;
    const readout=document.createElement('span');
    readout.className='trend-readout';
    readout.setAttribute('aria-live','polite');
    trend.append(cursor,readout);
    const first=points[0].stamp,last=points.at(-1).stamp;
    let index=points.length-1;
    function show(i) {
      index=Math.max(0,Math.min(points.length-1,i));
      const point=points[index];
      cursor.hidden=false;
      cursor.style.left=(first===last?100:100*(point.stamp-first)/(last-first))+'%';
      readout.textContent=`${clock(point.stamp)} · RX ${rate(point[rx])} · TX ${rate(point[tx])}`;
    }
    function reset() {cursor.hidden=true;readout.textContent='';index=points.length-1}
    svg.onpointermove=e=>{
      const box=svg.getBoundingClientRect();
      const target=first+(last-first)*(e.clientX-box.left)/box.width;
      show(points.reduce((best,p,i)=>Math.abs(p.stamp-target)<Math.abs(points[best].stamp-target)?i:best,0));
    };
    svg.onpointerleave=control.onblur=reset;
    control.onkeydown=e=>{
      if (!['ArrowLeft','ArrowRight'].includes(e.key)) return;
      e.preventDefault();
      show(index+(e.key==='ArrowLeft'?-1:1));
    };
  }

  const isWall=()=>$('shell').classList.contains('wall');
  function wall(on) {
    $('shell').classList.toggle('wall',on);
    if (!on && document.fullscreenElement===$('shell')) document.exitFullscreen().catch(()=>{});
  }
  function toggleWall() {
    wall(!isWall());
    if (isWall() && !document.fullscreenElement) $('shell').requestFullscreen?.().catch(()=>{});
    writeRoute();
    noc();
  }
  document.addEventListener('fullscreenchange',()=>{
    if (!document.fullscreenElement && isWall()) toggleWall();
  });
  document.addEventListener('keydown',e=>{
    if (isWall() && e.key==='Escape' && !document.querySelector('dialog[open]')) toggleWall();
  });
  function configure(switches,d,prefs,pins) {
    const form=$('noc-form'), dialog=$('noc-settings'), scope=key();
    form.innerHTML=`<label>Display name<input name="title" maxlength="52" value="${esc(prefs.title||'')}" placeholder="Switch throughput"></label>
      <label>Switch<select name="device">${switches.map(s=>`<option value="${esc(s.id)}" ${s===d?'selected':''}>${esc(s.name)} · ${esc(s.site)}</option>`).join('')}</select></label>
      <div class="pin-toolbar"><b>Pinned interfaces</b><small></small></div>
      <input type="search" placeholder="Filter by interface or description" aria-label="Filter interfaces">
      <div class="pin-list"></div>
      <label class="pin-check"><input name="rank" type="checkbox" ${prefs.rank===false?'':'checked'}>Show busiest ports</label>
      <fieldset class="noc-panels"><legend>Panels</legend>${Object.entries(panelNames).map(([k,label])=>
        `<label class="pin-check"><input name="panel" type="checkbox" value="${k}" ${hidden(prefs).has(k)?'':'checked'}>${label}</label>`).join('')}</fieldset>
      <small>Saved in this browser for your account, organization and site filter.</small>
      <div class="actions"><button type="button">Cancel</button><button class="primary">Save dashboard</button></div>`;
    const select=form.elements.device, search=form.querySelector('[type=search]'), list=form.querySelector('.pin-list');
    function filter() {
      const selected=list.querySelectorAll(':checked').length;
      form.querySelector('.pin-toolbar small').textContent=selected+' of 6 selected';
      for (const label of list.querySelectorAll('label')) {
        const box=label.querySelector('input');
        box.disabled=!box.checked && selected>=6;
        label.hidden=!label.textContent.toLowerCase().includes(search.value.toLowerCase());
      }
    }
    function options() {
      const device=switches.find(s=>s.id===select.value);
      const items=device.latest.ports || [];
      const names=device===d?pins:[];
      const missing=names.filter(n=>!items.some(p=>p.port===n)).map(port=>({port,description:'Unavailable'}));
      list.innerHTML=[...missing,...items].map(p=>`<label class="pin-check"><input type="checkbox" value="${esc(p.port)}" ${names.includes(p.port)?'checked':''}>${esc(p.port)} <small>${esc(p.description||'')}</small></label>`).join('') || '<small>No ports reported</small>';
      search.value='';
      filter();
    }
    select.onchange=options;
    list.onchange=search.oninput=filter;
    options();
    form.querySelector('button').onclick=()=>dialog.close();
    form.onsubmit=e=>{
      e.preventDefault();
      dialog.close();
      if (scope!==key()) return;
      const config={id:select.value,title:form.elements.title.value.trim(),rank:form.elements.rank.checked,
        pins:[...list.querySelectorAll(':checked')].map(input=>input.value),
        hide:[...form.querySelectorAll('[name=panel]:not(:checked)')].map(input=>input.value)};
      const value=JSON.stringify(config);
      preference.set('noc.'+scope,value);
      temporary.set(scope,value);
      noc();
    };
    dialog.showModal();
  }


  // Fleet panels under the switch: status, top clients, issues, devices to check,
  // upcoming restarts and updates, and CVE exposure. Each reads an existing API.
  const panelNames={summary:'Status summary',clients:'Top clients',issues:'Active issues',
    attention:'Devices needing attention',maintenance:'Upcoming maintenance',cves:'Vulnerability exposure'};
  const hidden=prefs=>new Set(Array.isArray(prefs.hide)?prefs.hide:[]);
  const extras={key:'',at:{},data:{},window:'now'};
  const OPEN_TASKS=['scheduled','sending','sent','down','staging','staged','activating','reloading','committing','aborting','reverting'];
  const RECENT_RESTART=86400;
  function bytes(n) {
    if (!Number.isFinite(n)) return '—';
    const i=n>=1e15?5:n>=1e12?4:n>=1e9?3:n>=1e6?2:n>=1e3?1:0;
    return Number((n/1000**i).toPrecision(3))+' '+['B','KB','MB','GB','TB','PB'][i];
  }
  const plural=(n,word)=>`${formatCount(n)} ${word}${n===1?'':'s'}`;
  function until(stamp) {
    const s=stamp-now();
    if (s<=0) return 'now';
    return 'in '+(s<3600?Math.max(1,Math.round(s/60))+' min':s<86400?Math.round(s/3600)+' h':Math.round(s/86400)+' d');
  }
  async function loadExtras(scope,off) {
    if (extras.key!==scope) Object.assign(extras,{key:scope,at:{},data:{}});
    const site=$('site').value, q=site?'site='+encodeURIComponent(site):'';
    const hours=extras.window==='day'?24:1;
    const want=k=>!off.has(k) || (k!=='clients' && !off.has('summary'));
    const sources={
      issues:[want('issues') || want('attention'),refreshEvery,()=>api('issues?hours=24'+(q?'&'+q:''))],
      ['talkers'+hours]:[want('clients'),refreshEvery,()=>api(`talkers?hours=${hours}${q?'&'+q:''}`)],
      cves:[want('cves'),300000,()=>api('cves'+(q?'?'+q:''))],
      restarts:[want('maintenance'),60000,()=>api('restarts'+(q?'?'+q:''))],
      jobs:[want('maintenance'),60000,()=>api('software/jobs'+(q?'?'+q:''))]
    };
    const due=Object.entries(sources).filter(([k,[needed,every]])=>needed && !(Date.now()-(extras.at[k]||0)<every-1000));
    await Promise.all(due.map(async([k,[,,read]])=>{
      extras.at[k]=Date.now();
      try { extras.data[k]=await read() }
      catch (e) { if (!extras.data[k] || extras.data[k].error) extras.data[k]={error:e.message} }
    }));
    if (extras.key!==scope) return null;
    return {...extras.data,talkers:extras.data['talkers'+hours]};
  }
  const failed=x=>!x || x.error;
  function section(name,title,body,tools='') {
    return `<section class="panel noc-panel noc-${name}" aria-label="${esc(title)}"><div class="traffic-head"><h2>${esc(title)}</h2>${tools}</div>${body}</section>`;
  }
  const quiet=(text)=>`<p class="noc-empty">${esc(text)}</p>`;
  function attention(rows) {
    const t=now();
    return rows.flatMap(d=>{
      const state=status(d);
      if (['stale','error'].includes(state)) return [{d,tone:'error',rank:0,what:state==='stale'?'Not polled on time':'Poll failing',
        when:d.latest.stamp?'Last answer '+ago(d.latest.stamp)+' ago':'Never answered'}];
      if (state==='partial') return [{d,tone:'partial',rank:1,what:'Partial poll',when:d.latest.reason||'Some reads failed'}];
      const up=d.latest.uptime_seconds;
      if (fresh(d) && Number.isInteger(up) && up<RECENT_RESTART && d.latest.stamp) {
        return [{d,tone:'partial',rank:2,what:'Restarted',when:ago(d.latest.stamp-up)+' ago',at:d.latest.stamp-up}];
      }
      return [];
    }).sort((a,b)=>a.rank-b.rank || (b.at||0)-(a.at||0) || a.d.name.localeCompare(b.d.name));
  }
  function noClients() {
    const rows=scoped();
    if (rows.some(d=>d.platform==='unifi-device') && !rows.some(d=>busiest(d.latest).length || d.platform==='c9800')) {
      return 'UniFi reports no traffic per port here, so the traffic of each client cannot be measured.';
    }
    return 'No client traffic measured yet. It appears after two polls of a switch that reports traffic per port, or of a Catalyst 9800.';
  }
  function clientsPanel(x) {
    const mode=extras.window;
    const tabs=`<div class="segmented" role="group" aria-label="Top clients window">${[['now','Right now'],['hour','1 hour'],['day','24 hours']]
      .map(([k,l])=>`<button data-window="${k}" aria-pressed="${mode===k}">${l}</button>`).join('')}</div>`;
    if (failed(x)) return section('clients','Top clients',quiet(x?.error||'Loading clients…'),tabs);
    const nowRate=c=>(c.rx_bps??0)+(c.tx_bps??0);
    const list=(mode==='now'?x.clients.filter(c=>c.rx_bps!=null||c.tx_bps!=null).sort((a,b)=>nowRate(b)-nowRate(a)):x.clients).slice(0,10);
    const value=c=>mode==='now'?nowRate(c):c.rx+c.tx;
    const top=list.length?value(list[0]):0;
    const rows=list.map((c,i)=>{
      const name=c.name || (c.kind==='shared'?`${c.clients} clients`:c.ip || c.mac || 'Unknown client');
      const where=c.kind==='wireless'?[c.ap?'AP '+c.ap:null,c.ssid].filter(Boolean).join(' · '):[c.port?shortPort(c.port):null,c.vlan?'VLAN '+c.vlan:null].filter(Boolean).join(' · ');
      const ids=[c.ip,c.mac].filter(Boolean).filter(v=>v!==name).join(' · ');
      const width=top?Math.max(2,Math.round(100*value(c)/top)):0;
      const split=mode==='now'?`${rate(c.tx_bps)} ↓ · ${rate(c.rx_bps)} ↑`:`${bytes(c.tx)} ↓ · ${bytes(c.rx)} ↑`;
      return `<li><span class="talker-rank">${i+1}</span>
        <div class="talker-who"><b>${icon(c.kind==='wireless'?'wifi':'plug')}<span>${esc(name)}</span>${c.kind==='shared'?'<em>Shared port</em>':''}</b><small>${esc(ids||'—')}</small></div>
        <button class="talker-where" data-device="${esc(c.device)}"${c.kind!=='wireless'&&c.port?` data-interface="${esc(c.port)}"`:''}><span>${esc(c.device_name)}</span><small>${esc(where||c.site)}</small></button>
        <div class="talker-volume"><strong>${mode==='now'?rate(nowRate(c)):bytes(c.rx+c.tx)}</strong>
          <span class="talker-bar" aria-hidden="true"><i style="width:${width}%"></i></span><small>${split}</small></div></li>`;
    }).join('');
    const summary=x.clients.length?`<p class="noc-sub">${mode==='now'?'Current rate at the last poll, among the busiest clients of the past hour':`${bytes(x.total.rx+x.total.tx)} measured · ${plural(x.client_count,'client')}`} · Download ↓ is toward the client</p>`:'';
    return section('clients','Top clients',rows?`${summary}<ol class="talker-list noc-talkers">${rows}</ol>`:
      quiet(x.clients.length?'No client is moving traffic right now.':noClients()),tabs);
  }
  function issuesPanel(x) {
    const open=`<button class="link" data-page="monitoring">All issues</button>`;
    if (failed(x)) return section('issues','Active issues',quiet(x?.error||'Loading issues…'),open);
    const names={device_down:'Device unreachable',link_down:'Link down',port_flap:'Port flapping',err_disabled:'Port error-disabled',
      neighbor_down:'Routing neighbor down',route_flap:'Routing neighbor flapping',hardware:'Hardware fault',mac_flap:'MAC address flapping',
      cable_errors:'Damaged frames on a port',link_slow:'Link slower than it should be',optic_weak:'Fiber optic weakening'};
    const active=x.issues.filter(i=>i.closed==null).sort((a,b)=>(a.severity==='critical'?0:1)-(b.severity==='critical'?0:1) || b.opened-a.opened);
    const rows=active.slice(0,8).map(i=>`<li class="${i.severity==='critical'?'error':'partial'}"><span class="health-dot" aria-hidden="true"></span>
      <div><b>${esc(names[i.kind]||i.title||i.kind)}</b>${i.subject?` <code>${esc(i.subject)}</code>`:''}<small>${esc('Since '+ago(i.opened)+' ago'+(i.detail?' · '+i.detail:''))}</small></div>
      <button class="talker-where" data-device="${esc(i.device)}"${['link_down','port_flap','err_disabled','cable_errors','link_slow','optic_weak'].includes(i.kind)?` data-interface="${esc(i.subject)}"`:''}><span>${esc(i.device_name)}</span><small>${esc(i.site)}</small></button></li>`).join('');
    const more=active.length>8?`<p class="noc-sub">${formatCount(active.length-8)} more in Monitoring</p>`:'';
    return section('issues','Active issues',rows?`<ul class="noc-list">${rows}</ul>${more}`:quiet('No active issues. Flaps, links down and hardware faults appear here.'),open);
  }
  function attentionPanel(rows) {
    const list=attention(rows);
    const items=list.slice(0,8).map(a=>`<li class="${a.tone}"><span class="health-dot" aria-hidden="true"></span>
      <div><b>${esc(a.what)}</b><small>${esc(a.when)}</small></div>
      <button class="talker-where" data-device="${esc(a.d.id)}"><span>${esc(a.d.name)}</span><small>${esc(a.d.site)}</small></button></li>`).join('');
    const more=list.length>8?`<p class="noc-sub">${formatCount(list.length-8)} more</p>`:'';
    return section('attention','Devices needing attention',items?`<ul class="noc-list">${items}</ul>${more}`:
      quiet('Every device answered its last poll, and none restarted in the past 24 hours.'));
  }
  function tasks(x) {
    const restarts=Array.isArray(x.restarts)?x.restarts:[], jobs=Array.isArray(x.jobs)?x.jobs:[];
    return [...restarts.map(r=>({...r,kind:'Restart',what:r.reason||'Scheduled restart'})),
      ...jobs.map(j=>({...j,kind:'Software update',what:j.image?.version?'To '+j.image.version:'Software update'}))]
      .filter(t=>OPEN_TASKS.includes(t.state)).sort((a,b)=>a.at-b.at);
  }
  function localTime(t) {
    if (!t.local) return date(t.at);
    const [day,time]=t.local.split('T');
    return new Date(day+'T'+time).toLocaleString([],{weekday:'short',month:'short',day:'numeric',hour:'numeric',minute:'2-digit'})+(t.abbr?' '+t.abbr:'');
  }
  function maintenancePanel(x) {
    const open=`<button class="link" data-page="tasks">Scheduled tasks</button>`;
    if (failed(x.restarts) && failed(x.jobs)) return section('maintenance','Upcoming maintenance',quiet(x.restarts?.error||'Loading scheduled tasks…'),open);
    const list=tasks(x);
    const items=list.slice(0,6).map(t=>`<li class="${t.at<=now()?'partial':'online'}"><span class="health-dot" aria-hidden="true"></span>
      <div><b>${esc(t.kind)} ${esc(until(t.at))}</b><small>${esc(localTime(t)+' · '+t.what)}</small></div>
      <button class="talker-where" data-device="${esc(t.device)}"><span>${esc(t.device_name||devices.find(d=>d.id===String(t.device))?.name||'Device')}</span><small>${esc(t.site)}</small></button></li>`).join('');
    return section('maintenance','Upcoming maintenance',items?`<ul class="noc-list">${items}</ul>`:quiet('No restarts or software updates scheduled.'),open);
  }
  function cvesPanel(x) {
    const open=`<button class="link" data-page="cves">Open CVEs</button>`;
    if (failed(x)) return section('cves','Vulnerability exposure',quiet(x?.error||'Loading CVE matches…'),open);
    if (!x.enabled && !x.findings.length) return section('cves','Vulnerability exposure',quiet('CVE matching is turned off on this server.'),open);
    const kev=x.findings.filter(f=>f.kev).length, p1=x.findings.filter(f=>f.priority===1).length;
    const overdue=x.findings.filter(f=>f.overdue).length;
    const hit=x.devices.filter(d=>d.state==='scanned' && d.cves?.length).length;
    const worst=x.findings.slice(0,3).map(f=>`<li class="${f.priority===1?'error':'partial'}"><span class="health-dot" aria-hidden="true"></span>
      <div><b>${esc(f.id)}${f.kev?' <em class="noc-kev">Known exploited</em>':''}</b><small>${esc([f.priority_label,f.score!=null?'CVSS '+f.score:null,f.releases?.join(', ')].filter(Boolean).join(' · '))}</small></div>
      <small class="noc-due">${f.overdue?'Overdue':'Due '+esc(f.deadline||'—')}</small></li>`).join('');
    const facts=`<div class="noc-facts">
      <div class="${kev?'error':''}"><strong>${formatCount(kev)}</strong><span>Known exploited</span></div>
      <div class="${p1?'error':''}"><strong>${formatCount(p1)}</strong><span>P1 findings</span></div>
      <div class="${overdue?'partial':''}"><strong>${formatCount(overdue)}</strong><span>Past deadline</span></div>
      <div class="${hit?'partial':''}"><strong>${formatCount(hit)}</strong><span>Affected switches</span></div></div>`;
    return section('cves','Vulnerability exposure',facts+(worst?`<ul class="noc-list">${worst}</ul>`:quiet(x.state?.finished?'No published CVE matches a release in this scope.':'Nothing scanned yet.')),open);
  }
  function summaryStrip(rows,x) {
    const t=(label,value,tone,hint)=>`<div class="health-metric ${tone}"><span>${esc(label)}</span><strong>${value}</strong><small>${esc(hint)}</small></div>`;
    const states=rows.map(status);
    const up=states.filter(s=>s==='online').length, partial=states.filter(s=>s==='partial').length;
    const down=states.filter(s=>['stale','error'].includes(s)).length;
    const s=failed(x.issues)?null:x.issues.summary;
    const talk=failed(x.talkers)?null:x.talkers;
    const busiest=talk?.clients.filter(c=>c.rx_bps!=null).sort((a,b)=>(b.rx_bps+b.tx_bps)-(a.rx_bps+a.tx_bps))[0];
    const c=failed(x.cves)?null:x.cves, kev=c?c.findings.filter(f=>f.kev).length:null;
    const next=(failed(x.restarts)&&failed(x.jobs))?null:tasks(x)[0];
    const restarted=rows.filter(d=>fresh(d)&&Number.isInteger(d.latest.uptime_seconds)&&d.latest.uptime_seconds<RECENT_RESTART).length;
    return `<section class="panel noc-summary" aria-label="Status summary"><div class="health-metrics">
      ${t('Devices up',`${formatCount(up+partial)}<small> / ${formatCount(rows.length)}</small>`,down?'error':partial?'partial':'online',
        [down?formatCount(down)+' not answering':null,partial?formatCount(partial)+' partial':null,restarted?formatCount(restarted)+' restarted in 24 h':null].filter(Boolean).join(' · ')||'All answering')}
      ${t('Active issues',s?formatCount(s.active):'—',s?.critical?'error':s?.warning?'partial':s?'online':'',s?`${formatCount(s.critical)} critical · ${formatCount(s.warning)} warning`:'Unavailable')}
      ${t(extras.window==='day'?'Client traffic · 24 h':'Client traffic · 1 h',talk?.client_count?bytes(talk.total.rx+talk.total.tx):'—','',talk?talk.client_count?plural(talk.client_count,'client')+' measured':'No clients measured':'Unavailable')}
      ${t('Busiest client now',busiest?rate(busiest.rx_bps+busiest.tx_bps):'—','',busiest?(busiest.name||busiest.ip||busiest.mac||'Unknown client'):'No current rates')}
      ${t('Exploited CVEs',kev==null?'—':formatCount(kev),kev?'error':c?'online':'',c?plural(c.findings.length,'matched CVE'):'Unavailable')}
      ${t('Next maintenance',next?esc(until(next.at)):'None','',next?`${next.kind} · ${next.device_name||''}`:'Nothing scheduled')}
    </div></section>`;
  }
  function fleetPanels(rows,x,off) {
    if (!x) return '';
    const show=k=>!off.has(k);
    const side=[show('issues')?issuesPanel(x.issues):'',show('attention')?attentionPanel(rows):''].join('');
    const lower=[show('maintenance')?maintenancePanel(x):'',show('cves')?cvesPanel(x.cves):''].join('');
    return `${show('clients')||side?`<div class="noc-grid${show('clients')?'':' single'}">${show('clients')?clientsPanel(x.talkers):''}${side?`<div class="noc-stack">${side}</div>`:''}</div>`:''}
      ${lower?`<div class="noc-pair">${lower}</div>`:''}`;
  }

  const temporary=new Map();
  let lastBoard=0;
  async function noc() {
    const id=++lastBoard, host=$('noc-view'), scope=key();
    const switches=scoped().filter(d=>!isController(d) && inUse(d)), storage='noc.'+scope;
    let prefs={};
    try { prefs=JSON.parse(temporary.get(scope)||preference.get(storage)||'{}')||{} } catch {}
    const saved=switches.find(d=>d.id===prefs.id);
    const d=saved || (prefs.id ? null : switches.find(s=>fresh(s) && busiest(s.latest).length) || switches.find(s=>fresh(s) && uplinkOf(s.latest)) || switches[0]);
    const auto=d ? busiest(d.latest).slice(0,3).map(p=>p.port) : [];
    const pins=Array.isArray(prefs.pins)?prefs.pins.slice(0,6):auto;
    const title=prefs.title||'Switch throughput';
    const tools=`<div class="board-tools"><div><h2>${esc(title)}</h2>
      <small>${preview()?'Simulation · ':''}${esc(activeOrganization()?.name)} · ${esc(d?.site || $('site').value || 'All sites')}</small></div>
      <div class="actions"><button data-custom ${switches.length?'':'disabled'}>${icon('configure')}Customize</button>
      <button data-wall>${icon('expand')}${isWall()?'Exit display':'Wall display'}</button></div></div>`;
    const header=JSON.stringify([scope,d?.id,tools]);
    if (host.dataset.header!==header) {
      host.dataset.header=header;
      host.innerHTML=tools+'<div class="board-body">Loading traffic…</div>';
    }
    host.querySelector('[data-wall]').onclick=toggleWall;
    host.querySelector('[data-custom]').onclick=()=>configure(switches,d||switches[0],prefs,d?pins:[]);
    const body=host.querySelector('.board-body');
    if (!d) {
      body.innerHTML=`<div class="panel discovery-note">${switches.length?'Saved switch unavailable. Choose a switch in Customize.':'No switches in this scope.'}</div>`;
      return;
    }
    const off=hidden(prefs), rows=scoped().filter(inUse);
    let history=[],error=false;
    const [, fleet]=await Promise.all([
      api('devices/'+d.id+'/history').then(h=>{history=(h||[]).slice(0,60).reverse()},()=>{error=true}),
      Object.keys(panelNames).every(k=>off.has(k))?null:loadExtras(scope,off)
    ]);
    if (id!==lastBoard || scope!==key() || page!=='noc') return;
    const current=fresh(d)?d.latest:null;
    // One measure for the figures and the chart: every port, or the uplink where ports report no rate.
    const known=current?[current]:history;
    const uplink=!known.some(s=>busiest(s).length) && known.some(uplinkOf);
    const sum=total(current,uplink);
    const samples=history.map(h=>({stamp:h.stamp,...total(h,uplink)}));
    const issue=!current?'No current sample. Historical traffic is shown where available.':
      uplink || !measured(sum)?noRates(d,uplink):
      sum.missing?'Partial coverage. Totals include only reporting ports.':'';
    const traces=[];
    const cards=pins.map(name=>{
      const p=current?.ports?.find(p=>p.port===name);
      const series=history.map(h=>({stamp:h.stamp,...h.ports?.find(p=>p.port===name)}));
      traces.push(series);
      return `<button class="panel pin-card" ${link(d,name)}>
        <span class="pin-name"><b>${esc(shortPort(name))}</b><small>${esc(p?.description || p?.state || 'Unavailable')}</small></span>
        <span class="pair"><span class="rx_bps">RX ${rate(p?.[rx])}</span><span class="tx_bps">TX ${rate(p?.[tx])}</span></span>
        ${chart(series)}</button>`;
    }).join('');
    const busy=busiest(current).slice(0,5);
    const ranking=busy.map(p=>`<button ${link(d,p.port)}><b>${esc(shortPort(p.port))}</b>
       <span class="load-bar"><i style="width:${100*(p[rx]||0)/(traffic(busy[0])||1)}%"></i><i style="width:${100*(p[tx]||0)/(traffic(busy[0])||1)}%"></i></span>
       <span>${pair(p)}</span></button>`).join('');
    body.innerHTML=`${temporary.has(scope) && preference.get(storage)!==temporary.get(scope)?'<p class="alert">Storage unavailable. This layout lasts until reload.</p>':''}
      ${fleet && !off.has('summary')?summaryStrip(rows,fleet):''}
      <section class="panel traffic"><div class="traffic-head"><button class="ap-link" data-device="${esc(d.id)}">${esc(d.name)}</button>${badge(status(d))}
      <small>Last poll ${date(d.latest.stamp)}</small></div>
      ${issue || error?`<p class="rate-issue">${issue} ${error?'Traffic history unavailable.':''}</p>`:''}
      <div class="traffic-grid"><div class="totals">${[rx,tx].map(dir=>`<div>
        <span class="${dir}">${dir===rx?'Receive · RX':'Transmit · TX'}</span><strong>${rate(sum[dir])}</strong>
        <small>${uplink?'Uplink of this switch':`${sum[dir+'Count']} / ${sum.size} physical ports`}</small></div>`).join('')}</div>
        ${chart(samples,true)}</div></section>
      ${cards?`<section class="pin-grid" aria-label="Pinned interfaces">${cards}</section>`:''}
      ${prefs.rank!==false && ranking?`<section class="panel ranking"><div class="traffic-head"><h2>Busiest ports</h2><small>RX / TX · ranked by combined rate</small></div>${ranking}</section>`:''}
      ${fleetPanels(rows,fleet,off)}
      <p class="board-note">${history.length} polls · Local time · ${uplink?'Traffic of the uplink, as the UniFi controller reports it.':'Each direction sums physical ports separately. Forwarded traffic can appear in both.'}</p>`;
    body.querySelectorAll('[data-window]').forEach(b=>b.onclick=()=>{extras.window=b.dataset.window;noc()});
    bindTrend(body.querySelector('.traffic-grid'),samples);
    body.querySelectorAll('.pin-card').forEach((card,i)=>bindTrend(card,traces[i]));
  }

  return {clients,diagram,explain,forDevice,identity,includesPort,matches,port,noc,pair,tag,valid,wall};
})();
