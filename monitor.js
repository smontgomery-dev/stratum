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
      reason:`Learned on ${here}, a link aggregate. The client is beyond this switch.`};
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
    if (!report.current) body='No current MAC table for this switch.';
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
  function total(sample) {
    const ports=physical(sample);
    const out={size:ports.length};
    for (const dir of [rx,tx]) {
      const values=ports.map(p=>p[dir]).filter(Number.isFinite);
      out[dir]=values.length?values.reduce((a,b)=>a+b,0):null;
      out[dir+'Count']=values.length;
    }
    return out;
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
        pins:[...list.querySelectorAll(':checked')].map(input=>input.value)};
      const value=JSON.stringify(config);
      preference.set('noc.'+scope,value);
      temporary.set(scope,value);
      noc();
    };
    dialog.showModal();
  }

  const temporary=new Map();
  let lastBoard=0;
  async function noc() {
    const id=++lastBoard, host=$('noc-view'), scope=key();
    const switches=scoped().filter(d=>!isController(d)), storage='noc.'+scope;
    let prefs={};
    try { prefs=JSON.parse(temporary.get(scope)||preference.get(storage)||'{}')||{} } catch {}
    const saved=switches.find(d=>d.id===prefs.id);
    const d=saved || (prefs.id ? null : switches.find(s=>fresh(s) && busiest(s.latest).length) || switches[0]);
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
    let history=[],error=false;
    try { history=(await api('devices/'+d.id+'/history')||[]).slice(0,60).reverse() }
    catch { error=true }
    if (id!==lastBoard || scope!==key() || page!=='noc') return;
    const current=fresh(d)?d.latest:null;
    const sum=total(current);
    const samples=history.map(h=>({stamp:h.stamp,...total(h)}));
    const issue=!current?'No current sample. Historical traffic is shown where available.':
      !measured(sum)?'No physical port rates reported. Check IOS XE interface statistics.':
      sum[rx+'Count']<sum.size || sum[tx+'Count']<sum.size?'Partial coverage. Totals include only reporting ports.':'';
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
      <section class="panel traffic"><div class="traffic-head"><button class="ap-link" data-device="${esc(d.id)}">${esc(d.name)}</button>${badge(status(d))}
      <small>Last poll ${date(d.latest.stamp)}</small></div>
      ${issue || error?`<p class="rate-issue">${issue} ${error?'Traffic history unavailable.':''}</p>`:''}
      <div class="traffic-grid"><div class="totals">${[rx,tx].map(dir=>`<div>
        <span class="${dir}">${dir===rx?'Receive · RX':'Transmit · TX'}</span><strong>${rate(sum[dir])}</strong>
        <small>${sum[dir+'Count']} / ${sum.size} physical ports</small></div>`).join('')}</div>
        ${chart(samples,true)}</div></section>
      ${cards?`<section class="pin-grid" aria-label="Pinned interfaces">${cards}</section>`:''}
      ${prefs.rank!==false && ranking?`<section class="panel ranking"><div class="traffic-head"><h2>Busiest ports</h2><small>RX / TX · ranked by combined rate</small></div>${ranking}</section>`:''}
      <p class="board-note">${history.length} polls · Local time · Each direction sums physical ports separately. Forwarded traffic can appear in both.</p>`;
    bindTrend(body.querySelector('.traffic-grid'),samples);
    body.querySelectorAll('.pin-card').forEach((card,i)=>bindTrend(card,traces[i]));
  }

  return {clients,diagram,explain,forDevice,identity,includesPort,matches,port,noc,pair,tag,valid,wall};
})();
