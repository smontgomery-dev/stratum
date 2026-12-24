// Routing uses normalized snapshots. Lookups never send a destination to a switch.
const routingDemo = location.protocol === 'file:';
const routeFamilies = ['IPv4','IPv6'];
const routingProtocols = ['Static','BGP','OSPF','OSPFv3','IS-IS','EIGRP','RIP','PIM'];
const routeState = {uid:'',request:0,view:'protocols',offset:0,snapshot:null,ip:''};
const activeRouter = () => scoped().find(d=>d.id===routeState.uid && !isController(d));

function ipNumber(text) {
  if (/^(?:0|[1-9]\d{0,2})(?:\.(?:0|[1-9]\d{0,2})){3}$/.test(text)) {
    const bytes=text.split('.').map(Number);
    if (bytes.every(v=>v<256)) return {bits:32,n:bytes.reduce((n,v)=>n*256n+BigInt(v),0n)};
  }
  if (!text.includes(':') || /[^\da-f:]/i.test(text)) return null;
  const halves=text.split('::');
  const [left,right=[]]=halves.map(h=>h?h.split(':'):[]);
  const missing=8-left.length-right.length;
  if (halves.length>2 || (halves.length===1?missing!==0:missing<1)) return null;
  const words=[...left,...Array(missing).fill('0'),...right];
  if (!words.every(v=>/^[\da-f]{1,4}$/i.test(v))) return null;
  return {bits:128,n:BigInt('0x'+words.map(v=>v.padStart(4,'0')).join(''))};
}
function routeMatches(dest,rows) {
  let best=-1,paths=[];
  for (const row of rows) {
    const [prefix,len]=row.prefix.split('/'),base=ipNumber(prefix),size=Number(len);
    if (base?.bits!==dest.bits || !Number.isInteger(size) || size<best || size>dest.bits) continue;
    const shift=BigInt(dest.bits-size);
    if ((dest.n>>shift)!==(base.n>>shift)) continue;
    if (size>best) paths=[];
    best=size;
    paths.push(row);
  }
  return paths;
}

function routeOptions(id,values,selected) {
  const el=$(id);
  el.replaceChildren(...values.map(([key,title])=>new Option(title,key)));
  if (values.some(([key])=>key===selected)) el.value=selected;
}
function openRouting(uid) {
  routeState.uid=uid;
  resetRouteFilters();
  navigate('routing');
}
function resetRouteFilters() {
  Object.assign(routeState,{view:'protocols',offset:0,snapshot:null,ip:''});
  for (const key of ['route-search','route-af','route-vrf','route-protocol','route-ip']) $(key).value='';
}

async function routingPage() {
  const s=routeState, request=++s.request;
  const switches=scoped().filter(d=>!isController(d));
  routeOptions('route-device',switches.map(d=>[d.id,d.name]),s.uid);
  if (s.uid!==$('route-device').value) resetRouteFilters();
  s.uid=$('route-device').value;
  const device=activeRouter();
  // Firewalls are read over SNMP only: no configuration plans or console from here.
  $('route-edit').hidden=$('route-console').hidden=!(admin||routingDemo)||!!device&&isFirewall(device);
  $('route-vrfs').hidden=!portConfig.vrfCapable(device);
  $('route-tools').hidden=!device;
  $('route-refresh').hidden=!device||routingDemo||!admin;
  $('route-refresh').disabled=!device || device.until_at>now() || !device.due;
  if ($('peer-panel').open && $('peer-panel').dataset.device!==device?.id) $('peer-panel').close();
  $('route-data').hidden=$('route-metrics').hidden=!device || !s.snapshot;
  if (!device) $('route-trust').hidden=true;
  if (!device) return message('route-message','No switches or firewalls in this site. Select a different site or add one in Devices.');
  if (!s.snapshot) message('route-message','Loading routing tables…');
  let result,issue;
  try {
    result=routingDemo ? sampleRoutes(device) : await api('devices/'+device.id+'/routing');
  } catch(error) {
    issue=error.message;
  }
  if (request!==s.request || page!=='routing' || activeRouter()?.id!==device.id) return;
  s.snapshot=result || {tables:{},previous:{}};
  const vrfs=new Set(Object.values(s.snapshot.tables).flatMap(group=>(group||[]).map(row=>row.vrf)));
  routeOptions('route-vrf',[...vrfs.add('default')].sort((a,b)=>a==='default'?-1:b==='default'?1:a.localeCompare(b)).map(v=>[v,v]),$('route-vrf').value);
  routeOptions('route-protocol',[['','All protocols'],...[...routingProtocols,'Connected','Local'].map(v=>[v,v])],$('route-protocol').value);
  $('route-data').hidden=$('route-metrics').hidden=false;
  routeTrust(device,result?.ssh);
  message('route-message',issue || (result?.stamp && !result?.ssh ?
    (routingDemo?'Simulated routes':'Last routing poll')+' · '+date(result.stamp)+' · '+device.address+(!isFirewall(device)?'':device.latest?.api_read?.state==='ok'?' · read over the FortiOS REST API':' · read over SNMP; a table the firewall does not publish shows as Unavailable'+(device.platform==='fortigate'?'. Add a read-only REST API token under Devices, Edit for OSPF and BGP':'')) :
    !result?.supported?'No collection profile for this platform or release. Review the release in Devices.':
    result.enabled===false?'Routing reads are turned off on this server (STRATUM_ROUTING=0).':
    result.ssh?(result.ssh.changed?'The switch\'s SSH key changed since it was trusted. Compare it below before Stratum logs in again.':
      'Routing is read over SSH. Confirm the switch\'s SSH key once, below.'):
    'No routing snapshot yet. It appears after the next poll.'));
  drawRouting();
}
function routeTrust(device,ssh) {
  $('route-trust').hidden=!ssh;
  if (!ssh) return;
  $('route-trust').dataset.device=device.id;
  $('route-trust-reason').textContent=ssh.changed?'This switch now presents a different SSH key from the one trusted earlier.':
    'Stratum reads routing tables over SSH and logs in only to a switch whose SSH key you have confirmed.';
  $('route-trust-kind').textContent=ssh.algorithm+' key fingerprint';
  $('route-trust-fingerprint').textContent=ssh.fingerprint;
  $('route-trust-button').dataset.fingerprint=ssh.fingerprint;
  $('route-trust-button').hidden=!admin;
  $('route-trust-button').disabled=false;
  $('route-trust-admin').hidden=admin;
}
$('route-trust-button').onclick=async()=>{
  const button=$('route-trust-button'),uid=$('route-trust').dataset.device;
  if (!admin || !uid) return;
  button.disabled=true;
  try {
    await api('devices/'+uid+'/ssh-key',{fingerprint:button.dataset.fingerprint});
    $('route-trust').hidden=true;
    await sync();
    if (activeRouter()?.id===uid) message('route-message','SSH key trusted. Routing tables appear after the next poll.');
  } catch(error) {
    message('route-message',error.message);
    button.disabled=false;
  }
};
$('route-refresh').onclick=async()=>{
  const d=activeRouter();
  if (!d || !admin || routingDemo) return;
  $('route-refresh').disabled=true;
  try {
    await api('devices/'+d.id+'/refresh',{});
    await sync();
    if (activeRouter()?.id===d.id) message('route-message','Poll queued. New results will appear after collection.');
  } catch(error) {
    if (activeRouter()?.id===d.id) {
      message('route-message',error.message);
      $('route-refresh').disabled=false;
    }
  }
};
const routeProblem = peer => /^(active|idle|connect|opensent|openconfirm|admin|shutdown|down|failed|init|exstart|attempt)$/i.test(peer.state);
const routeAdvice = {
  BGP:'Check peer reachability, AS numbers, source address, TCP 179 and address families. Review import and export policy before resetting a peer.',
  OSPF:'Compare area, network type, timers, authentication and MTU. A 2-Way state between non-designated routers can be normal.',
  OSPFv3:'Check link-local reachability, router IDs, area, instance, timers and MTU.',
  'IS-IS':'Check the NET, circuit level, area, authentication and MTU on both ends.',
  EIGRP:'Check the AS, K values, passive interfaces, authentication and advertised networks.',
  RIP:'Verify versions, network statements, passive interfaces and hop count. A metric of 16 is unreachable.',
  PIM:'Check the rendezvous point, multicast enablement and reverse-path route to the source.',
  Static:'Verify next-hop resolution and compare administrative distance with competing routes.'
};
function routeChanges(current,previous) {
  const changes=[];
  for (const [key,group] of Object.entries(current)) {
    if (!group || !previous[key]) continue;
    const rows=list=>new Map(list.filter(v=>v.vrf===$('route-vrf').value).map(v=>[JSON.stringify(v),v]));
    const before=rows(previous[key]),after=rows(group);
    for (const [id,row] of before) if (!after.has(id)) changes.push({...row,change:'Removed'});
    for (const [id,row] of after) if (!before.has(id)) changes.push({...row,change:'Added'});
  }
  return changes;
}

function inspectPeer(peer) {
  const d=activeRouter(),panel=$('peer-panel');
  const {stamp,tables,previous,previous_stamp}=routeState.snapshot;
  const same=row=>row.peer===peer.peer && row.vrf===peer.vrf && row.interface===peer.interface;
  const last=previous[peer.protocol]?.find(same);
  const dest=ipNumber(peer.peer);
  // Link-local addresses and OSPFv3 router IDs do not identify a routable endpoint.
  const lookup=dest && !/^fe[89ab]/i.test(peer.peer) && !['IS-IS','OSPFv3'].includes(peer.protocol);
  const paths=routeFamilies.flatMap(k=>(tables[k]||[]).filter(v=>v.vrf===peer.vrf));
  const routes=lookup?routeMatches(dest,paths):[];
  const facts=[
    ['Current state',peer.state],['Previous state',last?.state || (previous[peer.protocol]?'Absent':'Unavailable')],
    ['Interface',peer.interface],['VRF',peer.vrf],
    ['Remote AS',peer.asn],['Received prefixes',peer.prefixes]
  ];
  const e=escapeText;
  panel.dataset.device=d.id;
  $('peer-title').textContent=peer.protocol+' · '+peer.peer;
  $('peer-context').textContent=d.name+' · '+date(stamp)+(previous_stamp?' · Compared with '+date(previous_stamp):'');
  $('peer-facts').innerHTML=`<dl>${facts.map(([key,value])=>`<div><dt>${key}</dt><dd>${e(value)}</dd></div>`).join('')}</dl>
    ${lookup?`<h3>Route to neighbor</h3><p>${routes.length?routes.slice(0,5).map(v=>[v.prefix,v.protocol,v.next_hop,v.interface].filter(Boolean).map(e).join(' · ')).join('<br>'):'No matching path in the reported table.'}</p>`:''}
    <h3>Checks</h3><p>${e(routeAdvice[peer.protocol])}</p>`;
  $('peer-lookup').hidden=!lookup;
  $('peer-lookup').onclick=()=>{
    panel.close();
    $('route-vrf').value=peer.vrf;
    $('route-protocol').value=peer.protocol;
    routeState.ip=$('route-ip').value=peer.peer;
    routeTab('diagnostics');
  };
  $('peer-console').hidden=!(admin||routingDemo)||isFirewall(d);
  $('peer-console').onclick=()=>{panel.close();openConsole(d)};
  panel.showModal();
}
function drawRouting() {
  const s=routeState,view=s.view;
  if (!s.snapshot) return;
  const {tables,previous,previous_stamp}=s.snapshot;
  const e=escapeText,vrf=$('route-vrf').value,filter=$('route-protocol').value;
  const family=$('route-af').value,query=$('route-search').value.trim().toLowerCase();
  const shows=p=>!filter||p===filter;
  const here=list=>(list||[]).filter(v=>v.vrf===vrf);
  const paths=routeFamilies.flatMap(key=>here(tables[key]));
  const neighbors=routingProtocols.flatMap(key=>here(tables[key]));
  s.peers=neighbors.filter(v=>shows(v.protocol));
  const issues=neighbors.filter(routeProblem);
  const metrics=[['IPv4 paths',tables.IPv4 && here(tables.IPv4).length],['IPv6 paths',tables.IPv6 && here(tables.IPv6).length],
    ['Neighbors',routingProtocols.some(k=>tables[k])?neighbors.length:null],['Check peers',neighbors.length?issues.length:null]];
  $('route-metrics').innerHTML=metrics.map(([k,n],i)=>`<div>${k}<strong class="${i===3&&n?'rt-warn':''}">${e(n)}</strong></div>`).join('');
  document.querySelectorAll('[data-route]').forEach(b=>b.setAttribute('aria-pressed',String(b.dataset.route===view)));
  const lookup=view==='diagnostics';
  $('route-find').hidden=view==='protocols';
  $('route-lookup').hidden=!lookup;
  $('route-search').parentElement.hidden=lookup;
  $('route-search').placeholder='Filter '+view;
  $('route-af').hidden=view!=='routes';
  let headers,rows=[],note='',empty='No matching records in the reported data.';
  const mono=value=>`<code>${e(value)}</code>`;
  const pill=(text,color='')=>`<span class="rt-pill ${color}">${e(text)}</span>`;
  const drill=(name,tab,label)=>`<button class="rt-link" data-proto="${e(name)}" data-go="${tab}">${e(label)} ${icon('right')}</button>`;
  if (view==='protocols') {
    headers=['Protocol','Observation','Paths','Neighbors','Attention',''];
    for (const p of [...routingProtocols,'Connected','Local'].filter(p=>shows(p)&&(routingProtocols.includes(p)||filter))) {
      const seen=neighbors.filter(n=>n.protocol===p),learned=paths.filter(v=>v.protocol===p);
      const bad=seen.filter(routeProblem).length;
      const monitored=tables[p] || p==='Static' && (tables.IPv4 || tables.IPv6);
      const state=bad?pill('Check peer','rt-warn'):seen.length||learned.length?pill('Observed','rt-good'):monitored?pill('None seen'):pill('Unavailable');
      rows.push([`<strong>${e(p)}</strong>`,state,p==='PIM'||!(tables.IPv4||tables.IPv6)?'—':drill(p,'routes',learned.length),
        tables[p]?drill(p,'neighbors',seen.length):'—',bad?drill(p,'diagnostics',bad):'—',
        (admin||routingDemo)&&routingProtocols.includes(p)&&!(activeRouter()&&isFirewall(activeRouter()))?`<button class="rt-link" data-plan="${e(p)}">Configure ${icon('right')}</button>`:drill(p,'diagnostics','Inspect')]);
    }
    note='Counts cover reported paths and peers only in this VRF. A dash means unavailable or not applicable.';
  } else if (view==='neighbors') {
    headers=['Neighbor','Protocol','State','Interface','Remote AS','Prefixes'];
    rows=s.peers.map((v,i)=>[`<button class="rt-link" data-peer="${i}">${mono(v.peer)}${icon('right')}</button>`,e(v.protocol),pill(v.state,routeProblem(v)?'rt-warn':v.state==='Present'?'':'rt-good'),e(v.interface),e(v.asn),e(v.prefixes)]);
    if (rows.length) note='Select a peer to compare its previous state and check the route to it.';
    if (!routingProtocols.some(k=>shows(k)&&tables[k])) empty='Neighbor data unavailable for this selection.';
  } else if (view==='changes') {
    headers=['Change','Prefix or peer','Protocol','Next hop or state','Interface','Metric / prefixes'];
    rows=routeChanges(tables,previous).filter(v=>shows(v.protocol)).map(v=>[pill(v.change,v.change==='Added'?'rt-good':'rt-warn'),mono(v.prefix||v.peer),e(v.protocol),e(v.state||v.next_hop),e(v.interface),e(v.metric??v.prefixes)]);
    note=previous_stamp?'Compared with '+e(date(previous_stamp))+'. Only tables reported in both polls are compared.':'Two routing snapshots are needed to compare changes.';
    empty=previous_stamp?'No differences in comparable records.':'No baseline available yet.';
  } else {
    headers=['Destination','Protocol','Next hop','Interface','Distance','Metric'];
    let list=paths.filter(v=>shows(v.protocol)&&(!family || family===(v.prefix.includes(':')?'IPv6':'IPv4')));
    if (lookup) {
      const dest=ipNumber(s.ip);
      const relevant=issues.filter(n=>shows(n.protocol));
      const down=relevant.slice(0,12).map(n=>`<div class="rt-tip"><strong>${e(n.protocol)} · ${e(n.peer)} · ${e(n.state)}</strong>${e(routeAdvice[n.protocol])}</div>`).join('');
      const advice=filter && routeAdvice[filter]?routeAdvice[filter]:'Choose a protocol for troubleshooting steps. Lookups use the longest reported match across protocols in this VRF.';
      note=down || e(advice);
      list=dest?routeMatches(dest,paths):[];
      if (!s.ip) empty='Enter a destination IP to check forwarding paths.';
      else if (!dest) empty='Enter a valid IPv4 or IPv6 address without a prefix length.';
      else if (!tables['IPv'+(dest.bits===32?4:6)]) empty='No table available for this address family.';
      else if (list.length) note+=`<p>Best reported match for ${e(s.ip)} across all protocols · ${list.length} path(s)</p>`;
      else empty='No matching prefix in the reported table. Check the VRF, default route and route policy.';
    } else if (!routeFamilies.some(k=>(!family||family===k)&&tables[k])) empty='Route data unavailable for this selection.';
    rows=list.map(v=>[mono(v.prefix),e(v.protocol),mono(v.next_hop || (v.protocol==='Connected'?'On link':null)),e(v.interface),e(v.distance),e(v.metric)]);
  }
  if (query && !lookup && view!=='protocols') rows=rows.filter(r=>r.some(v=>v.replace(/<[^>]*>/g,'').toLowerCase().includes(query)));
  if (s.offset>=rows.length) s.offset=0;
  const list=rows.slice(s.offset,s.offset+pageSize);
  $('route-output').innerHTML=(lookup?`<div class="rt-note">${note}</div>`:'')+(rows.length?table(headers,list):`<div class="rt-empty">${e(empty)}</div>`)+(!lookup&&note?`<div class="rt-note">${note}</div>`:'');
  $('route-pages').hidden=rows.length<=pageSize;
  $('route-count').textContent=`${s.offset+1}–${s.offset+list.length} of ${rows.length}`;
  $('route-prev').disabled=!s.offset;
  $('route-next').disabled=s.offset+pageSize>=rows.length;
}
function routeTab(name) {
  routeState.view=name;
  routeState.offset=0;
  $('route-search').value=$('route-af').value='';
  drawRouting();
}
$('route-tabs').onclick=event=>{
  const tab=event.target.closest('[data-route]');
  if (tab) routeTab(tab.dataset.route);
};
$('route-output').onclick=event=>{
  const button=event.target.closest('button');
  if (!button) return;
  if (button.dataset.peer!==undefined) return inspectPeer(routeState.peers[Number(button.dataset.peer)]);
  if (button.dataset.plan) return configureSwitch(activeRouter(),null,button.dataset.plan);
  $('route-protocol').value=button.dataset.proto;
  routeTab(button.dataset.go);
};
$('route-lookup').onsubmit=event=>{
  event.preventDefault();
  routeState.ip=$('route-ip').value.trim();
  drawRouting();
};
$('route-device').onchange=()=>openRouting($('route-device').value);
for (const id of ['route-protocol','route-vrf','route-af','route-search']) $(id).oninput=()=>{routeState.offset=0;drawRouting()};
$('route-next').onclick=()=>{routeState.offset+=pageSize;drawRouting()};
$('route-prev').onclick=()=>{routeState.offset=Math.max(0,routeState.offset-pageSize);drawRouting()};
$('route-edit').onclick=()=>configureSwitch(activeRouter(),null,routingProtocols.includes($('route-protocol').value)?$('route-protocol').value:'Static');
$('route-console').onclick=()=>openConsole(activeRouter());
$('route-vrfs').onclick=()=>portConfig.vrfs(activeRouter());
