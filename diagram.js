'use strict';

// Network diagram of one site: devices, the links between them and the traffic on each link.
//
// Links come from LLDP and CDP reports (latest.neighbors). Both ends of a cable are matched
// to one link, so a cable is never drawn twice, and a link only one end reports is marked.
// Rates are the ones each switch reported at its last poll. An administrator can move devices
// and correct links; diagrams.py keeps those changes per site. Nothing here contacts a device.
const TOPO = {w:206,h:58,row:100,col:46,pair:124,ap:{w:146,h:30,gap:8,pad:10},client:{w:336,h:29,head:30,pad:7}};
const AUTO = Object.freeze({nodes:{},added:[],hidden:[]});
const topoView = {site:null,x:0,y:0,k:1,user:false,aps:true,clients:false,virtual:true,found:false,ports:false,traffic:true,path:null,card:null};
const topoLayouts = new Map();
const topoPointers = new Map();
let topo = null, topoEdit = null, topoBounds = null, topoDrag = null, topoMoved = false;

const glyphs = {
  switch:`<svg viewBox="0 0 24 24" aria-hidden="true"><rect x="2" y="7.5" width="20" height="9" rx="2" class="g-body"/><path d="M5 10.500h2v3H5zm3.5 0h2v3h-2zm3.5 0h2v3h-2z" class="g-port"/><circle cx="18.5" cy="12" r="1.3" class="g-led"/></svg>`,
  controller:`<svg viewBox="0 0 24 24" aria-hidden="true"><rect x="2" y="12" width="20" height="7.5" rx="2" class="g-body"/><path d="M8 8.300a6 6 0 0 1 8 0M5.7 5.500a9.5 9.5 0 0 1 12.6 0" class="g-wave"/><circle cx="18.5" cy="15.7" r="1.3" class="g-led"/></svg>`,
  firewall:`<svg viewBox="0 0 24 24" aria-hidden="true"><rect x="3" y="5" width="18" height="14" rx="2" class="g-body"/><path d="M3 9.700h18M3 14.300h18M9 5v4.700M15 5v4.700M12 9.700v4.600M9 14.300V19M15 14.300V19" class="g-line"/></svg>`,
  host:`<svg viewBox="0 0 24 24" aria-hidden="true"><rect x="3" y="3" width="18" height="8" rx="1.500" class="g-body"/><rect x="3" y="13" width="18" height="8" rx="1.500" class="g-body"/><path d="M6.500 7h6m-6 10h6m4.500-10h.5m-.5 10h.5" class="g-wave"/></svg>`,
  vswitch:`<svg viewBox="0 0 24 24" aria-hidden="true"><rect x="2" y="7.500" width="20" height="9" rx="2" class="g-body" stroke-dasharray="3 2"/><path d="M7 14V10m-1.700 1.700L7 10l1.700 1.700M12 10v4m-1.700-1.700L12 14l1.700-1.700M17 14v-4m-1.700 1.700L17 10l1.700 1.700" class="g-wave"/></svg>`,
  vm:`<svg viewBox="0 0 24 24" aria-hidden="true"><rect x="2.500" y="4" width="19" height="13" rx="1.500" class="g-body"/><path d="M8 20.500h8M12 17v3.500M12 6.800l3.300 1.800v3.700L12 14.100l-3.300-1.800V8.600zM8.700 8.600l3.300 1.800 3.300-1.800M12 10.400v3.700" class="g-wave"/></svg>`,
  ups:`<svg viewBox="0 0 24 24" aria-hidden="true"><rect x="5" y="3" width="14" height="18" rx="2" class="g-body"/><path d="m13 6.5-4 6h6l-4 5.5" class="g-wave"/></svg>`,
  ap:`<svg viewBox="0 0 24 24" aria-hidden="true"><circle cx="12" cy="12" r="9.5" class="g-body"/><circle cx="12" cy="12" r="4.5" class="g-ring"/><circle cx="12" cy="12" r="1.7" class="g-led"/></svg>`
};
const topoGlyph = d => glyphs[isController(d) ? 'controller' : isGateway(d) ? 'firewall' : isUps(d) ? 'ups' : isHost(d) ? 'host' : 'switch'];

/* ---------------------------------------------------------------- names and ports */
// Host names compare without their domain or the serial number NX-OS appends in CDP.
function topoKey(value) {
  return String(value || '').trim().toLowerCase().replace(/\([^()]*\)$/,'').replace(/\.[a-z][\w-]*(\.[a-z][\w-]*)*$/,'');
}
function shortPort(name) {
  return String(name || '').replace(/^ethernet/i,'Eth').replace(/^gigabitethernet/i,'Gi').replace(/^tengigabitethernet/i,'Te')
    .replace(/^twentyfivegige/i,'Twe').replace(/^twogigabitethernet/i,'Tw').replace(/^fivegigabitethernet/i,'Fi').replace(/^fortygigabitethernet/i,'Fo').replace(/^hundredgige/i,'Hu').replace(/^port-channel/i,'Po');
}
// The same port is written differently by the two ends: Et1, Ethernet1; Gi 1/0/1; ge-0/0/1.0; Port 5, 5.
function portKey(name) {
  return shortPort(String(name || '').trim()).toLowerCase().replace(/\s+/g,'').replace(/^interface/,'')
    .replace(/^fastethernet/,'fa').replace(/^tengige/,'te')
    .replace(/^et(?=\d)/,'eth').replace(/^port(?=\d)/,'').replace(/^((?:ge|xe|et|mge|fe|ae)-?[\d/:]+)\.\d+$/,'$1');
}
const samePortName = (a,b) => portKey(a) === portKey(b);
const topoPorts = d => !noReport(d) && Array.isArray(d.latest?.ports) ? d.latest.ports : null;
const topoPort = (d,name) => name ? topoPorts(d)?.find(p=>samePortName(p.port,name)) || null : null;

// Pair neighbor reports with enrolled devices at this site. Unknown neighbors are left out,
// and so is a name or address that two devices share.
function neighborLookup(local) {
  const names = new Map(), addresses = new Map();
  const put = (map,k,d) => { if (k) map.set(k,map.has(k) && map.get(k)!==d ? null : d) };
  for (const d of local) {
    put(names,topoKey(d.name),d);
    put(names,topoKey(d.latest?.hostname),d);
    put(addresses,d.address,d);
  }
  return n=>addresses.get(n?.remote_address) || names.get(topoKey(n?.remote_name)) || undefined;
}

/* ---------------------------------------------------------------- links */
// One device's reports about one peer. LLDP and CDP can name the far port differently for the
// same local port, so a report whose far port exists on the peer wins over one that does not.
function topoReports(reports,peer) {
  const ports = topoPorts(peer), byPort = new Map();
  for (const r of reports) {
    const real = topoPort(peer,r.remote);
    const row = {...r,remote:real ? real.port : ports ? null : r.remote || null,real:!!real};
    const k = portKey(r.port), rows = byPort.get(k) || byPort.set(k,[]).get(k);
    if (!rows.some(o=>samePortName(o.remote,row.remote))) rows.push(row);
  }
  return [...byPort.values()].flatMap(rows=>{
    const real = rows.filter(r=>r.real);
    return real.length ? real : [rows.find(r=>r.remote) || rows[0]];
  });
}
// Match what each end reports into cables: [port on a, port on b, evidence].
function topoCables(a,b,reports) {
  const left = topoReports(reports.filter(r=>r.d===a),b), right = topoReports(reports.filter(r=>r.d===b),a);
  const cables = [], used = new Set();
  const take = (x,y) => { used.add(x); used.add(y); cables.push({pa:x.port,pb:y.port,evidence:'both'}) };
  for (const x of left) {
    const y = right.find(y=>!used.has(y) && x.remote && y.remote && samePortName(x.port,y.remote) && samePortName(y.port,x.remote));
    if (y) take(x,y);
  }
  // An end that sent a description or a MAC instead of a port name still belongs to the
  // other end's report, as long as only one pairing is possible.
  const fits = (x,y) => !used.has(x) && !used.has(y) && (!x.remote || samePortName(x.remote,y.port)) && (!y.remote || samePortName(y.remote,x.port));
  for (const x of left) {
    const options = right.filter(y=>fits(x,y));
    if (options.length===1 && left.filter(o=>fits(o,options[0])).length===1) take(x,options[0]);
  }
  const single = (r,peer) => !r.protocol ? 'vendor' :
    Array.isArray(peer.latest?.neighbors) && ['online','partial'].includes(status(peer)) ? 'dispute' : 'one';
  for (const x of left) if (!used.has(x)) cables.push({pa:x.port,pb:x.remote,evidence:single(x,b),reporter:a});
  for (const y of right) if (!used.has(y)) cables.push({pa:y.remote,pb:y.port,evidence:single(y,a),reporter:b});
  return cables;
}
const looseMatch = (saved,name) => !saved || !name || samePortName(saved,name);
// A saved correction read from the link's own side: [port on a, port on b], or null for another pair.
function cableEnds(c,a,b) {
  if (c.a.device===a.id && c.b.device===b.id) return [c.a.port,c.b.port];
  if (c.b.device===a.id && c.a.device===b.id) return [c.b.port,c.a.port];
  return null;
}
function topoSpeed(p) {
  const m = /^(\d+(?:\.\d+)?)\s*([KMGT])/i.exec(String(p?.speed || ''));
  return m ? Number(m[1])*{K:1e3,M:1e6,G:1e9,T:1e12}[m[2].toUpperCase()] : null;
}
// What one end sends and receives on a port. UniFi gives a rate for a device's uplink, not its ports.
function topoRates(d,name,p) {
  const m = d.latest?.unifi_member;
  if (name==='Uplink' && m && !noReport(d)) return {tx:m.tx_bps,rx:m.rx_bps};
  return {tx:p?.tx_bps,rx:p?.rx_bps};
}
const firstRate = (...values) => values.find(Number.isFinite) ?? null;
function siteLinks(local,layout=AUTO) {
  const findPeer = neighborLookup(local), byId = new Map(local.map(d=>[d.id,d])), pairs = new Map();
  const pair = (one,two) => {
    const [a,b] = one.id < two.id ? [one,two] : [two,one], key = a.id+' '+b.id;
    return pairs.get(key) || pairs.set(key,{key,a,b,reports:[]}).get(key);
  };
  for (const d of local) {
    if (noReport(d) || !Array.isArray(d.latest?.neighbors)) continue;
    for (const n of d.latest.neighbors) {
      const peer = findPeer(n);
      if (peer && peer!==d && typeof n.port==='string') pair(d,peer).reports.push({d,port:n.port,remote:n.remote_port,protocol:n.protocol});
    }
  }
  for (const link of pairs.values()) {
    const hidden = layout.hidden.map(c=>cableEnds(c,link.a,link.b)).filter(Boolean);
    link.members = topoCables(link.a,link.b,link.reports).filter(m=>!hidden.some(([pa,pb])=>looseMatch(pa,m.pa) && looseMatch(pb,m.pb)));
  }
  for (const c of layout.added) {
    const one = byId.get(c.a.device), two = byId.get(c.b.device);
    if (!one || !two || one===two) continue;
    const link = pair(one,two), [pa,pb] = cableEnds(c,link.a,link.b);
    link.members ||= [];
    // Once LLDP reports the same cable, the report takes over.
    if (!link.members.some(m=>looseMatch(pa,m.pa) && looseMatch(pb,m.pb) && !(m.cable && (pa || pb)))) link.members.push({pa,pb,evidence:'manual',cable:c});
  }
  const links = [...pairs.values()].filter(l=>l.members.length).map(link=>{
    const {a,b} = link;
    for (const m of link.members) {
      m.ra = topoPort(a,m.pa); m.rb = topoPort(b,m.pb);
      const known = [m.ra,m.rb].filter(Boolean), up = known.filter(connected).length;
      // UniFi names an uplink without its ports; the device being online means the uplink works.
      const uplink = m.evidence==='vendor' && {online:'up',partial:'up',error:'down'}[status(m.reporter)];
      m.state = !known.length ? uplink || 'unknown' : !up ? 'down' : up===known.length ? 'up' : 'degraded';
      const from = topoRates(a,m.pa,m.ra), to = topoRates(b,m.pb,m.rb);
      // Each direction is measured where it leaves, or where it arrives if that end has no counter.
      m.ab = m.state==='down' ? 0 : firstRate(from.tx,to.rx);
      m.ba = m.state==='down' ? 0 : firstRate(from.rx,to.tx);
      m.capacity = topoSpeed(m.ra) || topoSpeed(m.rb);
      m.speed = m.ra?.speed || m.rb?.speed || null;
    }
    const states = new Set(link.members.map(m=>m.state)), live = link.members.filter(m=>m.state!=='down');
    const sum = k => { const v = link.members.map(m=>m[k]).filter(Number.isFinite); return v.length ? v.reduce((x,y)=>x+y,0) : null };
    return {...link,ab:sum('ab'),ba:sum('ba'),
      capacity:live.length && live.every(m=>m.capacity) ? live.reduce((t,m)=>t+m.capacity,0) : null,
      state:states.size===1 ? [...states][0] : states.has('up') || states.has('degraded') ? 'degraded' : states.has('down') ? 'down' : 'unknown',
      confirmed:link.members.every(m=>!['one','dispute'].includes(m.evidence)),
      manual:link.members.every(m=>m.evidence==='manual')};
  });
  // One cable has one far end. A port that hears two managed devices sits on a shared segment
  // (an unmanaged switch between them) or holds an old report.
  const heard = new Map();
  for (const l of links) for (const m of l.members) for (const [d,p] of [[l.a,m.pa],[l.b,m.pb]]) {
    if (!p || m.evidence==='vendor') continue;
    const k = d.id+' '+portKey(p);
    (heard.get(k) || heard.set(k,new Set()).get(k)).add(l);
    m.keys = [...(m.keys || []),k];
  }
  for (const l of links) for (const m of l.members) m.shared = (m.keys || []).some(k=>heard.get(k).size>1);
  return links;
}
function topoEvidence(l,m) {
  const other = m.reporter===l.a ? l.b : l.a;
  const text = {both:'Reported by both ends.',vendor:`Reported by the controller that manages ${m.reporter?.name}.`,
    manual:'Added by hand. No neighbor report confirms it.',
    one:`Reported by ${m.reporter?.name} only. ${other.name} has no current neighbor table to confirm it.`,
    dispute:`Reported by ${m.reporter?.name} only. ${other.name} does not list it: LLDP may be off on that port, or the report is old.`}[m.evidence];
  return text+(m.shared ? ' The same port also hears another managed device, so an unmanaged switch may sit between them.' : '');
}
const topoDoubt = l => l.members.some(m=>['one','dispute'].includes(m.evidence) || m.shared);

/* ---------------------------------------------------------------- access points */
// An AP hangs from the switch port it is cabled to when a switch hears it, or when UniFi names
// its uplink. Otherwise it stays with its controller, joined by a dotted association.
function topoApGroups(local) {
  const findPeer = neighborLookup(local), groups = new Map(), wired = new Map();
  for (const d of local) {
    if (isController(d) || noReport(d)) continue;
    for (const n of d.latest?.neighbors || []) for (const k of ['a:'+(n.remote_address || ''),'n:'+topoKey(n.remote_name)])
      if (k.length>2) wired.set(k,wired.has(k) && wired.get(k)?.d!==d ? null : {d,port:n.port});
  }
  for (const ctl of local) {
    if (!isController(ctl) || noReport(ctl) || !Array.isArray(ctl.latest?.access_points)) continue;
    const members = ctl.latest.unifi?.devices || [];
    for (const ap of ctl.latest.access_points) {
      let at = (ap.address && wired.get('a:'+ap.address)) || (ap.name && wired.get('n:'+topoKey(ap.name))) || null;
      if (!at) {
        const row = members.find(m=>m.role==='ap' && m.name===ap.name && m.address===ap.address);
        const up = row?.uplink && members.find(m=>m.id===row.uplink);
        const d = up && findPeer({remote_address:up.address,remote_name:up.name});
        if (d) at = {d,port:null};
      }
      const host = at?.d || ctl, id = 'aps:'+host.id;
      const g = groups.get(id) || groups.set(id,{id,host,aps:[]}).get(id);
      g.aps.push({ap,ctl,port:at?.port,wired:!!at});
    }
  }
  return [...groups.values()].map(g=>{
    const count = Math.min(9,g.aps.length), cols = count>2 ? 2 : 1, rows = Math.ceil(count/cols), {w,h,gap,pad} = TOPO.ap;
    return {...g,cols,wired:g.aps.every(a=>a.wired),w:cols*w+(cols-1)*gap+2*pad,h:rows*h+(rows-1)*gap+2*pad};
  });
}

/* ---------------------------------------------------------------- clients */
// The switch port or access point each client is on, with the traffic measured there. A port
// is one row: its rate belongs to every client behind it, so it is never split or repeated.
// Clients that a switch only sees through a link to another managed device are counted apart.
function topoClients(local,links) {
  const data = siteClients.snapshot();
  if (!data) return null;
  const byId = new Map(local.map(d=>[d.id,d])), slot = (d,name) => d.id+' '+portKey(name);
  const uplinks = new Set(links.flatMap(l=>l.members.flatMap(m=>[m.pa && slot(l.a,m.pa),m.pb && slot(l.b,m.pb)])));
  const points = topoApGroups(local), apAt = new Map(), apNames = new Set(), findPeer = neighborLookup(local);
  for (const g of points) for (const a of g.aps) { apAt.set(a.ctl.id+' '+a.ap.id,{host:g.host,port:a.port}); if (a.ap.name) apNames.add(topoKey(a.ap.name)) }
  // Switches and access points show up in MAC tables too. They are on the diagram already.
  const gear = (d,r) => r.why.kind==='advertised' && (apNames.has(topoKey(r.name)) || findPeer({remote_name:r.name,remote_address:r.ip}) ||
    (d.latest.neighbors || []).some(n=>samePortName(n.port,r.port) && topoKey(n.remote_name)===topoKey(r.name) &&
      n.capabilities?.some(c=>['bridge','router','access-point'].includes(c)) && !n.capabilities.includes('telephone')));
  const groups = new Map();
  let away = 0;
  const put = (host,key,r,where) => {
    const g = groups.get(host.id) || groups.set(host.id,{id:'clients:'+host.id,host,clients:true,rows:new Map()}).get(host.id);
    const row = g.rows.get(key) || g.rows.set(key,{key,where,list:[],shared:r.shared || 1,down:r.down,up:r.up}).get(key);
    row.list.push(r);
  };
  for (const r of data.rows) {
    if (r.kind==='wired') {
      const d = byId.get(r.device);
      if (!d) continue;
      if (r.port!=null && uplinks.has(slot(d,r.port)) || ['uplink','unknown'].includes(r.why.kind)) { away++; continue }
      if (gear(d,r)) continue;
      put(d,r.port==null ? 'mac '+r.mac : 'port '+r.port,r,[r.port==null ? 'Port not reported' : shortPort(r.port),r.vlan!=null && r.vlan!=='' && 'VLAN '+r.vlan].filter(Boolean).join(' · '));
    } else if (r.kind==='wireless') {
      const at = apAt.get(r.controller+' '+r.ap), host = at?.host || byId.get(r.controller);
      if (host) put(host,'station '+r.station,r,[r.where,at?.port && shortPort(at.port),r.ssid].filter(Boolean).join(' · '));
    } else if (r.kind==='virtual') {
      // The Virtual layer already draws the machines, on their own virtual switch.
      const d = byId.get(r.host);
      if (d && !topoView.virtual) put(d,'vm '+r.vm+' '+r.nic,r,[r.where.slice(r.hostName.length+3),r.detail].filter(Boolean).join(' · '));
    } else away++;
  }
  const {w,h,head,pad} = TOPO.client, most = groups.size<=12 ? 5 : 3;
  const load = r => (r.down ?? 0)+(r.up ?? 0)+(r.down==null && r.up==null ? -1 : 0);
  const add = (rows,way) => rows.some(r=>Number.isFinite(r[way])) ? rows.reduce((t,r)=>t+(r[way] || 0),0) : null;
  const list = [...groups.values()].map(g=>{
    const rows = [...g.rows.values()].sort((a,b)=>load(b)-load(a) || collator.compare(a.where,b.where));
    const shown = rows.length>most+1 ? most : rows.length;
    return {...g,rows,shown,count:rows.reduce((n,r)=>n+r.list.length,0),down:add(rows,'down'),up:add(rows,'up'),
      w,h:head+shown*h+(rows.length>shown ? 28 : 0)+2*pad};
  });
  return {groups:list,away,count:list.reduce((n,g)=>n+g.count,0),readWired:data.readWired,switches:data.switches,missing:data.missing.length,
    failed:!data.wireless || (data.readWired && !data.wired),rated:list.some(g=>g.down!=null || g.up!=null)};
}
const topoClientName = r => r.nickname || r.name || r.ip || r.mac || 'Unknown client';
const topoPair = (r,cls='') => `<span class="tcl-rate${cls}"><span title="Download, to the client">↓ ${topoRate(r.down,true)}</span><span title="Upload, from the client">↑ ${topoRate(r.up,true)}</span></span>`;
function topoClientRow(g,row) {
  const first = row.list[0], many = row.list.length>1, shared = row.shared>1;
  const name = many ? `${formatCount(row.list.length)} clients` : topoClientName(first);
  const tip = [many ? row.list.slice(0,8).map(topoClientName).join(', ')+(row.list.length>8 ? '…' : '') : [first.name,first.ip,first.mac].filter(Boolean).join('\n'),
    g.host.name+' · '+row.where,shared && 'Port total, shared by '+formatCount(row.shared)+' addresses'].filter(Boolean).join('\n');
  return `<button class="tcl ${first.kind}" data-client="${escapeText(row.key)}" data-host="${escapeText(g.host.id)}" title="${escapeText(tip)}">
    <span class="tcl-port">${escapeText(first.kind==='wireless' ? first.where : first.kind==='virtual' ? first.vlanLabel || 'Virtual' : first.port==null ? '—' : shortPort(first.port))}</span><b>${escapeText(name)}</b>${topoPair(row,shared ? ' shared' : '')}</button>`;
}
function topoClientTile(g,p) {
  return `<div class="tnode-aps tnode-clients" data-node="${escapeText(g.id)}" style="left:${p.x}px;top:${p.y}px;width:${g.w}px;height:${g.h}px">
    <div class="tcl-head"><span>${formatCount(g.count)} ${g.count===1 ? 'client' : 'clients'}</span>${topoPair(g)}</div>
    ${g.rows.slice(0,g.shown).map(r=>topoClientRow(g,r)).join('')}
    ${g.rows.length>g.shown ? `<button class="tcl-more" data-client-list="${escapeText(g.host.id)}">See all ${formatCount(g.count)}</button>` : ''}</div>`;
}
function topoClientCard(g,only) {
  const rows = (only ? g.rows.filter(r=>r.key===only) : g.rows).flatMap(row=>row.list.map(r=>({row,r}))), most = 200;
  return cardHead(`${escapeText(g.host.name)}${only ? ' · '+escapeText(rows[0]?.row.where || '') : ''}`)+
    `<p class="tcard-sub">${formatCount(rows.length)} ${rows.length===1 ? 'client' : 'clients'}${only ? ' on this port. The rate is the port total.' : ', busiest first.'}</p>
    <div class="tcard-list tcard-clients">${rows.slice(0,most).map(({row,r})=>`<button data-client-open="${escapeText(row.key)}" data-n="${row.list.indexOf(r)}" data-host="${escapeText(g.host.id)}">
      <span class="tcl-text"><b>${escapeText(topoClientName(r))}</b><small>${escapeText([row.where,row.shared>1 && 'port shared'].filter(Boolean).join(' · '))}</small></span>${topoPair(row,row.shared>1 ? ' shared' : '')}</button>`).join('')}</div>
    ${rows.length>most ? `<p class="tcard-sub">The first ${most} are listed. Clients shows them all.</p>` : ''}<button data-page="site-clients">Open Clients</button>`;
}

function topoClientsCard(at) {
  const g = topo.clients?.groups.find(g=>g.host.id===at.clients);
  return g && (!at.row || g.rows.some(r=>r.key===at.row)) ? topoClientCard(g,at.row) : '';
}

/* ---------------------------------------------------------------- virtual switches and machines */
// One tile under each virtualization host, with a box per virtual switch and the machines on
// it. Rates beside a switch are what its physical uplinks measure. Traffic between two machines
// on the same virtual switch never reaches an uplink, so the machines can add up to more.
function topoVirtual(local) {
  const hosts = virtualView.snapshot();
  if (!hosts) return null;
  const byId = new Map(local.map(d=>[d.id,d])), {w,h,pad} = TOPO.client, gap = 6, groups = [];
  const drawn = hosts.filter(x=>x.report?.switches.length && byId.has(x.id)), most = drawn.length<=6 ? 6 : 3;
  const sum = (list,key,live) => { const v = live ? list.map(n=>n[key]).filter(Number.isFinite) : []; return v.length ? v.reduce((a,b)=>a+b,0) : null };
  for (const x of drawn) {
    const switches = x.report.switches.map(s=>{
      const rows = (x.report.vms || []).flatMap(vm=>{
        const nics = vm.nics.filter(n=>n.switch===s.name), live = x.current && vm.power==='on';
        return nics.length ? [{vm,on:vm.power==='on',vlans:[...new Set(nics.map(n=>virtualView.vlanName(n.vlan) || n.portgroup).filter(Boolean))],
          groups:[...new Set(nics.map(n=>n.portgroup).filter(Boolean))],down:sum(nics,'rx_bps',live),up:sum(nics,'tx_bps',live)}] : [];
      }).sort((a,b)=>b.on-a.on || (b.down ?? 0)+(b.up ?? 0)-(a.down ?? 0)-(a.up ?? 0) || collator.compare(a.vm.name,b.vm.name));
      const nics = s.uplinks.map(name=>x.report.nics.find(n=>n.name===name) || {name}), up = nics.filter(n=>n.up);
      const shown = rows.length>most+1 ? most : rows.length;
      return {s,rows,shown,nics,state:!nics.length ? 'internal' : !up.length ? 'down' : up.length<nics.length ? 'degraded' : 'up',
        down:sum(nics,'rx_bps',x.current),up:sum(nics,'tx_bps',x.current),h:46+shown*h+(rows.length>shown ? 28 : 0)+2};
    }).sort((a,b)=>b.rows.length-a.rows.length || collator.compare(a.s.name,b.s.name));
    groups.push({id:'vs:'+x.id,host:byId.get(x.id),virtual:true,wired:true,from:x,switches,down:sum(switches,'down',true),up:sum(switches,'up',true),
      capacity:switches.flatMap(v=>v.nics).reduce((n,u)=>n+(u.up && u.mbps || 0)*1e6,0) || null,
      w,h:switches.reduce((n,v)=>n+v.h+gap,-gap)+2*pad+2});
  }
  return {groups,switches:groups.reduce((n,g)=>n+g.switches.length,0),
    running:groups.reduce((n,g)=>n+new Set(g.switches.flatMap(v=>v.rows.filter(r=>r.on).map(r=>r.vm.id))).size,0)};
}
// A VXLAN or EVPN zone of Proxmox VE has no uplink of its own, but does leave the host.
const vswitchTunnel = v => /tunnelled/.test(v.s.detail || '');
const vswitchLink = (g,v) => [v.state==='internal' ? vswitchTunnel(v) ? 'Tunnel from the host address' : 'No uplink, stays on this host' :
  ({up:'',down:'No link: ',degraded:'Link lost: '})[v.state]+(v.state==='up' ? v.nics : v.nics.filter(n=>!n.up)).map(n=>n.name).join(', '),
  !g.from.report.vms ? 'machines not reported' : !v.rows.length && 'no machines'].filter(Boolean).join(' · ');
const topoMachine = (g,v,r,cls,inner) => `<button class="${cls}${r.on ? '' : ' off'}" data-goto-vm="${escapeText(r.vm.id)}" data-vm-host="${escapeText(g.from.id)}" title="${escapeText([r.vm.name,r.vm.ip,r.vm.guest,
  [v.s.name,...r.groups].join(' · '),r.on ? '' : 'Not running'].filter(Boolean).join('\n'))}">${inner}</button>`;
const topoMachineRate = r => r.on ? topoPair(r) : '<span class="tcl-rate off">Not running</span>';
function topoVirtualTile(g,p) {
  const open = i => `data-vswitch="${i}" data-host="${escapeText(g.host.id)}"`;
  return `<div class="tnode-aps tnode-clients tnode-virtual${g.from.current ? '' : ' stale'}" data-node="${escapeText(g.id)}" style="left:${p.x}px;top:${p.y}px;width:${g.w}px;height:${g.h}px">${g.switches.map((v,i)=>
    `<div class="tvs ${v.state}" style="height:${v.h}px"><button class="tvs-head" ${open(i)} title="Virtual switch on ${escapeText(g.host.name)}">${glyphs.vswitch}<span class="tcl-text"><b>${escapeText(v.s.name)}</b><small>${escapeText(vswitchLink(g,v))}</small></span>${v.nics.length ? topoPair(v) : ''}</button>
    ${v.rows.slice(0,v.shown).map(r=>topoMachine(g,v,r,'tcl tvm',`${glyphs.vm}<b>${escapeText(r.vm.name)}</b><span class="tcl-port">${escapeText(r.vlans.join(', '))}</span>${topoMachineRate(r)}`)).join('')}
    ${v.rows.length>v.shown ? `<button class="tcl-more" ${open(i)}>See all ${formatCount(v.rows.length)}</button>` : ''}</div>`).join('')}</div>`;
}
function topoVirtualCard(at) {
  const g = topo.virtual?.groups.find(g=>g.host.id===at.host), v = g?.switches.find(v=>v.s.name===at.vswitch);
  if (!v) return '';
  const running = v.rows.filter(r=>r.on).length, most = 200;
  return cardHead(escapeText(v.s.name),v.state==='internal' ? '' : stateBadge(v.state))+
    `<p class="tcard-sub">${escapeText(`${v.s.kind==='distributed' ? 'Distributed switch' : 'Virtual switch'} on ${g.host.name}`+(g.from.current ? '' : '. Last report '+date(g.from.stamp)))}</p>
    ${v.nics.length ? v.nics.map(n=>{
      const peer = g.from.neighbors.find(o=>o.port===n.name);
      return `<div class="tcard-cable"><span>${escapeText(n.name)} · ${n.up ? n.mbps ? topoRate(n.mbps*1e6) : 'Up' : 'No link'}</span>${peer?.remote_name ? `<small>${escapeText([peer.remote_name,peer.remote_port && shortPort(peer.remote_port)].filter(Boolean).join(' · '))}</small>` : ''}</div>`;
    }).join('') : `<p class="tcard-sub">${vswitchTunnel(v) ? 'No uplink of its own. Traffic leaves in a tunnel from the host address.' : 'No uplink. Traffic stays on this host.'}</p>`}
    <p class="tcard-sub">${formatCount(running)} of ${formatCount(v.rows.length)} virtual machines running</p>
    <div class="tcard-list tcard-clients">${v.rows.slice(0,most).map(r=>topoMachine(g,v,r,'tvm-item',
      `<span class="tcl-text"><b>${escapeText(r.vm.name)}</b><small>${escapeText([...r.vlans,r.vm.ip].filter(Boolean).join(' · '))}</small></span>${topoMachineRate(r)}`)).join('')}</div>
    ${v.rows.length>most ? `<p class="tcard-sub">The first ${most} are listed.</p>` : ''}<button data-goto-esxi>Open virtual hosts</button>`;
}

/* ---------------------------------------------------------------- automatic layout */
// Least-squares placement that keeps the order and a gap (pool adjacent violators).
function topoSpread(row,want,x,adj) {
  const blocks = [];
  let shift = 0;
  row.forEach((n,i)=>{
    // Neighbors joined to each other leave room for the link's labels.
    if (i) shift += (row[i-1].w+n.w)/2+(adj.get(n.id).has(row[i-1].id) ? TOPO.pair : TOPO.col);
    blocks.push({sum:want(n)-shift,n:1,nodes:[[n,shift]]});
    while (blocks.length>1 && blocks.at(-2).sum/blocks.at(-2).n > blocks.at(-1).sum/blocks.at(-1).n) {
      const last = blocks.pop(), to = blocks.at(-1);
      to.sum += last.sum; to.n += last.n; to.nodes.push(...last.nodes);
    }
  });
  for (const b of blocks) for (const [n,s] of b.nodes) x.set(n.id,b.sum/b.n+s);
}
function topoAuto(items,links,groups) {
  const byId = new Map(items.map(n=>[n.id,n])), adj = new Map(items.map(n=>[n.id,new Set()]));
  for (const l of links) { adj.get(l.a.id).add(l.b.id); adj.get(l.b.id).add(l.a.id) }
  const sorted = items.filter(n=>n.d).sort((a,b)=>collator.compare(a.d.name,b.d.name));
  const depth = new Map(), seen = new Set();
  // Each connected group is rooted at its core or spine pair.
  for (const first of sorted) {
    if (seen.has(first.id) || !adj.get(first.id).size) continue;
    const group = [first.id];
    seen.add(first.id);
    for (const id of group) for (const next of adj.get(id)) if (!seen.has(next)) { seen.add(next); group.push(next) }
    const device = id => byId.get(id).d, near = id => adj.get(id), local = new Map();
    const switches = group.filter(id=>!isController(device(id)) && !isGateway(device(id)) && !isHost(device(id)));
    const pool = switches.length ? switches : group;
    // The core is the switch closest to everything else. Port count alone would pick a busy
    // distribution switch over the core that joins them.
    const reach = new Map(pool.map(id=>{
      const far = new Map([[id,0]]);
      let total = 0;
      for (const [at,n] of far) { total += n; for (const next of near(at)) if (!far.has(next)) far.set(next,n+1) }
      return [id,total];
    }));
    const top = Math.min(...reach.values()), best = pool.filter(id=>reach.get(id)===top);
    // The other half of a pair can have a link or two less, but it serves mostly the same devices.
    const twin = id => reach.get(id) <= top*1.15 && best.some(r=>{
      const own = [...near(id)].filter(n=>n!==r);
      return own.length && own.filter(n=>near(r).has(n)).length*2 > own.length;
    });
    // A linked UniFi console is also the site's gateway (UDM, UCG, UX), so it heads its tree.
    const gateway = group.find(id=>device(id).platform==='unifi');
    // Without redundant links the switch behind the firewall is the top of the tree.
    const tree = group.reduce((t,id)=>t+near(id).size,0)/2===group.length-1;
    const behind = tree && switches.filter(id=>[...near(id)].some(n=>isGateway(device(n))));
    const queue = gateway ? [gateway] : behind?.length===1 ? behind : pool.filter(id=>best.includes(id) || twin(id));
    queue.forEach(id=>local.set(id,0));
    for (const id of queue) for (const next of near(id)) if (!local.has(next)) { local.set(next,local.get(id)+1); queue.push(next) }
    // A firewall on the core is the way out of the site, so it sits above the core.
    if (!gateway) for (const id of group) if (isGateway(device(id)) && local.get(id)===1 &&
      [...near(id)].every(n=>isGateway(device(n)) || local.get(n)===0)) local.set(id,-1);
    const low = Math.min(...local.values());
    for (const [id,n] of local) depth.set(id,n-low);
  }
  const loose = sorted.filter(n=>!depth.has(n.id));
  for (const g of groups) { adj.get(g.id).add(g.host.id); adj.get(g.host.id).add(g.id); if (depth.has(g.host.id)) depth.set(g.id,depth.get(g.host.id)+1) }
  let layers = [];
  for (const n of [...sorted,...items.filter(n=>!n.d)]) if (depth.has(n.id)) (layers[depth.get(n.id)] ||= []).push(n);
  layers = layers.filter(Boolean);
  // Order each layer under its neighbors above, to keep lines short and uncrossed.
  const order = (row,ref) => {
    const index = new Map(ref.map((n,i)=>[n.id,(i+.5)/ref.length]));
    const centre = new Map(row.map((n,i)=>{
      const near = [...adj.get(n.id)].filter(id=>index.has(id)).map(id=>index.get(id));
      return [n.id,near.length ? near.reduce((a,b)=>a+b,0)/near.length : (i+.5)/row.length];
    }));
    row.sort((a,b)=>centre.get(a.id)-centre.get(b.id));
  };
  for (let i=1;i<layers.length;i++) order(layers[i],layers[i-1]);
  // A wide access layer folds into rows. Alternate rows shift so lines pass between tiles.
  const per = 9, rows = [];
  for (const layer of layers) {
    const parts = Math.ceil(layer.length/per);
    for (let k=0;k<parts;k++) rows.push({nodes:layer.filter((_,i)=>i%parts===k),fold:k,parts});
  }
  const x = new Map();
  for (const r of rows) topoSpread(r.nodes,()=>0,x,adj);
  for (let pass=0;pass<5;pass++) for (const r of pass%2 ? [...rows].reverse() : rows) topoSpread(r.nodes,n=>{
    // The last pass lines each device up under what feeds it.
    const near = [...adj.get(n.id)].filter(id=>x.has(id) && (pass===4 ? depth.get(id)<depth.get(n.id) : depth.get(id)!==depth.get(n.id)));
    return near.length ? near.reduce((t,id)=>t+x.get(id),0)/near.length : x.get(n.id);
  },x,adj);
  const place = new Map();
  let y = 0;
  rows.forEach((r,i)=>{
    const shift = r.parts>1 && r.fold%2 ? (TOPO.w+TOPO.col)/2 : 0;
    for (const n of r.nodes) place.set(n.id,{x:x.get(n.id)-n.w/2+shift,y});
    y += Math.max(...r.nodes.map(n=>n.h)) + (rows[i+1] && rows[i+1].fold ? 34 : groups.some(g=>g.clients || g.virtual) ? 72 : TOPO.row);
  });
  // Devices without a link, in a tidy grid below. Their access points sit right under them.
  let label = null;
  if (loose.length) {
    if (rows.length) { y -= 30; label = y; y += 16 }
    const own = id => groups.filter(g=>g.host.id===id), wide = list => list.reduce((t,g)=>t+g.w,0)+(list.length-1)*TOPO.col;
    for (let i=0;i<loose.length;i+=6) {
      const row = loose.slice(i,i+6), width = n => Math.max(n.w,wide(own(n.id)));
      let left = -(row.reduce((t,n)=>t+width(n),0)+(row.length-1)*TOPO.col)/2, tall = 0;
      for (const n of row) {
        const below = own(n.id), mid = left+width(n)/2;
        place.set(n.id,{x:mid-n.w/2,y});
        let at = mid-wide(below)/2;
        for (const g of below) { place.set(g.id,{x:at,y:y+n.h+36}); at += g.w+TOPO.col; tall = Math.max(tall,n.h+36+g.h) }
        tall = Math.max(tall,n.h);
        left += width(n)+TOPO.col;
      }
      if (!i && label!=null) label = {y:label,x:Math.min(...row.map(n=>place.get(n.id).x))};
      y += tall+34;
    }
  }
  return {place,label};
}
// Saved positions first. A device enrolled since then goes below, next to what it links to.
function topoPlace(items,links,groups,layout) {
  const saved = items.filter(n=>layout.nodes[n.id]);
  if (!saved.length) {
    const auto = topoAuto(items,links,groups);
    return {place:new Map(items.map(n=>[n.id,{...n,...auto.place.get(n.id)}])),label:auto.label};
  }
  const place = new Map(saved.map(n=>[n.id,{...n,...layout.nodes[n.id]}]));
  for (const n of items) {
    if (place.has(n.id)) continue;
    const near = groups.find(g=>g.id===n.id)?.host.id ||
      links.filter(l=>[l.a.id,l.b.id].includes(n.id)).map(l=>l.a.id===n.id ? l.b.id : l.a.id).find(id=>place.has(id));
    const p = near && place.get(near);
    const spot = {...n,x:p ? p.x+p.w/2-n.w/2 : Math.min(...[...place.values()].map(q=>q.x)),
      y:p ? p.y+p.h+TOPO.row*.6 : Math.max(...[...place.values()].map(q=>q.y+q.h))+50};
    const hits = q => spot.x < q.x+q.w+16 && q.x < spot.x+spot.w+16 && spot.y < q.y+q.h+16 && q.y < spot.y+spot.h+16;
    for (let i=0;i<400;i++) { const q = [...place.values()].find(hits); if (!q) break; spot.x = q.x+q.w+24 }
    place.set(n.id,spot);
  }
  return {place,label:null};
}

/* ---------------------------------------------------------------- drawing */
const topoCentre = p => ({x:p.x+p.w/2,y:p.y+p.h/2});
function topoSides(p,q,boxes) {
  if (q.y >= p.y+p.h+18) return ['b','t'];
  if (p.y >= q.y+q.h+18) return ['t','b'];
  const [l,r] = p.x < q.x ? [p,q] : [q,p];
  if (r.x < l.x+l.w+8) return p.y < q.y ? ['b','t'] : ['t','b'];
  const y = (topoCentre(p).y+topoCentre(q).y)/2;
  const blocked = boxes.some(o=>o!==p && o!==q && o.x+o.w > l.x+l.w && o.x < r.x && o.y < y+6 && o.y+o.h > y-6);
  return blocked ? ['t','t'] : p===l ? ['r','l'] : ['l','r'];
}
function topoAnchor(p,side,off) {
  const c = topoCentre(p);
  return side==='b' ? [c.x+off,p.y+p.h] : side==='t' ? [c.x+off,p.y] : side==='r' ? [p.x+p.w,c.y+off] : [p.x,c.y+off];
}
function topoCurve(p,q,[sp,sq],op=0,oq=0) {
  const from = topoAnchor(p,sp,op), to = topoAnchor(q,sq,oq);
  const dx = Math.abs(to[0]-from[0]), dy = Math.abs(to[1]-from[1]);
  const bend = side => 'rl'.includes(side) ? Math.max(12,dx*.4) : sp===sq ? 44+dx*.05 : Math.max(20,dy*.52);
  const pull = ([x,y],side) => { const b = bend(side); return side==='b' ? [x,y+b] : side==='t' ? [x,y-b] : side==='r' ? [x+b,y] : [x-b,y] };
  const pts = [from,pull(from,sp),pull(to,sq),to].map(v=>v.map(n=>Math.round(n*10)/10));
  return {pts,flat:sp===sq || 'rl'.includes(sp),d:`M${pts[0].join(' ')}C${pts.slice(1).map(v=>v.join(' ')).join(' ')}`};
}
function topoAt({pts},t) {
  const u = 1-t, k = [u*u*u,3*u*u*t,3*u*t*t,t*t*t];
  return [0,1].map(i=>pts.reduce((s,p,n)=>s+p[i]*k[n],0));
}
function topoNode(n,p) {
  const d = n.d, state = status(d), ports = topoPorts(d);
  const load = isController(d) ? `${formatCount(d.latest.joined_aps)} ${d.latest.joined_aps===1 ? 'AP' : 'APs'} · ${formatCount(d.latest.clients)} ${d.latest.clients===1 ? 'client' : 'clients'}` :
    ports ? `${formatCount(ports.filter(connected).length)} of ${formatCount(ports.length)} ports up` : isUps(d) ? '' : 'Ports unavailable';
  const model = d.latest.model || platforms[d.platform];
  const second = state==='ignored' ? labels.ignored : state==='stale' ? 'No recent report' : state==='error' ? 'Poll failed' : isController(d) ? load : model;
  const tip = [d.name,labels[state],model,d.address,!noReport(d) && load,
    !noReport(d) && d.latest.learned_count!=null && formatCount(d.latest.learned_count)+' MACs'].filter(Boolean).join('\n');
  return `<button class="tnode ${state}" data-device="${escapeText(d.id)}" data-node="${escapeText(d.id)}" title="${escapeText(tip)}"
      style="left:${p.x}px;top:${p.y}px" aria-label="${escapeText([d.name,labels[state],load].filter(Boolean).join(', '))}">
    <span class="tnode-glyph">${topoGlyph(d)}</span>
    <span class="tnode-text"><b>${escapeText(d.name)}</b><small>${escapeText(second)}</small></span><i class="tdot"></i></button>`;
}
function topoApTile(g,p) {
  const shown = g.aps.length>9 ? g.aps.slice(0,8) : g.aps;
  const chips = shown.map(({ap,ctl,port})=>{
    const state = apState(ap), tag = ap.id && ap.joined ? 'button' : 'span';
    const attrs = tag==='button' ? ` data-ap="${escapeText(ap.id)}" data-controller="${escapeText(ctl.id)}"` : '';
    return `<${tag} class="tap ${state}"${attrs} title="${escapeText([ap.name,joinLabels[state],port && 'On '+g.host.name+' '+shortPort(port)].filter(Boolean).join('\n'))}">${glyphs.ap}<span>${escapeText(ap.name || ap.address || 'Unnamed AP')}</span></${tag}>`;
  }).join('')+(g.aps.length>9 ? `<span class="tap more">+${formatCount(g.aps.length-8)} more</span>` : '');
  return `<div class="tnode-aps" data-node="${escapeText(g.id)}" style="left:${p.x}px;top:${p.y}px;width:${g.w}px;height:${g.h}px;--cols:${g.cols}">${chips}</div>`;
}
// Line width follows link speed: 1G and below, 10G, 25G and up.
const topoWidth = l => !l.capacity ? 2.5 : l.capacity>=2.5e10 ? 6 : l.capacity>=1e10 ? 4.5 : 3;
function topoWires() {
  const {place,links,groups,found,hub} = topo;
  const boxes = [...place.values()], wires = [], text = [], spread = new Map(), sides = new Map();
  const claim = (id,side,key,at) => (spread.get(id+side) || spread.set(id+side,[]).get(id+side)).push({key,at});
  for (const l of links) {
    const p = place.get(l.a.id), q = place.get(l.b.id), s = topoSides(p,q,boxes);
    sides.set(l.key,s);
    const cp = topoCentre(p), cq = topoCentre(q);
    claim(l.a.id,s[0],l.key,'rl'.includes(s[0]) ? cq.y : cq.x);
    claim(l.b.id,s[1],l.key,'rl'.includes(s[1]) ? cp.y : cp.x);
  }
  for (const g of groups) claim(g.host.id,'b',g.id,topoCentre(place.get(g.id)).x);
  for (const f of found) for (const s of f.c.live) if (place.has(s.d.id)) claim(s.d.id,topoSides(place.get(s.d.id),f,boxes)[0],f.id+s.port,topoCentre(f).x);
  for (const list of spread.values()) list.sort((a,b)=>a.at-b.at);
  // Ends spread across each tile so parallel lines stay apart.
  const offset = (id,side,key) => {
    const list = spread.get(id+side) || [], n = list.length, p = place.get(id);
    if (n<2) return 0;
    const step = 'rl'.includes(side) ? Math.min(14,(p.h-22)/(n-1)) : Math.min(40,(p.w-44)/(n-1));
    return (list.findIndex(o=>o.key===key)-(n-1)/2)*step;
  };
  // Port names beside an end. Close neighbors take turns on two lines.
  const turn = (id,side,key) => (spread.get(id+side) || []).findIndex(o=>o.key===key)%2>0 ? 11 : 0;
  const port = (ends,[x,y],side,name,step) => {
    if (!name) return;
    const at = side==='b' ? [x,y+13+step] : side==='t' ? [x,y-7-step] : side==='r' ? [x+5,y+15] : [x-5,y+15];
    text.push(`<text class="tport near${'rl'.includes(side) ? ' '+side : ''}" data-ends="${ends}" x="${at[0]}" y="${at[1]}">${escapeText(shortPort(name))}</text>`);
  };
  if (hub) for (const p of hub.to) wires.push(`<path class="tlink poll" d="${topoCurve(hub,p,['b','t']).d}"/>`);
  for (const g of groups) {
    const p = place.get(g.host.id), q = place.get(g.id);
    if (g.clients || g.virtual) {
      const d = topoCurve(p,q,topoSides(p,q,boxes),offset(g.host.id,'b',g.id)).d, ends = escapeText(g.host.id+' '+g.id);
      wires.push(`<path class="tlink air wired" data-ends="${ends}" d="${d}"/>`+[['ab',-1.6],['ba',1.6]].map(([way,n])=>
        `<path class="tflow" data-way="${way}" data-flow="${escapeText(g.id)}" data-ends="${ends}" transform="translate(${n} 0)" d="${d}"/>`).join(''));
      continue;
    }
    wires.push(`<path class="tlink air${g.wired ? ' wired' : ''}" data-ends="${escapeText(g.host.id+' '+g.id)}" d="${topoCurve(p,q,topoSides(p,q,boxes),offset(g.host.id,'b',g.id)).d}"/>`);
  }
  topo.curves = new Map();
  links.forEach((l,i)=>{
    const p = place.get(l.a.id), q = place.get(l.b.id), s = sides.get(l.key);
    const c = topoCurve(p,q,s,offset(l.a.id,s[0],l.key),offset(l.b.id,s[1],l.key));
    topo.curves.set(l.key,c);
    const m = l.members[0], ends = escapeText(l.key), extra = l.members.length>1 ? ` ×${l.members.length}` : '';
    const lane = n => c.flat ? `translate(0 ${n})` : `translate(${n} 0)`, w = topoWidth(l);
    const shift = Math.max(1.1,w/4);
    const kind = `${l.state}${l.confirmed ? '' : ' oneway'}${l.manual ? ' manual' : ''}`;
    wires.push(`<g class="tline${topoView.card?.link===l.key ? ' picked' : ''}" data-link="${ends}">
      <path class="tlink-hit" d="${c.d}"><title>${escapeText(`${l.a.name} ${m.pa || '?'} ↔ ${l.b.name} ${m.pb || '?'}${extra}`)}</title></path>
      <path class="tlink phys ${kind}" data-ends="${ends}" style="--w:${w}" d="${c.d}"/>
      ${l.state==='down' ? '' : `<path class="tflow" data-way="ab" data-flow="${ends}" data-ends="${ends}" transform="${lane(-shift)}" d="${c.d}"/><path class="tflow" data-way="ba" data-flow="${ends}" data-ends="${ends}" transform="${lane(shift)}" d="${c.d}"/>`}</g>`);
    // Port names sit beside each end, rates along the lower part of the line.
    port(ends,c.pts[0],s[0],m.pa,turn(l.a.id,s[0],l.key)); port(ends,c.pts[3],s[1],m.pb,turn(l.b.id,s[1],l.key));
    const down = c.pts[3][1] >= c.pts[0][1], rank = spread.get(down ? l.b.id+s[1] : l.a.id+s[0])?.findIndex(o=>o.key===l.key) || 0;
    const t = c.flat ? .5 : rank%2 ? .6 : .74, [x,y] = topoAt(c,down ? t : 1-t);
    text.push(`<text class="trate" data-rate="${ends}" data-ends="${ends}" x="${x.toFixed(1)}" y="${(y+(c.flat ? -8 : 3.5)).toFixed(1)}"></text>`);
    if (l.manual || topoDoubt(l)) {
      const [mx,my] = topoAt(c,down ? .36 : .64);
      text.push(`<g class="tmark${l.manual ? ' manual' : ''}" data-ends="${ends}" transform="translate(${mx.toFixed(1)} ${my.toFixed(1)})"><circle r="7"/><text y="3.5">${l.manual ? '✎' : '?'}</text></g>`);
    }
    if (topoEdit) c.pts.forEach((v,n)=>{ if (n===0 || n===3) {
      const side = s[n ? 1 : 0], [x,y] = v, at = side==='b' ? [x,y+9] : side==='t' ? [x,y-9] : side==='r' ? [x+9,y] : [x-9,y];
      text.push(`<circle class="tgrip" data-grip="${ends}" data-end="${n ? 'b' : 'a'}" cx="${at[0]}" cy="${at[1]}" r="5.5"><title>Drag to another device</title></circle>`);
    }});
  });
  // Optional layer: switches the site advertises but Stratum does not manage.
  for (const f of found) for (const s of f.c.live) {
    const p = place.get(s.d.id);
    if (!p) continue;
    const side = topoSides(p,f,boxes), key = f.id+s.port, c = topoCurve(p,f,side,offset(s.d.id,side[0],key));
    wires.push(`<path class="tlink found" data-ends="${escapeText(s.d.id)}" d="${c.d}"><title>${escapeText(s.d.name+' '+s.port+' advertises '+f.c.name)}</title></path>`);
    port(escapeText(s.d.id),c.pts[0],side[0],s.port,turn(s.d.id,side[0],key));
  }
  if (topo.label) text.push(`<text class="trow-label" x="${topo.label.x}" y="${topo.label.y}">No matched neighbor links</text>`);
  if (found.length) text.push(`<text class="trow-label" x="${found[0].x}" y="${found[0].y-12}">Advertised by your switches · not managed</text>`);
  return wires.join('')+text.join('');
}
function topoScene(chosen,r) {
  const layout = topoEdit?.draft || topoLayouts.get(topoScope(chosen.name))?.layout || AUTO;
  const links = siteLinks(r.local,layout), clients = topoView.clients ? topoClients(r.local,links) : null;
  const virtual = topoView.virtual ? topoVirtual(r.local) : null;
  const groups = [...(topoView.aps ? topoApGroups(r.local) : []),...(virtual?.groups || []),...(clients?.groups || [])];
  const items = [...r.local.map(d=>({id:d.id,d,w:TOPO.w,h:TOPO.h})),...groups];
  const {place,label} = topoPlace(items,links,groups,layout);
  const boxes = [...place.values()];
  const edge = {left:Math.min(...boxes.map(p=>p.x)),right:Math.max(...boxes.map(p=>p.x+p.w)),
    top:Math.min(...boxes.map(p=>p.y)),bottom:Math.max(...boxes.map(p=>p.y+p.h))};
  const mid = (edge.left+edge.right)/2, html = [];
  const showPath = topoView.path ?? !links.length;
  let hub = null;
  if (showPath) {
    // Stratum polls every device itself. The line goes to the top of each group to stay readable.
    const list = (siteConnectors(chosen) || []).filter(c=>c.state!=='expired'), path = collection(chosen);
    const h = 58+(list.length ? 8+list.length*20 : 0), linked = new Set(links.flatMap(l=>[l.a.id,l.b.id]));
    const first = boxes.filter(p=>p.d && linked.has(p.id)), row = first.length ? Math.min(...first.map(p=>p.y)) : 0;
    const to = first.length ? first.filter(p=>p.y < row+20) : boxes.filter(p=>p.d);
    hub = {x:mid-125,y:edge.top-h-66,w:250,h,to};
    html.push(`<div class="tnode collector ${path.tone}" style="left:${hub.x}px;top:${hub.y}px;height:${h}px"><img src="./stratum.png" alt="">
      <span class="tnode-text"><b>${escapeText(path.name)}</b><small>${escapeText(path.detail)}</small></span><i class="tdot"></i>${list.length ? `<span class="tchips">${list.map(c=>{
        const [tone,text] = connectorLabels[c.state] || ['unknown',c.state];
        return `<span class="tchip ${tone}" title="${escapeText(text)}"><i class="tdot"></i>${escapeText(c.name)}</span>`;
      }).join('')}</span>` : ''}</div>`);
    edge.top = hub.y; edge.left = Math.min(edge.left,hub.x); edge.right = Math.max(edge.right,hub.x+hub.w);
  }
  const ghosts = topoView.found ? discovery.ghosts(chosen.name) : [], gap = 30;
  const found = ghosts.map((c,i)=>({c,id:'found:'+i,w:TOPO.w,h:TOPO.h,x:mid-(ghosts.length*(TOPO.w+gap)-gap)/2+i*(TOPO.w+gap),y:edge.bottom+84}));
  if (found.length) { edge.bottom = found[0].y+TOPO.h; edge.left = Math.min(edge.left,found[0].x); edge.right = Math.max(edge.right,found.at(-1).x+TOPO.w) }
  for (const p of boxes) html.push(p.d ? topoNode(p,p)+(topoEdit ? `<span class="tplus" data-new="${escapeText(p.id)}" style="left:${p.x+p.w-30}px;top:${p.y+p.h-9}px" title="Drag to another device to add a link">+</span>` : '') : p.virtual ? topoVirtualTile(p,p) : p.clients ? topoClientTile(p,p) : topoApTile(p,p));
  for (const f of found) html.push(`<button class="tnode found ${f.c.state}" data-review="${escapeText(f.c.key)}" data-site="${escapeText(f.c.site)}" style="left:${f.x}px;top:${f.y}px"
    aria-label="${escapeText(f.c.name+', not managed. Review')}"><span class="tnode-glyph">${glyphs.switch}</span>
    <span class="tnode-text"><b>${escapeText(f.c.name)}</b><small>${f.c.state==='ambiguous' ? 'Needs review' : 'Not managed · Review'}</small></span></button>`);
  topoBounds = {minX:edge.left-30,maxX:edge.right+30,minY:edge.top-26,maxY:edge.bottom+26};
  return {site:chosen.name,local:r.local,links,groups,clients,virtual,place,label,hub,found,tiles:html.join('')};
}

/* ---------------------------------------------------------------- traffic */
function topoRate(n,short) {
  if (!Number.isFinite(n)) return '—';
  const i = n>=1e12 ? 4 : n>=1e9 ? 3 : n>=1e6 ? 2 : n>=1e3 ? 1 : 0, v = Number((n/1000**i).toPrecision(n/1000**i>=100 ? 3 : 2));
  return short ? v+['','K','M','G','T'][i] : v+' '+['bps','Kbps','Mbps','Gbps','Tbps'][i];
}
const topoStill = matchMedia('(prefers-reduced-motion:reduce)');
// Busier links run faster and denser, on a log scale: 1 Kbps to 100 Gbps spans the range.
// The browser repaints every moving line, so on a very large site only the busiest ones move,
// and fewer still while frames come more slowly than 48 a second.
const TOPO_MOVING = [160,80,40,20,10,0], topoPace = {site:null,level:0,frame:0,at:0};
function topoWatch() {
  if (topoPace.frame) return;
  let last = 0, frames = 0, time = 0, good = 0;
  const look = now => {
    topoPace.frame = 0;
    if (page!=='diagram' || topoView.three || !topoView.traffic || topoStill.matches || TOPO_MOVING[topoPace.level]===0) return;
    const spent = now-last;
    if (last && spent<500) { frames++; time += spent } else frames = time = 0;
    last = now;
    if (time>=700) {
      const each = time/frames;
      frames = time = last = 0;
      if (each>21 && (topoPace.level<TOPO_MOVING.length-2 || each>33.4)) {
        topoPace.level = Math.min(TOPO_MOVING.length-1,topoPace.level+(each>33.4 && topoPace.level<TOPO_MOVING.length-3 ? 2 : 1));
        topoPace.at = now;
        good = 0;
        topoTraffic();
      } else if (++good>2) return; // Smooth: look again after the next refresh.
    }
    topoPace.frame = requestAnimationFrame(look);
  };
  topoPace.frame = requestAnimationFrame(look);
}
function topoTraffic() {
  const stage = $('diagram-view').querySelector('.topo-stage');
  if (!stage || !topo) return;
  const lines = [...topo.links,...[...(topo.clients?.groups || []),...(topo.virtual?.groups || [])].map(g=>({key:g.id,ab:g.down,ba:g.up,capacity:g.capacity}))];
  if (topoPace.site!==topoView.site) Object.assign(topoPace,{site:topoView.site,level:0});
  // A computer that was busy for a moment gets its traffic back, one step every five minutes.
  else if (topoPace.level && performance.now()-topoPace.at>300000) { topoPace.level--; topoPace.at = performance.now() }
  const rates = lines.flatMap(l=>[l.ab,l.ba]).filter(n=>n>0).sort((a,b)=>b-a), most = TOPO_MOVING[topoPace.level];
  // Counted one by one, because many links can have the same rate.
  const least = rates[most] || 0;
  let room = Math.min(most,rates.length)-rates.filter(n=>n>least).length;
  for (const l of lines) {
    const id = CSS.escape(l.key);
    for (const way of ['ab','ba']) {
      const el = stage.querySelector(`[data-flow="${id}"][data-way=${way}]`), bps = l[way];
      if (!el) continue;
      const load = l.capacity && Number.isFinite(bps) ? bps/l.capacity : 0;
      el.classList.toggle('busy',load>=.6 && load<.85);
      el.classList.toggle('full',load>=.85);
      const on = topoView.traffic && bps>0 && (bps>least || bps===least && room-->0) && !topoStill.matches && !topoView.three;
      const level = on ? Math.round(Math.min(1,Math.max(0,(Math.log10(bps)-3)/8))*20) : -1;
      el.style.display = on ? '' : 'none';
      if (el.dataset.level===String(level)) continue;
      el.dataset.level = level;
      el.getAnimations().forEach(a=>a.cancel());
      if (!on) continue;
      const period = 54-level*1.5, speed = 16+level*5, dot = 1+level*.2;
      el.style.strokeDasharray = `${dot} ${period-dot}`;
      const shift = [{strokeDashoffset:period},{strokeDashoffset:0}];
      // A fixed start keeps the motion in phase when a refresh redraws the lines.
      el.animate(way==='ab' ? shift : shift.reverse(),{duration:period/speed*1000,iterations:Infinity}).startTime = 0;
    }
    const text = stage.querySelector(`[data-rate="${id}"]`), known = [l.ab,l.ba].filter(Number.isFinite);
    if (text) text.textContent = topoView.traffic && l.state!=='down' && known.length ? topoRate(known.reduce((a,b)=>a+b,0),true) : '';
  }
  const key = $('diagram-view').querySelector('.tleg.flow');
  if (key) key.textContent = topoView.three || rates.length<=most ? 'Traffic, faster when busier' : most ? 'Traffic on the busiest links, faster when busier' : 'Traffic stands still, to keep this page smooth';
  if (rates.length && !topoView.three) topoWatch();
  const age = $('diagram-view').querySelector('[data-topo-age]');
  if (age) {
    const stamps = topo.local.filter(d=>!noReport(d) && topoPorts(d)).map(d=>d.latest.stamp).filter(Boolean);
    age.textContent = stamps.length ? `Rates from the last poll, ${ago(Math.max(...stamps))} ago.` : 'No current rates.';
  }
}

/* ---------------------------------------------------------------- pan, zoom, paint */
function topoApply(fit=false) {
  const stage = $('diagram-view').querySelector('.topo-stage'), world = stage?.querySelector('.topo-world');
  if (!world || !topoBounds) return;
  if (fit || !topoView.user) {
    const bw = topoBounds.maxX-topoBounds.minX, bh = topoBounds.maxY-topoBounds.minY;
    // The editor card stays open while you work, so the drawing keeps clear of it.
    const width = stage.clientWidth-(topoEdit && stage.clientWidth>900 ? 320 : 0);
    const k = Math.max(.25,Math.min(1.15,(width-24)/bw,(stage.clientHeight-20)/bh));
    topoView.k = k;
    topoView.x = (width-bw*k)/2-topoBounds.minX*k;
    topoView.y = Math.max(10,(stage.clientHeight-bh*k)/2)-topoBounds.minY*k;
    if (fit) topoView.user = false;
  }
  world.style.transform = `translate(${topoView.x}px,${topoView.y}px) scale(${topoView.k})`;
  const zoom = $('diagram-view').querySelector('[data-zoom]');
  if (zoom) zoom.textContent = Math.round(topoView.k*100)+'%';
}
function topoZoom(factor,cx,cy) {
  const k = Math.min(2.5,Math.max(.2,topoView.k*factor));
  topoView.x = cx-(cx-topoView.x)*k/topoView.k;
  topoView.y = cy-(cy-topoView.y)*k/topoView.k;
  topoView.k = k;
  topoView.user = true;
  topoApply();
}
// Tiles and lines are replaced only when they changed, so refreshes keep focus and motion.
function topoPaint(focus) {
  const world = $('diagram-view').querySelector('.topo-world');
  if (!world || !topo) return;
  const [svg,tiles] = [world.querySelector('.twires'),world.querySelector('.topo-tiles')], lines = topoWires();
  if (tiles.painted!==topo.tiles) {
    tiles.innerHTML = tiles.painted = topo.tiles;
    if (focus) tiles.querySelector(`[data-node="${CSS.escape(focus)}"]`)?.focus({preventScroll:true});
  }
  if (svg.painted!==lines) svg.innerHTML = svg.painted = lines;
  topoTraffic();
}

/* ---------------------------------------------------------------- saved corrections */
const topoScope = site => JSON.stringify([tenant,site]);
const topoMayEdit = site => preview() || (admin && (!currentUser.scope || currentUser.scope===site));
function readLayout(site) {
  const key = topoScope(site), entry = topoLayouts.get(key);
  // The offline demo keeps corrections in this page only.
  if (preview()) { if (!entry) topoLayouts.set(key,{at:Infinity,revision:0,layout:AUTO}); return }
  if (entry && Date.now()-entry.at < refreshEvery-1000) return;
  topoLayouts.set(key,{...entry,at:Date.now()});
  api('diagrams?site='+encodeURIComponent(site)).then(r=>{
    if (r) topoLayouts.set(key,{at:Date.now(),revision:r.revision,layout:r.layout,updated:r.updated,actor:r.actor});
  }).catch(e=>topoLayouts.set(key,{layout:AUTO,...topoLayouts.get(key),error:e.message})).finally(()=>{
    if (page==='diagram' && topoScope($('site').value)===key) diagramPage();
  });
}
function topoStart(link) {
  const saved = topoLayouts.get(topoScope(topoView.site));
  topoEdit = {scope:topoScope(topoView.site),site:topoView.site,revision:saved.revision,draft:structuredClone({...saved.layout}),start:JSON.stringify(saved.layout),undo:[],error:''};
  topoView.card = {edit:true,link};
  topoView.three = false;
  diagramPage();
}
const topoDirty = () => !!topoEdit && JSON.stringify(topoEdit.draft)!==topoEdit.start;
function topoChange(change) {
  const before = JSON.stringify(topoEdit.draft);
  change(topoEdit.draft);
  if (JSON.stringify(topoEdit.draft)!==before) topoEdit.undo.push(before);
  topoEdit.error = '';
  diagramPage();
}
async function topoSave() {
  const edit = topoEdit, body = {site:edit.site,revision:edit.revision,layout:edit.draft};
  edit.saving = true;
  diagramPage();
  try {
    const r = preview() ? {revision:edit.revision+1,layout:structuredClone(edit.draft)} : await api('diagrams',body);
    if (!r) return;
    topoLayouts.set(edit.scope,{at:preview() ? Infinity : Date.now(),revision:r.revision,layout:r.layout,updated:r.updated,actor:r.actor});
    if (topoEdit===edit) { topoEdit = null; topoView.card = null }
  } catch (e) {
    edit.error = e.message;
    edit.stale = e.status===409;
  }
  edit.saving = false;
  if (page==='diagram') diagramPage();
}
// The first move pins every tile where it is, so nothing else shifts when data changes.
function topoMove(id,x,y) {
  topoChange(draft=>{
    for (const [key,p] of topo.place) draft.nodes[key] ||= {x:Math.round(p.x),y:Math.round(p.y)};
    draft.nodes[id] = {x:Math.round(x),y:Math.round(y)};
  });
}
const topoCable = (l,m) => ({a:{device:l.a.id,port:m.pa || null},b:{device:l.b.id,port:m.pb || null}});
const exactCable = (one,two) => [[one.a,one.b,two.a,two.b],[one.a,one.b,two.b,two.a]].some(([a,b,c,d])=>
  a.device===c.device && b.device===d.device && samePortName(a.port,c.port) && samePortName(b.port,d.port));
function dropCable(draft,l,m) {
  if (m.cable) draft.added = draft.added.filter(c=>!exactCable(c,m.cable));
  else draft.hidden.push(topoCable(l,m));
}
function putCable(draft,cable) {
  const back = draft.hidden.filter(c=>!exactCable(c,cable));
  // Drawing a hidden link again brings the reported one back.
  if (back.length < draft.hidden.length) draft.hidden = back;
  else if (!draft.added.some(c=>exactCable(c,cable))) draft.added.push(cable);
}
const pairKey = c => [c.a.device,c.b.device].sort((a,b)=>a<b ? -1 : 1).join(' ');

/* ---------------------------------------------------------------- side card */
const cardHead = (title,badge='') => `<div class="tcard-head"><b>${title}</b>${badge}${topoEdit ? '' : `<button class="icon" data-card-close aria-label="Close">${icon('close')}</button>`}</div>`;
const topoLinkName = l => `${escapeText(l.a.name)} <i>↔</i> ${escapeText(l.b.name)}`;
const stateBadge = s => ({up:'<span class="badge online">Up</span>',down:'<span class="badge error">Down</span>',degraded:'<span class="badge partial">Degraded</span>'}[s] || '<span class="badge pending">State unknown</span>');
function topoLinkCard(l) {
  const way = (from,to,bps) => {
    const load = l.capacity && Number.isFinite(bps) ? Math.min(100,bps/l.capacity*100) : null;
    return `<div class="tcard-way"><span>${escapeText(from.name)} <i>→</i> ${escapeText(to.name)}</span><b>${topoRate(bps)}</b>
      ${load==null ? '' : `<span class="tcard-load${load>=85 ? ' full' : load>=60 ? ' busy' : ''}" title="${load.toFixed(1)}% of capacity"><i style="width:${Math.max(1,load).toFixed(1)}%"></i></span>`}</div>`;
  };
  const end = (d,name,p) => p ? `<button class="ap-link" data-device="${escapeText(d.id)}" data-interface="${escapeText(p.port)}">${escapeText(d.name)} · ${escapeText(shortPort(p.port))}</button>` :
    `<span>${escapeText(d.name)} · ${name ? escapeText(shortPort(name)) : 'port unknown'}</span>`;
  return cardHead(topoLinkName(l),stateBadge(l.state))+
    `<p class="tcard-sub">${[l.members.length>1 && l.members.length+' cables',l.capacity && topoRate(l.capacity)+(l.members.length>1 ? ' together' : '')].filter(Boolean).join(' · ') || 'Speed unknown'}</p>
    ${way(l.a,l.b,l.ab)}${way(l.b,l.a,l.ba)}
    ${l.members.map(m=>`<div class="tcard-cable">${end(l.a,m.pa,m.ra)}${end(l.b,m.pb,m.rb)}<small class="${m.shared || ['one','dispute'].includes(m.evidence) ? 'doubt' : ''}">${escapeText(topoEvidence(l,m))}</small></div>`).join('')}
    ${topoMayEdit(topoView.site) ? `<button data-topo="edit-link">Wrong? Correct this link</button>` : ''}`;
}
function topoCheckCard() {
  const rows = topo.links.filter(topoDoubt);
  return cardHead('Links to check')+(rows.length ? `<p class="tcard-sub">Neighbor reports do not fully confirm these. Turn on LLDP at both ends, or correct the diagram by hand.</p>
    <div class="tcard-list">${rows.map(l=>`<button data-pick="${escapeText(l.key)}"><b>${topoLinkName(l)}</b><small>${escapeText(topoEvidence(l,l.members.find(m=>m.shared || ['one','dispute'].includes(m.evidence))))}</small></button>`).join('')}</div>` :
    '<p class="tcard-sub">Both ends agree on every link.</p>');
}
function deviceOptions(chosen,not) {
  return `<option value="">Choose a device</option>`+topo.local.filter(d=>d.id!==not).sort((a,b)=>collator.compare(a.name,b.name))
    .map(d=>`<option value="${escapeText(d.id)}"${d.id===chosen ? ' selected' : ''}>${escapeText(d.name)}</option>`).join('');
}
function portOptions(id,chosen) {
  const d = topo.local.find(d=>d.id===id), ports = (d && topoPorts(d)) || [], current = topoPort(d || {latest:{}},chosen)?.port || chosen;
  const names = ports.map(p=>[p.port,shortPort(p.port)+(connected(p) ? ' · up' : '')+(p.description ? ' · '+p.description : '')]);
  if (current && !names.some(([n])=>n===current)) names.unshift([current,shortPort(current)]);
  return `<option value="">Port not set</option>`+names.map(([n,text])=>`<option value="${escapeText(n)}"${n===current ? ' selected' : ''}>${escapeText(text)}</option>`).join('');
}
const cableForm = (c,attrs,foot) => `<fieldset class="tcard-form" ${attrs}>${['a','b'].map(s=>`<div><select data-field="${s}.device" aria-label="${s==='a' ? 'First' : 'Second'} device">${deviceOptions(c[s].device,c[s==='a' ? 'b' : 'a'].device)}</select>
    <select data-field="${s}.port" aria-label="Port on the ${s==='a' ? 'first' : 'second'} device"${c[s].device ? '' : ' disabled'}>${portOptions(c[s].device,c[s].port)}</select></div>`).join('')}${foot}</fieldset>`;
function topoEditCard() {
  const {draft} = topoEdit, link = topo.links.find(l=>l.key===topoView.card.link);
  if (topoView.card.add) return cardHead('Add a link')+cableForm(topoView.card.add,'data-cable="new"',
    `<div class="tcard-actions"><button data-topo="add-cancel">Back</button><button class="primary" data-topo="add-done"${topoView.card.add.a.device && topoView.card.add.b.device ? '' : ' disabled'}>Add link</button></div>`);
  if (link) return cardHead(topoLinkName(link),link.manual ? '<span class="badge pending">Added by hand</span>' : '')+
    link.members.map((m,i)=>cableForm(topoCable(link,m),`data-cable="${i}"`,
      `<small>${escapeText(topoEvidence(link,m))}</small><button data-drop="${i}">${m.cable ? 'Remove link' : 'Hide this link'}</button>`)).join('')+
    '<div class="tcard-actions"><button data-topo="edit-back">Done with this link</button></div>';
  const name = c => ['a','b'].map(s=>{
    const d = topo.local.find(d=>d.id===c[s].device);
    return escapeText((d?.name || 'Removed device')+(c[s].port ? ' '+shortPort(c[s].port) : ''));
  }).join(' <i>↔</i> ');
  const row = (c,i,kind) => `<li><span>${name(c)}<small>${kind==='added' ? 'Added by hand' : 'Hidden'}</small></span><button class="link" data-undo-${kind}="${i}">${kind==='added' ? 'Remove' : 'Show again'}</button></li>`;
  const fixes = [...draft.added.map((c,i)=>row(c,i,'added')),...draft.hidden.map((c,i)=>row(c,i,'hidden'))];
  return cardHead('Edit diagram')+`<ul class="tcard-help"><li>Drag a device to move it.</li><li>Click a link to set its ports or hide it.</li><li>Drag the round end of a link to another device, or pull a new link from a device’s <b>+</b>.</li></ul>
    <div class="tcard-actions"><button data-topo="add">${icon('plus')}Add link</button><button data-topo="arrange"${Object.keys(draft.nodes).length ? '' : ' disabled'}>Auto-arrange</button></div>
    ${fixes.length ? `<h3>Your corrections</h3><ul class="tcard-fixes">${fixes.join('')}</ul>` : ''}
    <p class="tcard-sub">This changes only the drawing, for everyone at this site. Nothing is sent to a device.</p>`;
}
function topoCard() {
  const card = $('topo-card');
  if (!card) return;
  const at = topoView.card, link = at?.link && topo?.links.find(l=>l.key===at.link);
  const html = !at || !topo ? '' : topoEdit ? topoEditCard() : at.check ? topoCheckCard() : at.vswitch ? topoVirtualCard(at) : at.clients ? topoClientsCard(at) : link ? topoLinkCard(link) : '';
  card.hidden = !html;
  if (card.painted===html) return;
  const field = card.contains(document.activeElement) ? document.activeElement.closest('[data-field]') : null;
  const cable = field?.closest('[data-cable]')?.dataset.cable;
  card.innerHTML = card.painted = html;
  if (field) card.querySelector(`[data-cable="${cable}"] [data-field="${field.dataset.field}"]`)?.focus();
}

/* ---------------------------------------------------------------- page */
function diagramPage() {
  // A refresh in the middle of a drag would pull the drawing from under the pointer.
  if (topoDrag) return;
  const chosen = locations.find(s=>s.name===$('site').value);
  readConnectors(chosen ? [chosen] : []);
  if (!chosen) {
    const cards = locations.map(s=>{
      const r = siteHealth(s);
      return `<button class="panel site-pick" data-diagram="${escapeText(s.name)}">
        <span class="site-pick-head">${icon('pin')}<b>${escapeText(s.name)}</b>${healthBadge(r.tone)}</span>
        <small>${escapeText(s.location || 'Location unspecified')}</small>
        <span class="site-pick-stats"><span><strong>${r.local.filter(d=>!isController(d)).length}</strong> switches</span>
          <span><strong>${r.local.filter(isController).length}</strong> controllers</span></span>
        <span class="site-pick-open">Open diagram${icon('arrow')}</span></button>`;
    }).join('');
    draw('diagram-view',`<p class="view-note">Choose a site to see its devices, links and traffic.</p>`+
      (cards ? `<div class="directory-grid">${cards}</div>` : `<div class="panel">${empty('pin','No sites yet','Add a site to organize devices by location.')}</div>`));
    return;
  }
  if (topoView.site!==chosen.name || topoView.tenant!==tenant) Object.assign(topoView,{site:chosen.name,tenant,user:false,card:null,path:null});
  // Unsaved changes belong to one site. They wait there while another site is open.
  if (topoEdit && topoEdit.scope!==topoScope(chosen.name)) { topoWaiting.set(topoEdit.scope,topoEdit); topoEdit = null }
  if (!topoEdit && topoWaiting.has(topoScope(chosen.name))) {
    topoEdit = topoWaiting.get(topoScope(chosen.name));
    topoWaiting.delete(topoEdit.scope);
  }
  if (topoEdit) topoView.card = {...topoView.card,edit:true};
  readLayout(chosen.name);
  const saved = topoLayouts.get(topoScope(chosen.name)), r = siteHealth(chosen);
  r.local = r.local.filter(d=>!isMxSnmp(d));
  topo = r.local.length && saved.layout ? topoScene(chosen,r) : null;
  const links = topo?.links || [], foundCount = topo ? discovery.ghosts(chosen.name).length : 0, checks = links.filter(topoDoubt).length;
  const apCount = r.local.filter(isController).reduce((n,d)=>n+(!noReport(d) && Array.isArray(d.latest.access_points) ? d.latest.access_points.length : 0),0);
  const of = test => r.local.filter(test).length;
  const stats = [[of(d=>!isController(d) && !isGateway(d) && !isUps(d) && !isHost(d)),'switch','switches'],[of(isGateway),'firewall','firewalls'],[of(isController),'controller','controllers'],
    [apCount,'access point','access points'],[topo?.virtual?.switches || 0,'virtual switch','virtual switches'],[topo?.virtual?.running || 0,'virtual machine','virtual machines'],[links.length,'link','links']].filter(([n],i)=>n || i===0)
    .map(([n,one,many])=>`<span><strong>${formatCount(n)}</strong> ${n===1 ? one : many}</span>`).join('');
  const path = collection(chosen), showPath = topoView.path ?? !links.length, edits = topoEdit, moving = links.some(l=>l.ab>0 || l.ba>0);
  const layer = (key,on,glyph,text,title) => `<button data-topo="${key}" aria-pressed="${on}" title="${title}">${icon(glyph)}${text}</button>`;
  const source = !links.length ? 'No matched neighbor links. Turn on LLDP on your switches, or add links by hand.' :
    preview() ? 'Links and rates are simulated.' : 'Links come from LLDP and CDP reports'+(saved.layout?.added.length || saved.layout?.hidden.length ? ', corrected by hand.' : '.');
  const legend = [links.some(l=>l.state==='up') && ['up','Up'],links.some(l=>l.state==='degraded') && ['degraded','Degraded'],links.some(l=>l.state==='down') && ['down','Down'],
    links.some(l=>!l.confirmed) && ['oneway','One end only'],links.some(l=>l.manual) && ['manual','Added by hand'],
    moving && topoView.traffic && ['flow','Traffic, faster when busier'],topo?.groups.some(g=>!g.wired) && ['air','AP association'],showPath && ['poll','Collection path'],topoView.found && foundCount && ['found','Not managed']]
    .filter(Boolean).map(([kind,text])=>`<span class="tleg ${kind}">${text}</span>`).join('');
  const virtualNote = !topo || !topoView.virtual || !virtualView.available() ? '' : virtualView.failed() ? ' The virtual hosts could not be read. Retrying on refresh.' : !topo.virtual ? ' Reading the virtual hosts…' : '';
  const people = topo?.clients, clientNote = !topoView.clients || !topo ? '' : !people ? 'Reading clients…' : [
    people.failed && 'Some client reports could not be read.',
    people.switches && !people.readWired && 'Wired clients need an administrator account.',
    people.readWired && people.missing && `${formatCount(people.missing)} of ${formatCount(people.switches)} switches sent no client list.`,
    people.away && `${formatCount(people.away)} ${people.away===1 ? 'client is' : 'clients are'} not drawn: no switch port or access point reports ${people.away===1 ? 'it' : 'them'} directly.`,
    !people.count && !people.failed && 'No clients to show yet.',
    people.count && !people.rated && 'These devices do not report client traffic.'].filter(Boolean).join(' ');
  const card = $('topo-card'), focus = document.activeElement?.closest?.('.topo-tiles [data-node]')?.dataset.node;
  draw('diagram-view',`<div class="panel topology${topoView.three && !topoEdit ? ' is-3d' : ''}">
      <div class="panel-title"><h2>${escapeText(chosen.name)}</h2>${healthBadge(r.tone)}
        <small class="topology-meta"><span class="topo-path ${path.tone}"><i class="tdot"></i>${escapeText(path.name+' · '+path.detail)}</span></small><div class="topology-stats">${stats}</div></div>
      ${topo ? `<div class="topo-bar${edits ? ' editing' : ''}">
        <div class="topo-layers" role="toolbar" aria-label="Diagram layers">
          ${layer('traffic',topoView.traffic,'activity','Traffic','Show traffic moving on each link')}
          ${links.length ? layer('ports',topoView.ports,'switch','Port labels','Show port names on every link. Hover a device to see its own.') : ''}
          ${layer('clients',topoView.clients,'user',`Clients${topo.clients?.count ? ` <small>${formatCount(topo.clients.count)}</small>` : ''}`,'Show clients with their port and bandwidth')}
          ${virtualView.available() ? layer('virtual',topoView.virtual,'desktop','Virtual','Show the virtual switches and virtual machines of virtualization hosts') : ''}
          ${apCount ? layer('aps',topoView.aps,'wifi','APs','Show access points') : ''}
          ${layer('path',showPath,'shield','Collection','Show how Stratum reaches this site')}
          ${foundCount ? layer('found',topoView.found,'search',`Discovered <small>${foundCount}</small>`,'Show switches your devices advertise but Stratum does not manage') : ''}
          <button id="map-clients" aria-pressed="false" title="Find a wired client by name, address or port">${icon('search')}Find client</button>
          ${checks && !edits ? `<button class="topo-check" data-topo="check" aria-pressed="${!!topoView.card?.check}" title="Links that neighbor reports do not fully confirm">${icon('warning')}Check <small>${checks}</small></button>` : ''}
        </div>
        ${edits ? `<div class="topo-editing"><button data-topo="undo"${edits.undo.length ? '' : ' disabled'}>Undo</button><button data-topo="cancel">Cancel</button>
          <button class="primary" data-topo="save"${topoDirty() && !edits.saving ? '' : ' disabled'}>${edits.saving ? 'Saving…' : 'Save'}</button></div>` :
          topoMayEdit(chosen.name) && !saved.error ? `<div class="topo-editing"><button data-topo="edit">${icon('edit')}Edit diagram</button></div>` : ''}
        ${edits ? '' : `<button data-topo="three" aria-pressed="${!!topoView.three}" title="Show the devices, access points and traffic in three dimensions">${icon('cube')}3D</button>`}
        <div class="topo-tools" role="toolbar" aria-label="Zoom">
          <button data-topo="out" aria-label="Zoom out" title="Zoom out">−</button>${topoView.three ? '' : '<span data-zoom>100%</span>'}
          <button data-topo="in" aria-label="Zoom in" title="Zoom in">+</button>
          <button data-topo="fit" title="Fit to view">Fit</button>
        </div>
      </div>
      ${edits?.error ? `<div class="alert topo-alert" role="alert">${escapeText(edits.error)}${edits.stale ? ' <button class="link" data-topo="reload">Reload the diagram</button>' : ''}</div>` : ''}
      <div class="diagram-split"><div class="topo-wrap"><div class="topo-stage${topoView.ports ? ' labels' : ''}${links.length<=16 ? ' rates' : ''}${edits ? ' editing' : ''}${topoView.clients || topo.virtual?.groups.length ? ' peopled' : ''}" tabindex="0" aria-label="${escapeText(chosen.name+' network diagram. Drag to pan, scroll to zoom.')}">
        <div class="topo-world"><svg class="twires" width="1" height="1" aria-hidden="true"></svg><div class="topo-tiles"></div></div>
      </div><section id="topo-card" class="topo-card" aria-label="Diagram details" hidden></section></div><section id="map-client-list" hidden></section></div>` :
        r.local.length ? `<div class="topo-loading" role="status">${strata()}Loading the diagram…</div>` : empty('switch','No devices at this site','Enroll a switch or controller at '+chosen.name+' to draw its diagram.')}
      <div class="topo-foot">${topo ? `<div class="topo-legend">${legend}</div>` : ''}
        <p class="view-note topology-note"><span>${source} ${saved.error ? 'Saved positions could not be read. ' : ''}<span data-topo-age></span>${clientNote ? ' '+escapeText(clientNote) : ''}${escapeText(virtualNote)}</span></p></div>
    </div>`);
  // The card holds form fields, so it survives a redraw of the page around it.
  if (card && $('topo-card') && card!==$('topo-card')) $('topo-card').replaceWith(card);
  monitor.diagram();
  topoPaint(focus);
  topoCard();
  topoApply();
  diagram3d.sync();
}
const topoWaiting = new Map();
addEventListener('beforeunload',e=>{ if (topoDirty() || [...topoWaiting.values()].some(w=>JSON.stringify(w.draft)!==w.start)) e.preventDefault() });
topoStill.addEventListener('change',topoTraffic);

/* ---------------------------------------------------------------- pointer and keyboard */
{
  const view = $('diagram-view'), stageOf = () => view.querySelector('.topo-stage');
  const point = e => { const box = stageOf().getBoundingClientRect(); return [e.clientX-box.left,e.clientY-box.top] };
  const toWorld = ([x,y]) => [(x-topoView.x)/topoView.k,(y-topoView.y)/topoView.k];
  const deviceAt = e => {
    const id = document.elementsFromPoint(e.clientX,e.clientY).map(el=>el.closest?.('.topo-stage [data-node],.topo-stage [data-new]')).find(Boolean);
    const node = id?.dataset.node || id?.dataset.new;
    return topo.local.some(d=>d.id===node) ? node : null;
  };
  view.addEventListener('pointerdown',e=>{
    if (!e.target.closest('.topo-stage') || e.button>0) return;
    topoPointers.set(e.pointerId,point(e));
    topoMoved = false;
    const at = point(e), drag = {kind:'pan',x:topoView.x,y:topoView.y,k:topoView.k,start:at,spread:null};
    if (topoPointers.size===2) {
      const [a,b] = [...topoPointers.values()];
      drag.spread = Math.hypot(a[0]-b[0],a[1]-b[1]) || 1;
      drag.mid = [(a[0]+b[0])/2,(a[1]+b[1])/2];
      if (topoDrag?.moved) topoRelease(null);
    } else if (topoEdit && !topoEdit.saving) {
      const grip = e.target.closest('[data-grip]'), plus = e.target.closest('[data-new]'), node = e.target.closest('[data-node]');
      if (grip) Object.assign(drag,{kind:'end',link:topo.links.find(l=>l.key===grip.dataset.grip),end:grip.dataset.end});
      else if (plus) Object.assign(drag,{kind:'new',from:plus.dataset.new});
      else if (node && topo.place.has(node.dataset.node)) {
        const p = topo.place.get(node.dataset.node);
        Object.assign(drag,{kind:'node',id:node.dataset.node,at:[p.x,p.y]});
      }
    }
    topoDrag = drag;
  });
  // The line being pulled, drawn from the end that stays.
  function pull(e) {
    const {kind,link,end,from} = topoDrag, [x,y] = toWorld(point(e)), fixed = kind==='new' ? from : end==='a' ? link.b.id : link.a.id;
    const p = topo.place.get(fixed), over = deviceAt(e), to = {x:x-1,y:y-1,w:2,h:2};
    let line = stageOf().querySelector('.tpull');
    if (!line) {
      line = document.createElementNS('http://www.w3.org/2000/svg','path');
      line.setAttribute('class','tpull');
      stageOf().querySelector('.twires').append(line);
    }
    line.setAttribute('d',topoCurve(p,to,topoSides(p,to,[])).d);
    stageOf().querySelectorAll('.tnode.target').forEach(el=>el.classList.remove('target'));
    topoDrag.over = over && over!==fixed ? over : null;
    if (topoDrag.over) stageOf().querySelector(`.tnode[data-node="${CSS.escape(topoDrag.over)}"]`)?.classList.add('target');
  }
  let frame = 0;
  view.addEventListener('pointermove',e=>{
    if (!topoDrag || !topoPointers.has(e.pointerId)) return;
    topoPointers.set(e.pointerId,point(e));
    const stage = stageOf();
    if (topoPointers.size===2 && topoDrag.spread) {
      const [a,b] = [...topoPointers.values()];
      Object.assign(topoView,{x:topoDrag.x,y:topoDrag.y,k:topoDrag.k});
      topoZoom(Math.hypot(a[0]-b[0],a[1]-b[1])/topoDrag.spread,...topoDrag.mid);
      topoMoved = true;
      return;
    }
    const [x,y] = point(e), dx = x-topoDrag.start[0], dy = y-topoDrag.start[1];
    if (!topoMoved && Math.hypot(dx,dy)<5) return;
    if (!topoMoved) stage.setPointerCapture(e.pointerId);
    topoMoved = topoDrag.moved = true;
    if (topoDrag.kind==='pan') {
      stage.classList.add('panning');
      Object.assign(topoView,{x:topoDrag.x+dx,y:topoDrag.y+dy,user:true});
      return topoApply();
    }
    // Keep the view still while something in it moves.
    topoView.user = true;
    stage.classList.add('dragging');
    if (topoDrag.kind!=='node') return pull(e);
    const p = topo.place.get(topoDrag.id), snap = n => Math.round(n/10)*10;
    p.x = snap(topoDrag.at[0]+dx/topoView.k); p.y = snap(topoDrag.at[1]+dy/topoView.k);
    const tile = stage.querySelector(`[data-node="${CSS.escape(topoDrag.id)}"]`), plus = stage.querySelector(`[data-new="${CSS.escape(topoDrag.id)}"]`);
    tile.style.left = p.x+'px'; tile.style.top = p.y+'px';
    if (plus) { plus.style.left = p.x+p.w-30+'px'; plus.style.top = p.y+p.h-9+'px' }
    topo.label = null;
    cancelAnimationFrame(frame);
    frame = requestAnimationFrame(()=>{ if (topoDrag?.kind==='node') { const svg = stage.querySelector('.twires'); svg.innerHTML = svg.painted = topoWires() } });
  });
  function topoRelease(e) {
    const drag = topoDrag, stage = stageOf();
    topoDrag = null;
    cancelAnimationFrame(frame);
    stage?.classList.remove('panning','dragging');
    if (!drag?.moved || !topoEdit || drag.kind==='pan') return;
    stage.querySelector('.tpull')?.remove();
    if (!e) return diagramPage();
    if (drag.kind==='node') { const p = topo.place.get(drag.id); return topoMove(drag.id,p.x,p.y) }
    const {link,end,over} = drag;
    if (!over || (drag.kind==='end' && over===link[end].id)) return diagramPage();
    if (drag.kind==='new') {
      const cable = {a:{device:drag.from,port:null},b:{device:over,port:null}};
      topoView.card = {edit:true,link:pairKey(cable)};
      return topoChange(draft=>putCable(draft,cable));
    }
    const fixed = end==='a' ? 'b' : 'a';
    topoChange(draft=>{
      for (const m of link.members) {
        const cable = topoCable(link,m), moved = {a:cable[fixed],b:{device:over,port:null}};
        dropCable(draft,link,m);
        putCable(draft,moved);
        topoView.card = {edit:true,link:pairKey(moved)};
      }
    });
  }
  const release = e => { topoPointers.delete(e.pointerId); if (!topoPointers.size && topoDrag) topoRelease(e.type==='pointercancel' ? null : e) };
  addEventListener('pointerup',release);
  addEventListener('pointercancel',release);

  const actions = {
    fit:()=>topoView.three ? diagram3d.fit() : topoApply(true),
    three:()=>{ topoView.three = !topoView.three; diagramPage() },
    aps:()=>{ topoView.aps = !topoView.aps; diagramPage() },
    ports:()=>{ topoView.ports = !topoView.ports; diagramPage() },
    clients:()=>{
      topoView.clients = !topoView.clients;
      if (topoView.card?.clients) topoView.card = null;
      diagramPage(); topoApply(true);
    },
    virtual:()=>{
      topoView.virtual = !topoView.virtual;
      if (topoView.card?.vswitch) topoView.card = null;
      diagramPage(); topoApply(true);
    },
    traffic:()=>{ topoView.traffic = !topoView.traffic; diagramPage() },
    path:()=>{ topoView.path = !(topoView.path ?? !topo.links.length); diagramPage(); topoApply(true) },
    found:()=>{ topoView.found = !topoView.found; diagramPage(); topoApply(true) },
    check:()=>{ topoView.card = topoView.card?.check ? null : {check:true}; diagramPage() },
    edit:()=>topoStart(),
    'edit-link':()=>topoStart(topoView.card.link),
    'edit-back':()=>{ topoView.card = {edit:true}; diagramPage() },
    cancel:()=>{ if (topoDirty() && !confirm('Discard your changes to this diagram?')) return; topoEdit = null; topoView.card = null; diagramPage() },
    undo:()=>{ topoEdit.draft = JSON.parse(topoEdit.undo.pop()); diagramPage() },
    save:topoSave,
    reload:()=>{ topoLayouts.delete(topoEdit.scope); topoEdit = null; topoView.card = null; diagramPage() },
    arrange:()=>topoChange(draft=>{ draft.nodes = {}; topoView.user = false }),
    add:()=>{ topoView.card = {edit:true,add:{a:{device:'',port:null},b:{device:'',port:null}}}; diagramPage() },
    'add-cancel':()=>{ topoView.card = {edit:true}; diagramPage() },
    'add-done':()=>{ const c = topoView.card.add; topoView.card = {edit:true,link:pairKey(c)}; topoChange(draft=>putCable(draft,c)) }
  };
  view.addEventListener('click',e=>{
    const inside = e.target.closest('.topo-stage'), stop = () => { e.stopPropagation(); e.preventDefault() };
    if (topoMoved && inside) { topoMoved = false; return stop() }
    const tool = e.target.closest('[data-topo]')?.dataset.topo, stage = stageOf();
    if ((tool==='in' || tool==='out') && topoView.three) return diagram3d.zoom(tool==='in' ? 1.25 : .8);
    if (tool==='in' || tool==='out') return topoZoom(tool==='in' ? 1.25 : .8,stage.clientWidth/2,stage.clientHeight/2);
    if (tool) return actions[tool]?.();
    const line = inside && e.target.closest('[data-link],[data-grip]'), pick = e.target.closest('[data-pick]');
    if (line || pick) {
      topoView.card = {edit:!!topoEdit,link:line ? line.dataset.link || line.dataset.grip : pick.dataset.pick};
      return diagramPage();
    }
    const client = !topoEdit && e.target.closest('[data-client],[data-client-list],[data-client-open]');
    if (client) {
      const {client:key,clientOpen,clientList,host} = client.dataset;
      const row = topo.clients?.groups.find(g=>g.host.id===host)?.rows.find(r=>r.key===(key ?? clientOpen));
      if (!clientList && !row) return;
      // A port with several clients lists them first. One client opens its details.
      if (!clientList && (clientOpen || row.list.length===1)) return clientDetail.open(row.list[Number(client.dataset.n || 0)]);
      topoView.card = {clients:clientList || host,row:key};
      return diagramPage();
    }
    const vswitch = !topoEdit && e.target.closest('[data-vswitch]')?.dataset;
    if (vswitch) {
      const v = topo.virtual?.groups.find(g=>g.host.id===vswitch.host)?.switches[vswitch.vswitch];
      if (v) topoView.card = {vswitch:v.s.name,host:vswitch.host};
      return diagramPage();
    }
    if (e.target.closest('[data-card-close]')) { topoView.card = null; return diagramPage() }
    if (!topoEdit) return;
    const drop = e.target.closest('[data-drop]')?.dataset.drop, link = topo.links.find(l=>l.key===topoView.card?.link);
    if (drop!==undefined && link) {
      if (link.members.length===1) topoView.card = {edit:true};
      return topoChange(draft=>dropCable(draft,link,link.members[drop]));
    }
    for (const kind of ['added','hidden']) {
      const i = e.target.closest(`[data-undo-${kind}]`)?.getAttribute('data-undo-'+kind);
      if (i!=null) return topoChange(draft=>draft[kind].splice(Number(i),1));
    }
    // Clicking a device while editing must not open it.
    if (inside) stop();
  },true);
  view.addEventListener('change',e=>{
    const field = e.target.closest('[data-field]');
    if (!field || !topoEdit) return;
    const at = field.closest('[data-cable]').dataset.cable, [side,part] = field.dataset.field.split('.');
    const link = topo.links.find(l=>l.key===topoView.card?.link);
    const cable = at==='new' ? topoView.card.add : topoCable(link,link.members[at]);
    cable[side] = part==='device' ? {device:field.value,port:null} : {...cable[side],port:field.value || null};
    if (at==='new') return diagramPage();
    if (!cable[side].device) return topoCard();
    topoView.card = {edit:true,link:pairKey(cable)};
    topoChange(draft=>{ dropCable(draft,link,link.members[at]); putCable(draft,cable) });
  });
  view.addEventListener('wheel',e=>{
    if (!e.target.closest('.topo-stage')) return;
    e.preventDefault();
    topoZoom(Math.exp(-e.deltaY*(e.deltaMode ? .05 : .0015)),...point(e));
  },{passive:false});
  view.addEventListener('keydown',e=>{
    const stage = e.target.closest?.('.topo-stage'), arrows = {ArrowLeft:[-1,0],ArrowRight:[1,0],ArrowUp:[0,-1],ArrowDown:[0,1]}[e.key];
    if (e.key==='Escape' && topoView.card && !topoEdit) { topoView.card = null; diagramPage(); return }
    if (!stage) return;
    const node = e.target.closest('[data-node]')?.dataset.node;
    if (topoEdit && node && arrows) {
      // Arrow keys move the focused device, Shift for bigger steps.
      const p = topo.place.get(node), step = e.shiftKey ? 50 : 10;
      topoView.user = true;
      topoMove(node,p.x+arrows[0]*step,p.y+arrows[1]*step);
      return e.preventDefault();
    }
    if (e.target!==stage) return;
    if (arrows) { topoView.x -= arrows[0]*60; topoView.y -= arrows[1]*60; topoView.user = true; topoApply() }
    else if (e.key==='+' || e.key==='=') topoZoom(1.25,stage.clientWidth/2,stage.clientHeight/2);
    else if (e.key==='-') topoZoom(.8,stage.clientWidth/2,stage.clientHeight/2);
    else if (e.key==='0') topoApply(true);
    else return;
    e.preventDefault();
  });
  // Hovering a device or a link brings its lines, ports and rates forward.
  view.addEventListener('pointerover',e=>{
    const stage = stageOf();
    if (!stage || topoDrag) return;
    const id = e.target.closest('.topo-stage [data-node]')?.dataset.node, line = e.target.closest('.topo-stage [data-link]')?.dataset.link;
    stage.querySelectorAll('.hot').forEach(el=>el.classList.remove('hot'));
    stage.classList.toggle('focusing',!!(id || line));
    if (!id && !line) return;
    const near = new Set(id ? [id] : line.split(' '));
    for (const el of stage.querySelectorAll('[data-ends]')) {
      if (line ? el.dataset.ends!==line : !el.dataset.ends.split(' ').includes(id)) continue;
      el.classList.add('hot');
      el.dataset.ends.split(' ').forEach(o=>near.add(o));
    }
    for (const o of near) stage.querySelector(`[data-node="${CSS.escape(o)}"]`)?.classList.add('hot');
  });
}
