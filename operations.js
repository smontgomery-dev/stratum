'use strict';

// Site network diagrams and collection health. Both views are drawn from the
// inventory the console already holds. Platform administrators also read
// connector sessions. Nothing here contacts a device or changes configuration.
const healthLabels = {online:'Healthy',partial:'Degraded',error:'Action needed',pending:'No devices'};
const connectorLabels = {connected:['online','Connected'],offline:['stale','Offline'],pending:['pending','Pending'],expired:['error','Expired']};
const updateLabels = {current:['online','Up to date'],updating:['pending','Updating'],requested:['pending','Patch requested'],
  queued:['pending','Update queued'],available:['partial','Update available'],rolled_back:['error','Update rolled back'],
  incompatible:['error','Needs reinstall'],blocked:['error','Cannot update'],unknown:['stale','Version unknown']};
// States an administrator can fix from Health by asking for a patch now.
const patchable = {available:'Patch now',queued:'Patch now',rolled_back:'Retry update'};
const runtimes = {docker:'Docker',windows:'Windows service',native:'Python'};
const connectorDetail = new Map();
let connectorRound = 0;

function ago(stamp) {
  const age = Math.max(0,Math.floor(now()-stamp));
  return age < 60 ? age+' s' : age < 3600 ? Math.floor(age/60)+' min' :
    age < 86400 ? Math.floor(age/3600)+' h' : Math.floor(age/86400)+' d';
}
// Connector sessions are an administrator view. The offline demo returns simulated sessions.
const connectorAccess = () => platformAdmin || preview();
function readConnectors(sites) {
  if (!connectorAccess()) return;
  const due = sites.filter(s=>s.remote && !(Date.now() - (connectorDetail.get(s.name)?.at || 0) < refreshEvery - 1000));
  if (!due.length) return;
  const round = ++connectorRound, owner = tenant;
  for (const s of due) connectorDetail.set(s.name,{...connectorDetail.get(s.name),at:Date.now()});
  Promise.allSettled(due.map(s=>api('connectors?site='+encodeURIComponent(s.name)))).then(results=>{
    if (owner !== tenant) return;
    results.forEach((r,i)=>connectorDetail.set(due[i].name,{at:Date.now(),
      data:r.status==='fulfilled' ? r.value : null,error:r.status==='rejected' ? r.reason.message : ''}));
    if (round === connectorRound && ['health','diagram'].includes(page)) render();
  });
}
function siteConnectors(site) {
  return connectorDetail.get(site.name)?.data?.connectors || null;
}
function scopedSites() {
  const chosen = $('site').value;
  return locations.filter(s=>!chosen || s.name===chosen);
}
function deviceIssue(d) {
  const state = status(d);
  if (state === 'error') return {tone:'error',text:'Poll failed'+(d.latest.reason ? ' · '+d.latest.reason : '')};
  if (state === 'stale') return {tone:'stale',text:'No report for '+(d.latest.stamp ? ago(d.latest.stamp) : 'this device')};
  if (state === 'partial') return {tone:'partial',text:'Partial data. Some readings are unavailable'};
  return null;
}
// Health is derived from the latest inventory. A site needs action when its
// collection path is down or none of its devices report. Any other problem degrades it.
function siteHealth(site) {
  const local = devices.filter(d=>d.site===site.name);
  const count = state => local.filter(d=>status(d)===state).length;
  const known = Object.hasOwn(site,'remote');
  const issues = [];
  const silent = local.length && count('stale') + count('error') === local.length;
  if (known && site.remote && !site.connected) {
    issues.push({tone:'error',site,text:'No site connector is connected. Polling at this site is paused.'});
  } else if (silent) {
    issues.push({tone:'error',site,text:'No device at this site has reported recently. Check the '+
      (known && site.remote ? 'site connectors' : 'polling worker')+' and management network.'});
  }
  const outdated = {rolled_back:'its update was rolled back',incompatible:'it needs a reinstall to update',
    blocked:'it cannot write its update folder',unknown:'it predates automatic updates and needs one reinstall'};
  for (const c of siteConnectors(site) || []) {
    if (outdated[c.update])
      issues.push({tone:'stale',site,text:`Connector ${c.name} is not on the central version: ${outdated[c.update]}.`});
    if (c.certificate === 'expired')
      issues.push({tone:'error',site,text:`Connector ${c.name}’s client certificate expired ${day(c.certificate_expires)}. It cannot reconnect until you pair a connector with a renewed certificate.`});
    else if (c.certificate === 'expiring') {
      const days = Math.max(0,Math.ceil((c.certificate_expires*1000 - Date.now())/86400000));
      issues.push({tone:'stale',site,text:`Connector ${c.name}’s client certificate expires in ${days} day${days===1?'':'s'} (${day(c.certificate_expires)}). Pair a connector with a renewed certificate, then revoke this one.`});
    }
    if (c.state === 'offline' && site.connected)
      issues.push({tone:'stale',site,text:`Connector ${c.name} is offline. Last seen ${c.last_seen ? ago(c.last_seen)+' ago' : 'never'}.`});
  }
  const interrupted = issues.some(i=>i.tone==='error');
  for (const d of local) {
    const issue = deviceIssue(d);
    // A site-wide interruption already explains devices that stopped reporting.
    if (issue && !(interrupted && issue.tone==='stale')) issues.push({...issue,device:d,site});
  }
  const tone = !local.length && !issues.length ? 'pending' : issues.some(i=>i.tone==='error' && !i.device) ? 'error' :
    issues.length ? 'partial' : 'online';
  const stamps = local.map(d=>d.latest.stamp).filter(Boolean);
  return {site,local,tone,issues,known,
    reporting:local.filter(d=>['online','partial'].includes(status(d))).length,
    attention:local.filter(d=>['partial','stale','error'].includes(status(d))).length,
    latest:stamps.length ? Math.max(...stamps) : null};
}
function collection(site) {
  if (!Object.hasOwn(site,'remote')) return {tone:'pending',name:'Collection service',detail:'Path visible to administrators'};
  if (!site.remote) {
    const collector = activeOrganization()?.collector;
    return {tone:'online',name:'Polling worker',detail:collector ? 'Collector · '+collector : 'Organization worker'};
  }
  const list = siteConnectors(site);
  const total = list ? list.filter(c=>c.state!=='expired').length : null;
  return {tone:site.connected ? (list && list.some(c=>c.state==='offline') ? 'partial' : 'online') : 'error',
    name:'Site connectors',detail:site.connected+(total !== null ? ' of '+total : '')+' connected'};
}
// The navigation marker covers every site, whatever the site filter shows.
function healthIndicator() {
  const reports = locations.map(siteHealth);
  const failing = failures > 0 || isOffline();
  const tone = reports.some(r=>r.tone==='error') ? 'error' : failing || reports.some(r=>r.tone==='partial') ? 'partial' : '';
  const marker = $('health-state');
  marker.hidden = !tone;
  marker.className = 'nav-health ' + tone;
  marker.title = tone ? healthLabels[tone] : '';
  marker.setAttribute('aria-label',marker.title);
}
function healthBadge(tone) {
  return `<span class="badge ${tone}">${healthLabels[tone]}</span>`;
}

function healthPage() {
  const sites = scopedSites();
  readConnectors(sites);
  const reports = sites.map(siteHealth);
  const failing = failures > 0 || isOffline();
  // Interrupted sites first, then failed polls, missing reports and partial data.
  const rank = i => i.tone==='error' ? (i.device ? 1 : 0) : i.tone==='stale' ? 2 : 3;
  // The hub certificate is one per install: report it once, from any site's status.
  const hub = sites.map(s=>connectorDetail.get(s.name)?.data?.hub).find(h=>h?.certificate);
  const hubIssues = [];
  if (hub?.certificate === 'expired')
    hubIssues.push({tone:'error',text:`The connector hub’s server certificate expired ${day(hub.certificate_expires)}. No site connector can connect until the hub has a renewed certificate and is restarted.`});
  else if (hub?.certificate === 'expiring') {
    const days = Math.max(0,Math.ceil((hub.certificate_expires*1000 - Date.now())/86400000));
    hubIssues.push({tone:'stale',text:`The connector hub’s server certificate expires in ${days} day${days===1?'':'s'} (${day(hub.certificate_expires)}). Install a renewed certificate and restart the hub before then.`});
  }
  const issues = [...hubIssues,...reports.flatMap(r=>r.issues)].sort((a,b)=>rank(a)-rank(b));
  if (failing) issues.unshift({tone:'stale',text:isOffline() ? 'This browser is offline. Health reflects the last update.' :
    'The console cannot refresh from the Stratum server. Health reflects data from '+new Date(lastSync).toLocaleTimeString()+'.'});
  const overall = reports.some(r=>r.tone==='error') ? 'error' :
    reports.some(r=>r.tone==='partial') || failing ? 'partial' : reports.some(r=>r.tone==='online') ? 'online' : 'pending';
  const summary = {online:'All monitored sites are reporting.',partial:'Monitoring continues with problems that need review.',
    error:'Monitoring is interrupted at one or more sites.',pending:'Add devices to start monitoring.'}[overall];
  const fleet = reports.flatMap(r=>r.local);
  const remote = sites.filter(s=>s.remote);
  const known = sites.some(s=>Object.hasOwn(s,'remote'));
  const details = remote.map(siteConnectors);
  let connectorMetric;
  if (!known) connectorMetric = ['—','','Visible to administrators'];
  else if (!remote.length) connectorMetric = ['—','','No remote sites'];
  else if (details.every(Boolean)) {
    const all = details.flat().filter(c=>c.state!=='expired');
    connectorMetric = [all.filter(c=>c.state==='connected').length,all.length,'Connectors online'];
  } else connectorMetric = [remote.filter(s=>s.connected).length,remote.length,'Remote sites connected'];
  const versions = versionPanel(remote);
  if (versions.paired) connectorMetric[3] = `${versions.current} of ${versions.paired} on the central version`;
  const tile = (label,value,total,tone='',hint='') => `<div class="health-metric ${tone}"><span>${label}</span>
    <strong>${typeof value==='number' ? formatCount(value) : value}${total!=='' && total!==undefined ? `<small> / ${formatCount(total)}</small>` : ''}</strong>${hint?`<small>${escapeText(hint)}</small>`:''}</div>`;
  const attention = issues.length ? issues.map(i=>{
    const target = i.device ? `<button data-device="${escapeText(i.device.id)}">${icon(isController(i.device)?'wifi':'switch')}<span>${escapeText(i.device.name)}</span></button>` :
      i.site ? `<button data-diagram="${escapeText(i.site.name)}">${icon('pin')}<span>${escapeText(i.site.name)}</span></button>` : `<b>${icon('sync')}<span>Console</span></b>`;
    return `<li class="${i.tone}"><span class="health-dot"></span>${target}<p>${escapeText(i.text)}</p>${i.device ? `<small>${escapeText(i.site.name)}</small>` : ''}</li>`;
  }).join('') : '';
  const rows = reports.map(r=>{
    const path = collection(r.site);
    return [`<button data-diagram="${escapeText(r.site.name)}">${icon('pin')}<span>${escapeText(r.site.name)}</span></button>`,
      healthBadge(r.tone),`<span class="badge ${path.tone}">${escapeText(path.name)}</span> <small>${escapeText(path.detail)}</small>`,
      formatCount(r.local.length),formatCount(r.reporting),formatCount(r.attention),
      r.latest ? `<time title="${date(r.latest)}">${ago(r.latest)} ago</time>` : '—'];
  });
  let connectors;
  if (!known) connectors = empty('shield','Connector status is restricted','Administrators can see how each site is polled.');
  else if (!remote.length) connectors = empty('check','No remote sites','Every site in this view is polled by the organization’s worker.');
  else if (!connectorAccess()) connectors = table(['Site','Connected'],remote.map(s=>[escapeText(s.name),
    `<span class="badge ${s.connected?'online':'error'}">${s.connected ? s.connected+' connected' : 'None connected'}</span>`]));
  else {
    const list = remote.flatMap(s=>{
      const entry = connectorDetail.get(s.name);
      if (entry?.error) return [[escapeText(s.name),'—',`<span class="badge error">Unavailable</span>`,escapeText(entry.error),'']];
      if (!entry?.data) return [[escapeText(s.name),'—',`<span class="badge pending">Loading</span>`,'—','']];
      if (!entry.data.connectors.length) return [[escapeText(s.name),'—','<span class="badge error">None paired</span>','—',manage(s)]];
      return entry.data.connectors.map(c=>{
        const [tone,label] = connectorLabels[c.state] || ['unknown',c.state];
        const seen = c.last_seen ? `<time title="${date(c.last_seen)}">${ago(c.last_seen)} ago</time>` : c.expires ? 'Code expires '+date(c.expires) : '—';
        const role = c.role && entry.data.connectors.length > 1 ? ` <small>${{active:'Active',standby:'Standby',sharing:'Sharing'}[c.role]||''}</small>` : '';
        return [escapeText(s.name),`<span class="mono">${escapeText(c.name)}</span>`,`<span class="badge ${tone}">${label}</span>${role}`,seen,manage(s)];
      });
    });
    connectors = table(['Site','Connector','State','Last seen',''],list);
  }
  const html = `<div class="panel health-summary ${overall}">
      <div class="health-state"><span class="health-pulse" aria-hidden="true"></span>
        <div><small>Overall health${$('site').value ? ' · '+escapeText($('site').value) : ''}</small><strong>${healthLabels[overall]}</strong><p>${summary}</p></div></div>
      <div class="health-metrics">
        ${tile('Sites healthy',reports.filter(r=>r.tone==='online').length,reports.filter(r=>r.local.length || r.tone!=='pending').length)}
        ${tile('Devices reporting',fleet.filter(d=>['online','partial'].includes(status(d))).length,fleet.length)}
        ${tile(connectorMetric[2],connectorMetric[0],connectorMetric[1],versions.paired && versions.current<versions.paired ? 'stale' : '',connectorMetric[3] || '')}
        ${tile('Console refresh',failing ? isOffline() ? 'Offline' : 'Failing' : 'Live','',failing ? 'stale' : 'online',
          lastSync ? 'Updated '+new Date(lastSync).toLocaleTimeString() : '')}
      </div></div>
    <div class="health-grid">
      <section class="panel"><div class="panel-title"><h2>Needs attention</h2><span class="count">${formatCount(issues.length)}</span></div>
        ${issues.length ? `<ul class="health-issues">${attention}</ul>` : empty('check','Nothing needs attention','Every device in this view reported on schedule.')}</section>
      <section class="panel"><div class="panel-title"><h2>Site connectors</h2></div><div class="health-connectors">${connectors}</div></section>
    </div>
    ${versions.html}
    <section class="panel"><div class="panel-title"><h2>Sites</h2><span class="count">${formatCount(reports.length)}</span></div>
      ${reports.length ? table(['Site','Health','Collection','Devices','Reporting','Needs attention','Latest report'],rows)
        : empty('pin','No sites yet','Add a site to organize devices by location.')}</section>`;
  draw('health-view',html);
}
// Versions at a glance: what central offers and what every connector runs, with
// patch actions for platform administrators. Data comes from the same per-site
// connector status the dialog uses, so nothing extra is fetched.
function versionPanel(remote) {
  const out = {html:'',paired:0,current:0};
  if (!connectorAccess() || !remote.length) return out;
  const entries = remote.map(s=>[s,connectorDetail.get(s.name)?.data]).filter(([,d])=>d);
  const release = entries.map(([,d])=>d.release).find(Boolean);
  if (!release) return out;
  const rows = [];
  for (const [s,d] of entries) {
    const paired = d.connectors.filter(c=>c.fingerprint);
    const fixable = paired.filter(c=>patchable[c.update]).length;
    paired.forEach((c,i)=>{
      out.paired++;
      if (c.update==='current') out.current++;
      const [tone,label] = updateLabels[c.update] || ['unknown',c.update || 'Unknown'];
      const site = i ? '' : `<button data-diagram="${escapeText(s.name)}">${icon('pin')}<span>${escapeText(s.name)}</span></button>
        ${platformAdmin && fixable > 1 ? `<button class="link" data-patch-site="${escapeText(s.name)}">Patch site</button>` : ''}
        <small>${d.updates==='manual' ? 'Manual updates' : 'Automatic updates'}</small>`;
      const action = platformAdmin && patchable[c.update]
        ? `<button class="link" data-patch="${escapeText(c.id)}" data-site="${escapeText(s.name)}">${patchable[c.update]}</button>` : '';
      rows.push([site,
        `<span class="mono">${escapeText(c.name)}</span>`+(c.state!=='connected' ? ' <small>offline</small>' : ''),
        c.version ? `<span class="mono">${escapeText(c.version)}</span>` : '—',
        escapeText(runtimes[c.runtime] || '—'),
        `<span class="badge ${tone}">${label}</span>${c.update_note ? `<small class="observation-why">${escapeText(c.update_note)}</small>` : ''}`,
        action]);
    });
  }
  const behind = out.paired - out.current;
  const head = !release.enabled ? 'Automatic updates are turned off on the hub.' :
    `Central offers connector version <span class="mono">${escapeText(release.label)}</span>.`;
  out.html = `<div class="panel versions" role="region" aria-label="Connector versions"><div class="panel-title"><h2>Connector versions</h2>
      <span class="badge ${behind ? 'partial' : 'online'}">${behind ? formatCount(behind)+' behind' : 'All on central version'}</span></div>
      <p class="view-note">${icon('shield')}<span>${head} Connectors update themselves one at a time per site. <b>Patch now</b> asks a connector to install it at its next check-in, even when the site is set to manual. <b>Retry update</b> tries a release that rolled back once more. Connectors marked <b>Needs reinstall</b> or <b>Version unknown</b> need a new image or installer.</span></p>
      <div id="patch-error" class="alert" role="alert" hidden></div>
      ${rows.length ? table(['Site','Connector','Version','Runs on','Update',''],rows) : empty('check','No paired connectors','Pair a connector to see its version.')}
    </div>`;
  return out;
}
async function patchConnectors(path,body,site,question) {
  if (!confirm(question)) return;
  try {
    await api(path,body);
    // Read the site again right away, so the new state shows without waiting.
    const entry = connectorDetail.get(site);
    if (entry) entry.at = 0;
    readConnectors(locations.filter(s=>s.name===site));
  } catch (err) { message('patch-error',err.message) }
}

function manage(site) {
  return platformAdmin ? `<button class="link" data-connectors="${escapeText(site.name)}">Manage</button>` : '';
}

// Site topology in the style of a controller map: a top-down tree of device
// tiles joined by link lines. Physical links are drawn only from neighbor
// reports (latest.neighbors: [{port, remote_name, remote_address, remote_port}]).
// Without them every device hangs from the collection path and no cabling is implied.
const TOPO = {w:232,h:70,rowGap:104,looseGap:54,ap:{w:148,h:34,gap:10},flows:240};
const topoView = {site:null,x:0,y:0,k:1,user:false,aps:true,found:false,ports:false};
let topoBounds = null, topoDrag = null, topoMoved = false;
const topoPointers = new Map();

const glyphs = {
  switch:`<svg viewBox="0 0 44 28" aria-hidden="true"><rect x="1.5" y="6" width="41" height="16" rx="2.5" class="g-body"/>
    <path d="M7 11h3v3H7zm5 0h3v3h-3zm5 0h3v3h-3zm5 0h3v3h-3zm5 0h3v3h-3zM7 16h3v2H7zm5 0h3v2h-3zm5 0h3v2h-3zm5 0h3v2h-3zm5 0h3v2h-3z" class="g-port"/>
    <rect x="33" y="11" width="5" height="7" rx="1" class="g-port"/></svg>`,
  controller:`<svg viewBox="0 0 44 28" aria-hidden="true"><rect x="1.5" y="9" width="41" height="14" rx="2.5" class="g-body"/>
    <path d="M15 7.5a10 10 0 0 1 14 0M18 4.8a6 6 0 0 1 8 0" class="g-wave"/><circle cx="22" cy="10.6" r="1.4" class="g-led"/>
    <path d="M7 14h3v3H7zm5 0h3v3h-3zm19 0h6v4h-6z" class="g-port"/></svg>`,
  ap:`<svg viewBox="0 0 24 24" aria-hidden="true"><circle cx="12" cy="12" r="10" class="g-body"/><circle cx="12" cy="12" r="4.5" class="g-ring"/><circle cx="12" cy="12" r="1.6" class="g-led"/></svg>`
};
function topoKey(value) {
  return String(value || '').trim().toLowerCase().replace(/\.[a-z][\w-]*(\.[a-z][\w-]*)*$/,'');
}
function shortPort(name) {
  return String(name || '').replace(/^ethernet/i,'Eth').replace(/^gigabitethernet/i,'Gi').replace(/^tengigabitethernet/i,'Te')
    .replace(/^twentyfivegige/i,'Twe').replace(/^fortygigabitethernet/i,'Fo').replace(/^hundredgige/i,'Hu').replace(/^port-channel/i,'Po');
}
// Pair neighbor reports with enrolled devices at this site. Unknown neighbors are left out.
function neighborLookup(local) {
  const lookup = new Map();
  for (const d of local) for (const name of [d.name,d.latest?.hostname]) if (name) {
    const k=topoKey(name);
    lookup.set(k,lookup.has(k) && lookup.get(k)!==d ? null : d);
  }
  const byAddress=new Map(local.map(d=>[d.address,d]));
  return n=>byAddress.get(n?.remote_address) || lookup.get(topoKey(n?.remote_name));
}
function siteLinks(local) {
  const findPeer=neighborLookup(local);
  const pairs = new Map();
  for (const d of local) {
    if (status(d)==='stale' || !Array.isArray(d.latest?.neighbors)) continue;
    for (const n of d.latest.neighbors) {
      const peer = findPeer(n);
      if (!peer || peer===d || typeof n.port!=='string') continue;
      const [a,b] = d.id < peer.id ? [d,peer] : [peer,d];
      const key = a.id+'\n'+b.id;
      const link = pairs.get(key) || pairs.set(key,{a,b,ports:new Map()}).get(key);
      const ends = d===a ? [n.port,n.remote_port] : [n.remote_port,n.port];
      const k = ends.map(p=>shortPort(p).toLowerCase()).join('\n');
      const member = link.ports.get(k) || link.ports.set(k,{ends,from:new Set()}).get(k);
      member.from.add(d.id);
    }
  }
  return [...pairs.values()].map(link=>{
    const find = (d,name) => (Array.isArray(d.latest?.ports) && status(d)!=='stale' ? d.latest.ports : []).find(p=>shortPort(p.port).toLowerCase()===shortPort(name).toLowerCase());
    const members = [...link.ports.values()].map(({ends:[pa,pb],from})=>({pa,pb,from,ra:find(link.a,pa),rb:find(link.b,pb)}));
    // A cable both ends report is confirmed. A one-sided report stays visibly unconfirmed.
    const confirmed = members.every(m=>m.from.size>1);
    const reporter = confirmed ? null : [link.a,link.b].find(d=>members.some(m=>m.from.has(d.id)));
    const known = members.flatMap(m=>[m.ra,m.rb]).filter(Boolean);
    const state = !known.length ? 'unknown' : members.some(m=>[m.ra,m.rb].some(p=>p && connected(p))) ?
      (members.every(m=>[m.ra,m.rb].every(p=>!p || connected(p))) ? 'up' : 'degraded') : 'down';
    const speed = known.map(p=>p.speed).find(Boolean) || null;
    return {...link,members,state,speed,confirmed,reporter,traffic:linkTraffic(members)};
  });
}
// Traffic on a link from interface counters at either end. Either side may be the only one reporting.
const bits = s => { const m = /^(\d+(?:\.\d+)?)\s*([KMGT])?/i.exec(String(s ?? '')); return m ? m[1]*1000**' KMGT'.indexOf((m[2]||' ').toUpperCase()) : 0 };
const num = (...v) => v.find(Number.isFinite);
function linkTraffic(members) {
  let ab = null, ba = null, cap = 0;
  for (const {ra,rb} of members) {
    const there = num(ra?.tx_bps,rb?.rx_bps), back = num(ra?.rx_bps,rb?.tx_bps);
    if (there !== undefined) ab = (ab || 0) + there;
    if (back !== undefined) ba = (ba || 0) + back;
    cap += bits(ra?.speed || rb?.speed) * (/^\d+(\.\d+)?$/.test(String(ra?.speed || rb?.speed || '')) ? 1e6 : 1);
  }
  // Level 0 is measured idle, 1 is unmeasured (a calm flow), 2-4 rise with utilization or absolute rate.
  const level = n => n === null ? 1 : n <= 0 ? 0 : cap ? (n/cap < .01 ? 2 : n/cap < .3 ? 3 : 4) : (n < 1e8 ? 2 : n < 1e9 ? 3 : 4);
  return {ab,ba,cap,there:level(ab),back:level(ba)};
}
function bitRate(n) {
  const i = n>=1e12?4:n>=1e9?3:n>=1e6?2:n>=1e3?1:0;
  return Number((n/1000**i).toPrecision(3))+' '+['b/s','Kb/s','Mb/s','Gb/s','Tb/s'][i];
}
const swap = t => ({...t,ab:t.ba,ba:t.ab});
const trafficText = t => t.ab === null && t.ba === null ? '' : ` · ${bitRate(t.ab || 0)} → · ${bitRate(t.ba || 0)} ←`;
// Packets flow along links that carry traffic. Speed and density follow the level, so the diagram
// shows at a glance where the load is. Large sites keep static lines (see topoScene).
function flows(l,d,startIsA) {
  if (!['up','degraded'].includes(l.state)) return [];
  const ends = escapeText(l.a.id+' '+l.b.id);
  const [fwd,rev] = startIsA ? [l.traffic.there,l.traffic.back] : [l.traffic.back,l.traffic.there];
  return [[fwd,''],[rev,' rev']].filter(([n])=>n).map(([n,dir])=>`<path class="tflow f${n}${dir}${l.state==='degraded' ? ' degraded' : ''}" data-ends="${ends}" d="${d}"/>`);
}
function topoAps(d) {
  return topoView.aps && isController(d) && status(d)!=='stale' && Array.isArray(d.latest.access_points) ? d.latest.access_points : [];
}
function apBlock(d) {
  const count = Math.min(topoAps(d).length,9);
  if (!count) return {w:0,h:0,cols:0};
  const cols = Math.min(2,count), rows = Math.ceil(count/cols), {w,h,gap} = TOPO.ap;
  return {w:cols*w+(cols-1)*gap,h:28+rows*h+(rows-1)*gap,cols};
}
function topoLayout(local,links,start) {
  const adj = new Map(local.map(d=>[d.id,new Set()]));
  for (const l of links) { adj.get(l.a.id).add(l.b.id); adj.get(l.b.id).add(l.a.id) }
  const byId = new Map(local.map(d=>[d.id,d]));
  const sorted = [...local].sort((a,b)=>a.name.localeCompare(b.name));
  const depth = new Map(), seen = new Set();
  // Each connected group is rooted at its best-connected switches, like a core or spine pair.
  for (const start of sorted) {
    if (seen.has(start.id) || !adj.get(start.id).size) continue;
    const group = [], queue = [start.id];
    seen.add(start.id);
    while (queue.length) {
      const id = queue.shift();
      group.push(id);
      for (const next of adj.get(id)) if (!seen.has(next)) { seen.add(next); queue.push(next) }
    }
    const pool = group.filter(id=>!isController(byId.get(id)));
    const candidates = pool.length ? pool : group;
    const top = Math.max(...candidates.map(id=>adj.get(id).size));
    // A linked UniFi console is also the site's gateway (UDM, UCG, UX), so it heads its tree.
    const gateway = group.find(id=>byId.get(id).platform==='unifi');
    const bfs = gateway ? [gateway] : candidates.filter(id=>adj.get(id).size===top);
    bfs.forEach(id=>depth.set(id,0));
    while (bfs.length) {
      const id = bfs.shift();
      for (const next of adj.get(id)) if (!depth.has(next)) { depth.set(next,depth.get(id)+1); bfs.push(next) }
    }
  }
  const layers = [];
  for (const d of sorted) if (depth.has(d.id)) (layers[depth.get(d.id)] ||= []).push(d);
  // Order each layer under its parents to keep lines short.
  for (let i=1;i<layers.length;i++) {
    const index = new Map(layers[i-1].map((d,n)=>[d.id,n]));
    const centre = d => {
      const above = [...adj.get(d.id)].filter(id=>index.has(id)).map(id=>index.get(id));
      return above.length ? above.reduce((a,b)=>a+b,0)/above.length : Infinity;
    };
    layers[i].sort((a,b)=>centre(a)-centre(b) || a.name.localeCompare(b.name));
  }
  const loose = sorted.filter(d=>!depth.has(d.id));
  const rows = layers.map(r=>({nodes:r,linked:true}));
  const per = links.length ? 5 : 6;
  for (let i=0;i<loose.length;i+=per) rows.push({nodes:loose.slice(i,i+per),linked:false});
  const {w,h,rowGap,looseGap} = TOPO;
  const place = new Map();
  let y = start;
  rows.forEach((row,r)=>{
    if (r && !row.linked && rows[r-1].linked) { row.label = y + 2; y += 30 }
    const slots = row.nodes.map(d=>Math.max(w,apBlock(d).w));
    const spacing = row.linked ? 64 : 34;
    const total = slots.reduce((a,b)=>a+b,0) + (slots.length-1)*spacing;
    let x = -total/2;
    row.y = y;
    row.nodes.forEach((d,n)=>{
      const cx = x + slots[n]/2;
      place.set(d.id,{d,x:cx-w/2,y,cx,row:r});
      x += slots[n] + spacing;
    });
    const extra = Math.max(0,...row.nodes.map(d=>apBlock(d).h));
    y += h + extra + (row.linked && rows[r+1]?.linked ? rowGap : looseGap);
  });
  return {rows,place,adj,bottom:y};
}
// Smooth S-curve between tiles on different rows, so each cable can be followed on its own.
function curve(x1,y1,x2,y2) {
  if (Math.abs(x1-x2) < 1) return `M${x1} ${y1}V${y2}`;
  const bend = Math.max(28,(y2-y1)*.55);
  return `M${x1} ${y1}C${x1} ${y1+bend} ${x2} ${y2-bend} ${x2} ${y2}`;
}
// Orthogonal line with rounded corners: down, across, down.
function elbow(x1,y1,x2,y2,ym) {
  if (Math.abs(x1-x2) < 1) return `M${x1} ${y1}V${y2}`;
  const r = Math.min(9,Math.abs(x2-x1)/2,Math.abs(ym-y1),Math.abs(y2-ym));
  const s = x2 > x1 ? 1 : -1;
  return `M${x1} ${y1}V${ym-r}Q${x1} ${ym} ${x1+s*r} ${ym}H${x2-s*r}Q${x2} ${ym} ${x2} ${ym+r}V${y2}`;
}
function topoNode(d,p) {
  const state = status(d);
  const ctl = isController(d);
  const ports = state!=='stale' && Array.isArray(d.latest.ports) ? d.latest.ports : null;
  const load = ctl ? (state==='stale' ? 'No recent report' : `${formatCount(d.latest.joined_aps)} ${d.latest.joined_aps===1 ? 'AP' : 'APs'} · ${formatCount(d.latest.clients)} ${d.latest.clients===1 ? 'client' : 'clients'}`) :
    ports ? `${formatCount(ports.filter(connected).length)}/${formatCount(ports.length)} up` : 'Ports unavailable';
  const facts = [d.latest.model || platforms[d.platform],d.address].filter(Boolean).join(' · ');
  return `<button class="tnode ${state}" data-device="${escapeText(d.id)}" data-node="${escapeText(d.id)}"
      style="left:${p.x}px;top:${p.y}px" aria-label="${escapeText(d.name+', '+labels[state])}">
    <span class="tnode-glyph">${glyphs[ctl?'controller':'switch']}</span>
    <span class="tnode-text"><b>${escapeText(d.name)}</b><small>${escapeText(facts)}</small>
      <small class="tnode-load"><i class="tdot"></i>${load}${!ctl && state!=='stale' && d.latest.learned_count!=null?' · '+formatCount(d.latest.learned_count)+' MACs':''}</small></span></button>`;
}
const oneSided = l => l.confirmed ? '' : ` · Reported by ${l.reporter?.name || 'one side'} only. Unconfirmed.`;
function topoScene(chosen,r) {
  const local = r.local;
  const links = siteLinks(local);
  const list = siteConnectors(chosen);
  const shown = list ? list.filter(c=>c.state!=='expired') : [];
  // The collection tile grows by one line per connector, and the site starts below it.
  const collectorBottom = 96 + (shown.length ? 50 + shown.length*20 : 58);
  const {rows,place,bottom} = topoLayout(local,links,collectorBottom + 58);
  const path = collection(chosen);
  const {w,h} = TOPO;
  const html = [], wires = [], text = [], packets = [];
  // Stratum and the collection path sit above the site, like an internet uplink.
  html.push(`<div class="tnode hub" style="left:${-90}px;top:0px"><img src="./stratum.png" alt=""><b>STRATUM</b><small>Monitoring only</small></div>`);
  const chips = shown.length ? `<span class="tchips">${shown.map(c=>{
    const [tone,label] = connectorLabels[c.state] || ['unknown',c.state];
    return `<span class="tchip ${tone}" title="${label}"><i class="tdot"></i>${escapeText(c.name)}</span>`;
  }).join('')}</span>` : '';
  html.push(`<div class="tnode collector ${path.tone}" style="left:${-130}px;top:96px;height:${collectorBottom-96}px">
    <span class="tnode-icon">${icon(chosen.remote ? 'shield' : 'sync')}</span><span class="tnode-text"><b>${escapeText(path.name)}</b>
    <small>${escapeText(path.detail)}</small></span>${chips}</div>`);
  wires.push(`<path class="tlink poll" d="M0 62V96"/>`);
  const firstLinked = rows.find(row=>row.linked);
  if (firstLinked) {
    const ym = firstLinked.y - 24;
    for (const d of firstLinked.nodes) wires.push(`<path class="tlink poll" data-ends="${escapeText(d.id)}" d="${elbow(0,collectorBottom,place.get(d.id).cx,firstLinked.y,ym)}"/>`);
  }
  const looseRows = rows.filter(row=>!row.linked);
  if (looseRows.length) {
    // Unlinked devices hang from rails fed by the collection path. Several rows share a trunk on the left.
    const rails = looseRows.map(row=>row.y - 22);
    const simple = !firstLinked && looseRows.length === 1;
    const left = Math.min(...[...place.values()].map(p=>p.cx - Math.max(w,apBlock(p.d).w)/2)) - 26;
    wires.push(`<path class="tlink poll" d="${simple ? `M0 ${collectorBottom}V${rails[0]}` : `M0 ${collectorBottom}V${collectorBottom+16}H${left}V${rails.at(-1)}`}"/>`);
    looseRows.forEach((row,i)=>{
      const xs = row.nodes.map(d=>place.get(d.id).cx);
      const from = simple ? Math.min(0,xs[0]) : left, to = Math.max(xs.at(-1),simple ? 0 : left);
      wires.push(`<path class="tlink poll" d="M${from} ${rails[i]}H${to}"/>`);
      for (const d of row.nodes) wires.push(`<path class="tlink poll" data-ends="${escapeText(d.id)}" d="M${place.get(d.id).cx} ${rails[i]}V${row.y}"/>`);
    });
    if (looseRows[0].label) text.push(`<text class="trow-label" x="${left+10}" y="${looseRows[0].label}">No matched neighbor links</text>`);
  }
  // Physical links. Ends spread across each tile so parallel lines stay readable.
  const spread = new Map();
  const claim = (id,side,other) => {
    const key = id+side;
    (spread.get(key) || spread.set(key,[]).get(key)).push(other);
  };
  const vertical = links.filter(l=>place.get(l.a.id).row !== place.get(l.b.id).row);
  for (const l of vertical) {
    const [up,down] = place.get(l.a.id).row < place.get(l.b.id).row ? [l.a,l.b] : [l.b,l.a];
    l.up = up; l.down = down;
    claim(up.id,'b',down.id); claim(down.id,'t',up.id);
  }
  const offset = (id,side,other) => {
    const peers = spread.get(id+side) || [other];
    const ordered = [...peers].sort((a,b)=>place.get(a).cx - place.get(b).cx);
    const n = ordered.length, i = ordered.indexOf(other);
    return n < 2 ? 0 : (i - (n-1)/2) * Math.min(84,(w-50)/(n-1));
  };
  for (const l of vertical) {
    const pu = place.get(l.up.id), pd = place.get(l.down.id);
    const x1 = pu.cx + offset(l.up.id,'b',l.down.id), x2 = pd.cx + offset(l.down.id,'t',l.up.id);
    const y1 = pu.y + h + Math.max(0,apBlock(l.up).h), y2 = pd.y;
    const m = l.members[0];
    const upPort = l.up===l.a ? m.pa : m.pb, downPort = l.up===l.a ? m.pb : m.pa;
    const extra = l.members.length > 1 ? ` ×${l.members.length}` : '';
    const ends = escapeText(l.a.id+' '+l.b.id);
    const d = curve(x1,y1,x2,y2);
    wires.push(`<path class="tlink phys ${l.state}${l.confirmed ? '' : ' oneway'}" data-ends="${ends}" d="${d}"><title>${escapeText(
      `${l.up.name} ${upPort || '?'} ↔ ${l.down.name} ${downPort || '?'}${l.speed ? ' · '+l.speed : ''}${trafficText(l.up===l.a ? l.traffic : swap(l.traffic))}${oneSided(l)}`)}</title></path>`);
    packets.push(...flows(l,d,l.up===l.a));
    text.push(`<text class="tport near" data-ends="${ends}" x="${x2}" y="${y2-7}">${escapeText(shortPort(downPort)+extra)}</text>`);
    text.push(`<text class="tport far" data-ends="${ends}" x="${x1}" y="${y1+14}">${escapeText(shortPort(upPort))}</text>`);
  }
  // Links within a layer, such as a core pair, run between the tiles.
  for (const l of links.filter(l=>place.get(l.a.id).row === place.get(l.b.id).row)) {
    const [pl,pr] = place.get(l.a.id).x < place.get(l.b.id).x ? [place.get(l.a.id),place.get(l.b.id)] : [place.get(l.b.id),place.get(l.a.id)];
    const y = pl.y + h/2;
    const adjacent = ![...place.values()].some(p=>p.row===pl.row && p.x > pl.x && p.x < pr.x);
    const d = adjacent ? `M${pl.x+w} ${y}H${pr.x}` : `M${pl.cx} ${pl.y}V${pl.y-14}Q${pl.cx} ${pl.y-22} ${pl.cx+8} ${pl.y-22}H${pr.cx-8}Q${pr.cx} ${pr.y-22} ${pr.cx} ${pr.y-14}V${pr.y}`;
    const ends = escapeText(l.a.id+' '+l.b.id);
    const m = l.members[0];
    wires.push(`<path class="tlink phys ${l.state}${l.confirmed ? '' : ' oneway'}" data-ends="${ends}" d="${d}"><title>${escapeText(
      `${l.a.name} ${m.pa || '?'} ↔ ${l.b.name} ${m.pb || '?'}${trafficText(l.traffic)}${oneSided(l)}`)}</title></path>`);
    packets.push(...flows(l,d,pl.d===l.a));
    if (adjacent) text.push(`<text class="tport mid" data-ends="${ends}" x="${(pl.x+w+pr.x)/2}" y="${y-6}">${escapeText(
      (l.members.length > 1 ? l.members.length+' links' : shortPort(pl.d===l.a ? m.pa : m.pb)))}</text>`);
  }
  // Access points hang below their controller. Joined APs open their details.
  for (const p of place.values()) {
    html.push(topoNode(p.d,p));
    const aps = topoAps(p.d);
    if (!aps.length) continue;
    const block = apBlock(p.d), {w:aw,h:ah,gap} = TOPO.ap;
    const shown = aps.length > 9 ? aps.slice(0,8) : aps;
    const left = p.cx - block.w/2, top = p.y + h + 28;
    const centres = [];
    shown.forEach((ap,i)=>{
      const x = left + (i % block.cols)*(aw+gap), y = top + Math.floor(i/block.cols)*(ah+gap);
      centres.push(x + aw/2);
      const state = apState(ap);
      const label = escapeText(ap.name || ap.address || 'Unnamed AP');
      const tag = ap.id && ap.joined ? 'button' : 'span';
      const attrs = tag==='button' ? ` data-ap="${escapeText(ap.id)}" data-controller="${escapeText(p.d.id)}"` : ` title="${joinLabels[state]}"`;
      html.push(`<${tag} class="tap ${state}"${attrs} style="left:${x}px;top:${y}px">${glyphs.ap}<span>${label}</span></${tag}>`);
    });
    if (aps.length > 9) {
      const i = 8, x = left + (i % block.cols)*(aw+gap), y = top + Math.floor(i/block.cols)*(ah+gap);
      html.push(`<span class="tap more" style="left:${x}px;top:${y}px">+${formatCount(aps.length-8)} more</span>`);
    }
    const ends = escapeText(p.d.id);
    const cols = [...new Set(centres)];
    wires.push(`<path class="tlink air" data-ends="${ends}" d="M${p.cx} ${p.y+h}V${top-12}${cols.length>1 ? `M${Math.min(...cols)} ${top-12}H${Math.max(...cols)}` : ''}${cols.map(x=>`M${x} ${top-12}V${top}`).join('')}"/>`);
  }
  // Optional layer: switches the site advertises but Stratum does not manage. Dotted lines
  // run from each reporting port. Tiles open the review, never a device.
  let end = bottom;
  const found = topoView.found ? discovery.ghosts(chosen.name) : [];
  if (found.length) {
    const gy = bottom + 34, gap = 40, total = found.length*w + (found.length-1)*gap;
    text.push(`<text class="trow-label" x="${-total/2}" y="${gy-14}">Advertised by your switches · not managed</text>`);
    found.forEach((c,i)=>{
      const x = -total/2 + i*(w+gap), cx = x + w/2;
      for (const s of c.live) {
        const p = place.get(s.d.id);
        if (!p) continue;
        const y1 = p.y + h + Math.max(0,apBlock(p.d).h);
        wires.push(`<path class="tlink found" data-ends="${escapeText(s.d.id)}" d="${elbow(p.cx+(i%3-1)*18,y1,cx,gy,gy-20-(i%3)*6)}"><title>${escapeText(s.d.name+' '+s.port+' advertises '+c.name)}</title></path>`);
        text.push(`<text class="tport far" data-ends="${escapeText(s.d.id)}" x="${p.cx+(i%3-1)*18}" y="${y1+14}">${escapeText(shortPort(s.port))}</text>`);
      }
      html.push(`<button class="tnode found ${c.state}" data-review="${escapeText(c.key)}" data-site="${escapeText(c.site)}" style="left:${x}px;top:${gy}px"
        aria-label="${escapeText(c.name+', not managed. Review')}"><span class="tnode-glyph">${glyphs.switch}</span>
        <span class="tnode-text"><b>${escapeText(c.name)}</b><small>${escapeText([c.platform,c.addresses[0]].filter(Boolean).join(' · ') || 'No details advertised')}</small>
        <small class="tnode-load">${c.state==='ambiguous'?'Needs review':'Not managed'} · Review</small></span></button>`);
    });
    end = gy + h + 30;
  }
  const xs = [...place.values()].flatMap(p=>[p.x,p.x+Math.max(w,apBlock(p.d).w)]);
  if (found.length) xs.push(-(found.length*(w+40))/2,(found.length*(w+40))/2);
  const minX = Math.min(-140,...xs.map(x=>x-40)), maxX = Math.max(140,...xs.map(x=>x+40));
  topoBounds = {minX,maxX,minY:-20,maxY:end};
  // Every packet stream repaints each frame, so very large sites keep the static link colours.
  const moving = packets.length <= TOPO.flows ? packets.join('') : '';
  const svg = `<svg class="twires" width="1" height="1" aria-hidden="true">${wires.join('')}${moving}${text.join('')}</svg>`;
  return {html:svg+html.join(''),links,flowing:!!moving};
}
function topoApply(fit=false) {
  const stage = $('diagram-view').querySelector('.topo-stage');
  const world = stage?.querySelector('.topo-world');
  if (!world || !topoBounds) return;
  if (fit || !topoView.user) {
    const bw = topoBounds.maxX - topoBounds.minX, bh = topoBounds.maxY - topoBounds.minY;
    const k = Math.max(.3,Math.min(1,(stage.clientWidth-40)/bw,(stage.clientHeight-36)/bh));
    topoView.k = k;
    topoView.x = (stage.clientWidth - bw*k)/2 - topoBounds.minX*k;
    topoView.y = Math.max(18,(stage.clientHeight - bh*k)/2) - topoBounds.minY*k;
    if (fit) topoView.user = false;
  }
  world.style.transform = `translate(${topoView.x}px,${topoView.y}px) scale(${topoView.k})`;
  const zoom = $('diagram-view').querySelector('[data-zoom]');
  if (zoom) zoom.textContent = Math.round(topoView.k*100)+'%';
}
function topoZoom(factor,cx,cy) {
  const k = Math.min(2.5,Math.max(.25,topoView.k*factor));
  topoView.x = cx - (cx - topoView.x) * k/topoView.k;
  topoView.y = cy - (cy - topoView.y) * k/topoView.k;
  topoView.k = k;
  topoView.user = true;
  topoApply();
}
function diagramPage() {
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
    draw('diagram-view',`<p class="view-note">Choose a site to see its devices, links and collection path.</p>`+
      (cards ? `<div class="directory-grid">${cards}</div>` : `<div class="panel">${empty('pin','No sites yet','Add a site to organize devices by location.')}</div>`));
    return;
  }
  if (topoView.site !== chosen.name) Object.assign(topoView,{site:chosen.name,user:false});
  const r = siteHealth(chosen);
  const scene = r.local.length ? topoScene(chosen,r) : null;
  const foundCount = scene ? discovery.ghosts(chosen.name).length : 0;
  const apCount = r.local.filter(isController).reduce((n,d)=>n+(status(d)!=='stale' && Array.isArray(d.latest.access_points) ? d.latest.access_points.length : 0),0);
  const stats = [[r.local.filter(d=>!isController(d)).length,'switch','switches'],[r.local.filter(isController).length,'controller','controllers'],
    [apCount,'access point','access points'],[scene ? scene.links.length : 0,'link','links']].filter(([n],i)=>n || i===0)
    .map(([n,one,many])=>`<span><strong>${formatCount(n)}</strong> ${n===1 ? one : many}</span>`).join('');
  const linked = scene?.links.length;
  const note = linked ? (preview() ? 'Links are simulated neighbor reports. ' : 'Links come from LLDP or CDP neighbor reports. ') +
      'Dashed lines show where Stratum’s collection path enters the site.' :
    'No matched neighbor links. Dashed paths show polling relationships, not physical cabling.';
  const oneway = scene?.links.some(l=>!l.confirmed);
  const legend = `<span class="tleg phys">Link up</span>${scene?.flowing ? '<span class="tleg flow" title="Packets move faster and closer together on busier links">Traffic</span>' : ''}${oneway ? '<span class="tleg oneway">Reported by one side</span>' : ''}${topoView.found && foundCount ? '<span class="tleg found">Advertised, not managed</span>' : ''}<span class="tleg down">Link down</span><span class="tleg poll">Collection path</span><span class="tleg air">AP association</span>`;
  draw('diagram-view',`<div class="panel topology">
      <div class="panel-title"><h2>${escapeText(chosen.name)}</h2>${healthBadge(r.tone)}
        <small class="topology-meta">${escapeText(chosen.location || '')}</small><div class="topology-stats">${stats}</div></div>
      ${scene ? `<div class="topo-bar">
        <div class="topo-layers" role="toolbar" aria-label="Diagram layers">
          <button id="map-clients" aria-pressed="false" title="Find wired clients">${icon("ports")}Clients</button>
          ${apCount ? `<button data-topo="aps" aria-pressed="${topoView.aps}" title="Show access points">${icon('wifi')}APs</button>` : ''}
          ${scene.links.length ? `<button data-topo="ports" aria-pressed="${topoView.ports}" title="Show port names on every link. Hover a device to see its own.">${icon('switch')}Port labels</button>` : ''}
          ${foundCount ? `<button data-topo="found" aria-pressed="${topoView.found}" title="Show switches your devices advertise but Stratum does not manage">${icon('search')}Discovered <small>${foundCount}</small></button>` : ''}
        </div>
        <div class="topo-tools" role="toolbar" aria-label="Zoom">
          <button data-topo="out" aria-label="Zoom out" title="Zoom out">−</button><span data-zoom>100%</span>
          <button data-topo="in" aria-label="Zoom in" title="Zoom in">+</button>
          <button data-topo="fit" title="Fit to view">Fit</button>
        </div>
      </div>
      <div class="diagram-split"><div class="topo-stage${topoView.ports ? ' labels' : ''}" tabindex="0" aria-label="${escapeText(chosen.name+' network diagram. Drag to pan, scroll to zoom.')}">
        <div class="topo-world">${scene.html}</div>
      </div><section id="map-client-list" hidden></section></div>` : empty('switch','No devices at this site','Enroll a switch or controller at '+chosen.name+' to draw its diagram.')}
      <div class="topo-foot">${scene ? `<div class="topo-legend">${legend}</div>` : ''}
        <p class="view-note topology-note">${icon('shield')}<span>${note}</span></p></div>
    </div>`);
  monitor.diagram();
  topoApply();
}
// Replace a view only when it changed so refreshes keep scroll position and focus.
function draw(id,html) {
  const view = $(id);
  if (view.dataset.html === html) return;
  const canvas = view.querySelector('.topology-canvas');
  const scroll = canvas ? [canvas.scrollLeft,canvas.scrollTop] : null;
  const focus = document.activeElement && view.contains(document.activeElement) ?
    [...view.querySelectorAll('button')].indexOf(document.activeElement) : -1;
  view.innerHTML = html;
  view.dataset.html = html;
  const next = view.querySelector('.topology-canvas');
  if (next && scroll) [next.scrollLeft,next.scrollTop] = scroll;
  if (focus >= 0) view.querySelectorAll('button')[focus]?.focus();
}
let resizing = 0;
addEventListener('resize',() => {
  clearTimeout(resizing);
  resizing = setTimeout(() => { if (page==='diagram' && !$('shell').hidden) diagramPage() },150);
});
for (const id of ['health-view','diagram-view']) {
  $(id).addEventListener('click',e=>{
    const site = e.target.closest('[data-diagram]')?.dataset.diagram;
    if (site !== undefined) {
      $('site').value = site;
      $('count').textContent = scoped().length;
      navigate('diagram');
      return;
    }
    const patch = e.target.closest('[data-patch]');
    if (patch) return patchConnectors(`connectors/${encodeURIComponent(patch.dataset.patch)}/update`,{},patch.dataset.site,
      'Install the central connector version on this connector at its next check-in?');
    const all = e.target.closest('[data-patch-site]')?.dataset.patchSite;
    if (all) return patchConnectors('connectors/patch',{site:all},all,
      `Patch every connector at ${all} that is behind? They update one at a time, so the site stays monitored.`);
    const name = e.target.closest('[data-connectors]')?.dataset.connectors;
    const target = locations.find(s=>s.name===name);
    if (target) manageConnectors(target);
  });
}

// Pan by dragging, zoom with the wheel, pinch or toolbar. A drag never opens a device.
{
  const view = $('diagram-view');
  const point = e => {
    const box = view.querySelector('.topo-stage').getBoundingClientRect();
    return [e.clientX - box.left,e.clientY - box.top];
  };
  view.addEventListener('pointerdown',e=>{
    if (!e.target.closest('.topo-stage') || e.target.closest('.topo-tools,.topo-legend') || e.button > 0) return;
    topoPointers.set(e.pointerId,point(e));
    topoDrag = {x:topoView.x,y:topoView.y,k:topoView.k,start:point(e),spread:null};
    if (topoPointers.size === 2) {
      const [a,b] = [...topoPointers.values()];
      topoDrag.spread = Math.hypot(a[0]-b[0],a[1]-b[1]);
      topoDrag.mid = [(a[0]+b[0])/2,(a[1]+b[1])/2];
    }
    topoMoved = false;
  });
  view.addEventListener('pointermove',e=>{
    if (!topoDrag || !topoPointers.has(e.pointerId)) return;
    topoPointers.set(e.pointerId,point(e));
    const stage = view.querySelector('.topo-stage');
    if (topoPointers.size === 2 && topoDrag.spread) {
      const [a,b] = [...topoPointers.values()];
      Object.assign(topoView,{x:topoDrag.x,y:topoDrag.y,k:topoDrag.k});
      topoZoom(Math.hypot(a[0]-b[0],a[1]-b[1])/topoDrag.spread,...topoDrag.mid);
      topoMoved = true;
      return;
    }
    const [x,y] = point(e);
    const dx = x - topoDrag.start[0], dy = y - topoDrag.start[1];
    if (!topoMoved && Math.hypot(dx,dy) < 5) return;
    if (!topoMoved) stage.setPointerCapture(e.pointerId);
    topoMoved = true;
    stage.classList.add('panning');
    Object.assign(topoView,{x:topoDrag.x+dx,y:topoDrag.y+dy,user:true});
    topoApply();
  });
  const release = e => {
    topoPointers.delete(e.pointerId);
    if (!topoPointers.size) { topoDrag = null; view.querySelector('.topo-stage')?.classList.remove('panning') }
  };
  view.addEventListener('pointerup',release);
  view.addEventListener('pointercancel',release);
  view.addEventListener('click',e=>{
    if (topoMoved && e.target.closest('.topo-stage')) { e.stopPropagation(); e.preventDefault(); topoMoved = false; return }
    const tool = e.target.closest('[data-topo]')?.dataset.topo;
    if (!tool) return;
    const stage = view.querySelector('.topo-stage');
    if (tool === 'fit') topoApply(true);
    else if (tool === 'aps') { topoView.aps = !topoView.aps; diagramPage() }
    else if (tool === 'ports') { topoView.ports = !topoView.ports; diagramPage() }
    else if (tool === 'found') { topoView.found = !topoView.found; diagramPage(); topoApply(true) }
    else topoZoom(tool === 'in' ? 1.25 : 0.8,stage.clientWidth/2,stage.clientHeight/2);
  },true);
  view.addEventListener('wheel',e=>{
    if (!e.target.closest('.topo-stage')) return;
    e.preventDefault();
    topoZoom(Math.exp(-e.deltaY * (e.deltaMode ? 0.05 : 0.0015)),...point(e));
  },{passive:false});
  view.addEventListener('keydown',e=>{
    const stage = e.target.closest?.('.topo-stage');
    if (!stage || e.target !== stage) return;
    const step = 60, keys = {ArrowLeft:[step,0],ArrowRight:[-step,0],ArrowUp:[0,step],ArrowDown:[0,-step]};
    if (keys[e.key]) { topoView.x += keys[e.key][0]; topoView.y += keys[e.key][1]; topoView.user = true; topoApply() }
    else if (e.key==='+' || e.key==='=') topoZoom(1.25,stage.clientWidth/2,stage.clientHeight/2);
    else if (e.key==='-') topoZoom(0.8,stage.clientWidth/2,stage.clientHeight/2);
    else if (e.key==='0') topoApply(true);
    else return;
    e.preventDefault();
  });
  // Hovering a tile highlights its links and neighbors.
  view.addEventListener('pointerover',e=>{
    const id = e.target.closest('[data-node]')?.dataset.node;
    const stage = view.querySelector('.topo-stage');
    if (!stage || topoDrag) return;
    stage.querySelectorAll('.hot').forEach(el=>el.classList.remove('hot'));
    stage.classList.toggle('focusing',!!id);
    if (!id) return;
    for (const el of stage.querySelectorAll('[data-ends]')) {
      const ends = el.dataset.ends.split(' ');
      if (!ends.includes(id)) continue;
      el.classList.add('hot');
      for (const other of ends) stage.querySelector(`[data-node="${CSS.escape(other)}"]`)?.classList.add('hot');
    }
    stage.querySelector(`[data-node="${CSS.escape(id)}"]`)?.classList.add('hot');
  });
}
