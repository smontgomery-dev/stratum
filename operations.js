'use strict';

// Collection health, and what the network diagram (diagram.js) shares with it. Drawn from the
// inventory the console already holds. Platform administrators also read
// connector sessions. Nothing here contacts a device or changes configuration.
const healthLabels = {online:'Healthy',partial:'Degraded',error:'Action needed',pending:'No devices'};
const connectorLabels = {connected:['online','Connected'],offline:['stale','Offline'],pending:['pending','Pending'],expired:['error','Expired']};
const updateLabels = {current:['online','Up to date'],updating:['pending','Updating'],requested:['pending','Patch requested'],
  queued:['pending','Update queued'],available:['partial','Update available'],rolled_back:['error','Update rolled back'],
  incompatible:['error','Needs reinstall'],installer:['partial','Installer needed once'],blocked:['error','Cannot update'],unknown:['stale','Version unknown']};
// States an administrator can fix from Health by asking for a patch now.
const patchable = {available:'Patch now',queued:'Patch now',rolled_back:'Retry update'};
const runtimes = {docker:'Docker',windows:'Windows service',native:'Linux service'};
const connectorDetail = new Map();
let connectorRound = 0;

function ago(stamp) {
  const age = Math.max(0,Math.floor(now()-stamp));
  return age < 60 ? age+' s' : age < 3600 ? Math.floor(age/60)+' min' :
    age < 86400 ? Math.floor(age/3600)+' h' : Math.floor(age/86400)+' d';
}
// Connector sessions are an administrator view. The offline demo returns simulated sessions.
const connectorAccess = () => organizationAdmin || preview();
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
  const used = local.filter(inUse);
  const count = state => local.filter(d=>status(d)===state).length;
  const known = Object.hasOwn(site,'remote');
  const issues = [];
  const silent = used.length && count('stale') + count('error') === used.length;
  if (known && site.remote && !site.connected) {
    issues.push({tone:'error',site,text:'No Stratum Sensor is connected. Polling at this site is paused.'});
  } else if (silent) {
    issues.push({tone:'error',site,text:'No device at this site has reported recently. Check the '+
      (known && site.remote ? 'Stratum Sensors' : 'polling worker')+' and management network.'});
  }
  const outdated = {rolled_back:'its update was rolled back',incompatible:'it needs a reinstall to update',
    blocked:'it cannot write its update folder',unknown:'it predates automatic updates and needs one reinstall',
    installer:'the new installer has to be run on its computer once'};
  for (const c of siteConnectors(site) || []) {
    if (outdated[c.update])
      issues.push({tone:'stale',site,text:`Stratum Sensor ${c.name} is not on the central version: ${outdated[c.update]}.`});
    if (c.certificate === 'expired')
      issues.push({tone:'error',site,text:`Stratum Sensor ${c.name}’s client certificate expired ${day(c.certificate_expires)}. It cannot reconnect until you pair it again with a new setup code.`});
    else if (c.certificate === 'expiring') {
      const days = Math.max(0,Math.ceil((c.certificate_expires*1000 - Date.now())/86400000));
      issues.push({tone:'stale',site,text:c.rotation && c.rotation.state!=='manual'
        ? `Stratum Sensor ${c.name}’s client certificate expires in ${days} day${days===1?'':'s'} (${day(c.certificate_expires)}). It renews itself once it connects; check that the Stratum Sensor host is running.`
        : `Stratum Sensor ${c.name}’s client certificate expires in ${days} day${days===1?'':'s'} (${day(c.certificate_expires)}). Update or reinstall it so it rotates its certificate on its own.`});
    }
    if (c.key?.retired_used)
      issues.push({tone:'error',site,text:`A certificate Stratum Sensor ${c.name} had already replaced was presented on ${day(c.key.retired_used)} and refused. If its host was not restored from a backup, forget the Stratum Sensor and pair it again.`});
    if (c.copied)
      issues.push({tone:'error',site,text:`Another computer asked to join with a copy of the key of Stratum Sensor ${c.name} on ${day(c.copied)} and was refused. Open the site’s Stratum Sensors to see what to do.`});
    if (c.rotation?.state === 'problem')
      issues.push({tone:'stale',site,text:`Stratum Sensor ${c.name} could not rotate its certificate: ${c.rotation.problem || 'unknown problem'}. It keeps working with its current certificate.`});
    if (c.state === 'offline' && site.connected)
      issues.push({tone:'stale',site,text:`Stratum Sensor ${c.name} is offline. Last seen ${c.last_seen ? ago(c.last_seen)+' ago' : 'never'}.`});
  }
  const interrupted = issues.some(i=>i.tone==='error');
  for (const d of local) {
    const issue = deviceIssue(d);
    // A site-wide interruption already explains devices that stopped reporting.
    if (issue && !(interrupted && issue.tone==='stale')) issues.push({...issue,device:d,site});
  }
  const tone = !used.length && !issues.length ? 'pending' : issues.some(i=>i.tone==='error' && !i.device) ? 'error' :
    issues.length ? 'partial' : 'online';
  const stamps = used.map(d=>d.latest.stamp).filter(Boolean);
  return {site,local,used,tone,issues,known,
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
    name:'Stratum Sensors',detail:site.connected+(total !== null ? ' of '+total : '')+' connected'};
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

// Server settings that weaken the deployment (GET /system/posture), platform administrators only.
let posture = {at:0,findings:[]};
function readPosture() {
  if (!platformAdmin || Date.now() - posture.at < refreshEvery - 1000) return;
  posture.at = Date.now();
  api('system/posture').then(r=>{
    posture = {at:Date.now(),findings:Array.isArray(r?.findings) ? r.findings : []};
    if (page === 'health') render();
  }).catch(()=>{});
}
function healthPage() {
  const sites = scopedSites();
  readConnectors(sites);
  readPosture();
  const reports = sites.map(siteHealth);
  const failing = failures > 0 || isOffline();
  // Interrupted sites first, then failed polls, missing reports and partial data.
  const rank = i => i.tone==='error' ? (i.device ? 1 : 0) : i.tone==='stale' ? 2 : i.tone==='info' ? 4 : 3;
  // The hub certificate is one per install: report it once, from any site's status.
  const hub = sites.map(s=>connectorDetail.get(s.name)?.data?.hub).find(h=>h?.certificate);
  const hubIssues = [];
  if (hub?.certificate === 'expired')
    hubIssues.push({tone:'error',text:`The Stratum Sensor hub’s server certificate expired ${day(hub.certificate_expires)}. Stratum renews it on its own; if this stays, run ./stratumctl status on the server.`});
  else if (hub?.certificate === 'expiring') {
    const days = Math.max(0,Math.ceil((hub.certificate_expires*1000 - Date.now())/86400000));
    hubIssues.push({tone:'stale',text:`The Stratum Sensor hub’s server certificate expires in ${days} day${days===1?'':'s'} (${day(hub.certificate_expires)}). Stratum renews its built-in certificate on its own; a certificate you installed yourself must be replaced before then.`});
  }
  const server = platformAdmin ? posture.findings.map(f=>({tone:f.tone==='info' ? 'info' : 'stale',text:f.text,server:true})) : [];
  const issues = [...hubIssues,...reports.flatMap(r=>r.issues),...server].sort((a,b)=>rank(a)-rank(b));
  if (failing) issues.unshift({tone:'stale',text:isOffline() ? 'This browser is offline. Health reflects the last update.' :
    'The console cannot refresh from the Stratum server. Health reflects data from '+new Date(lastSync).toLocaleTimeString()+'.'});
  const overall = reports.some(r=>r.tone==='error') ? 'error' :
    reports.some(r=>r.tone==='partial') || failing ? 'partial' : reports.some(r=>r.tone==='online') ? 'online' : 'pending';
  const summary = {online:'All monitored sites are reporting.',partial:'Monitoring continues with problems that need review.',
    error:'Monitoring is interrupted at one or more sites.',pending:'Add devices to start monitoring.'}[overall];
  const fleet = reports.flatMap(r=>r.local).filter(inUse);
  const remote = sites.filter(s=>s.remote);
  const known = sites.some(s=>Object.hasOwn(s,'remote'));
  const details = remote.map(siteConnectors);
  let connectorMetric;
  if (!known) connectorMetric = ['—','','Visible to administrators'];
  else if (!remote.length) connectorMetric = ['—','','No remote sites'];
  else if (details.every(Boolean)) {
    const all = details.flat().filter(c=>c.state!=='expired');
    connectorMetric = [all.filter(c=>c.state==='connected').length,all.length,'Stratum Sensors online'];
  } else connectorMetric = [remote.filter(s=>s.connected).length,remote.length,'Remote sites connected'];
  const versions = versionPanel(remote);
  if (versions.paired) connectorMetric[3] = `${versions.current} of ${versions.paired} on the central version`;
  const tile = (label,value,total,tone='',hint='') => `<div class="health-metric ${tone}"><span>${label}</span>
    <strong>${typeof value==='number' ? formatCount(value) : value}${total!=='' && total!==undefined ? `<small> / ${formatCount(total)}</small>` : ''}</strong>${hint?`<small>${escapeText(hint)}</small>`:''}</div>`;
  const attention = issues.length ? issues.map(i=>{
    const target = i.device ? `<button data-device="${escapeText(i.device.id)}">${icon(isController(i.device)?'wifi':'switch')}<span>${escapeText(i.device.name)}</span></button>` :
      i.site ? `<button data-diagram="${escapeText(i.site.name)}">${icon('pin')}<span>${escapeText(i.site.name)}</span></button>` :
      i.server ? `<b>${icon('shield')}<span>Server</span></b>` : `<b>${icon('sync')}<span>Console</span></b>`;
    return `<li class="${i.tone}"><span class="health-dot"></span>${target}<p>${escapeText(i.text)}</p>${i.device ? `<small>${escapeText(i.site.name)}</small>` : ''}</li>`;
  }).join('') : '';
  const rows = reports.map(r=>{
    const path = collection(r.site);
    return [`<button data-diagram="${escapeText(r.site.name)}">${icon('pin')}<span>${escapeText(r.site.name)}</span></button>`,
      healthBadge(r.tone),`<span class="badge ${path.tone}">${escapeText(path.name)}</span> <small>${escapeText(path.detail)}</small>`,
      formatCount(r.used.length),formatCount(r.reporting),formatCount(r.attention),
      r.latest ? `<time title="${date(r.latest)}">${ago(r.latest)} ago</time>` : '—'];
  });
  let connectors;
  if (!known) connectors = empty('shield','Stratum Sensor status is restricted','Administrators can see how each site is polled.');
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
    connectors = table(['Site','Stratum Sensor','State','Last seen',''],list);
  }
  const html = `<div class="panel health-summary ${overall}">
      <div class="health-state"><span class="health-pulse" aria-hidden="true"></span>
        <div><small>Overall health${$('site').value ? ' · '+escapeText($('site').value) : ''}</small><strong>${healthLabels[overall]}</strong><p>${summary}</p></div></div>
      <div class="health-metrics">
        ${tile('Sites healthy',reports.filter(r=>r.tone==='online').length,reports.filter(r=>r.used.length || r.tone!=='pending').length)}
        ${tile('Devices reporting',fleet.filter(d=>['online','partial'].includes(status(d))).length,fleet.length)}
        ${tile(connectorMetric[2],connectorMetric[0],connectorMetric[1],versions.paired && versions.current<versions.paired ? 'stale' : '',connectorMetric[3] || '')}
        ${tile('Console refresh',failing ? isOffline() ? 'Offline' : 'Failing' : 'Live','',failing ? 'stale' : 'online',
          lastSync ? 'Updated '+new Date(lastSync).toLocaleTimeString() : '')}
      </div></div>
    <div class="health-grid">
      <section class="panel"><div class="panel-title"><h2>Needs attention</h2><span class="count">${formatCount(issues.length)}</span></div>
        ${issues.length ? `<ul class="health-issues">${attention}</ul>` : empty('check','Nothing needs attention','Every device in this view reported on schedule.')}</section>
      <section class="panel"><div class="panel-title"><h2>Stratum Sensors</h2></div><div class="health-connectors">${connectors}</div></section>
    </div>
    ${versions.html}
    <section class="panel"><div class="panel-title"><h2>Sites</h2><span class="count">${formatCount(reports.length)}</span></div>
      ${reports.length ? table(['Site','Health','Collection','Devices','Reporting','Needs attention','Latest report'],rows)
        : empty('pin','No sites yet','Add a site to organize devices by location.')}</section>`;
  draw('health-view',html);
}
// Versions at a glance: what central offers and what every connector runs, with
// patch actions for organization administrators. Data comes from the same per-site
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
        ${organizationAdmin && fixable > 1 ? `<button class="link" data-patch-site="${escapeText(s.name)}">Patch site</button>` : ''}
        <small>${{manual:'Manual updates',test:'Test group, updates first'}[d.updates] || 'Automatic updates'}</small>`;
      const action = organizationAdmin && patchable[c.update]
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
    `Central offers Stratum Sensor version <span class="mono">${escapeText(release.label)}</span>.`;
  out.html = `<div class="panel versions" role="region" aria-label="Stratum Sensor versions"><div class="panel-title"><h2>Stratum Sensor versions</h2>
      <span class="badge ${behind ? 'partial' : 'online'}">${behind ? formatCount(behind)+' behind' : 'All on central version'}</span></div>
      <p class="view-note">${icon('shield')}<span>${head} Stratum Sensors update themselves one at a time per site. <b>Patch now</b> asks a Stratum Sensor to install it at its next check-in, even when the site is set to manual. <b>Retry update</b> tries a release that rolled back once more. Stratum Sensors marked <b>Needs reinstall</b> or <b>Version unknown</b> need a new image or installer.</span></p>
      <div id="patch-error" class="alert" role="alert" hidden></div>
      ${rows.length ? table(['Site','Stratum Sensor','Version','Runs on','Update',''],rows) : empty('check','No paired Stratum Sensors','Pair a Stratum Sensor to see its version.')}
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
  return organizationAdmin ? `<button class="link" data-connectors="${escapeText(site.name)}">Manage</button>` : '';
}

// Replace a view only when it changed so refreshes keep focus.
function draw(id,html) {
  const view = $(id);
  if (view.dataset.html === html) return;
  const focus = document.activeElement && view.contains(document.activeElement) ?
    [...view.querySelectorAll('button')].indexOf(document.activeElement) : -1;
  view.innerHTML = html;
  view.dataset.html = html;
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
      'Install the central Stratum Sensor version on this Stratum Sensor at its next check-in?');
    const all = e.target.closest('[data-patch-site]')?.dataset.patchSite;
    if (all) return patchConnectors('connectors/patch',{site:all},all,
      `Patch every Stratum Sensor at ${all} that is behind? They update one at a time, so the site stays monitored.`);
    const name = e.target.closest('[data-connectors]')?.dataset.connectors;
    const target = locations.find(s=>s.name===name);
    if (target) manageConnectors(target);
  });
}
