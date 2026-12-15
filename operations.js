'use strict';

// Site network diagrams and collection health. Both views are drawn from the
// inventory the console already holds. Platform administrators also read
// connector sessions. Nothing here contacts a device or changes configuration.
const healthLabels = {online:'Healthy',partial:'Degraded',error:'Action needed',pending:'No devices'};
const connectorLabels = {connected:['online','Connected'],offline:['stale','Offline'],pending:['pending','Pending'],expired:['error','Expired']};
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
  for (const c of siteConnectors(site) || []) {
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
  const issues = reports.flatMap(r=>r.issues).sort((a,b)=>rank(a)-rank(b));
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
        return [escapeText(s.name),`<span class="mono">${escapeText(c.name)}</span>`,`<span class="badge ${tone}">${label}</span>`,seen,manage(s)];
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
        ${tile(connectorMetric[2],connectorMetric[0],connectorMetric[1])}
        ${tile('Console refresh',failing ? isOffline() ? 'Offline' : 'Failing' : 'Live','',failing ? 'stale' : 'online',
          lastSync ? 'Updated '+new Date(lastSync).toLocaleTimeString() : '')}
      </div></div>
    <div class="health-grid">
      <section class="panel"><div class="panel-title"><h2>Needs attention</h2><span class="count">${formatCount(issues.length)}</span></div>
        ${issues.length ? `<ul class="health-issues">${attention}</ul>` : empty('check','Nothing needs attention','Every device in this view reported on schedule.')}</section>
      <section class="panel"><div class="panel-title"><h2>Site connectors</h2></div><div class="health-connectors">${connectors}</div></section>
    </div>
    <section class="panel"><div class="panel-title"><h2>Sites</h2><span class="count">${formatCount(reports.length)}</span></div>
      ${reports.length ? table(['Site','Health','Collection','Devices','Reporting','Needs attention','Latest report'],rows)
        : empty('pin','No sites yet','Add a site to organize devices by location.')}</section>`;
  draw('health-view',html);
}
function manage(site) {
  return platformAdmin ? `<button class="link" data-connectors="${escapeText(site.name)}">Manage</button>` : '';
}

function node(d) {
  const state = status(d);
  const ports = state !== 'stale' && Array.isArray(d.latest.ports) ? d.latest.ports : null;
  const up = ports ? ports.filter(connected).length : null;
  const facts = [platforms[d.platform],d.latest.model].filter(Boolean).join(' · ');
  const load = isController(d) ? (state==='stale' ? '' : `${formatCount(d.latest.joined_aps)} APs · ${formatCount(d.latest.clients)} clients`) :
    ports ? `${formatCount(up)} / ${formatCount(ports.length)} ports up` : 'Ports unavailable';
  return `<button class="node device ${state}" data-device="${escapeText(d.id)}" aria-label="${escapeText(d.name+', '+labels[state])}">
    <span class="node-head">${icon(isController(d)?'wifi':'switch')}<b>${escapeText(d.name)}</b><span class="badge ${state}">${labels[state]}</span></span>
    <small>${escapeText(facts || 'Identity unavailable')}</small>
    <small class="mono">${escapeText(d.address)}</small>
    ${load ? `<small class="node-load">${load}</small>` : ''}</button>`;
}
function accessPoints(d) {
  if (status(d)==='stale' || !Array.isArray(d.latest.access_points)) return '';
  const points = d.latest.access_points;
  if (!points.length) return '';
  const chip = p => {
    const state = apState(p);
    const label = escapeText(p.name || p.address || 'Unnamed AP');
    return p.id && p.joined ? `<button class="node ap ${state}" data-ap="${escapeText(p.id)}" data-controller="${escapeText(d.id)}">${icon('wifi')}<span>${label}</span></button>`
      : `<span class="node ap ${state}" title="${joinLabels[state]}">${icon('wifi')}<span>${label}</span></span>`;
  };
  const shown = points.slice(0,12).map(chip).join('');
  const more = points.length > 12 ? `<span class="node ap more">+${formatCount(points.length-12)} more</span>` : '';
  return `<div class="ap-cloud" role="group" aria-label="${escapeText('Access points joined to '+d.name)}">${shown}${more}</div>`;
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
    draw('diagram-view',`<p class="view-note">Choose a site to see how Stratum reaches its devices.</p>`+
      (cards ? `<div class="directory-grid">${cards}</div>` : `<div class="panel">${empty('pin','No sites yet','Add a site to organize devices by location.')}</div>`));
    return;
  }
  const r = siteHealth(chosen);
  const path = collection(chosen);
  const switches = r.local.filter(d=>!isController(d));
  const controllers = r.local.filter(isController);
  const list = siteConnectors(chosen);
  const chips = list?.length ? `<span class="node-chips">${list.filter(c=>c.state!=='expired').map(c=>{
    const [tone,label] = connectorLabels[c.state] || ['unknown',c.state];
    return `<span class="badge ${tone}" title="${label}">${escapeText(c.name)}</span>`;
  }).join('')}</span>` : '';
  // Devices hang from rails in rows that fit the panel, so large sites wrap instead of scrolling sideways.
  const width = Math.max(0,$('diagram-view').clientWidth - 150);
  const columns = Math.max(1,Math.floor((width + 14) / 222));
  // A controller with several access points takes two columns so its AP group stays compact.
  const span = d => columns > 1 && isController(d) && accessPoints(d) && d.latest.access_points.length > 2 ? 2 : 1;
  const rows = [];
  let used = columns;
  for (const d of [...switches,...controllers]) {
    if (used + span(d) > columns) { rows.push([]); used = 0 }
    rows.at(-1).push(d);
    used += span(d);
  }
  const tree = `<div class="topo${columns===1 ? ' single' : ''}">
      <div class="node hub"><span class="node-head"><img src="./stratum.png" alt=""><b>Stratum</b></span><small>Monitoring only</small></div>
      <div class="topo-branch">
        <div class="node collector ${path.tone}"><span class="node-head">${icon(chosen.remote ? 'shield' : 'sync')}<b>${escapeText(path.name)}</b></span>
          <small>${escapeText(path.detail)}</small>${chips}</div>
        <div class="topo-branch topo-rows">${rows.map(row=>{
          // The rail runs from the spine to the centre of the last device in the row.
          const rail = row.slice(0,-1).reduce((sum,d)=>sum + (span(d)===2 ? 430 : 208) + 14,0) + 104;
          return `<ul class="topo-row"><li class="topo-rail" aria-hidden="true" style="width:${columns===1 ? 0 : rail}px"></li>${row.map(d=>
            `<li${span(d)===2 ? ' class="span2"' : ''}>${node(d)}${isController(d) ? accessPoints(d) : ''}</li>`).join('')}</ul>`;
        }).join('')}</div>
      </div></div>`;
  const legend = ['online','partial','stale','error','pending'].filter(s=>r.local.some(d=>status(d)===s))
    .map(s=>`<span class="badge ${s}">${labels[s]}</span>`).join('');
  draw('diagram-view',`<div class="panel topology">
      <div class="panel-title"><h2>${escapeText(chosen.name)}</h2>${healthBadge(r.tone)}
        <small class="topology-meta">${escapeText(chosen.location || '')}</small><div class="topology-legend">${legend}</div></div>
      ${r.local.length ? `<div class="topology-canvas">${tree}</div>` : empty('switch','No devices at this site','Enroll a switch or controller at '+chosen.name+' to draw its diagram.')}
      <p class="view-note topology-note">${icon('shield')}<span>Lines show how Stratum polls each device and which access points joined each controller.
        Cabling between switches is not collected yet, so it is not drawn.</span></p>
    </div>`);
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
    const name = e.target.closest('[data-connectors]')?.dataset.connectors;
    const target = locations.find(s=>s.name===name);
    if (target) manageConnectors(target);
  });
}

// In-app updates. The API only queues requests; the opt-in updater service does the work.
const updateStates = {queued:['pending','Queued'],running:['partial','Running'],'rolling back':['stale','Rolling back'],
  succeeded:['online','Updated'],'rolled back':['stale','Rolled back'],'rollback failed':['error','Rollback failed'],
  failed:['error','Not started'],interrupted:['error','Interrupted']};
let updateInfo = null, updateError = '', updateRead = 0, updateBusy = false;
function readUpdates(force=false) {
  const active = ['running','rolling back'].includes(updateInfo?.run?.state) || updateInfo?.pending;
  if (!force && Date.now() - updateRead < (active ? 3000 : refreshEvery - 1000)) return;
  updateRead = Date.now();
  api('system/update').then(data=>{
    if (!data) return;
    updateInfo = data;
    updateError = '';
  }).catch(err=>{
    // Retry soon rather than waiting for the next refresh cycle.
    updateRead = Date.now() - refreshEvery + 10000;
    updateError = active ? 'Stratum is restarting for the update. This page reconnects automatically.' : err.message;
  }).finally(()=>{ if (page==='updates') updatesPage() });
}
function shortCommit(sha) {
  return sha ? `<code class="mono">${escapeText(sha.slice(0,12))}</code>` : '—';
}
function updatesPage() {
  readUpdates();
  const u = updateInfo;
  const simulated = preview();
  if (!u) {
    draw('updates-view',`<div class="panel">${updateError ? empty('warning','Update status unavailable',updateError) : empty('sync','Loading update status','')}</div>`);
    return;
  }
  const run = u.run || null;
  const busy = updateBusy || u.pending || ['running','rolling back'].includes(run?.state);
  const can = u.enabled && !simulated && platformAdmin;
  const facts = [
    ['Running version',u.current ? `${shortCommit(u.current.commit)} <span>${escapeText(u.current.subject)}</span>` : '—'],
    ['Update source',escapeText(u.source || '—')],
    ['Last checked',u.checked ? date(u.checked) : 'Not yet'],
    ['Updater service',u.enabled ? '<span class="badge online">Running</span>' : '<span class="badge stale">Not running</span>']
  ].map(([k,v])=>`<div><dt>${k}</dt><dd>${v}</dd></div>`).join('');
  const available = u.available ? `<section class="panel"><div class="panel-title"><h2>Available update</h2>
      <span class="count">${formatCount(u.commits?.length || 0)} changes</span></div>
      ${table(['Change','Author','Date','Commit'],(u.commits || []).map(c=>[escapeText(c.subject),escapeText(c.author),
        c.stamp ? date(c.stamp) : '—',shortCommit(c.commit)]))}</section>`
    : `<section class="panel">${empty('check','Stratum is up to date',u.reason && u.reason!=='up to date' ? u.reason :
      'The running version matches the update branch.')}</section>`;
  const steps = run ? `<ol class="update-steps">${run.steps.map(s=>{
      const tone = s.state==='passed' ? 'online' : s.state==='failed' ? 'error' : 'partial';
      return `<li class="${tone}"><span class="health-dot"></span><b>${escapeText(s.name)}</b><small>${escapeText(s.detail || '')}</small></li>`;
    }).join('')}</ol>` : '';
  const [tone,label] = updateStates[run?.state] || ['pending','—'];
  const last = run ? `<section class="panel"><div class="panel-title"><h2>Last update</h2><span class="badge ${tone}">${label}</span>
      <small class="topology-meta">${escapeText(run.actor || '')} · ${run.started ? date(run.started) : ''}</small></div>
      <p class="update-route">${shortCommit(run.from)} → ${shortCommit(run.to)}</p>
      ${run.error ? `<p class="alert">${escapeText(run.error)}</p>` : ''}${steps}</section>` : '';
  const backups = `<section class="panel"><div class="panel-title"><h2>Backups</h2><span class="count">${formatCount((u.backups || []).length)}</span></div>
      ${(u.backups || []).length ? table(['Backup','Taken','Version','Size'],u.backups.map(b=>[`<span class="mono">${escapeText(b.name)}</span>`,
        b.stamp ? date(b.stamp) : '—',shortCommit(b.commit),(b.size/1048576).toFixed(1)+' MB']))
        : empty('shield','No backups yet','A backup of the database and key is taken before every update.')}</section>`;
  const note = simulated ? 'Simulated update status. Updates need the Stratum server and the updater service.' :
    !u.enabled ? 'The updater service is not running. Start it with docker compose --profile updater up -d. See docs/updates.md.' :
    'Updating stops monitoring for a few minutes. The database and key are backed up first, and the previous version is restored if the health checks fail.';
  draw('updates-view',`<p class="view-note">${icon('shield')}<span>${escapeText(note)}</span></p>
    <div class="panel update-summary"><dl>${facts}</dl><div class="actions">
      <button id="update-check" ${can && !busy ? '' : 'disabled'}>${icon('sync')}Check for updates</button>
      <button id="update-apply" class="primary" ${can && !busy && u.available ? '' : 'disabled'}>${icon('arrow')}${busy ? 'Update in progress' : 'Update now'}</button>
    </div></div>
    ${updateError ? `<p class="alert">${escapeText(updateError)}</p>` : ''}
    ${available}<div class="update-grid">${last}${backups}</div>`);
}
$('updates-view').addEventListener('click',async e=>{
  const button = e.target.closest('#update-check,#update-apply');
  if (!button || !updateInfo) return;
  const apply = button.id === 'update-apply';
  const target = updateInfo.available;
  if (apply && !confirm(`Install ${target.slice(0,12)}? Monitoring stops while Stratum backs up the database and key, rebuilds and runs health checks. If a check fails, the backup and the previous version are restored.`)) return;
  updateBusy = true;
  updatesPage();
  try {
    await api(apply ? 'system/update/apply' : 'system/update/check',apply ? {commit:target} : {});
    updateError = '';
  } catch(err) {
    updateError = err.message;
  } finally {
    updateBusy = false;
    readUpdates(true);
  }
});
// Follow a running update every few seconds. Reads are throttled in readUpdates().
setInterval(()=>{ if (page==='updates' && !$('shell').hidden && !document.hidden) updatesPage() },3000);
