const updaterCommand = folder => `cd ${folder || '/opt/stratum'} && sudo ./stratumctl updates on`;
// Settings for platform administrators: in-app updates and rollbacks, backups and the database.
// The API only reads status and queues requests. The opt-in updater service does the work.
const updateStates = {queued:['pending','Queued'],running:['partial','Running'],'rolling back':['stale','Rolling back'],
  succeeded:['online','Updated'],'rolled back':['stale','Rolled back'],'rollback failed':['error','Rollback failed'],
  failed:['error','Failed, nothing changed'],interrupted:['error','Interrupted']};
// A rollback run reuses the update states, but its own outcome reads differently:
// "rolled back" there means the earlier version failed and the current one came back.
const rollbackStates = {succeeded:['online','Rolled back'],'rolled back':['stale','Kept current version'],
  'rollback failed':['error','Undo failed'],running:['partial','Rolling back']};
const checkChoices = [[0,'Only when I check'],[6,'Every 6 hours'],[24,'Daily'],[168,'Weekly']];
const keepChoices = [1,3,5,10,20];
const settingsTabs = [['updates','Updates'],['backups','Backups'],['database','Database'],['logging','Logging'],['authentication','Authentication'],['local-ai','Local AI'],['cluster','Cluster'],['writes','Device writes'],['api','API access'],['ha','HA setup']];
let settingsTab = 'updates', updateInfo = null, allVersions = false, rollbackOpen = false, lastOpen = null, loadedCommit = '', reloading = false, updateError = '', updateRead = 0, updateBusy = false, settingsNote = '';

function readUpdates(force=false) {
  const active = ['queued','running','rolling back'].includes(updateInfo?.run?.state) || updateInfo?.pending || updateInfo?.checking;
  if (reloading || (!force && Date.now() - updateRead < (active ? 3000 : refreshEvery - 1000))) return;
  updateRead = Date.now();
  api('system/update').then(data=>{
    if (!data) return;
    updateInfo = data;
    updateError = '';
    // After an update or rollback the server runs other code: load its console.
    const commit = data.current?.commit || '';
    const running = ['queued','running','rolling back'].includes(data.run?.state) || data.pending;
    if (!loadedCommit) loadedCommit = commit;
    else if (commit && commit !== loadedCommit && !running && !preview()) {
      reloading = true;
      updateError = 'Stratum now runs the new version. Reloading the page…';
      setTimeout(()=>location.reload(),1500);
    }
  }).catch(err=>{
    // Retry soon rather than waiting for the next refresh cycle.
    updateRead = Date.now() - refreshEvery + 10000;
    updateError = active ? 'Stratum is restarting for the update. This page reconnects automatically.' : err.message;
  }).finally(()=>{ if (page==='settings') settingsPage() });
}
const shortCommit = sha => sha ? `<code class="mono">${escapeText(sha.slice(0,12))}</code>` : '—';
const facts = rows => `<dl class="settings-facts">${rows.map(([k,v])=>`<div><dt>${k}</dt><dd>${v}</dd></div>`).join('')}</dl>`;
const megabytes = size => (size/1048576).toFixed(1) + ' MB';

const whenAgo = stamp => {
  if (!stamp) return 'never';
  const minutes = Math.max(0, Math.round((Date.now()/1000 - stamp)/60));
  return minutes < 1 ? 'just now' : minutes < 60 ? `${minutes} min ago` : minutes < 1440 ? `${Math.round(minutes/60)} h ago` : date(stamp);
};
const stepList = steps => `<ol class="update-steps">${steps.map(s=>{
    const tone = s.state==='passed' ? 'online' : s.state==='failed' ? 'error' : 'partial';
    return `<li class="${tone}"><span class="health-dot"></span><b>${escapeText(s.name)}</b><small>${escapeText(s.detail || '')}</small></li>`;
  }).join('')}</ol>`;

const commandBox = (folder,command=updaterCommand(folder)) => `<div class="update-command"><code class="mono">${escapeText(command)}</code><button type="button" data-copy="${escapeText(command)}">${icon('copy')}<span>Copy</span></button></div>`;
const upgradeCommand = folder => `cd ${folder || '/opt/stratum'} && sudo ./stratumctl upgrade`;
// One card that says where updates stand and offers the one thing to do next.
function updateCard(u, can, busy) {
  const run = u.run || null;
  const back = run?.action==='rollback';
  const active = ['queued','running','rolling back'].includes(run?.state) || u.pending || updateBusy;
  const branch = u.branch || (u.source || '').split(' · ').pop() || '';
  let tone, glyph, title, text = '', body = '';
  if (active) {
    // A queued request still shows the previous run until the updater picks it up.
    const steps = ['running','rolling back'].includes(run?.state) ? run.steps || [] : [];
    const now = steps.find(s=>s.state==='running') || steps[steps.length-1];
    tone = 'partial'; glyph = 'sync';
    title = run?.state==='rolling back' ? 'Something failed. Going back to the version you ran' : back ? 'Rolling back' : 'Updating Stratum';
    text = now ? `Step ${steps.indexOf(now)+1}: ${now.name}. Monitoring pauses briefly while services restart. This page reconnects by itself.` : 'Starting…';
    body = steps.length ? stepList(steps) : '';
  } else if (!u.enabled && !preview()) {
    tone = 'stale'; glyph = 'warning'; title = 'Updates are run by an operator';
    text = 'Update from the server: the upgrade backs up, builds, health-checks and rolls back on failure. No service keeps control of Docker.';
    body = commandBox(u.folder,upgradeCommand(u.folder))+
      `<p class="muted">On a trusted network you can turn on the Update now button instead. Its updater keeps running with control of Docker, which is root on the server.</p>`+commandBox(u.folder);
  } else if (u.checking) {
    tone = 'partial'; glyph = 'sync'; title = 'Checking for updates…';
  } else if (u.reason && u.reason!=='up to date') {
    tone = 'error'; glyph = 'warning'; title = 'Could not check for updates'; text = u.reason;
    if (/stratumctl updates on/.test(u.reason)) body = commandBox(u.folder);
  } else if (u.available) {
    const list = u.commits || [];
    tone = 'online'; glyph = 'arrow'; title = 'An update is available';
    text = `${list.length ? `${formatCount(list.length)} change${list.length===1 ? '' : 's'}.` : 'A newer version is ready.'} Updating takes a few minutes. Stratum backs up your data first and goes back to this version by itself if anything fails.`;
    body = list.length ? `<details class="update-changes" open><summary>What's new</summary><ul>${list.slice(0,12).map(c=>
      `<li><span>${escapeText(c.subject)}</span><small>${c.stamp ? escapeText(whenAgo(c.stamp)) : ''}</small></li>`).join('')}
      ${list.length > 12 ? `<li><small>and ${formatCount(list.length-12)} more</small></li>` : ''}</ul></details>` : '';
  } else {
    tone = 'online'; glyph = 'check'; title = 'Stratum is up to date';
    text = branch ? `It runs the newest version of ${branch}.` : 'It runs the newest version.';
  }
  const meta = [
    u.current ? `Running ${shortCommit(u.current.commit)}${u.current.stamp ? ' from '+escapeText(date(u.current.stamp)) : ''}` : '',
    branch ? `Follows <b>${escapeText(branch)}</b>` : '',
    u.enabled || preview() ? `Checked ${escapeText(whenAgo(u.checked))}` : ''].filter(Boolean).join('<span aria-hidden="true">·</span>');
  const buttons = u.enabled || preview() ? `<div class="actions">
      ${active ? '' : `<button id="update-check" ${can && !busy && !u.checking ? '' : 'disabled'}>${icon('sync')}Check now</button>`}
      ${u.available || active ? `<button id="update-apply" class="primary" ${can && !busy && u.available ? '' : 'disabled'}>${icon('arrow')}${active ? 'Updating…' : 'Update now'}</button>` : ''}
    </div>` : '';
  return `<section class="panel update-card" data-state="${tone}">
      <div class="update-head"><span class="update-glyph ${tone}">${icon(glyph)}</span>
        <div><h2>${escapeText(title)}</h2>${text ? `<p>${escapeText(text)}</p>` : ''}</div>${buttons}</div>
      ${meta ? `<p class="update-meta">${meta}</p>` : ''}${body}</section>`;
}

// What a failed run did, in plain words, followed by the reason from the updater.
function runOutcome(run) {
  const back = run.action==='rollback';
  const lead = {
    failed: 'Stopped before anything changed. Stratum kept running the current version.',
    'rolled back': back ? 'The earlier version failed its checks, so Stratum went back to the version you ran.'
      : 'The new version failed its checks, so Stratum restored the backup and the version you ran.',
    'rollback failed': 'Stratum could not bring the previous version back by itself. On the server run: sudo ./stratumctl status in the install folder',
    interrupted: 'The updater restarted during this run. Check the services and backups.'}[run.state] || '';
  return [lead, run.error && run.error!==lead ? 'Reason: '+run.error : ''].filter(Boolean).join(' ');
}
// The outcome of the last update or rollback, with its steps folded away.
function lastRun(run) {
  if (!run || ['queued','running','rolling back'].includes(run.state)) return '';
  const back = run.action==='rollback';
  const [tone,label] = (back && rollbackStates[run.state]) || updateStates[run.state] || ['pending','—'];
  // A failed run opens by itself so its reason is visible.
  const open = lastOpen ?? Boolean(run.error);
  return `<details class="panel update-last" ${open ? 'open' : ''}><summary><span class="badge ${tone}">${label}</span>
      <span>${back ? 'Last rollback' : 'Last update'} ${run.finished || run.started ? escapeText(date(run.finished || run.started)) : ''}
        ${run.from ? `· ${shortCommit(run.from)} → ${shortCommit(run.to)}` : ''}</span><small>Show steps</small></summary>
      ${run.error ? `<p class="alert">${escapeText(runOutcome(run))}</p>` : ''}${stepList(run.steps || [])}</details>`;
}

function updatesTab(u, can, busy) {
  const versions = u.versions || [];
  const shown = allVersions ? versions : versions.slice(0,8);
  const older = `<details class="panel update-older" id="rollback-panel" ${rollbackOpen ? 'open' : ''}><summary>${icon('history')}<span>Roll back to an earlier version</span>
        <small>${formatCount(versions.length)} available</small></summary>
      <p class="update-note">A backup of the current database is taken first. Versions from before a database change restore the backup taken at that point, and changes made since are lost. To go forward again, use <b>Update now</b>.</p>
      ${versions.length ? table(['Version','Date','Database',''],shown.map(v=>[`${escapeText(v.subject)} ${shortCommit(v.commit)}`,
        v.stamp ? date(v.stamp) : '—',
        `<span class="badge ${!v.allowed ? 'error' : v.undo?.length ? 'stale' : 'online'}">${!v.allowed ? 'Not possible' : v.undo?.length ? 'Restores a backup' : 'Kept as is'}</span><small class="observation-why">${escapeText(v.note || '')}</small>`,
        `<button class="link" data-rollback="${escapeText(v.commit)}" ${can && !busy && v.allowed ? '' : 'disabled'}>Roll back</button>`]))
        : empty('history','No earlier versions','Earlier versions appear here once the updater has read the checkout.')}
      ${versions.length > shown.length ? `<button class="link" id="rollback-more">Show all ${formatCount(versions.length)}</button>` : ''}</details>`;
  const p = u.preferences || {check_hours:6,keep:5};
  const options = (list,value) => list.map(([v,text])=>`<option value="${v}" ${Number(value)===v ? 'selected' : ''}>${text}</option>`).join('');
  const preferences = `<form id="update-preferences" class="update-options">
      <label>Check for updates<select name="check_hours" ${can ? '' : 'disabled'}>${options(checkChoices,p.check_hours)}</select></label>
      <label>Backups to keep<select name="keep" ${can ? '' : 'disabled'}>${options(keepChoices.map(n=>[n,String(n)]),p.keep)}</select></label>
      <small role="status">${escapeText(settingsNote || 'Updates are never installed by themselves.')}</small>
    </form>`;
  return `${updateError ? `<p class="alert">${escapeText(updateError)}</p>` : ''}${updateCard(u,can,busy)}${lastRun(u.run)}${preferences}${older}`;
}

function backupsTab(u) {
  const list = u.backups || [];
  return `<section class="panel"><div class="panel-title"><h2>Backups</h2><span class="count">${formatCount(list.length)}</span></div>
    ${list.length ? table(['Backup','Taken','Version','Size'],list.map(b=>[`<span class="mono">${escapeText(b.name)}</span>`,
      b.stamp ? date(b.stamp) : '—',shortCommit(b.commit),megabytes(b.size)]))
      : empty('shield','No backups yet','A backup of the database and key is taken before every update.')}</section>
    <p class="view-note">${icon('shield')}<span>Backups stay in the state volume under /state/backups, readable only by the updater. The newest ${escapeText(String(u.preferences?.keep || 5))} are kept. To restore one by hand, follow docs/updates.md.</span></p>`;
}

// Database: the external PostgreSQL behind the FortiGate virtual server, and the onboard fallback (dbfailover.py).
let dbInfo = null, dbNote = '', dbRead = 0, dbTest = null, dbBusy = false;
function readDatabase(force=false) {
  const active = ['queued','running'].includes(dbInfo?.job?.state) || (dbInfo && dbInfo.mode!=='primary');
  if (!force && Date.now() - dbRead < (active ? 2000 : 10000)) return;
  dbRead = Date.now();
  api('settings/database').then(data=>{ if (data) { dbInfo = data; dbNote = '' } })
    .catch(err=>{ dbNote = err.message })
    .finally(()=>{ if (page==='settings' && settingsTab==='database') settingsPage() });
}
const dbModes = {primary:['online','Main database'],fallback:['error','Onboard fallback'],staging:['partial','Moving']};
const dbChecks = checks => `<ul class="log-results">${(checks||[]).map(c=>
  `<li class="${c.ok ? (c.warning ? 'partial' : 'online') : 'error'}"><b>${escapeText(c.name)}</b> ${escapeText(c.detail || '')}</li>`).join('')}</ul>`;
function databaseForm(form) {
  const f = new FormData(form), get = k => (f.get(k) || '').trim();
  return {host:get('host'),port:Number(get('port')) || 5432,database:get('database'),user:get('user'),
    password:f.get('password') || '',sslmode:get('sslmode'),ca_pem:get('ca_pem') || null};
}
function databaseTab(u) {
  readDatabase();
  const d = u.database || {}, x = dbInfo;
  const schema = facts([
    ['Schema',d.schema ? `Migration ${escapeText(d.schema)} <span>${formatCount(d.migrations)} applied</span>` : '—'],
    ['Encryption key',d.key==='environment' ? 'STRATUM_KEY in .env' : d.key ? 'Key file in the state volume' : '—']]);
  if (!x) return `<section class="panel">${dbNote ? empty('warning','Database status unavailable',dbNote) : empty('sync','Reading the database status','')}</section>
    <section class="panel settings-database">${schema}</section>`;
  const s = x.status || {}, p = s.primary || {}, job = x.job || {}, mirror = s.mirror || {};
  const [tone,label] = dbModes[x.mode] || ['pending',escapeText(x.mode)];
  const banner = x.mode==='fallback'
    ? `<p class="view-note error">${icon('warning')}<span>The main database has not answered since ${s.failing_since ? date(s.failing_since) : 'a moment ago'}. Stratum is running on its onboard copy: monitoring continues and history is kept here, and changes are paused. When the database answers for ${escapeText(String(x.recover_after))} seconds, Stratum switches back and sends it everything collected meanwhile.</span></p>`
    : x.mode==='staging' ? `<p class="view-note">${icon('sync')}<span>Stratum is finishing the move. Polling and changes are paused for a moment.</span></p>` : '';
  const replication = p.standbys==null ? '—'
    : p.standbys===0 ? '<span class="badge error">No standby streaming</span>'
    : `${escapeText(String(p.standbys))} standby${p.standbys>1 ? 's' : ''} <span>${p.synchronous ? 'synchronous' : 'asynchronous'}${p.replay_lag!=null ? ', '+escapeText(String(p.replay_lag))+' s behind' : ''}</span>`;
  const failovers = s.failovers || [];
  const status = `<section class="panel settings-database"><div class="panel-title"><h2>Where the data lives</h2><span class="badge ${tone}">${label}</span></div>${facts([
      ['Database',escapeText(x.primary?.kind || '—')],
      ['Address',`<span class="mono">${escapeText(x.primary?.where || '—')}</span>`],
      ...(x.external ? [
        ['Serving node',p.ok ? `<span class="mono">${escapeText(p.node || '—')}</span> <span>PostgreSQL ${escapeText(p.version || '')}${p.tls ? ', encrypted' : ''}</span>` : `<span class="badge error">${escapeText(p.error || 'Not answering')}</span>`],
        ['Replication',replication],
        ['Failovers',failovers.length ? `${failovers.length} <span>last ${date(failovers.at(-1).at)}: ${escapeText(failovers.at(-1).from)} → ${escapeText(failovers.at(-1).to)}</span>` : 'None seen']] : []),
      ['Onboard fallback',x.fallback ? `${escapeText(x.fallback.kind)} <span class="mono">${escapeText(x.fallback.where)}</span>` : 'Off'],
      ...(x.fallback && x.external ? [['Onboard copy',mirror.at ? `${ago(mirror.at)} old <span>${formatCount(mirror.rows)} rows in ${formatCount(mirror.tables)} tables, refreshed every ${Math.round(x.mirror_every/60)} min</span>` : s.mirror_error ? `<span class="badge error">${escapeText(s.mirror_error)}</span>` : 'Not yet taken']] : [])])}
    ${schema}
    ${x.fallback && x.external && x.mode==='primary' ? '<div class="actions"><button type="button" id="db-mirror">Refresh onboard copy</button></div>' : ''}</section>`;
  const running = ['queued','running'].includes(job.state);
  const progress = job.state ? `<section class="panel"><div class="panel-title"><h2>${running ? 'Preparing the external database' : job.state==='succeeded' ? 'Moved to the external database' : 'The move stopped'}</h2><span class="badge ${running ? 'partial' : job.state==='succeeded' ? 'online' : 'error'}">${escapeText(job.state)}</span></div>
    ${stepList(job.steps || [])}${job.error ? `<p class="settings-form">${escapeText(job.error)} Nothing changed on this installation; it keeps using the database it had.</p>` : ''}</section>` : '';
  const sslmodes = [['verify-full','Verify certificate and host name'],['verify-ca','Verify certificate'],['require','Encrypt without verifying'],
    ...(x.plaintext_allowed ? [['disable','No encryption (lab only)']] : [])];
  const form = running ? '' : `<form id="db-connect" class="settings-stack"><section class="panel"><div class="panel-title"><h2>${x.chosen ? 'Move to another external database' : 'Connect the external database'}</h2></div><div class="settings-form">
      <label>Virtual server address<input name="host" maxlength="400" required placeholder="pg.example.net" autocomplete="off"></label>
      <label>Port<input type="number" name="port" min="1" max="65535" value="5432"></label>
      <label>Database<input name="database" maxlength="63" required value="stratum"></label>
      <label>User<input name="user" maxlength="63" required value="stratum" autocomplete="off"></label>
      <label>Password<input type="password" name="password" maxlength="512" autocomplete="new-password"></label>
      <label>TLS<select name="sslmode">${sslmodes.map(([v,n])=>`<option value="${v}">${n}</option>`).join('')}</select></label>
      <label>CA certificate (PEM)<textarea name="ca_pem" rows="3" placeholder="Leave blank to use the system trust store"></textarea></label>
      <p>Use the FortiGate virtual server, whose health check asks Patroni's /primary endpoint, so the address always reaches the writable node. The certificate must name that address on every node. Run install-database.sh on a Patroni node to create the user and print these settings.</p>
      <p>Prepare and switch builds the schema on the new database, copies every table and its history while monitoring keeps running, pauses for a few seconds to copy the last changes and check the row counts, then switches. ${x.cluster ? 'Every node of the cluster follows within seconds.' : ''} The onboard database stays as the fallback.</p></div></section>
    <div class="actions"><button type="button" id="db-test">Test</button><button class="primary" ${dbTest?.ok ? '' : 'disabled'}>Prepare and switch</button><small role="status">${escapeText(dbNote)}</small></div>
    <div id="db-results">${dbTest ? dbChecks(dbTest.checks) : ''}</div></form>`;
  return `<div id="db-status">${banner}${status}${progress}</div>${form}`;
}

// Cluster: active and standby roles, database, polling backlog, connectors and resources (cluster.py).
let clusterInfo = null, clusterNote = '', clusterRead = 0, clusterCode = null, clusterBusy = false;
function readCluster(force=false) {
  if (!force && Date.now() - clusterRead < 5000) return;
  clusterRead = Date.now();
  api('system/cluster').then(data=>{ if (data) { clusterInfo = data; clusterNote = '' } })
    .catch(err=>{ clusterNote = err.message })
    .finally(()=>{ if (page==='settings' && settingsTab==='cluster') settingsPage() });
}
const clusterBytes = n => n==null ? '—' : n >= 1073741824 ? (n/1073741824).toFixed(1) + ' GB' : megabytes(n);
const percentFree = (free,total) => free==null || !total ? '—' : `${Math.round(100*free/total)}% free <span>of ${clusterBytes(total)}</span>`;
// Heartbeats are written by each node: render numbers only, never their text.
const clusterLoad = r => !r || !Number.isFinite(r.load1) ? '—'
  : `${r.load1.toFixed(2)} <span>on ${Number.isInteger(r.cpus) ? r.cpus : '—'} CPUs</span>`;
const roleBadge = role => {
  const [tone,label] = {active:['online','Active'],standby:['online','Standby'],leader:['online','Leader'],member:['online','Serving'],starting:['partial','Starting'],
    unavailable:['error','Unavailable'],silent:['stale','No heartbeat']}[role] || ['pending',escapeText(role)];
  return `<span class="badge ${tone}">${label}</span>`;
};
// Device writes: the one switch Stratum may change today is Save to startup.
let writesInfo = null, writesNote = '', writesRead = 0;
function readWrites(force=false) {
  if (!force && Date.now() - writesRead < 15000) return;
  writesRead = Date.now();
  api('settings/device-writes').then(data=>{ if (data) { writesInfo = data; writesNote = '' } })
    .catch(err=>{ writesNote = err.message })
    .finally(()=>{ if (page==='settings' && settingsTab==='writes') settingsPage() });
}
const writeOptions = [
  ['save_startup','Save to startup','Administrators can save a switch\'s running configuration to its startup configuration from the device page. Works for switches the server polls and switches at connector sites.'],
  ['restart','Scheduled restarts','Administrators can schedule a restart in the site\'s time zone from the device page (Schedule). Stratum checks the device clock and NTP first and does nothing if the clock is off. Cisco, Arista, Juniper and HPE Aruba CX.'],
  ['firmware','Scheduled software updates','Administrators can upload Cisco Catalyst 9000 images and schedule an update. The image is copied to the switch ahead of time; at the scheduled time the switch activates it and rolls back on its own if Stratum cannot confirm it.'],
  ['console','Configure-mode console','Administrators of an organization can open an SSH console in configure mode from the device page, using the monitoring login or one they enter. Stratum cannot limit what is typed, so this is a device write. While it is off, the console opens only in Observe mode with a read-only login.'],
];
function writesTab() {
  if (preview()) return `<section class="panel">${empty('lock','Device writes need the Stratum server','')}</section>`;
  readWrites();
  const w = writesInfo;
  if (!w) return `<section class="panel">${empty('sync','Loading device writes',writesNote)}</section>`;
  const latest = Object.values(w.writes || {save_startup:w}).filter(x=>x.updated).sort((a,b)=>b.updated-a.updated)[0];
  const changed = latest?.actor ? `<p class="report-note-muted">Last changed by ${escapeText(latest.actor)} on ${date(latest.updated)}.</p>` : '';
  const anyOn = Object.values(w.writes || {save_startup:w}).some(x=>x.enabled);
  const forced = w.forced ? '<p class="report-note-muted">Device writes are on for this whole installation (ChangeGuard), so this stays on.</p>' : '';
  return `<section class="panel writes-panel"><div class="panel-title"><h2>Device writes</h2>
      <span class="badge ${anyOn ? 'online' : 'stale'}">${anyOn ? 'On' : 'Off'}</span></div>
    <div class="writes-body"><p>Stratum only reads from devices unless you turn a write on here.</p>
    ${writeOptions.map(([name,title,text])=>{
      const item = (w.writes || {})[name] || (name==='save_startup' ? w : {enabled:false});
      return `<label class="writes-option"><input type="checkbox" data-write="${name}" ${item.enabled ? 'checked' : ''} ${w.forced || !platformAdmin ? 'disabled' : ''}>
      <span><strong>${title}</strong><br>${text}</span></label>`;
    }).join('')}
    ${forced}${changed}${platformAdmin ? '' : '<p class="report-note-muted">Only a platform administrator can change this.</p>'}
    ${writesNote && w ? `<p class="alert">${escapeText(writesNote)}</p>` : ''}</div></section>`;
}
$('settings-view').addEventListener('change', async e=>{
  if (!e.target.dataset.write) return;
  const box = e.target;
  box.disabled = true;
  try { writesInfo = await api('settings/device-writes',{enabled:box.checked,name:box.dataset.write}); writesNote = '' }
  catch (err) { writesNote = err.message; box.checked = !box.checked }
  settingsPage();
});

// API access: read-only tokens and status webhooks for other applications (read_api.py).
let apiInfo = null, apiNote = '', apiRead = 0, apiShown = null, apiDrawn = '';
const expiryName = d => d ? (d % 365 ? `${d} days` : d===365 ? '1 year' : `${d/365} years`) : 'Never';
function readApiAccess(force=false) {
  if (!force && Date.now() - apiRead < 30000) return;
  apiRead = Date.now();
  api('settings/api-access').then(data=>{ if (data) { apiInfo = data; apiNote = '' } })
    .catch(err=>{ apiNote = err.message })
    .finally(()=>{ if (page==='settings' && settingsTab==='api') settingsPage() });
}
const apiScope = x => {
  const org = apiInfo?.organizations.find(o=>o.id===x.organization)?.name || x.organization;
  return escapeText(x.site ? `${org} › ${x.site}` : `${org} (all sites)`);
};
const apiScopeFields = (prefix,orgs) => `
      <label>Organization<select name="organization" data-api-org="${prefix}">${orgs.map(o=>`<option value="${escapeText(o.id)}">${escapeText(o.name)}</option>`).join('')}</select></label>
      <label>Site<select name="site" id="${prefix}-site"><option value="">All sites</option>${(orgs[0]?.sites || []).map(s=>`<option>${escapeText(s)}</option>`).join('')}</select></label>`;
function apiTab() {
  if (preview()) return `<section class="panel">${empty('lock','API access needs the Stratum server','')}</section>`;
  readApiAccess();
  const a = apiInfo;
  if (!a) return `<section class="panel">${empty('sync','Loading API access',apiNote)}</section>`;
  const orgs = a.organizations;
  const tone = {active:'online',expired:'stale',revoked:'error'};
  const shown = apiShown ? `<section class="panel api-secret" role="status"><div class="panel-title"><h2>${apiShown.kind==='token' ? 'Copy the new token now' : 'Copy the signing secret now'}</h2></div>
      <div class="writes-body"><p>${apiShown.kind==='token' ? `This is the only time Stratum shows it. Send it as <code>Authorization: Bearer &lt;token&gt;</code>.` : 'This is the only time Stratum shows it. Check each delivery with it (see the X-Stratum-Signature header in the API guide).'}</p>
      <div class="update-command"><code class="mono">${escapeText(apiShown.value)}</code><button type="button" data-api-copy="${escapeText(apiShown.value)}">${icon('copy')}<span>Copy</span></button></div>
      <p><button type="button" id="api-shown-done">I've saved it</button></p></div></section>` : '';
  const tokens = a.tokens.length ? table(['Name','Reads','Created','Expires','Last used','State',''],a.tokens.map(t=>[
      `<strong>${escapeText(t.name)}</strong> <span class="mono muted">${escapeText(t.hint)}</span>`, apiScope(t),
      `${date(t.created)}<br><small class="muted">by ${escapeText(t.creator)}</small>`, t.expires ? date(t.expires) : 'Never',
      t.used ? whenAgo(t.used) : 'Never', `<span class="badge ${tone[t.state]}">${t.state[0].toUpperCase()+t.state.slice(1)}</span>`,
      t.state==='active' ? `<button type="button" data-api-revoke="${escapeText(t.id)}">Revoke</button>` : '']))
    : `<div class="writes-body"><p>No tokens yet.</p></div>`;
  const hooks = a.webhooks.length ? table(['Name','Address','Watches','Last delivery',''],a.webhooks.map(h=>[
      `<strong>${escapeText(h.name)}</strong>`, `<span class="mono">${escapeText(h.url)}</span>`, apiScope(h),
      h.problem ? `<span class="badge error">${escapeText(h.problem)}</span> ${whenAgo(h.failed)}` : h.delivered ? `<span class="badge online">Delivered</span> ${whenAgo(h.delivered)}` : '<span class="muted">Nothing sent yet</span>',
      `<span class="api-actions"><button type="button" data-api-test="${escapeText(h.id)}">Send test</button><button type="button" data-api-delete="${escapeText(h.id)}">Remove</button></span>`]))
    : `<div class="writes-body"><p>No webhooks yet.</p></div>`;
  return `<div id="api-access" class="settings-stack">${shown}
    <section class="panel"><div class="panel-title"><h2>Read-only API tokens</h2><span class="count">${formatCount(a.tokens.filter(t=>t.state==='active').length)}</span></div>
      <div class="writes-body"><p>Other applications, such as Colony, read devices, status and counts from <code>/api/v1</code> with a token. A token reads one organization or one site and cannot change anything. Stratum keeps only a hash, so copy it when it is shown. <a href="./api/v1/openapi.json" target="_blank" rel="noopener">API schema</a></p></div>
      ${tokens}
      <form id="api-token-form" class="settings-form api-new"><label>Name<input name="name" maxlength="80" required placeholder="Colony"></label>
      <label>Expires<select name="days">${a.expiry_days.map(d=>`<option value="${d}" ${d===90?'selected':''}>${expiryName(d)}</option>`).join('')}</select></label>
      ${apiScopeFields('api-token',orgs)}
      <div class="actions"><button type="submit" class="primary">Create token</button></div></form></section>
    <section class="panel"><div class="panel-title"><h2>Status webhooks</h2><span class="count">${formatCount(a.webhooks.length)}</span></div>
      <div class="writes-body"><p>When a device goes from online to poll error, back to online, or becomes stale, Stratum posts a small signed JSON body to the address. Failed deliveries are retried for about half an hour.</p></div>
      ${hooks}
      <form id="api-hook-form" class="settings-form api-new"><label>Name<input name="name" maxlength="80" required placeholder="Colony alerts"></label>
      <label>Address<input name="url" maxlength="500" required placeholder="https://colony.example.net/webhooks/stratum"></label>
      ${apiScopeFields('api-hook',orgs)}
      <div class="actions"><button type="submit" class="primary">Add webhook</button></div></form></section>
    ${apiNote ? `<p class="alert">${escapeText(apiNote)}</p>` : ''}</div>`;
}
async function apiAction(path, body={}, after) {
  try {
    const result = await api(path, body);
    if (after) after(result);
    if (result?.tokens) apiInfo = result; else readApiAccess(true);
    apiNote = '';
  } catch (err) { apiNote = err.message }
  apiDrawn = '';
  settingsPage();
}
$('settings-view').addEventListener('change', e=>{
  const org = e.target.closest('[data-api-org]');
  if (!org) return;
  const sites = apiInfo?.organizations.find(o=>o.id===org.value)?.sites || [];
  $(`${org.dataset.apiOrg}-site`).replaceChildren(new Option('All sites',''),...sites.map(s=>new Option(s,s)));
});
$('settings-view').addEventListener('submit', e=>{
  const form = e.target;
  if (!['api-token-form','api-hook-form'].includes(form.id)) return;
  e.preventDefault();
  const data = Object.fromEntries(new FormData(form));
  data.site = data.site || null;
  if (form.id==='api-token-form') {
    data.days = Number(data.days);
    apiAction('settings/api-tokens', data, r=>{ apiShown = {kind:'token', value:r.token} });
  } else apiAction('settings/api-webhooks', data, r=>{ apiShown = {kind:'webhook', value:r.secret} });
});
$('settings-view').addEventListener('click', e=>{
  const copy = e.target.closest('[data-api-copy]');
  if (copy) { navigator.clipboard?.writeText(copy.dataset.apiCopy); copy.lastChild.textContent = 'Copied'; return }
  if (e.target.closest('#api-shown-done')) { apiShown = null; apiDrawn = ''; settingsPage(); return }
  const revoke = e.target.closest('[data-api-revoke]');
  if (revoke) { apiAction(`settings/api-tokens/${encodeURIComponent(revoke.dataset.apiRevoke)}/revoke`); return }
  const test = e.target.closest('[data-api-test]');
  if (test) { apiAction(`settings/api-webhooks/${encodeURIComponent(test.dataset.apiTest)}/test`); return }
  const remove = e.target.closest('[data-api-delete]');
  if (remove) apiAction(`settings/api-webhooks/${encodeURIComponent(remove.dataset.apiDelete)}/delete`);
});

// Scale-out cluster (cluster_node.py): every instance serves, one also runs the jobs.
function clusterPeers(n,members) {
  if (n.role==='silent' || !n.peers) return '—';
  const names = Object.keys(n.peers);
  if (!names.length) return '<span class="badge pending">Only instance</span>';
  const heard = names.filter(x=>n.peers[x]!=null && n.peers[x]<=5);
  const missing = names.filter(x=>!heard.includes(x));
  return heard.length===names.length ? `<span class="badge online">Hears ${formatCount(heard.length)} of ${formatCount(names.length)}</span>`
    : `<span class="badge stale">Hears ${formatCount(heard.length)} of ${formatCount(names.length)}</span> <span class="topology-meta">no heartbeat from ${missing.map(escapeText).join(', ')}</span>`;
}
function clusterInstances(c) {
  const k = c.cluster, byName = Object.fromEntries((c.nodes || []).map(n=>[n.node,n]));
  const full = k.members.length >= k.max;
  const rows = k.members.map(m=>{
    const n = byName[m.node] || {role:'silent'};
    const here = m.node===k.this;
    const removable = !here && n.role==='silent';
    return [`<span class="mono">${escapeText(m.node)}</span>${here ? ' <span class="topology-meta">this one</span>' : ''}`,
      `<span class="mono">${escapeText(m.address)}</span>`,roleBadge(n.role),clusterPeers(n,k.members),
      n.seen ? date(n.seen) : '—',escapeText(n.release || '—'),clusterLoad(n.resources),
      percentFree(n.resources?.memory_available,n.resources?.memory_total),percentFree(n.resources?.disk_free,n.resources?.disk_total),
      removable && platformAdmin ? `<button type="button" class="ghost" data-cluster-remove="${escapeText(m.node)}">Remove</button>` : ''];
  });
  const joinAt = (k.members.find(m=>m.node===k.this) || k.members[0] || {}).address || 'ADDRESS';
  const code = clusterCode ? `<div class="cluster-code"><p>Join code for one more instance. It works once and expires ${date(clusterCode.expires)}. Anyone with it can join this cluster, so share it only with whoever installs the new server.</p>
      <div class="update-command"><code class="mono">${escapeText(clusterCode.code)}</code><button type="button" data-cluster-copy="${escapeText(clusterCode.code)}">${icon('copy')}<span>Copy</span></button></div>
      <p>On the new Ubuntu server with Docker, run the installer and choose <b>High availability instance</b>, or run:</p>
      <div class="update-command"><code class="mono">sudo sh install.sh --join ${escapeText(joinAt)}</code><button type="button" data-cluster-copy="sudo sh install.sh --join ${escapeText(joinAt)}">${icon('copy')}<span>Copy</span></button></div></div>` : '';
  return `<section class="panel"><div class="panel-title"><h2>Instances</h2>
      <small class="topology-meta">${formatCount(k.members.length)} of ${formatCount(k.max)} · Leader: ${escapeText(c.ha?.active || 'none')} · cluster port ${formatCount(k.port)} · connectors ${k.tunnel ? 'through Cloudflare' : 'on 8443'}</small>
      ${platformAdmin ? `<button type="button" id="cluster-add" class="primary"${full || clusterBusy ? ' disabled' : ''} title="${full ? 'A cluster has at most ' + k.max + ' instances' : 'Create a one-time join code'}">${icon('plus')}<span>Add instance</span></button>` : ''}</div>
    ${code}
    ${table(['Instance','Address','Role','Heartbeats','Last seen','Release','Load','Memory','Disk',''],rows)}
    <p class="topology-meta">Every serving instance answers the console and site connectors and polls devices. The leader also runs alerts, automations, schedules and feeds; another instance takes over within about 15 seconds if it stops.</p></section>`;
}
function clusterTab() {
  if (preview()) return `<section class="panel">${empty('list','Cluster health needs the Stratum server','')}</section>`;
  readCluster();
  const c = clusterInfo;
  if (!c) return `<section class="panel">${empty('sync','Loading cluster health',clusterNote)}</section>`;
  const d = c.database || {}, p = c.polling || {}, r = c.resources || {};
  const problems = c.problems || [];
  const summary = problems.length
    ? `<section class="panel"><div class="panel-title"><h2>Needs attention</h2><span class="count">${formatCount(problems.length)}</span></div>
      <ul class="cluster-problems">${problems.map(x=>`<li><span class="badge ${x.severity==='error' ? 'error' : 'stale'}">${x.severity==='error' ? 'Error' : 'Warning'}</span> ${escapeText(x.message)}</li>`).join('')}</ul></section>`
    : `<section class="panel">${empty('check','All services healthy',`Checked ${date(c.checked)}`)}</section>`;
  const roles = c.cluster ? clusterInstances(c) : c.ha?.enabled
    ? `<section class="panel"><div class="panel-title"><h2>Application nodes</h2>
        <small class="topology-meta">Active: ${escapeText(c.ha.active || 'none')}${c.ha.active ? ` · lease ${formatCount(c.ha.expires_in)} s` : ''}</small></div>
      ${table(['Node','Role','In role since','Last heartbeat','Release','Load','Memory','Disk'],(c.nodes || []).map(n=>[
        `<span class="mono">${escapeText(n.node)}</span>`,roleBadge(n.role),n.since ? date(n.since) : '—',date(n.seen),
        escapeText(n.release || '—'),clusterLoad(n.resources),
        percentFree(n.resources?.memory_available,n.resources?.memory_total),percentFree(n.resources?.disk_free,n.resources?.disk_total)]))}</section>`
    : `<section class="panel">${facts([['Deployment','Single host'],['Load',clusterLoad(r)],
        ['Memory',percentFree(r.memory_available,r.memory_total)],['Disk',percentFree(r.disk_free,r.disk_total)]])}</section>`;
  const replicas = d.replicas==null ? 'No permission to read replication status'
    : d.replicas.length ? d.replicas.map(x=>`${escapeText(x.name)} <span>${escapeText(x.state)} · ${escapeText(x.sync)} · ${formatCount(x.lag)} s behind</span>`).join('<br>')
    : c.expected_replicas ? 'None streaming' : 'None configured';
  const database = `<section class="panel"><div class="panel-title"><h2>Database</h2></div>${facts([
      ['Engine',d.engine==='postgresql' ? `PostgreSQL ${escapeText(d.version || '')}` : 'SQLite'],
      ['Role',d.writable ? '<span class="badge online">Writer</span>' : '<span class="badge error">Read-only replica</span>'],
      ['Size',clusterBytes(d.size)],
      ['Connections',d.max_connections ? `${formatCount(d.connections)} <span>of ${formatCount(d.max_connections)}</span>` : '—'],
      ['Longest transaction',d.longest_transaction==null ? '—' : `${formatCount(d.longest_transaction)} s`],
      ['Replicas',replicas]])}</section>`;
  const polling = `<section class="panel"><div class="panel-title"><h2>Polling and site connectors</h2></div>${facts([
      ['Devices',formatCount(p.devices || 0)],
      ['Polling now',formatCount(p.in_flight || 0)],
      ['Waiting',formatCount(p.queued || 0)],
      ['Oldest overdue',`${formatCount(p.oldest_overdue_seconds || 0)} s <span>interval ${formatCount(c.interval)} s</span>`],
      ['Remote sites',formatCount(p.remote_sites || 0)],
      ['Disconnected sites',p.disconnected_sites ? `<span class="badge stale">${formatCount(p.disconnected_sites)}</span>` : '0']])}</section>`;
  const history = `<section class="panel"><div class="panel-title"><h2>Role changes</h2><span class="count">${formatCount((c.events || []).length)}</span></div>
    ${(c.events || []).length ? table(['When','Node','Change','Detail'],c.events.map(e=>[date(e.stamp),`<span class="mono">${escapeText(e.node)}</span>`,escapeText(e.kind),escapeText(e.detail || '')]))
      : empty('history','No role changes','Failovers and demotions are listed here.')}</section>`;
  return `<p class="view-note">${icon('shield')}<span>Failover, replication problems and degraded service are also written to the System log as cluster events (IDs 1900–1911) and forwarded with your log destinations.</span></p>
    ${clusterNote ? `<p class="alert">${escapeText(clusterNote)}</p>` : ''}${summary}${roles}<div class="update-grid">${database}${polling}</div>${c.ha?.enabled ? history : ''}`;
}

// Logging: where Stratum keeps its own event log (log_destinations.py).
let logInfo = null, logNote = '', logResults = null;
function readLogging(force=false) {
  if (logInfo && !force) return;
  api('settings/logging').then(data=>{ logInfo = data }).catch(err=>{ logNote = err.message })
    // Do not redraw over what the administrator is typing.
    .finally(()=>{ if (page==='settings' && settingsTab==='logging' && !document.activeElement?.closest?.('#log-settings')) settingsPage() });
}
function loggingTab() {
  if (preview()) return `<section class="panel">${empty('list','Logging settings need the Stratum server','')}</section>`;
  if (!logInfo) { readLogging(); return `<section class="panel">${empty('sync','Loading logging settings',logNote)}</section>` }
  const {settings:s, status, roots, default_directory:folder, forward} = logInfo;
  const j = s.journal, p = s.postgres;
  const opt = (list,value) => list.map(([v,t])=>`<option value="${v}" ${String(value)===String(v) ? 'selected' : ''}>${t}</option>`).join('');
  const state = value => value===null || value===undefined ? '<span class="badge stale">Off</span>' : value==='ok' ? '<span class="badge online">Writing</span>' : `<span class="badge error">${escapeText(value)}</span>`;
  const services = Object.entries(status);
  const live = services.length ? table(['Service','Journal','PostgreSQL','Held for retry','Checked'],services.map(([name,st])=>[escapeText(name),state(st.journal),state(st.postgres),formatCount(st.held||0),date(st.at)])) : '';
  const results = `<div id="log-results">${logResults ? logResultList(logResults) : ''}</div>`;
  return `<p class="view-note">${icon('list')}<span>Every service writes its events to the container output and keeps warnings, errors and key events on the System log page. Choose where else to keep the full journal. Each event has a numeric event ID; see docs/logging.md for the catalog.</span></p>
  <form id="log-settings" class="settings-stack">
    <section class="panel"><div class="panel-title"><h2>What to keep</h2></div><div class="settings-form">
      <label>Lowest level<select name="level">${opt([['debug','Debug (very detailed)'],['info','Information'],['warning','Warnings and errors'],['error','Errors only']],s.level)}</select></label></div></section>
    <section class="panel"><div class="panel-title"><h2>Local journal folder</h2>${state(j.enabled ? (status.api?.journal ?? 'ok') : null)}</div><div class="settings-form">
      <label class="inline"><input type="checkbox" name="journal.enabled" ${j.enabled ? 'checked' : ''}> Write a journal file per service</label>
      <label>Folder<input name="journal.directory" maxlength="400" value="${escapeText(j.directory || '')}" placeholder="${escapeText(folder)}"></label>
      <label>Rotate at (MB)<input type="number" name="journal.max_mb" min="1" max="1024" value="${j.max_mb}"></label>
      <label>Files to keep<input type="number" name="journal.keep" min="1" max="100" value="${j.keep}"></label>
      <p>JSON lines in stratum-api.jsonl, stratum-worker.jsonl and stratum-hub.jsonl. The folder must be inside ${escapeText(roots.join(' or '))}; mount another folder and add it to STRATUM_LOG_ROOTS to use it.</p></div></section>
    <section class="panel"><div class="panel-title"><h2>External PostgreSQL</h2>${state(p.enabled ? (status.api?.postgres ?? 'ok') : null)}</div><div class="settings-form">
      <label class="inline"><input type="checkbox" name="postgres.enabled" ${p.enabled ? 'checked' : ''}> Write every event to a PostgreSQL table</label>
      <label>Host<input name="postgres.host" maxlength="253" value="${escapeText(p.host)}" placeholder="logs.example.net"></label>
      <label>Port<input type="number" name="postgres.port" min="1" max="65535" value="${p.port}"></label>
      <label>Database<input name="postgres.database" maxlength="63" value="${escapeText(p.database)}"></label>
      <label>User<input name="postgres.user" maxlength="63" value="${escapeText(p.user)}" autocomplete="off"></label>
      <label>Password<input type="password" name="postgres.password" maxlength="512" autocomplete="new-password" placeholder="${p.has_password ? 'Saved. Leave blank to keep it' : ''}"></label>
      <label>Table<input name="postgres.table" maxlength="63" value="${escapeText(p.table)}"></label>
      <label>TLS<select name="postgres.sslmode">${opt([['verify-full','Verify certificate and host name'],['verify-ca','Verify certificate'],['require','Encrypt without verifying']],p.sslmode)}</select></label>
      <label>CA certificate (PEM)<textarea name="postgres.ca_pem" rows="3" placeholder="${p.has_ca ? 'Saved. Paste a new one to replace it' : 'Leave blank to use the system trust store'}"></textarea></label>
      ${p.has_ca ? '<label class="inline"><input type="checkbox" name="postgres.clear_ca"> Remove the saved CA certificate</label>' : ''}
      <p>TLS is always required; unencrypted connections are refused. The password and certificate are stored encrypted. Stratum creates the table if it is missing; the user needs CREATE on the schema the first time, then INSERT.</p></div></section>
    ${forward ? `<section class="panel"><div class="panel-title"><h2>SIEM forwarding</h2><span class="badge online">${escapeText(forward)}</span></div><p class="settings-form">Set with STRATUM_LOG_FORWARD in the install folder's .env.</p></section>` : ''}
    <div class="actions"><button type="button" id="log-test">Test</button><button class="primary">Save</button><small role="status">${escapeText(logNote)}</small></div>${results}
  </form>${live ? `<section class="panel"><div class="panel-title"><h2>Services</h2></div>${live}</section>` : ''}`;
}
function logResultList(result) {
  return `<ul class="log-results">${Object.entries(result.results).map(([k,v])=>`<li class="${v==='ok' ? 'online' : 'error'}"><b>${escapeText({journal:'Journal folder',postgres:'PostgreSQL',settings:'Settings'}[k]||k)}</b> ${v==='ok' ? 'Test event written' : escapeText(v)}</li>`).join('')}</ul>`;
}
function loggingForm(form) {
  const f = new FormData(form), get = k => f.get(k);
  return {level:get('level'),
    journal:{enabled:f.has('journal.enabled'),directory:get('journal.directory'),max_mb:Number(get('journal.max_mb')),keep:Number(get('journal.keep'))},
    postgres:{enabled:f.has('postgres.enabled'),host:get('postgres.host'),port:Number(get('postgres.port')),database:get('postgres.database'),
      user:get('postgres.user'),password:get('postgres.password') || null,table:get('postgres.table'),sslmode:get('postgres.sslmode'),
      ca_pem:get('postgres.ca_pem') || null,clear_ca:f.has('postgres.clear_ca')}};
}

// Authentication (sign-in methods and the guided single sign-on setup) is in signin_setup.js.

function haSetup() {
  const field=(name,title,hint,extra='')=>`<label>${title}<input required name="${name}" placeholder="${hint}" ${extra}></label>`;
  return `<form id="ha-setup" class="panel" autocomplete="off">
    <div class="panel-title"><h2>High availability</h2><span class="badge">New installation</span></div>
    <div class="ha-intro"><span>${icon('shield')}</span><div><strong>Two application hosts, one independent vote</strong>
    <p>A and B each run Stratum, PostgreSQL and a load balancer. A small VM can provide the deciding vote across routed networks.</p></div></div>
    <div id="ha-inputs">
    <fieldset><legend>1 &nbsp; Linux Docker hosts</legend><label class="ha-mode">Deployment<select name="mode"><option value="routed">Routed networks · Two hosts + small witness VM</option><option value="vip">Shared subnet · Three full hosts + floating IP</option></select></label><div class="ha-fields">
      ${field('a','Host A · App + database','10.80.0.11')}
      ${field('b','Host B · App + database','10.81.0.12')}
      ${field('c','C · Witness VM','10.82.0.13')}
    </div></fieldset>
    <fieldset><legend>2 &nbsp; Site connectivity</legend><div class="ha-fields">
      ${field('host','Connector DNS name','hub.example.net','maxlength="253"')}
      ${field('networks','Management networks · comma-separated CIDRs','10.40.0.0/16, 10.60.0.0/16','maxlength="1400"')}
    </div>
    <p id="ha-routed">A and B need stable addresses reachable from your sites. Publish both load balancers under one DNS name. C only needs private connectivity to A and B. While a database is offline, the other can accept writes without a second copy.</p>
    <div id="ha-lan" hidden><div class="ha-fields">
      ${field('vip','Floating IP / prefix','10.80.0.20/24','disabled')}
      ${field('vrid','VRRP group','51','type="number" min="1" max="255" value="51" disabled')}
    </div>
    <p>Use three independent hosts on one private subnet. Reserve a free address and a unique VRRP group. Allow IP protocol 112 between A and B.</p>
    <label class="inline"><input type="checkbox" name="confirmed" disabled required> My network allows a floating IP to move between A and B.</label></div></fieldset>
    <div class="actions"><button class="primary" ${preview()?'disabled':''}>Review setup</button><small role="status">${preview()?'Sign in as a platform administrator to validate a plan.':'Checks addresses only. No deployment changes.'}</small></div>
    </div><div id="ha-review" hidden></div></form>`;
}

function haReview(p) {
  const command=`sudo sh stratum.run --ha-init --nodes ${p.nodes} --host ${p.host} --networks ${p.networks}` +
    (p.vip ? ` --vip ${p.vip} --vrid ${p.vrid}` : '');
  const edges=p.nodes.split(',').slice(0,2).map(escapeText).join(' and ');
  const copy=(value)=>`<div class="ha-command"><code>${escapeText(value)}</code><button type="button" data-ha-copy>Copy</button></div>`;
  return `<div class="actions"><button type="button" id="ha-edit">Edit addresses</button><span class="badge online">Address checks passed</span></div>
    <p>Copy the same verified stratum.run file to each fresh Linux host. These steps create a new cluster. They do not migrate your existing inventory, users or connector keys.</p>
    <h3>1 &nbsp; Generate once on A</h3>${copy(command)}
    <h3>2 &nbsp; Transfer the matching files privately</h3>
    <p>On A, keep <code>/opt/stratum/ha-secrets/a</code> in place. Transfer only the matching folder (including the hidden <code>.env</code> and <code>cluster-ca.pem</code>) to <code>/secure/b</code> on B and <code>/secure/c</code> on C. Keep an encrypted offline copy of all three folders.</p>
    ${table(['Host','Private address','Folder','Services'],p.nodes.split(',').map((ip,i)=>[
      'ABC'[i],escapeText(ip),'ha-secrets/'+'abc'[i],i===2?(p.vip?'Database + quorum':'Quorum witness only'):'App + proxy + database + quorum']))}
    <h3>3 &nbsp; Start C, then A and B in parallel</h3>
    ${[2,0,1].map(i=>`<p>Host ${'ABC'[i]} · ${escapeText(p.nodes.split(',')[i])}</p>${copy('sudo sh stratum.run --ha-bundle '+['/opt/stratum/ha-secrets/a','/secure/b','/secure/c'][i])}`).join('')}
    <p>Once healthy, create an administrator on A.</p>
    ${copy('cd /opt/stratum && sudo ./stratumctl admin')}
    <h3>4 &nbsp; Verify before switching traffic</h3>
    ${!p.vip ? `<p>Check <b>Settings → Cluster</b> for one active app, one standby and one streaming replica. Publish <b>${escapeText(p.host)}</b> with both A records pointing to ${edges} for site TLS on 443. Exclude C. For the console, put TLS in front of both private upstreams on port 8080. Use health-checked DNS or an existing redundant frontend to remove unreachable endpoints. See <code>docs/ha.md</code>.</p>` :
    `<p>Check <b>Settings → Cluster</b> for one active app, one standby and two streaming replicas. Put TLS in front of the private console at <code>${escapeText(p.vip.split('/')[0])}:8080</code>. Point <b>${escapeText(p.host)}</b> to the floating IP for connectors on TCP 443. See <code>docs/ha.md</code> for firewall and failover checks.</p>`}
    <div class="actions"><button type="button" id="ha-download">Download instructions</button>
    <button type="button" data-settings-tab="cluster" class="primary">View cluster</button></div>`;
}

$('settings-view').addEventListener('change',e=>{
  if(!e.target.matches('#ha-setup [name=mode]')) return;
  const lan=e.target.value==='vip', fields=e.target.form.elements;
  $('ha-routed').hidden=lan;
  $('ha-lan').hidden=!lan;
  for(const key of ['vip','vrid','confirmed']) fields[key].disabled=!lan;
  fields.c.parentElement.firstChild.textContent=lan?'Host C · Database':'C · Witness VM';
  fields.b.placeholder=lan?'10.80.0.12':'10.81.0.12';
  fields.c.placeholder=lan?'10.80.0.13':'10.82.0.13';
});
$('settings-view').addEventListener('input',e=>{
  const db = e.target.closest('#db-connect');
  if (db) {
    db.dataset.dirty = '1';
    // A changed setting needs a new test before the switch.
    dbTest = null;
    db.querySelector('.primary').disabled = true;
    $('db-results').innerHTML = '';
  }
  const note=e.target.closest('#ha-setup')?.querySelector('[role=status][data-error]');
  if(note) { note.textContent=''; delete note.dataset.error }
});
$('settings-view').addEventListener('submit',async e=>{
  if(e.target.id!=='ha-setup') return;
  e.preventDefault();
  const form=e.target, data=new FormData(form), button=form.querySelector('.primary'), note=form.querySelector('[role=status]');
  const input=$('ha-inputs'),review=$('ha-review');
  const request={nodes:['a','b','c'].map(k=>data.get(k).trim()).join(','),vip:(data.get('vip')||'').trim(),
    host:data.get('host'),networks:data.get('networks'),vrid:Number(data.get('vrid')||51)};
  button.disabled=true;
  delete note.dataset.error;
  note.textContent='Checking addresses…';
  try {
    const plan=await api('system/ha/plan',request);
    if(!plan || !form.isConnected || JSON.stringify([...new FormData(form)])!==JSON.stringify([...data])) return;
    review.innerHTML=haReview(plan);
    input.hidden=true;
    review.hidden=false;
    $('ha-edit').focus();
    note.textContent='';
  } catch(err) { note.dataset.error=''; note.textContent=err.message }
  finally { button.disabled=false; if(note.textContent==='Checking addresses…') note.textContent='' }
});
$('settings-view').addEventListener('click',async e=>{
  if(e.target.closest('#ha-edit')) {
    $('ha-review').hidden=true;
    $('ha-inputs').hidden=false;
    $('ha-setup').elements.a.focus();
  }
  const copy=e.target.closest('[data-ha-copy]');
  if(copy) {
    const code=copy.previousElementSibling;
    try { await navigator.clipboard.writeText(code.textContent); copy.textContent='Copied' }
    catch { window.getSelection().selectAllChildren(code); copy.textContent='Select & copy' }
  }
  if(e.target.closest('#ha-download')) {
    const content=[...$('ha-review').querySelectorAll('h3,p,tr,.ha-command code')].map(el=>el.innerText).join('\n\n');
    const link=document.createElement('a');
    link.href=URL.createObjectURL(new Blob([content],{type:'text/plain'}));
    link.download='stratum-ha-setup.txt';
    link.click();
    setTimeout(()=>URL.revokeObjectURL(link.href),1000);
  }
});

function openLocalAISettings() {
  if (!platformAdmin || !accessible('settings')) return;
  settingsTab = 'local-ai';
  navigate('settings');
}

function settingsPage() {
  // Preserve the form, focus and reviewed plan across inventory refreshes.
  if (settingsTab==='ha' && $('ha-setup')) return;
  if (settingsTab==='local-ai' && $('local-ai-root')) return;
  const tabs = `<div class="settings-tabs" role="tablist" aria-label="Settings">${settingsTabs.map(([id,name])=>
    `<button role="tab" data-settings-tab="${id}" aria-selected="${settingsTab===id}">${name}</button>`).join('')}</div>`;
  if (settingsTab==='local-ai') {
    draw('settings-view', tabs + '<section id="local-ai-root" aria-label="Local AI"></section>');
    $('settings-view').querySelector('[data-settings-tab="local-ai"]').scrollIntoView({block:'nearest',inline:'nearest'});
    localAISettings($('local-ai-root'));
    return;
  }
  if (['logging','authentication','cluster','writes','api','ha'].includes(settingsTab)) {
    if (settingsTab==='api') {
      // Redraw only when the data changes, so a half-filled form survives refreshes.
      readApiAccess();
      const key = JSON.stringify([apiInfo,apiNote,apiShown]);
      if (key===apiDrawn && $('api-access')) return;
      apiDrawn = apiInfo ? key : '';
    }
    draw('settings-view',tabs + (settingsTab==='ha' ? haSetup() : settingsTab==='logging' ? loggingTab() : settingsTab==='cluster' ? clusterTab() : settingsTab==='writes' ? writesTab() : settingsTab==='api' ? apiTab() : authenticationTab()));
    return;
  }
  readUpdates();
  const u = updateInfo;
  const simulated = preview();
  if (!u) {
    draw('settings-view',`${tabs}<div class="panel">${updateError ? empty('warning','Settings unavailable',updateError) : empty('sync','Loading settings','')}</div>`);
    return;
  }
  const busy = updateBusy || u.pending || ['running','rolling back'].includes(u.run?.state);
  const can = u.enabled && !simulated && platformAdmin;
  const note = simulated && settingsTab==='updates' ? `<p class="view-note">${icon('shield')}<span>Simulated update status. Updates need the Stratum server and the updater service.</span></p>` : '';
  const body = settingsTab==='backups' ? backupsTab(u) : settingsTab==='database' ? databaseTab(u) : updatesTab(u,can,busy);
  // Keep an open select or the rollback list steady while the page refreshes.
  if (settingsTab==='updates' && document.activeElement?.closest?.('#update-preferences')) return;
  // A half-filled connection form survives refreshes: only the status above it is redrawn.
  if (settingsTab==='database' && $('db-connect')?.dataset.dirty && $('db-status')) {
    const box = document.createElement('div');
    box.innerHTML = body;
    if (box.querySelector('#db-connect')) { $('db-status').replaceWith(box.querySelector('#db-status')); return }
  }
  draw('settings-view',`${tabs}${note}${body}`);
}

$('settings-view').addEventListener('click',async e=>{
  const tab = e.target.closest('[data-settings-tab]');
  if (tab) {
    settingsTab = tab.dataset.settingsTab;
    settingsNote = '';
    if (settingsTab==='logging') readLogging(true);
    if (settingsTab==='cluster') readCluster(true);
    if (settingsTab==='database') { dbTest = null; dbNote = ''; readDatabase(true) }
    if (settingsTab==='api') { apiShown = null; apiDrawn = ''; readApiAccess(true) }
    if (settingsTab==='authentication') { authNote = ''; authTests = {}; authView = null; readAuthentication(true) }
    settingsPage();
    $('settings-view').querySelector(`[data-settings-tab="${settingsTab}"]`)?.focus();
    return;
  }
  if (e.target.closest('#db-test')) {
    const form = $('db-connect'), status = form.querySelector('[role=status]'), box = $('db-results');
    if (!form.reportValidity()) return;
    status.textContent = 'Testing…'; box.innerHTML = '';
    try {
      dbTest = await api('settings/database/test',databaseForm(form));
      if (!form.isConnected) return;
      status.textContent = !dbTest.ok ? 'The test found a problem' : dbTest.same ? 'Ready. This database already holds this installation.' : 'Ready. The database is empty and can be prepared.';
      box.innerHTML = dbChecks(dbTest.checks);
      form.querySelector('.primary').disabled = !dbTest.ok;
    } catch(err) { status.textContent = err.message }
    return;
  }
  if (e.target.closest('#db-mirror')) {
    const button = e.target.closest('#db-mirror');
    button.disabled = true;
    try { dbInfo = await api('settings/database/mirror',{}); button.textContent = 'Refreshing within a few seconds' }
    catch(err) { button.textContent = err.message }
    return;
  }
  if (e.target.closest('#log-test')) {
    const form = $('log-settings');
    logNote = 'Testing…'; logResults = null;
    const status = form.querySelector('[role=status]'), box = $('log-results');
    status.textContent = 'Testing…'; box.innerHTML = '';
    try {
      const result = await api('settings/logging/test',loggingForm(form));
      status.textContent = result.ok ? 'Test passed. Save to use these settings.' : 'Test found a problem';
      box.innerHTML = logResultList(result);
    } catch(err) { status.textContent = err.message }
    return;
  }
  const clusterCopy = e.target.closest('[data-cluster-copy]');
  if (clusterCopy) {
    navigator.clipboard?.writeText(clusterCopy.dataset.clusterCopy);
    clusterCopy.lastChild.textContent = 'Copied';
    return;
  }
  if (e.target.closest('#cluster-add')) {
    clusterBusy = true; settingsPage();
    try { clusterCode = await api('system/cluster/code',{}); clusterNote = '' }
    catch(err) { clusterNote = err.message }
    clusterBusy = false; readCluster(true);
    return;
  }
  const removing = e.target.closest('[data-cluster-remove]');
  if (removing) {
    const node = removing.dataset.clusterRemove;
    if (!confirm(`Remove ${node} from the cluster?\n\nDo this only for an instance that is shut down for good. To bring it back later, join it again with a new code.`)) return;
    try { await api('system/cluster/remove',{node}); clusterNote = '' }
    catch(err) { clusterNote = err.message }
    readCluster(true);
    return;
  }
  const copied = e.target.closest('.update-card [data-copy]');
  if (copied) {
    navigator.clipboard?.writeText(copied.dataset.copy);
    copied.lastChild.textContent = 'Copied';
    return;
  }
  if (e.target.closest('.update-last > summary')) {
    lastOpen = !e.target.closest('.update-last').open;
    return;
  }
  if (e.target.closest('#rollback-panel > summary')) {
    rollbackOpen = !$('rollback-panel').open;
    return;
  }
  if (e.target.closest('#rollback-more')) {
    allVersions = true;
    settingsPage();
    return;
  }
  const back = e.target.closest('[data-rollback]');
  if (back && updateInfo) {
    const v = (updateInfo.versions || []).find(x=>x.commit===back.dataset.rollback);
    if (!v || !v.allowed) return;
    const name = `${v.commit.slice(0,12)} (“${v.subject}”)`;
    const restore = Boolean(v.undo?.length);
    const question = restore
      ? `Roll back to ${name}?\n\nThis version came before database changes ${v.undo.join(', ')}. To go back, Stratum restores the backup ${v.backup}${v.backup_stamp ? ' from '+date(v.backup_stamp) : ''}.\n\nEverything changed after that backup is lost: devices, sites, people, settings, audit entries and history added or changed since then.\n\nA backup of the current database is taken first and kept under Backups. Monitoring pauses for a few minutes and site connectors switch to the same version.`
      : `Roll back to ${name}?\n\nMonitoring pauses while Stratum backs up the database, switches to that version, rebuilds and checks it. Your data stays as it is. Site connectors switch to the same version. If a check fails, the current version comes back.`;
    if (!confirm(question)) return;
    if (restore && !confirm(`Restore the backup and lose the changes made since ${v.backup_stamp ? date(v.backup_stamp) : 'it was taken'}? This is the last confirmation.`)) return;
    updateBusy = true;
    settingsPage();
    try {
      await api('system/update/rollback',{commit:v.commit,restore});
      updateError = '';
    } catch(err) {
      updateError = err.message;
    } finally {
      updateBusy = false;
      readUpdates(true);
    }
    return;
  }
  const button = e.target.closest('#update-check,#update-apply');
  if (!button || !updateInfo) return;
  const apply = button.id === 'update-apply';
  const target = updateInfo.available;
  if (apply && !confirm(`Update Stratum now?\n\nThe new version is built first while monitoring keeps running. Then Stratum stops for a minute or two, backs up the database, starts the new version and checks it. If any check fails, the backup and the current version come back by themselves.`)) return;
  updateBusy = true;
  settingsPage();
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
// Update preferences save as soon as a choice changes.
$('settings-view').addEventListener('change',async e=>{
  const form = e.target.closest('#update-preferences');
  if (!form) return;
  const data = new FormData(form);
  const choice = {check_hours:Number(data.get('check_hours')),keep:Number(data.get('keep'))};
  e.target.blur();
  try {
    const saved = await api('system/update/settings',choice);
    updateInfo = {...updateInfo,preferences:saved};
    settingsNote = 'Saved';
  } catch(err) {
    settingsNote = err.message;
  }
  settingsPage();
});
$('settings-view').addEventListener('submit',async e=>{
  if (e.target.id === 'log-settings') {
    e.preventDefault();
    try { logInfo = await api('settings/logging',loggingForm(e.target)); logNote = 'Saved. Services switch within 30 seconds.'; logResults = null }
    catch(err) { logNote = err.message }
    document.activeElement?.blur();
    settingsPage();
    return;
  }
  if (e.target.id === 'db-connect') {
    e.preventDefault();
    const form = e.target, status = form.querySelector('[role=status]'), button = form.querySelector('.primary');
    if (!dbTest?.ok || dbBusy) return;
    const what = dbTest.same ? 'This database already holds this installation\'s data. Stratum will bring it up to date and switch to it.' : 'Stratum will build its tables on the new database, copy everything, and switch to it.';
    if (!confirm(`${what}\n\nMonitoring keeps running. Changes pause for a few seconds at the end. The onboard database stays as the fallback.\n\nPrepare and switch now?`)) return;
    dbBusy = true; button.disabled = true; status.textContent = 'Starting…';
    try { dbInfo = await api('settings/database/connect',databaseForm(form)); dbTest = null; dbNote = '' }
    catch(err) { dbNote = err.message; status.textContent = err.message; button.disabled = false; dbBusy = false; return }
    dbBusy = false;
    delete form.dataset.dirty;
    settingsPage();
    return;
  }
  if (e.target.id === 'update-preferences') e.preventDefault();
});
// Arrow keys move between the Settings tabs.
$('settings-view').addEventListener('keydown',e=>{
  const tab = e.target.closest('[data-settings-tab]');
  if (!tab || !['ArrowLeft','ArrowRight'].includes(e.key)) return;
  const ids = settingsTabs.map(([id])=>id);
  const next = ids[(ids.indexOf(settingsTab) + (e.key==='ArrowRight' ? 1 : ids.length - 1)) % ids.length];
  $('settings-view').querySelector(`[data-settings-tab="${next}"]`).click();
});
// Follow a running update every few seconds. Reads are throttled in readUpdates().
setInterval(()=>{ if (page==='settings' && ['updates','cluster','database'].includes(settingsTab) && !$('shell').hidden && !document.hidden) settingsPage() },3000);
