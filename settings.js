const UPDATER_COMMAND = 'cd /opt/stratum && sudo ./stratumctl updates on';
// Settings for platform administrators: in-app updates and rollbacks, backups and the database.
// The API only reads status and queues requests. The opt-in updater service does the work.
const updateStates = {queued:['pending','Queued'],running:['partial','Running'],'rolling back':['stale','Rolling back'],
  succeeded:['online','Updated'],'rolled back':['stale','Rolled back'],'rollback failed':['error','Rollback failed'],
  failed:['error','Not started'],interrupted:['error','Interrupted']};
// A rollback run reuses the update states, but its own outcome reads differently:
// "rolled back" there means the earlier version failed and the current one came back.
const rollbackStates = {succeeded:['online','Rolled back'],'rolled back':['stale','Kept current version'],
  'rollback failed':['error','Undo failed'],running:['partial','Rolling back']};
const checkChoices = [[0,'Only when I check'],[6,'Every 6 hours'],[24,'Daily'],[168,'Weekly']];
const keepChoices = [1,3,5,10,20];
const settingsTabs = [['updates','Updates'],['backups','Backups'],['database','Database'],['logging','Logging'],['authentication','Authentication'],['cluster','Cluster'],['ha','HA setup']];
let settingsTab = 'updates', updateInfo = null, allVersions = false, updateError = '', updateRead = 0, updateBusy = false, settingsNote = '';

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
  }).finally(()=>{ if (page==='settings') settingsPage() });
}
const shortCommit = sha => sha ? `<code class="mono">${escapeText(sha.slice(0,12))}</code>` : '—';
const facts = rows => `<dl class="settings-facts">${rows.map(([k,v])=>`<div><dt>${k}</dt><dd>${v}</dd></div>`).join('')}</dl>`;
const megabytes = size => (size/1048576).toFixed(1) + ' MB';

function updatesTab(u, can, busy) {
  const run = u.run || null;
  const summary = `<section class="panel update-summary">${facts([
      ['Running version',u.current ? `${shortCommit(u.current.commit)} <span>${escapeText(u.current.subject)}</span>` : '—'],
      ['Update source',escapeText(u.source || '—')],
      ['Last checked',u.checked ? date(u.checked) : 'Not yet'],
      ['Updater service',u.enabled ? '<span class="badge online">Running</span>' : '<span class="badge stale">Not running</span>']])}
    <div class="actions">
      <button id="update-check" ${can && !busy ? '' : 'disabled'}>${icon('sync')}Check now</button>
      <button id="update-apply" class="primary" ${can && !busy && u.available ? '' : 'disabled'}>${icon('arrow')}${busy ? 'Update in progress' : 'Update now'}</button>
      <button id="update-rollback" ${(u.versions || []).length ? '' : 'disabled'}>${icon('history')}Roll back…</button>
    </div></section>`;
  const available = u.available ? `<section class="panel"><div class="panel-title"><h2>Available update</h2>
      <span class="count">${formatCount(u.commits?.length || 0)} changes</span></div>
      ${table(['Change','Author','Date','Commit'],(u.commits || []).map(c=>[escapeText(c.subject),escapeText(c.author),
        c.stamp ? date(c.stamp) : '—',shortCommit(c.commit)]))}</section>`
    : !u.enabled && !preview() ? `<section class="panel">${empty('warning','In-app updates are off',
      'On the server run: '+UPDATER_COMMAND+'. It asks once for a read-only GitHub token, starts the updater and this page fills in.')}</section>`
    : u.reason && u.reason!=='up to date' ? `<section class="panel">${empty('warning','Could not check for updates',
      u.reason+(/username|password|authentication|terminal prompts|could not read|403|not found/i.test(u.reason)
        ? ' GitHub refused the download. On the server run: '+UPDATER_COMMAND+' to save a read-only token.' : ''))}</section>`
    : `<section class="panel">${empty('check','Stratum is up to date','The running version matches the update branch.')}</section>`;
  const versions = u.versions || [];
  const shown = allVersions ? versions : versions.slice(0,8);
  const older = `<section class="panel" id="rollback-panel"><div class="panel-title"><h2>Roll back</h2>
      <span class="count">${formatCount(versions.length)} earlier versions</span></div>
      <p class="view-note">${icon('history')}<span>Go back to an earlier version of this branch. A backup of the current database is taken first. Versions that came before a database change restore the backup taken at that point, and changes made since are lost. Site connectors follow central to the same version. To go forward again, use <b>Update now</b>.</span></p>
      ${versions.length ? table(['Version','Date','Commit','Database',''],shown.map(v=>[escapeText(v.subject),
        v.stamp ? date(v.stamp) : '—',shortCommit(v.commit),
        `<span class="badge ${!v.allowed ? 'error' : v.undo?.length ? 'stale' : 'online'}">${!v.allowed ? 'Not possible' : v.undo?.length ? 'Restores a backup' : 'Kept as is'}</span><small class="observation-why">${escapeText(v.note || '')}</small>`,
        `<button class="link" data-rollback="${escapeText(v.commit)}" ${can && !busy && v.allowed ? '' : 'disabled'}>Roll back</button>`]))
        : empty('history','No earlier versions','Earlier versions of this branch appear here once the updater has read the checkout.')}
      ${versions.length > shown.length ? `<button class="link" id="rollback-more">Show all ${formatCount(versions.length)}</button>` : ''}</section>`;
  const steps = run ? `<ol class="update-steps">${run.steps.map(s=>{
      const tone = s.state==='passed' ? 'online' : s.state==='failed' ? 'error' : 'partial';
      return `<li class="${tone}"><span class="health-dot"></span><b>${escapeText(s.name)}</b><small>${escapeText(s.detail || '')}</small></li>`;
    }).join('')}</ol>` : '';
  const back = run?.action==='rollback';
  const [tone,label] = (back && rollbackStates[run?.state]) || updateStates[run?.state] || ['pending','—'];
  const last = run ? `<section class="panel"><div class="panel-title"><h2>${back ? 'Last rollback' : 'Last update'}</h2><span class="badge ${tone}">${label}</span>
      <small class="topology-meta">${escapeText(run.actor || '')} · ${run.started ? date(run.started) : ''}</small></div>
      <p class="update-route">${shortCommit(run.from)} → ${shortCommit(run.to)}</p>
      ${run.error ? `<p class="alert">${escapeText(run.error)}</p>` : ''}${steps}</section>`
    : `<section class="panel">${empty('history','No updates yet','Each update and its checks will be listed here.')}</section>`;
  const p = u.preferences || {check_hours:6,keep:5};
  const options = (list,value) => list.map(([v,text])=>`<option value="${v}" ${Number(value)===v ? 'selected' : ''}>${text}</option>`).join('');
  const kept = `<section class="panel settings-safety"><div class="panel-title"><h2>How your data is kept</h2></div><ul>
      <li>${icon('check')}<span><b>Checked first.</b> The database must pass an integrity check before anything changes.</span></li>
      <li>${icon('shield')}<span><b>Backed up.</b> The database and key are saved with checksums before the new code is installed.</span></li>
      <li>${icon('ports')}<span><b>Compared after.</b> Accounts, organizations, sites, devices, connectors and the audit log must keep every row.</span></li>
      <li>${icon('history')}<span><b>Rolled back.</b> If any check fails, the backup and the previous version are restored automatically.</span></li>
    </ul></section>`;
  const preferences = `<section class="panel"><div class="panel-title"><h2>Preferences</h2></div>
    <form id="update-preferences" class="settings-form">
      <label>Check for updates<select name="check_hours" ${can ? '' : 'disabled'}>${options(checkChoices,p.check_hours)}</select></label>
      <label>Backups to keep<select name="keep" ${can ? '' : 'disabled'}>${options(keepChoices.map(n=>[n,String(n)]),p.keep)}</select></label>
      <div class="actions"><button class="primary" ${can ? '' : 'disabled'}>Save</button><small role="status">${escapeText(settingsNote)}</small></div>
      <p>Updates are never installed automatically. A check only shows what is available.</p>
    </form></section>`;
  return `${summary}${updateError ? `<p class="alert">${escapeText(updateError)}</p>` : ''}${available}${older}
    <div class="update-grid">${last}<div class="settings-stack">${kept}${preferences}</div></div>`;
}

function backupsTab(u) {
  const list = u.backups || [];
  return `<section class="panel"><div class="panel-title"><h2>Backups</h2><span class="count">${formatCount(list.length)}</span></div>
    ${list.length ? table(['Backup','Taken','Version','Size'],list.map(b=>[`<span class="mono">${escapeText(b.name)}</span>`,
      b.stamp ? date(b.stamp) : '—',shortCommit(b.commit),megabytes(b.size)]))
      : empty('shield','No backups yet','A backup of the database and key is taken before every update.')}</section>
    <p class="view-note">${icon('shield')}<span>Backups stay in the state volume under /state/backups, readable only by the updater. The newest ${escapeText(String(u.preferences?.keep || 5))} are kept. To restore one by hand, follow docs/updates.md.</span></p>`;
}

function databaseTab(u) {
  const d = u.database || {};
  const engine = d.engine==='postgresql' ? (d.bundled ? 'Bundled PostgreSQL' : 'External PostgreSQL') : d.engine==='sqlite' ? 'SQLite' : '—';
  const next = d.engine==='postgresql' && !d.bundled
    ? empty('check','Using an external database','Back it up with your database provider as well. Updates also save their own copy before installing.')
    : empty('arrow','Move to an external database','When this installation grows, run ./stratumctl move-database in the install folder. It copies and verifies every table before switching and leaves the current data untouched.');
  return `<section class="panel settings-database">${facts([
      ['Database',escapeText(engine)],
      ['Location',escapeText(d.location || '—')],
      ['Schema',d.schema ? `Migration ${escapeText(d.schema)} <span>${formatCount(d.migrations)} applied</span>` : '—'],
      ['Encryption key',d.key==='environment' ? 'STRATUM_KEY in .env' : d.key ? 'Key file in the state volume' : '—']])}</section>
    <section class="panel">${next}</section>`;
}

// Cluster: active and standby roles, database, polling backlog, connectors and resources (cluster.py).
let clusterInfo = null, clusterNote = '', clusterRead = 0;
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
  const [tone,label] = {active:['online','Active'],standby:['online','Standby'],starting:['partial','Starting'],
    unavailable:['error','Unavailable'],silent:['stale','No heartbeat']}[role] || ['pending',escapeText(role)];
  return `<span class="badge ${tone}">${label}</span>`;
};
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
  const roles = c.ha?.enabled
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
  return `<p class="view-note">${icon('shield')}<span>Failover, replication problems and degraded service are also written to the System log as cluster events (IDs 1900–1905) and forwarded with your log destinations.</span></p>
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

// Authentication: single sign-on with Duo (SAML) or Microsoft Entra ID (OpenID Connect),
// group mappings to organization, site and tag access, and the local break-glass sign-in (sso.py).
let authInfo = null, authEdit = null, authNote = '', authTests = {};
const authLevels = [['platform','Platform administrator'],['organization','Organization'],['site','Site'],['tag','Site tag']];
const authPrivileges = [['full','Full'],['read','Read-only'],['monitor','Monitor-only']];
function readAuthentication(force=false) {
  if (authInfo && !force) return;
  api('settings/authentication').then(data=>{ authInfo = data; authEdit = authDraft(data) })
    .catch(err=>{ authNote = err.message })
    .finally(()=>{ if (page==='settings' && settingsTab==='authentication') settingsPage() });
}
function authDraft(info) {
  const d = info.duo, e = info.entra;
  return {local:info.local,
    duo:{enabled:d.enabled,label:d.label,idp_entity_id:d.idp_entity_id,sso_url:d.sso_url,certificate:'',metadata_xml:'',
      username_attribute:d.username_attribute,groups_attribute:d.groups_attribute,mappings:structuredClone(d.mappings || [])},
    entra:{enabled:e.enabled,label:e.label,tenant_id:e.tenant_id,client_id:e.client_id,client_secret:'',
      username_claim:e.username_claim,mappings:structuredClone(e.mappings || [])}};
}
function authMappings(provider, rows, orgs) {
  const opt = (list,value) => list.map(([v,t])=>`<option value="${escapeText(v)}" ${String(value)===String(v) ? 'selected' : ''}>${escapeText(t)}</option>`).join('');
  const groupHint = provider==='entra' ? 'Group object ID or app role' : 'Duo group name';
  const body = rows.map((m,i)=>{
    const org = orgs.find(o=>o.id===m.tenant) || orgs[0] || {sites:[],tags:[]};
    const k = name => `data-map="${provider}" data-i="${i}" data-k="${name}"`;
    const target = m.level==='site' ? `<select ${k('target')} aria-label="Site"><option value="">Choose a site</option>${opt(org.sites.map(s=>[s,s]),m.target)}</select>`
      : m.level==='tag' ? `<input ${k('target')} list="auth-tags-${escapeText(org.id || '')}" maxlength="32" value="${escapeText(m.target || '')}" placeholder="Tag" aria-label="Site tag">`
      : '<span class="muted">—</span>';
    const privileges = m.level==='organization' ? authPrivileges.slice(0,2) : authPrivileges;
    return `<tr><td><input ${k('group')} required maxlength="256" value="${escapeText(m.group || '')}" placeholder="${groupHint}" aria-label="Group"></td>
      <td><select ${k('level')} aria-label="Access level">${opt(authLevels,m.level)}</select></td>
      <td>${m.level==='platform' ? '<span class="muted">All organizations</span>' : `<select ${k('tenant')} aria-label="Organization">${opt(orgs.map(o=>[o.id,o.name]),m.tenant)}</select>`}</td>
      <td>${target}</td>
      <td>${m.level==='platform' ? '<span class="badge online">Full</span>' : `<select ${k('privilege')} aria-label="Privilege">${opt(privileges,m.privilege)}</select>`}</td>
      <td><button type="button" class="icon" data-map-remove="${provider}" data-i="${i}" aria-label="Remove mapping">${icon('close')}</button></td></tr>`;
  }).join('');
  const lists = orgs.map(o=>`<datalist id="auth-tags-${escapeText(o.id)}">${o.tags.map(t=>`<option value="${escapeText(t)}">`).join('')}</datalist>`).join('');
  return `<div class="auth-mappings"><h3>Access by group</h3>
    <p>Each sign-in replaces the person's access with what their groups give here. The highest privilege wins. People with no matching group cannot sign in.</p>
    ${rows.length ? `<table><thead><tr><th>Group</th><th>Gives</th><th>Organization</th><th>Site or tag</th><th>Privilege</th><th></th></tr></thead><tbody>${body}</tbody></table>` : ''}
    ${lists}<button type="button" data-map-add="${provider}">${icon('plus')}Add mapping</button></div>`;
}
function copyFact(label, value) {
  return `<div><dt>${label}</dt><dd><code class="mono">${escapeText(value)}</code><button type="button" class="icon" data-copy="${escapeText(value)}" aria-label="Copy ${label}">${icon('copy')}</button></dd></div>`;
}
function authenticationTab() {
  if (preview()) return `<section class="panel">${empty('lock','Authentication settings need the Stratum server','')}</section>`;
  if (!authInfo || !authEdit) { readAuthentication(); return `<section class="panel">${empty('sync','Loading authentication settings',authNote)}</section>` }
  const info = authInfo, a = authEdit, u = info.urls, orgs = info.organizations;
  const state = p => !a[p].enabled ? '<span class="badge stale">Off</span>' : info.status[p].ready ? '<span class="badge online">On</span>' : '<span class="badge error">Incomplete</span>';
  const test = p => authTests[p] ? `<small class="${authTests[p].ok ? 'auth-ok' : 'auth-bad'}">${escapeText(authTests[p].detail)}</small>` : '';
  const cert = info.duo.certificate;
  const certText = cert ? `Saved: ${cert.subject}, expires ${cert.expires ? new Date(cert.expires*1000).toLocaleDateString() : '—'}. Paste a new one to replace it.` : 'Paste the certificate Duo shows (PEM or the text between the BEGIN and END lines)';
  const warnings = info.warnings.map(w=>`<p class="alert">${escapeText(w)}</p>`).join('');
  return `<p class="view-note">${icon('lock')}<span>Let people sign in with Duo or Microsoft Entra ID. Their groups decide their access, using the same Full, Read-only and Monitor-only privileges as Administrators. Local Stratum accounts keep working as the break-glass sign-in.</span></p>
  ${warnings}
  <form id="auth-settings" class="settings-stack" autocomplete="off">
    <section class="panel"><div class="panel-title"><h2>Duo (SAML 2.0)</h2>${state('duo')}<small class="topology-meta">${formatCount(info.status.duo.accounts)} accounts</small></div>
      <div class="settings-form">
        <p>In the Duo Admin Panel, protect a <b>Generic SAML Service Provider</b> application and enter these values. Leave assertion encryption off, keep signing on, and add a <b>groups</b> attribute (Map attributes or Role attributes) with the Duo groups to map below.</p>
        <dl class="settings-facts auth-facts">${copyFact('Entity ID',u.duo_entity_id)}${copyFact('Assertion Consumer Service (ACS) URL',u.duo_acs)}${copyFact('Service Provider Login URL',u.duo_login)}</dl>
        <label class="inline"><input type="checkbox" name="duo.enabled" ${a.duo.enabled ? 'checked' : ''}> Offer Sign in with Duo</label>
        <label>Button label<input name="duo.label" maxlength="40" value="${escapeText(a.duo.label)}"></label>
        <label class="wide">Duo metadata XML (optional)<textarea name="duo.metadata_xml" rows="3" placeholder="Paste the SAML metadata Duo shows to fill in the three fields below">${escapeText(a.duo.metadata_xml || '')}</textarea></label>
        <label>Duo Entity ID<input name="duo.idp_entity_id" maxlength="512" value="${escapeText(a.duo.idp_entity_id)}" placeholder="https://sso-….sso.duosecurity.com/saml2/sp/…/metadata"></label>
        <label>Duo Single Sign-On URL<input name="duo.sso_url" maxlength="1024" value="${escapeText(a.duo.sso_url)}" placeholder="https://sso-….sso.duosecurity.com/saml2/sp/…/sso"></label>
        <label class="wide">Signing certificate<textarea name="duo.certificate" rows="3" placeholder="${escapeText(certText)}">${escapeText(a.duo.certificate || '')}</textarea></label>
        <label>Username attribute<input name="duo.username_attribute" maxlength="256" value="${escapeText(a.duo.username_attribute)}" placeholder="Blank uses the NameID (for example email)"></label>
        <label>Groups attribute<input name="duo.groups_attribute" maxlength="256" value="${escapeText(a.duo.groups_attribute)}"></label>
        <div class="actions"><button type="button" data-auth-test="duo">Check settings</button>${test('duo')}</div>
      </div>${authMappings('duo',a.duo.mappings,orgs)}</section>
    <section class="panel"><div class="panel-title"><h2>Microsoft Entra ID (OpenID Connect)</h2>${state('entra')}<small class="topology-meta">${formatCount(info.status.entra.accounts)} accounts</small></div>
      <div class="settings-form">
        <p>In Entra ID, add an <b>App registration</b> for this tenant only, add a <b>Web</b> redirect URI, create a client secret, and under Token configuration add the <b>groups</b> claim (Security groups, Group ID). Map group object IDs or app role values below.</p>
        <dl class="settings-facts auth-facts">${copyFact('Redirect URI (Web)',u.entra_redirect)}</dl>
        <label class="inline"><input type="checkbox" name="entra.enabled" ${a.entra.enabled ? 'checked' : ''}> Offer Sign in with Microsoft</label>
        <label>Button label<input name="entra.label" maxlength="40" value="${escapeText(a.entra.label)}"></label>
        <label>Directory (tenant) ID<input name="entra.tenant_id" maxlength="255" value="${escapeText(a.entra.tenant_id)}" placeholder="00000000-0000-0000-0000-000000000000"></label>
        <label>Application (client) ID<input name="entra.client_id" maxlength="64" value="${escapeText(a.entra.client_id)}" placeholder="00000000-0000-0000-0000-000000000000"></label>
        <label>Client secret value<input type="password" name="entra.client_secret" maxlength="2048" autocomplete="new-password" value="${escapeText(a.entra.client_secret || '')}" placeholder="${info.entra.has_secret ? 'Saved. Leave blank to keep it' : 'The secret Value, not its ID'}"></label>
        <label>Username from<select name="entra.username_claim">${[['preferred_username','User principal name (preferred_username)'],['email','Email'],['upn','upn claim']].map(([v,t])=>`<option value="${v}" ${a.entra.username_claim===v ? 'selected' : ''}>${t}</option>`).join('')}</select></label>
        <div class="actions"><button type="button" data-auth-test="entra">Check settings</button>${test('entra')}</div>
      </div>${authMappings('entra',a.entra.mappings,orgs)}</section>
    <section class="panel"><div class="panel-title"><h2>Break-glass sign-in</h2><small class="topology-meta">${formatCount(info.local_admins)} platform administrators with a local password</small></div>
      <div class="settings-form">
        <label class="inline"><input type="radio" name="local" value="everyone" ${a.local==='everyone' ? 'checked' : ''}> Every local account may still sign in with its password</label>
        <label class="inline"><input type="radio" name="local" value="admins" ${a.local==='admins' ? 'checked' : ''}> Only platform administrators may sign in with a password while single sign-on is on</label>
        <p>The password form always stays on the sign-in page. If an identity provider is unavailable and no one can sign in, run <code>docker compose exec api python db.py --sso-off</code> in the install folder to turn single sign-on off.</p>
      </div></section>
    <div class="actions"><button class="primary">Save</button><small role="status">${escapeText(authNote)}</small></div>
  </form>`;
}
function authForm(form) {
  const f = new FormData(form), get = k => f.get(k) ?? '';
  const mappings = p => authEdit[p].mappings.map((m,i)=>{
    const read = k => form.querySelector(`[data-map="${p}"][data-i="${i}"][data-k="${k}"]`)?.value;
    return {group:read('group') ?? m.group, level:read('level') ?? m.level, tenant:read('tenant') ?? m.tenant ?? '',
      target:read('target') ?? m.target ?? '', privilege:read('privilege') ?? m.privilege ?? 'read'};
  });
  return {local:get('local') || 'everyone',
    duo:{enabled:f.has('duo.enabled'),label:get('duo.label'),idp_entity_id:get('duo.idp_entity_id'),sso_url:get('duo.sso_url'),
      certificate:get('duo.certificate'),metadata_xml:get('duo.metadata_xml'),username_attribute:get('duo.username_attribute'),
      groups_attribute:get('duo.groups_attribute'),mappings:mappings('duo')},
    entra:{enabled:f.has('entra.enabled'),label:get('entra.label'),tenant_id:get('entra.tenant_id'),client_id:get('entra.client_id'),
      client_secret:get('entra.client_secret'),username_claim:get('entra.username_claim'),mappings:mappings('entra')}};
}
function authPayload(edit) {
  const clean = m => ({...m, tenant:m.level==='platform' ? '' : m.tenant, target:['site','tag'].includes(m.level) ? m.target : ''});
  return {local:edit.local,
    duo:{...edit.duo, certificate:edit.duo.certificate || null, metadata_xml:edit.duo.metadata_xml || null, mappings:edit.duo.mappings.map(clean)},
    entra:{...edit.entra, client_secret:edit.entra.client_secret || null, mappings:edit.entra.mappings.map(clean)}};
}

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

function settingsPage() {
  // Preserve the form, focus and reviewed plan across inventory refreshes.
  if (settingsTab==='ha' && $('ha-setup')) return;
  if (['logging','authentication','cluster','ha'].includes(settingsTab)) {
    const tabs = `<div class="settings-tabs" role="tablist" aria-label="Settings">${settingsTabs.map(([id,name])=>
      `<button role="tab" data-settings-tab="${id}" aria-selected="${settingsTab===id}">${name}</button>`).join('')}</div>`;
    draw('settings-view',tabs + (settingsTab==='ha' ? haSetup() : settingsTab==='logging' ? loggingTab() : settingsTab==='cluster' ? clusterTab() : authenticationTab()));
    return;
  }
  readUpdates();
  const u = updateInfo;
  const simulated = preview();
  const tabs = `<div class="settings-tabs" role="tablist" aria-label="Settings">${settingsTabs.map(([id,name])=>
    `<button role="tab" data-settings-tab="${id}" aria-selected="${settingsTab===id}">${name}</button>`).join('')}</div>`;
  if (!u) {
    draw('settings-view',`${tabs}<div class="panel">${updateError ? empty('warning','Settings unavailable',updateError) : empty('sync','Loading settings','')}</div>`);
    return;
  }
  const busy = updateBusy || u.pending || ['running','rolling back'].includes(u.run?.state);
  const can = u.enabled && !simulated && platformAdmin;
  const note = simulated ? 'Simulated update status. Updates need the Stratum server and the updater service.' :
    !u.enabled ? 'The updater service is not running. Turn it on from the server with '+UPDATER_COMMAND+'. See docs/updates.md.' :
    'Updating pauses monitoring for a few minutes. Your data is checked, backed up and compared, and the previous version comes back if anything fails.';
  const body = settingsTab==='backups' ? backupsTab(u) : settingsTab==='database' ? databaseTab(u) : updatesTab(u,can,busy);
  draw('settings-view',`${tabs}${settingsTab==='updates' ? `<p class="view-note">${icon('shield')}<span>${escapeText(note)}</span></p>` : ''}${body}`);
}

$('settings-view').addEventListener('click',async e=>{
  const tab = e.target.closest('[data-settings-tab]');
  if (tab) {
    settingsTab = tab.dataset.settingsTab;
    settingsNote = '';
    if (settingsTab==='logging') readLogging(true);
    if (settingsTab==='cluster') readCluster(true);
    if (settingsTab==='authentication') { authNote = ''; authTests = {}; readAuthentication(true) }
    settingsPage();
    $('settings-view').querySelector(`[data-settings-tab="${settingsTab}"]`)?.focus();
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
  const authForm$ = $('auth-settings');
  if (authForm$ && e.target.closest('#auth-settings')) {
    const add = e.target.closest('[data-map-add]'), remove = e.target.closest('[data-map-remove]');
    const copy = e.target.closest('[data-copy]'), check = e.target.closest('[data-auth-test]');
    if (add || remove) {
      authEdit = authForm(authForm$);
      if (add) authEdit[add.dataset.mapAdd].mappings.push({group:'',level:'organization',tenant:authInfo.organizations[0]?.id || '',target:'',privilege:'read'});
      else authEdit[remove.dataset.mapRemove].mappings.splice(Number(remove.dataset.i),1);
      settingsPage();
      return;
    }
    if (copy) { navigator.clipboard?.writeText(copy.dataset.copy); return }
    if (check) {
      const p = check.dataset.authTest;
      authEdit = authForm(authForm$);
      authTests[p] = {ok:true, detail:'Checking the saved settings…'};
      settingsPage();
      try { authTests[p] = await api('settings/authentication/test/' + p, {}) }
      catch (err) { authTests[p] = {ok:false, detail:err.message} }
      settingsPage();
      return;
    }
  }
  if (e.target.closest('#update-rollback')) {
    $('rollback-panel')?.scrollIntoView({behavior:'smooth',block:'start'});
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
  if (apply && !confirm(`Install ${target.slice(0,12)}? Monitoring pauses while Stratum checks and backs up the database, rebuilds and compares your data. If a check fails, the backup and the previous version are restored.`)) return;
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
// Changing what a mapping gives redraws its row with the matching choices.
$('settings-view').addEventListener('change',e=>{
  const field = e.target.closest('[data-map]');
  if (!field || !['level','tenant'].includes(field.dataset.k)) return;
  authEdit = authForm($('auth-settings'));
  const m = authEdit[field.dataset.map].mappings[Number(field.dataset.i)];
  m.target = '';
  if (m.level==='organization' && m.privilege==='monitor') m.privilege = 'read';
  settingsPage();
});
$('settings-view').addEventListener('submit',async e=>{
  if (e.target.id === 'auth-settings') {
    e.preventDefault();
    authEdit = authForm(e.target);
    try {
      authInfo = await api('settings/authentication',authPayload(authEdit));
      authEdit = authDraft(authInfo);
      authNote = 'Saved. Test with the sign-in button in a private window before signing out.';
      authTests = {};
    } catch(err) { authNote = err.message }
    settingsPage();
    return;
  }
  if (e.target.id === 'log-settings') {
    e.preventDefault();
    try { logInfo = await api('settings/logging',loggingForm(e.target)); logNote = 'Saved. Services switch within 30 seconds.'; logResults = null }
    catch(err) { logNote = err.message }
    document.activeElement?.blur();
    settingsPage();
    return;
  }
  if (e.target.id !== 'update-preferences') return;
  e.preventDefault();
  const form = new FormData(e.target);
  const choice = {check_hours:Number(form.get('check_hours')),keep:Number(form.get('keep'))};
  try {
    const saved = await api('system/update/settings',choice);
    updateInfo = {...updateInfo,preferences:saved};
    settingsNote = 'Saved';
  } catch(err) {
    settingsNote = err.message;
  }
  settingsPage();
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
setInterval(()=>{ if (page==='settings' && ['updates','cluster'].includes(settingsTab) && !$('shell').hidden && !document.hidden) settingsPage() },3000);
