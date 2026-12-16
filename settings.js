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
const settingsTabs = [['updates','Updates'],['backups','Backups'],['database','Database'],['logging','Logging']];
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
    : `<section class="panel">${empty('check','Stratum is up to date',u.reason && u.reason!=='up to date' ? u.reason :
      'The running version matches the update branch.')}</section>`;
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

function settingsPage() {
  if (settingsTab==='logging') {
    const tabs = `<div class="settings-tabs" role="tablist" aria-label="Settings">${settingsTabs.map(([id,name])=>
      `<button role="tab" data-settings-tab="${id}" aria-selected="${settingsTab===id}">${name}</button>`).join('')}</div>`;
    draw('settings-view',tabs + loggingTab());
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
    !u.enabled ? 'The updater service is not running. Turn it on with ./stratumctl set-profile updater on in the install folder. See docs/updates.md.' :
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
$('settings-view').addEventListener('submit',async e=>{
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
setInterval(()=>{ if (page==='settings' && settingsTab==='updates' && !$('shell').hidden && !document.hidden) settingsPage() },3000);
