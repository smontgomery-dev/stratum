'use strict';

// Settings → Authentication → Cloudflare Access (cf_access.py). One record per
// public hostname: the internal management address for Global administrators and
// one address per customer organization, each with its own Access application,
// Application Audience (AUD) tag and Microsoft 365 tenant. People are bound to an
// address explicitly: invite, they sign in there, an administrator approves.
// Nothing here changes Cloudflare; the steps say what to set there.
let accessInfo = null, accessNote = '', accessForm = null;
const accessEsc = v => escapeText(v ?? '');
const accessModes = {
  off:['Off','Stratum sign-in is unchanged. Addresses can be set up, tested and people bound.'],
  access:['Access addresses','Operational addresses sign people in through Cloudflare Access; the password form closes there. The server\'s own address keeps passwords while you move.'],
  enforced:['Enforced','Every dashboard request on every address needs Cloudflare Access. No password sign-in. Recovery: docker compose exec api python db.py --access-mode off'],
};

function readAccess(force=false) {
  if (accessInfo && !force) return;
  api('settings/authentication/access').then(data=>{ accessInfo = data })
    .catch(err=>{ accessNote = err.message })
    .finally(()=>{ if (page==='settings' && settingsTab==='authentication') settingsPage() });
}
function accessWhen(t) { return t ? new Date(t * 1000).toLocaleString() : 'never' }
function accessBadge(app) {
  return {operational:'<span class="badge online">Operational</span>', suspended:'<span class="badge error">Suspended</span>'}[app.status]
    || '<span class="badge stale">Draft</span>';
}
function accessOrgOptions(selected) {
  const orgs = (typeof currentUser!=='undefined' && currentUser?.organizations) || [];
  return `<option value="">Internal management (Global administrators)</option>`
    + orgs.map(o=>`<option value="${accessEsc(o.id)}" ${o.id===selected ? 'selected' : ''}>${accessEsc(o.display_name || o.name)}</option>`).join('');
}
function accessAppForm() {
  const d = accessForm;
  const field = (name, title, hint='', attrs='') => `<label>${title}<input name="${name}" value="${accessEsc(d[name])}" ${attrs}>${hint ? `<small>${hint}</small>` : ''}</label>`;
  return `<form class="settings-form" id="access-app-form">
    ${d.id ? '' : `<label>Who signs in here<select name="tenant">${accessOrgOptions(d.tenant)}</select></label>`}
    ${field('hostname','Hostname','The address people open, such as acme.stratumnetops.com','required')}
    ${field('team_domain','Cloudflare team domain','Such as stratumnetops.cloudflareaccess.com','required')}
    ${field('audience','Application Audience (AUD) tag','Cloudflare Zero Trust › Access › Applications › this application › Overview')}
    ${field('entra_tenant','Microsoft 365 tenant ID','Entra admin center › Overview › Tenant ID. Required for a customer address.')}
    ${field('idp','Cloudflare identity provider ID (for your records)','Settings › Authentication › the SAML provider. Cloudflare enforces which provider each application allows.')}
    <div class="actions"><button type="submit" class="primary">Save address</button><button type="button" data-access-cancel>Cancel</button>
      <small>Changing the team, AUD or tenant sets the address back to draft and ends its sessions.</small></div></form>`;
}
function accessPeople(app) {
  const links = app.links.map(l=>`<li><b>${accessEsc(l.username)}</b> ← ${accessEsc(l.email)}${l.entra ? ' · Entra object bound' : ''}${l.disabled ? ' · disabled' : ''}
      <small>last used ${accessWhen(l.last_used)}</small><button type="button" data-access-unlink="${accessEsc(app.id)}" data-user="${accessEsc(l.username)}">Remove</button></li>`).join('');
  const invites = app.invites.map(i=>`<li><b>${accessEsc(i.username)}</b> invited as ${accessEsc(i.email)}
      ${i.pending ? `<small>signed in as ${accessEsc(i.pending.email)}${i.pending.object ? ' with Entra IDs' : ''}</small><button type="button" class="primary" data-access-approve="${accessEsc(app.id)}" data-user="${accessEsc(i.username)}">Approve</button>`
        : '<small>waiting for them to sign in at this address</small>'}
      <button type="button" data-access-unlink="${accessEsc(app.id)}" data-user="${accessEsc(i.username)}">Cancel</button></li>`).join('');
  return `<ul class="access-people">${links}${invites}</ul>
    <form class="access-invite" data-access-invite="${accessEsc(app.id)}"><input name="username" placeholder="Stratum account" required><input name="email" type="email" placeholder="Microsoft 365 email" required><button type="submit">Invite</button></form>`;
}
function accessPanel() {
  if (!accessInfo) { readAccess(); return `<section class="panel"><div class="panel-title"><h2>Cloudflare Access</h2></div>${empty('sync','Loading Cloudflare Access',accessNote)}</section>` }
  const info = accessInfo;
  const ready = info.readiness || {};
  const modes = info.limited ? '' : Object.entries(accessModes).map(([m,[name,text]])=>`<label class="inline"><input type="radio" name="access-mode" value="${m}" ${info.mode===m ? 'checked' : ''}><span><b>${name}</b><small>${accessEsc(text)}</small></span></label>`).join('');
  const apps = info.apps.map(a=>`<article class="access-app"><div class="access-app-head"><h4>${accessEsc(a.hostname)}</h4>${accessBadge(a)}<small>${a.internal ? 'Internal management' : accessEsc(a.organization || a.tenant)}</small></div>
      <dl class="access-facts"><dt>Team</dt><dd>${accessEsc(a.team_domain)}</dd><dt>AUD</dt><dd>${a.audience ? 'set' : '<b>missing</b>'}</dd>
        <dt>Microsoft 365 tenant</dt><dd>${accessEsc(a.entra_tenant || 'not checked')}</dd><dt>Test</dt><dd>${a.tested ? accessEsc(a.test_detail) + ' · ' + accessWhen(a.tested) : 'not tested'}</dd>
        <dt>Last sign-in</dt><dd>${a.last_success ? accessEsc(a.last_user) + ' · ' + accessWhen(a.last_success) : 'none'}</dd><dt>Signing keys</dt><dd>${a.keys.count} cached${a.keys.error ? ' · ' + accessEsc(a.keys.error) : ''}</dd></dl>
      ${info.limited ? '' : `<div class="auth-actions"><button type="button" data-access-test="${a.id}">Test</button><button type="button" data-access-edit="${a.id}">Edit</button>
        ${a.status==='operational' ? `<button type="button" data-access-status="suspended" data-app="${a.id}">Suspend</button>` : `<button type="button" class="primary" data-access-status="operational" data-app="${a.id}">Make operational</button>`}
        <button type="button" data-access-delete="${a.id}">Remove</button></div>`}
      ${accessPeople(a)}</article>`).join('');
  return `<section class="panel" id="access-panel"><div class="panel-title"><h2>Cloudflare Access</h2><small class="topology-meta">Microsoft 365 → Cloudflare Access → Stratum</small>
      ${info.limited ? '' : '<button type="button" class="primary" data-access-add>Add address</button>'}</div>
    <p class="view-note">Cloudflare Access signs people in with their organization's Microsoft 365. Stratum checks the signed token on every request and decides what they may do. Email alone never links an account: invite, let them sign in at the address, then approve.</p>
    ${(info.warnings || []).map(w=>`<p class="alert">${accessEsc(w)}</p>`).join('')}
    ${accessNote ? `<p class="auth-note" role="status">${accessEsc(accessNote)}</p>` : ''}
    ${modes ? `<form class="settings-form access-modes" id="access-mode">${modes}
      <p><small>Enforced needs an operational internal address (${ready.internal ? 'yes' : 'no'}), a bound Global administrator (${ready.admins || 0}) and this session to come through it (${ready.via_internal ? 'yes' : 'no'}).</small></p></form>` : ''}
    ${accessForm ? accessAppForm() : ''}
    <div class="access-apps">${apps || '<p class="view-note">No addresses yet. Add the internal management address first.</p>'}</div></section>`;
}

async function accessCall(path, body, done='') {
  try { await api(path, body); accessNote = done; accessInfo = await api('settings/authentication/access') }
  catch (err) { accessNote = err.message }
  settingsPage();
}
$('settings-view').addEventListener('click', async e=>{
  if (settingsTab!=='authentication' || !accessInfo) return;
  const t = sel => e.target.closest(sel);
  const app = id => accessInfo.apps.find(a=>a.id===id);
  if (t('[data-access-add]')) { accessForm = {hostname:'', team_domain:'stratumnetops.cloudflareaccess.com', audience:'', entra_tenant:'', idp:'', tenant:''}; return settingsPage() }
  if (t('[data-access-cancel]')) { accessForm = null; return settingsPage() }
  if (t('[data-access-edit]')) { const a = app(t('[data-access-edit]').dataset.accessEdit); accessForm = {...a, tenant:a.tenant || ''}; return settingsPage() }
  if (t('[data-access-test]')) {
    try { const r = await api(`settings/authentication/access/apps/${t('[data-access-test]').dataset.accessTest}/test`, {}); accessNote = r.detail }
    catch (err) { accessNote = err.message }
    accessInfo = await api('settings/authentication/access').catch(()=>accessInfo);
    return settingsPage();
  }
  if (t('[data-access-status]')) {
    const b = t('[data-access-status]'), a = app(b.dataset.app);
    const body = {status:b.dataset.accessStatus};
    if (a.status==='operational') { body.confirm = prompt(`Type ${a.hostname} to suspend sign-in there. Its sessions end.`) || ''; if (!body.confirm) return }
    return accessCall(`settings/authentication/access/apps/${a.id}/status`, body, `${a.hostname} is ${body.status}.`);
  }
  if (t('[data-access-delete]')) {
    const a = app(t('[data-access-delete]').dataset.accessDelete);
    const confirm = prompt(`Type ${a.hostname} to remove this address, its bindings and sessions.`);
    if (confirm) return accessCall(`settings/authentication/access/apps/${a.id}/delete`, {confirm}, `${a.hostname} removed.`);
  }
  if (t('[data-access-approve]')) { const b = t('[data-access-approve]'); return accessCall('settings/authentication/access/approve', {app:b.dataset.accessApprove, username:b.dataset.user}, `${b.dataset.user} is bound.`) }
  if (t('[data-access-unlink]')) { const b = t('[data-access-unlink]'); return accessCall('settings/authentication/access/unlink', {app:b.dataset.accessUnlink, username:b.dataset.user}, `${b.dataset.user} removed from this address.`) }
});
$('settings-view').addEventListener('change', e=>{
  if (settingsTab!=='authentication' || e.target.name!=='access-mode') return;
  const mode = e.target.value;
  const body = {mode};
  if (mode==='enforced') { body.confirm = prompt('Enforced turns password sign-in off on every address. Type ENFORCE to continue.') || ''; if (body.confirm!=='ENFORCE') return settingsPage() }
  accessCall('settings/authentication/access/mode', body, `Cloudflare Access sign-in: ${accessModes[mode][0]}.`);
});
$('settings-view').addEventListener('submit', e=>{
  if (settingsTab!=='authentication') return;
  if (e.target.id==='access-app-form') {
    e.preventDefault();
    const f = Object.fromEntries(new FormData(e.target));
    const body = {...accessForm, ...f, tenant:(f.tenant ?? accessForm.tenant) || null};
    for (const k of Object.keys(body)) if (!['id','tenant','hostname','team_domain','audience','entra_tenant','idp','mappings'].includes(k)) delete body[k];
    if (!body.id) delete body.id;
    accessForm = null;
    accessCall('settings/authentication/access/apps', body, `${body.hostname} saved as a draft. Test it next.`);
  } else if (e.target.dataset.accessInvite) {
    e.preventDefault();
    const f = Object.fromEntries(new FormData(e.target));
    accessCall('settings/authentication/access/invite', {app:e.target.dataset.accessInvite, ...f},
      `${f.username} is invited. They open the address and sign in with Microsoft 365, then you approve them here.`);
  }
});
