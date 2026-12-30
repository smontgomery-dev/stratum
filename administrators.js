'use strict';

// Administrators page additions (administrators.py): sign-in facts in the table,
// a window with every action on one person, and the five-step Add
// administrator wizard. drawPeople() in app.js draws the table and calls in here.
let personOpen = '', wizardState = null;

function personSignIn(m) {
  const kind = {access:'Cloudflare Access', sso:'Single sign-on', password:'Password'}[m.sign_in] || '—';
  const where = (m.addresses || []).map(a=>`<small class="muted">${escapeText(a.hostname)} · ${{bound:'bound',invited:'invited',waiting:'waiting for approval'}[a.state]}</small>`).join('');
  return `<span class="person-signin">${kind}${where}</span>`;
}
function personLastSeen(m) {
  return m.last_login ? `<span title="${escapeText(date(m.last_login))}">${escapeText(date(m.last_login))}</span>${m.sessions ? `<small class="muted">${formatCount(m.sessions)} open</small>` : ''}` : '<span class="muted">Never</span>';
}
function openPerson(name) { personOpen = name; drawPersonPanel() }
function drawPersonPanel() {
  const panel = $('person-panel');
  const m = members.find(p=>p.username===personOpen);
  if (!m) { panel.close(); return }
  const self = m.username===currentUser.name;
  const orgAdmin = platformAdmin || currentUser.access==='full';
  const act = (id, label, extra='') => `<button type="button" data-person-act="${id}" ${extra}>${label}</button>`;
  const focused = panel.contains(document.activeElement) && document.activeElement.dataset.personAct;
  panel.innerHTML = `<header>${avatarHtml(m.username,m.picture)}<h2 id="person-title">${escapeText(m.display_name || m.username)}</h2><button type="button" class="icon" data-person-act="close" aria-label="Close">${icon('close')}</button></header>
    <dl class="access-facts">
      <dt>Username</dt><dd>${escapeText(m.username)}${self ? ' (you)' : ''}</dd>
      <dt>Email</dt><dd>${escapeText(m.email || '—')}</dd>
      <dt>Status</dt><dd>${m.disabled ? 'Disabled' : 'Active'}${m.global ? ' · Global administrator' : ''}</dd>
      <dt>Access here</dt><dd>${{full:'Organization · Full',read:'Organization · Read-only',none:'Site access'}[m.access]}${m.source==='sso' ? ' · from group sync' : ''}</dd>
      <dt>Sites</dt><dd>${grantText(m)}</dd>
      <dt>Sign-in</dt><dd>${personSignIn(m)}</dd>
      <dt>Last sign-in</dt><dd>${personLastSeen(m)}</dd>
    </dl>
    <div class="person-actions">
      ${!self && canChange(m) ? act('edit','Change access') + act('sites','Assign sites') : ''}
      ${orgAdmin ? act('copy','Copy permissions to…') + act('profile','Edit name and email') + act('invite','Invite to a sign-in address') : ''}
      ${!self && orgAdmin ? act('sessions','Sign out everywhere') : ''}
      ${!self && platformAdmin ? act('disable', m.disabled ? 'Enable account' : 'Disable account') + act('global', m.global ? 'Remove Global administrator' : 'Make Global administrator') : ''}
      ${!self && canChange(m) ? act('revoke','Remove access here','class="danger"') : ''}
    </div><p class="alert" id="person-error" hidden></p>`;
  paintAvatars(panel);
  if (!panel.open) panel.showModal();
  else if (focused) panel.querySelector(`[data-person-act="${focused}"]`)?.focus();
}
$('person-panel').onclose = () => { personOpen = '' };
async function personCall(path, body, note) {
  try { await api(path, body); await sync(); if (note) { openPerson(''); message('warning', note) } }
  catch (err) { const e = $('person-error'); if (e) { e.hidden = false; e.textContent = err.message } }
}
document.addEventListener('click', async e=>{
  const b = e.target.closest('[data-person-act]');
  if (!b || page!=='members') return;
  const m = members.find(p=>p.username===personOpen);
  const act = b.dataset.personAct;
  if (act==='close') return openPerson('');
  if (!m) return;
  if (act==='edit' || act==='sites') return editMember(m);
  if (act==='revoke') return editor('Remove access',`Remove ${m.username} from ${activeOrganization().name}? They lose access at once. Their account and access to other organizations stay.`,
    '',()=>api('members/revoke?username='+encodeURIComponent(m.username),{}),'Remove access');
  if (act==='copy') return editor('Copy permissions',`Give another account the same access as ${m.username} in ${activeOrganization().name}. Their access here is replaced.`,
    field('Account to receive these permissions','target','','required pattern="[\\w.@\\-]+" autocomplete="off"'),
    data=>api('administrators/copy',{source:m.username,target:data.target}),'Copy permissions');
  if (act==='profile') return editor('Name and email','The email is a contact detail. It never links a sign-in or grants access.',
    field('Display name','display_name',m.display_name || '','maxlength="120"')+field('Email','email',m.email || '','type="email"'),
    data=>api('administrators/profile',{username:m.username,...data}),'Save');
  if (act==='invite') {
    const addresses = await api('administrators/addresses').catch(()=>[]);
    if (!addresses.length) openPerson('');
    if (!addresses.length) return message('warning','No Cloudflare Access address for this organization yet. A Global administrator adds one in Settings › Authentication.');
    return editor('Invite to a sign-in address',`${m.username} opens the address and signs in with Microsoft 365. An administrator then approves the identity on this page or in Settings.`,
      dropdown('Address','app',addresses.map(a=>[a.id,a.hostname+(a.internal ? ' (internal)' : '')+(a.status==='operational' ? '' : ' · '+a.status)]),addresses[0].id)+
      field('Microsoft 365 email','email',m.email || '','type="email" required'),
      data=>api('settings/authentication/access/invite',{app:data.app,username:m.username,email:data.email}),'Invite');
  }
  if (act==='sessions') return personCall('administrators/sessions/end',{username:m.username},`${m.username} is signed out everywhere.`);
  if (act==='disable') return editor(m.disabled ? 'Enable account' : 'Disable account',
    m.disabled ? `${m.username} can sign in again.` : `${m.username} is signed out everywhere and cannot sign in until enabled. Access grants are kept.`,
    '',()=>api('administrators/disable',{username:m.username,disabled:!m.disabled}), m.disabled ? 'Enable' : 'Disable');
  if (act==='global') return editor(m.global ? 'Remove Global administrator' : 'Make Global administrator',
    m.global ? `${m.username} keeps only the access granted in each organization.` : `${m.username} gets full access to every organization and the platform. Global administrators sign in only through the internal address.`,
    '',()=>api('administrators/global',{username:m.username,enabled:!m.global}), m.global ? 'Remove' : 'Make Global administrator');
});

// ---------------------------------------------------------------- Add administrator

const wizardSteps = ['Person','Role','Sites','Sign-in','Review'];
const wizardRoles = () => [
  ...(platformAdmin ? [['global','Global administrator','Every organization and the platform. Signs in only through the internal address.']] : []),
  ['full','Organization administrator','Manages every site, device and administrator in '+activeOrganization().name+'.'],
  ['read','Organization read-only','Sees every site in '+activeOrganization().name+' and changes nothing.'],
  ['none','Site access','Chosen sites, each Full (site administrator), Read-only or Monitor-only.'],
];
async function addAdministrator() {
  wizardState = {step:0, data:{account:'new', username:'', display_name:'', email:'', role:'full', sites:{}, sign_in:'access', app:'', password:''},
    addresses: await api('administrators/addresses').catch(()=>[])};
  editor('Add administrator', activeOrganization().name, '', async()=>{}, 'Next');
  wizardDraw();
  $('editor').onsubmit = async e => { e.preventDefault(); await wizardNext() };
}
function wizardRead() {
  const d = wizardState.data, f = form('editor');
  for (const k of ['account','username','display_name','email','role','sign_in','app','password']) if (k in f) d[k] = f[k];
  if (wizardState.step===2) {
    d.sites = {};
    for (const [k,v] of Object.entries(f)) if (k.startsWith('site:') && v) d.sites[k.slice(5)] = v;
  }
}
function wizardDraw() {
  const {step, data:d, addresses} = wizardState;
  const radio = (name, value, label, text='') => `<label class="inline wizard-choice"><input type="radio" name="${name}" value="${escapeText(value)}" ${d[name]===value ? 'checked' : ''}> <span><b>${label}</b>${text ? `<small>${escapeText(text)}</small>` : ''}</span></label>`;
  let body = '';
  if (step===0) body = radio('account','new','New account') + radio('account','existing','Existing account','Someone who already has a Stratum account, in this or another organization.')
    + field('Username','username',d.username,'required maxlength="100" pattern="[\\w.@\\-]+" autocomplete="off"')
    + field('Display name','display_name',d.display_name,'maxlength="120"')
    + field('Microsoft 365 email','email',d.email,'type="email"')
    + '<small>The email is where the invitation goes and what they sign in with. It never grants access by itself.</small>';
  if (step===1) body = wizardRoles().map(([v,l,t])=>radio('role',v,l,t)).join('');
  if (step===2) body = d.role!=='none' ? `<p class="muted">${d.role==='global' ? 'Global administrators reach every site.' : 'Organization access covers every site.'} Nothing to choose here.</p>`
    : `<fieldset class="grants-editor"><legend>Sites</legend><small>${privilegeHelp}</small>${locations.map(s=>`<div class="grant-row"><span>${objectIcon('locations')}${escapeText(s.name)}</span>
        <select name="site:${escapeText(s.name)}" aria-label="${escapeText(s.name)}">${[['','No access'],['full','Full · site administrator'],['read','Read-only'],['monitor','Monitor-only']]
          .map(([v,t])=>`<option value="${v}" ${d.sites[s.name]===v ? 'selected' : ''}>${t}</option>`).join('')}</select></div>`).join('') || '<p class="muted">Create a site first.</p>'}</fieldset>`;
  if (step===3) {
    const usable = addresses.filter(a=>d.role==='global' ? a.internal : !a.internal);
    if (!usable.length && d.sign_in==='access') d.sign_in = d.account==='existing' ? 'existing' : 'password';
    if (usable.length && d.sign_in==='access' && !usable.some(a=>a.id===d.app)) d.app = usable[0].id;
    body = (usable.length ? radio('sign_in','access','Cloudflare Access (Microsoft 365)','They sign in at the address below; you approve their identity after their first sign-in.')
        + dropdown('Address','app',usable.map(a=>[a.id,a.hostname+(a.status==='operational' ? '' : ' · '+a.status)]),usable.some(a=>a.id===d.app) ? d.app : usable[0].id)
      : `<p class="muted">No Cloudflare Access address for ${d.role==='global' ? 'internal management' : 'this organization'} yet. A Global administrator adds one in Settings › Authentication.</p>`)
      + (d.account==='existing' ? radio('sign_in','existing','Keep their current sign-in')
        : radio('sign_in','password','Local password (only while Cloudflare Access sign-in is off)') + field('Password (14+ characters)','password','','type="password" minlength="14" autocomplete="new-password"'));
  }
  if (step===4) {
    const role = Object.fromEntries(wizardRoles().map(([v,l])=>[v,l]))[d.role];
    const sites = Object.entries(d.sites).map(([s,p])=>`${escapeText(s)} · ${privilegeNames[p]}`).join(', ');
    const where = d.sign_in==='access' ? 'Cloudflare Access at '+(addresses.find(a=>a.id===d.app)?.hostname || '') : d.sign_in==='password' ? 'Local password' : 'Current sign-in';
    body = `<dl class="access-facts"><dt>Person</dt><dd>${escapeText(d.display_name || d.username)} (${escapeText(d.username)}${d.account==='existing' ? ', existing' : ', new'})</dd>
      <dt>Email</dt><dd>${escapeText(d.email || '—')}</dd><dt>Role</dt><dd>${escapeText(role)}${d.role==='global' ? '' : ' in '+escapeText(activeOrganization().name)}</dd>
      ${d.role==='none' ? `<dt>Sites</dt><dd>${sites || '—'}</dd>` : ''}<dt>Sign-in</dt><dd>${escapeText(where)}</dd></dl>
      <small>Every change is recorded in the audit log.</small>`;
  }
  $('editor-fields').innerHTML = `<ol class="auth-steps">${wizardSteps.map((s,i)=>`<li class="${i===step ? 'active' : i<step ? 'done' : ''}">${i<step ? icon('check') : `<span>${i+1}</span>`}${s}</li>`).join('')}</ol>
    ${body}${step ? '<button type="button" id="wizard-back">Back</button>' : ''}`;
  $('apply').textContent = step===4 ? 'Add administrator' : 'Next';
  if ($('wizard-back')) $('wizard-back').onclick = () => { wizardRead(); wizardState.step--; message('editor-error'); wizardDraw() };
}
async function wizardNext() {
  wizardRead();
  const d = wizardState.data;
  message('editor-error');
  try {
    if (wizardState.step===0 && !d.username) throw Error('Enter a username.');
    if (wizardState.step===2 && d.role==='none' && !Object.keys(d.sites).length) throw Error('Choose at least one site.');
    if (wizardState.step===3 && d.sign_in==='access' && !d.email) throw Error('Go back and enter their Microsoft 365 email: the invitation needs it.');
    if (wizardState.step < 4) { wizardState.step++; return wizardDraw() }
    $('apply').disabled = true;
    const body = {username:d.username, display_name:d.display_name, email:d.email, sign_in:d.account==='existing' && d.sign_in!=='access' ? 'existing' : d.sign_in,
      global_admin:d.role==='global', access:d.role==='global' ? 'none' : d.role, sites:Object.entries(d.sites).map(([site,privilege])=>({site,privilege}))};
    if (d.account==='existing' && d.sign_in==='access') body.sign_in = 'existing';
    if (d.sign_in==='access' || d.account==='existing') body.app = d.sign_in==='access' ? d.app : null;
    if (body.sign_in==='password') body.password = d.password;
    if (body.global_admin && body.sign_in==='existing') throw Error('Use Make Global administrator on the existing account instead.');
    if (body.global_admin) body.access = 'none';
    await api('administrators', body);
    $('manage').close();
    personOpen = d.username;
    await sync();
  } catch (err) { message('editor-error', err.message) }
  finally { $('apply').disabled = false }
}
