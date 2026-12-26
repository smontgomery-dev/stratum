'use strict';

// Settings → Authentication: sign-in methods (sso.py). Each method is a SAML 2.0
// or OpenID Connect identity provider such as Microsoft 365 (Entra ID), Duo,
// Okta or Google Workspace. Adding one is a guided walkthrough that shows the
// exact values to copy into the identity provider, then reads its metadata,
// maps groups to access and turns the button on. Local accounts stay as the
// break-glass sign-in. settings.js draws this tab through authenticationTab().
let authInfo = null, authNote = '', authTests = {}, authView = null;
const authLevels = [['platform','Platform administrator'],['organization','Organization'],['site','Site'],['tag','Site tag']];
const authPrivileges = [['full','Full'],['read','Read-only'],['monitor','Monitor-only']];
const authEsc = v => escapeText(v ?? '');
const msMark = '<svg class="ms-mark" viewBox="0 0 21 21" aria-hidden="true"><path fill="#f25022" d="M0 0h10v10H0z"/><path fill="#7fba00" d="M11 0h10v10H11z"/><path fill="#00a4ef" d="M0 11h10v10H0z"/><path fill="#ffb900" d="M11 11h10v10H11z"/></svg>';

// Identity providers and the protocols Stratum supports for each.
const authVendors = {
  entra:{name:'Microsoft 365', detail:'Microsoft Entra ID', label:'Microsoft', protocols:['saml','oidc'], id:'microsoft'},
  duo:{name:'Duo', detail:'Duo Single Sign-On', label:'Duo', protocols:['saml'], id:'duo'},
  okta:{name:'Okta', detail:'Okta Workforce Identity', label:'Okta', protocols:['saml','oidc'], id:'okta'},
  google:{name:'Google Workspace', detail:'Google Cloud Identity', label:'Google', protocols:['saml'], id:'google'},
  other:{name:'Other provider', detail:'Ping, JumpCloud, Keycloak, AD FS…', label:'Single sign-on', protocols:['saml','oidc'], id:'sso'},
};
const authProtocols = {
  saml:{name:'SAML 2.0', entra:'Enterprise application (SAML)', text:'The standard for enterprise single sign-on. The identity provider signs each sign-in; Stratum checks it with the provider\'s certificate.'},
  oidc:{name:'OpenID Connect', entra:'App registration (OpenID Connect)', text:'OAuth 2.0 based. Stratum exchanges a one-time code for a signed ID token using a client ID and secret.'},
};
const authGroupHints = {entra:'Group Object ID or app role value', duo:'Duo group name', okta:'Okta group name', google:'Google group name', other:'Group name or ID'};
const vendorMark = v => v==='entra' ? msMark : icon(v==='duo' ? 'shield' : 'lock');

// What to do in each identity provider. {copy:'key'} rows show a Stratum address
// with a copy button; the keys match a method's urls (sso.urls()).
const authGuides = {
  'entra.saml':{
    app:['Open the <a href="https://entra.microsoft.com" target="_blank" rel="noopener">Microsoft Entra admin center</a> and go to <b>Entra ID → Enterprise apps → New application</b>.',
      'Choose <b>Create your own application</b>, name it <b>Stratum</b>, pick <b>Integrate any other application you don\'t find in the gallery (Non-gallery)</b> and select <b>Create</b>.',
      'In the new app open <b>Single sign-on</b>, choose <b>SAML</b>, then <b>Edit</b> on <b>Basic SAML Configuration</b>. Enter these three values and <b>Save</b>:',
      {copy:'entity_id', label:'Identifier (Entity ID)'}, {copy:'acs', label:'Reply URL (Assertion Consumer Service URL)'}, {copy:'login', label:'Sign on URL'},
      'Leave Relay State and Logout URL empty. Answer <b>No, I\'ll test later</b> if Microsoft offers a test.'],
    groups:['On the same page, select <b>Edit</b> on <b>Attributes &amp; Claims</b>, then <b>Add a group claim</b>.',
      'Choose <b>Groups assigned to the application</b>, set <b>Source attribute</b> to <b>Group ID</b> and <b>Save</b>. This keeps the list short for people in many groups.',
      'The <b>Unique User Identifier (Name ID)</b> stays <b>user.userprincipalname</b>. It becomes the Stratum username (for example jordan@contoso.com).',
      'Open <b>Users and groups → Add user/group</b> and assign every group that should use Stratum. Under <b>Properties</b>, keep <b>Assignment required</b> on <b>Yes</b> so nobody else can start a sign-in.'],
    connect:'Back on <b>Single sign-on</b>, find <b>SAML Certificates</b> and copy the <b>App Federation Metadata Url</b>. Stratum reads the sign-in address and certificate from it, and reads it again by itself when Microsoft rolls the certificate.',
    access:'In Entra, open <b>Groups</b>, select a group and copy its <b>Object ID</b>. Paste it here and choose what that group gets.'},
  'entra.oidc':{
    app:['Open the <a href="https://entra.microsoft.com" target="_blank" rel="noopener">Microsoft Entra admin center</a> and go to <b>Entra ID → App registrations → New registration</b>.',
      'Name it <b>Stratum</b> and choose <b>Accounts in this organizational directory only</b>.',
      'Under <b>Redirect URI</b>, choose platform <b>Web</b> and enter this address, then select <b>Register</b>:',
      {copy:'redirect', label:'Redirect URI (Web)'},
      'Nothing to copy from <b>Certificates &amp; secrets</b> yet: in step 4 Stratum creates a certificate for you to upload there (recommended), or you can use a client secret instead.'],
    groups:['Open <b>Token configuration → Add groups claim</b>, tick <b>Security groups</b> and under <b>ID</b> choose <b>Group ID</b>. Save.',
      'People in more than 200 groups are read from Microsoft Graph with the default <b>User.Read</b> permission, so nothing else is needed under API permissions.',
      'To limit who can sign in, open the app in <b>Enterprise apps → Properties</b>, set <b>Assignment required</b> to <b>Yes</b> and assign groups under <b>Users and groups</b>.'],
    connect:'From the app registration\'s <b>Overview</b>, copy the <b>Directory (tenant) ID</b> and <b>Application (client) ID</b>, then create the certificate below and upload it in <b>Certificates &amp; secrets</b> (or paste a client secret Value).',
    access:'In Entra, open <b>Groups</b>, select a group and copy its <b>Object ID</b>. App role values work too.'},
  'duo.saml':{
    app:['In the Duo Admin Panel go to <b>Applications → Protect an Application</b> and choose <b>Generic SAML Service Provider</b> (Duo Single Sign-On).',
      'Under <b>Service Provider</b> enter:', {copy:'entity_id', label:'Entity ID'}, {copy:'acs', label:'Assertion Consumer Service (ACS) URL'}, {copy:'login', label:'Service Provider Login URL'},
      'Set NameID format to <b>email address</b>. Keep <b>Sign response</b> and <b>Sign assertion</b> on with SHA-256, and leave assertion encryption off.'],
    groups:['Under <b>Map attributes</b> or <b>Role attributes</b>, send an attribute named <b>groups</b> with the Duo groups you want to map.', 'Save the application.'],
    connect:'Copy the <b>Metadata URL</b> (or download the XML) from the Duo application\'s <b>Metadata</b> section.',
    access:'Enter Duo group names exactly as Duo sends them.'},
  'okta.saml':{
    app:['In the Okta Admin Console go to <b>Applications → Create App Integration</b> and choose <b>SAML 2.0</b>. Name it Stratum.',
      'Under <b>Configure SAML</b> enter:', {copy:'acs', label:'Single sign-on URL'}, {copy:'entity_id', label:'Audience URI (SP Entity ID)'},
      'Set <b>Name ID format</b> to <b>EmailAddress</b> and <b>Application username</b> to <b>Email</b>.'],
    groups:['Under <b>Group Attribute Statements</b> add name <b>groups</b>, filter <b>Matches regex</b> <code>.*</code>.', 'Finish, then assign the app to the groups that should use Stratum under <b>Assignments</b>.'],
    connect:'On the app\'s <b>Sign On</b> tab, copy the <b>Metadata URL</b>.',
    access:'Enter Okta group names exactly as Okta sends them.'},
  'okta.oidc':{
    app:['In the Okta Admin Console go to <b>Applications → Create App Integration</b>, choose <b>OIDC - OpenID Connect</b> and <b>Web Application</b>.',
      'Add this <b>Sign-in redirect URI</b>, clear the sample one, and assign the groups that should use Stratum:', {copy:'redirect', label:'Sign-in redirect URI'}],
    groups:['On the app\'s <b>Sign On</b> tab, edit <b>OpenID Connect ID Token</b>: Groups claim type <b>Filter</b>, name <b>groups</b>, <b>Matches regex</b> <code>.*</code>.'],
    connect:'Copy the <b>Client ID</b> and <b>Client secret</b> from the app\'s General tab. The issuer is your Okta address, for example https://example.okta.com.',
    access:'Enter Okta group names exactly as Okta sends them.'},
  'google.saml':{
    app:['In the Google Admin console go to <b>Apps → Web and mobile apps → Add app → Add custom SAML app</b>. Name it Stratum.',
      'On <b>Google Identity Provider details</b>, download the <b>IdP metadata</b> file and keep it for step 3. Continue.',
      'Under <b>Service provider details</b> enter:', {copy:'acs', label:'ACS URL'}, {copy:'entity_id', label:'Entity ID'},
      'Set <b>Name ID format</b> to <b>EMAIL</b> and <b>Name ID</b> to <b>Basic Information › Primary email</b>.'],
    groups:['Under <b>Attribute mapping → Group membership</b>, pick the Google groups to send and name the app attribute <b>groups</b>. Finish.',
      'Open the app\'s <b>User access</b> and turn it <b>ON</b> for the people or groups that should use Stratum.'],
    connect:'Paste the contents of the metadata file you downloaded in step 1.',
    access:'Enter Google group names as they appear in the Admin console.'},
  'other.saml':{
    app:['In your identity provider, create a SAML 2.0 application for Stratum, or upload <a data-sp-metadata target="_blank" rel="noopener">Stratum\'s SAML metadata</a>. Enter:',
      {copy:'entity_id', label:'Entity ID (Audience)'}, {copy:'acs', label:'Assertion Consumer Service (ACS) URL, HTTP-POST'}, {copy:'login', label:'Sign-in (initiate login) URL'},
      'Sign the response or the assertion with SHA-256 or stronger. Leave encryption off. Send the username (usually email) as the NameID.'],
    groups:['Add an attribute that lists the person\'s groups, named <b>groups</b> unless you change it below.'],
    connect:'Paste the identity provider\'s metadata URL, or its metadata XML, or enter the values by hand.',
    access:'Enter group values exactly as the identity provider sends them.'},
  'other.oidc':{
    app:['In your identity provider, create an OpenID Connect <b>web</b> application (confidential client, authorization code flow) with this redirect URI:', {copy:'redirect', label:'Redirect URI'},
      'Choose RS256 for ID token signing.'],
    groups:['Add a claim to the ID token that lists the person\'s groups, named <b>groups</b> unless you change it below.'],
    connect:'Enter the issuer URL (Stratum adds /.well-known/openid-configuration), client ID and secret.',
    access:'Enter group values exactly as the identity provider sends them.'},
};
const authGuide = d => authGuides[`${d.vendor}.${d.protocol}`] || authGuides[`other.${d.protocol}`];
const authSteps = () => ['Choose','Create the app','Send groups','Connect','Access','Turn on'];

let authStay = null; // how long a device may stay signed in (signin.py)
function readAuthentication(force=false) {
  if (authInfo && !force) return;
  Promise.all([api('settings/authentication'),api('settings/stay-signed-in')]).then(([data,stay])=>{ authInfo = data; authStay = stay })
    .catch(err=>{ authNote = err.message })
    .finally(()=>{ if (page==='settings' && settingsTab==='authentication') settingsPage() });
}
function authDraft(item) {
  return {id:item.id, protocol:item.protocol, vendor:item.vendor, enabled:item.enabled, label:item.label,
    idp_entity_id:item.idp_entity_id || '', sso_url:item.sso_url || '', certificate:'', metadata_xml:'', metadata_url:item.metadata_url || '',
    username_attribute:item.username_attribute || '', groups_attribute:item.groups_attribute || '',
    tenant_id:item.tenant_id || '', issuer:item.issuer || '', client_id:item.client_id || '', client_secret:'',
    credential:item.credential || (item.vendor==='entra' && item.protocol==='oidc' && !item.has_secret ? 'certificate' : 'secret'),
    username_claim:item.username_claim || 'preferred_username', groups_claim:item.groups_claim || 'groups', scopes:item.scopes || 'openid profile email',
    mappings:structuredClone(item.mappings || [])};
}
// Every saved method as the API expects it, with one replaced or added.
function authPayload(replace=null, local=null) {
  const clean = m => ({...m, tenant:m.level==='platform' ? '' : m.tenant, target:['site','tag'].includes(m.level) ? m.target : ''});
  const out = d => ({...d, certificate:d.certificate || null, metadata_xml:d.metadata_xml || null, client_secret:d.client_secret || null,
    mappings:(d.mappings || []).filter(m=>m.group.trim()).map(clean)});
  const list = authInfo.connections.map(i=>i.id===replace?.id ? replace : authDraft(i));
  if (replace && !list.some(i=>i.id===replace.id)) list.push(replace);
  return {local:local || authInfo.local, connections:list.map(out)};
}
function authCopy(label, value) {
  return `<div class="auth-copy"><dt>${authEsc(label)}</dt><dd><code class="mono">${authEsc(value)}</code><button type="button" class="icon" data-copy="${authEsc(value)}" aria-label="Copy ${authEsc(label)}" title="Copy">${icon('copy')}</button></dd></div>`;
}
function authBadge(item) {
  return !item.enabled ? '<span class="badge stale">Off</span>' : item.status.ready ? '<span class="badge online">On</span>' : '<span class="badge error">Incomplete</span>';
}
function authTestLine(id) {
  const t = authTests[id];
  return t ? `<small class="${t.ok ? 'auth-ok' : 'auth-bad'}" role="status">${authEsc(t.detail)}</small>` : '';
}

function authenticationTab() {
  if (preview()) return `<section class="panel">${empty('lock','Authentication settings need the Stratum server','')}</section>`;
  if (!authInfo) { readAuthentication(); return `<section class="panel">${empty('sync','Loading authentication settings',authNote)}</section>` }
  if (authView) return authWizard();
  const info = authInfo;
  const warnings = info.warnings.map(w=>`<p class="alert">${authEsc(w)}</p>`).join('');
  const rows = info.connections.map(i=>`<tr>
      <td><span class="auth-method">${vendorMark(i.vendor)}<span><b>${authEsc(i.label)}</b><small>${authEsc(authVendors[i.vendor]?.detail || '')}</small></span></span></td>
      <td>${authEsc(i.vendor==='entra' ? authProtocols[i.protocol].entra : authProtocols[i.protocol].name)}</td>
      <td>${authBadge(i)}${i.status.ready ? '' : `<small class="auth-missing">${authEsc(i.status.missing)}</small>`}</td>
      <td class="num">${formatCount(i.status.accounts)}</td>
      <td><div class="auth-actions"><button type="button" data-auth-test="${authEsc(i.id)}">Check</button><button type="button" data-auth-edit="${authEsc(i.id)}">Edit</button></div>${authTestLine(i.id)}</td></tr>`).join('');
  return `<p class="view-note">${icon('lock')}<span>Let people sign in with Microsoft 365, Duo, Okta, Google Workspace or any SAML 2.0 or OpenID Connect provider. Their groups decide their access, using the same Full, Read-only and Monitor-only privileges as Administrators. Local Stratum accounts keep working as the break-glass sign-in.</span></p>
  ${warnings}${authNote ? `<p class="auth-note" role="status">${icon('check')}${authEsc(authNote)}</p>` : ''}
  <div class="settings-stack" id="auth-overview">
    ${typeof accessPanel==='function' ? accessPanel() : ''}
    <section class="panel"><div class="panel-title"><h2>Sign-in methods</h2><small class="topology-meta">${formatCount(info.connections.length)} configured</small>
      ${info.connections.length ? `<button type="button" class="primary" data-auth-add>${icon('plus')}Add sign-in method</button>` : ''}</div>
      ${info.connections.length ? `<div class="auth-scroll"><table class="auth-methods"><thead><tr><th>Method</th><th>Protocol</th><th>Status</th><th class="num">Accounts</th><th></th></tr></thead><tbody>${rows}</tbody></table></div>`
        : `<div class="auth-start">${msMark}<div><h3>Set up single sign-on</h3><p>A guided setup walks you through Microsoft 365, Duo, Okta, Google Workspace or another provider, with every value to copy and paste. It takes about ten minutes.</p>
          <button type="button" class="primary" data-auth-add>${icon('plus')}Add sign-in method</button></div></div>`}
    </section>
    <section class="panel"><div class="panel-title"><h2>Stay signed in</h2></div>
      <form class="settings-form" id="auth-stay">
        <label>A device may stay signed in for <select name="stay">${(authStay?.choices || []).map(d=>`<option value="${d}" ${d===authStay.days ? 'selected' : ''}>${d===0 ? 'Not allowed' : d===1 ? '1 day' : d+' days'}</option>`).join('')}</select></label>
        <p>People choose this on the sign-in page. Such a device can look at Stratum the whole time. After ${authStay?.idle_minutes} minutes without use it asks for a passkey or password before it changes anything, and after ${authStay?.unused} days without use it is signed out. A shorter time applies at once to devices that are signed in now. Accounts from single sign-on return to their provider at least this often, also when they use a passkey.</p>
      </form></section>
    <section class="panel"><div class="panel-title"><h2>Break-glass sign-in</h2><small class="topology-meta">${formatCount(info.local_admins)} platform administrators with a local password</small></div>
      <form class="settings-form" id="auth-local">
        <label class="inline"><input type="radio" name="local" value="everyone" ${info.local==='everyone' ? 'checked' : ''}> Every local account may still sign in with its password</label>
        <label class="inline"><input type="radio" name="local" value="admins" ${info.local==='admins' ? 'checked' : ''}> Only platform administrators may sign in with a password while single sign-on is on</label>
        <p>The password form always stays on the sign-in page. If an identity provider is unavailable and no one can sign in, run <code>docker compose exec api python db.py --sso-off</code> in the install folder to turn single sign-on off.</p>
      </form></section>
  </div>`;
}

// ---------------------------------------------------------------- walkthrough

function authNewId(vendor, protocol) {
  const taken = new Set(authInfo.connections.map(i=>i.id));
  let base = authVendors[vendor].id + (protocol==='oidc' && vendor==='entra' ? '-oidc' : '');
  let id = base, n = 2;
  while (taken.has(id)) id = `${base}-${n++}`;
  return id;
}
function authNewLabel(vendor, protocol) {
  const taken = new Set(authInfo.connections.map(i=>i.label.toLowerCase()));
  const base = authVendors[vendor].label;
  if (!taken.has(base.toLowerCase())) return base;
  const other = `${base} (${authProtocols[protocol].name})`;
  return taken.has(other.toLowerCase()) ? `${base} ${authInfo.connections.length + 1}` : other;
}
function authSaved() { return authInfo.connections.find(i=>i.id===authView.draft.id) }
function authStepper() {
  const steps = authSteps(authView.draft);
  return `<ol class="auth-steps">${steps.map((s,i)=>`<li class="${i===authView.step ? 'active' : i<authView.step ? 'done' : ''}">${i<authView.step ? icon('check') : `<span>${i+1}</span>`}${authEsc(s)}</li>`).join('')}</ol>`;
}
function authInstructions(list, urls) {
  let n = 0;
  return `<ol class="auth-guide">${list.map(item=>typeof item==='string'
    ? `<li value="${++n}">${item}</li>`
    : `<li class="auth-copy-row"><dl class="settings-facts auth-facts">${authCopy(item.label, urls[item.copy])}</dl></li>`).join('')}</ol>`;
}
function authField(name, title, value, attrs='', hint='', wide=false) {
  return `<label${wide ? ' class="wide"' : ''}>${title}<input name="${name}" value="${authEsc(value)}" ${attrs}>${hint ? `<small>${hint}</small>` : ''}</label>`;
}
function authWizard() {
  const v = authView, d = v.draft, saved = authSaved(), guide = d.protocol ? authGuide(d) : null;
  const urls = saved?.urls || {};
  const vendor = authVendors[d.vendor] || authVendors.other;
  const title = v.mode==='new' ? 'Add a sign-in method' : `Edit ${d.label}`;
  let body = '', next = 'Next';
  if (v.step===0) {
    body = `<h3>Where do your people sign in today?</h3>
      <div class="auth-choices" role="radiogroup" aria-label="Identity provider">${Object.entries(authVendors).map(([k,x])=>`<label class="auth-choice ${d.vendor===k ? 'chosen' : ''}"><input type="radio" name="vendor" value="${k}" ${d.vendor===k ? 'checked' : ''}>${vendorMark(k)}<span><b>${x.name}</b><small>${x.detail}</small></span></label>`).join('')}</div>
      <h3>Protocol</h3>
      <div class="auth-choices two" role="radiogroup" aria-label="Protocol">${['saml','oidc'].map(p=>{
        const allowed = vendor.protocols.includes(p), rec = p===vendor.protocols[0];
        return `<label class="auth-choice ${d.protocol===p ? 'chosen' : ''} ${allowed ? '' : 'disabled'}"><input type="radio" name="protocol" value="${p}" ${d.protocol===p ? 'checked' : ''} ${allowed ? '' : 'disabled'}><span><b>${d.vendor==='entra' ? authProtocols[p].entra : authProtocols[p].name}${rec && vendor.protocols.length>1 ? ' <em class="badge online">Recommended</em>' : ''}</b><small>${allowed ? authProtocols[p].text : `${vendor.name} is set up with SAML 2.0 here.`}</small></span></label>`}).join('')}</div>
      <p class="muted">LDAP and RADIUS directories are not offered: Microsoft 365, Duo, Okta and Google all support SAML, which also brings their MFA and Conditional Access.</p>`;
  } else if (v.step===1) {
    body = `${authInstructions(guide.app, urls)}
      ${d.protocol==='saml' ? `<p class="muted">Prefer a file? <a href="${authEsc(urls.metadata)}" target="_blank" rel="noopener" download="stratum-${authEsc(d.id)}-metadata.xml">${icon('download')}Download Stratum's SAML metadata</a>${d.vendor==='entra' ? ' and use <b>Upload metadata file</b> on the SAML page instead of typing the values.' : '.'}</p>` : ''}`;
  } else if (v.step===2) {
    body = `${authInstructions(guide.groups, urls)}
      <details class="auth-advanced"><summary>Advanced: claim names</summary><div class="settings-form">
      ${d.protocol==='saml'
        ? authField('groups_attribute','Groups attribute',d.groups_attribute,'maxlength="600"','Attribute names that carry groups or roles, separated by commas.')
          + authField('username_attribute','Username attribute',d.username_attribute,'maxlength="256" placeholder="Blank uses the NameID"','Leave blank to use the NameID.')
        : (d.vendor==='entra'
          ? `<label>Username from<select name="username_claim">${[['preferred_username','User principal name (preferred_username)'],['email','Email'],['upn','upn claim']].map(([x,t])=>`<option value="${x}" ${d.username_claim===x ? 'selected' : ''}>${t}</option>`).join('')}</select></label>`
          : authField('username_claim','Username claim',d.username_claim,'maxlength="128"') + authField('groups_claim','Groups claim',d.groups_claim,'maxlength="128"') + authField('scopes','Scopes',d.scopes,'maxlength="300"'))}
      </div></details>`;
  } else if (v.step===3) {
    body = `<p>${guide.connect}</p>` + (d.protocol==='saml' ? authConnectSaml(d, saved) : authConnectOidc(d, saved));
  } else if (v.step===4) {
    body = `<p>${guide.access} Each sign-in replaces the person's access with what their groups give here. The highest privilege wins, and people with no matching group cannot sign in.</p>${authMappings(d)}`;
  } else {
    const ready = saved?.status.ready;
    body = `<dl class="auth-summary">
        <div><dt>Identity provider</dt><dd>${vendorMark(d.vendor)} ${authEsc(vendor.name)} · ${authEsc(d.vendor==='entra' ? authProtocols[d.protocol].entra : authProtocols[d.protocol].name)}</dd></div>
        <div><dt>Connection</dt><dd>${ready ? `<span class="auth-ok">${icon('check')}Ready</span>` : `<span class="auth-bad">${authEsc(saved?.status.missing || 'Not saved yet')}</span>`}</dd></div>
        <div><dt>Groups mapped</dt><dd>${formatCount(d.mappings.filter(m=>m.group.trim()).length)}</dd></div></dl>
      <div class="settings-form">
        ${authField('label','Button label',d.label,'maxlength="40" required',`The sign-in page shows <b>Sign in with ${authEsc(d.label)}</b>.`)}
        <label class="inline"><input type="checkbox" name="enabled" ${d.enabled ? 'checked' : ''}><span>Show <b>Sign in with ${authEsc(d.label)}</b> on the sign-in page</span></label>
      </div>
      <div class="actions"><button type="button" data-auth-test="${authEsc(d.id)}">Check settings</button>${authTestLine(d.id)}</div>
      <p><b>Test before you sign out.</b> After you finish, open this address in a private window and sign in as someone in a mapped group. Keep this window signed in until it works.</p>
      <dl class="settings-facts auth-facts">${authCopy('Sign-in link', urls.login || '')}</dl>
      ${v.mode==='edit' ? `<details class="auth-advanced auth-remove"><summary>Remove this sign-in method</summary><p>People who signed in with ${authEsc(d.label)} lose their sessions and cannot sign in until it is set up again. The ${authEsc(vendor.name)} application is not changed.</p><button type="button" class="danger" data-auth-remove>Remove ${authEsc(d.label)}</button></details>` : ''}`;
    next = 'Save and finish';
  }
  const steps = authSteps(d);
  return `<form id="auth-wizard" class="panel auth-wizard" autocomplete="off" novalidate>
    <div class="panel-title"><h2>${authEsc(title)}</h2>${saved ? authBadge(saved) : ''}<button type="button" class="icon" data-auth-cancel aria-label="Close setup" title="Close">${icon('close')}</button></div>
    ${authStepper()}
    <div class="auth-step"><h3 class="auth-step-title">${v.step+1}. ${authEsc(steps[v.step])}</h3>${body}</div>
    <div class="alert" role="alert" ${authNote ? '' : 'hidden'}>${authEsc(authNote)}</div>
    <div class="actions">${v.step > (v.mode==='new' ? 0 : 1) ? '<button type="button" data-auth-back>Back</button>' : '<button type="button" data-auth-cancel>Cancel</button>'}
      <button class="primary" ${v.busy ? 'disabled' : ''}>${v.busy ? 'Saving…' : next}</button></div>
  </form>`;
}
function authConnectSaml(d, saved) {
  const mode = authView.source || (d.metadata_url || !saved?.idp_entity_id ? 'url' : 'manual');
  const cert = saved?.certificate;
  const tab = (k,t) => `<button type="button" role="tab" aria-selected="${mode===k}" class="${mode===k ? 'active' : ''}" data-auth-source="${k}">${t}</button>`;
  const urlLabel = d.vendor==='entra' ? 'App Federation Metadata Url' : 'Metadata URL';
  const found = saved?.idp_entity_id ? `<div class="auth-found">${icon('check')}<dl>
      <div><dt>Issuer</dt><dd class="mono">${authEsc(saved.idp_entity_id)}</dd></div>
      <div><dt>Sign-on URL</dt><dd class="mono">${authEsc(saved.sso_url)}</dd></div>
      ${cert ? `<div><dt>Certificate</dt><dd>${authEsc(cert.subject)}, expires ${cert.expires ? new Date(cert.expires*1000).toLocaleDateString() : '—'}${cert.count>1 ? ` (+${cert.count-1} more)` : ''}</dd></div>` : ''}</dl></div>` : '';
  return `<div class="auth-source" role="tablist">${tab('url',urlLabel)}${tab('xml','Metadata XML')}${tab('manual','Enter by hand')}</div>
    <div class="settings-form">
    ${mode==='url' ? authField('metadata_url',urlLabel,d.metadata_url,`maxlength="1024" inputmode="url" placeholder="${d.vendor==='entra' ? 'https://login.microsoftonline.com/…/federationmetadata/2007-06/federationmetadata.xml?appid=…' : 'https://…'}"`,'',true)
      : mode==='xml' ? `<label class="wide">Metadata XML<textarea name="metadata_xml" rows="6" placeholder="Paste the whole file, starting with &lt;?xml or &lt;EntityDescriptor">${authEsc(d.metadata_xml)}</textarea></label>`
      : authField('idp_entity_id',d.vendor==='entra' ? 'Microsoft Entra Identifier' : 'Identity provider Entity ID (Issuer)',d.idp_entity_id,'maxlength="512"','',true)
        + authField('sso_url',d.vendor==='entra' ? 'Login URL' : 'Single sign-on URL',d.sso_url,'maxlength="1024"','',true)
        + `<label class="wide">${d.vendor==='entra' ? 'Certificate (Base64)' : 'Signing certificate'}<textarea name="certificate" rows="4" placeholder="${cert ? 'Saved. Paste a new one to replace it.' : 'Open the downloaded .cer file in Notepad and paste everything'}">${authEsc(d.certificate)}</textarea></label>`}
    </div>${found}`;
}
function authCertificate(label, c) {
  return `<div><dt>${authEsc(label)}</dt><dd>Thumbprint <code class="mono">${authEsc(c.sha256.replace(/:/g,'').slice(0,40))}…</code>, expires ${new Date(c.expires*1000).toLocaleDateString()}
    <button type="button" data-auth-cert-download="${label==='Next certificate' ? 'next' : 'current'}">${icon('download')}Download .cer</button></dd></div>`;
}
function authCertificatePanel(d, saved) {
  const cur = saved?.client_certificate, next = saved?.next_certificate;
  return `<div class="wide auth-cert"><p>Stratum keeps the private key. Upload the certificate in the app registration under <b>Certificates &amp; secrets → Certificates → Upload certificate</b>. Nothing secret is copied or pasted.</p>
    <dl>${cur ? authCertificate('Certificate in use', cur) : ''}${next ? authCertificate('Next certificate', next) : ''}</dl>
    ${!cur ? '<button type="button" data-auth-cert-new>Create certificate</button>'
      : next ? '<button type="button" data-auth-cert-activate>I uploaded the next certificate: switch to it</button>'
      : '<button type="button" data-auth-cert-new>Create the next certificate</button>'}</div>`;
}
function authConnectOidc(d, saved) {
  if (d.vendor==='entra') {
    const choice = (v,t,x) => `<label class="auth-choice ${d.credential===v ? 'chosen' : ''}"><input type="radio" name="credential" value="${v}" ${d.credential===v ? 'checked' : ''}><span><b>${t}</b><small>${x}</small></span></label>`;
    const how = `<div class="wide"><p>How Stratum proves itself to Microsoft</p><div class="auth-choices" role="radiogroup" aria-label="Credential">
      ${choice('certificate','Certificate <em class="badge online">Recommended</em>','Stratum creates the key and keeps it. You upload only the certificate.')}
      ${choice('secret','Client secret','A shared secret you copy from Microsoft and paste here.')}</div></div>`;
    const secretField = `<label>Client secret value<input type="password" name="client_secret" maxlength="2048" autocomplete="new-password" value="${authEsc(d.client_secret)}" placeholder="${saved?.has_secret ? 'Saved. Leave blank to keep it' : 'The secret Value, not its ID'}"></label>`;
    return `<div class="settings-form">${authField('tenant_id','Directory (tenant) ID',d.tenant_id,'maxlength="255" placeholder="00000000-0000-0000-0000-000000000000"')
      + authField('client_id','Application (client) ID',d.client_id,'maxlength="64" placeholder="00000000-0000-0000-0000-000000000000"')}
      ${how}${d.credential==='certificate' ? authCertificatePanel(d, saved) : secretField}</div>`;
  }
  const secret = `<label>Client secret value<input type="password" name="client_secret" maxlength="2048" autocomplete="new-password" value="${authEsc(d.client_secret)}" placeholder="${saved?.has_secret ? 'Saved. Leave blank to keep it' : d.vendor==='entra' ? 'The secret Value, not its ID' : 'Client secret'}"></label>`;
  return `<div class="settings-form">${d.vendor==='entra'
    ? authField('tenant_id','Directory (tenant) ID',d.tenant_id,'maxlength="255" placeholder="00000000-0000-0000-0000-000000000000"')
      + authField('client_id','Application (client) ID',d.client_id,'maxlength="64" placeholder="00000000-0000-0000-0000-000000000000"')
    : authField('issuer','Issuer URL',d.issuer,'maxlength="512" inputmode="url" placeholder="https://example.okta.com"')
      + authField('client_id','Client ID',d.client_id,'maxlength="255"')}${secret}</div>`;
}
function authMappings(d) {
  const orgs = authInfo.organizations;
  const opt = (list,value) => list.map(([x,t])=>`<option value="${authEsc(x)}" ${String(value)===String(x) ? 'selected' : ''}>${authEsc(t)}</option>`).join('');
  const body = d.mappings.map((m,i)=>{
    const org = orgs.find(o=>o.id===m.tenant) || orgs[0] || {sites:[],tags:[]};
    const k = name => `data-map="${i}" data-k="${name}"`;
    const target = m.level==='site' ? `<select ${k('target')} aria-label="Site"><option value="">Choose a site</option>${opt(org.sites.map(s=>[s,s]),m.target)}</select>`
      : m.level==='tag' ? `<input ${k('target')} list="auth-tags-${authEsc(org.id)}" maxlength="32" value="${authEsc(m.target)}" placeholder="Tag" aria-label="Site tag">`
      : '<span class="muted">—</span>';
    const privileges = m.level==='organization' ? authPrivileges.slice(0,2) : authPrivileges;
    return `<tr><td><input ${k('group')} maxlength="256" value="${authEsc(m.group)}" placeholder="${authGroupHints[d.vendor] || authGroupHints.other}" aria-label="Group"></td>
      <td><select ${k('level')} aria-label="Access level">${opt(authLevels,m.level)}</select></td>
      <td>${m.level==='platform' ? '<span class="muted">All organizations</span>' : `<select ${k('tenant')} aria-label="Organization">${opt(orgs.map(o=>[o.id,o.name]),m.tenant)}</select>`}</td>
      <td>${target}</td>
      <td>${m.level==='platform' ? '<span class="badge online">Full</span>' : `<select ${k('privilege')} aria-label="Privilege">${opt(privileges,m.privilege)}</select>`}</td>
      <td><button type="button" class="icon" data-map-remove="${i}" aria-label="Remove mapping">${icon('close')}</button></td></tr>`;
  }).join('');
  const lists = orgs.map(o=>`<datalist id="auth-tags-${authEsc(o.id)}">${o.tags.map(t=>`<option value="${authEsc(t)}">`).join('')}</datalist>`).join('');
  return `<div class="auth-mappings">${d.mappings.length ? `<div class="auth-scroll"><table><thead><tr><th>Group</th><th>Gives</th><th>Organization</th><th>Site or tag</th><th>Privilege</th><th></th></tr></thead><tbody>${body}</tbody></table></div>` : '<p class="muted">No groups mapped yet. Start with the group of network administrators.</p>'}
    ${lists}<button type="button" data-map-add>${icon('plus')}Add group</button></div>`;
}

// Read what the current step shows into the draft.
function authRead(form) {
  const d = authView.draft;
  if (!form) return d;
  for (const el of form.querySelectorAll('input[name],select[name],textarea[name]')) {
    if (el.type==='radio') { if (el.checked) d[el.name] = el.value; continue }
    if (el.type==='checkbox') { d[el.name] = el.checked; continue }
    d[el.name] = el.value.trim();
  }
  form.querySelectorAll('[data-map]').forEach(el=>{ const m = d.mappings[Number(el.dataset.map)]; if (m) m[el.dataset.k] = el.value });
  return d;
}
async function authSave(draft, note='') {
  authInfo = await api('settings/authentication', authPayload(draft));
  authNote = note;
}
async function authNext(form) {
  const v = authView, d = authRead(form), last = authSteps(d).length - 1;
  authNote = '';
  if (v.step===0) {
    if (!d.vendor || !d.protocol) { authNote = 'Choose an identity provider and a protocol.'; return settingsPage() }
    d.id = authNewId(d.vendor, d.protocol);
    d.label = authNewLabel(d.vendor, d.protocol);
    Object.assign(d, {groups_attribute:'', username_claim:'preferred_username', groups_claim:'groups', scopes:'openid profile email', enabled:true});
  }
  if (v.step===3) {
    const missing = d.protocol==='saml'
      ? (!d.metadata_url && !d.metadata_xml && !(d.idp_entity_id && d.sso_url && (d.certificate || authSaved()?.certificate)) && 'Paste the metadata URL, the metadata XML, or all three values.')
      : (!(d.vendor==='entra' ? d.tenant_id : d.issuer) || !d.client_id ? (d.vendor==='entra' ? 'Enter the tenant ID and client ID.' : 'Enter the issuer URL and client ID.')
        : d.vendor==='entra' && d.credential==='certificate' ? (!authSaved()?.client_certificate && 'Create the certificate and upload it to Microsoft.')
        : !d.client_secret && !authSaved()?.has_secret && 'Paste the client secret value.');
    if (missing) { authNote = missing; return settingsPage() }
  }
  if (v.step===4 && !d.mappings.some(m=>m.group.trim())) { authNote = 'Map at least one group, or nobody will be able to sign in.'; return settingsPage() }
  // Save at every step, kept off until the last one, so addresses and progress are real.
  const keepOn = v.step===last ? d.enabled : (authSaved()?.enabled ?? false);
  v.busy = true; settingsPage();
  try {
    await authSave({...d, enabled:keepOn});
    d.certificate = ''; d.metadata_xml = ''; d.client_secret = '';
    const saved = authSaved();
    if (saved) Object.assign(d, {idp_entity_id:saved.idp_entity_id, sso_url:saved.sso_url, groups_attribute:saved.groups_attribute, issuer:saved.issuer, tenant_id:saved.tenant_id, client_id:saved.client_id});
    if (v.step===3 && d.protocol==='saml') v.source = '';
    if (v.step===last) { authView = null; authTests = {}; authNote = d.enabled ? `Saved. Test Sign in with ${d.label} in a private window before you sign out.` : 'Saved. The button stays off until you turn it on.' }
    else if (v.step===3 && d.protocol==='saml' && !v.confirmed) { v.confirmed = true; authNote = '' } // show what was read before moving on
    else { v.step++; v.confirmed = false }
  } catch (err) { authNote = err.message }
  v.busy = false;
  settingsPage();
}

$('settings-view').addEventListener('click', async e=>{
  if (settingsTab!=='authentication' || !authInfo) return;
  const t = sel => e.target.closest(sel);
  if (t('[data-copy]')) {
    const b = t('[data-copy]');
    navigator.clipboard?.writeText(b.dataset.copy).then(()=>{ b.classList.add('copied'); setTimeout(()=>b.classList.remove('copied'),1200) });
    return;
  }
  if (t('[data-auth-add]')) {
    authNote = ''; authTests = {};
    authView = {mode:'new', step:0, draft:{...authDraft({vendor:'entra', protocol:'saml', mappings:[]}), id:'', label:''}};
    return settingsPage();
  }
  if (t('[data-auth-edit]')) {
    const item = authInfo.connections.find(i=>i.id===t('[data-auth-edit]').dataset.authEdit);
    authNote = ''; authTests = {};
    authView = {mode:'edit', step:item.status.ready ? 4 : 1, draft:authDraft(item)};
    return settingsPage();
  }
  if (t('[data-auth-test]')) {
    const id = t('[data-auth-test]').dataset.authTest;
    if (authView) authRead($('auth-wizard'));
    authTests[id] = {ok:true, detail:'Checking the saved settings…'};
    settingsPage();
    try { authTests[id] = await api('settings/authentication/test/' + encodeURIComponent(id), {}); authInfo = await api('settings/authentication') }
    catch (err) { authTests[id] = {ok:false, detail:err.message} }
    return settingsPage();
  }
  if (!authView) return;
  const form = $('auth-wizard');
  if (t('[data-auth-cancel]')) {
    // A new method that never got as far as connecting is not kept.
    const saved = authSaved();
    if (authView.mode==='new' && saved && !saved.status.ready && !saved.enabled) {
      const body = authPayload();
      body.connections = body.connections.filter(i=>i.id!==saved.id);
      try { authInfo = await api('settings/authentication', body) } catch {}
    }
    authView = null; authNote = '';
    return settingsPage();
  }
  if (t('[data-auth-back]')) { authRead(form); authNote = ''; authView.confirmed = false; authView.step--; return settingsPage() }
  if (t('[data-auth-source]')) { authRead(form); authView.source = t('[data-auth-source]').dataset.authSource; return settingsPage() }
  if (t('[data-map-add]')) {
    authRead(form);
    authView.draft.mappings.push({group:'', level:'platform', tenant:authInfo.organizations[0]?.id || '', target:'', privilege:'full'});
    settingsPage();
    $('auth-wizard')?.querySelector(`[data-map="${authView.draft.mappings.length-1}"][data-k="group"]`)?.focus();
    return;
  }
  if (t('[data-auth-cert-new]') || t('[data-auth-cert-activate]')) {
    const d = authRead(form), activate = !!t('[data-auth-cert-activate]');
    authNote = '';
    try {
      // The method must be saved (still off) before it can hold a certificate.
      // Until a certificate exists, keep the saved way of signing in so an active
      // method stays usable while the certificate is uploaded.
      const saved = authSaved();
      if (!activate) await authSave({...d, enabled:saved?.enabled ?? false, credential:saved?.client_certificate ? d.credential : (saved?.credential || 'secret')});
      authInfo = await api('settings/authentication/' + encodeURIComponent(d.id) + '/certificate', {activate});
      authNote = activate ? 'Switched. You can delete the old certificate in Microsoft Entra.' : 'Certificate created. Download it and upload it to the app registration.';
    } catch (err) { authNote = err.message }
    return settingsPage();
  }
  if (t('[data-auth-cert-download]')) {
    const saved = authSaved(), which = t('[data-auth-cert-download]').dataset.authCertDownload;
    const cert = which==='next' ? saved?.next_certificate : saved?.client_certificate;
    if (!cert) return;
    const a = document.createElement('a');
    a.href = URL.createObjectURL(new Blob([cert.pem], {type:'application/x-x509-ca-cert'}));
    a.download = `stratum-sign-in-${saved.id}${which==='next' ? '-next' : ''}.cer`;
    document.body.append(a); a.click(); a.remove();
    setTimeout(()=>URL.revokeObjectURL(a.href), 1000);
    return;
  }
  if (t('[data-map-remove]')) { authRead(form); authView.draft.mappings.splice(Number(t('[data-map-remove]').dataset.mapRemove),1); return settingsPage() }
  if (t('[data-auth-remove]')) {
    const id = authView.draft.id, label = authView.draft.label;
    try {
      const body = authPayload();
      body.connections = body.connections.filter(i=>i.id!==id);
      authInfo = await api('settings/authentication', body);
      authView = null; authNote = `${label} removed.`;
    } catch (err) { authNote = err.message }
    return settingsPage();
  }
});
$('settings-view').addEventListener('change', async e=>{
  if (settingsTab!=='authentication' || !authInfo) return;
  const form = $('auth-wizard');
  if (form && e.target.closest('#auth-wizard')) {
    // Choices and mapping levels redraw the step with the matching options.
    const name = e.target.name, map = e.target.dataset.map !== undefined ? e.target.dataset.k : '';
    if (['vendor','protocol','label','credential'].includes(name) || ['level','tenant'].includes(map)) {
      authRead(form);
      const d = authView.draft;
      if (name==='vendor') d.protocol = authVendors[d.vendor].protocols[0];
      if (map) {
        const m = d.mappings[Number(e.target.dataset.map)];
        m.target = '';
        if (m.level==='organization' && m.privilege==='monitor') m.privilege = 'read';
        if (m.level!=='platform' && !m.tenant) m.tenant = authInfo.organizations[0]?.id || '';
      }
      settingsPage();
    }
    return;
  }
  if (e.target.name==='stay') {
    try { authStay = await api('settings/stay-signed-in',{days:Number(e.target.value)}); authNote = 'Saved.' }
    catch (err) { authNote = err.message }
    settingsPage();
    return;
  }
  if (e.target.name==='local' && e.target.closest('#auth-local')) {
    try { authInfo = await api('settings/authentication', authPayload(null, e.target.value)); authNote = 'Saved.' }
    catch (err) { authNote = err.message }
    settingsPage();
  }
});
$('settings-view').addEventListener('submit', e=>{
  if (e.target.id!=='auth-wizard') return;
  e.preventDefault();
  authNext(e.target);
});
