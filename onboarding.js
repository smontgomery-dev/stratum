'use strict';

// New customer onboarding (onboarding.py): six steps, saved as a draft after each
// one so anyone with Global rights can continue later. Stratum never asks for
// Cloudflare API credentials: step 2 shows what to set in Cloudflare and Entra.
let onboard = null;
const onboardSteps = ['Organization','Sign-in','Administrator','Sites','Stratum Sensor','Review'];

async function onboardingDrafts() {
  const box = $('onboarding-drafts');
  if (!box) return;
  const list = await api('onboarding').catch(()=>[]);
  if (!list?.length || !$('onboarding-drafts')) return;
  box.innerHTML = `<section class="panel onboarding-drafts"><div class="panel-title"><h2>Onboarding drafts</h2></div>
    <p>These organizations exist, but their own people cannot sign in until you open them.</p><ul>${list.map(d=>`<li><b>${escapeText(d.name)}</b><small>Step ${d.step} of 6 · ${escapeText(onboardSteps[d.step-1] || '')} · saved ${escapeText(date(d.updated))} by ${escapeText(d.actor)}</small>
      <button type="button" class="primary" data-onboard-open="${escapeText(d.id)}" data-name="${escapeText(d.name)}">Open now</button><button type="button" data-onboard="${escapeText(d.id)}">Continue setup</button><button type="button" class="danger" data-onboard-discard="${escapeText(d.id)}" data-name="${escapeText(d.name)}">Discard</button></li>`).join('')}</ul></section>`;
  box.onclick = async e => {
    e.stopPropagation();
    const go = e.target.closest('[data-onboard]');
    if (go) return onboardCustomer(go.dataset.onboard);
    const ready = e.target.closest('[data-onboard-open]');
    if (ready) return editor('Open '+ready.dataset.name,'Its people can sign in right away. Steps you have not done are skipped; you can do them later inside the organization.',
      '',()=>api(`onboarding/${ready.dataset.onboardOpen}/finish?skip=true`,{}).then(()=>{ orgSummary = null }),'Open organization');
    const gone = e.target.closest('[data-onboard-discard]');
    if (gone) editor('Discard draft',`Delete ${gone.dataset.name} and everything the wizard created in it? Accounts that were created stay, without access.`,
      field('Type the organization name to confirm','confirm','','required autocomplete="off"'),
      data=>api(`onboarding/${gone.dataset.onboardDiscard}/discard`,data).then(()=>{ orgSummary = null }),'Discard');
  };
}

async function onboardCustomer(id,name='') {
  onboard = id ? await api('onboarding/'+encodeURIComponent(id)).catch(err=>{ message('warning',err.message); return null }) : {name, step:1, data:{}, steps:onboardSteps};
  if (!onboard) return;
  onboard.view = Math.min(onboard.step, 6);
  editor('Guided setup', id ? onboard.name+' · draft' : 'Six steps, saved after each one. The organization opens to its people at the last step.', '', async()=>{}, 'Next');
  onboardDraw();
  $('editor').onsubmit = async e => { e.preventDefault(); await onboardNext(e.submitter?.dataset.skip==='1') };
}

function onboardDraw() {
  const o = onboard, step = o.view, d = o.data || {}, org = d.organization || {}, a = o.address || {}, g = o.guide || {};
  const copy = (label, value) => `<div class="auth-copy"><dt>${escapeText(label)}</dt><dd><code class="mono">${escapeText(value)}</code></dd></div>`;
  let body = '';
  if (step===1) body = field('Organization name','name',org.name || o.name || '','required maxlength="80"')
    + field('Display name','display_name',org.display_name || '','maxlength="120"')
    + field('Customer identifier','customer_id',org.customer_id || '','pattern="[a-z0-9][a-z0-9\\-]{1,39}" placeholder="acme"')
    + field('Time zone','timezone',org.timezone || Intl.DateTimeFormat().resolvedOptions().timeZone || '','placeholder="America/Chicago"')
    + field('Primary contact','contact',org.contact || '','maxlength="200"')
    + (o.id ? '' : field('Collector','collector',org.collector || 'local','pattern="[a-zA-Z0-9_.\\-]{1,48}"')+'<small>Which collector polls this customer\'s devices. Leave “local” for this server.</small>');
  if (step===2) body = `<p>Each customer signs in at its own address, with its own Microsoft 365. Set these up by hand; Stratum needs no Cloudflare credentials and changes nothing there.</p>
    <dl class="auth-copy-list">${copy('Entra › Enterprise app › SAML › Identifier (Entity ID)', g.entity_id || '')}${copy('Reply URL', g.reply_url || '')}
      ${(g.saml_attributes || []).map(x=>copy('Cloudflare SAML attribute', x)).join('')}</dl>`
    + field('Hostname','hostname',a.hostname || '','placeholder="acme.stratumnetops.com"')
    + field('Cloudflare team domain','team_domain',a.team_domain || g.team || '','')
    + field('Application Audience (AUD) tag','audience',a.audience || '','placeholder="Add later if the Access application is not made yet"')
    + field('Customer Microsoft 365 tenant ID','entra_tenant',a.entra_tenant || '','placeholder="00000000-0000-0000-0000-000000000000"')
    + field('Cloudflare identity provider ID (for your records)','idp',a.idp || '','');
  if (step===3) body = (o.people?.length ? `<p>Already added: ${o.people.map(escapeText).join(', ')}.</p>` : '')
    + field('Username','username',d.administrator?.username || '','pattern="[\\w.@\\-]+" maxlength="100"')
    + field('Display name','display_name','','maxlength="120"')
    + field('Microsoft 365 email','email',d.administrator?.email || '','type="email"')
    + (o.address ? `<small>They are invited to ${escapeText(o.address.hostname)} and have no Stratum password. After their first sign-in there, approve them on the Administrators page.</small>`
      : field('Password (14+ characters, only while Cloudflare Access sign-in is off)','password','','type="password" minlength="14" autocomplete="new-password"'));
  if (step===4) body = `<label>Sites, one per line<textarea name="sites" rows="6" placeholder="Headquarters\nWarehouse">${escapeText((o.sites?.length ? o.sites : d.sites || []).join('\n'))}</textarea></label>
    <small>Up to 120. Afterwards, the map on Network-wide asks for each site&#39;s address or coordinates. Networks and tags can be set later too.</small>`;
  if (step===5) body = `<p>Stratum Sensors link the customer's networks to Stratum over an outbound connection. Install one per site from Stratum Sensors after the organization opens${g.connector_host ? `; they connect to <code>${escapeText(g.connector_host)}</code>` : ''}.</p>
    <p class="muted">Stratum Sensors never use the sign-in address: they authenticate with their own certificate and are never sent to an interactive login.</p>`;
  if (step===6) body = `<dl class="access-facts"><dt>Organization</dt><dd>${escapeText(org.display_name || org.name || o.name)}${org.customer_id ? ' · '+escapeText(org.customer_id) : ''}</dd>
    <dt>Sign-in address</dt><dd>${o.address ? escapeText(o.address.hostname)+' · '+escapeText(o.address.status)+(o.address.audience ? '' : ' · AUD still missing') : 'skipped'}</dd>
    <dt>Administrators</dt><dd>${o.people?.length ? o.people.map(escapeText).join(', ') : 'none yet'}</dd>
    <dt>Sites</dt><dd>${o.sites?.length ? o.sites.map(escapeText).join(', ') : 'none yet'}</dd></dl>
    <p>Opening the organization lets its people in. Make its sign-in address operational in Settings › Authentication once the first administrator has signed in.</p>`;
  $('editor-fields').innerHTML = `<ol class="auth-steps">${onboardSteps.map((s,i)=>`<li class="${i+1===step ? 'active' : i+1<step ? 'done' : ''}">${i+1<step ? icon('check') : `<span>${i+1}</span>`}${s}</li>`).join('')}</ol>
    ${body}<div class="onboard-nav">${step>1 ? '<button type="button" id="onboard-back">Back</button>' : ''}${[2,3,4,5].includes(step) ? '<button type="submit" data-skip="1">Skip for now</button>' : ''}</div>`;
  $('apply').textContent = step===6 ? 'Open organization' : 'Save and continue';
  if ($('onboard-back')) $('onboard-back').onclick = () => { onboard.view--; message('editor-error'); onboardDraw() };
}

async function onboardNext(skip) {
  const o = onboard, f = form('editor');
  message('editor-error');
  $('apply').disabled = true;
  try {
    if (o.view===1 && !o.id) {
      const body = {name:f.name, display_name:f.display_name, timezone:f.timezone, contact:f.contact, collector:f.collector || 'local'};
      if (f.customer_id) body.customer_id = f.customer_id;
      Object.assign(onboard, await api('onboarding', body));
    } else if (o.view < 6) {
      let data = {};
      if (!skip) {
        if (o.view===1) data = {...(o.data.organization || {}), name:f.name, display_name:f.display_name, timezone:f.timezone, contact:f.contact, customer_id:f.customer_id || null};
        if (o.view===2) data = {hostname:f.hostname, team_domain:f.team_domain, audience:f.audience, entra_tenant:f.entra_tenant, idp:f.idp};
        if (o.view===3) { data = {username:f.username, display_name:f.display_name, email:f.email}; if (f.password) data = {...data, sign_in:'password', password:f.password} }
        if (o.view===4) data = {sites:String(f.sites || '').split('\n').map(x=>x.trim()).filter(Boolean)};
      }
      Object.assign(onboard, await api(`onboarding/${o.id}/step`, {step:o.view, data, skip}));
    } else {
      await api(`onboarding/${o.id}/finish`, {});
      $('manage').close();
      orgSummary = null;
      await sync();
      return;
    }
    onboard.view = Math.min(onboard.view + 1, 6);
    onboardDraw();
  } catch (err) { message('editor-error', err.message) }
  finally { $('apply').disabled = false }
}
