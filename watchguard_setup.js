'use strict';

// From the page of a WatchGuard Firebox that Stratum set up: the passwords Stratum keeps for
// it, and changing them. Adding one is in add_firewall.js; the server side of both is
// watchguard_setup.py.
//  - GET, POST devices/{id}/managed-passwords
const watchguardSetup = (() => {
  const e = escapeText;
  const dialog = () => $('watchguard-setup');
  const body = () => $('wg-body');
  const PARTS = {account:'Administrator for Stratum', user:'SNMP sign-in'};
  const MARKS = {ready:['check','Ready','ok'], change:['edit','Will change','change'], done:['check','Done','ok'], fail:['warning','Problem','fail'], skip:['dots','Skipped','skip']};
  let state = null;

  const off = () => state.busy ? ' disabled' : '';
  const lines = list => `<ul class="test-steps">${list.map(x=>{
    const [image,said,tone] = MARKS[x.state];
    return `<li data-state="${tone}">${icon(image)}<div><b>${e(PARTS[x.part])}</b><span class="guide-sr">${said}</span><p>${e(x.detail)}</p></div></li>`;
  }).join('')}</ul>`;

  function draw() {
    const k = state.kept, f = state.found, alert = text => text ? `<div class="alert" role="alert">${text}</div>` : '';
    const inner = !k ? '' : !k.managed ? `<p class="fg-lead">Stratum has no administrator on this Firebox, because it was added by hand. To let Stratum manage its passwords, remove it here and add it again with its admin sign-in.</p>` :
      `<p class="fg-lead">Stratum signs in to this Firebox with its own administrator <b>${e(k.name)}</b> and an SNMP user of the same name. It made both passwords and keeps them encrypted. Last changed ${e(date(k.changed))} by ${e(k.actor)}.</p>
      ${f?.setup ? lines(f.setup) : ''}
      ${alert(k.unsure ? 'Stratum did not see how the last change ended. It has the old and the new passwords and can find out which ones work.' : '')}
      ${alert(e(k.blocked || ''))}
      <p class="uh-hint">${icon('guide')}<span>Removing this firewall from Stratum leaves the administrator ${e(k.name)} and the policy Stratum-SNMP on the Firebox. Delete them there under System, Users and Roles, and Firewall Policies.</span></p>`;
    body().innerHTML = `<div class="dialog-head"><h2 id="wg-title">Access Stratum manages</h2>
        <button type="button" class="icon" aria-label="Close" data-wg="close"${off()}>${icon('close')}</button></div>${inner}${alert(e(state.error))}
      <div class="uh-progress" role="status" aria-live="polite">${state.busy ? '<span class="uh-spin"></span>'+e(state.busy) : ''}</div>
      <div class="actions"><button type="button" data-wg="close"${off()}>Close</button>
        ${k?.managed && !k.blocked ? `<button type="submit" class="primary"${off()}>${k.unsure ? 'Find out' : 'Change it now'}</button>` : ''}</div>`;
    if (state.error) body().querySelector('.alert:last-of-type')?.scrollIntoView({block:'nearest'});
  }
  // The answer to one request, or null when the dialog was closed meanwhile.
  async function ask(work) {
    const mine = state;
    let found = null;
    try { found = await work() } catch (err) { mine.error = err.message }
    return state===mine ? {found} : null;
  }
  async function look() {
    const got = await ask(()=>api('devices/'+state.device+'/managed-passwords'));
    if (!got) return;
    if (got.found) state.kept = got.found;
    state.busy = ''; draw();
  }
  async function change() {
    const what = state.kept.unsure ? 'settle' : 'rotate';
    Object.assign(state,{error:'', busy:what==='settle' ? 'Signing in to find out…' : 'Changing the passwords. This can take a minute…'});
    draw();
    const got = await ask(()=>api('devices/'+state.device+'/managed-passwords',{what},AbortSignal.timeout(98000)));
    if (!got) return;
    state.found = got.found;
    if (got.found?.status==='error') state.error = got.found.reason;
    await look();
  }

  function mount() {
    const box = dialog();
    if (box.dataset.ready) return;
    box.dataset.ready = '1';
    box.addEventListener('click',event=>{ if (event.target.closest('[data-wg]') && !state.busy) box.close() });
    box.addEventListener('submit',event=>{ event.preventDefault(); if (!state.busy && state.kept?.managed) change() });
    box.addEventListener('cancel',event=>{ if (state?.busy) event.preventDefault() });
    box.addEventListener('close',()=>{ if (box.open) return; state = null; body().replaceChildren() });
  }
  document.addEventListener('click',event=>{
    const b = event.target.closest('[data-managed-passwords]');
    if (!b || !admin) return;
    mount();
    state = {device:b.dataset.managedPasswords, kept:null, found:null, busy:'Looking…', error:''};
    draw(); dialog().showModal();
    look();
  });
  return {
    // On the page of a Firebox.
    link: d => d.platform==='watchguard' && admin && !preview() ? `<p class="report-note"><button type="button" class="link" data-managed-passwords="${e(d.id)}">Access Stratum manages</button></p>` : ''
  };
})();
