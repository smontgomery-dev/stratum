'use strict';

// Add device › WatchGuard › set up by Stratum. Three steps: the sign-in of an administrator,
// a review of what Stratum changes on the Firebox, and watching SNMP and logs arrive. And
// from the page of a Firebox: the passwords Stratum keeps for it. The server side is
// watchguard_setup.py.
//  - GET  watchguard-setup?site=            where the site's logs go
//  - POST watchguard-setup/check            reads the Firebox, changes nothing
//  - POST watchguard-setup                  makes the reviewed changes and adds the Firebox
//  - GET, POST devices/{id}/managed-passwords
// The administrator's password stays in this dialog and is cleared when it closes.
const watchguardSetup = (() => {
  const e = escapeText;
  const dialog = () => $('watchguard-setup');
  const body = () => $('wg-body');
  const STEPS = ['Sign-in','Review','Done'];
  const PARTS = {account:'Administrator for Stratum', user:'SNMP sign-in', policy:'SNMP policy', syslog:'Logs', snmp:'SNMP answer'};
  const MARKS = {ready:['check','Ready','ok'], change:['edit','Will change','change'], choose:['warning','Your choice','warn'], done:['check','Done','ok'], fail:['warning','Problem','fail'], skip:['dots','Skipped','skip']};
  let state = null, timer = null, run = 0;

  const fresh = site => ({step:0, site, name:'', address:'', username:'admin', password:'', port:4118, source:'', slot:null, pin:'', fingerprint:'',
    info:null, found:null, busy:'', error:'', stuck:false, uid:'', heard:false, device:null, kept:null});
  // As ssh and PuTTY show it.
  const pinText = pin => 'SHA256:'+btoa(String.fromCharCode(...pin.match(/../g).map(x=>parseInt(x,16)))).replace(/=+$/,'');
  const alert = () => state.error ? `<div class="alert" role="alert">${e(state.error)}</div>` : '';
  const progress = () => `<div class="uh-progress" role="status" aria-live="polite">${state.busy ? '<span class="uh-spin"></span>'+e(state.busy) : ''}</div>`;
  const off = () => state.busy ? ' disabled' : '';
  const top = title => `<div class="dialog-head"><h2 id="wg-title">${title}</h2>
      <button type="button" class="icon" aria-label="Close" data-wg="close"${off()}>${icon('close')}</button></div>`;
  const row = (tone,image,title,text) => `<li data-state="${tone}">${icon(image)}<div><b>${title}</b><p>${e(text)}</p></div></li>`;
  const lines = list => `<ul class="test-steps">${list.map(x=>{
    const [image,said,tone] = MARKS[x.state];
    return `<li data-state="${tone}">${icon(image)}<div><b>${e(PARTS[x.part])}</b><span class="guide-sr">${said}</span><p>${e(x.detail)}</p></div></li>`;
  }).join('')}</ul>`;

  function head() {
    return top('Add a WatchGuard Firebox')+`<div class="uh-meta">${icon('building')}<span>${e(activeOrganization().name)}</span></div>
      <ol class="uh-steps" aria-label="Setup progress">${STEPS.map((name,i)=>
        `<li class="${i<state.step?'done':''}"${i===state.step?' aria-current="step"':''}><span>${i<state.step?icon('check'):i+1}</span>${name}</li>`).join('')}</ol>`;
  }

  // ------------------------------------------------------------- step 1
  function signInStep() {
    const i = state.info, ready = i && !i.blocked && !i.waiting;
    const sites = locations.map(s=>s.name).filter(n=>!currentUser.scope || n===currentUser.scope);
    const note = !i ? '' : i.blocked ? `<div class="alert" role="alert">${e(i.blocked)} Please set it up by hand instead.</div>` :
      i.waiting ? `<div class="alert" role="alert">The Stratum Relay of this site cannot receive logs yet. ${e(i.waiting)}</div>` :
      !i.relays.length ? `<p class="uh-note">${icon('warning')}<span>This site has no Stratum Relay, so it cannot receive the firewall's logs. SNMP works without one.</span></p>` : '';
    const key = state.fingerprint ? `<div class="uh-cert" role="group" aria-label="SSH key of the Firebox">
        <b>${icon('lock')}Confirm the SSH key of the Firebox</b>
        <p>The password has not been sent yet. To compare, run <code>ssh -p ${e(state.port)} ${e(state.username)}@${e(state.address)}</code> on a computer beside the Firebox. It shows the same fingerprint:</p>
        <code>${e(pinText(state.fingerprint))}</code>
        <button type="button" class="primary" data-wg="trust"${off()}>It matches, continue</button></div>` : '';
    return `<h3>Sign in once. Stratum does the rest</h3>
      <p class="fg-lead">Stratum uses this sign-in to set up the Firebox and does not keep it. It makes an administrator of its own on the Firebox and manages that password and the SNMP passwords for you.</p>
      <div class="pair"><label>Firewall name<input name="name" maxlength="64" required autocomplete="off" autocapitalize="none" spellcheck="false" placeholder="edge-firebox-01" value="${e(state.name)}"></label>
        <label>Site<select name="site">${sites.includes(state.site) ? '' : '<option value="">Choose a site</option>'}${sites.map(n=>`<option${n===state.site?' selected':''}>${e(n)}</option>`).join('')}</select></label></div>
      ${note}
      ${ready ? `<div class="pair"><label>Address<input name="address" maxlength="15" required inputmode="decimal" autocomplete="off" placeholder="192.0.2.1" value="${e(state.address)}"></label>
          <label>Command line port<input name="port" type="number" min="1" max="65535" value="${e(state.port)}"></label></div>
        <div class="pair"><label>Administrator<input name="username" maxlength="64" required autocomplete="off" autocapitalize="none" spellcheck="false" value="${e(state.username)}"></label>
          <label>Password<input name="password" type="password" maxlength="128" required autocomplete="new-password" value="${e(state.password)}"></label></div>
        ${i.relays.length ? '' : `<label>Address the Firebox sees Stratum come from<input name="source" maxlength="15" required inputmode="decimal" autocomplete="off" value="${e(state.source)}"><small>SNMP is allowed from this address only.</small></label>`}
        <p class="uh-hint">${icon('guide')}<span>Use the address of a trusted or optional interface. The Firebox must be locally managed: one that is managed in WatchGuard Cloud or by a Management Server takes its settings from there. If it shows a logon disclaimer, Stratum accepts it for you.</span></p>` : ''}
      ${key}${alert()}${progress()}
      <div class="actions"><button type="button" data-wg="close"${off()}>Cancel</button><button type="button" data-wg="hand"${off()}>Set up by hand</button>
        <button type="submit" class="primary"${state.busy || !ready ? ' disabled' : ''}>Check the Firebox${icon('right')}</button></div>`;
  }

  // ------------------------------------------------------------- step 2
  function reviewStep() {
    const f = state.found, logs = f.setup.find(x=>x.part==='syslog');
    const choice = logs.state==='choose' || state.slot!==null ? `<label class="wg-slot">Syslog server to use<select name="slot"${off()}>
        <option value="">Choose</option>${[1,2,3].map(n=>`<option value="${n}"${state.slot===n?' selected':''}>Number ${n}</option>`).join('')}
        <option value="0"${state.slot===0?' selected':''}>None, send no logs to Stratum</option></select></label>` : '';
    return `<h3>${e([f.hostname, f.model, f.release].filter(Boolean).join(' · ') || state.address)}</h3>
      <p class="fg-lead">Nothing has been changed yet. Stratum makes these changes on the Firebox:</p>
      ${lines(f.setup)}${choice}
      <p class="uh-hint">${icon('shield')}<span>If a step fails, or SNMP does not answer, Stratum takes back what it can and does not add the firewall. SNMP here has SHA-1 and DES, the strongest a Firebox offers, so Stratum lets only your site reach it.</span></p>
      ${alert()}${progress()}
      <div class="actions"><button type="button" data-wg="close"${off()}>Cancel</button><button type="button" data-wg="back"${off()}>Back</button>
        ${state.stuck ? `<button type="button" data-wg="anyway"${off()}>Add it anyway</button>` : ''}
        <button type="submit" class="primary"${state.busy || logs.state==='choose' ? ' disabled' : ''}>${state.stuck ? 'Try again' : 'Set up and add'}</button></div>`;
  }

  // ------------------------------------------------------------- step 3
  function doneStep() {
    const of = part => state.found.setup.find(x=>x.part===part), snmp = of('snmp'), logs = of('syslog');
    return `<h3>${e(state.name)} is added</h3><ul class="test-steps" aria-live="polite">
      ${row('ok','check','Passwords','Stratum has its own administrator, stratum, and manages its password and the SNMP passwords. The sign-in you gave was not stored.')}
      ${snmp.state==='done' ? row('ok','check','SNMP',snmp.detail) : row('fail','warning','SNMP',snmp.detail)}
      ${logs.state==='skip' ? row('skip','dots','Logs',logs.detail) : state.heard ? row('ok','check','Logs','Logs are arriving.') : row('wait','sync','Logs','Set up. Waiting for the first message, usually within a few minutes.')}</ul>
      <p class="uh-hint">${icon('guide')}<span>To see allowed traffic too, turn on <b>Send a log message</b> under Logging in the policies you care about. Stratum does not change your policies.</span></p>
      ${alert()}${progress()}
      <div class="actions"><button type="button" class="primary" data-wg="finish">Open the firewall</button></div>`;
  }

  // ------------------------------------------------------------- the passwords later
  function keptStep() {
    const k = state.kept, f = state.found;
    const inner = !k ? '' : !k.managed ? `<p class="fg-lead">Stratum has no administrator on this Firebox, because it was added by hand. To let Stratum manage its passwords, remove it here and add it again with <b>set up by Stratum</b>.</p>` :
      `<p class="fg-lead">Stratum signs in to this Firebox with its own administrator <b>${e(k.name)}</b> and an SNMP user of the same name. It made both passwords and keeps them encrypted. Last changed ${e(date(k.changed))} by ${e(k.actor)}.</p>
      ${f?.setup ? lines(f.setup) : ''}
      ${k.unsure ? `<div class="alert" role="alert">Stratum did not see how the last change ended. It has the old and the new passwords and can find out which ones work.</div>` : ''}
      ${k.blocked ? `<div class="alert" role="alert">${e(k.blocked)}</div>` : ''}
      <p class="uh-hint">${icon('guide')}<span>Removing this firewall from Stratum leaves the administrator ${e(k.name)} and the policy Stratum-SNMP on the Firebox. Delete them there under System, Users and Roles, and Firewall Policies.</span></p>`;
    return top('Access Stratum manages')+inner+alert()+progress()+`<div class="actions"><button type="button" data-wg="close"${off()}>Close</button>
      ${k?.managed && !k.blocked ? k.unsure ? `<button type="submit" class="primary"${off()}>Find out</button>` : `<button type="submit" class="primary"${off()}>Change it now</button>` : ''}</div>`;
  }

  // ---------------------------------------------------------------- acting
  function draw(focus) {
    const at = dialog().scrollTop;
    body().innerHTML = state.device ? keptStep() : head() + [signInStep,reviewStep,doneStep][state.step]();
    dialog().scrollTop = focus ? 0 : at;
    if (focus) body().querySelector('input:not([disabled]),.primary')?.focus({preventScroll:true});
    else if (state.error) body().querySelector('.alert')?.scrollIntoView({block:'nearest'});
  }
  function keep() {
    const el = body().elements;
    if (state.device || state.step!==0) return;
    for (const k of ['name','address','username','source']) if (el[k]) state[k] = el[k].value.trim();
    if (el.site) state.site = el.site.value;
    if (el.port) state.port = Number(el.port.value) || 4118;
    if (el.password) state.password = el.password.value;
  }
  async function load() {
    const mine = ++run;
    state.info = null;
    if (!state.site) return draw();
    state.busy = 'Looking at this site…'; draw();
    try {
      const info = await api('watchguard-setup?site='+encodeURIComponent(state.site));
      if (mine!==run || !state) return;
      state.info = info;
    } catch (err) { if (mine!==run || !state) return; state.error = err.message }
    keep(); // what was typed meanwhile
    state.busy = ''; draw();
  }
  const ask = () => ({site:state.site, address:state.address, username:state.username, password:state.password, port:state.port,
    pin:state.pin || null, slot:state.slot, source:state.info.relays.length ? null : state.source || null});
  async function send(path, data, busy, seconds) {
    const mine = ++run;
    state.busy = busy; state.error = ''; draw();
    let found = null;
    state.failed = false;
    try { found = await api(path,data,AbortSignal.timeout(seconds*1000)) }
    catch (err) { if (mine===run && state) state.error = err.message }
    if (mine!==run || !state) return null;
    state.busy = '';
    if (found?.status==='error') {
      if (found.fingerprint) { state.fingerprint = found.fingerprint; state.pin = ''; if (!state.device) state.step = 0 }
      if (!found.fingerprint || state.device) state.error = found.reason;
      state.stuck = String(found.reason).startsWith('SNMP does not work yet');
      state.failed = true;
      if (!state.device) found = null;
    }
    return found;
  }
  async function check() {
    if (!/^[a-zA-Z0-9_.-]{1,64}$/.test(state.name)) state.error = 'Use 1–64 letters, digits, dots, underscores or dashes for the firewall name.';
    else if (devices.some(d=>d.name===state.name)) state.error = 'This name is already in the organization. Choose a unique name.';
    else if (ipNumber(state.address)?.bits!==32) state.error = 'Enter the IPv4 address of the Firebox.';
    else if (devices.some(d=>d.address===state.address)) state.error = 'This address is already registered.';
    else if (!/^[A-Za-z0-9_.@\\-]{1,64}$/.test(state.username) || !state.password) state.error = 'Enter the user name and password of a Device Administrator.';
    else if (!state.info.relays.length && ipNumber(state.source)?.bits!==32) state.error = 'Enter the address the Firebox sees Stratum come from.';
    else {
      state.fingerprint = ''; state.stuck = false;
      const found = await send('watchguard-setup/check',ask(),'Reading the Firebox…',60);
      if (!state) return;
      if (found) { state.found = found; state.step = 1; return draw(true) }
    }
    draw();
  }
  async function start(partial=false) {
    const found = await send('watchguard-setup',{...ask(), name:state.name, approve:state.found.approve, partial},
      'Setting up the Firebox and testing SNMP. This can take a minute…',98);
    if (!state) return;
    if (!found && state.failed && state.step===1) {
      // The way back leaves a disabled account, so what is reviewed has to be read again.
      const {error,stuck} = state;
      const again = await send('watchguard-setup/check',ask(),'Reading the Firebox again…',60);
      if (!state) return;
      if (again) state.found = again;
      if (state.step===1) Object.assign(state,{error,stuck});
    }
    if (!found) return draw();
    Object.assign(state,{found, uid:found.id, step:2, password:''});
    draw(true);
    if (found.setup.find(x=>x.part==='syslog').state!=='skip') listen();
    sync();
  }
  // The first log line, for as long as the dialog is open.
  function listen() {
    clearInterval(timer);
    timer = setInterval(async()=>{
      try {
        const list = await api('firewalls?site='+encodeURIComponent(state.site));
        if (!state || !list?.firewalls.find(f=>f.address===state.address)?.last_seen) return;
        state.heard = true; clearInterval(timer); draw();
      } catch { /* asked again */ }
    },5000);
  }
  async function kept() {
    const uid = state.device;
    try {
      const found = await api('devices/'+uid+'/managed-passwords');
      if (state?.device===uid) state.kept = found;
    } catch (err) { if (state?.device===uid) state.error = err.message }
    if (state?.device===uid) draw();
  }
  async function change() {
    const what = state.kept.unsure ? 'settle' : 'rotate';
    const found = await send('devices/'+state.device+'/managed-passwords',{what},
      what==='settle' ? 'Signing in to find out…' : 'Changing the passwords. This can take a minute…',98);
    if (!state) return;
    state.found = found;
    await kept();
  }
  function close(then) { dialog().close(); then?.() }
  async function act(name) {
    if (state.busy) return;
    if (name==='close') return close();
    keep();
    if (name==='trust') { state.pin = state.fingerprint; state.fingerprint = ''; return check() }
    if (name==='back') { state.step = 0; state.error = ''; state.stuck = false; state.slot = null; return draw(true) }
    if (name==='anyway') return start(true);
    if (name==='hand') { const {site,name:called,address} = state; return close(()=>enroll(false,{platform:'watchguard',site,name:called,address,note:'Set up by hand: SNMP, its policy and syslog.'})) }
    if (name==='finish') { const uid = state.uid; return close(async()=>{ $('site').value=''; navigate('devices'); await sync(); if (devices.some(d=>d.id===uid)) inspect(uid) }) }
  }

  function mount() {
    const box = dialog();
    if (box.dataset.ready) return;
    box.dataset.ready = '1';
    box.addEventListener('click',event=>{ const b = event.target.closest('[data-wg]'); if (b) act(b.dataset.wg) });
    box.addEventListener('submit',event=>{
      event.preventDefault();
      if (state.busy) return;
      state.error = '';
      if (state.device) return change();
      if (state.step===2) return;
      keep();
      return state.step===0 ? check() : start();
    });
    box.addEventListener('change',event=>{
      const {name,value} = event.target;
      if (name==='slot') { state.slot = value==='' ? null : Number(value); return check() }
      keep();
      if (name==='site') { state.error = ''; load() }
      // Another address is another key.
      if (name==='address' || name==='port') { state.pin = ''; if (state.fingerprint) { state.fingerprint = ''; draw() } }
    });
    box.addEventListener('cancel',event=>{ if (state?.busy) event.preventDefault() });
    box.addEventListener('close',()=>{ if (box.open) return; clearInterval(timer); run++; state = null; body().replaceChildren() });
  }
  document.addEventListener('click',event=>{
    const b = event.target.closest('[data-managed-passwords]');
    if (!b || !admin) return;
    mount();
    state = {...fresh(''), device:b.dataset.managedPasswords, busy:'Looking…'};
    draw(); dialog().showModal();
    state.busy = '';
    kept();
  });
  return {
    // From Add device. ``site`` is the site chosen there.
    open(site='') {
      if (!admin) return;
      mount();
      state = fresh(currentUser.scope || (locations.some(s=>s.name===site) ? site : locations.length===1 ? locations[0].name : ''));
      draw(true);
      dialog().showModal();
      load();
    },
    // On the page of a Firebox.
    link: d => d.platform==='watchguard' && admin && !preview() ? `<p class="report-note"><button type="button" class="link" data-managed-passwords="${e(d.id)}">Access Stratum manages</button></p>` : ''
  };
})();
