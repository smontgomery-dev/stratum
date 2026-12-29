'use strict';

// Add device › Fortinet › set up by Stratum. Three steps: make an API key on the FortiGate
// with commands to paste, review what Stratum changes there, and watch SNMP, logs and the
// API arrive. The server side is fortigate_setup.py.
//  - GET  fortigate-setup?site=   the commands, and where the site's logs go
//  - POST fortigate-setup/check   reads the firewall, changes nothing
//  - POST fortigate-setup         makes the reviewed changes and adds the firewall
// The key stays in this dialog and is cleared when it closes.
const fortigateSetup = (() => {
  const e = escapeText;
  const dialog = () => $('fortigate-setup');
  const body = () => $('fg-body');
  const STEPS = ['API key','Review','Done'];
  const PARTS = {user:'SNMP user', agent:'SNMP agent', access:'SNMP on the interface', syslog:'Logs', quarantine:'Blocking clients', snmp:'SNMP answer'};
  const MARKS = {ready:['check','Ready'], change:['edit','Will change'], done:['check','Done'], fail:['warning','Problem'], skip:['dots','Skipped']};
  let state = null, timer = null, run = 0;

  const fresh = site => ({step:0, site, name:'', address:'', token:'', port:443, pin:'', fingerprint:'', vdoms:false,
    info:null, found:null, quarantine:true, busy:'', error:'', stuck:false, uid:'', heard:0, on:false});
  const pinText = pin => (pin.match(/.{2}/g)||[]).join(':').toUpperCase();
  // The whole line that the FortiGate prints may be pasted: "New API key: ...".
  const keyOf = text => (String(text).match(/[A-Za-z0-9]{16,}/g) || []).at(-1) || String(text).trim();
  const alert = () => state.error ? `<div class="alert" role="alert">${e(state.error)}</div>` : '';
  const progress = () => `<div class="uh-progress" role="status" aria-live="polite">${state.busy ? '<span class="uh-spin"></span>'+e(state.busy) : ''}</div>`;
  const off = () => state.busy ? ' disabled' : '';

  function head() {
    return `<div class="dialog-head"><h2 id="fg-title">Add a FortiGate</h2>
      <button type="button" class="icon" aria-label="Close" data-fg="close"${off()}>${icon('close')}</button></div>
      <div class="uh-meta">${icon('building')}<span>${e(activeOrganization().name)}</span></div>
      <ol class="uh-steps" aria-label="Setup progress">${STEPS.map((name,i)=>
        `<li class="${i<state.step?'done':''}"${i===state.step?' aria-current="step"':''}><span>${i<state.step?icon('check'):i+1}</span>${name}</li>`).join('')}</ol>`;
  }

  // ------------------------------------------------------------- step 1
  function keyStep() {
    const i = state.info;
    const sites = locations.map(s=>s.name).filter(n=>!currentUser.scope || n===currentUser.scope);
    const by = `<button type="button" class="link" data-fg="hand">set it up by hand</button>`;
    const note = !i ? '' : i.blocked ? `<div class="alert" role="alert">${e(i.blocked)} Please ${by} instead.</div>` :
      i.waiting ? `<div class="alert" role="alert">The Stratum Relay of this site cannot receive logs yet. ${e(i.waiting)}</div>` :
      !i.relays ? `<p class="uh-note">${icon('warning')}<span>This site has no Stratum Relay, so it cannot receive the firewall's logs. SNMP, the API and blocking work without one. The key is then not limited to one address: add Stratum's address as a trusted host on the FortiGate.</span></p>` : '';
    const cert = state.fingerprint ? `<div class="uh-cert" role="group" aria-label="FortiGate certificate">
        <b>${icon('lock')}Confirm the FortiGate's certificate</b>
        <p>The key has not been sent yet. Open the FortiGate's web page in your browser, view its certificate and compare the SHA-256 fingerprint:</p>
        <code>${e(pinText(state.fingerprint))}</code>
        <button type="button" class="primary" data-fg="trust"${off()}>It matches, continue</button></div>` : '';
    return `<h3>Make one API key. Stratum does the rest</h3>
      <div class="pair"><label>Firewall name<input name="name" maxlength="64" required autocomplete="off" autocapitalize="none" spellcheck="false" placeholder="edge-fw-01" value="${e(state.name)}"></label>
        <label>Site<select name="site">${sites.includes(state.site) ? '' : '<option value="">Choose a site</option>'}${sites.map(n=>`<option${n===state.site?' selected':''}>${e(n)}</option>`).join('')}</select></label></div>
      ${note}
      ${i && !i.blocked && !i.waiting ? `<ol class="fg-do">
        <li><p>Sign in to the FortiGate as a super administrator and open the command line, <b>&gt;_</b> at the top right. Paste this:</p>
          <pre tabindex="0"><code>${e(state.vdoms ? i.commands_vdoms : i.commands)}</code></pre>
          <div class="fg-row"><button type="button" data-fg="copy">${icon('copy')}Copy</button>
            <label class="pc-check"><input type="checkbox" name="vdoms"${state.vdoms?' checked':''}><span>This FortiGate uses VDOMs</span></label></div>
          <small>It creates an API administrator with a profile of its own${i.addresses.length ? `, which works only from ${e(i.addresses.join(', '))}` : ''}. It cannot manage administrators.</small></li>
        <li><p>The last line prints the key. Paste it here, with the address Stratum uses for this FortiGate.</p>
          <div class="pair"><label>Address<input name="address" maxlength="15" required inputmode="decimal" autocomplete="off" placeholder="192.0.2.1" value="${e(state.address)}"></label>
            <label>HTTPS port<input name="port" type="number" min="1" max="65535" value="${e(state.port)}"></label></div>
          <label>API key<input name="token" type="password" maxlength="400" required autocomplete="new-password" value="${e(state.token)}"></label></li></ol>` : ''}
      ${cert}${alert()}${progress()}
      <div class="actions"><button type="button" data-fg="close"${off()}>Cancel</button><button type="button" data-fg="hand"${off()}>Set up by hand</button>
        <button type="submit" class="primary"${state.busy || !i || i.blocked || i.waiting ? ' disabled' : ''}>Check the FortiGate${icon('right')}</button></div>`;
  }

  // ------------------------------------------------------------- step 2
  const lines = list => `<ul class="test-steps">${list.map(x=>{
    const [image,said] = MARKS[x.state], tone = {ready:'ok', done:'ok', change:'change', fail:'fail', skip:'skip'}[x.state];
    return `<li data-state="${tone}">${icon(image)}<div><b>${e(PARTS[x.part])}</b><span class="guide-sr">${said}</span><p>${e(x.detail)}</p></div></li>`;
  }).join('')}</ul>`;
  function reviewStep() {
    const f = state.found, q = state.info.quarantine, hold = f.setup.find(x=>x.part==='quarantine');
    const able = q.allowed && hold?.state==='ready';
    return `<h3>${e([f.hostname, f.model, f.release].filter(Boolean).join(' · ') || state.address)}</h3>
      <p class="fg-lead">Nothing has been changed yet. Stratum makes these changes on the FortiGate:</p>
      ${lines(f.setup.filter(x=>x.part!=='quarantine'))}
      <label class="pc-check fg-hold"><input type="checkbox" name="quarantine"${able && state.quarantine?' checked':''}${able?'':' disabled'}><span><b>Allow blocking clients at this firewall</b>
        <small>${able ? 'Administrators, and automations you set up for it, can then ban a client\'s IP address here. Nothing is blocked now.' :
          e(q.allowed ? hold?.detail || '' : 'Only administrators of the whole organization can turn this on.')}</small></span></label>
      <p class="uh-hint">${icon('shield')}<span>Every change is read back. If one fails, or SNMP does not answer, Stratum takes them back and does not add the firewall.</span></p>
      ${alert()}${progress()}
      <div class="actions"><button type="button" data-fg="close"${off()}>Cancel</button><button type="button" data-fg="back"${off()}>Back</button>
        ${state.stuck ? `<button type="button" data-fg="anyway"${off()}>Add it anyway</button>` : ''}
        <button type="submit" class="primary"${off()}>${state.stuck ? 'Try again' : 'Set up and add'}</button></div>`;
  }

  // ------------------------------------------------------------- step 3
  function doneStep() {
    const f = state.found, of = part => f.setup.find(x=>x.part===part), snmp = of('snmp'), logs = of('syslog'), q = state.info.quarantine;
    const row = (tone,image,title,text,more='') => `<li data-state="${tone}">${icon(image)}<div><b>${title}</b><p>${e(text)}</p>${more}</div></li>`;
    const failed = of('quarantine')?.state==='fail' && state.quarantine;
    const blocking = failed ? row('fail','warning','Blocking clients',of('quarantine').detail+' You can turn it on under Configure › Access.') : !state.quarantine ? row('skip','dots','Blocking clients','Not allowed at this firewall. You can turn it on under Configure › Access.') :
      q.on ? row('ok','check','Blocking clients','Allowed. Open a client and choose Quarantine to use it.') :
      row('warn','warning','Blocking clients','Allowed at this firewall, but "Block clients on controllers and firewalls" is off for the whole Stratum Core, so nothing can be blocked yet.',
        q.can_turn_on ? `<button type="button" data-fg="writes"${off()}>Turn it on for the whole server</button>` : '<p>A platform administrator can turn it on in Settings › Device writes.</p>');
    return `<h3>${e(state.name)} is added</h3><ul class="test-steps" aria-live="polite">
      ${row('ok','check','API','The FortiGate accepts the key.')}
      ${snmp.state==='done' ? row('ok','check','SNMP',snmp.detail) : row('fail','warning','SNMP',snmp.detail)}
      ${logs.state==='skip' ? row('skip','dots','Logs',logs.detail) : state.heard ? row('ok','check','Logs','Logs are arriving.') : row('wait','sync','Logs','Set up. Waiting for the first message, usually within a few minutes.')}
      ${blocking}</ul>
      <p class="uh-hint">${icon('guide')}<span>To see allowed traffic too, set <b>Log Allowed Traffic</b> to <b>All Sessions</b> in the policies you care about. Stratum does not change your policies.</span></p>
      <details class="fg-less"><summary>Give the key fewer rights now</summary><p>Setting up needed Read/Write on System, Network and Log &amp; Report. Stratum does not need it any more. Paste this on the FortiGate:</p>
        <pre tabindex="0"><code>${e(less())}</code></pre></details>
      ${alert()}${progress()}
      <div class="actions"><button type="button" class="primary" data-fg="finish">Open the firewall</button></div>`;
  }
  function less() {
    const text = `config system accprofile
    edit "stratum"
        config sysgrp-permission
            set cfg read
        end
        config netgrp-permission
            set cfg read
        end
        config loggrp-permission
            set config read
        end
    next
end`;
    return state.vdoms ? 'config global\n'+text+'\nend' : text;
  }

  // ---------------------------------------------------------------- acting
  function draw(focus) {
    const top = dialog().scrollTop;
    body().innerHTML = head() + [keyStep,reviewStep,doneStep][state.step]();
    dialog().scrollTop = focus ? 0 : top;
    if (focus) body().querySelector('input:not([type=checkbox]):not([disabled]),.primary')?.focus({preventScroll:true});
    else if (state.error) body().querySelector('.alert')?.scrollIntoView({block:'nearest'});
  }
  function keep() {
    const el = body().elements;
    if (state.step===0) {
      for (const k of ['name','address']) if (el[k]) state[k] = el[k].value.trim();
      if (el.site) state.site = el.site.value;
      if (el.port) state.port = Number(el.port.value) || 443;
      if (el.token) state.token = keyOf(el.token.value);
    } else if (el.quarantine && !el.quarantine.disabled) state.quarantine = el.quarantine.checked;
  }
  async function load() {
    const mine = ++run;
    state.info = null;
    if (!state.site) return draw();
    state.busy = 'Looking at this site…'; draw();
    try {
      const info = await api('fortigate-setup?site='+encodeURIComponent(state.site));
      if (mine!==run || !state) return;
      state.info = info;
    } catch (err) { if (mine!==run || !state) return; state.error = err.message }
    state.busy = ''; draw();
  }
  const ask = () => ({site:state.site, address:state.address, token:state.token, port:state.port, pin:state.pin || null});
  async function send(path, data, busy, seconds) {
    const mine = ++run;
    state.busy = busy; state.error = ''; draw();
    let found = null;
    try { found = await api(path,data,AbortSignal.timeout(seconds*1000)) }
    catch (err) { if (mine===run && state) state.error = err.message }
    if (mine!==run || !state) return null;
    state.busy = '';
    if (found?.status==='error') {
      if (found.fingerprint) { state.fingerprint = found.fingerprint; state.pin = ''; state.step = 0 }
      else state.error = found.reason;
      state.stuck = String(found.reason).startsWith('SNMP does not work yet');
      found = null;
    }
    return found;
  }
  async function check() {
    if (!/^[a-zA-Z0-9_.-]{1,64}$/.test(state.name)) state.error = 'Use 1–64 letters, digits, dots, underscores or dashes for the firewall name.';
    else if (devices.some(d=>d.name===state.name)) state.error = 'This name is already in the organization. Choose a unique name.';
    else if (ipNumber(state.address)?.bits!==32) state.error = 'Enter the IPv4 address of the FortiGate.';
    else if (devices.some(d=>d.address===state.address)) state.error = 'This address is already registered.';
    else if (!/^[A-Za-z0-9]{16,200}$/.test(state.token)) state.error = 'Paste the API key the FortiGate showed.';
    else {
      state.fingerprint = ''; state.stuck = false;
      const found = await send('fortigate-setup/check',ask(),'Reading the FortiGate…',40);
      if (!state) return;
      if (found) { state.found = found; state.step = 1; return draw(true) }
    }
    draw();
  }
  async function start(partial=false) {
    const q = state.info.quarantine, able = q.allowed && state.found.setup.find(x=>x.part==='quarantine')?.state==='ready';
    state.quarantine = able && state.quarantine;
    const found = await send('fortigate-setup',{...ask(), name:state.name, approve:state.found.approve, quarantine:state.quarantine, partial},
      'Setting up the FortiGate and testing SNMP. This can take a minute…',90);
    if (!state) return;
    if (!found) return draw();
    Object.assign(state,{found, uid:found.id, step:2, token:''});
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
        state.heard = 1; clearInterval(timer); draw();
      } catch { /* asked again */ }
    },5000);
  }
  function close(then) { dialog().close(); then?.() }
  async function act(name) {
    if (state.busy && name!=='close') return;
    if (name==='close') return state.busy ? undefined : close();
    keep();
    if (name==='copy') return navigator.clipboard?.writeText(state.vdoms ? state.info.commands_vdoms : state.info.commands);
    if (name==='trust') { state.pin = state.fingerprint; state.fingerprint = ''; return check() }
    if (name==='back') { state.step = 0; state.error = ''; state.stuck = false; return draw(true) }
    if (name==='anyway') return start(true);
    if (name==='hand') { const {site,name:called,address} = state; return close(()=>enroll(false,{platform:'fortigate',site,name:called,address,note:'Set up by hand: SNMP, the API key and syslog.'})) }
    if (name==='writes') {
      if (await send('settings/device-writes',{name:'quarantine',enabled:true},'Turning it on…',15)) state.info.quarantine.on = true;
      return state && draw();
    }
    if (name==='finish') { const uid = state.uid; return close(async()=>{ $('site').value=''; navigate('devices'); await sync(); if (devices.some(d=>d.id===uid)) inspect(uid) }) }
  }

  function mount() {
    const box = dialog();
    if (box.dataset.ready) return;
    box.dataset.ready = '1';
    box.addEventListener('click',event=>{ const b = event.target.closest('[data-fg]'); if (b) act(b.dataset.fg) });
    box.addEventListener('submit',event=>{
      event.preventDefault();
      if (state.busy || state.step===2) return;
      keep();
      state.error = '';
      return state.step===0 ? check() : start();
    });
    box.addEventListener('change',event=>{
      const {name,checked} = event.target;
      keep();
      if (name==='site') { state.error = ''; load() }
      if (name==='vdoms') { state.vdoms = checked; draw(); body().elements.vdoms.focus({preventScroll:true}) }
      // Another address is another certificate.
      if (name==='address' || name==='port') { state.pin = ''; if (state.fingerprint) { state.fingerprint = ''; draw() } }
    });
    box.addEventListener('cancel',event=>{ if (state?.busy) event.preventDefault() });
    box.addEventListener('close',()=>{ if (box.open) return; clearInterval(timer); run++; state = null; body().replaceChildren() });
  }
  return {
    // From Add device. ``site`` is the site chosen there.
    open(site='') {
      if (!admin) return;
      mount();
      state = fresh(currentUser.scope || (locations.some(s=>s.name===site) ? site : locations.length===1 ? locations[0].name : ''));
      draw(true);
      dialog().showModal();
      load();
    }
  };
})();
