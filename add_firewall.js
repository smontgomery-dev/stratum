'use strict';

// Add a firewall, any make: choose the make, give its address and one sign-in (or an API key),
// look at what Stratum would change, and click once. Three steps in one dialog.
//  - GET  fortigate-setup?site=             where the site's logs go, and what is allowed
//  - POST firewall-setup/check, firewall-setup, firewall-setup/finish     (firewall_setup.py)
//  - POST fortigate-setup/check, fortigate-setup         a FortiGate with an API key
//  - POST watchguard-setup/check, watchguard-setup       a Firebox
// Meraki and UniFi open their own setups, and the makes nobody can set up from outside open
// the wizard by hand (enroll.js). The sign-in stays in this dialog and is cleared at the end.
const addFirewall = (() => {
  const e = escapeText;
  const dialog = () => $('add-firewall');
  const body = () => $('af-body');
  const STEPS = ['Firewall','Review','Done'];
  // sign: 'user' an administrator, 'either' also an API key, 'both' also the two halves of one.
  // byKey: what is left to do when only an API key was given.
  const MAKES = {
    fortigate:{vendor:'fortinet', name:'Fortinet FortiGate', sign:'either', port:443, sample:'admin',
      tip:'A super administrator without two-factor sign-in, with the Stratum Relay in its trusted hosts.',
      kept:'Stratum makes its own API administrator on the FortiGate.',
      byKey:'To see allowed traffic too, set <b>Log Allowed Traffic</b> to <b>All Sessions</b> in your policies.'},
    panos:{vendor:'paloalto', name:'Palo Alto Networks', sign:'either', port:443, sample:'admin',
      tip:'A superuser. Ends with a commit, which can take some minutes.'},
    asa:{vendor:'cisco', name:'Cisco ASA', sign:'user', port:22, ssh:true, sample:'admin', enable:true,
      tip:'The interface that faces the site, with SSH allowed (ssh, aaa authentication ssh console LOCAL).'},
    meraki:{vendor:'meraki', name:'Cisco Meraki', open:'meraki'},
    watchguard:{vendor:'watchguard', name:'WatchGuard Firebox', sign:'user', port:4118, ssh:true, sample:'admin',
      tip:'A Device Administrator, on a trusted or optional interface. Must be locally managed. A logon disclaimer is accepted for you.',
      kept:'Stratum made its own account on the Firebox and manages its password. No other account changed.'},
    sophos:{vendor:'sophos', name:'Sophos Firewall', sign:'user', port:4444, sample:'admin',
      tip:'First turn on the API: <b>Backup &amp; firmware › API</b>, with {relay} as an allowed address. Sophos lets nobody turn that on from outside.'},
    srx:{vendor:'juniper', name:'Juniper SRX', sign:'user', port:22, ssh:true, sample:'admin',
      tip:'A super-user, on the interface that faces the site. Junos undoes the setup by itself unless SNMP answers.'},
    checkpoint:{vendor:'checkpoint', name:'Check Point', sign:'user', port:22, ssh:true, sample:'admin',
      tip:'A Gaia administrator of the gateway itself. Rules and connection logs stay with your management server.'},
    mikrotik:{vendor:'mikrotik', name:'MikroTik', sign:'user', port:22, ssh:true, sample:'admin',
      tip:'Use an account of the group full.'},
    opnsense:{vendor:'opnsense', name:'OPNsense', sign:'both', port:443, sample:'root',
      tip:'An administrator without a one-time code.',
      keyTip:'<b>System › Access › Users</b>: open an administrator and add an <b>API key</b>. The downloaded file has key and secret.'},
    pfsense:{vendor:'netgate', name:'Netgate pfSense', sign:'user', port:443, sample:'admin',
      tip:'An administrator with access to all pages, on the interface that faces the site. pfSense CE 2.7, Plus 23.01 or later.'},
    unifi:{vendor:'ubiquiti', name:'UniFi gateway', open:'unifi'},
    ftd:{vendor:'cisco', name:'Cisco Firepower (FTD)', open:'hand', why:'Firepower is set up from its management center.'},
    sonicwall:{vendor:'sonicwall', name:'SonicWall', open:'hand', why:'A SonicWall cannot be set up from outside yet.'},
    barracuda:{vendor:'barracuda', name:'Barracuda', open:'hand', why:'A Barracuda cannot be set up from outside yet.'},
    firewall:{vendor:'other', name:'Another make', open:'hand', why:'This make cannot be set up automatically.'}
  };
  const PARTS = {plugin:'SNMP plugin', account:'Service account for Stratum', user:'SNMP user', agent:'SNMP agent', access:'SNMP access', policy:'SNMP access', syslog:'Logs', traffic:'Traffic logs', quarantine:'Blocking clients', commit:'Save', snmp:'SNMP answer'};
  const MARKS = {ready:['check','Ready','ok'], change:['edit','Will change','change'], choose:['warning','Your choice','warn'], done:['check','Done','ok'], fail:['warning','Problem','fail'], skip:['dots','Not changed','skip']};
  let state = null, timer = null, run = 0;

  const fresh = () => ({step:0, make:'', site:'', name:'', address:'', method:'user', username:'', password:'', enable:'', token:'', port:'', source:'',
    vdoms:false, slot:null, pin:'', fingerprint:'', info:null, found:null, quarantine:true, traffic:true, busy:'', error:'', waiting:false, setting:false, stuck:false, uid:'', heard:false, logsOnly:null});
  const make = () => MAKES[state.make] || {};
  const port = () => Number(state.port) || make().port;
  const byKey = () => make().sign==='either' && state.method==='key';
  const byPair = () => make().sign==='both' && state.method==='key';
  const WRITES = 'Device changes are turned off';
  const pinText = pin => make().ssh ? 'SHA256:'+btoa(String.fromCharCode(...pin.match(/../g).map(x=>parseInt(x,16)))).replace(/=+$/,'') : pin.match(/../g).join(':').toUpperCase();
  // The whole line that a FortiGate prints may be pasted: "New API key: ...".
  const keyOf = text => state.make==='fortigate' ? (String(text).match(/[A-Za-z0-9]{16,}/g) || []).at(-1) || text.trim() : text.trim();
  const sites = () => locations.map(s=>s.name).filter(n=>!currentUser.scope || n===currentUser.scope);
  const alert = () => state.error ? `<div class="alert" role="alert">${e(state.error)}</div>` : '';
  const progress = () => `<div class="uh-progress" role="status" aria-live="polite">${state.busy ? '<span class="uh-spin"></span>'+e(state.busy) : ''}</div>`;
  const off = () => state.busy ? ' disabled' : '';
  const row = (tone,image,title,text,more='') => `<li data-state="${tone}">${icon(image)}<div><b>${title}</b><p>${e(text)}</p>${more}</div></li>`;
  const lines = list => `<ul class="test-steps">${list.map(x=>{
    const [image,said,tone] = MARKS[x.state];
    return `<li data-state="${tone}">${icon(image)}<div><b>${e(PARTS[x.part])}</b><span class="guide-sr">${said}</span><p>${e(x.detail)}</p></div></li>`;
  }).join('')}</ul>`;

  function head() {
    return `<div class="dialog-head"><h2 id="af-title">Add a firewall</h2>
      <button type="button" class="icon" aria-label="Close" data-af="close"${state.waiting ? '' : off()}>${icon('close')}</button></div>
      <div class="uh-meta">${icon('building')}<span>${e(activeOrganization().name)}</span></div>
      <ol class="uh-steps" aria-label="Setup progress">${STEPS.map((name,i)=>
        `<li class="${i<state.step?'done':''}"${i===state.step?' aria-current="step"':''}><span>${i<state.step?icon('check'):i+1}</span>${name}</li>`).join('')}</ol>`;
  }

  // ------------------------------------------------------------- step 1
  // An administrator of one site cannot open the Meraki setup of the whole organization.
  const offered = ([key]) => key!=='meraki' || !currentUser.scope;
  const tile = vendor => firewallVendors.vendor(vendor);
  function makeStep() {
    return `<h3>Which make is it?</h3>
      <div id="af-makes" role="group" aria-label="Make">${Object.entries(MAKES).filter(offered).map(([key,m])=>
        `<button type="button" data-make="${key}">${tile(m.vendor)}<span>${e(m.name)}</span></button>`).join('')}</div>
      ${state.logsOnly ? '<p class="uh-hint af-only"><span>No sign-in at hand? You can also <button type="button" class="link" data-af="logs">only receive its logs</button>.</span></p>' : ''}
      ${alert()}
      <div class="actions"><button type="button" data-af="close">Cancel</button></div>`;
  }
  const chosen = () => `<div class="af-chosen">${tile(make().vendor)}<b>${e(make().name)}</b><button type="button" class="link" data-af="make"${off()}>Change</button></div>`;
  function handStep() {
    return `${chosen()}<p class="fg-lead">${e(make().why)} You make a read-only SNMP user; Stratum shows the steps and tests it.</p>
      <div class="actions"><button type="button" data-af="close">Cancel</button><button type="submit" class="primary">Continue${icon('right')}</button></div>`;
  }
  function secrets() {
    const m = make(), i = state.info;
    const field = (name,label,type='password',more='') => `<label>${label}<input name="${name}" type="${type}" maxlength="${name==='token'?2000:256}" autocomplete="${type==='password'?'new-password':'off'}" autocapitalize="none" spellcheck="false" value="${e(state[name])}"${more}></label>`;
    const tabs = !['either','both'].includes(m.sign) ? '' : `<div class="uh-switch" role="group" aria-label="Sign in with">${[['user','Admin sign-in'],['key','API key']].map(([way,text])=>
      `<button type="button" data-method="${way}" aria-pressed="${state.method===way}"${off()}>${text}</button>`).join('')}</div>`;
    if (byPair()) return `${tabs}<div class="pair">${field('username','API key','text',' required')}${field('password','API secret','password',' required')}</div>`;
    if (!byKey()) return `${tabs}<div class="pair">${field('username','Administrator','text',` required placeholder="${e(m.sample)}"`)}${field('password','Password','password',' required')}</div>`;
    const how = state.make!=='fortigate' ? '<small>Kept encrypted, to read clients and VPN sessions. Its account must be allowed to change the configuration.</small>' :
      `<details class="fg-less"><summary>How to make one</summary><p>Paste this in the FortiGate's command line, <b>&gt;_</b> at the top right. The last line prints the key.</p>
        <pre tabindex="0"><code>${e(state.vdoms ? i.commands_vdoms : i.commands)}</code></pre>
        <div class="fg-row"><button type="button" data-af="copy">${icon('copy')}Copy</button>
          <label class="pc-check"><input type="checkbox" name="vdoms"${state.vdoms?' checked':''}><span>This FortiGate uses VDOMs</span></label></div></details>`;
    return tabs+field('token','API key','password',' required')+how;
  }
  function signInStep() {
    const m = make(), i = state.info, list = sites(), ready = i && !i.blocked && !i.waiting;
    const from = i?.addresses.join(' and ') || 'the address of Stratum';
    const note = !i ? '' : i.blocked ? `<div class="alert" role="alert">${e(i.blocked)} ${i.blocked.startsWith(WRITES) && i.quarantine.can_turn_on ? '<button type="button" data-af="ports">Turn them on for the whole server</button> or ' : ''}<button type="button" class="link" data-af="hand">Set it up by hand</button> instead.</div>` :
      i.waiting ? `<div class="alert" role="alert">The Stratum Relay cannot receive logs yet. ${e(i.waiting)}</div>` :
      !i.relays ? `<p class="uh-note">${icon('warning')}<span>No Stratum Relay here, so no firewall logs. SNMP works without one.</span></p>` : '';
    const source = ready && !i.addresses.length && !byKey() && !['panos','opnsense'].includes(state.make);
    const web = 'https://'+state.address+(port()===443 ? '' : ':'+port());
    const cert = !state.fingerprint ? '' : `<div class="uh-cert" role="group" aria-label="${m.ssh ? 'SSH key' : 'Certificate'} of the firewall">
        <b>${icon('lock')}Is this your firewall?</b>
        <p>${m.ssh ? `Nothing has been sent yet. To compare, run <code class="af-run">ssh ${port()===22 ? '' : `-p ${e(port())} `}${e(state.username)}@${e(state.address)}</code> beside the firewall. It shows the same fingerprint:` :
          `Nothing has been sent yet. Open ${e(web)} in your browser and compare its certificate's SHA-256 fingerprint:`}</p>
        <code>${e(pinText(state.fingerprint))}</code>
        <button type="button" class="primary" data-af="trust"${off()}>It matches, continue</button></div>`;
    return `${chosen()}
      <div class="pair"><label>Address<input name="address" maxlength="15" required inputmode="decimal" autocomplete="off" placeholder="192.0.2.1" value="${e(state.address)}"></label>
        <label>Site<select name="site"${list.length===1 ? ' disabled' : ''}>${list.includes(state.site) ? '' : '<option value="">Choose a site</option>'}${list.map(n=>`<option${n===state.site?' selected':''}>${e(n)}</option>`).join('')}</select></label></div>
      ${note}${ready ? `${secrets()}
        ${source ? `<label>Address the firewall sees Stratum come from<input name="source" maxlength="15" required inputmode="decimal" autocomplete="off" value="${e(state.source)}"><small>SNMP is allowed from this address only.</small></label>` : ''}
        <details class="fg-less af-more"${state.port || state.enable ? ' open' : ''}><summary>${m.enable ? 'Another port or enable password' : 'Another port'}</summary><div class="pair">
          <label>${m.ssh ? 'SSH port' : 'HTTPS port'}<input name="port" type="number" min="1" max="65535" placeholder="${m.port}" value="${e(state.port)}"></label>
          ${m.enable ? `<label>Enable password, if it is another one<input name="enable" type="password" maxlength="128" autocomplete="new-password" value="${e(state.enable)}"></label>` : ''}</div></details>
        ${byKey() ? '' : `<p class="uh-hint">${icon('shield')}<span>Used once for the setup and never stored. ${e(m.kept || 'Afterwards Stratum only reads, over SNMP.')}</span></p>`}
        ${byKey() && state.make==='fortigate' ? '' : `<p class="uh-hint">${icon('guide')}<span>${(byPair() ? m.keyTip : m.tip).replace('{relay}',e(from))}</span></p>`}` : ''}
      ${cert}${alert()}${progress()}
      <div class="actions"><button type="button" data-af="close"${off()}>Cancel</button><button type="button" data-af="hand"${off()}>Set up by hand</button>
        <button type="submit" class="primary"${state.busy || !ready ? ' disabled' : ''}>Continue${icon('right')}</button></div>`;
  }

  // ------------------------------------------------------------- step 2
  function reviewStep() {
    const f = state.found, q = state.info.quarantine, of = part => f.setup.find(x=>x.part===part);
    const logs = of('syslog'), hold = of('quarantine'), able = q.allowed && hold?.state==='ready';
    const rules = of('traffic')?.state==='change' && logs?.state!=='skip';
    const slot = logs?.state==='choose' || state.slot!==null ? `<label class="wg-slot">Syslog server to use<select name="slot"${off()}>
        <option value="">Choose</option>${[1,2,3].map(n=>`<option value="${n}"${state.slot===n?' selected':''}>Number ${n}</option>`).join('')}
        <option value="0"${state.slot===0?' selected':''}>None, send no logs to Stratum</option></select></label>` : '';
    return `<h3>${e([...new Set([make().name, f.hostname, f.model, f.release])].filter(Boolean).join(' · '))}</h3>
      <label class="af-name">Name in Stratum<input name="name" maxlength="64" required autocomplete="off" autocapitalize="none" spellcheck="false" placeholder="edge-fw-01" value="${e(state.name)}"${off()}></label>
      <p class="fg-lead">${state.setting ? 'Stratum is doing this on the firewall now:' : 'Nothing has been changed yet. Stratum will do this on the firewall:'}</p>
      ${lines(f.setup.filter(x=>x.part!=='quarantine'))}${slot}
      ${rules ? `<label class="pc-check fg-hold"><input type="checkbox" name="traffic"${state.traffic?' checked':''}${off()}><span><b>Log the traffic of the rules</b>
        <small>Without this, Stratum sees little of what goes through the firewall. It makes more log lines there.</small></span></label>` : ''}
      ${hold ? `<label class="pc-check fg-hold"><input type="checkbox" name="quarantine"${able && state.quarantine?' checked':''}${able?off():' disabled'}><span><b>Allow blocking clients at this firewall</b>
        <small>${able ? 'Administrators, and automations you set up, can then ban a client\'s IP address. Nothing is blocked now.' :
          e(q.allowed ? hold.detail : 'Only organization administrators can turn this on.')}</small></span></label>` : ''}
      <p class="uh-hint">${icon('shield')}<span>${state.make==='panos' ? 'If anything fails, Stratum takes its changes back and does not add the firewall.' : 'If anything fails, Stratum takes its changes back and does not add the firewall.'}</span></p>
      ${alert()}${progress()}
      <div class="actions"><button type="button" data-af="close"${state.waiting ? '' : off()}>Cancel</button><button type="button" data-af="back"${off()}>Back</button>
        ${state.stuck ? `<button type="button" data-af="anyway"${off()}>Add it anyway</button>` : ''}
        <button type="submit" class="primary"${state.busy || logs?.state==='choose' ? ' disabled' : ''}>${state.error ? 'Try again' : 'Set up and add'}</button></div>`;
  }

  // ------------------------------------------------------------- step 3
  function doneStep() {
    const of = part => state.found.setup.find(x=>x.part===part), snmp = of('snmp'), logs = of('syslog'), saved = of('commit'), rules = of('traffic'), hold = of('quarantine'), q = state.info.quarantine;
    const later = ' You can turn it on under Configure › Access.';
    const blocking = !hold ? '' : hold.state==='fail' && state.quarantine ? row('fail','warning','Blocking clients',hold.detail+later) :
      !state.quarantine ? row('skip','dots','Blocking clients','Not allowed at this firewall.'+later) :
      q.on ? row('ok','check','Blocking clients','Allowed. Use Quarantine on a client.') :
      row('warn','warning','Blocking clients','Allowed here, but "Block clients on controllers and firewalls" is off for the whole Stratum Core, so nothing can be blocked yet.',
        q.can_turn_on ? `<button type="button" data-af="writes"${off()}>Turn it on for the whole server</button>` : '<p>A platform administrator can turn it on (Settings › Device writes).</p>');
    return `<h3>${e(state.name)} is added</h3><ul class="test-steps" aria-live="polite">
      ${snmp.state==='done' ? row('ok','check','SNMP',snmp.detail) : row('fail','warning','SNMP',snmp.detail)}
      ${logs.state==='skip' ? row('skip','dots','Logs',logs.detail) : state.heard ? row('ok','check','Logs','Logs are arriving.') : logs.state==='fail' ? row('fail','warning','Logs',logs.detail) : row('wait','sync','Logs','Set up. The first message comes within a few minutes.')}
      ${!rules ? '' : rules.state==='fail' ? row('fail','warning','Traffic logs',rules.detail) : rules.state==='skip' ? row('skip','dots','Traffic logs',rules.detail) : row('ok','check','Traffic logs',rules.detail)}
      ${saved?.state==='fail' ? row('fail','warning','Save',saved.detail) : ''}
      ${byKey() ? '' : row('ok','check','Your sign-in','It was not stored.'+(make().kept ? ' '+make().kept : ''))}${blocking}${state.qnet ? row('skip','dots','Quarantine network','A VLAN for clients in quarantine: internet only, and you can still reach them. Stratum adds it to this firewall and your switches.','<button type="button" data-af="qnet">Set up</button>') : ''}</ul>
      ${byKey() && make().byKey ? `<p class="uh-hint">${icon('guide')}<span>${make().byKey}</span></p>` : ''}
      ${byKey() && state.make==='fortigate' ? `<details class="fg-less"><summary>Give the key fewer rights now</summary><p>The setup's Read/Write on System, Network and Log &amp; Report is no longer needed. Paste this on the FortiGate:</p>
        <pre tabindex="0"><code>${e(less())}</code></pre></details>` : ''}
      ${alert()}${progress()}
      <div class="actions"><button type="button" data-af="another">Add another firewall</button><button type="button" class="primary" data-af="finish">Open the firewall</button></div>`;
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
    // Loading a site redraws the form while somebody types: the cursor stays where it was.
    const at = document.activeElement, typing = body().contains(at) && at.name, spot = typing && at.type!=='number' ? [at.selectionStart,at.selectionEnd] : null;
    const top = dialog().scrollTop, open = body().querySelector('.fg-less:not(.af-more)')?.open, more = body().querySelector('.af-more')?.open;
    body().innerHTML = head() + (state.step ? [null,reviewStep,doneStep][state.step]() : !state.make ? makeStep() : make().open ? handStep() : signInStep());
    if (open && !focus) body().querySelector('.fg-less:not(.af-more)')?.setAttribute('open','');
    if (more && !focus) body().querySelector('.af-more')?.setAttribute('open','');
    dialog().scrollTop = focus ? 0 : top;
    if (focus) (body().querySelector('input[required]:not([disabled])') || body().querySelector('#af-makes button,.primary'))?.focus({preventScroll:true});
    else if (state.error) body().querySelector('.alert')?.scrollIntoView({block:'nearest'});
    const field = !focus && typing && body().elements[typing];
    if (field?.focus && !field.disabled) {
      field.focus({preventScroll:true});
      if (spot?.[0]!=null && field.setSelectionRange) field.setSelectionRange(...spot);
    }
  }
  function keep() {
    const el = body().elements;
    if (state.step===0) {
      for (const k of ['address','username','source','port']) if (el[k]) state[k] = el[k].value.trim();
      for (const k of ['password','enable']) if (el[k]) state[k] = el[k].value;
      if (el.token) state.token = keyOf(el.token.value);
      if (el.site) state.site = el.site.value;
    } else if (state.step===1) {
      if (el.name) state.name = el.name.value.trim();
      if (el.traffic) state.traffic = el.traffic.checked;
      if (el.quarantine && !el.quarantine.disabled) state.quarantine = el.quarantine.checked;
    }
  }
  function forget() { Object.assign(state,{password:'', enable:'', token:''}) }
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
    keep(); // what was typed meanwhile
    state.busy = ''; draw();
  }
  function choose(key) {
    if (MAKES[key].open==='meraki') { const {site} = state; return close(()=>merakiNetworks.open(site)) }
    if (MAKES[key].open==='unifi') { const {site,name,address} = state; return close(()=>enroll(false,{platform:'unifi',hand:true,site,name,address,note:'A UniFi gateway is read through its UniFi console.'})) }
    Object.assign(state,{make:key, method:'user', username:'', port:'', slot:null, pin:'', fingerprint:'', error:''});
    forget();
    draw(true);
    if (!MAKES[key].open && !state.info) load();
  }
  // Which routes this firewall uses, and what they are asked.
  const own = () => state.make==='watchguard' ? 'watchguard-setup' : byKey() && state.make==='fortigate' ? 'fortigate-setup' : 'firewall-setup';
  function ask() {
    const s = state, to = own(), base = {site:s.site, address:s.address, port:port(), pin:s.pin || null};
    if (to==='fortigate-setup') return {...base, token:s.token};
    if (to==='watchguard-setup') return {...base, username:s.username, password:s.password, slot:s.slot, source:s.source || null};
    return {...base, make:s.make, source:s.source || null, ...(byKey() ? {token:s.token} : {username:s.username, password:s.password, enable:s.enable, login:make().sign==='both' && !byPair()})};
  }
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
  // A name the inventory accepts, from what the firewall calls itself.
  function called(host) {
    const name = String(host || '').replace(/[^\w.-]+/g,'-').replace(/^-+|-+$/g,'').slice(0,60) || state.make+'-'+state.address;
    let free = name;
    for (let n=2; devices.some(d=>d.name===free); n++) free = name+'-'+n;
    return free;
  }
  const review = () => send(own()+'/check',ask(),'Reading the firewall…',60);
  async function check() {
    const s = state, ip = text => ipNumber(text)?.bits===32;
    if (!ip(s.address)) s.error = 'Enter the IPv4 address of the firewall.';
    else if (devices.some(d=>d.address===s.address)) s.error = 'This address is already registered.';
    else if (!s.site) s.error = 'Choose a site.';
    else if (byKey() ? !s.token : !s.username || !s.password) s.error = byKey() ? 'Paste the API key.' : byPair() ? 'Enter the API key and its secret.' : 'Enter the administrator and the password.';
    else if (body().elements.source && !ip(s.source)) s.error = 'Enter the address the firewall sees Stratum come from.';
    else {
      s.fingerprint = ''; s.stuck = false;
      const found = await review();
      if (!state) return;
      if (found) { state.found = found; state.name ||= called(found.hostname); state.step = 1; return draw(true) }
    }
    draw();
  }
  const pause = ms => new Promise(done=>setTimeout(done,ms));
  // A commit or an installation goes on at the firewall: ask until it is done.
  async function wait(found) {
    const {ticket} = found, end = Date.now()+20*60000;
    let missed = 0;
    state.waiting = true;
    while (state && found?.pending) {
      if (Date.now()>end) { state.error = 'The firewall is still working. Check it again when it is done.'; found = null; break }
      const said = {panos:'The firewall is committing. This can take some minutes.', opnsense:'OPNsense is installing its SNMP plugin. This takes some minutes.', pfsense:'pfSense is installing its SNMP package. This takes some minutes.'}[state.make] || 'Testing SNMP and keeping the changes…';
      const next = await send('firewall-setup/finish',{...ask(), ticket},said+' Keep this window open.',95);
      if (!state) return null;
      // One request that got lost does not end it.
      if (!next && !state.stuck && /timed out|network|fetch|connection test is already/i.test(state.error) && ++missed<4) { state.error = ''; state.busy = said; draw(); await pause(3000); continue }
      found = next;
      if (found?.pending) { state.busy = said+' Keep this window open.'; draw(); await pause(3000) }
    }
    if (state) { state.waiting = false; state.busy = '' }
    return found;
  }
  async function start(partial=false) {
    const s = state, hold = s.found.setup.find(x=>x.part==='quarantine');
    if (!/^[a-zA-Z0-9_.-]{1,64}$/.test(s.name)) s.error = 'Use 1–64 letters, digits, dots, underscores or dashes.';
    else if (devices.some(d=>d.name===s.name)) s.error = 'This name is already used in the organization.';
    if (s.error) return draw();
    s.quarantine = !!hold && s.info.quarantine.allowed && hold.state==='ready' && s.quarantine;
    s.setting = true;
    let found = await send(own(),{...ask(), name:s.name, approve:s.found.approve, partial, ...(own()==='fortigate-setup' ? {} : {traffic:s.traffic}), ...(own()==='watchguard-setup' ? {} : {quarantine:s.quarantine})},
      'Setting up and testing. This can take a minute…',98);
    if (found?.pending) found = await wait(found);
    if (!state) return;
    state.setting = false;
    if (!found) {
      // What the firewall has now is what the next try has to be reviewed against.
      const {error,stuck,step} = state;
      if (step===1) {
        const again = await send(own()+'/check',ask(),'Reading the firewall again…',60);
        if (!state) return;
        if (again) state.found = again;
        if (state.step===1) Object.assign(state,{error,stuck});
      }
      return draw();
    }
    Object.assign(state,{found, uid:found.id, step:2});
    forget();
    draw(true);
    if (found.setup.find(x=>x.part==='syslog').state!=='skip') listen();
    sync();
    // Offered once per site, on the makes Stratum can set it up on (quarantine_network.js).
    if (quarantineNetwork.knows(state.make)) api('quarantine-network?site='+encodeURIComponent(state.site)).then(q=>{ if (state?.step===2 && !q.network && !q.why && q.firewalls.some(f=>f.id===state.uid && f.able)) { state.qnet = true; draw() } }).catch(()=>{});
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
  function close(then) { dialog().close(); then?.() }
  function hand() {
    const {make:platform,site,name,address} = state;
    close(()=>enroll(false,{platform,hand:true,site,name,address,note:'Make an SNMP user on the firewall and send its syslog to Stratum.'}));
  }
  async function act(name) {
    if (state.busy && !(name==='close' && state.waiting)) return;
    if (name==='close') return close();
    keep();
    if (name==='make') { Object.assign(state,{make:'', error:'', fingerprint:'', pin:''}); return draw(true) }
    if (name==='copy') return navigator.clipboard?.writeText(state.vdoms ? state.info.commands_vdoms : state.info.commands);
    if (name==='trust') { state.pin = state.fingerprint; state.fingerprint = ''; return check() }
    if (name==='back') { Object.assign(state,{step:0, error:'', stuck:false, slot:null}); return draw(true) }
    if (name==='anyway') { state.error = ''; return start(true) }
    if (name==='hand') return hand();
    if (name==='logs') { const then = state.logsOnly; return close(then) }
    if (name==='another') { const {site,logsOnly} = state; clearInterval(timer); run++; state = {...fresh(), site, logsOnly}; return draw(true) }
    if (name==='writes') {
      if (await send('settings/device-writes',{name:'quarantine',enabled:true},'Turning it on…',15)) state.info.quarantine.on = true;
      return state && draw();
    }
    if (name==='qnet') { const {site,uid} = state; return close(()=>quarantineNetwork.open({site, device:uid})) }
    if (name==='ports') return await send('settings/device-writes',{name:'ports',enabled:true},'Turning it on…',15) ? load() : state && draw();
    if (name==='finish') { const uid = state.uid; return close(async()=>{ $('site').value=''; navigate('devices'); await sync(); if (devices.some(d=>d.id===uid)) inspect(uid) }) }
  }

  function mount() {
    const box = dialog();
    if (box.dataset.ready) return;
    box.dataset.ready = '1';
    box.addEventListener('click',event=>{
      const b = event.target.closest('[data-af],[data-make],[data-method]');
      if (!b) return;
      if (b.dataset.make) return choose(b.dataset.make);
      if (b.dataset.method) { keep(); Object.assign(state,{method:b.dataset.method, error:''}); return draw() }
      act(b.dataset.af);
    });
    box.addEventListener('submit',event=>{
      event.preventDefault();
      if (state.busy || state.step===2 || !state.make) return;
      keep();
      state.error = '';
      if (make().open) return hand();
      return state.step===0 ? check() : start();
    });
    box.addEventListener('change',event=>{
      const {name,value,checked} = event.target;
      if (name==='slot') { keep(); state.slot = value==='' ? null : Number(value); return check() }
      keep();
      if (name==='site') { state.error = ''; load() }
      if (name==='vdoms') { state.vdoms = checked; draw(); body().elements.vdoms.focus({preventScroll:true}) }
      // Another address is another certificate.
      if (name==='address' || name==='port') { state.pin = ''; if (state.fingerprint) { state.fingerprint = ''; draw() } }
    });
    box.addEventListener('cancel',event=>{ if (state?.busy && !state.waiting) event.preventDefault() });
    box.addEventListener('close',()=>{ if (box.open) return; clearInterval(timer); run++; state = null; body().replaceChildren() });
  }
  return {
    // Every make in this dialog, by its platform key.
    knows: platform => platform in MAKES && platform!=='unifi' && platform!=='meraki',
    // ``found``: {site, make, name, address}, as far as known. ``logsOnly`` opens the form
    // for a firewall that only sends its logs.
    open(found={}, logsOnly=null) {
      if (!admin) return;
      mount();
      const list = sites();
      state = {...fresh(), logsOnly, name:found.name || '', address:found.address || '', site:list.includes(found.site) ? found.site : list.length===1 ? list[0] : ''};
      dialog().showModal();
      if (found.make in MAKES) return choose(found.make);
      draw(true);
    }
  };
})();
