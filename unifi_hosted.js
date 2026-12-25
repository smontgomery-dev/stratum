'use strict';

// Add device › Ubiquiti › Hosted or cloud controller. A walkthrough in four steps:
// where the controller runs, sign in, match its UniFi sites to Stratum sites, and
// watch the first read arrive. The server side is unifi_hosted.py.
//  - POST unifi/hosted/discover signs in and lists the sites. Nothing is saved.
//  - POST unifi/hosted/sites starts reading the chosen sites.
//  - POST unifi/hosted/{id}/sign-in replaces the key or password of a controller.
// The key or password stays in this dialog until the sites are saved, and is cleared
// when the dialog closes.
const unifiHosted = (() => {
  const e = escapeText;
  const dialog = () => $('unifi-hosted');
  const body = () => $('uh-body');
  const STEPS = ['Where it runs','Sign in','Match sites','First read'];
  // What each way in needs, and where to find it. Shown next to the fields.
  const WAYS = {
    cloud:{title:'Ubiquiti cloud',secret:'Site Manager API key',
      needs:'A Site Manager API key',
      steps:['Sign in at <b>unifi.ui.com</b> with the account that owns the consoles.',
        'Open <b>Settings</b>, then <b>API Keys</b> (on some accounts: the <b>API</b> entry in the left menu).',
        'Choose <b>Create API Key</b>, name it <b>Stratum</b> and copy the key. It is shown once.',
        'Paste it here.'],
      note:'Stratum reads each console through Ubiquiti\'s cloud. A console needs UniFi OS 5.0.3 or later and UniFi Network 9.0 or later. Nothing has to be open to the internet at the controller: Ubiquiti\'s cloud passes each read on to it. Stratum asks for the same detail as a sign-in at the controller (each client\'s switch port and VLAN, port names and traffic, neighbors). A controller that refuses those reads still shows its devices and clients.'},
    login:{title:'User name and password',secret:'Password',
      needs:'The controller\'s address and a local administrator',
      steps:['Open the controller and go to <b>Settings</b>, then <b>Admins &amp; Users</b> (on older versions: <b>Admins</b>).',
        'Add an administrator named <b>stratum</b>. Tick <b>Restrict to local access only</b> so it is not a UI.com account.',
        'Give it <b>View Only</b> on the sites Stratum should read, or <b>Site Admin</b> if you want to change ports, networks and Wi-Fi from Stratum too.',
        'Enter the address exactly as it is in your browser, then the user name and password.'],
      note:'Works with every controller: UniFi Network Application at a hosting provider or on your own server, and UniFi OS. The account cannot use multi-factor sign-in.'},
    key:{title:'API key',secret:'API key',
      needs:'The controller\'s address and a Network API key',
      steps:['Open the controller and go to <b>UniFi Network</b>, <b>Settings</b>, <b>Control Plane</b>, <b>Integrations</b>.',
        'Choose <b>Create API Key</b>, name it <b>Stratum</b> and copy the key. It is shown once.',
        'Enter the address exactly as it is in your browser, then paste the key.'],
      note:'For UniFi OS Server and UniFi OS consoles with UniFi Network 9.0 or later. A UniFi Network Application has no API keys: use a user name there.'}
  };
  let state = null, timer = null;

  const fresh = () => ({step:0,where:'',mode:'',address:'',username:'',secret:'',pin:'',fingerprint:'',port:0,
    busy:false,error:'',found:null,choice:new Map(),filter:'',added:[],started:0,resign:null,done:false,site:''});
  const way = () => WAYS[state.mode];
  const sites = () => locations.map(s=>s.name);
  const flat = text => String(text||'').trim().toLowerCase();
  const pinText = pin => (pin.match(/.{2}/g)||[]).join(':').toUpperCase();
  const label = site => site.console && flat(site.name)==='default' ? site.console : site.name;
  const NEW = '::new::';

  function stop() { clearInterval(timer); timer = null }

  function head() {
    const title = state.resign ? 'Update sign-in' : 'Add a hosted UniFi controller';
    return `<div class="dialog-head"><h2 id="uh-title">${e(title)}</h2>
      <button type="button" class="icon" aria-label="Close" data-uh="close">${icon('close')}</button></div>
      <div class="uh-meta">${icon('building')}<span>${e(activeOrganization().name)} · Nothing is changed on the controller</span></div>` +
      (state.resign ? '' : `<ol class="uh-steps" aria-label="Setup progress">${STEPS.map((name,i)=>
        `<li class="${i<state.step?'done':''}"${i===state.step?' aria-current="step"':''}><span>${i<state.step?icon('check'):i+1}</span>${e(name)}</li>`).join('')}</ol>`);
  }
  const alert = () => state.error ? `<div class="alert" role="alert">${e(state.error)}</div>` : '';
  const actions = (primary,back=true) => `<div class="actions">
      <button type="button" data-uh="close">Cancel</button>
      ${back ? '<button type="button" data-uh="back">Back</button>' : ''}${primary}</div>`;

  // ------------------------------------------------------------- step 1
  function whereStep() {
    const card = (id,glyph,title,text,needs) => `<button type="button" class="uh-card" data-uh-where="${id}" aria-pressed="${state.where===id}">
        ${icon(glyph)}<span><b>${title}</b><small>${text}</small><em>You will need: ${needs}</em></span></button>`;
    return `<h3>Where do you open this UniFi controller?</h3>
      <div class="uh-cards">
        ${card('cloud','wifi','At unifi.ui.com',
          'The console (Dream Machine, Cloud Gateway, Cloud Key) or Official UniFi Hosting is reached through Ubiquiti\'s cloud.',
          'an API key from unifi.ui.com')}
        ${card('address','topology','At its own address',
          'A controller at a hosting provider or on your own server, opened at an address like unifi.example.com:8443.',
          'the address, and a user name and password or an API key')}
      </div>
      <p class="uh-hint">${icon('shield')}<span>The Stratum server signs in over HTTPS and only reads until you allow changes. No site connector is involved, so the customer's network needs nothing installed.
        Is the console on a network Stratum already reaches? <button type="button" class="link" data-uh="local">Add it as a UniFi console instead</button>.</span></p>` +
      actions(`<button type="button" class="primary" data-uh="next"${state.where?'':' disabled'}>Continue${icon('right')}</button>`,false);
  }

  // ------------------------------------------------------------- step 2
  function signStep() {
    const w = way(), cloud = state.mode==='cloud', login = state.mode==='login';
    if (state.saved) return `<h3>Sign-in updated</h3>
      <div class="uh-found">${icon('check')}<span>The new sign-in works and is saved for ${formatCount(state.saved)} UniFi ${state.saved===1?'site':'sites'} of ${e(state.resign.label)}. Stratum is reading ${state.saved===1?'it':'them'} again now.</span></div>
      <div class="actions"><button type="button" class="primary" data-uh="close">Done</button></div>`;
    const choice = state.where==='address' ? `<div class="uh-switch" role="group" aria-label="Sign in with">
        <button type="button" data-uh-mode="login" aria-pressed="${login}">User name and password</button>
        <button type="button" data-uh-mode="key" aria-pressed="${!login}">API key</button></div>` : '';
    const address = cloud ? '' : `<label>Controller address
        <input name="address" maxlength="300" required autocomplete="off" autocapitalize="none" spellcheck="false" inputmode="url"
          placeholder="unifi.example.com:8443" value="${e(state.address)}"${state.resign?' readonly':''}>
        <small>${state.resign ? 'The controller these sites are read from.' : 'Paste it from your browser. Leave the port out if you are not sure: Stratum tries 443, 8443 and 11443.'}</small>${state.resign ? '' : `<small class="uh-closed">${icon('shield')}<span>The Stratum server must be able to reach this address. To keep the controller closed to the internet, and if you can open it at unifi.ui.com, <button type="button" class="link" data-uh="cloud">use Ubiquiti's cloud instead</button>. It needs no open port.</span></small>`}</label>`;
    const user = login ? `<label>User name
        <input name="username" maxlength="120" required autocomplete="off" autocapitalize="none" spellcheck="false" placeholder="stratum" value="${e(state.username)}"></label>` : '';
    const confirm = state.fingerprint ? `<div class="uh-cert" role="group" aria-label="Controller certificate">
        <b>${icon('lock')}Confirm the controller's certificate</b>
        <p>This controller uses a certificate that no public authority issued, which is common for self-hosted controllers. Nothing has been sent to it yet.
          Open the controller in your browser, view its certificate and compare the SHA-256 fingerprint:</p>
        <code>${e(pinText(state.fingerprint))}</code>
        <button type="button" class="primary" data-uh="trust"${state.busy?' disabled':''}>It matches. Trust it and sign in</button></div>` : '';
    return `<h3>${state.resign ? 'New sign-in for '+e(state.resign.label) : cloud ? 'Paste a Site Manager API key' : 'Sign in to the controller'}</h3>
      ${choice}
      <div class="uh-sign">
        <div class="uh-fields">${address}${user}
          <label for="uh-secret">${e(w.secret)}</label>
          <div class="field"><input type="password" id="uh-secret" name="secret" maxlength="512" required autocomplete="new-password" value="${e(state.secret)}">
            <button type="button" class="icon" data-uh="reveal" aria-label="Show ${e(w.secret.toLowerCase())}">${icon('eye')}</button></div>
          <small>${icon('lock')}Encrypted in Stratum's database. It is sent only to ${cloud ? 'api.ui.com' : 'this controller'}.</small>
        </div>
        <div class="uh-guide"><b>Where to find it</b><ol>${w.steps.map(s=>'<li>'+s+'</li>').join('')}</ol><p>${e(w.note)}</p></div>
      </div>
      ${confirm}${alert()}
      <div class="uh-progress" role="status" aria-live="polite">${state.busy ? '<span class="uh-spin"></span>'+(cloud ? 'Asking Ubiquiti for your consoles and their sites. This can take up to a minute…' : 'Signing in and listing the sites…') : ''}</div>` +
      actions(`<button type="submit" class="primary"${state.busy?' disabled':''}>${state.resign ? 'Check and save' : 'Sign in and list sites'+icon('right')}</button>`,!state.resign);
  }

  // ------------------------------------------------------------- step 3
  const guess = site => {
    // An existing Stratum site with the same name is almost always the match.
    const wanted = [flat(site.name),flat(label(site))];
    return sites().find(name=>wanted.includes(flat(name))) || '';
  };
  const chosen = () => state.found.sites.filter(s=>!s.mapped && state.choice.get(s.address));
  const target = site => { const v = state.choice.get(site.address); return v===NEW ? label(site) : v };
  function matchStep() {
    const c = state.found.controller, all = state.found.sites;
    const shown = all.filter(s=>!state.filter || flat(s.name+' '+(s.console||'')).includes(flat(state.filter)));
    const count = n => n==null ? '—' : formatCount(n);
    const rows = shown.map(site=>{
      const i = all.indexOf(site), value = state.choice.get(site.address) || '';
      const name = `<b>${e(site.name)}</b>${site.console ? '<small>'+e(site.console)+'</small>' : ''}`;
      const facts = `<span class="uh-facts"><span title="UniFi devices">${icon('switch')}${count(site.devices)}</span><span title="Clients">${icon('user')}${count(site.clients)}</span>${
        site.offline ? `<span class="warn" title="Offline devices">${icon('warning')}${formatCount(site.offline)}</span>` : ''}</span>`;
      if (site.mapped) return `<li class="mapped"><div>${name}</div>${facts}<div class="uh-to">${icon('check')}<span>Already read as <b>${e(site.mapped.name)}</b> at ${e(site.mapped.site)}</span></div></li>`;
      const options = [`<option value="">Do not import</option>`,
        ...sites().map(s=>`<option value="${e(s)}"${s===value?' selected':''}>${e(s)}</option>`),
        sites().some(s=>flat(s)===flat(label(site))) ? '' : `<option value="${NEW}"${value===NEW?' selected':''}>New site: ${e(label(site))}</option>`];
      return `<li class="${value?'on':''}"><div>${name}</div>${facts}
        <div class="uh-to">${icon('right')}<select data-uh-site="${i}" aria-label="Stratum site for ${e(site.name)}">${options.join('')}</select></div></li>`;
    }).join('');
    const n = chosen().length, open = all.filter(s=>!s.mapped).length;
    return `<h3>Match each UniFi site to a site in Stratum</h3>
      <div class="uh-found">${icon('check')}<span>Signed in to <b>${e(c.label)}</b>${c.kind ? ' · '+e(c.kind) : ''}${c.version ? ' · UniFi Network '+e(c.version) : ''}
        · ${formatCount(all.length)} ${all.length===1?'site':'sites'}${c.consoles ? ' on '+formatCount(c.consoles)+(c.consoles===1?' console':' consoles') : ''}</span></div>
      ${(c.notes||[]).map(t=>`<p class="uh-note">${icon('warning')}<span>${e(t)}</span></p>`).join('')}
      <div class="uh-tools">
        ${all.length>6 ? `<input type="search" id="uh-filter" placeholder="Find a UniFi site" aria-label="Find a UniFi site" value="${e(state.filter)}">` : '<span></span>'}
        <button type="button" data-uh="all"${open?'':' disabled'}>Import all as new sites</button>
        <button type="button" data-uh="none"${n?'':' disabled'}>Clear</button>
      </div>
      <div class="uh-cols" aria-hidden="true"><span>UniFi site</span><span>Devices · Clients</span><span>Stratum site</span></div>
      <ul class="uh-sites">${rows || '<li class="empty">No UniFi site matches.</li>'}</ul>
      <p class="uh-hint">${icon('shield')}<span>Each matched site is read on its own, so its switches, access points, clients and networks appear only at that Stratum site.
        Sites you leave on <b>Do not import</b> are never read. You can come back and add them later.</span></p>
      ${alert()}` +
      actions(`<button type="submit" class="primary"${n && !state.busy?'':' disabled'}>${state.busy ? 'Starting…' : n ? 'Import '+formatCount(n)+(n===1?' site':' sites') : 'Choose a site to import'}</button>`);
  }

  // ------------------------------------------------------------- step 4
  function facts(d) {
    const v = d?.latest || {}, u = v.unifi;
    if (!u) return null;
    const all = Array.isArray(u.devices) ? u.devices : [], of = role => all.filter(x=>x.role===role).length;
    const clients = (u.wired_clients ?? null)===null && (u.wireless_clients ?? null)===null ? null : (u.wired_clients||0)+(u.wireless_clients||0);
    return [['switch','Switches',of('switch')],['shield','Gateways',of('gateway')],['wifi','Access points',of('ap')],
      ['user','Clients',clients],['topology','VLANs',Array.isArray(u.networks) ? u.networks.length : null]];
  }
  function readStep() {
    const waited = (Date.now()-state.started)/1000;
    let ready = 0;
    const rows = state.added.map(a=>{
      const d = devices.find(x=>x.id===a.id), v = d?.latest || {};
      const f = facts(d);
      let status, cls;
      if (v.status==='error') { status = v.reason || 'The first read failed.'; cls = 'error'; ready++ }
      else if (f) { status = v.status==='partial' ? 'Read, with some details still missing: '+(v.reason||'') : 'Read. Stratum keeps it up to date from here.'; cls = 'ok'; ready++ }
      else { status = waited>150 ? 'Still waiting. The poll worker may be busy; this site will fill in on its own.' : 'Waiting for the first read…'; cls = 'wait' }
      return `<li class="${cls}"><div class="uh-read-head">${cls==='wait' ? '<span class="uh-spin"></span>' : icon(cls==='ok'?'check':'warning')}
          <span><b>${e(a.label)}</b><small>${e(a.site)} · ${e(a.name)}</small></span>
          ${cls==='wait' ? '' : `<button type="button" data-uh-open="${e(a.id)}">Open</button>`}</div>
        ${f && cls!=='error' ? `<div class="uh-counts">${f.map(([glyph,name,n])=>`<span>${icon(glyph)}<b>${n==null?'—':formatCount(n)}</b>${name}</span>`).join('')}</div>` : ''}
        <p>${e(status)}</p></li>`;
    }).join('');
    state.done = ready===state.added.length;
    if (state.done || waited>240) stop();
    return `<h3>${state.done ? 'Your UniFi sites are in Stratum' : 'Reading your UniFi sites for the first time'}</h3>
      <ul class="uh-read">${rows}</ul>
      <p class="uh-hint">${icon('shield')}<span>${state.done ?
        'Switches and gateways are on <b>Devices</b>, access points and SSIDs under <b>Wireless</b>, clients under <b>Clients</b>, and VLANs under <b>Network</b>. Stratum keeps reading on its own from here.' :
        'You can close this window. The sites keep filling in on their own.'}</span></p>
      <div class="actions"><button type="button" data-uh="more">Add more sites</button>
        <button type="button" class="primary" data-uh="finish">${state.done ? 'Go to devices' : 'Close'}</button></div>`;
  }

  function draw(focus) {
    const box = dialog();
    const html = head() + (state.resign ? signStep() : [whereStep,signStep,matchStep,readStep][state.step]());
    // Keep the caret where it is while typing in the filter.
    $('uh-body').innerHTML = html;
    box.classList.toggle('wide',!!state.resign || state.step>=1);
    if (focus) {
      const first = state.step===1 || state.resign ? body().querySelector('input:not([readonly])') : body().querySelector('[aria-pressed=true],.primary');
      first?.focus({preventScroll:true});
      box.scrollTop = 0;
    }
  }
  function keep() {
    // What was typed survives a redraw.
    for (const name of ['address','username','secret']) {
      const field = body().querySelector(`[name=${name}]`);
      if (field) state[name] = name==='secret' ? field.value : field.value.trim();
    }
  }

  async function signIn() {
    keep();
    const w = way();
    if (state.mode!=='cloud' && !state.address) return fail('Enter the controller\'s address.');
    if (state.mode==='login' && !state.username) return fail('Enter the user name.');
    if (!state.secret) return fail('Enter the '+w.secret.toLowerCase()+'.');
    state.busy = true; state.error = '';
    draw();
    const send = {mode:state.mode,address:state.port && !/:\d+\s*(\/|$)/.test(state.address.replace(/^https?:\/\//i,'')) ?
      state.address.replace(/^https?:\/\//i,'').replace(/\/.*$/,'')+':'+state.port : state.address,
      username:state.username,password:state.secret,pin:state.pin||null};
    try {
      const path = state.resign ? 'unifi/hosted/'+state.resign.id+'/sign-in' : 'unifi/hosted/discover';
      const result = await api(path,send,AbortSignal.timeout(75000));
      if (!result) return;
      state.busy = false;
      if (result.status!=='online') {
        if (result.fingerprint) { state.fingerprint = result.fingerprint; state.port = result.port || 0; state.error = ''; return draw() }
        return fail(result.reason || 'The controller could not be read.');
      }
      state.fingerprint = '';
      if (state.resign) {
        const n = result.updated;
        state.saved = n;
        draw();
        return sync();
      }
      state.found = result;
      state.port = result.controller.port || state.port;
      state.choice = new Map();
      const open = result.sites.filter(s=>!s.mapped);
      for (const site of open) {
        const match = guess(site);
        if (match) state.choice.set(site.address,match);
      }
      // One site, opened from a site's page: that is the pair.
      if (open.length===1 && !state.choice.size) state.choice.set(open[0].address,state.site && sites().includes(state.site) ? state.site : NEW);
      state.step = 2;
      draw(true);
    } catch(error) {
      state.busy = false;
      fail(error.name==='TimeoutError' ? 'The controller did not answer in time. Try again.' : error.message);
    }
  }
  function fail(text) { state.busy = false; state.error = text; draw(); body().querySelector('.alert')?.scrollIntoView({block:'nearest'}) }

  async function save() {
    const picks = chosen();
    if (!picks.length || state.busy) return;
    const names = picks.map(target);
    const twice = names.find((n,i)=>names.findIndex(m=>flat(m)===flat(n))!==i);
    if (twice) return fail('Two UniFi sites are matched to '+twice+'. Give each UniFi site its own Stratum site.');
    state.busy = true; state.error = '';
    draw();
    try {
      const result = await api('unifi/hosted/sites',{mode:state.mode,address:state.address,username:state.username,password:state.secret,
        pin:state.pin||null,sites:picks.map(s=>({address:s.address,site:target(s),label:label(s)}))},AbortSignal.timeout(30000));
      if (!result) return;
      state.busy = false;
      state.added = result.added.map(a=>({...a,label:label(picks.find(s=>s.address===a.address) || {name:a.name})}));
      state.step = 3;
      state.started = Date.now();
      state.secret = '';
      await sync();
      draw(true);
      stop();
      timer = setInterval(async ()=>{ if (!dialog().open) return stop(); await sync(); if (state?.step===3) draw() },4000);
    } catch(error) {
      fail(error.message);
    }
  }

  function click(event) {
    const t = event.target.closest('button');
    if (!t || !state) return;
    if (t.dataset.uhWhere) { state.where = t.dataset.uhWhere; state.error = ''; return draw(true) }
    if (t.dataset.uhMode) { keep(); state.mode = t.dataset.uhMode; state.error = ''; state.fingerprint = ''; return draw(true) }
    if (t.dataset.uhOpen) { const id = t.dataset.uhOpen; dialog().close(); navigate('devices'); return inspect(id) }
    const act = t.dataset.uh;
    if (act==='close') return dialog().close();
    if (act==='reveal') { const f = $('uh-secret'); f.type = f.type==='password' ? 'text' : 'password'; return }
    if (act==='local') { dialog().close(); return enroll(false,{platform:'unifi',note:'A UniFi console on a network Stratum or a site connector reaches. Enter its management address and API key.'}) }
    if (act==='cloud') { state.where = 'cloud'; state.mode = 'cloud'; state.step = 1; state.error = ''; state.fingerprint = ''; state.secret = ''; return draw(true) }
    if (act==='next') { state.mode = state.where==='cloud' ? 'cloud' : state.mode==='key' ? 'key' : 'login'; state.step = 1; state.error = ''; return draw(true) }
    if (act==='back') { keep(); state.error = ''; state.fingerprint = ''; state.step = Math.max(0,state.step-1); return draw(true) }
    if (act==='trust') { state.pin = state.fingerprint; return signIn() }
    if (act==='all') { for (const s of state.found.sites) if (!s.mapped) state.choice.set(s.address,guess(s) || NEW); return draw() }
    if (act==='none') { state.choice.clear(); return draw() }
    if (act==='more') { stop(); const kept = state; state = {...fresh(),where:kept.where,mode:kept.mode,address:kept.address,username:kept.username,pin:kept.pin,port:kept.port,step:1}; return draw(true) }
    if (act==='finish') { dialog().close(); return navigate('devices') }
  }

  function mount() {
    const box = dialog();
    if (box.dataset.ready) return;
    box.dataset.ready = '1';
    box.addEventListener('click',click);
    box.addEventListener('submit',event=>{
      event.preventDefault();
      if (state.busy) return;
      if (state.resign || state.step===1) return signIn();
      if (state.step===2) return save();
    });
    box.addEventListener('change',event=>{
      const i = event.target.dataset?.uhSite;
      if (i===undefined) return;
      const site = state.found.sites[Number(i)];
      if (event.target.value) state.choice.set(site.address,event.target.value); else state.choice.delete(site.address);
      state.error = '';
      draw();
      body().querySelector(`[data-uh-site="${i}"]`)?.focus({preventScroll:true});
    });
    box.addEventListener('input',event=>{
      if (event.target.id==='uh-filter') {
        state.filter = event.target.value;
        draw();
        const f = $('uh-filter'); f.focus(); f.setSelectionRange(f.value.length,f.value.length);
      } else if (state.error || state.fingerprint) {
        if (event.target.name==='address') { state.fingerprint = ''; state.pin = ''; state.port = 0 }
      }
    });
    box.addEventListener('cancel',event=>{ if (state?.busy) event.preventDefault() });
    box.addEventListener('close',()=>{ if (box.open) return; stop(); state = null; $('uh-body').replaceChildren() });
  }

  document.addEventListener('click',event=>{
    const b = event.target.closest?.('[data-uh-resign]');
    if (b) wizard.resign(devices.find(d=>d.id===b.dataset.uhResign));
  });
  const wizard = {
    // From Add device. ``site`` is the site the administrator was looking at.
    // ``where`` ('cloud' or 'address') is already answered when Add device asked it.
    open(site='',where='') {
      if (!admin) return;
      mount();
      state = {...fresh(),site};
      if (where) Object.assign(state,{where,mode:where==='cloud'?'cloud':'login',step:1});
      draw(true);
      dialog().showModal();
    },
    // A new key or password for a controller that is already read.
    resign(d) {
      if (!admin || !d?.hosted) return;
      mount();
      state = {...fresh(),resign:{id:d.id,label:d.hosted.where},where:d.hosted.cloud?'cloud':'address',
        mode:d.hosted.cloud?'cloud':d.hosted.login?'login':'key',address:d.hosted.cloud?'':d.hosted.where,step:1};
      draw(true);
      dialog().showModal();
    },
    // What a hosted console's address means, for lists that show an address.
    describe(d) {
      if (d.platform!=='unifi' || !String(d.address).includes('/')) return null;
      const parts = d.address.split('/'), cloud = parts[0]==='api.ui.com';
      return {cloud,where:cloud?'UniFi cloud (unifi.ui.com)':parts[0],site:parts.at(-1),raw:d.address,
        login:d.latest?.unifi?.sign_in==='user'};
    }
  };
  return wizard;
})();
