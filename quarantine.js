'use strict';

// Quarantine (quarantine.py): hold one client where it is, and let it go again. The dialog
// opens from a client's profile, Security › Suspicious clients and Security › DHCP and ARP.
// It reads the port, shows the exact change, and only then sends it. Security › Quarantine
// lists who is held, what ended, and the quarantine VLAN of each site.
const quarantineView = (() => {
  const {esc, panel, action, options} = opUI;
  const HOURS = [['','Until someone releases it'],['1','1 hour'],['4','4 hours'],['8','8 hours'],['24','1 day'],['72','3 days'],['168','1 week']];
  const WAIT = 180000;
  const STATES = {waiting:['partial','Waiting for approval'],applying:['pending','Being applied'],active:['error','In quarantine'],releasing:['pending','Being released'],
    released:['online','Released'],failed:['stale','Not applied'],cancelled:['muted','Not approved']};
  const dialog = $('quarantine'), body = $('quarantine-body');
  const plural = (n,one,many = one+'s') => `${formatCount(n)} ${n===1 ? one : many}`;
  const spin = text => `<i class="pc-spinner" aria-hidden="true"></i>${esc(text)}`;
  const moving = q => ['applying','releasing'].includes(q?.state);
  const spot = q => [q.device_name,q.port ? shortPort(q.port) : q.method==='firewall' ? q.addresses.join(', ') : null].filter(Boolean).join(' · ');
  const how = q => q.method==='vlan' ? `Moved to VLAN ${q.vlan}` : q.method==='shut' ? 'Port shut down' : q.method==='firewall' ? 'Blocked at the firewall' : 'Blocked on the controller';
  const left = at => {
    const s = at-Date.now()/1000;
    return s<=0 ? 'any moment now' : s<5400 ? `in ${Math.max(1,Math.round(s/60))} min` : s<172800 ? `in ${Math.round(s/3600)} h` : `in ${Math.round(s/86400)} days`;
  };
  const badge = q => { const [tone,text] = q.state==='active' && q.watch ? ['error','Not contained'] : STATES[q.state] || ['muted',q.state]; return `<span class="badge ${tone}">${text}</span>` };
  const lookup = ask => api('clients/quarantine/about',{site:ask.site,mac:ask.mac});

  // ------------------------------------------------------------ one quarantine
  // The same summary in the profile, the dialog and the page.

  function facts(q) {
    const out = [how(q)];
    if (q.state==='active') out.push(q.ends ? `Releases itself <time title="${esc(date(q.ends))}">${left(q.ends)}</time>` : 'Until someone releases it');
    else if (q.hours && ['waiting','applying'].includes(q.state)) out.push(`For ${plural(q.hours,'hour')}`);
    out.push(`${q.actor ? esc(q.actor)+', ' : ''}<time>${esc(date(q.started || q.created))}</time>`);
    return out.join(' · ');
  }
  function notes(q) {
    const out = [];
    if (q.watch) out.push(`<p class="q-alarm">${icon('warning')}<span>${esc(q.watch)}</span></p>`);
    if (q.state==='waiting') out.push('<p>Nothing has been sent yet. Another administrator has to approve it.</p>');
    else if (q.asked) out.push('<p>The release waits for another administrator.</p>');
    if (q.reason) out.push(`<p>“${esc(q.reason)}”</p>`);
    if (q.result) out.push(`<p${q.stuck || q.state==='failed' ? ' class="q-alarm"' : ''}>${q.stuck ? icon('warning') : ''}<span>${esc(q.result)}</span></p>`);
    if (q.link_problem) out.push(`<p>The link was not restarted: ${esc(q.link_problem)}</p>`);
    return out.join('');
  }
  function buttons(q) {
    if (!admin) return '';
    return [
      q.asked || q.state==='waiting' ? '<button type="button" data-q-go="approvals">Open approvals</button>' : '',
      q.can_release ? `<button type="button" class="primary" data-q-release="${esc(q.id)}">${q.stuck ? 'Try to release again' : 'Release'}</button>` : '',
      q.moved && !dialog.open ? `<button type="button" data-q-here="${esc(q.id)}">Quarantine where it is now</button>` : '',
      q.can_extend ? `<button type="button" data-q-timer="${esc(q.id)}">Change timer</button>` : '',
      q.can_close ? `<button type="button" data-q-close="${esc(q.id)}">Mark as ended</button>` : '',
      moving(q) ? `<span class="q-moving" role="status">${spin(q.state==='applying' ? 'Applying…' : 'Releasing…')}</span>` : '',
    ].join('');
  }
  const summary = q => `<div class="q-held ${q.watch || q.stuck ? 'alarm' : ''}"><div class="q-line"><b>${esc(spot(q))}</b>${badge(q)}</div><small>${facts(q)}</small>${notes(q)}
    <footer>${buttons(q)}</footer></div>`;

  // Buttons of summary(), wherever it is drawn. after() draws again with the new state.
  function wire(root,list,after) {
    const find = id => list.find(q=>q.id===id);
    const each = (query,run) => root.querySelectorAll(query).forEach(b=>b.onclick=()=>run(b));
    const post = async (b,id,what) => {
      b.disabled = true;
      try { after((await api(`quarantine/${encodeURIComponent(id)}/${what}`,{})).quarantine) }
      catch (error) {
        b.disabled = false;
        const box = b.closest('.q-held') || root;
        box.querySelector('.q-error')?.remove();
        box.insertAdjacentHTML('beforeend',`<p class="q-error" role="alert">${esc(error.message)}</p>`);
      }
    };
    each('[data-q-release]',b=>post(b,b.dataset.qRelease,'release'));
    each('[data-q-close]',b=>post(b,b.dataset.qClose,'close'));
    each('[data-q-go]',b=>{ dialog.close(); $('client-drill').close(); navigate(b.dataset.qGo) });
    each('[data-q-here]',b=>{ const q = find(b.dataset.qHere); open({site:q.site,mac:q.mac,name:q.name},after) });
    each('[data-q-timer]',b=>{
      const q = find(b.dataset.qTimer);
      panel('Change the timer',`<p>${esc(q.name || q.mac)} on ${esc(spot(q))}. The new time counts from now.</p><label>Release <select name="hours">${options(HOURS.map(([k,v])=>[k,k ? 'After '+v : v]),q.hours ? String(q.hours) : '')}</select></label><footer>${action('Save',true)}</footer>`,
        async v => { const r = await api(`quarantine/${encodeURIComponent(q.id)}/timer`,{hours:v.hours ? Number(v.hours) : null}); $('guide').close(); after(r.quarantine) });
    });
  }

  // ------------------------------------------------------------ the dialog

  let ask = null, known = null, run = 0, saved = null;
  const alive = mine => mine===run && dialog.open;
  const pause = ms => new Promise(done=>setTimeout(done,ms));

  function draw(html) {
    body.innerHTML = html;
    body.querySelectorAll('[data-q-cancel]').forEach(b=>b.onclick=()=>dialog.close());
  }
  const waiting = (title,text) => draw(`<div class="pc-wait" role="status"><i class="pc-spinner" aria-hidden="true"></i><div><b>${esc(title)}</b><p>${esc(text)}</p></div></div>
    <div class="actions"><button type="button" data-q-cancel>Close</button></div>`);
  function problem(title,text,again) {
    draw(`<div class="q-note failed" role="alert"><b>${esc(title)}</b><p>${esc(text)}</p></div><div class="actions"><button type="button" data-q-cancel>Close</button>${again ? '<button type="button" class="primary" data-q-again>Try again</button>' : ''}</div>`);
    const b = body.querySelector('[data-q-again]');
    if (b) b.onclick = again;
  }

  // {site, mac, name}: opened with what the caller knows. done() runs after a change.
  async function open(who,done) {
    ask = {...who,done}; saved = null;
    const mine = ++run;
    $('quarantine-context').textContent = [who.name,who.mac,who.site].filter(Boolean).join(' · ');
    if (!dialog.open) dialog.showModal();
    waiting('Looking up the client…','Finding where it is connected now.');
    try { known = await lookup(ask) } catch (error) { if (alive(mine)) problem('Could not look up this client',error.message,()=>open(who,done)); return }
    if (alive(mine)) form();
  }

  const LABELS = {
    vlan:['Move it to a quarantine VLAN','Its switch port joins a VLAN you set aside. The client stays connected but can only reach what that VLAN allows.'],
    shut:['Shut its switch port','The client loses its connection at once. This is the strictest choice, and it works with any device.'],
    block:['Block it on the controller','The controller refuses its MAC address, on every access point and port it manages.'],
    firewall:['Block it at the firewall','The FortiGate drops everything it sends through it and ends its open connections. It works wherever the client is connected, but does not separate it from its own network.'],
  };
  function form(note = '') {
    const k = known, open = k.quarantines.filter(q=>['waiting','applying','active','releasing'].includes(q.state));
    // Already held where it is: only another place, or another way, makes sense.
    const heldHere = open.some(q=>q.port ? q.device===k.place?.device && q.port===k.place?.port : true);
    const walls = k.firewalls.filter(f=>!f.why && !open.some(q=>q.method==='firewall' && q.device===f.id));
    const portHeld = open.some(q=>q.port && q.device===k.place?.device && q.port===k.place?.port);
    const taken = m => m==='firewall' ? !walls.length : m==='block' ? open.some(q=>q.method==='block') : portHeld;
    const usable = Object.keys(LABELS).filter(m=>!k.methods[m] && !(open.length && taken(m)));
    // One click turns on what this person may turn on (firewall_access.py, Settings › Device writes).
    const wake = !walls.length && !open.some(q=>q.method==='firewall') ? k.firewalls.find(f=>f.can_enable) : null;
    const wakeButton = wake ? `<button type="button" data-q-wall="${esc(wake.id)}">Turn on quarantine at ${esc(wake.name)}</button>` : '';
    const wakeHint = wake && !wake.writes ? '<p class="q-hint">This also turns on Settings › Device writes › Block clients on controllers and firewalls, which counts for the whole installation.</p>' : '';
    const pick = saved?.method && usable.includes(saved.method) ? saved.method : usable.includes('vlan') && k.vlan ? 'vlan' : usable.includes('shut') && !k.vlan ? 'shut' : usable[0];
    const where = k.place ? `${k.place.current ? 'Connected to' : 'Last seen on'} <b>${esc([k.place.device_name,k.place.port ? shortPort(k.place.port) : null].filter(Boolean).join(' · '))}</b>${k.place.vlan!=null ? `, VLAN ${esc(k.place.vlan)}` : ''}${k.place.detail ? `, ${esc(k.place.detail)}` : ''}` : 'Not seen on a managed switch, controller or virtual host.';
    const held = open.map(summary).join('');
    if (!usable.length || (heldHere && !saved?.more)) {
      const reasons = [...new Set(Object.entries(k.methods).filter(([m])=>m==='firewall' ? k.firewalls.length || !k.place : k.place?.kind==='wireless' ? m==='block' : k.place?.kind==='wired' ? m!=='block' : true).map(([,why])=>why).filter(Boolean))];
      draw(`${note}<p class="q-where">${where}</p>${held}${open.length ? '' : `<div class="q-note"><b>This client cannot be quarantined here</b>${reasons.map(r=>`<p>${esc(r)}</p>`).join('')}</div>${wakeHint}`}
        <div class="actions"><button type="button" data-q-cancel>Close</button>${!open.length && k.can_enable_block ? '<button type="button" class="primary" data-q-enable>Turn on blocking on controllers</button>' : ''}${!open.length ? wakeButton : ''}${open.length && usable.length ? '<button type="button" data-q-more>Hold it another way too</button>' : ''}</div>`);
      wire(body,open,changed);
      const more = body.querySelector('[data-q-more]');
      if (more) more.onclick = () => { saved = {...saved,method:null,more:true}; form() };
      enable();
      return;
    }
    const s = {vlan:k.vlan ?? '',hours:'',restart:true,save:true,remember:!k.vlan,reason:'',...saved};
    draw(`${note}<p class="q-where">${where}</p>${held}
      <form id="quarantine-form" novalidate>
      <fieldset class="q-methods"><legend>How</legend>${Object.entries(LABELS).filter(([m])=>open.length ? usable.includes(m) : !k.methods[m] || (m==='firewall' ? k.firewalls.length : m==='block' ? k.place?.kind==='wireless' || k.can_enable_block : k.place?.kind==='wired')).map(([m,[title,text]])=>`<label class="${k.methods[m] ? 'off' : ''}"><input type="radio" name="method" value="${m}" ${m===pick ? 'checked' : ''} ${k.methods[m] ? 'disabled' : ''}>
        <span><b>${title}</b><small>${esc(k.methods[m] || text)}</small></span></label>`).join('')}</fieldset>
      ${wakeButton ? `<p class="q-wake">${wakeButton}</p>${wakeHint}` : ''}
      <div data-for="firewall">${walls.length>1 ? `<label>Firewall <select name="wall">${options(walls.map(f=>[f.id,f.name]),s.wall || walls[0].id)}</select></label>` : ''}<p class="q-hint">${walls.length ? `${esc(walls.length>1 ? 'It' : walls[0].name)} bans ${esc(k.addresses.join(', '))}. Stratum moves the ban along when the client gets another address.` : ''}</p></div>
      <div data-for="vlan"><label>Quarantine VLAN <input name="vlan" inputmode="numeric" maxlength="4" autocomplete="off" list="quarantine-vlans" value="${esc(s.vlan)}" placeholder="1 to 4094"></label>
        <datalist id="quarantine-vlans">${k.vlans.map(v=>`<option value="${v}">`).join('')}</datalist>
        <p class="q-hint">Stratum moves the port. Your firewall decides what this VLAN can reach, so check that it has no route to the rest of the network.</p>
        <label class="q-check" data-remember><input type="checkbox" name="remember" ${s.remember ? 'checked' : ''}><span>Use this VLAN for the whole site from now on</span></label>
        <label class="q-check"><input type="checkbox" name="restart" ${s.restart ? 'checked' : ''}><span>Restart the link, so the client asks for a new IP address. The port is down for about 10 seconds</span></label></div>
      <label>End <select name="hours">${options(HOURS.map(([k,v])=>[k,k ? 'After '+v : v]),s.hours)}</select></label>
      <label>Reason <input name="reason" maxlength="300" autocomplete="off" value="${esc(s.reason)}" placeholder="${k.approval ? 'Shown to the approver' : 'Optional'}"></label>
      ${k.can_save ? `<label class="q-check" data-for="vlan shut"><input type="checkbox" name="save" ${s.save ? 'checked' : ''}><span>Save to startup, so a switch restart does not end the quarantine</span></label>` : ''}
      <p class="q-error" role="alert" hidden></p>
      <div class="actions"><button type="button" data-q-cancel>Cancel</button><button class="primary">Review</button></div></form>`);
    wire(body,open,changed);
    enable();
    const f = $('quarantine-form');
    const show = () => f.querySelectorAll('[data-for]').forEach(el=>el.hidden = !el.dataset.for.split(' ').includes(f.elements.method.value));
    // Only worth asking for a VLAN that is not the site's already.
    const other = () => f.querySelector('[data-remember]').hidden = !!k.vlan && f.elements.vlan.value.trim()===String(k.vlan);
    f.addEventListener('change',show); f.addEventListener('input',other); show(); other();
    f.onsubmit = event => {
      event.preventDefault();
      const e = f.elements, method = e.method.value, vlan = e.vlan.value.trim();
      saved = {method,vlan,hours:e.hours.value,reason:e.reason.value.trim(),restart:e.restart.checked,remember:e.remember.checked,save:!!e.save?.checked,wall:e.wall?.value || walls[0]?.id,more:saved?.more};
      if (method==='vlan' && !(/^\d{1,4}$/.test(vlan) && +vlan>=1 && +vlan<=4094)) {
        const box = f.querySelector('.q-error');
        box.textContent = 'Enter the quarantine VLAN, a number from 1 to 4094.'; box.hidden = false;
        e.vlan.focus();
        return;
      }
      review();
    };
  }
  function enable() {
    const w = body.querySelector('[data-q-wall]');
    if (w) w.onclick = async () => {
      const wall = known.firewalls.find(f=>f.id===w.dataset.qWall);
      w.disabled = true;
      try {
        if (!wall.on) await api(`devices/${encodeURIComponent(wall.id)}/firewall-access`,{quarantine:true});
        if (!wall.writes) await api('settings/device-writes',{enabled:true,name:'quarantine'});
        open(ask,ask.done);
      } catch (error) { problem('Quarantine at the firewall is still off',error.message,()=>open(ask,ask.done)) }
    };
    const b = body.querySelector('[data-q-enable]');
    if (b) b.onclick = async () => {
      b.disabled = true;
      try { await api('settings/device-writes',{enabled:true,name:'quarantine'}); open(ask,ask.done) }
      catch (error) { problem('Blocking is still off',error.message) }
    };
  }
  async function changed(q) {
    const mine = ++run;
    ask.done?.();
    if (moving(q)) return follow(q.id,mine);
    if (saved) saved.more = false;
    try { known = await lookup(ask); if (alive(mine)) form() } catch (error) { if (alive(mine)) problem('Could not look up this client',error.message) }
  }

  // The port is read first: the change is made against what it holds now.
  async function read(mine) {
    const base = `devices/${encodeURIComponent(known.place.device)}/port-config`, port = known.place.port, started = Date.now();
    const busy = v => ['queued','sending'].includes(v.job?.state);
    let view = await api(`${base}?port=${encodeURIComponent(port)}`);
    if (view.blocked || !view.supported) throw Error(view.blocked || view.detail);
    while (!busy(view)) {
      try { view = await api(base+'/read',{port}); break }
      catch (error) {
        // Another port of this switch is being changed: wait for our turn.
        if (!error.message.includes('on its way') || Date.now()-started>WAIT/3) throw error;
        await pause(1500);
        if (!alive(mine)) return null;
      }
    }
    while (busy(view)) {
      if (Date.now()-started>WAIT) throw Error('The switch has not answered yet. Try again shortly.');
      await pause(Date.now()-started<10000 ? 500 : 1500);
      if (!alive(mine)) return null;
      view = await api(`${base}?port=${encodeURIComponent(port)}`);
    }
    if (view.job?.code!=='read') throw Error(view.job?.message || 'The switch did not answer.');
    return view.job.id;
  }
  async function review() {
    const mine = ++run, s = saved, wall = s.method==='firewall', block = s.method==='block' || wall;
    waiting(block ? 'Preparing the change…' : 'Reading the port…',block ? 'Nothing is sent yet.' : `Getting its current settings from ${known.place.device_name}. Nothing is changed yet.`);
    try {
      const revision = block ? '' : await read(mine);
      if (!alive(mine)) return;
      const request = {site:known.site,mac:known.mac,method:s.method,device:wall ? s.wall : known.place.device,port:block ? '' : known.place.port,vlan:s.method==='vlan' ? +s.vlan : null,revision,
        hours:s.hours ? +s.hours : null,save:s.save && !block,restart_link:s.restart && s.method==='vlan',reason:s.reason};
      const {plan} = await api('clients/quarantine',request);
      if (alive(mine)) confirmation(request,plan);
    } catch (error) { if (alive(mine)) form(`<div class="q-note failed" role="alert"><b>Nothing was sent</b><p>${esc(error.message)}</p></div>`) }
  }
  function confirmation(request,plan) {
    const after = request.hours ? `${plural(request.hours,'hour')} after it starts, Stratum puts everything back.` : 'It stays like this until someone releases it.';
    draw(`<form id="quarantine-form"><p class="q-where"><b>${esc(plan.device_name)}${request.port ? ` · ${esc(shortPort(request.port))}` : ''}</b></p>
      <ul class="q-changes">${plan.changes.map(x=>`<li><span>${esc(x.label)}</span>${esc(x.before)} → <b>${esc(x.after)}</b></li>`).join('')}
        ${request.restart_link ? '<li><span>Link</span>Restarts once</li>' : ''}<li><span>End</span>${esc(after)}</li></ul>
      ${plan.lines.length ? `<details class="q-lines"><summary>Configuration lines</summary><pre>${esc(plan.lines.join('\n'))}</pre></details>` : ''}
      ${plan.warnings.length ? `<div class="q-note warn">${plan.warnings.map(w=>`<p>${esc(w)}</p>`).join('')}</div>` : ''}
      ${plan.needs_confirm ? '<label class="q-check"><input type="checkbox" name="confirm" required><span>I read this and want to continue</span></label>' : ''}
      <p class="q-error" role="alert" hidden></p>
      <div class="actions"><button type="button" data-q-back>Back</button><button class="primary">${plan.approval ? 'Send for approval' : 'Quarantine'}</button></div></form>`);
    body.querySelector('[data-q-back]').onclick = () => form();
    const f = $('quarantine-form'), go = f.querySelector('.primary');
    f.onsubmit = async event => {
      event.preventDefault();
      const mine = ++run;
      go.disabled = true;
      try {
        // Not worth stopping a quarantine for: the VLAN can be set on the page too.
        if (saved.remember && request.vlan && request.vlan!==known.vlan) await api('quarantine/settings',{site:request.site,vlan:request.vlan}).catch(()=>{});
        const {quarantine:q} = await api('clients/quarantine',{...request,approve:plan.digest,confirm:!!f.elements.confirm?.checked});
        ask.done?.();
        if (plan.approval) approvalsView.refresh();
        if (alive(mine)) moving(q) ? follow(q.id,mine) : finished(q);
      } catch (error) {
        if (!alive(mine)) return;
        go.disabled = false;
        const box = f.querySelector('.q-error');
        box.textContent = error.message; box.hidden = false;
      }
    };
  }
  async function follow(id,mine) {
    const started = Date.now();
    let q = null;
    waiting('Sending the change…','The device is read back afterwards to confirm it. You can close this window: the change goes on.');
    try {
      do {
        await pause(Date.now()-started<10000 ? 600 : 2000);
        if (!alive(mine)) return;
        known = await lookup(ask);
        q = known.quarantines.find(x=>x.id===id);
      } while (moving(q) && Date.now()-started<WAIT);
    } catch (error) { if (alive(mine)) problem('Lost contact with Stratum',error.message,()=>open(ask,ask.done)); return }
    if (!alive(mine)) return;
    ask.done?.();
    if (q) finished(q); else form();
  }
  function finished(q) {
    const name = known.name || known.mac;
    const say = {waiting:['ok','Sent for approval','Nothing changes until another administrator approves it.'],active:q.stuck ? ['failed','Still in quarantine',''] : ['ok',`${name} is in quarantine`,q.method==='shut' ? 'Its port is down.' : q.method==='firewall' ? 'The firewall blocks its traffic.' : ''],
      released:['ok',`${name} is released`,'Everything is back as it was.'],failed:['failed','Not quarantined','']}[q.state] || ['','Still on its way','This can take a few minutes. Security › Quarantine shows when it is done.'];
    draw(`<div class="q-note ${say[0]}" role="status"><b>${esc(say[1])}</b>${say[2] ? `<p>${esc(say[2])}</p>` : ''}</div>${summary(q)}<div class="actions"><button type="button" data-q-cancel>Close</button></div>`);
    wire(body,[q],changed);
  }
  dialog.addEventListener('close',()=>{ run++ });

  // ------------------------------------------------------------ Security › Quarantine

  let timer = 0, past = false;
  const again = () => { const root = $('operations-view'); root.quarantineKey = null; return showOperation() };

  function card(q) {
    const site = $('site').value ? '' : ` · ${esc(q.site)}`;
    return `<article class="q-card ${q.watch || q.stuck ? 'alarm' : ''}"><div class="q-line"><button type="button" class="link" data-q-client="${esc(q.id)}">${esc(q.name || q.ip || q.mac)}</button>${badge(q)}</div>
      <small><span class="mono">${esc(q.mac)}</span>${q.ip ? ` · <span class="mono">${esc(q.ip)}</span>` : ''} · ${esc(spot(q))}${site}</small><small>${facts(q)}</small>${notes(q)}<footer class="q-held">${buttons(q)}</footer></article>`;
  }
  async function page(root,current) {
    clearTimeout(timer);
    if (preview()) { root.innerHTML = `<section class="panel">${empty('lock','Quarantine needs the Stratum server','The demo changes no device.')}</section>`; return }
    const site = $('site').value, [data,advice] = await Promise.all([api('quarantine?site='+encodeURIComponent(site)),api('quarantine/advice?site='+encodeURIComponent(site))]);
    if (!data || !current()) return;
    count(data);
    if (data.open.some(moving)) timer = setTimeout(()=>{ if (readRoute().page==='quarantine' && !$('guide').open) showOperation() },2000);
    const key = JSON.stringify([site,past,{...data,now:Math.floor(data.now/60)},advice.sites]);
    if (root.quarantineKey===key && root.children.length) { adviceView.mount(); return }
    root.quarantineKey = key;
    const off = [data.ports ? '' : 'Port changes are turned off, so clients cannot be moved or shut off at their port.',data.block ? '' : 'Blocking clients on wireless controllers, UniFi consoles and FortiGates is off.'].filter(Boolean);
    const rows = past ? data.past : data.past.slice(0,10);
    root.innerHTML = `<div class="ipam quarantine-page">${adviceView.slot('open')}<section class="panel"><div class="panel-title"><h2>${objectIcon('quarantine')} In quarantine${data.open.length ? ` · ${formatCount(data.open.length)}` : ''}</h2><button type="button" data-q-go="site-clients">${icon('plus')}Choose a client</button></div>
        ${data.open.length ? `<div class="q-cards">${data.open.map(card).join('')}</div>` : empty('shield','No client is in quarantine','Open a client in Network › Clients and choose Quarantine.')}
        ${off.length ? `<p class="wclient-meta">${off.map(esc).join(' ')} ${platformAdmin ? '<button type="button" class="link" data-q-writes>Open Device writes</button>' : 'A platform administrator can change this in Settings › Device writes.'}</p>` : ''}</section>
      <section class="panel"><div class="panel-title"><h2>Quarantine VLAN</h2></div><p class="wclient-meta">Each site can have one. Stratum moves ports into it, and your firewall decides what it can reach. Give it no route to the rest of the network.</p>
        ${table(['Site','VLAN','Set by',''],data.sites.map((s,i)=>[esc(s.site),s.vlan ? `VLAN ${s.vlan}` : '<span class="muted">Not set</span>',esc(s.vlan ? s.actor : '—'),`<button type="button" data-q-vlan="${i}">${s.vlan ? 'Change' : 'Set'}</button>`]))}</section>
      ${adviceView.settings(advice)}
      ${data.past.length ? `<section class="panel"><div class="panel-title"><h2>Ended</h2></div>${table(['Client','Where',...(site ? [] : ['Site']),'What','Started','Ended','By'],rows.map(q=>[
        `<button type="button" class="link" data-q-client="${esc(q.id)}">${esc(q.name || q.mac)}</button><small class="port-sub mono">${esc(q.mac)}</small>`,esc(spot(q)),...(site ? [] : [esc(q.site)]),
        `${badge(q)}<small class="port-sub">${esc(q.state==='released' ? how(q) : q.result || how(q))}</small>`,q.started ? esc(date(q.started)) : '—',q.released ? esc(date(q.released)) : '—',
        esc(q.released_by==='timer' ? 'Its timer' : q.released_by || q.actor)]))}${data.past.length>rows.length ? `<p class="wclient-meta"><button type="button" class="link" data-q-past>Show all ${formatCount(data.past.length)}</button></p>` : ''}</section>` : ''}</div>`;
    adviceView.mount();
    adviceView.wireSettings(root,advice,again);
    wire(root,data.open,again);
    const on = (query,run) => root.querySelectorAll(query).forEach(b=>b.onclick=()=>run(b));
    on('[data-q-client]',b=>{ const q = [...data.open,...data.past].find(x=>x.id===b.dataset.qClient); clientDetail.openFor({site:q.site,mac:q.mac,ip:q.ip,name:q.name}) });
    on('[data-q-past]',()=>{ past = true; again() });
    on('[data-q-writes]',()=>{ settingsTab = 'writes'; navigate('settings') });
    on('[data-q-vlan]',b=>{
      const s = data.sites[Number(b.dataset.qVlan)];
      panel(`Quarantine VLAN at ${s.site}`,`<label>VLAN <input name="vlan" inputmode="numeric" maxlength="4" autocomplete="off" value="${esc(s.vlan ?? '')}" placeholder="1 to 4094, or empty for none"></label><p>Clients already in quarantine stay where they are.</p><footer>${action('Save',true)}</footer>`,async v=>{
        const text = v.vlan.trim();
        if (text && !(/^\d{1,4}$/.test(text) && +text>=1 && +text<=4094)) throw Error('Enter a number from 1 to 4094, or leave it empty.');
        await api('quarantine/settings',{site:s.site,vlan:text ? +text : null});
        $('guide').close(); again();
      });
    });
  }
  function count(data) {
    const el = $('quarantine-count'), n = data.open.length;
    el.hidden = !n; el.textContent = String(n); el.title = plural(n,'client')+' in quarantine';
  }

  // ------------------------------------------------------------ in a client's profile

  const can = row => admin && !preview() && !!row.mac && !String(row.mac).startsWith('••') && !!row.site;
  // held: the open quarantines of client_profile.py. Viewers get the fact, not the buttons.
  const banner = held => (held || []).map(summary).join('');

  return {page,open,can,banner,wire,moving};
})();
operationsPages.quarantine = quarantineView.page;
