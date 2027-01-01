'use strict';

// The quarantine network of a site, with one question: "Set up the quarantine network?"
// Stratum chooses the VLAN, the network and the interface, and asks only for what it cannot
// know. Details shows every line it adds, and lets an administrator choose otherwise.
//  - GET  quarantine-network?site=            what the site has, and how far its switches are
//  - POST quarantine-network/plan             what Stratum would add. Writes nothing
//  - POST quarantine-network                  adds it to the firewall
//  - POST quarantine-network/switches         carries the VLAN to the switches, step by step
//  - POST quarantine-network/check, /remove   (quarantine_network.py)
// A sign-in that is asked for stays in this dialog and is cleared when it closes.
const quarantineNetwork = (() => {
  const e = escapeText;
  const dialog = () => $('quarantine-network');
  const body = () => $('qn-body');
  const MAKES = {fortigate:'FortiGate', watchguard:'Firebox'};
  let state = null, run = 0, timer = 0, after = null;

  const fresh = () => ({step:'ask', site:'', device:'', sign:null, plan:null, choice:{}, busy:'', error:'', needSign:false, status:null, working:false, details:false});
  const off = () => state.busy ? ' disabled' : '';
  const alert = () => state.error ? `<div class="alert" role="alert">${e(state.error)}</div>` : '';
  const progress = () => `<div class="uh-progress" role="status" aria-live="polite">${state.busy ? '<span class="uh-spin"></span>'+e(state.busy) : ''}</div>`;
  const head = title => `<div class="dialog-head"><h2 id="qn-title">${title}</h2><button type="button" class="icon" aria-label="Close" data-qn="close">${icon('close')}</button></div>`;
  const list = text => String(text || '').split(/[\s,;]+/).filter(Boolean);

  async function send(path, data, busy, seconds=100) {
    const mine = ++run;
    state.busy = busy; state.error = ''; draw();
    let found = null;
    try { found = await api(path,data,AbortSignal.timeout(seconds*1000)) }
    catch (err) { if (mine===run && state) state.error = err.message }
    if (mine!==run || !state) return null;
    state.busy = '';
    if (found?.error) {
      state.error = found.error; state.needSign = !!found.sign;
      // What it read is still good for the choice: the interfaces, the numbers.
      if (found.links) state.plan = found;
      return null;
    }
    return found;
  }

  // ------------------------------------------------------------- the question
  const asked = () => ({device:state.device, ...(state.sign?.username ? {sign:state.sign} : {}), ...state.choice});
  async function review() {
    const found = await send('quarantine-network/plan',asked(),'Reading the firewall…',60);
    if (!state) return;
    if (found) { state.plan = found; state.needSign = false }
    draw(!found);
  }
  function signIn() {
    if (!state.needSign) return '';
    return `<div class="pair"><label>Administrator<input name="username" maxlength="100" autocomplete="off" autocapitalize="none" spellcheck="false" value="${e(state.sign?.username || '')}"></label>
      <label>Password<input name="password" type="password" maxlength="256" autocomplete="new-password" value="${e(state.sign?.password || '')}"></label></div>
      <p class="uh-hint">${icon('shield')}<span>Used once for this setup and never stored.</span></p>`;
  }
  function choice(p) {
    // The one thing Stratum may not know: which interface the switches are on.
    const fits = p.links.filter(x=>!x.why);
    if (p.typed) return `<label>Number of the Firebox interface that leads to your switches<input name="link" inputmode="numeric" maxlength="2" autocomplete="off" placeholder="3" value="${e(state.choice.link ?? p.link ?? '')}">
      <small>It has to be of the type VLAN. Stratum never changes a port that has a network.</small></label>`;
    return `<label>Interface that leads to your switches<select name="link"${off()}><option value="">Choose</option>${fits.map(x=>
      `<option value="${e(x.name)}"${(state.choice.link ?? p.link)===x.name ? ' selected' : ''}>${e(x.name)}${x.network ? ' · '+e(x.network) : ''}</option>`).join('')}</select></label>`;
  }
  function details(p) {
    const v = state.choice;
    return `<details class="qn-details"${state.details ? ' open' : ''}><summary>Details</summary>
      ${p.lines ? `<ul class="test-steps">${p.lines.map(x=>`<li data-state="${x.state==='skip' ? 'skip' : 'change'}">${icon(x.state==='skip' ? 'dots' : 'plus')}<div><p>${e(x.detail)}</p></div></li>`).join('')}</ul>` : ''}
      <p class="uh-hint">${icon('shield')}<span>Every part is named <b>stratum-quarantine-…</b> and says “Created by Stratum”. Nothing that is on the firewall now is changed. If a step fails, Stratum takes its parts away again.</span></p>
      ${p.choose ? '' : choice(p)}
      <div class="pair"><label>VLAN<input name="vlan" inputmode="numeric" maxlength="4" autocomplete="off" value="${e(v.vlan ?? p.vlan)}"></label>
        <label>Network<input name="subnet" maxlength="18" autocomplete="off" value="${e(v.subnet ?? p.subnet)}"></label></div>
      <label>Networks that may reach a quarantined client (RDP, SSH, VNC, ping)<input name="access" maxlength="300" autocomplete="off" value="${e((v.access ?? p.access ?? []).join(', '))}"></label>
      <label>What a quarantined client may still reach, on port 443<input name="hosts" maxlength="300" autocomplete="off" autocapitalize="none" spellcheck="false" value="${e((v.hosts ?? p.hosts ?? []).join(', '))}">
        <small>ScreenConnect’s cloud by default, so you can still connect to the client. Empty for nothing.</small></label>
      <button type="button" data-qn="again"${off()}>Check again</button></details>`;
  }
  function askStep() {
    const p = state.plan;
    if (!p) return `${head('Quarantine network')}${signIn()}${alert()}${progress()}<div class="actions"><button type="button" data-qn="close">Not now</button>${state.needSign ? `<button type="submit" class="primary"${off()}>Continue</button>` : ''}</div>`;
    const where = p.choose ? '' : ` on <b>${e(p.typed ? 'interface '+p.link : p.link)}</b>`;
    return `${head('Set up the quarantine network?')}
      <p class="qn-lead">Stratum adds VLAN <b>${e(p.vlan)}</b> <code>${e(names().vlan)}</code> (${e(p.subnet)})${where} of ${e(p.name)}, with its policies${p.switches ? `, and then carries it to your ${p.switches===1 ? 'switch' : p.switches+' switches'}` : ''}. Nothing you have is changed.</p>
      ${p.choose ? choice(p) : ''}${signIn()}${details(p)}${alert()}${progress()}
      <div class="actions"><button type="button" data-qn="close"${off()}>Not now</button><button type="submit" class="primary"${off()}>${p.choose || !p.approve ? 'Continue' : 'Set up'}</button></div>`;
  }
  const names = () => ({vlan:'stratum-quarantine-vlan'});

  // ------------------------------------------------------------- the switches
  const MARK = {done:['check','Ready','ok'], hand:['warning','By hand','warn'], failed:['warning','Stopped','fail'], none:['dots','Not started','skip'], todo:['sync','Waiting','wait'], reading:['sync','Reading','wait'], vlan:['sync','Creating the VLAN','wait'], ports:['sync','Adding it to the links','wait']};
  function rows(switches) {
    return `<ul class="test-steps qn-switches">${switches.map(s=>{
      const [image,said,tone] = MARK[s.stage] || MARK.none;
      const links = s.links.length ? s.links.map(l=>`${e(l.port)} to ${e(l.to)}`).join(', ') : '';
      return `<li data-state="${tone}">${icon(image)}<div><b>${e(s.name)}</b> <small>${e(said)}</small>
        ${s.note ? `<p>${e(s.note)}</p>` : links && s.stage!=='done' ? `<p>Links: ${links}</p>` : ''}
        ${s.steps ? `<pre tabindex="0"><code>${e(s.steps)}</code></pre>` : ''}</div></li>`;
    }).join('')}</ul>`;
  }
  function switchStep() {
    const s = state.status, n = s.network, list = s.switches;
    const open = list.filter(x=>x.stage==='none'), going = state.working;
    const all = list.length && list.every(x=>x.stage==='done');
    return `${head(all ? 'The quarantine network is ready' : going ? 'Carrying the VLAN to your switches' : list.length ? 'Carry it to your switches?' : 'The firewall is ready')}
      <p class="qn-lead">${e(n.firewall)} has VLAN <b>${e(n.vlan)}</b> <code>${e(s.name)}</code>, ${e(n.subnet)}.
      ${!list.length ? ' Add your switches to Stratum. Then finish here, under Security › Quarantine.' : open.length && !going ? ` Stratum creates the VLAN on ${open.length===1 ? 'the switch' : 'each of '+open.length+' switches'} and adds it to the links between them, one switch at a time. It only changes a link when the switch can undo the change by itself. For the rest you get the lines to enter.` : ''}</p>
      ${list.length ? rows(list) : ''}${s.cable && list.length ? `<p class="uh-note">${icon('warning')}<span>${e(s.cable)}</span></p>` : ''}
      ${alert()}${progress()}
      <div class="actions"><button type="button" data-qn="close">${open.length && !going ? 'Not now' : 'Close'}</button>
        ${open.length && !going ? `<button type="submit" class="primary"${off()}>Set up</button>` : ''}</div>`;
  }
  async function carry(start) {
    const mine = run;
    state.working = true;
    let first = start;
    while (state && mine===run && state.working) {
      let found = null;
      try { found = await api('quarantine-network/switches',{site:state.site, ...(first ? {start:first} : {})}) }
      catch (err) { if (state) { state.error = err.message; state.working = false } break }
      if (!state || mine!==run) return;
      first = null;
      state.status = found; state.working = found.working;
      draw();
      if (found.working) await new Promise(done=>{ timer = setTimeout(done,2000) });
    }
    if (state) draw();
  }

  // ---------------------------------------------------------------- acting
  function draw(focus) {
    if (!state) return;
    const open = body().querySelector('.qn-details')?.open;
    if (open!==undefined) state.details = open;
    body().innerHTML = state.step==='ask' ? askStep() : state.step==='sign' ? signStep() : switchStep();
    if (focus) body().querySelector('select,input,.primary')?.focus({preventScroll:true});
  }
  function keep() {
    const el = body().elements, p = state.plan;
    if (el.username) state.sign = {username:el.username.value.trim(), password:el.password.value};
    if (el.link && el.link.value!=='') state.choice.link = el.link.value.trim();
    if (!p || !el.vlan) return;
    // Only what was changed is sent: the rest stays Stratum's choice.
    const vlan = Number(el.vlan.value);
    state.choice.vlan = vlan || p.vlan;
    state.choice.subnet = el.subnet.value.trim() || p.subnet;
    state.choice.access = list(el.access.value);
    if (!state.choice.access.length) delete state.choice.access;
    state.choice.hosts = list(el.hosts.value);
  }
  async function submit() {
    if (state.busy) return;
    if (state.step==='sign') return signed();
    if (state.step==='switches') return carry(state.status.switches.filter(x=>x.stage==='none').map(x=>x.id));
    keep();
    const p = state.plan;
    if (!p || p.choose || !p.approve || state.error) {
      if (p?.choose && !state.choice.link) { state.error = 'Choose the interface that leads to your switches.'; return draw() }
      return review();
    }
    // What was reviewed is what is sent.
    const made = await send('quarantine-network',{...asked(), link:String(p.link), vlan:p.vlan, subnet:p.subnet, access:p.access, hosts:p.hosts, approve:p.approve},'Setting up the firewall. This can take a minute…');
    if (!state) return;
    if (!made) return draw();
    state.sign = null;
    Object.assign(state,{step:'switches', status:made});
    draw(true);
    after?.();
  }
  function mount() {
    const box = dialog();
    if (box.dataset.ready) return;
    box.dataset.ready = '1';
    box.addEventListener('click',event=>{
      const b = event.target.closest('[data-qn]');
      if (!b || !state) return;
      if (b.dataset.qn==='close') return box.close();
      if (b.dataset.qn==='again') { keep(); state.details = true; return review() }
    });
    box.addEventListener('submit',event=>{ event.preventDefault(); if (state) submit() });
    box.addEventListener('change',event=>{
      if (!state || state.busy) return;
      // Another choice is another review: the button says Continue until it is read again.
      if (['link','vlan','subnet','access','hosts'].includes(event.target.name)) {
        keep();
        if (state.plan) state.plan = {...state.plan, approve:''};
        if (event.target.name==='link' && state.plan?.choose) return review();
        const primary = body().querySelector('.primary'); if (primary) primary.textContent = 'Continue';
      }
    });
    box.addEventListener('cancel',event=>{ if (state?.busy) event.preventDefault() });
    box.addEventListener('close',()=>{ clearTimeout(timer); run++; state = null; body().replaceChildren(); const then = after; after = null; then?.() });
  }

  // ------------------------------------------------- Security › Quarantine
  function summary(s) {
    const n = s.network, able = s.firewalls.filter(f=>f.able), can = admin && !s.why;
    if (!n) {
      if (!s.firewalls.length) return ['<span class="muted">No firewall in Stratum</span>','',''];
      if (!able.length) return ['<span class="muted">By hand</span>','Stratum sets it up on FortiGate and WatchGuard firewalls.',''];
      return ['<span class="muted">Not set up</span>',s.why || '',can ? able.map(f=>`<button type="button" data-qn-setup="${e(f.id)}" data-site="${e(s.site)}">Set up${able.length>1 ? ' on '+e(f.name) : ''}</button>`).join(' ') : ''];
    }
    if (n.state!=='ready') return [`<span class="status error">Interrupted</span>`,e(n.error || 'The last try did not end. Parts of it may be on the firewall.'),can ? `<button type="button" data-qn-remove="${e(s.site)}">Take it back</button>` : ''];
    const ready = s.switches.filter(x=>x.stage==='done').length, total = s.switches.length;
    const drift = n.drift.length ? `<span class="status error">Changed on the firewall</span> ${e(n.drift[0])}` : '';
    return [`VLAN ${e(n.vlan)} · ${e(n.subnet)}<small class="port-sub">${e(n.firewall)} · ${e(n.link)}</small>`,
      drift || `${total ? `${ready} of ${total} switches ready` : 'No switches in Stratum'}${s.cable && total ? `<small class="port-sub">${e(s.cable)}</small>` : ''}`,
      can ? `${total && ready<total ? `<button type="button" data-qn-switches="${e(s.site)}">Switches</button> ` : total ? `<button type="button" data-qn-switches="${e(s.site)}">Show</button> ` : ''}<button type="button" data-qn-check="${e(s.site)}">Check</button> <button type="button" data-qn-remove="${e(s.site)}">Remove</button>` : ''];
  }
  async function panel(host, site, again) {
    if (!host) return;
    const sites = (site ? [site] : locations.map(s=>s.name)).slice(0,40);
    let found = [];
    try { found = await Promise.all(sites.map(s=>api('quarantine-network?site='+encodeURIComponent(s)))) }
    catch { return }
    if (!host.isConnected) return;
    host.innerHTML = `<section class="panel"><div class="panel-title"><h2>Quarantine network</h2></div>
      <p class="wclient-meta">A VLAN that Stratum adds to the firewall and the switches of a site. A client in it is cut off, and you can still reach it.</p>
      ${table(['Site','Network','Switches',''],found.map(s=>[e(s.site),...summary(s)]))}<p class="wclient-meta" id="qn-said" role="status"></p></section>`;
    const say = text => { const p = $('qn-said'); if (p) p.textContent = text };
    const act = async (path, site, busy, title, verb, question) => {
      if (question && !confirm(question)) return;
      say(busy);
      try {
        const r = await api(path,{site});
        if (r.error && r.sign) { say(''); return askSign(path,site,title,verb,busy,again) }
        if (r.error) return say(r.error);
      } catch (err) { return say(err.message) }
      again();
    };
    host.querySelectorAll('[data-qn-setup]').forEach(b=>b.onclick=()=>open({site:b.dataset.site, device:b.dataset.qnSetup},again));
    host.querySelectorAll('[data-qn-switches]').forEach(b=>b.onclick=()=>showSwitches(b.dataset.qnSwitches,again));
    host.querySelectorAll('[data-qn-check]').forEach(b=>b.onclick=()=>act('quarantine-network/check',b.dataset.qnCheck,'Looking at the firewall…','Check the quarantine network','Check'));
    host.querySelectorAll('[data-qn-remove]').forEach(b=>b.onclick=()=>act('quarantine-network/remove',b.dataset.qnRemove,'Removing it from the firewall…','Remove the quarantine network','Remove',
      'Remove the quarantine network from the firewall? Stratum takes away only what it added. The switches keep the VLAN, which then leads nowhere.'));
  }
  // Check and Remove at a firewall that Stratum has no sign-in for.
  function signStep() {
    return `${head(state.title)}${signIn()}${alert()}${progress()}<div class="actions"><button type="button" data-qn="close"${off()}>Cancel</button><button type="submit" class="primary"${off()}>${e(state.verb)}</button></div>`;
  }
  function askSign(path, site, title, verb, busy, then) {
    mount();
    state = {...fresh(), step:'sign', site, path, title, verb, doing:busy, needSign:true};
    after = then || null;
    dialog().showModal();
    draw(true);
  }
  async function signed() {
    keep();
    if (!state.sign?.username || !state.sign.password) { state.error = 'Enter the administrator and the password.'; return draw() }
    const done = await send(state.path,{site:state.site, sign:state.sign},state.doing);
    if (!state) return;
    if (!done) { state.needSign = true; return draw() }
    dialog().close();
  }
  async function showSwitches(site, then) {
    mount();
    state = {...fresh(), step:'switches', site};
    after = then || null;
    try { state.status = await api('quarantine-network?site='+encodeURIComponent(site)) } catch { state = null; return }
    dialog().showModal();
    draw(true);
    if (state.status.switches.some(x=>['todo','reading','vlan','ports'].includes(x.stage))) carry(null);
  }
  // ``found``: {site, device, sign}. ``then`` runs when something changed and when it closes.
  function open(found, then) {
    if (!admin) return;
    mount();
    state = {...fresh(), site:found.site, device:found.device, sign:found.sign || null};
    after = then || null;
    dialog().showModal();
    draw();
    review();
  }
  return {open, panel, knows: platform => platform in MAKES};
})();
