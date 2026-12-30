'use strict';

// One button for a site-to-site VPN: choose two firewalls, look at what Stratum would add to
// each, and build the IPsec tunnel (site_vpn.py on the hub).
//  - GET  site-vpn                     the tunnels Stratum built, and the firewalls
//  - POST site-vpn/read, /plan         what a firewall has, and the review
//  - POST site-vpn, /{id}/step         build it, one job at one firewall after the other
//  - POST site-vpn/{id}/remove, /test
// A sign-in typed here is sent with each step that needs it, never stored, and cleared when
// the dialog closes.
const siteVpn = (() => {
  const e = escapeText;
  const dialog = () => $('site-vpn'), body = () => $('sv-body');
  const HAND = 'hand', STEPS = ['Firewalls','Review','Build'];
  const PARTS = {tunnel:'Tunnel', routes:'Routes', nat:'NAT', policy:'Traffic', commit:'Commit', limit:'Removing it'};
  const MARKS = {ready:'ok', change:'change', done:'ok', fail:'fail', skip:'skip'};
  const SSH = {asa:22, srx:22, mikrotik:22, watchguard:4118};
  let state = null, run = 0;

  const side = device => ({device:device || '', found:null, link:'', public:'', networks:[], more:'', sign:null, held:null, need:null, preset:null});
  const fresh = () => ({step:0, view:'choose', info:null, sides:[side(),side()], other:{name:'', public:'', networks:''},
    plan:null, vpn:null, key:'', need:null, live:null, busy:'', error:'', stuck:false, removing:false, confirm:false, again:null,
    // Advanced: the pairs that were unticked ('a|b'), the group, the hours of the keys, an own key.
    adv:{open:false, off:[], dh:'', ike:8, child:1, key:'', ports:'', cipher:256, hash:256}});
  const firewall = id => state.info?.firewalls.find(f=>f.id===id);
  // A make Stratum cannot build on is the far end by hand.
  const byHand = s => s.device===HAND || firewall(s.device)?.why==='hand';
  const managed = () => state.sides.filter(s=>!byHand(s));
  const ip = text => ipNumber(String(text).trim())?.bits===32;
  const nets = text => String(text).split(/[\s,;]+/).filter(Boolean);
  // The networks of the first and of the second site, as they are chosen now.
  const both = () => {
    const of = s => byHand(s) ? nets(state.other.networks) : [...new Set([...s.networks,...nets(s.more)])];
    return state.sides.map(of);
  };
  const HOURS = [1,2,4,8,12,24];
  const hours = n => n===1 ? '1 hour' : n+' hours';
  const off = () => state.busy ? ' disabled' : '';
  const alert = () => state.error ? `<div class="alert" role="alert">${e(state.error)}</div>` : '';
  const progress = () => `<div class="uh-progress" role="status" aria-live="polite">${state.busy ? '<span class="uh-spin"></span>'+e(state.busy) : ''}</div>`;
  const logo = platform => firewallVendors.badge(platform);

  function head() {
    const title = state.removing ? 'Remove a site-to-site VPN' : 'Connect two firewalls';
    return `<div class="dialog-head"><h2 id="sv-title">${title}</h2>
      <button type="button" class="icon" aria-label="Close" data-sv="close">${icon('close')}</button></div>
      <div class="uh-meta">${icon('building')}<span>${e(activeOrganization().name)}</span></div>
      ${state.removing ? '<div class="sv-gap"></div>' : `<ol class="uh-steps" aria-label="Progress">${STEPS.map((name,i)=>
        `<li class="${i<state.step?'done':''}"${i===state.step?' aria-current="step"':''}><span>${i<state.step?icon('check'):i+1}</span>${name}</li>`).join('')}</ol>`}`;
  }
  const sshPin = pin => 'SHA256:'+btoa(String.fromCharCode(...pin.match(/../g).map(x=>parseInt(x,16)))).replace(/=+$/,'');
  // ``f``: the firewall (platform, sign, enable). ``need``: {why, rights, fingerprint}.
  const signForm = (name,f,need) => need.fingerprint ? `<div class="uh-cert" role="group" aria-label="${SSH[f?.platform] ? 'SSH key' : 'Certificate'} of ${e(name)}"><b>${icon('lock')}Is this ${e(name)}?</b>
      <p>${SSH[f?.platform] ? 'Your sign-in has not been sent yet. To compare, sign in to the firewall over SSH from a computer beside it. It shows the same fingerprint of its SSH key:' :
        'Your sign-in has not been sent yet. Open the web page of the firewall in your browser, view its certificate and compare the SHA-256 fingerprint:'}</p>
      <code>${e(SSH[f?.platform] ? sshPin(need.fingerprint) : need.fingerprint.match(/../g).join(':').toUpperCase())}</code>
      <button type="button" class="primary" data-sv="trust"${off()}>It matches, continue</button></div>` :
    `<div class="uh-cert" role="group" aria-label="Sign in to ${e(name)}"><b>${icon('lock')}Sign in to ${e(name)}</b>
      <p>${/may not|needs Read/.test(need.why) ? `Stratum's key for this firewall is not allowed to build a tunnel. Sign in once as an administrator, and Stratum goes on.` :
        /^Sign in as/.test(need.why) ? 'Stratum only reads this firewall, so it has no sign-in that may change it. Sign in as an administrator, and Stratum goes on.' : e(need.why)}</p>
      <div class="pair"><label${f?.platform==='meraki-mx' ? ' hidden' : ''}>${f?.platform==='opnsense' ? 'API key' : 'Administrator'}<input name="sign-user" maxlength="100" autocomplete="off" autocapitalize="none" spellcheck="false" value="${f?.platform==='opnsense' ? '' : f?.platform==='meraki-mx' ? 'key' : 'admin'}"></label>
        <label>${f?.platform==='opnsense' ? 'API secret' : f?.platform==='meraki-mx' ? 'Meraki API key' : 'Password'}<input name="sign-password" type="password" maxlength="256" autocomplete="new-password"></label></div>
      ${f?.platform==='asa' ? `<label>Enable password<input name="sign-enable" type="password" maxlength="128" autocomplete="new-password" placeholder="Empty when it is the same"></label>` : ''}
      <p>Used for this only and never stored. ${f?.platform==='meraki-mx' ? 'Make the key in the Meraki dashboard under My profile › API access, as an organization administrator with full access.' : f?.platform==='opnsense' ? 'Make the key under System › Access › Users, for a user who may change IPsec and firewall rules.' : SSH[f?.platform] ? `Stratum signs in over SSH, port ${SSH[f.platform]}.` : f?.platform==='sophos' ? 'Stratum uses the API of the firewall on port 4444. Turn it on under Backup & firmware › API, and allow the address of Stratum there.' : 'It must be an administrator without two-factor sign-in.'}</p>
      <button type="button" class="primary" data-sv="sign"${off()}>Sign in and continue</button>
      ${need.rights ? `<details class="fg-less"><summary>Or give Stratum's key the rights</summary><p>${e(need.why)}</p><pre tabindex="0"><code>${e(need.rights)}</code></pre></details>` : ''}</div>`;

  // ------------------------------------------------------------- step 1
  function choose() {
    const list = state.info?.firewalls || [], [a,b] = state.sides;
    const pick = (s,n) => `<label>${n ? 'Second firewall' : 'First firewall'}<select name="device${n}"${off()}><option value="">Choose a firewall</option>
      ${list.filter(f=>!n ? f.why!=='hand' : f.id!==a.device).map(f=>`<option value="${e(f.id)}"${f.id===s.device?' selected':''}${f.why==='key' || (n && f.key && firewall(a.device)?.key) ?' disabled':''}>${e(f.name)} · ${e(f.site)}${n && f.key && firewall(a.device)?.key ? ' (Meraki to Meraki is Auto VPN)' : f.why==='key'?' (no API key)':f.why==='hand'?' (you set up its side)':''}</option>`).join('')}
      ${n ? `<option value="${HAND}"${s.device===HAND?' selected':''}>Another firewall, not in Stratum</option>` : ''}</select></label>`;
    const o = state.other, hand = b.device && byHand(b);
    const stop = state.info?.why ? `<div class="alert" role="alert">${e(state.info.why)}</div>` : '';
    const none = state.info && !list.some(f=>!f.why) ? `<p class="uh-note">${icon('warning')}<span>Stratum builds tunnels on FortiGate, Palo Alto, WatchGuard, Sophos, Cisco ASA, Juniper SRX, OPNsense, MikroTik and Meraki MX firewalls. There is none here yet.</span></p>` : '';
    return `<p class="fg-lead">Choose the two firewalls. Stratum builds an IPsec tunnel between them, with the routes and rules it needs.</p>
      ${stop}${none}<div class="pair">${pick(a,0)}${pick(b,1)}</div>
      ${hand ? `<p class="fg-lead sv-hand">Stratum builds its own side and shows you what to enter on this one.</p>
        <div class="pair"><label>Name<input name="other-name" maxlength="60" value="${e(o.name)}" placeholder="Partner office"></label>
        <label>Its internet address<input name="other-public" maxlength="15" inputmode="decimal" autocomplete="off" value="${e(o.public)}" placeholder="203.0.113.10"></label></div>
        <label>Networks behind it<input name="other-networks" maxlength="300" autocomplete="off" value="${e(o.networks)}" placeholder="172.16.10.0/24, 172.16.20.0/24"></label>` : ''}
      ${need()}${alert()}${progress()}
      <div class="actions"><button type="button" data-sv="close">Cancel</button>
        <button type="submit" class="primary"${state.busy || stop || !a.device || !b.device ? ' disabled' : ''}>Continue${icon('right')}</button></div>`;
  }
  const need = () => {
    const s = state.sides.find(x=>x.need);
    return s ? signForm(firewall(s.device).name,firewall(s.device),s.need) : '';
  };
  // What Stratum took from the firewalls, to change it.
  function edit() {
    const one = (s,n) => {
      const f = firewall(s.device);
      return `<fieldset class="sv-end"><legend>${logo(f.platform)}<b>${e(f.name)}</b><small>${e(f.site)}</small></legend>
        <div class="pair">${s.found.typed ? `<label>External interface, as the firewall names it<input name="link${n}" maxlength="41" autocomplete="off" value="${e(s.link)}"></label>` :
          `<label>Internet interface<select name="link${n}">${s.found.links.map(l=>`<option value="${e(l.name)}"${l.name===s.link?' selected':''}>${e(l.name)} · ${e(l.address)}</option>`).join('')}</select></label>`}
        <label>Its internet address<input name="public${n}" maxlength="15" inputmode="decimal" autocomplete="off" value="${e(s.public)}"></label></div>
        ${s.found.links.find(l=>l.name===s.link)?.open===false ? `<p class="uh-note">${icon('warning')}<span>The address on this interface is a private one. If a router in front of it has the internet address, enter that one here.</span></p>` : ''}
        <b class="sv-label">Networks that use the tunnel</b>
        <div class="sv-nets">${s.found.typed ? '<small>Stratum cannot read the networks of this make. Enter them below.</small>' : ''}${s.found.networks.map(x=>`<label class="pc-check"><input type="checkbox" name="net${n}" value="${e(x.network)}"${s.networks.includes(x.network)?' checked':''}><span>${e(x.network)} <small>${e(x.at)}</small></span></label>`).join('') || (s.found.typed ? '' : '<small>Stratum found none. Enter them below.</small>')}</div>
        <label>More networks<input name="more${n}" maxlength="300" autocomplete="off" value="${e(s.more)}" placeholder="10.20.0.0/16"></label></fieldset>`;
    };
    return `${state.sides.map((s,n)=>byHand(s) ? '' : one(s,n)).join('')}
      <button type="button" class="sv-more" data-sv="advanced" aria-expanded="${state.adv.open}" aria-controls="sv-advanced"${off()}>${icon('configure')}Advanced</button>
      ${state.adv.open ? advanced() : ''}${alert()}${progress()}
      <div class="actions"><button type="button" data-sv="restart"${off()}>Back</button><button type="submit" class="primary"${off()}>Review${icon('right')}</button></div>`;
  }

  // Everything Stratum otherwise chooses itself.
  function advanced() {
    const a = state.adv, [A,B] = both(), names = state.sides.map(s=>byHand(s) ? state.other.name || 'the other firewall' : firewall(s.device).name);
    const pick = (name,value,list,label) => `<select name="${name}">${list.map(x=>`<option value="${x}"${String(x)===String(value)?' selected':''}>${label(x)}</option>`).join('')}</select>`;
    return `<fieldset class="sv-end sv-adv" id="sv-advanced"><legend><b>Advanced</b></legend>
      <p class="sv-small">Leave it as it is, and Stratum chooses.</p>
      <b class="sv-label">Which network reaches which</b>
      ${A.length && B.length ? `<p class="sv-small">Untick a pair to keep those two networks apart. Every network needs at least one on the other side.</p>
      <div class="sv-pairs" role="group" aria-label="Which network reaches which">${A.map(x=>`<div><span><b>${e(x)}</b><small>${e(names[0])}</small></span><div class="sv-nets">${B.map(y=>`<label class="pc-check"><input type="checkbox" name="pair" value="${e(x+'|'+y)}"${a.off.includes(x+'|'+y)?'':' checked'}><span>${e(y)} <small>${e(names[1])}</small></span></label>`).join('')}</div></div>`).join('')}</div>` :
        '<p class="sv-small">Choose the networks of both sites above first.</p>'}
      <div class="pair"><label>Renew the IKE keys every${pick('adv-ike',a.ike,HOURS,hours)}</label><label>Renew the IPsec keys every${pick('adv-child',a.child,HOURS,hours)}</label></div>
      <div class="pair"><label>Key exchange group${pick('adv-dh',a.dh,['',14,20],x=>x===''?'Stratum chooses':x===14?'Group 14 (2048 bit)':'Group 20 (384 bit curve)')}</label>
        <label>Your own pre-shared key<input name="adv-key" type="password" maxlength="64" autocomplete="new-password" value="${e(a.key)}" placeholder="Stratum makes one"></label></div>
      <div class="pair"><label>Encryption${pick('adv-cipher',a.cipher,[256,128],x=>`AES-${x}`)}</label><label>Integrity${pick('adv-hash',a.hash,[256,384,512],x=>`SHA-${x}`)}</label></div>
      <label>Allowed ports<input name="adv-ports" maxlength="200" autocomplete="off" spellcheck="false" value="${e(a.ports)}" placeholder="All traffic" aria-describedby="sv-ports-hint"></label>
      <p class="sv-small" id="sv-ports-hint">To let only some ports through, list them like tcp/443, udp/5060-5061. Nothing else passes then, not even ping. Stratum can hold ports on FortiGate, Palo Alto, Sophos and Juniper SRX firewalls, and one of them at either end is enough.</p>
      <p class="sv-small">Always IKEv2. AES-256 with SHA-256 works on every make. Stratum says so when one of the firewalls does not take another choice. A key of your own has 20 to 64 letters and digits.</p></fieldset>`;
  }

  // ------------------------------------------------------------- step 2
  const lines = list => `<ul class="test-steps">${list.map(x=>`<li data-state="${MARKS[x.state]}">${icon(x.state==='done'?'check':'edit')}<div><b>${e(PARTS[x.part])}</b><p>${e(x.detail)}</p></div></li>`).join('')}</ul>`;
  function review() {
    return `<p class="fg-lead">Nothing has been changed yet. With one click Stratum does this:</p>
      ${state.plan.sides.map(s=>`<section class="sv-end"><h3>${logo(s.platform)}${e(s.name)}</h3>${s.error ? `<div class="alert" role="alert">${e(s.error)}</div>` : lines(s.lines)}</section>`).join('')}
      ${state.plan.advanced?.length ? `<section class="sv-end"><h3>${icon('configure')}Advanced</h3><ul class="sv-chosen">${state.plan.advanced.map(x=>`<li>${e(x)}</li>`).join('')}</ul></section>` : ''}
      ${state.plan.warnings.map(w=>`<p class="uh-note">${icon('warning')}<span>${e(w)}</span></p>`).join('')}
      <p class="uh-hint">${icon('shield')}<span>If one side fails, Stratum takes its changes back on both.</span></p>
      ${alert()}${progress()}
      <div class="actions"><button type="button" data-sv="edit"${off()}>Change addresses or networks</button><button type="button" data-sv="tune"${off()}>${icon('configure')}Advanced</button>
        <button type="submit" class="primary"${state.busy || !state.plan.ready ? ' disabled' : ''}>Build the tunnel</button></div>`;
  }

  // ------------------------------------------------------------- step 3
  const tone = (kind,image,title,text) => `<li data-state="${kind}">${icon(image)}<div><b>${title}</b><p>${text}</p></div></li>`;
  function ends() {
    const v = state.vpn, build = v.state==='building' || v.state==='active';
    return `<ul class="test-steps" aria-live="polite">${v.sides.map((s,n)=>{
      const live = state.live?.[n];
      const [kind,image,text] = v.state==='active' ? (!live ? ['ok','check','Built.'] : live.state==='up' ? ['ok','check','Built, and the tunnel is up.'] :
          live.state==='unknown' ? ['warn','warning',live.sign ? 'Built. Stratum needs a sign-in to ask this firewall whether the tunnel is up.' : 'Built. '+live.error] : ['wait','sync','Built. The tunnel is not up yet.']) :
        s.stage==='done' ? [build?'ok':'wait',build?'check':'sync',build?'Built.':'Waiting to be taken back.'] :
        s.stage==='commit' || s.stage==='leaving' ? ['wait','sync','The firewall is committing. This can take some minutes.'] :
        s.stage==='busy' ? ['wait','sync','Stratum is working on it.'] :
        ['wait',build?'dots':'check',build?'Waiting.':'Nothing of the tunnel is left.'];
      return tone(kind,image,e(s.name),e(text));
    }).join('')}</ul>`;
  }
  function values() {
    const o = state.vpn.other, s = state.vpn.sides[0];
    if (!o) return '';
    const v = state.vpn, [ike,child] = v.life || [8,1], seconds = n => (n*3600).toLocaleString('en-US')+' seconds';
    const rows = [['Peer address',s.public],['Remote networks',s.networks.join(', ')],['Local networks',o.networks.join(', ')],['IKE','Version 2, with the IP addresses as identity'],
      ['Phase 1',`AES-${v.cipher || 256}, SHA-${v.hash || 256}, group ${v.dh || 14}, ${seconds(ike)}`],['Phase 2',`AES-${v.cipher || 256}, SHA-${v.hash || 256}, PFS group ${v.dh || 14}, ${seconds(child)}`],
      ['Selectors',v.pairs ? v.pairs.map(([a,b])=>`${b} to ${a}`).join('; ') : 'One for each pair of networks'],
      ['Allowed ports',v.ports ? v.ports.join(', ') : 'All traffic']];
    return `<section class="sv-end"><h3>Enter this on ${e(o.name)}</h3><dl class="sv-values">${rows.map(([k,x])=>`<dt>${k}</dt><dd>${e(x)}</dd>`).join('')}
      ${state.key ? `<dt>Pre-shared key</dt><dd><code>${e(state.key)}</code> <button type="button" data-sv="copy">${icon('copy')}Copy</button></dd>` : ''}</dl>
      <p class="uh-note">${icon('warning')}<span>${state.key ? 'Copy the key now. Stratum shows it once and does not keep it.' : 'The key was shown once, when the tunnel was built. Without it, remove the tunnel and build it again.'}</span></p></section>`;
  }
  function build() {
    const v = state.vpn;
    if (state.confirm) return `<h3>${e(v.name)}</h3><p class="fg-lead">Stratum deletes this tunnel with its routes and rules on ${v.sides.map(s=>e(s.name)).join(' and ')}. The sites cannot reach each other through it any more.${v.other ? ` Take it off ${e(v.other.name)} yourself.` : ''}</p>
      ${alert()}${progress()}<div class="actions"><button type="button" data-sv="close">Cancel</button><button type="button" class="danger" data-sv="remove"${off()}>Remove the tunnel</button></div>`;
    if (state.changing) return `<h3>Change ${e(v.name)}</h3><p class="fg-lead">Stratum removes this tunnel and then builds it again with what you choose: the networks, which of them reach each other, and the settings under Advanced. The sites cannot reach each other through it in between, and a firewall may ask for its sign-in again.${v.other ? ` You enter the new values on ${e(v.other.name)} yourself.` : ''}</p>
      ${alert()}${progress()}<div class="actions"><button type="button" data-sv="close">Cancel</button><button type="button" class="danger" data-sv="rebuild"${off()}>Remove it and choose again</button></div>`;
    if (v.state==='removed') return `<h3>${state.removing && !v.error ? 'The tunnel is removed' : 'The tunnel was not built'}</h3>
      ${v.error ? `<div class="alert" role="alert">${e(v.error)}</div><p class="fg-lead">Nothing of it is left on the firewalls.</p>` : `<p class="fg-lead">Nothing of ${e(v.name)} is left on the firewalls.</p>`}
      <div class="actions">${v.error && state.info && !state.removing ? '<button type="button" data-sv="restart">Start again</button>' : ''}<button type="button" class="primary" data-sv="close">Close</button></div>`;
    const done = v.state==='active', undo = v.state==='undoing' || v.state==='removing';
    const up = state.live?.every(x=>x.state==='up');
    return `<h3>${done ? (up ? 'The sites are connected' : 'The tunnel is built') : undo ? 'Taking the tunnel back' : 'Building the tunnel'} · ${e(v.name)}</h3>
      ${v.error ? `<div class="alert" role="alert">${e(v.error)}</div>` : ''}${ends()}
      ${done && !up && !state.busy && !v.other ? `<p class="uh-hint">${icon('guide')}<span>It can take a minute to come up. If it stays down, check that the internet provider or a router in front lets UDP 500 and 4500 through.</span></p>` : ''}
      ${done ? values() : ''}
      ${state.need ? signForm(v.sides[state.need.n].name,v.sides[state.need.n],state.need) : ''}${alert()}${progress()}
      <div class="actions">${done ? `${v.sides.every(x=>x.device) ? `<button type="button" data-sv="change"${off()}>Change it</button>` : ''}<button type="button" data-sv="test"${off()}>Test again</button><button type="button" class="primary" data-sv="close">Done</button>` :
        `${undo ? '' : `<button type="button" data-sv="drop"${off()}>Take it back</button>`}${state.busy ? '<small class="sv-keep">Keep this window open.</small>' : state.need ? '' : `<button type="button" class="primary" data-sv="go">${state.stuck || state.error ? 'Try again' : 'Continue'}</button>`}`}</div>`;
  }

  // ---------------------------------------------------------------- acting
  function draw(focus) {
    if (!state) return;
    const top = dialog().scrollTop;
    body().innerHTML = head() + (state.step===2 ? build() : state.step===1 ? review() : state.view==='edit' ? edit() : choose());
    dialog().scrollTop = focus ? 0 : top;
    if (focus) body().querySelector('select,input,.primary')?.focus({preventScroll:true});
    else if (state.error || state.need || state.sides.some(s=>s.need)) body().querySelector('.uh-cert,.alert')?.scrollIntoView({block:'nearest'});
  }
  function keep() {
    const el = body().elements;
    if (state.step) return;
    if (state.view==='choose') {
      for (const [k,name] of [['name','other-name'],['public','other-public'],['networks','other-networks']]) if (el[name]) state.other[k] = el[name].value.trim();
      return;
    }
    state.sides.forEach((s,n)=>{
      if (byHand(s)) return;
      s.link = el['link'+n].value; s.public = el['public'+n].value.trim(); s.more = el['more'+n].value.trim();
      s.networks = [...body().querySelectorAll(`[name=net${n}]:checked`)].map(x=>x.value);
    });
    if (el['adv-ike']) Object.assign(state.adv,{off:[...body().querySelectorAll('[name=pair]:not(:checked)')].map(x=>x.value),
      dh:el['adv-dh'].value, ike:Number(el['adv-ike'].value), child:Number(el['adv-child'].value), key:el['adv-key'].value.trim(), ports:el['adv-ports'].value.trim(), cipher:Number(el['adv-cipher'].value), hash:Number(el['adv-hash'].value)});
  }
  // One request. null when it failed (then state.error says why) or the dialog was closed.
  async function send(path, data, busy, seconds=100) {
    const mine = ++run;
    state.busy = busy; state.error = ''; draw();
    let found = null;
    try { found = await api('site-vpn'+path,data,AbortSignal.timeout(seconds*1000)) }
    catch (err) { if (mine===run && state) state.error = err.message }
    if (mine!==run || !state) return null;
    state.busy = '';
    return found;
  }
  const signed = s => s.sign ? {sign:s.sign} : {};
  async function readBoth() {
    for (const s of managed()) {
      if (s.found) continue;
      const found = await send('/read',{device:s.device,...signed(s)},`Reading ${firewall(s.device).name}…`);
      if (!state) return;
      if (!found) return draw();
      if (found.error) {
        // The sign-in stays in this page until the key of the firewall was compared.
        if (found.fingerprint) s.held = s.sign;
        const user = s.sign?.username;
        s.sign = null;
        if (found.sign) s.need = {why:found.error, rights:found.rights, fingerprint:found.fingerprint, user}; else state.error = `${firewall(s.device).name}: ${found.error}`;
        return draw();
      }
      const link = found.links[0];
      Object.assign(s,{found, need:null, link:link?.name || '', public:link?.address || '', networks:found.networks.filter(x=>x.ticked).map(x=>x.network)});
      if (s.preset) {
        // A tunnel that is built again: what it had, to change it.
        const known = found.networks.map(x=>x.network), was = s.preset;
        const at = found.links.find(l=>l.address===was.public);
        Object.assign(s,{networks:was.networks.filter(x=>known.includes(x)), more:was.networks.filter(x=>!known.includes(x)).join(', '), public:was.public, link:at?.name || s.link, preset:null});
      }
      if (!link) { state.error = `${firewall(s.device).name} has no interface with an address.`; return draw() }
    }
    if (state.again) { Object.assign(state,{again:null, step:0, view:'edit'}); state.adv.open = true; return draw(true) }
    await planned();
  }
  function wanted() {
    const o = state.other, hand = state.sides.find(byHand);
    return {sides:managed().map(s=>({device:s.device, link:s.link, public:s.public, networks:[...s.networks,...nets(s.more)], ...signed(s)})),
      other:hand ? {name:o.name || firewall(hand.device)?.name || 'Other firewall', public:o.public, networks:nets(o.networks)} : null,
      advanced:tuned()};
  }
  // What was changed under Advanced, or null when Stratum chooses everything.
  const ports = text => text.toLowerCase().replace(/\b(tcp|udp)\s*[:/]?\s*(?=\d)/g,'$1/').replace(/\s*-\s*/g,'-').split(/[\s,;]+/).filter(Boolean);
  const port = x => { const m = /^(tcp|udp)\/(\d{1,5})(?:-(\d{1,5}))?$/.exec(x), low = m && Number(m[2]), high = m && Number(m[3] || m[2]); return !!m && low>=1 && low<=high && high<=65535 };
  function tuned() {
    const a = state.adv, [A,B] = both(), out = {};
    const all = A.flatMap(x=>B.map(y=>[x,y])), on = all.filter(([x,y])=>!a.off.includes(x+'|'+y));
    if (on.length<all.length) out.pairs = on;
    if (a.dh) out.dh = Number(a.dh);
    if (a.ike!==8 || a.child!==1) out.life = [a.ike,a.child];
    if (a.key) out.key = a.key;
    if (a.cipher!==256) out.cipher = a.cipher;
    if (a.hash!==256) out.hash = a.hash;
    if (ports(a.ports).length) out.ports = ports(a.ports);
    return Object.keys(out).length ? out : null;
  }
  async function planned() {
    const bad = managed().find(s=>!ip(s.public) || !s.networks.length && !nets(s.more).length);
    if (bad) {
      Object.assign(state,{step:0, view:'edit', error:bad.found?.typed && !bad.public && state.view!=='edit' ? '' : `${firewall(bad.device).name}: ${ip(bad.public) ? 'choose at least one network.' : 'enter its internet address.'}`});
      return draw();
    }
    const odd = ports(state.adv.ports).find(x=>!port(x)), many = ports(state.adv.ports).length>12, PORTS = ['fortigate','panos','sophos','srx'];
    const none = ports(state.adv.ports).length && !managed().some(s=>PORTS.includes(firewall(s.device)?.platform));
    if (odd || many || none) { Object.assign(state,{step:0, view:'edit', error:odd ? `"${odd}" is not a port. Write ports like tcp/443 or udp/5060-5061, with numbers from 1 to 65535.` : many ? 'Stratum takes up to 12 ports or ranges for a tunnel. Join neighbours into a range.' : 'Stratum can hold single ports on FortiGate, Palo Alto, Sophos and Juniper SRX firewalls. Neither of these two is one, so leave the ports empty here and narrow them on the firewalls yourself.'}); state.adv.open = true; return draw() }
    const [A,B] = both(), lone = [...A.filter(x=>B.every(y=>state.adv.off.includes(x+'|'+y))), ...B.filter(y=>A.every(x=>state.adv.off.includes(x+'|'+y)))][0];
    if (lone) { Object.assign(state,{step:0, view:'edit', error:`${lone} reaches no network of the other site. Tick one for it under Advanced, or leave it out of the tunnel.`}); state.adv.open = true; return draw() }
    const plan = await send('/plan',wanted(),'Checking what it takes on both sides…');
    if (!state) return;
    if (plan) { Object.assign(state,{plan, step:1}); return draw(true) }
    if (managed().every(s=>s.found)) state.view = 'edit';
    draw();
  }
  function proceed() {
    const o = state.other;
    if (state.sides.some(byHand) && (!ip(o.public) || !nets(o.networks).length)) { state.error = 'Enter the internet address of the other firewall and the networks behind it.'; return draw() }
    return readBoth();
  }
  async function start() {
    const want = wanted();
    want.sides.forEach((s,n)=>{ s.approve = state.plan.sides[n].approve; delete s.sign });
    const made = await send('',{...want, name:state.plan.name},'Starting…',20);
    if (!state) return;
    if (!made) return draw();
    const {key,...vpn} = made;
    Object.assign(state,{vpn, key:key || '', step:2});
    draw(true);
    go();
  }
  // One job after the other, until the tunnel is there or gone.
  async function go() {
    state.need = null; state.stuck = false;
    while (state && state.vpn.state!=='active' && state.vpn.state!=='removed') {
      const v = state.vpn, back = v.state!=='building';
      const at = back ? v.sides.findLast(s=>s.stage!=='todo') : v.sides.find(s=>s.stage!=='done');
      const mine = state.sides.find(s=>s.device && s.device===at?.device);
      const said = !at ? 'Finishing…' : ['commit','leaving'].includes(at.stage) ? `Waiting for the commit on ${at.name}…` : back ? `Taking it off ${at.name}…` : `Setting up ${at.name}…`;
      const found = await send(`/${v.id}/step`,mine ? signed(mine) : {},said);
      if (!state) return;
      if (!found) return draw();
      const {need,why,rights,fingerprint,stuck,...vpn} = found;
      state.vpn = vpn;
      if (need!==undefined) {
        const s = state.sides.find(x=>x.device===vpn.sides[need].device);
        if (s) { s.held = fingerprint ? s.sign : null; s.sign = null }
        state.need = {n:need,why,rights,fingerprint,user:s?.held?.username};
        return draw();
      }
      if (stuck) { state.stuck = true; return draw() }
    }
    if (!state) return;
    window.vpnChanged?.();
    if (state.again && state.vpn.state==='removed' && !state.vpn.error) return redo();
    state.again = null;
    draw(true);
    if (state.vpn.state==='active' && !state.vpn.other) test(4);
  }
  // A built tunnel is changed by taking it away and building it again from what it had.
  function rebuild() {
    const v = state.vpn, far = v.other ? v.other.networks : v.sides[1].networks;
    const kept = v.pairs?.map(([a,b])=>a+'|'+b), all = v.sides[0].networks.flatMap(a=>far.map(b=>a+'|'+b));
    state.again = {sides:v.sides.map(s=>({device:s.device, public:s.public, networks:s.networks})), other:v.other,
      adv:{off:kept ? all.filter(x=>!kept.includes(x)) : [], ike:v.life?.[0] || 8, child:v.life?.[1] || 1, ports:(v.ports || []).join(', '), cipher:v.cipher || 256, hash:v.hash || 256}};
    state.changing = false; state.removing = true;
    return remove();
  }
  async function redo() {
    const was = state.again, signs = state.sides;
    if (!state.info) {
      const info = await send('',undefined,'Looking at your firewalls…',20);
      if (!state) return;
      if (!info) { state.again = null; return draw(true) }
      state.info = info;
    }
    const sides = was.sides.map(w=>Object.assign(side(w.device),{preset:{public:w.public, networks:w.networks}, sign:signs.find(x=>x.device===w.device)?.sign || null}));
    if (was.other) { sides.push(side(HAND)); state.other = {name:was.other.name, public:was.other.public, networks:was.other.networks.join(', ')} }
    Object.assign(state,{sides, vpn:null, plan:null, key:'', live:null, need:null, step:0, view:'choose', removing:false, stuck:false});
    Object.assign(state.adv,was.adv);
    return proceed();
  }
  async function test(tries=1) {
    for (let n=0; n<tries; n++) {
      if (n) await new Promise(done=>setTimeout(done,6000));
      if (!state) return;
      const signs = Object.fromEntries(state.sides.filter(s=>s.sign && s.device).map(s=>[s.device,s.sign]));
      const found = await send(`/${state.vpn.id}/test`,{signs},'Asking both firewalls whether it is up…');
      if (!state) return;
      if (found) state.live = found.sides;
      draw();
      if (!found || found.sides.every(s=>s.state!=='down')) return;
    }
  }
  function sign() {
    const el = body().elements, given = {username:el['sign-user'].value.trim(), password:el['sign-password'].value};
    if (!given.username || !given.password) { state.error = 'Enter both fields of the sign-in.'; return draw() }
    if (el['sign-enable']?.value) given.enable = el['sign-enable'].value;
    return signedIn(given);
  }
  // The key of the firewall was compared: the sign-in goes there, and only there.
  function trust() {
    const s = state.step===2 ? state.sides.find(x=>x.device===state.vpn.sides[state.need.n].device) : state.sides.find(x=>x.need);
    const pin = (state.step===2 ? state.need : s.need).fingerprint;
    return signedIn({...s.held, pin});
  }
  function signedIn(given) {
    if (state.step===2) {
      const id = state.vpn.sides[state.need.n].device;
      let s = state.sides.find(x=>x.device===id);
      if (!s) { s = state.sides.find(x=>!x.device) || state.sides[0]; s.device = id }
      Object.assign(s,{sign:given, held:null});
      return go();
    }
    const s = state.sides.find(x=>x.need);
    keep();
    Object.assign(s,{sign:given, held:null, need:null});
    return proceed();
  }
  async function remove() {
    const v = await send(`/${state.vpn.id}/remove`,{},'Starting…',20);
    if (!state) return;
    if (!v) return draw();
    Object.assign(state,{vpn:v, confirm:false, need:null});
    draw();
    go();
  }
  function act(name) {
    if (name==='close') return dialog().close();
    if (state.busy) return;
    if (name==='copy') return navigator.clipboard?.writeText(state.key);
    if (name==='sign') return sign();
    if (name==='trust') return trust();
    if (name==='go') return go();
    if (name==='test') return test();
    if (name==='drop' || name==='remove') return remove();
    state.error = '';
    if (name==='edit' || name==='tune') { Object.assign(state,{step:0, view:'edit'}); if (name==='tune') state.adv.open = true; draw(name==='edit'); if (name==='tune') body().querySelector('#sv-advanced')?.scrollIntoView({block:'start'}); return }
    if (name==='advanced') { keep(); state.adv.open = !state.adv.open; draw(); body().querySelector('[data-sv=advanced]')?.focus({preventScroll:true}); return }
    if (name==='change') { state.changing = true; return draw(true) }
    if (name==='rebuild') return rebuild();
    if (name==='restart') {
      Object.assign(state,{step:0, view:'choose', vpn:null, plan:null, key:'', live:null, need:null});
      for (const s of state.sides) s.found = null;
      return draw(true);
    }
  }
  function mount() {
    const box = dialog();
    if (box.dataset.ready) return;
    box.dataset.ready = '1';
    box.addEventListener('click',event=>{ const b = event.target.closest('[data-sv]'); if (b) act(b.dataset.sv) });
    box.addEventListener('submit',event=>{
      event.preventDefault();
      if (state.busy || state.step===2) return;
      if (state.step===0 && state.sides.some(s=>s.need)) return sign();
      keep(); state.error = '';
      if (state.step===1) return start();
      return state.view==='edit' ? planned() : proceed();
    });
    // Enter in the sign-in of step 3, where there is no form to send.
    box.addEventListener('keydown',event=>{ if (event.key==='Enter' && state?.step===2 && event.target.matches('[name^=sign-]')) { event.preventDefault(); if (!state.busy) sign() } });
    box.addEventListener('change',event=>{
      const {name,value} = event.target, n = Number(name.at(-1));
      if (/^device[01]$/.test(name)) {
        keep(); state.error = '';
        state.sides[n] = side(value);
        if (!n && value && state.sides[1].device===value) state.sides[1] = side();
        const f = firewall(value);
        if (n && f?.why==='hand') Object.assign(state.other,{name:f.name});
        draw(); body().elements[name]?.focus({preventScroll:true});
      } else if (state.adv.open && state.step===0 && state.view==='edit' && /^(net|more)[01]$/.test(name)) {
        // The pairs follow the networks that are chosen.
        const {value:was} = event.target;
        keep(); draw();
        [...body().querySelectorAll(`[name=${name}]`)].find(x=>x.value===was)?.focus({preventScroll:true});
      } else if (/^link[01]$/.test(name) && !state.sides[n].found.typed) {
        keep();
        state.sides[n].public = state.sides[n].found.links.find(l=>l.name===value).address;
        draw();
      }
    });
    box.addEventListener('close',()=>{ if (box.open) return; run++; state = null; body().replaceChildren(); window.vpnChanged?.() });
  }
  function show() { mount(); state = fresh(); dialog().showModal() }
  return {
    capable: d => ['fortigate','panos','watchguard','asa','srx','opnsense','sophos','mikrotik','meraki-mx'].includes(d?.platform),
    // ``device``: the first firewall, already chosen.
    async open(device='') {
      if (!admin) return;
      show();
      const info = await send('',undefined,'Looking at your firewalls…',20);
      if (!state) return;
      state.info = info;
      if (info) {
        const able = info.firewalls.filter(f=>!f.why);
        if (able.some(f=>f.id===device)) state.sides[0] = side(device);
        // With exactly two there is nothing to choose.
        if (able.length===2 && info.firewalls.length===2 && !able.every(f=>f.key)) {
          const first = able.find(f=>f.id===device) || able[0];
          state.sides = [side(first.id), side(able.find(f=>f!==first).id)];
        }
      }
      draw(true);
    },
    // Go on with a tunnel that is half built, or half taken away.
    resume(vpn) { show(); Object.assign(state,{vpn, step:2, removing:vpn.state==='removing'}); draw(true); go() },
    remove(vpn) { show(); Object.assign(state,{vpn, step:2, removing:true, confirm:true}); draw(true) },
    details(vpn) { show(); Object.assign(state,{vpn, step:2}); draw(true); test() }
  };
})();
