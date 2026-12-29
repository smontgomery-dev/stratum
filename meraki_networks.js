'use strict';

// Add device › Cisco Meraki › Match networks to sites. A walkthrough in four steps:
// paste a Dashboard API key, match the networks it reaches to Stratum sites, watch
// the first read arrive, and set up syslog and SNMP. The server side is meraki_networks.py. It looks and works like
// the hosted UniFi setup (unifi_hosted.js) and shares its uh-* styles.
//  - POST meraki/networks/discover lists organizations and networks. Nothing is saved.
//  - POST meraki/networks starts reading the chosen networks.
//  - POST meraki/networks/{id}/key replaces the API key of every network that uses it.
// Several networks can go to one site: many customers keep firewall, switches and
// Wi-Fi of one office in separate Meraki networks. The key stays in this dialog until
// the networks are saved, and is cleared when the dialog closes.
// It is the only way to add Meraki, whether a customer has the whole stack or only an MX.
//  - GET meraki/keys names the API keys already in use: with one, the next site starts at
//    the list of networks. The key itself never comes back to the browser.
//  - meraki/networks/{id}/reporting checks and sets syslog and SNMP (meraki_reporting.py).
//    The last step does it for every chosen network with one review and one click.
//  - meraki/networks/{id}/access: Stratum's own key and SNMP password (meraki_access.py).
const merakiNetworks = (() => {
  const e = escapeText;
  const dialog = () => $('meraki-networks');
  const body = () => $('mk-body');
  const STEPS = ['API key','Choose sites','First read','Syslog and SNMP'];
  // The dashboard an administrator signs in to, by the API host that serves it.
  const REGIONS = [['api.meraki.com','dashboard.meraki.com (most accounts)'],['api.meraki.ca','dashboard.meraki.ca (Canada)'],
    ['api.meraki.in','dashboard.meraki.in (India)'],['api.meraki.cn','dashboard.meraki.cn (China)'],
    ['api.gov-meraki.com','gov-meraki.com (US government)']];
  const NEW = '::new::', WHOLE = '::organization::';
  const MOST = 500;
  let state = null, timer = null;

  const fresh = () => ({step:0,host:REGIONS[0][0],secret:'',busy:false,error:'',found:null,choice:new Map(),
    labels:new Map(),filter:'',added:[],started:0,resign:null,saved:null,site:'',keys:null,use:null,sites:{},
    rules:true,setting:false,full:'',keepKey:true,needsKey:false});
  const sites = () => locations.map(s=>s.name);
  const flat = text => String(text||'').trim().toLowerCase();
  const plural = (n,word) => formatCount(n)+' '+word+(n===1?'':'s');
  // The dashboard splits a combined network into "Office - switch", "Office - wireless"
  // and so on. They are one place.
  const place = name => String(name||'').replace(/\s*[-–]\s*(appliance|switch(es)?|wireless|security appliance|cellular gateway|camera|environmental|sensor|systems manager|phone)s?$/i,'').trim() || String(name||'').trim();

  function stop() { clearInterval(timer); timer = null }

  // What a new site would be called: the customer's name when the organization is one
  // place, else the network's name, with the customer in front when two customers use it.
  function nameSites() {
    const all = state.found.networks, spots = new Map(), used = new Map();
    for (const n of all) {
      const spot = flat(place(n.name));
      if (!spots.has(n.organization_id)) spots.set(n.organization_id,new Set());
      spots.get(n.organization_id).add(spot);
      if (!used.has(spot)) used.set(spot,new Set());
      used.get(spot).add(n.organization_id);
    }
    for (const n of all) {
      const spot = place(n.name);
      const name = spots.get(n.organization_id).size===1 ? n.organization :
        used.get(flat(spot)).size>1 ? n.organization+' '+spot : spot;
      state.labels.set(n.address,String(name||n.name).slice(0,80).trim());
    }
  }
  const label = n => state.labels.get(n.address);
  const known = name => sites().find(s=>flat(s)===flat(name)) || '';
  // A site with the name of the network or of the customer is almost always the match.
  const guess = n => known(n.name) || known(label(n)) || known(place(n.name)) || known(n.organization);
  const target = n => { const v = state.choice.get(n.address);
    return v===NEW ? label(n) : v===WHOLE ? n.organization.slice(0,80).trim() : v };
  const chosen = () => state.found.networks.filter(n=>!n.mapped && state.choice.get(n.address));
  // Networks by organization, in the order the dashboard lists them.
  function groups(list) {
    const by = new Map();
    for (const n of list) {
      if (!by.has(n.organization_id)) by.set(n.organization_id,{id:n.organization_id,name:n.organization,networks:[]});
      by.get(n.organization_id).networks.push(n);
    }
    return [...by.values()];
  }

  function head() {
    return `<div class="dialog-head"><h2 id="mk-title">${state.resign ? 'Update Meraki API key' : 'Add Cisco Meraki'}</h2>
      <button type="button" class="icon" aria-label="Close" data-mk="close">${icon('close')}</button></div>
      <div class="uh-meta">${icon('building')}<span>${e(activeOrganization().name)} · Nothing changes in Meraki until you confirm it</span></div>` +
      (state.resign ? '' : `<ol class="uh-steps" aria-label="Setup progress">${STEPS.map((name,i)=>
        `<li class="${i<state.step?'done':''}"${i===state.step?' aria-current="step"':''}><span>${i<state.step?icon('check'):i+1}</span>${e(name)}</li>`).join('')}</ol>`);
  }
  const alert = () => state.error ? `<div class="alert" role="alert">${e(state.error)}</div>` : '';
  const actions = (primary,back=true) => `<div class="actions">
      <button type="button" data-mk="close">Cancel</button>
      ${back ? '<button type="button" data-mk="back">Back</button>' : ''}${primary}</div>`;

  // ------------------------------------------------------------- step 1
  function keyStep() {
    if (state.saved) return `<h3>API key updated</h3>
      <div class="uh-found">${icon('check')}<span>The new key works and is saved for ${plural(state.saved.updated,'Meraki network')}. Stratum is reading ${state.saved.updated===1?'it':'them'} again now.</span></div>
      ${state.saved.left ? `<p class="uh-note">${icon('warning')}<span>The new key does not reach ${plural(state.saved.left,'other network')} that used the old one. Open ${state.saved.left===1?'it':'each of them'} and choose Access.</span></p>` : ''}
      <div class="actions"><button type="button" class="primary" data-mk="close">Done</button></div>`;
    if (state.keys===null && !state.resign) return `<div class="uh-progress" role="status"><span class="uh-spin"></span>One moment…</div>`;
    if (state.use) return `<h3>Using the API key Stratum already has</h3>
      ${alert()}
      <div class="uh-progress" role="status" aria-live="polite">${state.busy ? '<span class="uh-spin"></span>Asking Meraki for its networks. With many customers this can take up to a minute…' : ''}</div>
      <div class="actions"><button type="button" data-mk="close">Cancel</button><button type="button" data-mk="other">Use another key</button>
        ${state.busy ? '' : '<button type="submit" class="primary">Try again</button>'}</div>`;
    const held = state.resign || !state.keys.length ? '' : `<div class="mk-keys"><b>Use a key Stratum already has</b>${state.keys.map((k,i)=>
      `<button type="button" data-mk-key="${i}">${icon('lock')}<span><b>${e(k.customers.slice(0,3).join(', ') || 'Not read yet')}${k.customers.length>3 ? ' and '+formatCount(k.customers.length-3)+' more' : ''}</b>
        <small>Used by ${plural(k.networks,'network')}</small></span>${icon('right')}</button>`).join('')}<b>Or paste another key</b></div>`;
    const region = state.resign ? '' : `<label>Dashboard you sign in to
        <select name="host">${REGIONS.map(([host,name])=>`<option value="${host}"${host===state.host?' selected':''}>${e(name)}</option>`).join('')}</select></label>`;
    return `<h3>${state.resign ? 'New API key for '+e(state.resign.label) : state.keys.length ? 'Choose an API key' : 'Paste a Meraki Dashboard API key'}</h3>
      ${held}
      <div class="uh-sign">
        <div class="uh-fields">${region}
          <label for="mk-secret">Dashboard API key</label>
          <div class="field"><input type="password" id="mk-secret" name="secret" maxlength="512" required autocomplete="new-password" autocapitalize="none" spellcheck="false" value="${e(state.secret)}">
            <button type="button" class="icon" data-mk="reveal" aria-label="Show API key">${icon('eye')}</button></div>
          <small>${icon('lock')}<span>Encrypted in Stratum's database. It is sent only to ${e(state.host)}.</span></small>
          <small>${icon('shield')}<span>${state.resign ? 'Every network that used the old key gets the new one.' : 'One key covers every organization its administrator can open, so all your customers can come from one key.'}</span></small>
        </div>
        <div class="uh-guide"><b>Where to find it</b><ol>
          <li>Sign in to the Meraki dashboard as a <b>full</b> administrator of the organization. Stratum can then set up syslog and SNMP for you.</li>
          <li>Open <b>Organization</b>, then <b>API &amp; Webhooks</b> under Configure, and the <b>API keys and access</b> tab. With several organizations, open any one of them first.</li>
          <li>Choose <b>Generate API key</b> and copy it. It is shown once.</li>
          <li>Paste it here.</li></ol>
          <p>No such page? Open your name at the top right, <b>My profile</b>, and look for <b>API access</b>. An administrator who signs in through single sign-on cannot create a key: use one with an email address and password. Each administrator can have two keys.</p>
          <p>A <b>read-only</b> administrator's key works too. You then set up syslog and SNMP yourself, with the exact steps from Stratum.</p></div>
      </div>
      ${alert()}
      <div class="uh-progress" role="status" aria-live="polite">${state.busy ? '<span class="uh-spin"></span>'+(state.resign ? 'Checking the new key…' : 'Asking Meraki for your organizations and their networks. With many customers this can take up to a minute…') : ''}</div>` +
      (state.resign ? '' : `<p class="uh-hint">${icon('shield')}<span>Stratum Core reads the Meraki dashboard over HTTPS. It is the same whether a site has only a firewall or the whole stack: nothing is installed. The last step shows what it would set in the dashboard, and sets it only when you confirm.</span></p>`) +
      actions(`<button type="submit" class="primary"${state.busy?' disabled':''}>${state.resign ? 'Check and save' : 'Check key and list networks'+icon('right')}</button>`,false);
  }

  // ------------------------------------------------------------- step 2
  function choices(n,value) {
    const fresh = label(n), whole = n.organization.slice(0,80).trim();
    return [`<option value="">Do not add</option>`,
      known(fresh) ? '' : `<option value="${NEW}"${value===NEW?' selected':''}>New site: ${e(fresh)}</option>`,
      flat(whole)===flat(fresh) || known(whole) ? '' : `<option value="${WHOLE}"${value===WHOLE?' selected':''}>New site: ${e(whole)}</option>`,
      ...sites().map(s=>`<option value="${e(s)}"${s===value?' selected':''}>${e(s)}</option>`)].join('');
  }
  function row(n,grouped) {
    const i = state.found.networks.indexOf(n), value = state.choice.get(n.address) || '';
    const name = `<b>${e(n.name)}</b>${grouped || flat(n.name)===flat(n.organization) ? '' : '<small>'+e(n.organization)+'</small>'}`;
    const fact = (glyph,count,title,cls='') => count ? `<span role="img" title="${title}" aria-label="${formatCount(count)} ${title}"${cls}>${icon(glyph)}${formatCount(count)}</span>` : '';
    const parts = fact('shield',n.appliances,'MX firewalls')+fact('switch',n.switches,'Switches')+fact('wifi',n.access_points,'Access points')+
      fact('user',n.clients,'Clients in the last day')+fact('warning',n.offline,'Offline devices',' class="warn"');
    const counted = [n.appliances,n.switches,n.access_points].some(v=>v!=null);
    const facts = `<span class="uh-facts">${parts || `<small>${counted ? 'No devices yet' : 'Not counted'}</small>`}</span>`;
    if (n.mapped) return `<li class="mapped"><div>${name}</div>${facts}<div class="uh-to">${icon('check')}<span>${n.mapped.whole ?
      `Read with its whole organization as <b>${e(n.mapped.name)}</b>` : `Already read as <b>${e(n.mapped.name)}</b> at ${e(n.mapped.site)}`}</span></div></li>`;
    return `<li class="${value?'on':''}"><div>${name}</div>${facts}
      <div class="uh-to">${icon('right')}<select data-mk-network="${i}" aria-label="Stratum site for ${e(n.name)}, ${e(n.organization)}">${choices(n,value)}</select></div></li>`;
  }
  // A customer with several networks: one choice can send all of them to one site.
  function groupHead(g) {
    const open = g.networks.filter(n=>!n.mapped);
    const targets = new Set(open.map(n=>state.choice.get(n.address) ? flat(target(n)) : ''));
    const same = open.length && targets.size===1 ? [...targets][0] : null;
    const whole = g.name.slice(0,80).trim();
    const options = [`<option value="::each::"${same===null || same==='' ? ' selected' : ''}>${same==='' ? 'All to one site…' : 'Matched one by one'}</option>`,
      known(whole) ? '' : `<option value="${WHOLE}"${same!==null && same===flat(whole)?' selected':''}>All to new site: ${e(whole)}</option>`,
      ...sites().map(s=>`<option value="${e(s)}"${same!==null && same===flat(s)?' selected':''}>All to ${e(s)}</option>`)];
    return `<li class="mk-org"><div><b>${e(g.name)}</b><small>${plural(g.networks.length,'network')}</small></div>
      ${open.length>1 ? `<div class="uh-to"><select data-mk-org="${e(g.id)}" aria-label="One Stratum site for all networks of ${e(g.name)}">${options.join('')}</select></div>` : ''}</li>`;
  }
  function matchStep() {
    const a = state.found.account, all = state.found.networks, want = flat(state.filter);
    const shown = all.filter(n=>!want || flat(n.name+' '+n.organization).includes(want));
    const sizes = new Map(groups(all).map(g=>[g.id,g.networks.length]));
    const rows = groups(shown).map(g=>sizes.get(g.id)>1 ?
      groupHead(want ? {...g,networks:all.filter(n=>n.organization_id===g.id)} : g)+g.networks.map(n=>row(n,true)).join('') : g.networks.map(n=>row(n,false)).join('')).join('');
    const picks = chosen(), n = picks.length, open = all.filter(x=>!x.mapped).length;
    const places = new Set(picks.map(x=>flat(target(x)))).size;
    const empty = state.found.empty || 0;
    return `<h3>Which site does each Meraki network belong to?</h3>
      <div class="uh-found">${icon('check')}<span>The key works. It reaches <b>${plural(all.length,'network')}</b> in <b>${plural(a.organizations ?? sizes.size,'organization')}</b>.${empty ? ` ${plural(empty,'network')} without devices ${empty===1?'is':'are'} left out.` : ''}</span>
        ${state.use ? '<button type="button" class="link" data-mk="other">Use another key</button>' : ''}</div>
      ${(state.found.notes||[]).map(t=>`<p class="uh-note">${icon('warning')}<span>${e(t)}</span></p>`).join('')}
      <div class="uh-tools">
        ${all.length>6 ? `<input type="search" id="mk-filter" placeholder="Find a customer or network" aria-label="Find a customer or network" value="${e(state.filter)}">` : '<span></span>'}
        <button type="button" data-mk="all"${open?'':' disabled'}>Match all by name</button>
        <button type="button" data-mk="none"${n?'':' disabled'}>Clear</button>
      </div>
      <div class="uh-cols" aria-hidden="true"><span>Meraki network</span><span>What it holds</span><span>Stratum site</span></div>
      <ul class="uh-sites">${rows || `<li class="empty">${all.length ? 'No Meraki network matches.' : 'This key reaches no network with Meraki devices.'}</li>`}</ul>
      <p class="uh-hint">${icon('shield')}<span><b>Match all by name</b> uses the site with the same name, or creates it. Networks can share a site, for example when switches and Wi-Fi of one office are separate networks.
        Networks left on <b>Do not add</b> are never read. You can add them later.</span></p>
      ${alert()}` +
      actions(`<button type="submit" class="primary"${n && !state.busy?'':' disabled'}>${state.busy ? 'Starting…' : n ? 'Add '+plural(n,'network')+' to '+plural(places,'site') : 'Choose a network to add'}</button>`);
  }

  // ------------------------------------------------------------- step 3
  function facts(d) {
    const v = d?.latest || {}, m = v.meraki;
    if (!m) return null;
    const clients = m.wired_clients==null && m.wireless_clients==null ? null : (m.wired_clients||0)+(m.wireless_clients||0);
    return [['switch','Switches',m.switches],['shield',m.appliances===1?'Firewall':'Firewalls',m.appliances],['wifi','Access points',Array.isArray(m.aps) ? m.aps.length : null],
      ['user','Clients',clients],['topology','VLANs',Array.isArray(m.vlans) ? m.vlans.length : null]]
      // Only what the site has: a firewall on its own is not a stack without switches.
      .filter(([,name,n])=>n!==0 || name==='Clients');
  }
  function readStep() {
    const waited = (Date.now()-state.started)/1000;
    let ready = 0, failed = 0;
    const rows = state.added.map(a=>{
      const d = devices.find(x=>x.id===a.id), v = d?.latest || {}, f = facts(d);
      let status, cls;
      if (v.status==='error') { status = v.reason || 'The first read failed.'; cls = 'error'; ready++; failed++ }
      else if (f) { status = v.status==='partial' ? 'Read, with some details still missing: '+(v.reason||'') : 'Read. Stratum keeps it up to date from here.'; cls = 'ok'; ready++ }
      else { status = waited>150 ? 'Still waiting. The poll worker may be busy; this network will fill in on its own.' : 'Waiting for the first read…'; cls = 'wait' }
      return `<li class="${cls}"><div class="uh-read-head">${cls==='wait' ? '<span class="uh-spin"></span>' : icon(cls==='ok'?'check':'warning')}
          <span><b>${e(a.label)}</b><small>${e(a.site)} · ${e(a.name)}</small></span>
          ${cls==='wait' ? '' : `<button type="button" data-mk-open="${e(a.id)}">Open</button>`}</div>
        ${f && cls!=='error' ? `<div class="uh-counts">${f.map(([glyph,name,n])=>`<span>${icon(glyph)}<b>${n==null?'—':formatCount(n)}</b>${name}</span>`).join('')}</div>` : ''}
        <p>${e(status)}</p></li>`;
    }).join('');
    const all = ready===state.added.length;
    if (all || waited>300+state.added.length*5) stop();
    return `<h3>${!all ? 'Reading your Meraki networks for the first time' : failed ? plural(failed,'network')+' could not be read yet' : 'Your Meraki networks are in Stratum'}</h3>
      ${state.added.length>1 ? `<div class="uh-progress" role="status">${plural(ready-failed,'network')} of ${formatCount(state.added.length)} read</div>` : ''}
      <ul class="uh-read mk-read">${rows}</ul>
      <p class="uh-hint">${icon('shield')}<span>${all ?
        'Firewalls and switches are on <b>Devices</b>, Wi-Fi under <b>Wireless</b>, clients under <b>Clients</b>, and security events under <b>Security</b>. The last step adds syslog and SNMP.' :
        'You can close this window. The networks keep filling in on their own.'}</span></p>
      <div class="actions"><button type="button" data-mk="more">Add more networks</button>
        <button type="button" class="${all?'':'primary'}" data-mk="finish">${all ? 'Finish later' : 'Close'}</button>
        ${all ? `<button type="button" class="primary" data-mk="report">Next: syslog and SNMP${icon('right')}</button>` : ''}</div>`;
  }

  // ------------------------------------------------------------- step 4
  // Everything that is ready is looked at first, one network after the other, and set up
  // together with one click. What needs something from a person keeps a button of its own.
  const isDone = s => s?.out?.status==='done' || (s?.polled && s.last);
  const settable = s => s?.ready && s.out?.status==='review' && s.out.plan.snmp?.way!=='ask';
  const tell = error => error.name==='TimeoutError' ? 'The Meraki dashboard did not answer in time.' : error.message;
  const ask = (id,sent) => api('meraki/networks/'+id+'/reporting',sent,AbortSignal.timeout(90000)).catch(error=>({status:'error',reason:tell(error)}));
  async function look() {
    const mine = state;
    for (const a of mine.added) {
      let s;
      try { s = await api('meraki/networks/'+a.id+'/reporting') } catch(error) { s = {why:error.message} }
      if (state!==mine) return;
      mine.sites[a.id] = s;
      if (s?.ready && !(s.polled && s.last)) {
        s.busy = 'Checking what Meraki has now…';
        if (mine.step===3) draw();
        s.out = await ask(a.id,{});
        s.busy = '';
        if (state!==mine) return;
      }
      if (mine.step===3) draw();
    }
  }
  function keepFull() {
    const key = body().querySelector('[name=full]'), kept = body().querySelector('[name=keep]');
    if (key) { state.full = key.value.trim(); state.keepKey = kept.checked }
  }
  async function setAll() {
    keepFull();
    if (state.setting) return;
    if (state.needsKey && !state.full) return fail('Enter the key of a full administrator.');
    const mine = state, list = mine.added.filter(a=>settable(mine.sites[a.id]));
    mine.setting = true; mine.error = '';
    draw();
    const pause = text => { mine.setting = false; mine.error = text; draw() };
    if (mine.needsKey && mine.keepKey) {
      const wrong = await saveKey(list[0].id,mine.full);
      if (state!==mine) return;
      if (wrong) return pause(wrong);
      mine.full = ''; mine.needsKey = false;
    }
    for (const a of list) {
      const s = mine.sites[a.id];
      s.busy = 'Setting it up and reading it back…';
      draw();
      const out = await ask(a.id,{approve:s.out.plan.digest,rules:mine.rules,...(mine.full ? {password:mine.full} : {})});
      if (state!==mine) return;
      s.busy = '';
      if (out?.needs_key) { mine.needsKey = true; mine.full = ''; return pause('') }
      s.out = out || {status:'error',reason:'Stratum did not answer.'};
      s.set = s.out.status==='done';
      draw();
    }
    mine.setting = false; mine.full = ''; mine.needsKey = false;
    draw();
    await sync();
  }
  // The key of a full administrator takes the place of one that may only read.
  async function saveKey(id,key) {
    try {
      const out = await api('meraki/networks/'+id+'/key',{password:key},AbortSignal.timeout(75000));
      return out?.status==='online' ? '' : out?.reason || 'The key could not be saved.';
    } catch(error) { return tell(error) }
  }
  // What the review of one network comes to, in a few words.
  function sums({syslog,rules,snmp},done) {
    const line = (ok,text) => `<li>${icon(ok ? 'check' : done ? 'warning' : 'right')}<span>${text}</span></li>`;
    const out = [line(done || syslog.done,done || syslog.done ? 'Syslog goes to '+e(syslog.server) : 'Send syslog to '+e(syslog.server))];
    if (rules) out.push(rules.way==='done' ? line(true,'Every outbound rule logs its connections') :
      rules.way==='add' ? line(false,done ? 'Logging of the outbound rules was left as it is' : !state.rules ? 'Leave logging of the outbound rules as it is' : 'Turn on logging for '+plural(rules.count,'outbound rule')) :
      line(false,'Logging of the outbound rules: '+e(rules.why)));
    if (snmp) out.push(snmp.way==='done' || (done && snmp.way!=='no') ? line(true,'SNMP is read by the Stratum Relay') :
      line(false,{add:'Turn on SNMPv3 for Stratum, encrypted',use:'Read the firewall with the SNMP login it has',ask:'SNMP is on, and Stratum needs its password'}[snmp.way] || e(snmp.why)));
    return `<ul class="mk-plan">${out.join('')}</ul>`;
  }
  function reportStep() {
    const all = state.added.map(a=>state.sites[a.id]);
    const rows = state.added.map(a=>{
      const s = state.sites[a.id], done = isDone(s), bad = s?.out?.status==='error', wait = !s || s.busy;
      const act = wait || done || state.setting || settable(s) ? '' :
        s.ready ? `<button type="button" data-mk-report="${e(a.id)}">${bad ? 'Check again' : s.out?.status==='by_hand' ? 'Show the steps' : 'Set up'}</button>` :
        s.needs==='relay' ? `<button type="button" data-mk-relay="${e(a.site)}">Add a Stratum Relay</button>` :
        s.needs==='network' ? `<button type="button" data-mk-site="${e(a.site)}">Edit site</button>` : '';
      const text = !s ? '' : s.busy ? `<p>${e(s.busy)}</p>` : bad ? `<p>${e(s.out.reason)}</p>` : s.out?.plan ? sums(s.out.plan,s.out.status==='done') :
        `<p>${e(done ? 'Syslog arrives and SNMP is read.' : s.why)}</p>`;
      return `<li class="${wait ? 'wait' : bad ? 'error' : done ? 'ok' : ''}"><div class="uh-read-head">${wait ? '<span class="uh-spin"></span>' : icon(done ? 'check' : bad ? 'warning' : s.ready ? 'shield' : 'pin')}
          <span><b>${e(a.label)}</b><small>${e(a.site)}</small></span>${act}</div>${text}</li>`;
    }).join('');
    const ready = all.filter(settable), checking = !state.setting && all.some(s=>!s || s.busy);
    const quiet = ready.some(s=>s.out.plan.rules?.way==='add'), writes = ready.some(s=>s.out.plan.writes);
    const set = all.some(s=>s?.set), off = state.setting ? ' disabled' : '';
    return `<h3>${set && !ready.length && !all.some(s=>s?.out?.status==='error') ? 'Syslog and SNMP are set up' : 'Syslog and SNMP'}</h3>
      <div class="mk-why"><div><b>Syslog</b><span>Every connection, sign-ins and VPN clients of the firewall, and events of the switches.</span></div>
        <div><b>SNMP</b><span>Traffic on each interface of the firewall, read from inside the site.</span></div></div>
      <ul class="uh-read mk-read">${rows}</ul>
      ${state.needsKey && ready.length ? `<div class="mk-full"><label>The saved API key may only read. Enter the key of a full administrator
          <input type="password" name="full" value="${e(state.full)}" maxlength="512" autocomplete="off" spellcheck="false"${off}></label>
        <label class="check"><input type="checkbox" name="keep"${state.keepKey ? ' checked' : ''}${off}><span>Keep this key, encrypted, instead of the read-only one. Without this it is used once.</span></label></div>` : ''}
      ${quiet ? `<label class="check"><input type="checkbox" data-mk-rules${state.rules ? ' checked' : ''}${off}><span>Turn on logging for the outbound firewall rules, so Stratum sees which connections the firewall allowed and which it blocked. Nothing else about the rules changes. A busy site sends more syslog.</span></label>` : ''}
      ${alert()}
      <p class="uh-hint">${icon(set ? 'lock' : 'shield')}<span>${set ? 'Stratum read it back from Meraki. The first lines and values can take a few minutes. Stratum keeps the API key and the SNMP password encrypted, and can change both for you: open the firewall and choose <b>Access</b>.' :
        'Other syslog servers and SNMP users stay. You can do this later too: open the firewall and choose <b>Set up syslog and SNMP</b>.'}</span></p>
      <div class="actions"><button type="button" class="${ready.length ? '' : 'primary'}" data-mk="finish"${off}>${ready.length ? 'Finish later' : 'Finish'}</button>
        ${ready.length ? `<button type="button" class="primary" data-mk="set"${checking ? ' disabled' : off}>${state.setting ? 'Setting up…' : checking ? 'Checking…' : (writes ? 'Set up ' : 'Start reading ')+plural(ready.length,'network')}</button>` : ''}</div>`;
  }

  // One network: check what it has, show what will be set, set it, or give the steps.
  async function reporting(id) {
    const {panel,action} = opUI, at = 'meraki/networks/'+id+'/reporting';
    const name = devices.find(d=>d.id===id)?.latest?.meraki?.network || 'Meraki';
    const guide = $('guide');
    const show = (html,submit) => {
      const form = panel('Syslog and SNMP · '+name,`<div class="mk-report">${html}</div>`,submit);
      const cancel = form.querySelector('[data-cancel]');
      if (cancel) cancel.onclick = over;
      return form;
    };
    const over = () => { guide.close(); if (state?.step===3) look() };
    const NAMES = {applianceEventLog:'Appliance event log',applianceIpfilter:'Appliance flows',securityEvents:'Security events',switchEventLog:'Switch event log'};
    const roles = s => s.roles.map(r=>NAMES[r] || r.replace(/([a-z])([A-Z])/g,'$1 $2').replace(/_/g,' ')).join(', ');
    const part = (n,title,done,html) => `<section class="${done?'done':''}"><h3><span>${done ? icon('check') : n}</span>${title}</h3>${html}</section>`;
    const logs = (rules,n,set) => !rules ? '' : part(n,'Connections',rules.way==='done',rules.way==='done' ? '<p>Every outbound rule logs its connections to syslog.</p>' :
      rules.way!=='add' ? `<p>${e(rules.why)}</p>` : set ? '<p>Logging of the outbound rules was left as it is.</p>' :
      `<label class="check"><input type="checkbox" name="rules" checked><span>Turn on <b>Syslog</b> for ${plural(rules.count,'outbound rule')} without it, so Stratum sees which connections the firewall allowed and which it blocked. Nothing else about the rules changes. A busy site sends more syslog.</span></label>`);
    function plan({syslog,rules,snmp}) {
      const ways = {done:'<p>Stratum reads this firewall over SNMP.</p>',
        add:`<p>SNMP is off. Stratum turns on <b>SNMPv3</b> with a user named <b>stratum</b>, encrypted, with a password it makes and keeps. This covers the whole Meraki network, and only addresses inside the site can use it.</p>`,
        use:snmp?.user==='v2c' ? '<p>SNMP v2c is on. Stratum uses its community as it is and changes nothing. SNMPv3 is safer: a community is sent as plain text.</p>' :
          `<p>SNMPv3 is on. Stratum uses the user <b>${e(snmp?.user)}</b> as it is and changes nothing.</p>`,
        ask:`<p>SNMP is on, but Meraki does not show its password to this API key. Enter it, and Stratum uses it as it is.</p>
          <label>${snmp?.user==='v2c' ? 'Community' : 'Passphrase of '+e(snmp?.user)}<input type="password" name="passphrase" maxlength="128" required autocomplete="off" spellcheck="false"></label>`,
        no:`<p>${e(snmp?.why)}</p>`};
      return part(1,'Syslog',syslog.done,`<p>${syslog.done ? 'Meraki sends its syslog to' : 'Stratum adds a syslog server:'} <b>${e(syslog.server)}</b>${syslog.done ? '.' : ', the Stratum Relay at this site. It gets: '+e(roles(syslog))+'.'}</p>
          ${syslog.keeps.length ? `<p>Stays as it is: ${e(syslog.keeps.join(', '))}</p>` : ''}`) + logs(rules,2) +
        (snmp ? part(rules ? 3 : 2,'SNMP',snmp.way==='done',ways[snmp.way]) : '');
    }
    // The same two steps, done by the administrator in the Meraki dashboard.
    function steps({syslog,rules,snmp}) {
      const [host,port] = syslog.server.split(':');
      return `<p>In the Meraki dashboard, choose this network and open <b>Network-wide › Configure › General</b>. Go to <b>Reporting</b>.</p>` +
        part(1,'Syslog',syslog.done,syslog.done ? '<p>This is set.</p>' : `<p>Choose <b>Add a syslog server</b> and fill in:</p>
          <dl><div><dt>Server IP</dt><dd><code>${e(host)}</code></dd></div><div><dt>Port</dt><dd><code>${e(port)}</code></dd></div><div><dt>Roles</dt><dd>${e(roles(syslog))}</dd></div></dl>`) +
        (!snmp ? '' : part(2,'SNMP',['done','use'].includes(snmp.way),['done','use','ask'].includes(snmp.way) ? '<p>This is set.</p>' : snmp.way==='no' ? `<p>${e(snmp.why)}</p>` : `<p>Under <b>SNMP access</b> choose <b>V3 (username/password)</b> and add a user:</p>
          <dl><div><dt>Username</dt><dd><code>stratum</code></dd></div><div><dt>Passphrase</dt><dd>One of your own, at least 8 characters</dd></div><div><dt>Privacy mode</dt><dd>AES-128</dd></div></dl>`)) +
        (rules?.way!=='add' ? '' : part(snmp ? 3 : 2,'Connections',false,'<p>Open <b>Security &amp; SD-WAN › Configure › Firewall</b> and turn on <b>Syslog</b> for the outbound rules you want.</p>')) +
        '<p>Choose <b>Save changes</b> there, then check here.</p>';
    }
    const buttons = (label,back='Close') => `<footer><button type="button" data-cancel>${back}</button>${action(label,true)}</footer>`;
    async function step(sent={},seen=null) {
      if (!guide.open || !seen) show('<p role="status"><span class="uh-spin"></span> Checking what this Meraki network has now…</p>');
      let out;
      try { out = await api(at,sent,AbortSignal.timeout(90000)) }
      catch(error) { out = {status:'error',reason:error.name==='TimeoutError' ? 'The Meraki dashboard did not answer in time. Check again.' : error.message} }
      if (!out || !guide.open) return;
      const p = out.plan;
      if (out.status==='review') {
        const ask = p.snmp?.way==='ask', reads = ['use','ask'].includes(p.snmp?.way);
        return show(plan(p)+buttons(p.writes ? 'Set it up' : reads ? 'Start reading SNMP' : 'Done','Cancel'),
          v=>step({approve:p.digest,rules:!!v.rules,...(ask ? {passphrase:v.passphrase} : {})},p));
      }
      if (out.status==='by_hand') return show(`<p>${e(out.reason)}</p>`+steps(p)+buttons('Check'),()=>step());
      if (out.status==='done') {
        const set = sent.approve, reads = p.snmp && p.snmp.way!=='no';
        await sync();
        return show(`<div class="uh-found">${icon('check')}<span>${set ? 'Done. Stratum read it back from Meraki.' : 'This Meraki network is set up.'}</span></div>
          ${part(1,'Syslog',true,`<p>Meraki sends its syslog to <b>${e(p.syslog.server)}</b>. The first lines can take a few minutes.</p>`)}
          ${logs(p.rules,2,true)}
          ${!p.snmp ? '' : part(p.rules ? 3 : 2,'SNMP',reads,reads ? '<p>The Stratum Relay reads the firewall over SNMP. Its interfaces appear after the first answer, in a few minutes.</p>' : `<p>${e(p.snmp.why)}</p>`)}
          <footer>${action('Done',true)}</footer>`,over);
      }
      if (out.needs_key) return show(`<p>${e(out.reason)}</p>
        <label>API key of a full administrator<input type="password" name="key" maxlength="512" required autocomplete="off" spellcheck="false"></label>
        <label class="check"><input type="checkbox" name="keep" checked><span>Keep this key, encrypted, instead of the read-only one. Without this it is used once.</span></label>
        ${seen ? `<details><summary>Or set it yourself in the Meraki dashboard</summary>${steps(seen)}<button type="button" data-check>Check</button></details>` : ''}`+buttons('Continue'),
        async v=>{
          if (!v.keep) return step({...sent,password:v.key.trim()},seen);
          const wrong = await saveKey(id,v.key.trim());
          if (wrong) throw new Error(wrong);
          return step(sent,seen);
        }).querySelector('[data-check]')?.addEventListener('click',()=>step());
      return show(`<p class="error" role="alert">${e(out.reason)}</p>`+buttons('Check again'),()=>step());
    }
    let now;
    show('<p role="status">One moment…</p>');
    try { now = await api(at) } catch(error) { now = {why:error.message} }
    if (!now || !guide.open) return;
    if (now.ready) return step();
    const next = now.needs==='relay' ? 'Add a Stratum Relay' : now.needs==='network' ? 'Edit site' : '';
    show(`<p>${e(now.why)}</p>`+(next ? buttons(next) : `<footer>${action('Close',true)}</footer>`),()=>{ over(); if (next) goTo(now.needs,now.site) });
  }
  // The logins Stratum has for a network. It makes new ones itself; no answer holds one.
  async function manage(id) {
    const {panel,action} = opUI, at = 'meraki/networks/'+id+'/access', guide = $('guide');
    const name = devices.find(d=>d.id===id)?.latest?.meraki?.network || 'Meraki';
    const show = html => panel('Access Stratum manages · '+name,`<div class="mk-report">${html}</div><footer>${action('Done',true)}</footer>`,()=>{ guide.close(); sync() });
    const when = x => x.since ? ` Last changed ${e(date(x.since))} by ${e(x.by)}.` : '';
    async function load(said='',wrong='') {
      let now;
      try { now = await api(at) } catch(error) { now = {why:error.message} }
      if (!now || !guide.open) return;
      const {key,snmp} = now, off = now.why ? ' disabled' : '';
      const form = show(`${wrong ? `<p class="error">${e(wrong)}</p>` : said ? `<div class="uh-found" role="status">${icon('check')}<span>${e(said)}</span></div>` : ''}
        <p>${now.why ? e(now.why) : 'Stratum keeps these encrypted and shows them to nobody. It can replace them itself, so that no person knows them.'}</p>
        ${!key ? '' : `<section><h3>Dashboard API key</h3>
          <p>${key.stratum ? 'Made by Stratum' : 'Pasted by an administrator'}, ending in <code>${e(key.ends)}</code>. ${plural(key.networks,'network')} use${key.networks===1?'s':''} it.${when(key)}</p>
          ${key.note ? `<p>${e(key.note)}</p>` : ''}
          ${key.moving ? `<p role="status"><b>The new key is made.</b> ${key.late ? 'Meraki does not accept it everywhere yet. Stratum tries again every minute, for a day, and uses the old key meanwhile.' : 'Meraki can take five minutes until it works everywhere. Stratum changes over by itself and uses the old key until then.'}</p>` :
            (key.stratum ? '' : `<label class="check"><input type="checkbox" name="revoke"${off}><span>Also revoke the pasted key at Meraki. Anything else that uses it stops working.</span></label>`)+
            `<p class="mk-act"><button type="button" data-renew="key"${off}>${key.stratum ? 'Change it now' : 'Replace it with one only Stratum knows'}</button><button type="button" class="link" data-paste>Enter another key</button></p>`}</section>`}
        ${!snmp ? '' : `<section><h3>SNMP login</h3><p>SNMPv3 user <code>${e(snmp.user)}</code>.${when(snmp)}</p>
          <p>After a change, SNMP can pause for a few minutes until the firewall has the new password.</p>
          <p class="mk-act"><button type="button" data-renew="snmp"${off}>Change it now</button></p></section>`}`);
      form.querySelector('[data-paste]')?.addEventListener('click',()=>{ guide.close(); wizard.resign(devices.find(d=>d.id===id)) });
      form.querySelectorAll('[data-renew]').forEach(b=>b.addEventListener('click',async()=>{
        const what = b.dataset.renew, revoke = !!form.querySelector('[name=revoke]')?.checked;
        form.querySelectorAll('button').forEach(x=>{ x.disabled = true });
        b.textContent = 'Changing…';
        try {
          const out = await api(at,{what,revoke},AbortSignal.timeout(170000));
          if (out?.status==='error') return load('',out.reason);
          return load(out?.status==='moving' ? '' : what==='key' ? 'Done. The new key is in use.' : 'Done. Meraki has the new password, and the Stratum Relay uses it from its next read.');
        } catch(error) { return load('',tell(error)) }
      }));
    }
    show('<p role="status">One moment…</p>');
    return load();
  }
  function goTo(needs,name) {
    const site = locations.find(s=>s.name===name);
    if (dialog().open) dialog().close();
    if (site) needs==='relay' ? manageConnectors(site) : editSite(site);
  }

  function draw(focus) {
    const box = dialog();
    // The lists keep their place when a choice redraws them.
    const scroll = body().querySelector('.uh-sites,.uh-read')?.scrollTop || 0;
    body().innerHTML = head() + (state.resign ? keyStep() : [keyStep,matchStep,readStep,reportStep][state.step]());
    box.classList.add('wide');
    const list = body().querySelector('.uh-sites,.uh-read');
    if (list && !focus) list.scrollTop = scroll;
    if (focus) {
      (body().querySelector(state.step===0 || state.resign ? '#mk-secret' : '.primary:not([disabled]),select'))?.focus({preventScroll:true});
      box.scrollTop = 0;
    }
  }
  function keep() {
    // What was typed survives a redraw.
    const secret = body().querySelector('[name=secret]'), host = body().querySelector('[name=host]');
    if (secret) state.secret = secret.value.trim();
    if (host) state.host = host.value;
  }
  function fail(text) { state.busy = false; state.error = text; draw(); body().querySelector('.alert')?.scrollIntoView({block:'nearest'}) }

  function matchAll() {
    for (const n of state.found.networks) if (!n.mapped) state.choice.set(n.address,guess(n) || NEW);
  }
  // The key as typed, or the network whose saved key is used again.
  const access = () => state.use ? {host:state.use.host,saved:state.use.id} : {host:state.host,password:state.secret};
  async function check() {
    keep();
    if (!state.secret && !state.use) return fail('Paste the Dashboard API key.');
    state.busy = true; state.error = '';
    draw();
    const mine = state;
    try {
      const result = await api(state.resign ? 'meraki/networks/'+state.resign.id+'/key' : 'meraki/networks/discover',
        access(),AbortSignal.timeout(75000));
      if (!result || state!==mine) return;
      if (result.status!=='online') return fail(result.reason || 'The Meraki dashboard could not be read.');
      state.busy = false;
      if (state.resign) { state.saved = result; state.secret = ''; draw(true); return sync() }
      state.found = result;
      state.choice = new Map();
      nameSites();
      const open = result.networks.filter(n=>!n.mapped);
      for (const n of open) { const match = guess(n); if (match) state.choice.set(n.address,match) }
      // One customer, opened from a site's page: that is the pair.
      if (!state.choice.size && groups(open).length===1 && new Set(open.map(label)).size===1)
        for (const n of open) state.choice.set(n.address,known(state.site) || NEW);
      state.step = 1;
      draw(true);
    } catch(error) {
      if (state===mine) fail(error.name==='TimeoutError' ? 'The Meraki dashboard did not answer in time. Try again.' : error.message);
    }
  }

  async function save() {
    const picks = chosen();
    if (!picks.length || state.busy) return;
    if (picks.length>MOST) return fail('Import up to '+MOST+' networks at a time, then add the rest.');
    state.busy = true; state.error = '';
    draw();
    const mine = state;
    try {
      const result = await api('meraki/networks',{...access(),
        networks:picks.map(n=>({address:n.address,site:target(n),label:String(n.name).slice(0,120)}))},AbortSignal.timeout(60000));
      if (!result || state!==mine) return;
      const names = new Map(picks.map(n=>[n.address,n.name]));
      state.busy = false;
      state.added = result.added.map(a=>({...a,label:names.get(a.address) || a.name}));
      state.step = 2;
      state.started = Date.now();
      state.secret = '';
      await sync();
      if (state!==mine) return;
      stop();
      timer = setInterval(async ()=>{ if (!dialog().open) return stop(); await sync(); if (state?.step===2) draw() },4000);
      draw(true);
    } catch(error) {
      if (state===mine) fail(error.name==='TimeoutError' ? 'Stratum did not answer in time. Check Devices before you try again.' : error.message);
    }
  }

  function click(event) {
    const t = event.target.closest('button');
    if (!t || !state) return;
    if (t.dataset.mkOpen) { const id = t.dataset.mkOpen; dialog().close(); navigate('devices'); return inspect(id) }
    const act = t.dataset.mk;
    if (t.dataset.mkReport) return reporting(t.dataset.mkReport);
    if (t.dataset.mkRelay) return goTo('relay',t.dataset.mkRelay);
    if (t.dataset.mkSite) return goTo('network',t.dataset.mkSite);
    if (t.dataset.mk==='report') { stop(); state.step = 3; draw(true); return look() }
    if (t.dataset.mkKey) { state.use = state.keys[Number(t.dataset.mkKey)]; return check() }
    if (act==='other') { state = {...fresh(),keys:state.keys,site:state.site}; return draw(true) }
    if (act==='close') return dialog().close();
    if (act==='reveal') { const f = $('mk-secret'); f.type = f.type==='password' ? 'text' : 'password'; return }
    if (act==='back') { state.error = ''; state.step = 0; state.use = null; return draw(true) }
    if (act==='all') { matchAll(); state.error = ''; return draw() }
    if (act==='none') { state.choice.clear(); return draw() }
    if (act==='more') { stop(); return start() }
    if (act==='set') return setAll();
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
      return state.resign || state.step===0 ? check() : state.step===1 ? save() : undefined;
    });
    box.addEventListener('change',event=>{
      const t = event.target, i = t.dataset?.mkNetwork, org = t.dataset?.mkOrg;
      if (t.dataset?.mkRules!==undefined) { keepFull(); state.rules = t.checked; draw(); return body().querySelector('[data-mk-rules]').focus({preventScroll:true}) }
      if (t.name==='host') { keep(); state.error = ''; return draw() }
      if (i===undefined && org===undefined) return;
      const set = (n,value) => value ? state.choice.set(n.address,value) : state.choice.delete(n.address);
      if (org!==undefined) {
        for (const n of state.found.networks) if (n.organization_id===org && !n.mapped)
          set(n,t.value==='::each::' ? guess(n) || NEW : t.value===WHOLE && flat(label(n))===flat(n.organization) ? NEW : t.value);
      } else set(state.found.networks[Number(i)],t.value);
      state.error = '';
      draw();
      [...body().querySelectorAll('select')].find(s=>org!==undefined ? s.dataset.mkOrg===org : s.dataset.mkNetwork===i)?.focus({preventScroll:true});
    });
    box.addEventListener('input',event=>{
      if (event.target.id!=='mk-filter') return;
      state.filter = event.target.value;
      draw();
      const f = $('mk-filter'); f.focus(); f.setSelectionRange(f.value.length,f.value.length);
    });
    box.addEventListener('cancel',event=>{ if (state?.busy) event.preventDefault() });
    box.addEventListener('close',()=>{ if (box.open) return; stop(); state = null; body().replaceChildren() });
  }

  document.addEventListener('click',event=>{
    const logs = event.target.closest?.('[data-mk-reporting]');
    if (logs) { if ($('detail').open) $('detail').close(); return reporting(logs.dataset.mkReporting) }
    const own = event.target.closest?.('[data-mk-access]');
    if (own) { if ($('detail').open) $('detail').close(); return manage(own.dataset.mkAccess) }
    const b = event.target.closest?.('[data-mk-resign]');
    if (b) wizard.resign(devices.find(d=>d.id===b.dataset.mkResign));
  });
  // With one saved key the setup starts at the list of networks.
  async function start(site='') {
    const mine = state = {...fresh(),site};
    draw();
    if (!dialog().open) dialog().showModal();
    const held = await api('meraki/keys').catch(()=>null);
    if (state!==mine) return;
    state.keys = held?.keys || [];
    if (state.keys.length===1) { state.use = state.keys[0]; return check() }
    draw(true);
  }
  const wizard = {
    reporting,
    // From Add device. ``site`` is the site the administrator was looking at.
    open(site='') {
      if (!admin) return;
      mount();
      return start(site);
    },
    // A new API key for a network that is already read.
    resign(d) {
      if (!admin || !d?.merakiNetwork) return;
      mount();
      state = {...fresh(),host:d.merakiNetwork.host,resign:{id:d.id,label:d.latest?.meraki?.organization || d.name}};
      draw(true);
      dialog().showModal();
      $('mk-secret').focus();
    },
    // What a matched network's address means, for lists that show an address.
    describe(d) {
      if (d.platform!=='meraki') return null;
      const parts = String(d.address).split('/');
      return parts.length===3 ? {host:parts[0],organization:parts[1],network:parts[2],raw:d.address} : null;
    }
  };
  return wizard;
})();
