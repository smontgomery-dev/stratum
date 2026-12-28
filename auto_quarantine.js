'use strict';

// Clients recommended for quarantine (auto_quarantine.py): the list on Overview › Monitoring
// and on the Alerts page, why each one is on it, and what Stratum may do by itself (Security ›
// Quarantine). The quarantine itself goes through the dialog of quarantine.js.
const adviceView = (() => {
  const {esc, panel, action, options} = opUI;
  const HOURS = [['1','1 hour'],['4','4 hours'],['8','8 hours'],['24','1 day'],['72','3 days'],['168','1 week']];
  const GLYPH = {dhcp:'topology',arp:'sync',address:'warning',intrusion:'warning'};
  const state = {key:'',at:0,data:null,error:'',dismissed:false};
  let timer = 0;
  const allowed = () => admin && !preview();
  const slots = () => [...document.querySelectorAll('[data-advice]')];
  const spot = p => p ? [p.device_name,p.port ? shortPort(p.port) : null].filter(Boolean).join(' · ') : '';
  const who = x => x.name || x.ip || x.mac;
  const plural = (n,one,many = one+'s') => `${formatCount(n)} ${n===1 ? one : many}`;

  // ------------------------------------------------------------ the list

  // mode 'always' also says so when there is nothing to do, 'open' leaves out who is held.
  const slot = (mode = '') => allowed() ? `<div data-advice="${mode}"></div>` : '';
  function mount() {
    if (!allowed() || !slots().length) return;
    const key = tenant+'|'+$('site').value;
    if (key!==state.key) Object.assign(state,{key,at:0,data:null,error:''});
    draw();
    if (Date.now()-state.at>refreshEvery-1000) load();
  }
  async function load() {
    clearTimeout(timer);
    const key = state.key;
    state.at = Date.now();
    try {
      const data = await api('quarantine/advice?site='+encodeURIComponent($('site').value));
      if (key!==state.key) return;
      Object.assign(state,{data,error:''});
    } catch (error) { if (key!==state.key) return; state.error = error.message }
    draw();
    if (state.data?.items.some(x=>x.state==='acting' || quarantineView.moving(x.quarantine)) && slots().length) timer = setTimeout(load,3000);
  }

  function item(x) {
    const held = x.state==='held', site = $('site').value ? '' : x.site;
    const badge = held ? '' : x.state==='acting' ? '<span class="badge pending">Being quarantined</span>'
      : `<span class="badge ${x.severity==='high' ? 'error' : 'partial'}">${x.severity==='high' ? 'High' : 'Medium'}</span>`;
    return `<li class="advice ${held ? 'held' : x.severity}">
      <div class="advice-main"><b>${icon(GLYPH[x.kind])}<span>${esc(x.title)}</span>${badge}</b>
        <p><button type="button" class="link" data-advice-client="${esc(x.id)}">${esc(who(x))}</button> ${esc(x.summary)}</p>
        <small>${[x.ip!==who(x) ? x.ip : null,spot(x.place),site,`last seen ${ago(x.last_seen)} ago`].filter(Boolean).map(esc).join(' · ')}</small>
        ${x.state==='open' && x.automatic && x.problem ? `<small>Left to you: ${esc(x.problem)}</small>` : ''}
        ${held && x.quarantine ? `${x.auto ? '<small>Stratum quarantined it by itself.</small>' : ''}${quarantineView.banner([x.quarantine])}` : ''}</div>
      <div class="advice-actions"><button type="button" data-advice-why="${esc(x.id)}">Why?</button>
        ${x.state==='open' ? `<button type="button" class="primary" data-advice-hold="${esc(x.id)}">Quarantine…</button>` : ''}</div></li>`;
  }
  function draw() {
    for (const root of slots()) {
      const data = state.data, always = root.dataset.advice==='always', here = root.dataset.advice==='open';
      if (!data) { root.innerHTML = state.error ? `<section class="panel"><p class="view-note" role="alert">Could not read the quarantine recommendations. ${esc(state.error)}</p></section>` : ''; continue }
      const items = data.items.filter(x=>x.state!=='dismissed' && !(here && x.state==='held')), gone = data.items.filter(x=>x.state==='dismissed');
      if (!items.length && !(always || here && gone.length)) { root.innerHTML = ''; continue }
      root.innerHTML = `<section class="panel advice-panel ${data.waiting ? 'waiting' : ''}" aria-label="Recommended for quarantine">
        <div class="panel-title"><h2>${icon('lock')}Recommended for quarantine</h2>${data.waiting ? `<span class="count">${formatCount(data.waiting)}</span>` : ''}${here ? '' : '<button type="button" class="link" data-advice-page>Open quarantine</button>'}</div>
        ${items.length ? `<ul class="advice-list">${items.map(item).join('')}</ul>` : `<p class="advice-none">${icon('check')}<span>No client needs to be quarantined. Rogue DHCP servers, ARP spoofing and clients that talk to a known bad address appear here.</span></p>`}
        ${gone.length ? `<p class="advice-gone"><button type="button" class="link" data-advice-gone aria-expanded="${state.dismissed}">${state.dismissed ? 'Hide' : 'Show'} ${plural(gone.length,'dismissed threat')}</button></p>
          ${state.dismissed ? `<ul class="advice-list">${gone.map(x=>`<li class="advice gone"><div class="advice-main"><p><b>${esc(who(x))}</b> ${esc(x.title)}</p><small>Dismissed by ${esc(x.decided_by)}, ${ago(x.decided)} ago${x.note ? `: “${esc(x.note)}”` : ''}</small></div>
            <div class="advice-actions"><button type="button" data-advice-why="${esc(x.id)}">Why?</button><button type="button" data-advice-watch="${esc(x.id)}">Recommend again</button></div></li>`).join('')}</ul>` : ''}` : ''}</section>`;
      wire(root);
    }
  }
  function wire(root) {
    const on = (query,run) => root.querySelectorAll(query).forEach(b=>b.onclick=event=>{ event.stopPropagation(); run(b) });
    const find = id => state.data.items.find(x=>x.id===id);
    on('[data-advice-page]',()=>navigate('quarantine'));
    on('[data-advice-client]',b=>{ const x = find(b.dataset.adviceClient); clientDetail.openFor({site:x.site,mac:x.mac,ip:x.ip,name:x.name}) });
    on('[data-advice-why]',b=>explain(b.dataset.adviceWhy));
    on('[data-advice-hold]',b=>hold(find(b.dataset.adviceHold)));
    on('[data-advice-gone]',()=>{ state.dismissed = !state.dismissed; draw() });
    on('[data-advice-watch]',async b=>{ b.disabled = true; try { await api(`quarantine/advice/${b.dataset.adviceWatch}/watch`,{}) } catch (error) { alert(error.message) } load() });
    quarantineView.wire(root,state.data.items.map(x=>x.quarantine).filter(Boolean),load);
  }
  const hold = x => { if ($('guide').open) $('guide').close(); quarantineView.open({site:x.site,mac:x.mac,name:x.name || x.ip},load) };

  // ------------------------------------------------------------ why

  const facts = rows => `<dl class="advice-facts">${rows.map(([k,v])=>`<dt>${esc(k)}</dt><dd>${esc(v)}</dd>`).join('')}</dl>`;
  function lists(x) {
    const rows = [];
    for (const l of x.listed) for (const h of l.lists) rows.push([`<span class="mono">${esc(l.value)}</span>`,esc(h.name),esc([h.category,h.label].filter(Boolean).join(' · '))]);
    return rows.length ? `<h3>On these lists</h3>${table(['Address','List','Listed as'],rows)}` : '';
  }
  async function explain(id) {
    let x;
    const f = panel('Why quarantine?','<p role="status">Collecting the evidence…</p>',()=>{});
    try { x = await api('quarantine/advice/'+encodeURIComponent(id)) }
    catch (error) { if (f.isConnected) f.innerHTML = `<p role="alert">${esc(error.message)}</p>`; return }
    if (!$('guide').open || !f.isConnected) return;
    $('guide-title').textContent = `${x.title}: ${who(x)}`;
    const place = x.place, where = place ? [['Connected to',spot(place)],...(place.vlan!=null ? [['VLAN',place.vlan]] : [])] : [['Connected to','Stratum has not seen it on a managed device']];
    f.innerHTML = `<div class="advice-why"><p class="advice-lead">${esc(x.summary)}</p>
      ${facts([...(x.name ? [['Client',x.name]] : []),['MAC address',x.mac],...(x.ip ? [['IP address',x.ip]] : []),...where,['Site',x.site],...(x.kind==='address' ? [] : [['First seen',date(x.first_seen)]]),['Last seen',date(x.last_seen)]])}
      <h3>What Stratum saw</h3>${facts(x.reasons)}
      ${lists(x)}
      ${x.traffic.length ? `<h3>Connections in the last 24 hours</h3>${table(['When','To','Port','Times','Result'],x.traffic.map(r=>[esc(date(r.at)),`<span class="mono">${esc(r.to)}</span>`,esc(r.port),formatCount(r.hits),r.blocked ? 'Blocked' : r.port==='DNS' ? 'Answered' : 'Allowed']))}` : ''}
      ${x.messages.length ? `<h3>Switch messages in the last 24 hours</h3><ol class="advice-log">${x.messages.map(m=>`<li><small>${esc(date(m.at))} · ${esc([m.device,m.port].filter(Boolean).join(' '))}</small><code>${esc(m.text)}</code></li>`).join('')}</ol>` : ''}
      <h3>Why it matters</h3><p>${esc(x.danger)}</p>
      <h3>When it is harmless</h3><p>${esc(x.harmless)}</p>
      <h3>What a quarantine would do</h3><p>${esc(x.refused || {vlan:'Move its switch port to the quarantine VLAN. ',shut:'Shut its switch port. ',block:'Block it on the controller. ',firewall:'Block its traffic at the firewall. '}[x.method] || '')}${x.refused ? '' : 'You see the exact change before anything is sent.'}</p>
      ${x.impact && !x.refused ? `<p>If the port is shut: ${esc(x.impact)}</p>` : ''}
      ${x.others.length>1 ? `<p>${esc(plural(x.others.length,'device'))} on that port: ${x.others.map(o=>esc(o.name || o.ip || o.mac)).join(', ')}</p>` : ''}
      <h3>Without a person</h3><p>${esc(x.alone || 'Nothing is left for Stratum to do here.')}</p>
      ${x.state==='open' ? `<label>Not a threat? Say why, for the audit log <input name="note" maxlength="300" autocomplete="off" placeholder="Optional"></label>` : ''}
      <p class="q-error" role="alert" hidden></p>
      <footer class="advice-foot"><button type="button" data-why-client>Client profile</button>${x.state==='open' ? `<button type="button" data-why-dismiss>Not a threat</button><button type="button" class="primary" data-why-hold>Quarantine…</button>` : ''}</footer></div>`;
    const on = (query,run) => { const b = f.querySelector(query); if (b) b.onclick = () => run(b) };
    on('[data-why-client]',()=>{ $('guide').close(); clientDetail.openFor({site:x.site,mac:x.mac,ip:x.ip,name:x.name}) });
    on('[data-why-hold]',()=>hold(x));
    on('[data-why-dismiss]',async b=>{
      b.disabled = true;
      try { await api(`quarantine/advice/${x.id}/dismiss`,{note:f.elements.note.value.trim()}); $('guide').close(); load() }
      catch (error) { b.disabled = false; const p = f.querySelector('.q-error'); p.textContent = error.message; p.hidden = false }
    });
  }

  // ------------------------------------------------------------ acting without a person

  const KINDS = {dhcp:['Rogue DHCP server','A switch blocked its answers (DHCP snooping) on the port it is on.'],arp:['ARP spoofing','A switch blocked its forged packets (ARP inspection) on the port it is on.'],
    address:['Talks to a botnet server','It keeps calling a server on a botnet list, and few other clients do.']};
  function settings(data) {
    return `<section class="panel"><div class="panel-title"><h2>Acting without a person</h2></div>
      <p class="wclient-meta">Off unless you turn it on for a site. Stratum then quarantines the clearest cases by itself, always for a limited time, and tells you. It leaves everything else to you, and never touches uplinks, managed devices, servers of the network, Stratum Sensors or its own address.${data.approval ? ' Your organization requires a second administrator for every change, so Stratum only recommends.' : ''}</p>
      ${table(['Site','By itself','How','Set by',''],data.sites.map((s,i)=>[esc(s.site),s.kinds.length ? s.kinds.map(k=>esc(KINDS[k][0])).join('<br>') : '<span class="muted">Off</span>',
        s.kinds.length ? `${s.method==='vlan' ? 'Move to '+(s.vlan ? 'VLAN '+esc(s.vlan) : 'the quarantine VLAN') : 'Shut the port'}<small class="port-sub">For ${plural(s.hours,'hour')}, up to ${formatCount(s.limit)} a day</small>` : '—',esc(s.actor || '—'),
        `<button type="button" data-advice-auto="${i}">Change</button>`]))}</section>`;
  }
  function wireSettings(root,data,after) {
    root.querySelectorAll('[data-advice-auto]').forEach(b=>b.onclick=()=>{
      const s = data.sites[Number(b.dataset.adviceAuto)];
      const f = panel(`Acting without a person at ${s.site}`,`<fieldset class="advice-kinds"><legend>Quarantine by itself</legend>${Object.entries(KINDS).map(([k,[title,text]])=>`<label class="inline"><input type="checkbox" name="kinds" value="${k}" ${s.kinds.includes(k) ? 'checked' : ''}><span><b>${title}</b><small>${esc(text)}</small></span></label>`).join('')}</fieldset>
        <label>How <select name="method">${options([['vlan',s.vlan ? `Move the port to VLAN ${s.vlan}` : 'Move the port to the quarantine VLAN (not set yet)'],['shut','Shut the port']],s.method)}</select></label>
        <p>A Wi-Fi client is blocked on its controller, if that is turned on.</p>
        <label>Release after <select name="hours">${options(HOURS,String(s.hours))}</select></label>
        <label>At most, in 24 hours <input name="limit" type="number" min="1" max="20" required value="${esc(s.limit)}"></label>
        <label>Never quarantine <textarea name="never" rows="3" placeholder="IP or MAC addresses, one on each line">${esc(s.never.join('\n'))}</textarea></label>
        <p>Add the address of your Stratum server, and anything that must stay online. It only acts on threats that begin after you save.</p><footer>${action('Save',true)}</footer>`,async v=>{
        await api('quarantine/auto',{site:s.site,kinds:new FormData(f).getAll('kinds'),method:v.method,hours:Number(v.hours),limit:Number(v.limit),never:v.never.split(/[\s,;]+/).filter(Boolean)});
        $('guide').close(); after();
      });
    });
  }

  return {slot,mount,settings,wireSettings,refresh:load};
})();
