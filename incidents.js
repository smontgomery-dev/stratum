'use strict';

// Overview › Incidents (incidents.py): alarms that belong together, as one incident per
// site. The list shows what waits for somebody. An incident shows its events in order, why
// each of them is in it, the devices and clients, and the notes of whoever dealt with it.
// It never names a cause. For administrators, see docs/incidents.md.
const incidentsView = (() => {
  const esc = escapeText;
  const periods = [[24,'24 hours'],[168,'7 days'],[720,'30 days'],[2160,'90 days'],[8760,'1 year']];
  const tones = {high:'error',medium:'partial',low:'stale'}, levels = {high:'Serious',medium:'Medium',low:'Low'};
  const states = {open:['error','Open'],acknowledged:['partial','Acknowledged'],resolved:['online','Resolved']};
  const pages = {internet:'Internet',monitoring:'Monitoring',timeline:'Timeline',connectors:'Stratum Sensors',synthetics:'Synthetic monitoring',intrusion:'Intrusion detection','lan-threats':'DHCP and ARP',quarantine:'Quarantine',suspicious:'Suspicious clients',firewall:'Firewall logs'};
  const did = {acknowledged:'Acknowledged',resolved:'Resolved',reopened:'Reopened',note:'Note',separated:'Took an event out'};
  const state = {status:'unresolved',hours:168,open:'',shown:new Set()};
  const badge = v => `<span class="badge ${tones[v]}">${levels[v]}</span>`;
  const status = v => `<span class="badge ${states[v][0]}">${states[v][1]}</span>`;
  const plural = (n,word) => `${formatCount(n)} ${word}${n===1 ? '' : 's'}`;
  const clock = at => new Date(at*1000).toLocaleTimeString([],{hour:'numeric',minute:'2-digit'});
  const day = at => new Date(at*1000).toLocaleDateString([],{weekday:'long',month:'long',day:'numeric'});
  const span = s => s < 60 ? 'under a minute' : s < 5400 ? `${Math.round(s/60)} min` : s < 172800 ? `${Math.round(s/3600)} h` : `${Math.round(s/86400)} days`;
  const lasted = i => i.ended===null ? `Still going on, for ${span(now()-i.started)}` : i.status!=='resolved' ? `Quiet since ${date(i.ended)}` : i.ended-i.started < 60 ? '' : `Lasted ${span(i.ended-i.started)}`;

  // ------------------------------------------------------------------ the list

  // Everything in it except what its title already says.
  function also(i) {
    const lead = i.title.split(': ')[0];
    const rest = i.titles.map(t => ({...t,count:t.count-(t.title===lead ? 1 : 0)})).filter(t => t.count > 0);
    return rest.length ? 'With '+rest.map(t => esc(t.title)+(t.count > 1 ? ` (${formatCount(t.count)})` : '')).join(', ') : 'Nothing else was found with it';
  }
  function card(i,every) {
    const facts = [every ? esc(i.site) : '',esc(date(i.started)),lasted(i),i.devices ? plural(i.devices,'device') : '',i.clients ? plural(i.clients,'client') : ''].filter(Boolean);
    return `<li class="inc-${i.severity} ${i.status==='resolved' ? 'inc-done' : ''}"><button type="button" data-incident="${esc(i.id)}"><span class="inc-badges">${badge(i.severity)}${status(i.status)}</span>
      <b>${esc(i.title)}</b><span>${also(i)}</span><small>${facts.join(' · ')}</small></button></li>`;
  }
  async function list(root,current) {
    const site = $('site').value;
    const q = new URLSearchParams({hours:state.hours,...(state.status && {status:state.status}),...(site && {site})});
    const data = await api('incidents?'+q);
    if (!data || !current() || state.open) return;
    const key = JSON.stringify([data.incidents,data.more,state.status,state.hours,data.checked===null,Math.floor(now()/60)]);
    if (root.incidentKey===key) return;
    root.incidentKey = key;
    const views = [['unresolved','Not resolved'],['resolved','Resolved'],['','All']];
    const none = data.checked===null ? empty('history','Nothing has been read yet','Stratum starts within a minute, with what happened in the last 24 hours.')
      : state.status==='unresolved' ? empty('shield','No incident is waiting','Outages, detections and other alarms that belong together appear here as one incident.')
      : empty('history','No incidents in this period','Choose a longer period.');
    root.innerHTML = `<div class="incidents"><p>Alarms that belong together, as one incident with its events in order. An outage closes by itself 30 minutes after everything recovered. Anything about security waits for somebody.</p>
      <div class="inc-filter"><div class="segmented" role="group" aria-label="Show">${views.map(([k,name]) => `<button type="button" data-view="${k}" aria-pressed="${state.status===k}">${name}</button>`).join('')}</div>
        ${state.status==='unresolved' ? '' : `<select data-hours aria-label="Period">${opUI.options(periods.map(([k,v]) => [String(k),v]),String(state.hours))}</select>`}
        <button type="button" class="link" data-alerts>Send one alert per incident</button></div>
      ${data.incidents.length ? `<ol class="inc-list">${data.incidents.map(i => card(i,!site)).join('')}</ol>` : `<section class="panel">${none}</section>`}
      ${data.more ? '<p class="wclient-meta">There are more. Choose a site or a shorter period.</p>' : ''}</div>`;
    const again = () => { root.incidentKey = null; showOperation() };
    root.querySelectorAll('[data-view]').forEach(b => { b.onclick = () => { state.status = b.dataset.view; again() } });
    root.querySelectorAll('[data-incident]').forEach(b => { b.onclick = () => open(b.dataset.incident) });
    root.querySelector('[data-hours]')?.addEventListener('change',e => { state.hours = Number(e.target.value); again() });
    root.querySelector('[data-alerts]').onclick = () => navigate('alerts');
  }

  // ------------------------------------------------------------------ one incident

  function where(e) {
    if (e.device_name) {
      const name = `${esc(e.device_name)}${e.port ? ` <span class="mono">${esc(e.port)}</span>` : ''}`;
      return e.device && devices.some(d => d.id===e.device) ? `<button type="button" class="link" data-device="${esc(e.device)}" data-port="${esc(e.port)}">${name}</button>` : `<span>${name}</span>`;
    }
    if (!e.ip && !e.mac) return '';
    return `<button type="button" class="link" data-client="${esc(JSON.stringify({ip:e.ip || '',mac:e.mac || '',name:e.client_name || ''}))}">${esc(e.client_name || e.ip || e.mac)}${e.client_name && e.ip ? ` <span class="mono">${esc(e.ip)}</span>` : ''}</button>`;
  }
  const source = e => pages[e.page] || titles[e.page] ? `<button type="button" class="link" data-go="${esc(e.page)}">${esc(pages[e.page] || titles[e.page])}</button>` : '';
  function step(e,only) {
    const over = e.step==='over', many = e.items.length;
    const facts = many ? '' : [where(e),over ? '' : source(e)].filter(Boolean).join(' · ');
    const tone = over ? 'good' : e.severity==='high' ? 'bad' : e.severity==='medium' ? 'warn' : '';
    const part = !over && !only && e.why.how!=='first' && e.why.how!=='separate';
    const rows = !many ? '' : `<details data-keep="${esc(e.id+e.step)}" ${state.shown.has(e.id+e.step) ? 'open' : ''}><summary>Show all ${formatCount(many)}</summary><ul class="tl-items">${e.items.map(x =>
      `<li><span>${clock(x.when)}</span><span>${where(x)}${x.text && !over ? ` · ${esc(x.text)}` : ''}${over ? '' : `<small class="inc-why">${esc(x.why.text)}</small>`}</span></li>`).join('')}</ul></details>`;
    return `<li class="${tone}"><time datetime="${new Date(e.when*1000).toISOString()}" title="${esc(date(e.when))}">${clock(e.when)}</time><div><b>${over ? `Over: ${esc(e.title)}` : esc(e.title)}${many ? ` <small>${formatCount(many)} times</small>` : ''}</b>
      ${facts ? `<small class="tl-facts">${facts}</small>` : ''}${over ? (many ? '' : `<p>After ${span(e.when-e.at)}</p>`) : `${e.text && !many ? `<p>${esc(e.text)}</p>` : ''}${e.live && !many ? '<p><span class="badge error">Still going on</span></p>' : ''}
      ${only || many ? '' : `<p class="inc-why ${e.why.how==='time' ? 'inc-weak' : ''}">${esc(e.why.text)}${part ? ` <button type="button" class="link" data-separate="${esc(e.id)}">Not related</button>` : ''}</p>`}`}${rows}</div></li>`;
  }
  function events(i) {
    const days = [], only = i.events===1;
    for (const e of i.entries) {
      const name = day(e.when);
      if (days.at(-1)?.name!==name) days.push({name,rows:[]});
      days.at(-1).rows.push(step(e,only));
    }
    return days.map(d => `<h3 class="tl-day">${esc(d.name)}</h3><ol class="tl-list">${d.rows.join('')}</ol>`).join('');
  }
  function before(b) {
    if (!b) return '';
    const more = b.count-b.changes.length;
    return `<section class="panel inc-side"><h2>Changed in the hour before</h2><ul>${b.changes.map(x => `<li><b>${esc(x.title)}</b><small>${esc([date(x.at),x.device_name,x.port,x.actor && 'by '+x.actor].filter(Boolean).join(' · '))}</small></li>`).join('')}</ul>
      <small>${more > 0 ? `And ${formatCount(more)} more. ` : ''}That does not prove that a change was the cause.</small></section>`;
  }
  const who = (title,rows) => rows.length ? `<section class="panel inc-side"><h2>${title}</h2><ul>${rows.slice(0,30).map(r => `<li>${r}</li>`).join('')}</ul>${rows.length > 30 ? `<small>And ${formatCount(rows.length-30)} more</small>` : ''}</section>` : '';

  async function detail(root,current) {
    const uid = state.open;
    let i;
    try { i = await api('incidents/'+encodeURIComponent(uid)) }
    catch (error) { if (current() && state.open===uid) { state.open = ''; root.incidentKey = null; opUI.panel('Incident',`<p>${esc(error.message)}</p>`); await list(root,current) } return }
    if (!i || !current() || state.open!==uid) return;
    const key = uid+JSON.stringify([i,Math.floor(now()/60)]);
    // The page refreshes itself: leave it alone when nothing is new or somebody writes a note.
    if (root.incidentKey===key || root.querySelector('.inc-note textarea')?.value) return;
    root.incidentKey = key;
    const loose = i.ties.time, done = i.status==='resolved';
    const facts = [esc(i.site),`Began ${esc(date(i.started))}`,lasted(i),plural(i.events,'event'),i.decided ? `${states[i.status][1]} by ${esc(i.decided_by || 'Stratum')}` : ''].filter(Boolean).join(' · ');
    root.innerHTML = `<div class="incidents"><button type="button" class="link inc-back" data-back>All incidents</button>
      <div class="inc-head"><div><span class="inc-badges">${badge(i.severity)}${status(i.status)}</span><h2>${esc(i.title)}</h2><small>${facts}</small></div>
        <div class="inc-actions">${i.status==='open' ? '<button type="button" data-status="acknowledged">Acknowledge</button>' : ''}${done ? '<button type="button" data-status="open">Reopen</button>' : '<button type="button" class="primary" data-status="resolved">Resolve</button>'}</div></div>
      ${i.scans.length ? `<div class="notice">Stratum scanned ${i.scans.some(s => s.kind==='public') ? 'this site’s public address' : 'the networks of this site'} meanwhile, from ${esc(date(i.scans[0].started))}. A scan can set off detections and blocked connections.</div>` : ''}
      <div class="inc-columns"><section class="panel tl-panel"><h2>What happened</h2>
        ${loose ? `<p class="inc-note-line">${loose===1 ? 'One event is' : formatCount(loose)+' events are'} here only because of the time. Choose <b>Not related</b> to give it an incident of its own, with what is linked to it.</p>` : ''}
        ${events(i)}${i.cut ? '<p class="wclient-meta">Only the first 500 events are shown.</p>' : ''}
        <p class="view-note">${icon('shield')}<span>The order shows what came first, not what caused what.</span></p></section>
      <div class="inc-aside"><section class="panel inc-side inc-note"><h2>Notes</h2><form><textarea name="text" rows="3" maxlength="4000" aria-label="Note" placeholder="What you found or did"></textarea><button type="submit">Add note</button><div role="alert"></div></form>
          <ul>${i.log.toReversed().map(l => `<li><b>${esc(l.actor || 'Stratum')}</b> <small>${esc(did[l.action] || l.action)} · ${esc(date(l.at))}</small>${l.body ? `<p>${esc(l.body)}</p>` : ''}</li>`).join('')}</ul></section>
        ${who('Devices',i.devices.map(d => `${where({device:d.id,device_name:d.name,port:''})}<small>${plural(d.events,'event')}${d.live ? ', still going on' : ''}</small>`))}
        ${who('Clients',i.clients.map(c => `${where({ip:c.ip,mac:c.mac,client_name:c.name})}<small>${plural(c.events,'event')}</small>`))}
        ${before(i.before)}
        ${who('Around the same time',i.nearby.map(n => `<button type="button" class="link" data-incident="${esc(n.id)}">${esc(n.title)}</button><small>${esc(date(n.started))}, ${states[n.status][1].toLowerCase()}</small>`))}</div></div></div>`;
    const on = (selector,act) => root.querySelectorAll(selector).forEach(b => { b.onclick = () => act(b) });
    const again = () => { root.incidentKey = null; const box = root.querySelector('.inc-note textarea'); if (box) box.value = ''; count(true); showOperation() };
    on('[data-back]',() => { state.open = ''; root.incidentKey = null; showOperation() });
    on('[data-incident]',b => open(b.dataset.incident));
    on('[data-device]',b => inspect(b.dataset.device,b.dataset.port || undefined));
    on('[data-client]',b => clientDetail.openFor({site:i.site,...JSON.parse(b.dataset.client)}));
    on('[data-go]',b => navigate(b.dataset.go));
    on('[data-status]',b => b.dataset.status==='resolved' ? resolve(i,again) : send(b,'status',{status:b.dataset.status}));
    on('[data-separate]',b => send(b,'separate',{event:b.dataset.separate}));
    root.querySelectorAll('[data-keep]').forEach(d => { d.ontoggle = () => state.shown[d.open ? 'add' : 'delete'](d.dataset.keep) });
    const form = root.querySelector('.inc-note form'), problem = form.querySelector('[role=alert]');
    async function send(button,what,body) {
      button.disabled = true;
      try { await api(`incidents/${encodeURIComponent(uid)}/${what}`,body); again() }
      catch (error) { problem.textContent = error.message; button.disabled = false; problem.scrollIntoView({block:'nearest'}) }
    }
    form.onsubmit = e => { e.preventDefault(); if (form.elements.text.value.trim()) send(e.submitter,'notes',{text:form.elements.text.value}) };
  }
  function resolve(i,again) {
    opUI.panel('Resolve incident',`<p>${i.ended===null ? 'Something in it still goes on. ' : ''}The same problem later than 10 minutes from now becomes a new incident.</p>
      <label>What was it? <textarea name="note" rows="3" maxlength="4000" placeholder="Optional"></textarea></label><footer>${opUI.action('Resolve',true)}</footer>`,
      async data => { await api(`incidents/${encodeURIComponent(i.id)}/status`,{status:'resolved',note:data.note}); $('guide').close(); again() });
  }

  function open(uid) {
    state.open = uid;
    const root = $('operations-view');
    root.incidentKey = null;
    if (page!=='incidents') return navigate('incidents');
    showOperation();
    window.scrollTo(0,0);
  }
  async function show(root,current) {
    if (preview()) { root.innerHTML = demoOnly('Incidents','This needs a Stratum server that watches a site.'); return }
    // Another organization or site: its own list.
    const place = tenant+'|'+$('site').value;
    if (state.place!==place) { if (state.place) state.open = ''; state.place = place; root.incidentKey = null }
    if (!root.querySelector('.incidents')) root.incidentKey = null;
    count();
    await (state.open ? detail(root,current) : list(root,current));
  }

  // Beside the menu entry: how many nobody has looked at. Asked once a minute.
  let asked = {place:'',at:0};
  async function count(fresh) {
    const el = $('incident-count');
    if (!el || !admin || preview()) { if (el) el.hidden = true; return }
    const place = tenant+'|'+$('site').value;
    if (!fresh && asked.place===place && Date.now()-asked.at < 60000) return;
    asked = {place,at:Date.now()};
    const site = $('site').value;
    const data = await api('incidents/summary'+(site ? '?site='+encodeURIComponent(site) : '')).catch(() => null);
    if (asked.place!==place) return;
    el.hidden = !data?.open;
    el.textContent = data?.open ? formatCount(data.open) : '';
    el.title = data?.open ? `${plural(data.open,'incident')} nobody has acknowledged` : '';
  }
  return {show,open,count};
})();
operationsPages.incidents = incidentsView.show;
