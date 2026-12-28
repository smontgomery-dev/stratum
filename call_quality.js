'use strict';

// Network › Call quality: which voice and video calls were bad, and whether the Wi-Fi, a
// switch or the internet caused it (call_quality.py). A connector measures them in a copy
// of the firewall's traffic. A site that measures nothing is shown as such, never as good.
const callsView = (() => {
  const {esc} = opUI;
  const VERDICTS = {poor:['error','Poor','--red'],fair:['partial','Fair','--yellow'],good:['online','Good','--green'],unknown:['muted','Not judged','--muted']};
  const PERIODS = [[24,'24 hours'],[168,'7 days'],[720,'30 days']];
  const SHOW = [['','All'],['bad','Poor and fair'],['good','Good']];
  const WAYS = {out:'From the client',in:'To the client'};
  const APPS = {teams:'Microsoft Teams',zoom:'Zoom',meet:'Google Meet',webex:'Webex'};
  const SITES = {reading:'online',listening:'online',off:'muted',waiting:'pending',starting:'pending',update:'pending'};
  const LABELS = {reading:'Measuring',listening:'Ready',off:'Off',waiting:'Nothing arrives yet',starting:'Starting',update:'Updating',
    sensor:'No Stratum Sensor',windows:'Needs Linux',card:'One step left',old:'One step left',command:'One step left',readable:'Web traffic only',offline:'Offline'};
  // Where to look next, by whose part it is.
  const NEXT = {wifi:['wl-health','Open Wi-Fi health'],internet:['internet','Open Internet'],switch:['cables','Open Cables and optics']};
  const state = {open:null,hours:24,show:'',part:'',client:''};
  let held = {key:'',at:0}, setup = false;

  const when = at => new Date(at*1000).toLocaleString([],{month:'short',day:'numeric',hour:'numeric',minute:'2-digit'});
  const clock = at => new Date(at*1000).toLocaleTimeString([],{hour:'numeric',minute:'2-digit'});
  const ms = n => n==null ? '—' : `${n < 10 ? Number(n.toFixed(1)) : Math.round(n)} ms`;
  const long = n => n < 1000 ? ms(n) : `${(n/1000).toFixed(1)} s`;
  const lasted = s => s < 90 ? '1 min' : s < 5400 ? Math.round(s/60)+' min' : `${Math.floor(s/3600)} h ${Math.round(s%3600/60)} min`;
  const badge = name => `<span class="badge ${VERDICTS[name][0]}">${VERDICTS[name][1]}</span>`;
  const calls = n => `${formatCount(n)} ${n===1 ? 'call' : 'calls'}`;
  const query = values => new URLSearchParams(Object.entries(values).filter(([,v]) => v));
  const kind = c => c.video ? c.audio ? 'Voice and video' : 'Video' : 'Voice';
  const other = c => c.service || c.far_name || c.far;
  function again(fresh) {
    if (fresh) held.at = 0;
    $('operations-view').key = null;
    showOperation();
  }

  // ------------------------------------------------------------ over time
  function steps(d) {
    const known = new Map(d.timeline.map(x => [x.at,x]));
    return Array.from({length:Math.ceil((d.until-d.since)/d.width)},(_,i) => known.get(d.since+i*d.width) || {at:d.since+i*d.width,poor:0,fair:0,good:0,unknown:0});
  }
  const count = x => Object.keys(VERDICTS).reduce((n,k) => n+x[k],0);
  function columns(d) {
    const list = steps(d), top = Math.max(1,...list.map(count));
    const words = x => Object.entries(VERDICTS).filter(([k]) => x[k]).map(([k,v]) => `${v[1]}: ${formatCount(x[k])}`).join(', ') || 'No calls';
    const used = Object.keys(VERDICTS).filter(k => d.totals[k]);
    return `<div class="call-chart" role="group" aria-label="Calls over time"><span class="net-top">${calls(top)}</span>
      <div class="call-columns">${list.map((x,i) => `<button type="button" class="call-column" data-step="${i}" tabindex="${count(x) ? 0 : -1}" aria-label="${esc(`${when(x.at)}: ${words(x)}`)}"><span style="height:${100*count(x)/top}%">
        ${Object.keys(VERDICTS).filter(k => x[k]).map(k => `<i class="${k}" style="flex:${x[k]}"></i>`).join('')}</span></button>`).join('')}</div>
      <div class="net-axis"><span>${esc(when(d.since))}</span><span>${esc(when(d.since+(d.until-d.since)/2))}</span><span>Now</span></div>
      <div class="net-tip" role="status" hidden></div>
      <div class="wan-key">${used.map(k => `<span style="--key:var(${VERDICTS[k][2]})">${VERDICTS[k][1]}</span>`).join('')}</div></div>`;
  }
  function follow(box,d) {
    if (!box) return;
    const tip = box.querySelector('.net-tip'), list = steps(d);
    const hide = () => { tip.hidden = true };
    box.querySelectorAll('.call-column').forEach(b => {
      b.onpointerenter = b.onfocus = () => {
        const x = list[b.dataset.step], left = b.offsetLeft+b.offsetWidth/2;
        tip.hidden = false;
        tip.innerHTML = `<b>${esc(when(x.at))} to ${esc(d.width < 86400 ? clock(x.at+d.width) : when(x.at+d.width))}</b>${Object.entries(VERDICTS).filter(([k]) => x[k]).map(([k,v]) => `<span>${v[1]} <b>${formatCount(x[k])}</b></span>`).join('') || '<span>No calls</span>'}`;
        tip.style.left = Math.max(0,Math.min(box.offsetWidth-tip.offsetWidth,left > box.offsetWidth/2 ? left-tip.offsetWidth-14 : left+14))+'px';
      };
      b.onblur = hide;
    });
    box.onpointerleave = hide;
  }

  // ------------------------------------------------------------ the sites
  function site(s) {
    const tools = [];
    if (!preview()) {
      if (s.enabled && ['waiting','readable','listening'].includes(s.state)) tools.push(`<button type="button" class="${s.state==='waiting' ? 'primary' : ''}" data-span="${esc(s.site)}">Copy the firewall's port</button>`);
      if (s.enabled) tools.push(`<button type="button" data-clear="${esc(s.site)}">Delete stored calls</button>`);
      tools.push(`<button type="button" class="${s.enabled ? '' : 'primary'}" data-turn="${esc(s.site)}" data-to="${s.enabled ? '' : 'on'}">${s.enabled ? 'Turn off' : 'Turn on'}</button>`);
    }
    return `<article class="panel call-site"><div class="syn-top"><div><b>${esc(s.site)}</b><small>${esc(s.text)}${s.connector && s.state==='reading' ? ` ${esc(s.connector)} hears ${formatCount(s.streams)} ${s.streams===1 ? 'stream' : 'streams'} now.` : ''}</small></div>
      <span class="badge ${SITES[s.state] || 'partial'}">${LABELS[s.state] || 'Not measuring'}</span><div class="syn-actions">${tools.join('')}</div></div>
      ${s.command ? `<div class="cap-command"><code>${esc(s.command)}</code><button type="button" data-copy>Copy</button></div>` : ''}</article>`;
  }
  const how = d => `<details class="call-how"><summary>How this works, and what it cannot see</summary>
    <p>The site's Stratum Sensor reads a copy of the firewall's traffic. Every voice and video packet carries a number and a time, so missing and late ones show. It reads these headers only: nobody can listen to a call here.</p>
    <p>A packet from a client that is missing at the firewall was lost inside the site. A packet to a client that is missing there was lost before it reached the site. Wi-Fi health, cable errors, the internet line and other calls at that time then name the part.</p>
    <p>Not measured: calls between two phones that never pass the firewall, calls that had to fall back to TCP, and the delay. Calls are kept for ${formatCount(d.days)} days.</p></details>`;
  function intro(d) {
    return `<div class="call-intro"><p>See which voice and video calls were bad, and whether the Wi-Fi, a switch or the internet caused it. This works for Microsoft Teams, Zoom, Google Meet, Webex and phones.</p>
      <p>It is off until you turn it on, because it stores who was on a call and when. Tell the people at the site first.</p></div>${d.sites.map(site).join('') || '<p>Stratum Intake is not on here. Add it for this site under Administration › Plugins.</p>'}${how(d)}`;
  }

  // ------------------------------------------------------------ the list
  const filters = d => [state.part && ['part',d.parts.find(p => p.part===state.part)?.title || 'Cause'],
    state.client && ['client',d.clients.find(c => c.client===state.client)?.name || state.client]].filter(Boolean)
    .map(([k,text]) => `<button type="button" data-drop="${k}" aria-label="Remove filter ${esc(text)}">${esc(text)} ${icon('close')}</button>`).join('');
  function row(c) {
    const place = c.over==='wifi' ? `Wi-Fi${c.at ? ' · '+c.at : ''}` : c.at;
    return `<tr><td>${esc(when(c.started))}<small>${c.live ? 'Still going' : lasted(c.ended-c.started)}</small></td>
      <td><button type="button" class="link hist-open" data-open="${esc(c.id)}">${esc(c.name || c.client)}</button><small>${esc([c.name && c.client,place].filter(Boolean).join(' · '))}</small></td>
      <td>${esc(other(c))}<small>${kind(c)}</small></td><td>${badge(c.verdict)}</td>
      <td>${c.cause ? `${esc(c.cause.title)}<small>${esc(c.what)}</small>` : ''}</td></tr>`;
  }
  function list(d) {
    const t = d.totals, all = Object.values(t).reduce((a,b) => a+b,0);
    const some = d.sites.some(s => s.enabled);
    if (!some && !all && !state.client) return intro(d);
    const waiting = d.sites.filter(s => s.enabled && !['reading','listening'].includes(s.state));
    const share = n => all ? `${Math.round(100*n/all)}% of all` : '';
    const most = Math.max(1,...d.parts.map(p => p.poor+p.fair));
    const told = d.sites.some(s => s.enabled && !s.alerts);
    return `${waiting.map(site).join('')}
      <section class="panel hist call-panel"><div class="hist-head"><div class="hist-title"><h2>${calls(all)}</h2></div>
        <div class="segmented" role="group" aria-label="Period">${PERIODS.filter(([h]) => h===24 || h <= d.days*24).map(([h,text]) => `<button type="button" data-hours="${h}" aria-pressed="${h===state.hours}">${text}</button>`).join('')}</div></div>
        ${all ? `${historyView.facts([['Poor',formatCount(t.poor),share(t.poor)],['Fair',formatCount(t.fair),share(t.fair)],['Good',formatCount(t.good),share(t.good)],t.unknown ? ['Not judged',formatCount(t.unknown),'Too short, or measured with gaps'] : null])}${columns(d)}`
          : '<p class="net-note">No calls in this period.</p>'}
        ${d.parts.length ? `<div class="hist-grid"><div><h3>What caused the poor and fair ones</h3><div class="call-parts">${d.parts.map(p => `<button type="button" data-part="${p.part}" aria-pressed="${p.part===state.part}" title="Show these calls">
            <span>${esc(p.title)}</span><b>${formatCount(p.poor+p.fair)}</b><span class="call-bar"><span style="width:${100*(p.poor+p.fair)/most}%">${['poor','fair'].filter(k => p[k]).map(k => `<i class="${k}" style="flex:${p[k]}"></i>`).join('')}</span></span></button>`).join('')}</div></div>
          ${d.clients.length ? `<div><h3>Clients with poor calls</h3><div class="call-parts">${d.clients.slice(0,6).map(c => `<button type="button" data-client="${esc(c.client)}" aria-pressed="${c.client===state.client}" title="Show the calls of this client">
            <span>${esc(c.name || c.client)}</span><b>${formatCount(c.poor)} of ${formatCount(c.calls)}</b></button>`).join('')}</div></div>` : ''}</div>` : ''}</section>
      ${all || state.client ? `<section class="panel hist call-panel"><div class="hist-tools"><div class="segmented" role="group" aria-label="Calls to show">${SHOW.map(([k,text]) => `<button type="button" data-show="${k}" aria-pressed="${k===state.show}">${text}</button>`).join('')}</div>
        <div class="flow-filters call-filters">${filters(d)}</div></div>
        ${d.calls.length ? `<div class="table-scroll"><table class="hist-table call-table"><thead><tr><th>Start</th><th>Client</th><th>Call</th><th>Quality</th><th>Cause</th></tr></thead><tbody>${d.calls.map(row).join('')}</tbody></table></div>` : '<p class="net-note">No calls match.</p>'}
        ${d.more ? `<p class="net-note">These are the newest ${formatCount(d.calls.length)}. Choose a filter to see others.</p>` : ''}</section>` : ''}
      ${told ? '<p class="net-quiet">Get told when three or more people have poor calls for the same reason: turn on <button type="button" class="link" data-alerts>Several people with bad voice or video calls</button> on Alerts.</p>' : ''}
      <details class="call-settings" ${setup ? 'open' : ''}><summary>Sites</summary>${d.sites.filter(s => !waiting.includes(s)).map(site).join('') || '<p>All sites are listed at the top.</p>'}</details>${how(d)}`;
  }

  // ------------------------------------------------------------ one call
  function minutes(d) {
    const by = {out:new Map(),in:new Map()}, start = d.started-d.started%60;
    // The worst of voice and video in each minute and direction.
    for (const m of d.minutes) {
      const old = by[m.way].get(m.at);
      by[m.way].set(m.at,!old ? {...m} : {...old,loss:Math.max(old.loss,m.loss),jitter:Math.max(old.jitter ?? 0,m.jitter ?? 0),cuts:old.cuts+m.cuts,gap:Math.max(old.gap,m.gap),
        missed:old.missed || m.missed,state:old.state==null ? m.state : m.state==null ? old.state : Math.max(old.state,m.state)});
    }
    const end = Math.max(...d.minutes.map(m => m.at))+60;
    return {by,start,end,step:60,all:Array.from({length:Math.round((end-start)/60)},(_,i) => start+i*60)};
  }
  const words = m => !m ? 'No packets' : m.missed ? 'The Stratum Sensor was too busy to measure this minute' : m.state==null ? 'Too few packets to judge'
    : `${['Good','Fair','Poor'][m.state]}: ${m.loss}% missing, ${ms(m.jitter)} uneven, ${m.cuts ? `cut out ${m.cuts===1 ? 'once' : m.cuts+' times'}, up to ${long(m.gap)}` : 'no cuts'}`;
  function strips(m) {
    const tone = x => x?.state==null ? 'none' : ['','slow','down'][x.state];
    return Object.entries(WAYS).map(([way,name]) => `<div class="call-strip"><span>${name}</span><div class="wan-bar" role="img" aria-label="${name}: ${m.all.filter(at => m.by[way].get(at)?.state).length} of ${m.all.length} minutes were not good">${m.all.map(at => {
      const x = m.by[way].get(at);
      return `<i class="${tone(x)}" title="${esc(`${clock(at)} · ${words(x)}`)}"></i>`;
    }).join('')}</div></div>`).join('')+`<div class="call-strip"><span></span><div class="wan-axis"><span>${esc(clock(m.start))}</span><span class="wan-key"><span style="--key:var(--green)">Good</span><span style="--key:var(--yellow)">Fair</span><span style="--key:var(--red)">Poor</span><span class="none">Not judged</span></span><span>${esc(clock(m.end))}</span></div></div>`;
  }
  const points = (m,key) => m.all.filter(at => m.by.out.has(at) || m.by.in.has(at)).map(at => ({at,out:m.by.out.get(at)?.[key] ?? 0,in:m.by.in.get(at)?.[key] ?? 0}));
  const LINES = [{key:'out',name:WAYS.out,tone:'out'},{key:'in',name:WAYS.in,tone:'in'}];
  function cause(x) {
    const next = NEXT[x.part];
    return `<div class="call-cause"><h3>${esc(x.title)}</h3>
      <p>${esc(x.what)}. ${x.way ? `This happened on the way ${x.way==='out' ? 'from the client to' : 'from the other end to'} the firewall, in ${x.minutes===1 ? 'one minute' : formatCount(x.minutes)+' minutes'}.` : ''}</p>
      ${x.said.length ? `<ul>${x.said.map(t => `<li>${esc(t)}</li>`).join('')}</ul>` : ''}
      <p class="call-fix"><b>What to do:</b> ${esc(x.fix)}${next && mayOpen(next[0]) ? ` <button type="button" class="link" data-go="${next[0]}">${next[1]}</button>` : ''}</p></div>`;
  }
  const mayOpen = page => !!document.querySelector(`#sidebar [data-page="${page}"]:not([hidden])`);
  function detail(d) {
    const m = minutes(d), measured = d.minutes.filter(x => x.state!=null);
    const worst = key => measured.length ? Math.max(...measured.map(x => x[key] ?? 0)) : null;
    const place = d.wifi ? `Wi-Fi${d.wifi.ap ? ' at '+d.wifi.ap : ''}` : d.place ? `${d.place.name} ${d.place.port || ''}`.trim() : '';
    const facts = historyView.facts([['Length',d.live ? 'Still going' : lasted(d.ended-d.started),`${when(d.started)} to ${clock(d.ended)}`],
      ['Most missing',worst('loss')==null ? '—' : worst('loss')+'%','in one minute'],['Most uneven',ms(worst('jitter')),'average of one minute'],['Longest cut',worst('gap') ? long(worst('gap')) : 'None']]);
    const table = `<details><summary>Every minute as a table</summary><div class="table-scroll"><table class="hist-table"><thead><tr><th>Minute</th><th>Direction</th><th></th><th>Missing</th><th>Uneven</th><th>Cuts</th><th>Quality</th></tr></thead><tbody>
      ${d.minutes.map(x => `<tr><td>${esc(clock(x.at))}</td><td>${WAYS[x.way]}</td><td>${x.media==='audio' ? 'Voice' : 'Video'}</td><td>${x.loss}%</td><td>${ms(x.jitter)}</td><td>${x.cuts ? `${formatCount(x.cuts)}, up to ${long(x.gap)}` : 'None'}</td><td>${badge(x.state==null ? 'unknown' : ['good','fair','poor'][x.state])}</td></tr>`).join('')}</tbody></table></div></details>`;
    return `<section class="panel hist syn-detail call-detail"><div class="hist-head"><div class="hist-title"><button type="button" data-back>${icon('left')}All calls</button>${d.app ? appIcons.app(APPS[d.app]) : appIcons.app('voip')}
        <div><b>${esc(d.name || d.client)}</b><small>${esc([kind(d)+' with '+other(d),d.site,place].filter(Boolean).join(' · '))}</small></div>${badge(d.verdict)}</div>
        <button type="button" data-who>Open client</button></div>${facts}
      <div class="syn-body">${d.causes.length ? d.causes.map(cause).join('') : `<p>${d.verdict==='good' ? 'Nothing was wrong with this call.' : d.judged ? 'There was too little to measure to judge this call.' : 'This call is being judged. Look again in half a minute.'}</p>`}
        <h3>Minute by minute</h3>${strips(m)}
        ${worst('loss') ? `<h3>Missing packets</h3><div data-chart="loss">${historyView.chart(points(m,'loss'),m,{title:'Missing packets',format:n => n+'%',lines:LINES,height:110})}</div>` : ''}
        ${worst('jitter') >= 5 ? `<h3>Unevenness (jitter)</h3><div data-chart="jitter">${historyView.chart(points(m,'jitter'),m,{title:'Jitter',format:ms,lines:LINES,height:110})}</div>` : ''}${table}</div></section>`;
  }

  // ------------------------------------------------------------ page
  async function load() {
    const site = $('site').value;
    const key = JSON.stringify([tenant,site,state]);
    if (held.key===key && Date.now()-held.at < 15000) return held;
    const [list,one] = await Promise.all([state.open ? held.list : api('calls?'+query({site,hours:state.hours,show:state.show,part:state.part,client:state.client})),
      state.open ? api('calls/'+state.open) : null]);
    return held = {key,at:Date.now(),list,one};
  }
  async function page(root,current) {
    if (preview()) { root.innerHTML = demoOnly('Call quality','Call quality needs a Stratum server and a Stratum Sensor that receives a copy of the firewall’s traffic.'); return }
    const scope = JSON.stringify([tenant,$('site').value]);
    if (state.scope!==scope) Object.assign(state,{scope,open:null,part:'',client:''});
    let answer;
    try { answer = await load() }
    catch (error) {
      if (!state.open) throw error;
      state.open = null; // too old by now, or deleted
      answer = await load();
    }
    if (!current()) return;
    const {list:data,one} = answer, key = JSON.stringify([one || data,state]).replace(/"until":\d+/,'');
    if (root.key===key && root.children.length) return;
    root.key = key;
    root.innerHTML = one ? detail(one) : list(data);
    const on = (selector,act) => root.querySelectorAll(selector).forEach(b => { b.onclick = () => act(b) });
    const post = async (b,path,body) => {
      b.disabled = true;
      try { await api(path,body); again(true) }
      catch (error) { b.disabled = false; alert(error.message) }
    };
    const settings = root.querySelector('.call-settings');
    if (settings) settings.ontoggle = () => { setup = settings.open };
    on('[data-open]',b => { state.open = b.dataset.open; again(true); scrollTo(0,0) });
    on('[data-back]',() => { state.open = null; again(true) });
    on('[data-hours]',b => { state.hours = Number(b.dataset.hours); again(true) });
    on('[data-show]',b => { state.show = b.dataset.show; again(true) });
    on('[data-part]',b => { state.part = state.part===b.dataset.part ? '' : b.dataset.part; again(true) });
    on('[data-client]',b => { state.client = state.client===b.dataset.client ? '' : b.dataset.client; again(true) });
    on('[data-drop]',b => { state[b.dataset.drop] = ''; again(true) });
    on('[data-alerts]',() => navigate('alerts'));
    on('[data-go]',b => navigate(b.dataset.go));
    on('[data-who]',() => clientDetail.openFor({site:one.site,ip:one.client,mac:one.mac,name:one.name}));
    on('[data-span]',b => portMirror.open(b.dataset.span,() => again(true)));
    on('[data-copy]',async b => { await navigator.clipboard.writeText(b.previousElementSibling.textContent); b.textContent = 'Copied' });
    on('[data-turn]',b => {
      if (!b.dataset.to && !confirm(`Stop measuring calls at ${b.dataset.turn}? The stored calls stay.`)) return;
      post(b,'calls/settings',{site:b.dataset.turn,enabled:!!b.dataset.to});
    });
    on('[data-clear]',b => { if (confirm(`Delete every stored call of ${b.dataset.clear}? This cannot be undone.`)) post(b,'calls/clear',{site:b.dataset.clear}) });
    if (!one) return follow(root.querySelector('.call-chart'),data);
    const m = minutes(one);
    for (const [name,format] of [['loss',n => n+'%'],['jitter',ms]]) {
      historyView.hover(root.querySelector(`[data-chart=${name}] .hist-chart`),points(m,name),m,p => [[WAYS.out,format(p.out)],[WAYS.in,format(p.in)]]);
    }
  }
  return {page};
})();
operationsPages.calls = callsView.page;
