'use strict';

// Overview › Synthetic monitoring: DNS lookups, web addresses, SaaS applications and call
// quality, checked from inside every site by its connector (synthetic_probe.py) and kept
// by the hub (synthetics.py). A site that does not report is shown as such, never as down.
const syntheticsView = (() => {
  const {esc,options,action,panel} = opUI;
  const KINDS = {
    dns:{name:'DNS lookup',icon:'dns',text:'Does a name resolve at the site, how fast, and to the right address?'},
    http:{name:'Website or API',icon:'web',text:'Does a page answer with the right status and text, and is its certificate valid?'},
    saas:{name:'SaaS app',icon:'cloud',text:'Can the site reach Microsoft 365, Zoom, Salesforce and others?'},
    voice:{name:'Call quality',icon:'voip',text:'Latency, jitter and loss of voice-sized packets to a phone system or provider.'}
  };
  const STATES = {ok:['online','Working'],slow:['partial','Slow'],failed:['error','Failing'],waiting:['pending','Waiting for the first result'],
    silent:['stale','Not reporting'],none:['stale','No connector'],off:['stale','Off']};
  const EVERY = {60:'Every minute',300:'Every 5 minutes',900:'Every 15 minutes',1800:'Every 30 minutes',3600:'Every hour'};
  const PERIODS = [[24,'24 hours'],[72,'3 days'],[168,'7 days'],[720,'30 days'],[2160,'90 days'],[8760,'1 year']];
  const state = {open:null,hours:24};
  let held = {key:'',at:0};

  const ms = n => n==null ? '—' : `${n >= 100 ? Math.round(n).toLocaleString() : n < 10 ? Number(n.toFixed(1)) : Math.round(n)} ms`;
  const percent = n => n==null ? '—' : n+'%';
  const badge = name => `<span class="badge ${STATES[name][0]}">${STATES[name][1]}</span>`;
  const word = (check,name) => check.kind==='voice' && name==='slow' ? 'Poor' : STATES[name][1];
  const mark = check => check.kind==='saas' && check.app ? appIcons.app(check.app) : appIcons.app(KINDS[check.kind].icon);
  const when = at => new Date(at*1000).toLocaleString([],{month:'short',day:'numeric',hour:'numeric',minute:'2-digit'});
  const query = values => new URLSearchParams(Object.entries(values).filter(([,v]) => v));
  function again(fresh) {
    if (fresh) held.at = 0;
    $('operations-view').key = null;
    showOperation();
  }

  // ------------------------------------------------------------ the list
  function figure(check,place) {
    const last = place.last;
    if (!last || !['ok','slow','failed'].includes(place.state)) return STATES[place.state][1];
    if (place.state==='failed') return last.problem || 'Failing';
    return last.quality!=null ? `${last.quality.toFixed(1)} of 4.5` : ms(last.ms);
  }
  function card(check) {
    const count = name => check.places.filter(p => p.state===name).length;
    const bad = count('failed'), slow = count('slow'), good = count('ok'), all = check.places.length;
    const tone = !check.enabled ? 'off' : bad ? 'failed' : slow ? 'slow' : good ? 'ok' : count('waiting') ? 'waiting' : count('silent') ? 'silent' : 'none';
    const text = all > 1 && (bad || slow) ? `${bad ? 'Failing' : word(check,'slow')} at ${bad || slow} of ${all} sites` : word(check,tone);
    return `<article class="panel syn-check" data-check="${esc(check.id)}"><div class="syn-top">${mark(check)}<div><b>${esc(check.name)}</b><small>${esc(check.target)}</small></div>
        <span class="badge ${STATES[tone][0]}">${esc(text)}</span><small class="syn-every">${EVERY[check.every]}</small>
        ${check.editable && !preview() ? `<div class="syn-actions">${check.enabled ? '<button type="button" data-run>Run now</button>' : ''}<button type="button" data-edit>Change</button></div>` : ''}</div>
      <div class="syn-sites">${check.places.map(p => `<button type="button" class="syn-site ${STATES[p.state][0]}" data-open="${esc(p.site)}" title="${esc(`${p.site}: ${word(check,p.state)}`)}">
        <b>${esc(p.site)}</b><span>${esc(figure(check,p))}</span><small>${p.availability==null ? 'No results in 24 h' : `${percent(p.availability)} in 24 h`}</small></button>`).join('')}</div></article>`;
  }
  const kinds = () => `<div class="op-grid">${Object.entries(KINDS).map(([k,v]) => `<button type="button" data-add="${k}">${appIcons.app(v.icon)}<b>${v.name}</b><span>${v.text}</span></button>`).join('')}</div>`;
  function list(data) {
    const places = data.checks.flatMap(c => c.enabled ? c.places : []);
    const count = name => places.filter(p => p.state===name).length;
    const tile = (label,value,tone='') => `<div class="panel syn-tile"><small>${label}</small><b class="${tone}">${formatCount(value)}</b></div>`;
    const without = data.sites.filter(s => !s.connector).map(s => s.site);
    const rank = c => Math.min(...c.places.map(p => ({failed:0,slow:1})[p.state] ?? 2),c.enabled ? 2 : 3);
    const note = without.length ? `<p class="net-quiet">Checks run on site connectors. ${without.length===data.sites.length ? 'No site here has one yet' : `Without one: ${esc(without.slice(0,5).join(', '))}${without.length > 5 ? ` and ${without.length-5} more` : ''}`}.</p>` : '';
    if (!data.checks.length) return `<p>Find out that a service is down at a site before its users call. The site's connector tries it from inside the site, around the clock.</p>${note}
      ${admin && !preview() ? `<h2>Add your first check</h2>${kinds()}` : '<p>No checks yet. An administrator can add them.</p>'}`;
    return `<div class="syn-tiles">${tile('Working',count('ok'))}${tile('Slow or poor',count('slow'),count('slow') ? 'partial' : '')}${tile('Failing',count('failed'),count('failed') ? 'error' : '')}${tile('Not reporting',count('silent')+count('waiting'))}</div>
      <div class="op-row syn-head"><h2>Checks</h2>${admin && !preview() ? '<button type="button" class="primary" data-new>Add check</button>' : ''}</div>${note}
      ${[...data.checks].sort((a,b) => rank(a)-rank(b)).map(card).join('')}
      ${admin ? '<p class="net-quiet">Get told when a check fails twice in a row: turn on <button type="button" class="link" data-alerts>Synthetic check failing or slow</button> on Alerts.</p>' : ''}`;
  }

  // ------------------------------------------------------------ one check at one site
  const row = (name,value) => value==null || value==='' ? '' : `<div><dt>${name}</dt><dd>${value}</dd></div>`;
  function result(d) {
    const last = d.last, x = last.detail;
    const parts = [];
    if (last.problem) parts.push(`<p class="syn-problem">${icon('warning')}<b>${esc(last.problem)}</b></p>`);
    if (x.phases) {
      const names = {dns:'Name lookup',connect:'Connect',tls:'Encryption',wait:'Waiting for the server'}, all = Object.values(x.phases).reduce((a,b) => a+b,0) || 1;
      parts.push(`<div class="syn-phases" aria-hidden="true">${Object.keys(names).map(k => `<i class="${k}" style="flex:${Math.max(.5,100*x.phases[k]/all)}"></i>`).join('')}</div>
        <ul class="syn-key">${Object.entries(names).map(([k,n]) => `<li><i class="${k}"></i>${n} <b>${ms(x.phases[k])}</b></li>`).join('')}</ul>`);
    }
    if (x.hosts) parts.push(`<div class="table-scroll"><table class="hist-table"><thead><tr><th>Host</th><th>Answer</th></tr></thead><tbody>${x.hosts.map(h => `<tr><td>${esc(h.host)}</td><td>${h.problem ? `<span class="badge error">${esc(h.problem)}</span>` : ms(h.ms)}</td></tr>`).join('')}</tbody></table></div>`);
    const days = x.cert ? Math.floor((x.cert-now())/86400) : null;
    const facts = [row('Checked',when(last.at)),row('Status',x.status),row('Certificate',x.cert ? `${days < 0 ? 'Expired' : `Valid ${formatCount(days)} more days`}` : ''),
      row('Address',esc(x.address || '')),row('DNS server',esc(x.server || '')),row('Answers',esc((x.answers || []).join(', '))),
      row('Jitter',x.jitter==null ? '' : ms(x.jitter)),row('Lowest / highest',x.high==null ? '' : `${ms(x.low)} / ${ms(x.high)}`),
      row('Lost',x.sent ? `${formatCount(x.lost)} of ${formatCount(x.sent)} packets` : ''),
      row('Phone system',x.sip==null ? '' : `Answered SIP ${x.sip_status} in ${ms(x.sip)}`)].join('');
    if (d.check.kind==='voice' && !last.problem && !x.sent) parts.push('<p>The phone system answers SIP but drops test packets, so call quality cannot be measured.</p>');
    return `<h3>Last result</h3>${parts.join('')}<dl class="net-facts slim">${facts}</dl>`;
  }
  function bar(d) {
    const cells = 96, width = (d.end-d.start)/cells, sums = Array.from({length:cells},() => ({runs:0,failed:0,slow:0}));
    for (const p of d.points) {
      const cell = sums[Math.max(0,Math.min(cells-1,Math.floor((p.at+d.step/2-d.start)/width)))];
      for (const k in cell) cell[k] += p[k];
    }
    // Rare checks leave cells between two runs empty; those are not missing data.
    const reach = Math.ceil(d.step/width);
    return `<div class="wan-bar" role="img" aria-label="${percent(d.summary.availability)} of runs worked">${sums.map((c,i) => {
      const near = c.runs ? c : sums.slice(Math.max(0,i-reach),i).reverse().find(o => o.runs) || c;
      const tone = !near.runs ? 'none' : near.failed ? 'down' : near.slow ? 'slow' : '';
      const text = !near.runs ? 'No results' : near.failed ? `${near.failed} of ${near.runs} runs failed` : near.slow ? `${near.slow} of ${near.runs} runs slow` : 'Every run worked';
      return `<i${tone ? ` class="${tone}"` : ''} title="${esc(when(d.start+i*width)+' · '+text)}"></i>`;
    }).join('')}</div><div class="wan-axis"><span>${esc(when(d.start))}</span><span class="wan-key"><span style="--key:var(--green)">Worked</span><span style="--key:var(--yellow)">${d.check.kind==='voice' ? 'Poor' : 'Slow'}</span><span style="--key:var(--red)">Failed</span><span class="none">No data</span></span><span>Now</span></div>`;
  }
  function chart(d) {
    const points = d.points.filter(p => p.ms!=null);
    if (!points.length) return '';
    const range = {start:d.start,end:d.end,step:d.step};
    return historyView.chart(points,range,{title:d.check.kind==='voice' ? 'Latency' : 'Response time',format:ms,lines:[{key:'ms',name:'Average',tone:'out'}],band:['ms','high_ms']});
  }
  function detail(d) {
    const c = d.check, s = d.summary, voice = c.kind==='voice';
    const name = !c.enabled ? 'off' : d.last ? d.stale ? 'silent' : d.last.state : 'waiting';
    const limit = voice ? `Good from ${(c.slow/10).toFixed(1)}` : `Slow above ${formatCount(c.slow)} ms`;
    const facts = !s.runs ? '' : historyView.facts([['Worked',percent(s.availability),`${formatCount(s.failed)} of ${formatCount(s.runs)} runs failed`],
      voice ? ['Call quality',s.quality==null ? '—' : s.quality.toFixed(1),'of 4.5'] : null,[voice ? 'Latency' : 'Average',ms(s.average_ms)],['Highest',ms(s.high_ms)],
      [voice ? 'Poor runs' : 'Slow runs',formatCount(s.slow),limit]]);
    const told = r => r.state==='failed' ? r.problem : voice ? `Call quality ${r.quality.toFixed(1)} of 4.5` : `Slow: ${ms(r.ms)}`;
    const more = r => [r.detail.host || '',...(r.detail.hosts || []).filter(h => h.problem).map(h => h.host),
      voice && r.detail.sent ? `jitter ${ms(r.detail.jitter)}, ${r.detail.lost} of ${r.detail.sent} lost` : ''].filter(Boolean).join(' · ');
    return `<section class="panel hist syn-detail"><div class="hist-head"><div class="hist-title"><button type="button" data-back>${icon('left')}All checks</button>${mark(c)}<div><b>${esc(c.name)}</b><small>${esc(d.site)} · ${esc(c.target)}</small></div>
        <span class="badge ${STATES[name][0]}">${esc(word(c,name))}</span>${d.since && ['ok','slow','failed'].includes(name) ? `<small>since ${esc(when(d.since))}</small>` : ''}</div>
        <div class="segmented" role="group" aria-label="Period">${PERIODS.filter(([h]) => h <= Math.max(168,d.days*24)).map(([h,t]) => `<button type="button" data-hours="${h}" aria-pressed="${h===state.hours}">${t}</button>`).join('')}</div></div>
      ${s.runs ? `${facts}${bar(d)}${chart(d)}` : `<p class="net-quiet">No results in this period. The first one arrives within a minute after the site's connector is online and up to date.</p>`}
      <div class="syn-body">${d.last ? result(d) : ''}
      ${d.trouble.length ? `<h3>Failed and ${voice ? 'poor' : 'slow'} runs</h3><div class="table-scroll"><table class="hist-table"><thead><tr><th>Time</th><th>Result</th><th>Details</th></tr></thead><tbody>${d.trouble.map(r => `<tr><td>${esc(when(r.at))}</td><td><span class="badge ${STATES[r.state][0]}">${esc(told(r))}</span></td><td>${esc(more(r))}</td></tr>`).join('')}</tbody></table></div>` : ''}</div></section>`;
  }

  // ------------------------------------------------------------ add or change
  function chooser() {
    const f = panel('Add check',kinds());
    f.querySelectorAll('[data-add]').forEach(b => { b.onclick = () => edit(b.dataset.add) });
  }
  const line = (name,label,value,{hint='',type='text',required=false,note='',more=''}={}) => `<label>${label}<input name="${name}" type="${type}" value="${esc(value ?? '')}" placeholder="${esc(hint)}" autocomplete="off" spellcheck="false" ${required ? 'required' : ''} ${more}>${note ? `<small>${note}</small>` : ''}</label>`;
  function fields(kind,v) {
    if (kind==='dns') return line('q_name','Name to look up',v.name,{hint:'www.example.com',required:true,more:'maxlength="253"'})
      + `<label>Record type<select name="q_record">${options(['A','AAAA','CNAME','MX','TXT','NS','PTR'],v.record || 'A')}</select></label>`
      + line('q_server','DNS server',v.server,{hint:'The site’s own',note:'Leave blank to ask the DNS server the connector’s computer uses. A private address must be in the site’s management networks.',more:'maxlength="45"'})
      + line('q_expect','Expected answer (optional)',v.expect,{hint:'203.0.113.10',note:'The check fails when no answer matches, for example after a hijacked or wrong record.',more:'maxlength="253"'});
    if (kind==='http') return line('q_url','Web address',v.url,{hint:'https://www.example.com/health',type:'url',required:true,note:'A private address must be in the site’s management networks. Leave out passwords and keys.',more:'maxlength="1000"'})
      + line('q_status','Expected status (optional)',v.status || '',{hint:'Any success',type:'number',more:'min="100" max="599"'})
      + line('q_contains','Page must contain (optional)',v.contains,{note:'Looked for in the first 256 KB. The page itself never leaves the site.',more:'maxlength="200"'})
      + `<label class="inline"><input type="checkbox" name="q_insecure" ${v.insecure ? 'checked' : ''}> Accept an untrusted certificate <small>For devices with a self-signed certificate.</small></label>`;
    if (kind==='saas') return `<label>Application<select name="q_app">${options([...Object.keys(held.list?.apps || {}),['','Another application']],v.app ?? Object.keys(held.list?.apps || {})[0])}</select></label>`
      + line('q_hosts','Hosts',(v.hosts || []).join(', '),{hint:'app.example.com, login.example.com',required:true,note:'One to five. Each must answer over HTTPS; a sign-in page is a good answer.',more:'maxlength="600"'});
    return line('q_host','Phone system, provider or address',v.host,{hint:'sip.example.com',required:true,note:'It must answer ping. The connector sends 10 seconds of voice-sized packets, about 100 KB each way.',more:'maxlength="253"'})
      + line('q_sip','SIP port (optional)',v.sip || '',{hint:'5060',type:'number',note:'Also asks the phone system over SIP (UDP) whether it is ready for calls.',more:'min="1" max="65535"'});
  }
  function spec(kind,v) {
    if (kind==='dns') return {name:v.q_name,record:v.q_record,server:v.q_server,expect:v.q_expect};
    if (kind==='http') return {url:v.q_url,status:Number(v.q_status) || 0,contains:v.q_contains,insecure:!!v.q_insecure};
    if (kind==='saas') return {app:v.q_app,hosts:v.q_hosts.split(/[\s,;]+/).filter(Boolean)};
    return {host:v.q_host,sip:Number(v.q_sip) || 0};
  }
  function edit(kind,c) {
    const list = held.list, v = c?.spec || {}, apps = list.apps, voice = kind==='voice', usual = list.slow[kind];
    const picked = c ? c.everywhere ? null : c.sites : $('site').value ? [$('site').value] : null;
    const own = currentUser.scope;
    const where = own ? `<input type="hidden" name="where" value="some"><input type="hidden" name="site" value="${esc(own)}">`
      : `<fieldset><legend>Run from</legend><label class="inline"><input type="radio" name="where" value="all" ${picked ? '' : 'checked'}> Every site with a connector, new ones too</label>
        <label class="inline"><input type="radio" name="where" value="some" ${picked ? 'checked' : ''}> Only these sites</label>
        <div class="syn-pick" data-sites>${locations.map(s => `<label class="inline"><input type="checkbox" name="site" value="${esc(s.name)}" ${picked?.includes(s.name) ? 'checked' : ''}> ${esc(s.name)}</label>`).join('')}</div></fieldset>`;
    const f = panel(c ? 'Change '+c.name : 'Add check: '+KINDS[kind].name,`${fields(kind,v)}${line('name','Name',c?.name,{hint:'What people call it',required:true,more:'maxlength="80"'})}
      <label>How often<select name="every">${options(Object.entries(EVERY).filter(([n]) => !voice || n >= 300),String(c?.every || 300))}</select></label>
      ${voice ? line('slow','Good from call quality',((c?.slow || usual)/10).toFixed(1),{type:'number',note:'1 is bad, 4.5 the best. Most people notice below 3.6.',more:'min="1" max="4.5" step="0.1"'})
        : line('slow','Slow above (ms)',c?.slow || usual,{type:'number',more:'min="1" max="60000"'})}
      ${where}<label class="inline"><input type="checkbox" name="enabled" ${!c || c.enabled ? 'checked' : ''}> On</label>
      <footer>${c ? '<button type="button" class="danger" data-remove>Remove</button>' : ''}${action(c ? 'Save' : 'Add check',true)}</footer>`,async values => {
      const some = values.where==='some', sites = some ? new FormData(f).getAll('site') : [];
      if (some && !sites.length) throw new Error('Choose at least one site');
      await api('synthetics',{id:c?.id || '',name:values.name,kind,spec:spec(kind,values),every:Number(values.every),
        slow:Math.round(Number(values.slow)*(voice ? 10 : 1)) || 0,enabled:!!values.enabled,sites});
      $('guide').close();
      again(true);
    });
    const e = f.elements, radios = f.querySelectorAll('[type=radio]');
    if (radios.length) {
      const sync = () => { f.querySelector('[data-sites]').hidden = f.querySelector('[name=where]:checked').value==='all' };
      radios.forEach(r => { r.onchange = sync }); sync();
    }
    if (kind==='saas') {
      const fill = () => {
        const known = apps[e.q_app.value];
        if (known) e.q_hosts.value = known.join(', ');
        if (!e.name.value || apps[e.name.value]) e.name.value = known ? e.q_app.value : '';
        if (!known) { e.q_hosts.value = ''; e.q_hosts.focus() }
      };
      e.q_app.onchange = fill;
      if (!c) fill();
    }
    const gone = f.querySelector('[data-remove]');
    if (gone) gone.onclick = async () => {
      if (!confirm(`Remove ${c.name}? Its results at every site are deleted.`)) return;
      try { await api(`synthetics/${c.id}/remove`,{}); state.open = null; $('guide').close(); again(true) }
      catch (error) { f.querySelector('[role=alert]').textContent = error.message }
    };
  }

  // ------------------------------------------------------------ page
  async function load() {
    const site = $('site').value;
    if (state.open && site && state.open.site!==site) state.open = null;
    const key = JSON.stringify([tenant,site,state]);
    // Waiting for a first result, the page looks more often.
    const soon = held.list?.checks.some(c => c.places.some(p => p.state==='waiting'));
    if (held.key===key && Date.now()-held.at < (soon ? 3000 : 15000)) return held;
    const [list,data] = await Promise.all([api('synthetics?'+query({site})),
      state.open ? api(`synthetics/${state.open.id}?`+query({site:state.open.site,hours:state.hours})) : null]);
    return held = {key,at:Date.now(),list,data};
  }
  async function page(root,current) {
    if (preview()) { root.innerHTML = '<section class="op-box"><p role="status">Not in the offline demo. Synthetic monitoring needs a Stratum server and a site connector that runs the checks.</p></section>'; return }
    let answer;
    try { answer = await load() }
    catch (error) {
      if (!state.open) throw error;
      state.open = null; // removed meanwhile, or not at this site
      answer = await load();
    }
    if (!current()) return;
    const {list:data,data:one} = answer, key = JSON.stringify([data,one,state]).replace(/"generated":\d+/,'');
    if (root.key===key && root.children.length) return;
    root.key = key;
    root.innerHTML = one ? detail(one) : list(data);
    const on = (selector,act) => root.querySelectorAll(selector).forEach(b => { b.onclick = () => act(b) });
    const find = b => data.checks.find(c => c.id===b.closest('[data-check]').dataset.check);
    on('[data-new]',chooser);
    on('[data-add]',b => edit(b.dataset.add));
    on('[data-edit]',b => { const c = find(b); edit(c.kind,c) });
    on('[data-run]',async b => {
      b.disabled = true; b.textContent = 'Running…';
      try { await api(`synthetics/${find(b).id}/run`,{}); setTimeout(() => { if (page_()) again(true) },find(b).kind==='voice' ? 16000 : 5000) }
      catch (error) { b.disabled = false; b.textContent = 'Run now'; alert(error.message) }
    });
    on('[data-open]',b => { state.open = {id:b.closest('[data-check]').dataset.check,site:b.dataset.open}; again(true) });
    on('[data-back]',() => { state.open = null; again() });
    on('[data-hours]',b => { state.hours = Number(b.dataset.hours); again(true) });
    on('[data-alerts]',() => navigate('alerts'));
    const box = root.querySelector('.hist-chart');
    if (box && one) historyView.hover(box,one.points.filter(p => p.ms!=null),{start:one.start,end:one.end,step:one.step},p => [['Average',ms(p.ms)],['Highest',ms(p.high_ms)],
      ...(p.quality!=null ? [['Call quality',p.quality.toFixed(1)]] : []),...(p.failed ? [['Failed',formatCount(p.failed)]] : [])]);
  }
  const page_ = () => !$('operations-view').hidden && $('operations-view').querySelector('.syn-check,.syn-detail');
  return {page};
})();
operationsPages.synthetics = syntheticsView.page;
