'use strict';

// Security › Intrusion detection: matches of detection rules in the decrypted copy that a
// firewall sends to a site connector. The engine (Suricata) runs beside the connector;
// intrusion.py keeps the rules and the matches. The page is for administrators who have never
// seen a detection rule: it shows findings, what one client did in plain words, with steps to
// take (intrusion_words.py). Rule names and own rules are there for those who want them.
const intrusionView = (() => {
  const esc = escapeText;
  const periods = [[1,'1 hour'],[24,'24 hours'],[168,'7 days'],[720,'30 days']];
  const state = {hours:24,severity:'',view:'',open:new Set(),shut:new Set()};
  const table = (head,rows) => `<div class="table-scroll"><table class="hist-table"><thead><tr>${head.map(h => `<th>${h}</th>`).join('')}</tr></thead><tbody>${rows.map(r => `<tr>${r.map(c => `<td>${c}</td>`).join('')}</tr>`).join('')}</tbody></table></div>`;
  const ago = at => { const s = Math.max(0,now()-at); return s < 120 ? 'just now' : s < 5400 ? Math.round(s/60)+' min ago' : s < 172800 ? Math.round(s/3600)+' h ago' : date(at) };
  const tones = {high:'error',medium:'partial',low:'stale'}, words = {high:'Serious',medium:'Medium',low:'Low'};
  const presets = {
    recommended:['Recommended','What is likely to be a real problem. Leaves out remarks, old rules, and the attack attempts that every website gets from the internet all day.'],
    clear:['Only clear threats','The fewest findings: only what the authors of the rules are very sure of. Good for a site where nobody has time to look into doubtful cases.'],
    all:['Everything','Every match, also mild and doubtful ones. For people who know detection rules. Expect many findings that are harmless.'],
  };
  const channels = {email:'email',push:'the phone app',webhook:'the webhook',teams:'Microsoft Teams'};
  const ways = list => list.map(x => channels[x] || x).join(', ');
  const plural = (n,word) => `${formatCount(n)} ${word}${n===1 ? '' : 's'}`;
  const things = n => n===1 ? 'One thing' : formatCount(n)+' things';
  const badge = v => `<span class="badge ${tones[v]}">${words[v]}</span>`;
  const badges = {running:['online','Running'],partial:['partial','Overloaded'],quiet:['partial','No traffic'],starting:['stale','Starting'],waiting:['pending','Waiting'],command:['partial','One step left'],failed:['error','Not running'],needs:['stale','Off'],off:['stale','Off']};

  let held = {key:'',at:0,list:null,data:null};
  function again(fresh) {
    if (fresh) held.at = 0;
    $('operations-view').key = null;
    showOperation();
  }
  async function load() {
    const site = $('site').value, key = JSON.stringify([tenant,site,state.hours,state.view]);
    const soon = held.list?.sites.some(s => s.state==='starting');
    if (held.key===key && Date.now()-held.at < (soon ? 5000 : 30000)) return held;
    const q = site ? 'site='+encodeURIComponent(site) : '';
    const [list,data] = await Promise.all([api('intrusion'+(q ? '?'+q : '')),api('intrusion/matches?hours='+state.hours+'&view='+state.view+(q ? '&'+q : ''))]);
    return held = {key,at:Date.now(),list,data};
  }

  function siteBlock(s) {
    const [tone,word] = badges[s.state] || badges.failed;
    const button = s.state==='needs' ? '<button type="button" data-open-decrypted>Open Decrypted traffic</button>'
      : `<button type="button" data-turn="${esc(s.site)}" class="${s.enabled ? '' : 'primary'}">${s.enabled ? 'Turn off' : 'Turn on'}</button>`;
    return `<article class="flow-site"><div class="op-row"><b>${esc(s.site)}</b><span class="badge ${tone}">${word}</span>${button}</div>
      <p>${esc(s.text)}${s.enabled && s.connector ? ` <small>${esc(s.connector)}</small>` : ''}</p>
      ${s.command ? `<div class="cap-command"><code>${esc(s.command)}</code><button type="button" data-copy>Copy</button></div>` : ''}
      ${s.enabled ? `<p>Shows <b>${presets[s.preset][0]}</b>. <button type="button" class="link" data-preset="${esc(s.site)}">Change</button></p>
      <p>${s.alerts.on.length ? `Serious findings are sent by ${esc(ways(s.alerts.on))}. <button type="button" class="link" data-alerts>Change</button>`
        : s.alerts.ready.length ? `<span class="ids-note">Nobody is told about serious findings.</span> <button type="button" data-tell="${esc(s.site)}">Send them by ${esc(ways(s.alerts.ready))}</button>`
        : '<span class="ids-note">Nobody is told about serious findings.</span> <button type="button" data-alerts>Set up alerts</button>'}</p>` : ''}
      ${s.enabled && s.worked ? `<p><small>Last proof that it detects: ${ago(s.worked)}. Every minute it has to find a harmless test.${s.memory ? ` The engine may use ${Math.round(s.memory/1024)} GB of memory.` : ''}</small></p>` : ''}
      ${s.state==='running' ? `<p><small>To try it, open <a href="https://example.com/stratum-detection-test" target="_blank" rel="noopener">example.com/stratum-detection-test</a> on a computer behind the firewall. A match shows here within two minutes. The address itself does not exist, and that is fine.</small></p>` : ''}
      ${s.notes.map(n => `<p class="ids-note">${esc(n)}</p>`).join('')}
</article>`;
  }

  const choice = now_ => `<fieldset class="ids-presets"><legend>What should this page show?</legend>${Object.entries(presets).map(([k,[name,text]]) => `<label><input type="radio" name="preset" value="${k}" ${k===now_ ? 'checked' : ''}><span><b>${name}</b><small>${text}</small></span></label>`).join('')}</fieldset>`;
  function turn(s) {
    if (s.enabled) return opUI.panel('Turn off intrusion detection · '+s.site,`<p>Traffic at ${esc(s.site)} is no longer compared with rules. Findings so far stay until they are too old.</p><footer>${opUI.action('Turn off',true)}</footer>`,
      async () => { await api('intrusion/settings',{site:s.site,enabled:false}); $('guide').close(); again(true) });
    const tell = !s.alerts.on.length && s.alerts.ready.length;
    opUI.panel('Turn on intrusion detection · '+s.site,`<p>Stratum looks for malware, fake sign-in pages and attacks in this site's decrypted traffic. When it finds something, this page says what happened and what to do.</p>
      ${choice(s.preset)}
      ${tell ? `<label class="inline"><input type="checkbox" name="alert" checked> Tell me about serious findings by ${esc(ways(s.alerts.ready))}, like this site's other alerts</label>` : ''}
      <p><small>It warns and blocks nothing, because the traffic is a copy. It runs beside the connector and needs about 1 GB of free memory there. For a busy network, use a computer with 4 processor cores and 8 GB. Stratum keeps the rule, the client, the site and the time. The content stays at the site.</small></p><footer>${opUI.action('Turn on',true)}</footer>`,
      async v => { await api('intrusion/settings',{site:s.site,enabled:true,preset:v.preset,alert:v.alert==='on'}); $('guide').close(); again(true) });
  }
  function preset(s) {
    opUI.panel('What to show · '+s.site,`${choice(s.preset)}<p>This works at once, also for what was found before. Nothing is lost: all matches are kept, and another choice shows them.</p><footer>${opUI.action('Save',true)}</footer>`,
      async v => { await api('intrusion/settings',{site:s.site,enabled:true,preset:v.preset}); $('guide').close(); again(true) });
  }

  const who = f => f.client_name || f.client;
  function normal(f) {
    opUI.panel('This is normal here',`<p><b>${esc(f.head)}</b></p><p>${esc(f.fine)}</p>
      <label>It is normal for<select name="scope">${opUI.options([['client',`${who(f)} at ${f.site}`],['site',`Every client at ${f.site}`],...(held.list.whole ? [['all','Every client at every site']] : [])],'client')}</select></label>
      <label>Why? <input name="note" maxlength="300" autocomplete="off" placeholder="Optional, for example: our security scanner"></label>
      <p>${f.sids.length===1 ? 'Matches of this rule' : `Matches of these ${f.sids.length} rules`} are hidden from now on. They raise no alert and no quarantine recommendation. You can undo this under Marked as normal.</p><footer>${opUI.action('Mark as normal',true)}</footer>`,
      async v => {
        await api('intrusion/ignored',{sids:f.sids,site:v.scope==='all' ? '' : f.site,client:v.scope==='client' ? f.client : '',note:v.note || ''});
        $('guide').close();
        again(true);
      });
  }

  function edit(r) {
    opUI.panel(r ? 'Change rule' : 'Add a rule',`<label>Rule<textarea name="text" rows="6" maxlength="4000" spellcheck="false" class="mono" required placeholder='alert http any any -> any any (msg:"Upload to a file sharing site"; http.host; content:"files.example.net"; http.method; content:"POST";)'>${esc(r?.text || '')}</textarea></label>
      <p>One rule in Suricata's language, which is close to Snort's. Stratum gives it a number. The engine at the site checks it, and this page says so when it does not accept it.</p>
      <label>Severity<select name="severity">${opUI.options([['high','Serious: raises an alert and recommends quarantine'],['medium','Medium'],['low','Low']],r?.severity || 'medium')}</select></label>
      <label class="inline"><input type="checkbox" name="enabled" ${!r || r.enabled ? 'checked' : ''}> Use this rule</label>
      <p>Saving starts the engines again. They do not look at traffic for up to a minute.</p><footer>${opUI.action('Save',true)}</footer>`,
      async v => {
        await api('intrusion/rules',{sid:r?.sid ?? null,text:v.text,severity:v.severity,enabled:v.enabled==='on'});
        $('guide').close();
        again(true);
      });
  }

  const clock = at => new Date(at*1000).toLocaleString([],{month:'short',day:'numeric',hour:'numeric',minute:'2-digit'});
  // What the page must not hide: sites without detection now, and times without it.
  function health(d,list) {
    const on = list.sites.filter(s => s.enabled), bad = on.filter(s => s.state!=='running');
    const gaps = d.gaps.filter(g => g.ended);
    if (!on.length) return '';
    // Not installed yet is a step to do, not a fault.
    const fresh = s => s.state==='command' && !s.worked;
    const now_ = bad.map(s => {
      const g = d.gaps.find(x => !x.ended && x.site===s.site);
      const text = fresh(s) ? 'One step is left. It is described under Where it runs.' : s.text;
      return `<p><b>${esc(s.site)}</b> ${esc(text)}${g ? ` Nothing has been compared since ${esc(clock(g.began))}.` : ''}</p>`;
    }).join('');
    const failing = bad.some(s => !['starting','quiet','partial'].includes(s.state) && !fresh(s));
    return `${bad.length ? `<div class="ids-health ${failing ? 'bad' : 'part'}" role="status"><strong>${failing ? 'Intrusion detection is not working' : bad.every(fresh) ? 'Almost ready' : bad.every(s => s.state==='starting') ? 'Intrusion detection is starting' : 'Intrusion detection does not see everything'}</strong>${now_}</div>` : ''}
      ${gaps.length ? `<details class="ids-gaps"><summary>${gaps.length===1 ? 'One time' : gaps.length+' times'} without detection in this period</summary><ul>${gaps.map(g => `<li><b>${esc(g.site)}</b> ${esc(clock(g.began))} to ${esc(clock(g.ended))}: ${esc(g.why)}.</li>`).join('')}</ul></details>` : ''}`;
  }

  // One line that says how things are, before any detail.
  function verdict(d,list) {
    const on = list.sites.filter(s => s.enabled), works = on.filter(s => s.state==='running');
    if (state.view || !on.length) return '';
    const {high,medium,low} = d.counts, other = medium+low;
    const [tone,title,text] = high ? ['bad',`${things(high)} need${high===1 ? 's' : ''} you today`,'Start with the first one below and follow its steps.'+(other ? ` ${other===1 ? 'One more' : formatCount(other)+' more'} can wait until you have time.` : '')]
      : medium ? ['part',`${things(medium)} to look into`,'Not urgent. Follow the steps when you have time this week.']
      : works.length < on.length || !works.length ? [] : ['good','Nothing needs you',`${works.length===1 ? '1 site is' : `${works.length} sites are`} watched${d.gaps.some(g => g.ended) ? ', apart from the times above' : ' and all traffic that arrived was compared'}.`];
    return title ? `<div class="ids-verdict ${tone}" role="status"><strong>${title}</strong><p>${text}</p></div>` : '';
  }

  function quiet(d,list) {
    const on = list.sites.filter(s => s.enabled), works = on.filter(s => s.state==='running');
    if (state.view==='handled') return 'Nothing was marked as handled in this period.';
    if (!on.length) return 'Nothing is compared yet. Turn it on for a site below.';
    if (state.severity && Object.values(d.counts).some(Boolean)) return 'Nothing of this severity in this period.';
    if (works.length < on.length) return 'Nothing found, but not everything was compared. This does not mean that all is well.';
    return d.gaps.length ? 'Nothing found in the times when traffic was compared.' : `Nothing found. All traffic that arrived was compared${on.length > 1 ? ` at ${on.length} sites` : ''}.`;
  }

  const idOf = f => [f.site,f.client,f.topic].join('|');
  function finding(f,i,many) {
    const id = idOf(f), test = f.topic==='test', first = f.severity==='high' && !state.view;
    const open = kind => { const k = kind+id; return state.open.has(k) || kind==='steps' && first && !state.shut.has(k) ? 'open' : '' };
    const rules = f.rules.map(r => [`${esc(r.name)}<small>${f.topic.startsWith('own:') ? 'Your rule' : 'Rule '+r.sid}</small>`,`${esc(r.host || '–')}${r.port!==443 ? `<small>Port ${r.port}</small>` : ''}`,formatCount(r.hits),esc(ago(r.last_seen))]);
    return `<li class="ids-finding ${f.severity}">
      <h3>${esc(f.head)}</h3>${test ? '' : badge(f.severity)}
      <p>${esc(f.means)}</p>
      <small>${[f.client_name ? f.client : '',many ? f.site : '',plural(f.hits,'time'),'last '+ago(f.last_seen)].filter(Boolean).map(esc).join(' · ')}</small>
      ${f.steps.length ? `<details data-keep="steps${esc(id)}" ${open('steps')}><summary>What to do</summary><ol>${f.steps.map(x => `<li>${esc(x)}</li>`).join('')}</ol><p>${esc(f.fine)}</p></details>` : `<p>${esc(f.fine)}</p>`}
      <details data-keep="rules${esc(id)}" ${open('rules')}><summary>Technical details</summary><div class="ids-found">${table(['Rule','Seen with','Times','Last'],rules)}</div></details>
      <div class="ids-actions">${state.view==='handled' ? `<button type="button" data-reopen="${i}">Open again</button>` : `<button type="button" data-handled="${i}">${test ? 'Hide' : 'Mark as handled'}</button>${test ? '' : `<button type="button" data-normal="${i}">This is normal here…</button>`}`}${f.outside ? '' : `<button type="button" data-client="${i}">Show this client</button>`}</div></li>`;
  }

  function found(d,list) {
    const total = Object.values(d.counts).reduce((a,b) => a+b,0);
    const rows = d.findings.filter(f => !state.severity || f.severity===state.severity);
    const pick = [['','All',total],...Object.entries(words).map(([k,w]) => [k,w,d.counts[k]])];
    const many = !$('site').value && list.sites.length > 1;
    const body = !rows.length ? `<p class="net-quiet">${esc(quiet(d,list))}</p>` : `<ul class="ids-findings">${rows.map(f => finding(f,d.findings.indexOf(f),many)).join('')}</ul>`;
    const link = (view,text) => `<button type="button" class="link" data-view="${view}">${text}</button>`;
    const notes = state.view ? [`${state.view==='handled' ? 'These were marked as handled.' : 'This also shows what the preset leaves out.'} ${link('','Back to what is open')}`]
      : [d.beyond && `The preset leaves out ${formatCount(d.beyond)} ${d.beyond===1 ? 'match that is' : 'matches that are'} mild or less certain. ${link('all','Show them too')}`,
        d.handled && `${formatCount(d.handled)} ${d.handled===1 ? 'match was' : 'matches were'} marked as handled. ${link('handled','Show')}`,
        d.ignored && `${formatCount(d.ignored)} ${d.ignored===1 ? 'match is' : 'matches are'} hidden because you marked them as normal.`].filter(Boolean);
    return `<section class="panel hist flows"><div class="hist-head"><div class="segmented" role="group" aria-label="Severity">${pick.map(([k,w,n]) => `<button type="button" data-severity="${k}" aria-pressed="${k===state.severity}">${w} ${formatCount(n)}</button>`).join('')}</div>
      <div class="segmented" role="group" aria-label="Period">${periods.filter(([h]) => h <= Math.max(24,24*list.days)).map(([h,t]) => `<button type="button" data-hours="${h}" aria-pressed="${h===state.hours}">${t}</button>`).join('')}</div></div>
      <div class="flow-tables ids-found">${body}</div>
      ${notes.map(n => `<p class="net-note">${n}</p>`).join('')}
      ${total > d.findings.length ? `<p class="net-note">The first ${d.findings.length} of ${formatCount(total)}. Choose a shorter period or one site to see the others.</p>` : ''}</section>`;
  }

  function own(list) {
    const rows = list.own.map(r => [badge(r.severity),`${esc(r.name)}${r.refused ? `<small class="ids-refused">Not accepted at ${esc(r.refused.site)}: ${esc(r.refused.why || 'the engine cannot read it')}</small>` : r.enabled ? '' : '<small>Not used</small>'}`,
      `${esc(date(r.changed))}<small>${esc(r.actor)}</small>`,list.whole ? `<button type="button" data-edit="${r.sid}">Change</button> <button type="button" data-delete="${r.sid}">Delete</button>` : '']);
    const r = list.rules, shared = !r.allowed ? 'This server may not download rules: threat intelligence is turned off in its settings.'
      : r.count ? `${formatCount(r.count)} rules from Emerging Threats Open. Checked ${ago(r.checked)}, last changed ${ago(r.changed)}.${r.error ? ` The last download failed: ${r.error}.` : ''}`
      : r.error ? `The download failed: ${r.error}. It is tried again every hour.` : 'The Emerging Threats Open rules are downloaded when a site is turned on.';
    return `<article class="flow-site"><p>${esc(shared)}</p><div class="op-row"><b>Your own rules</b>${list.whole ? '<button type="button" data-add>Add a rule</button>' : ''}</div>
      ${rows.length ? `<div class="ids-own">${table(['Severity','Rule','Changed',''],rows)}</div>` : '<p>None yet.</p>'}</article>`;
  }

  const ignored = list => !list.ignored.length ? '' : `<h2>Marked as normal</h2><article class="flow-site">${table(['Rule','For','Since',''],list.ignored.map(i => [`${esc(i.name)}${i.note ? `<small>${esc(i.note)}</small>` : ''}`,
    esc([i.client || 'Every client',i.site || 'every site'].join(' at ')),`${esc(date(i.created))}<small>${esc(i.actor)}</small>`,i.site || list.whole ? `<button type="button" data-unignore="${esc(i.id)}">No longer normal</button>` : '']))}</article>`;

  async function page(root,current) {
    if (preview()) { root.innerHTML = demoOnly('Intrusion detection','This needs a Stratum server, a site connector and a firewall that sends it a decrypted copy.'); return }
    const {list,data} = await load();
    if (!current()) return;
    const key = JSON.stringify([list,data,state.hours,state.severity,state.view]);
    if (root.key===key && root.children.length) return;
    root.key = key;
    root.innerHTML = `${health(data,list)}${verdict(data,list)}${found(data,list)}<h2>Where it runs</h2>${list.sites.map(siteBlock).join('') || '<p>Add a site with a connector first.</p>'}${ignored(list)}<details class="ids-expert" data-keep="expert" ${state.open.has('expert') || list.own.some(r => r.refused) ? 'open' : ''}><summary>Rules, for specialists</summary>${own(list)}</details>`;
    const on = (selector,act) => root.querySelectorAll(selector).forEach(e => { e.onclick = () => act(e) });
    const show = change => { Object.assign(state,change); again() };
    on('[data-severity]',e => show({severity:e.dataset.severity}));
    on('[data-hours]',e => show({hours:Number(e.dataset.hours)}));
    on('[data-turn]',e => turn(list.sites.find(s => s.site===e.dataset.turn)));
    on('[data-open-decrypted]',() => document.querySelector('button[data-page=decrypted]').click());
    on('[data-copy]',async e => { await navigator.clipboard.writeText(e.previousElementSibling.textContent); e.textContent = 'Copied' });
    on('[data-view]',e => show({view:e.dataset.view,severity:''}));
    on('[data-preset]',e => preset(list.sites.find(s => s.site===e.dataset.preset)));
    on('[data-alerts]',() => navigate('alerts'));
    on('[data-tell]',async e => { e.disabled = true; await api('intrusion/settings',{site:e.dataset.tell,enabled:true,alert:true}); again(true) });
    const at = e => data.findings[Number(Object.values(e.dataset)[0])];
    const mark = (e,handled) => { const f = at(e); e.disabled = true; return api('intrusion/handled',{site:f.site,client:f.client,topic:f.topic,handled}).then(() => again(true)) };
    on('[data-handled]',e => mark(e,true));
    on('[data-reopen]',e => mark(e,false));
    on('[data-normal]',e => normal(at(e)));
    on('[data-client]',e => { const f = at(e); clientDetail.openFor({site:f.site,ip:f.client,name:f.client_name}) });
    // What is open stays open when the page is drawn again.
    root.querySelectorAll('[data-keep]').forEach(e => { e.ontoggle = () => { state[e.open ? 'open' : 'shut'].add(e.dataset.keep); state[e.open ? 'shut' : 'open'].delete(e.dataset.keep) } });
    on('[data-add]',() => edit(null));
    on('[data-edit]',e => edit(list.own.find(r => r.sid===Number(e.dataset.edit))));
    on('[data-delete]',e => { const r = list.own.find(x => x.sid===Number(e.dataset.delete)); opUI.panel('Delete rule',`<p>This deletes <b>${esc(r.name)}</b> and its matches.</p><footer>${opUI.action('Delete',true)}</footer>`,
      async () => { await api(`intrusion/rules/${r.sid}/delete`,{}); $('guide').close(); again(true) }) });
    on('[data-unignore]',async e => { e.disabled = true; await api(`intrusion/ignored/${encodeURIComponent(e.dataset.unignore)}/delete`,{}); again(true) });
  }
  return {page};
})();
operationsPages.intrusion = intrusionView.page;
