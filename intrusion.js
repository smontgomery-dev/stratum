'use strict';

// Security › Intrusion detection: detection rules on what a firewall sends, which is its
// logs, a copy of the traffic, or both. intrusion.py keeps the rules and the matches; an
// engine (Suricata) beside the connector reads the copy. The page is for administrators who
// have never seen a detection rule: it shows whether anything arrives and is compared,
// then findings, what one client did in plain words, with steps to take
// (intrusion_words.py). Rule names and own rules are there for those who want them.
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
  const badges = {running:['online','Running'],partial:['partial','Overloaded'],quiet:['partial','Nothing arrives'],starting:['stale','Starting'],waiting:['pending','Waiting'],command:['partial','One step left'],failed:['error','Not running'],setup:['pending','Nothing arrives yet'],off:['stale','Off']};
  // The same for one of the two sources of a site.
  const arriving = {...badges,running:['online','Receiving now'],none:['pending','Not set up'],setup:['pending','Optional'],off:['pending','Not used']};
  const since = at => { const n = Math.round(Math.max(0,now()-at)); return n < 5 ? 'just now' : n < 120 ? n+' seconds ago' : ago(at) };
  const scaled = n => { const units = ['B','KB','MB','GB','TB','PB']; let i = 0; while (n >= 1000 && i < units.length-1) { n /= 1000; i++ } return (i && n < 10 ? n.toFixed(1) : Math.round(n))+' '+units[i] };
  // Each entry: when, log lines, sites named in them, connections, bytes.
  const lastHour = (s,k) => s.activity.reduce((n,a) => a[0] > now()-3600 ? n+a[k] : n,0);

  let held = {key:'',at:0,list:null,data:null};
  function again(fresh) {
    if (fresh) held.at = 0;
    $('operations-view').key = null;
    showOperation();
  }
  async function load() {
    const site = $('site').value, key = JSON.stringify([tenant,site,state.hours,state.view,hasPlugin('intake',site)]);
    const soon = held.list?.sites.some(s => s.state==='starting');
    if (held.key===key && Date.now()-held.at < (soon ? 5000 : 10000)) return held;
    const q = site ? 'site='+encodeURIComponent(site) : '';
    const [list,data] = await Promise.all([api('intrusion'+(q ? '?'+q : '')),api('intrusion/matches?hours='+state.hours+'&view='+state.view+(q ? '&'+q : ''))]);
    return held = {key,at:Date.now(),list,data};
  }

  // The last 24 hours in half hours, so that a silent time shows.
  function strip(s,k,word) {
    const step = 1800, end = (Math.floor(now()/step)+1)*step, start = end-48*step, sums = Array(48).fill(0);
    for (const a of s.activity) { const i = Math.floor((a[0]-start)/step); if (i >= 0 && i < 48) sums[i] += a[k] }
    const high = Math.max(...sums);
    if (!high) return '';
    const time = at => new Date(at*1000).toLocaleTimeString([],{hour:'numeric',minute:'2-digit'});
    return `<div class="ids-strip" role="img" aria-label="${esc(word)} in the last 24 hours, at most ${formatCount(high)} in half an hour, ${sums.filter(n => !n).length} of 48 half hours without any">${sums.map((n,i) => `<span title="${esc(`${time(start+i*step)} to ${time(start+(i+1)*step)}: ${n ? formatCount(n)+' '+word : 'nothing'}`)}"><i style="height:${n ? Math.max(6,Math.round(100*n/high)) : 0}%"></i></span>`).join('')}</div>
      <div class="ids-axis"><span>24 hours ago</span><span>Most in half an hour: ${formatCount(high)} ${esc(word)}</span><span>Now</span></div>`;
  }

  function source(title,part,facts,chart,extra) {
    const [tone,word] = arriving[part.state] || arriving.failed;
    return `<section class="ids-source"><div class="op-row"><h3>${title}</h3><span class="badge ${tone}">${word}</span></div><p>${esc(part.text)}</p>
      ${facts.length ? `<dl class="net-facts">${facts.map(([k,v]) => `<div><dt>${k}</dt><dd>${v}</dd></div>`).join('')}</dl>` : ''}${chart}${extra}</section>`;
  }

  function sources(s) {
    const l = s.logs, c = s.copy, n = c.counts, named = lastHour(s,2);
    const logFacts = !l.at ? [] : [['Last line',since(l.at)],['Lines in the last hour',formatCount(lastHour(s,1))],['Name a site',formatCount(named)]];
    const known = n.web+n.tls+n.names;
    const cards = c.cards.filter(k => k.copy).map(k => esc(k.name)+(k.speed ? ` <small>${k.speed >= 1000 ? k.speed/1000+' Gb/s' : k.speed+' Mb/s'}</small>` : ''));
    const wrong = c.used ? c.notes.map(x => `<p class="ids-note">${esc(x)}</p>`).join('') : '';
    const copyFacts = !c.at || !c.used ? [] : [...(cards.length ? [['Arrives on',cards.join(', ')]] : []),['Last packet',since(c.at)],['Connections in the last hour',formatCount(lastHour(s,3))],['Amount',scaled(lastHour(s,4))]];
    const kinds = copyFacts.length && known ? `<p><small>Since the engine started: ${plural(n.tls,'encrypted connection')}, ${plural(n.web,'readable one')}, ${plural(n.names,'DNS question')}.</small></p>` : '';
    const unknown = l.unknown?.length ? `<p class="ids-note">Logs arrive from ${esc(l.unknown.join(', '))}, which Stratum does not know. If that is your firewall, add it.</p>` : '';
    const strange = c.state==='running' && n.packets > 5000 && !known ? '<p class="ids-note">Packets arrive, but no website or DNS name is in them. Check that the mirror copies the port your clients use, in both directions.</p>' : '';
    const hidden = c.state==='running' && n.tls && !c.readable ? '<p><small>Encrypted pages and downloads are compared by site name, address and how the connection starts. To look inside them as well, set up Decrypted traffic. That is optional.</small></p>' : '';
    return `<div class="ids-sources">${source('Firewall logs',l,logFacts,strip(s,1,'lines'),unknown+(l.state==='running' ? '' : '<p><button type="button" data-firewalls>Open Firewall logs</button></p>'))}
      ${!s.intake ? '' : source('Copy of the traffic',c,copyFacts,strip(s,3,'connections'),`${c.command ? `<div class="cap-command"><code>${esc(c.command)}</code><button type="button" data-copy>Copy</button></div>` : ''}${wrong}${kinds}${strange}${hidden}
        ${c.used ? `<p><button type="button" data-span="${esc(s.site)}">${c.state==='running' ? 'Change the switch port' : "Copy the firewall's port"}</button></p>` : ''}
        ${['none','off'].includes(c.state) && c.used ? '' : `<p><button type="button" class="link" data-mirror="${esc(s.site)}">${c.used ? 'Do not use a copy here' : 'Use a copy again'}</button></p>`}`)}</div>`;
  }

  function siteBlock(s) {
    const [tone,word] = badges[s.state] || badges.failed;
    const button = `<button type="button" data-turn="${esc(s.site)}" class="${s.enabled ? '' : 'primary'}">${s.enabled ? 'Turn off' : 'Turn on'}</button>`;
    return `<article class="flow-site"><div class="op-row"><b>${esc(s.site)}</b><span class="badge ${tone}">${word}</span>${button}</div>
      ${s.enabled && ['running','setup'].includes(s.state) ? '' : `<p>${esc(s.text)}</p>`}
      ${s.enabled ? sources(s) : ''}
      ${s.enabled ? `<p>Shows <b>${presets[s.preset][0]}</b>. <button type="button" class="link" data-preset="${esc(s.site)}">Change</button></p>
      <p>${s.alerts.on.length ? `Serious findings are sent by ${esc(ways(s.alerts.on))}. <button type="button" class="link" data-alerts>Change</button>`
        : s.alerts.ready.length ? `<span class="ids-note">Nobody is told about serious findings.</span> <button type="button" data-tell="${esc(s.site)}">Send them by ${esc(ways(s.alerts.ready))}</button>`
        : '<span class="ids-note">Nobody is told about serious findings.</span> <button type="button" data-alerts>Set up alerts</button>'}</p>` : ''}
      ${s.enabled && s.worked ? `<p><small>Last proof that the engine for the copy detects: ${ago(s.worked)}. Every minute it has to find a harmless test.${s.memory ? ` It may use ${Math.round(s.memory/1024)} GB of memory.` : ''}</small></p>` : ''}
      ${s.state==='running' ? `<p><small>To try it, open <a href="https://stratum-detection-test.example.com" target="_blank" rel="noopener">stratum-detection-test.example.com</a> on a computer behind the firewall. A match shows here within two minutes. The site does not exist, and that is fine: the question for its name is enough.</small></p>` : ''}
      ${s.notes.map(n => `<p class="ids-note">${esc(n)}</p>`).join('')}
</article>`;
  }

  const choice = now_ => `<fieldset class="ids-presets"><legend>What should this page show?</legend>${Object.entries(presets).map(([k,[name,text]]) => `<label><input type="radio" name="preset" value="${k}" ${k===now_ ? 'checked' : ''}><span><b>${name}</b><small>${text}</small></span></label>`).join('')}</fieldset>`;
  function turn(s) {
    if (s.enabled) return opUI.panel('Turn off intrusion detection · '+s.site,`<p>Logs and traffic at ${esc(s.site)} are no longer compared with rules. Findings so far stay until they are too old.</p><footer>${opUI.action('Turn off',true)}</footer>`,
      async () => { await api('intrusion/settings',{site:s.site,enabled:false}); $('guide').close(); again(true) });
    const tell = !s.alerts.on.length && s.alerts.ready.length;
    opUI.panel('Turn on intrusion detection · '+s.site,`<p>Stratum looks for malware, fake sign-in pages and attacks in what this site's firewall sends: its logs, and a copy of the traffic if there is one. When it finds something, this page says what happened and what to do.</p>
      ${choice(s.preset)}
      ${tell ? `<label class="inline"><input type="checkbox" name="alert" checked> Tell me about serious findings by ${esc(ways(s.alerts.ready))}, like this site's other alerts</label>` : ''}
      <p><small>It warns and blocks nothing, because it only sees copies. Comparing logs needs nothing more. The engine for a copy of the traffic runs beside the Stratum Sensor and needs about 1 GB of free memory there, or a computer with 4 processor cores and 8 GB for a busy network. Stratum keeps the rule, the client, the site and the time. The content stays at the site.</small></p><footer>${opUI.action('Turn on',true)}</footer>`,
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
  // Sites where something arrives, or did. The others wait for a firewall, which is no fault.
  const used = list => list.sites.filter(s => s.enabled && s.state!=='setup');
  // The first thing to see: does anything arrive, and is it compared?
  function pulse(list) {
    const on = list.sites.filter(s => s.enabled);
    if (!on.length) return '';
    const sum = k => on.reduce((n,s) => n+lastHour(s,k),0), lines = sum(1), flows = sum(3);
    const last = Math.max(0,...on.map(s => Math.max(s.logs.at || 0,s.copy.used && s.copy.at || 0)));
    const now_ = on.some(s => s.state==='running' || s.logs.state==='running' || s.logs.state==='partial' || ['running','partial'].includes(s.copy.state));
    const what = [lines && plural(lines,'log line'),flows && plural(flows,'connection')].filter(Boolean).join(' and ');
    const text = !last ? 'Nothing has arrived from a firewall yet, so nothing is checked.' : now_
      ? `${what ? `${what} checked in the last hour` : 'Checking what arrives'}${flows && list.rules.count ? `, with ${formatCount(list.rules.count)} rules` : list.rules.names ? `, against ${formatCount(list.rules.names)} known bad sites and addresses` : ''}.`
      : 'Nothing is being checked right now.';
    return `<div class="ids-pulse ${now_ ? 'ids-on' : ''}" role="status"><i></i><p><strong>${now_ ? 'Receiving and checking' : last ? 'Nothing arrives' : 'Waiting for a firewall'}</strong> ${esc(text)}${last ? ` <small>Last received ${since(last)}</small>` : ''}</p></div>`;
  }

  // What the page must not hide: sites without detection now, and times without it.
  function health(d,list) {
    const on = used(list), bad = on.filter(s => s.state!=='running');
    const gaps = d.gaps.filter(g => g.ended);
    if (!on.length) return '';
    // Not installed yet is a step to do, not a fault.
    const fresh = s => s.state==='command' && !s.worked;
    const now_ = bad.map(s => {
      const g = d.gaps.find(x => !x.ended && x.site===s.site);
      const text = fresh(s) ? 'One step is left. It is described under Where it runs.' : s.text;
      return `<p><b>${esc(s.site)}</b> ${esc(text)}${g ? ` The copy of the traffic has not been compared since ${esc(clock(g.began))}.` : ''}</p>`;
    }).join('');
    const failing = bad.some(s => !['starting','partial'].includes(s.state) && !fresh(s));
    return `${bad.length ? `<div class="ids-health ${failing ? 'bad' : 'part'}" role="status"><strong>${bad.every(s => s.state==='quiet') ? 'Nothing arrives from the firewall' : failing ? 'Intrusion detection is not working' : bad.every(fresh) ? 'Almost ready' : bad.every(s => s.state==='starting') ? 'Intrusion detection is starting' : 'Intrusion detection does not see everything'}</strong>${now_}</div>` : ''}
      ${gaps.length ? `<details class="ids-gaps"><summary>${gaps.length===1 ? 'One time' : gaps.length+' times'} without comparing the copy of the traffic in this period</summary><ul>${gaps.map(g => `<li><b>${esc(g.site)}</b> ${esc(clock(g.began))} to ${esc(clock(g.ended))}: ${esc(g.why)}.</li>`).join('')}</ul></details>` : ''}`;
  }

  // One line that says how things are, before any detail.
  function verdict(d,list) {
    const on = used(list), works = on.filter(s => s.state==='running');
    if (state.view || !on.length) return '';
    const {high,medium,low} = d.counts, other = medium+low;
    const [tone,title,text] = high ? ['bad',`${things(high)} need${high===1 ? 's' : ''} you today`,'Start with the first one below and follow its steps.'+(other ? ` ${other===1 ? 'One more' : formatCount(other)+' more'} can wait until you have time.` : '')]
      : medium ? ['part',`${things(medium)} to look into`,'Not urgent. Follow the steps when you have time this week.']
      : works.length < on.length || !works.length ? [] : ['good','Nothing needs you',`${works.length===1 ? '1 site is' : `${works.length} sites are`} watched${d.gaps.some(g => g.ended) ? ', apart from the times above' : ', and what arrived was compared'}.`];
    return title ? `<div class="ids-verdict ${tone}" role="status"><strong>${title}</strong><p>${text}</p></div>` : '';
  }

  function quiet(d,list) {
    const on = used(list), works = on.filter(s => s.state==='running');
    if (state.view==='handled') return 'Nothing was marked as handled in this period.';
    if (!on.length) return list.sites.some(s => s.enabled) ? 'Nothing has arrived from a firewall yet. This does not mean that all is well.' : 'Nothing is compared yet. Turn it on for a site below.';
    if (state.severity && Object.values(d.counts).some(Boolean)) return 'Nothing of this severity in this period.';
    if (works.length < on.length) return 'Nothing found, but not everything was compared. This does not mean that all is well.';
    return d.gaps.length ? 'Nothing found in the times when traffic was compared.' : `Working, and nothing found. What arrived was compared${on.length > 1 ? ` at ${on.length} sites` : ''}.`;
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
      : r.error ? `The download failed: ${r.error}. It is tried again every few minutes.` : 'The Emerging Threats Open rules are being downloaded. This takes a minute.';
    return `<article class="flow-site"><p>${esc(shared)}</p><div class="op-row"><b>Your own rules</b>${list.whole ? '<button type="button" data-add>Add a rule</button>' : ''}</div>
      ${rows.length ? `<div class="ids-own">${table(['Severity','Rule','Changed',''],rows)}</div>` : '<p>None yet.</p>'}</article>`;
  }

  // docs/intrusion-detection.md lists the vendor pages these commands come from.
  const names = `config webfilter profile
    edit "<your-profile>"
        set log-all-url enable
    next
end
config dnsfilter profile
    edit "<your-profile>"
        set log-all-domain enable
    next
end
config firewall policy
    edit <policy-id>
        set logtraffic all
    next
end`;
  const span = `config system virtual-switch
    edit "<switch-name>"
        set span enable
        set span-source-port "<port-of-your-clients>"
        set span-dest-port "<port-to-the-connector>"
        set span-direction both
    next
end`;
  const erspan = `config switch mirror
    edit "stratum"
        set mode ERSPAN-auto
        set erspan-collector-ip <connector-address>
        set src-ingress "<port-to-the-firewall>"
        set src-egress "<port-to-the-firewall>"
        set status active
    next
end`;
  const intakeOffer = '<p><b>A copy of the traffic</b> also finds attacks and malware by what they send. That is part of the plugin <b>Stratum Intake</b>. <button type="button" class="link" data-plugins>Open Plugins</button></p>';
  const block = text => `<pre><code>${esc(text)}</code></pre>`;
  const guide = list => `<details class="flow-site dec-guide" data-keep="guide" ${state.open.has('guide') || !state.shut.has('guide') && list.sites.length && !used(list).length ? 'open' : ''}><summary>What the firewall should send</summary>
      <p><b>1. Its logs.</b> Send them to the site's Stratum Sensor, as <button type="button" class="link" data-firewalls>Firewall logs</button> describes. Detection starts by itself. It finds computers that ask for or connect to sites and addresses that are known to be bad.</p>
      <p>It can only compare names that the firewall logs. On a FortiGate, use a web filter and a DNS filter profile in the policy of your clients and have them log everything, not only what they block:</p>${block(names)}
      ${!list.sites.some(s => s.intake) ? intakeOffer : `<p><b>2. A copy of the traffic</b>, if you want more. This also finds attacks and malware by what they send. It needs nothing from the firewall, so it also works with one that sends no logs. Install the engine once with the line under Copy of the traffic. Then choose Copy the firewall's port there: Stratum sets up the port mirror (SPAN) on the switch, or shows the steps for it. Any spare network card of the Stratum Sensor's computer works, and nothing has to be decrypted.</p>
      <p>A FortiSwitch can send the copy over the network, without a cable of its own. On the switch:</p>${block(erspan)}
      <p>A FortiGate can mirror a port of its built-in switch. Both ports have to belong to that switch, and not every model can do this:</p>${block(span)}
      <p><small>A mirror copies everything on that port. Give it a path that can carry as much. Stratum changes nothing on the firewall, and on a switch only what you review and apply.</small></p>`}</details>`;

  const ignored = list => !list.ignored.length ? '' : `<h2>Marked as normal</h2><article class="flow-site">${table(['Rule','For','Since',''],list.ignored.map(i => [`${esc(i.name)}${i.note ? `<small>${esc(i.note)}</small>` : ''}`,
    esc([i.client || 'Every client',i.site || 'every site'].join(' at ')),`${esc(date(i.created))}<small>${esc(i.actor)}</small>`,i.site || list.whole ? `<button type="button" data-unignore="${esc(i.id)}">No longer normal</button>` : '']))}</article>`;

  async function page(root,current) {
    if (preview()) { root.innerHTML = demoOnly('Intrusion detection','This needs a Stratum server, a Stratum Sensor and a firewall that sends it logs or a copy of the traffic.'); return }
    const {list,data} = await load();
    if (!current()) return;
    const key = JSON.stringify([list,data,state.hours,state.severity,state.view]);
    if (root.key===key && root.children.length) return;
    root.key = key;
    root.innerHTML = `${pulse(list)}${health(data,list)}${verdict(data,list)}${found(data,list)}<h2>Where it runs</h2>${list.sites.map(siteBlock).join('') || '<p>Add a site with a Stratum Sensor first.</p>'}${guide(list)}${ignored(list)}<details class="ids-expert" data-keep="expert" ${state.open.has('expert') || list.own.some(r => r.refused) ? 'open' : ''}><summary>Rules, for specialists</summary>${own(list)}</details>`;
    const on = (selector,act) => root.querySelectorAll(selector).forEach(e => { e.onclick = () => act(e) });
    const show = change => { Object.assign(state,change); again() };
    on('[data-severity]',e => show({severity:e.dataset.severity}));
    on('[data-hours]',e => show({hours:Number(e.dataset.hours)}));
    on('[data-turn]',e => turn(list.sites.find(s => s.site===e.dataset.turn)));
    on('[data-firewalls]',() => navigate('firewall'));
    on('[data-plugins]',() => navigate('plugins'));
    on('[data-span]',e => portMirror.open(e.dataset.span,() => again(true)));
    on('[data-mirror]',async e => { const s = list.sites.find(x => x.site===e.dataset.mirror); e.disabled = true; await api('intrusion/settings',{site:s.site,enabled:true,mirror:!s.copy.used}); again(true) });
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
  // One line on the Features tab of a connector (connector_features.js).
  connectorFeatures.add({key:'intrusion', page:'intrusion', name:'Intrusion detection', line:'Compares the firewall\'s logs with known attacks, and a copy of its traffic too with the plugin Stratum Intake.',
    async state(name) {
      const s = (await api('intrusion?site='+encodeURIComponent(name))).sites.find(x => x.site===name);
      return s ? {badge:badges[s.state] || badges.failed, text:s.enabled ? s.text : '', actions:[[s.enabled ? 'Turn off' : 'Turn on',() => turn(s),!s.enabled],
        ...(s.intake ? [] : [['Add Stratum Intake',() => pluginsView.add('intake')]])]} : null;
    }});
  // What is open in the last 24 hours, which is what the marks in the menu are about.
  const focus = () => { Object.assign(state,{hours:24,severity:'',view:''}); held.at = 0; $('operations-view').key = null };
  return {page,focus};
})();
operationsPages.intrusion = intrusionView.page;
