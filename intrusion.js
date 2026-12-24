'use strict';

// Security › Intrusion detection: matches of detection rules in the decrypted copy that a
// firewall sends to a site connector. The engine (Suricata) runs beside the connector;
// intrusion.py keeps the rules and the matches. A match names the rule, the client and the
// site, never the content.
const intrusionView = (() => {
  const esc = escapeText;
  const periods = [[1,'1 hour'],[24,'24 hours'],[168,'7 days'],[720,'30 days']];
  const state = {hours:24,severity:''};
  const table = (head,rows) => `<div class="table-scroll"><table class="hist-table"><thead><tr>${head.map(h => `<th>${h}</th>`).join('')}</tr></thead><tbody>${rows.map(r => `<tr>${r.map(c => `<td>${c}</td>`).join('')}</tr>`).join('')}</tbody></table></div>`;
  const ago = at => { const s = Math.max(0,now()-at); return s < 120 ? 'just now' : s < 5400 ? Math.round(s/60)+' min ago' : s < 172800 ? Math.round(s/3600)+' h ago' : date(at) };
  const tones = {high:'error',medium:'partial',low:'stale'}, words = {high:'Serious',medium:'Medium',low:'Low'};
  const badge = v => `<span class="badge ${tones[v]}">${words[v]}</span>`;
  const badges = {running:['online','Running'],partial:['partial','Overloaded'],quiet:['partial','No traffic'],starting:['stale','Starting'],waiting:['pending','Waiting'],command:['partial','One step left'],failed:['error','Not running'],needs:['stale','Off'],off:['stale','Off']};

  let held = {key:'',at:0,list:null,data:null};
  function again(fresh) {
    if (fresh) held.at = 0;
    $('operations-view').key = null;
    showOperation();
  }
  async function load() {
    const site = $('site').value, key = JSON.stringify([tenant,site,state.hours]);
    const soon = held.list?.sites.some(s => s.state==='starting');
    if (held.key===key && Date.now()-held.at < (soon ? 5000 : 30000)) return held;
    const q = site ? 'site='+encodeURIComponent(site) : '';
    const [list,data] = await Promise.all([api('intrusion'+(q ? '?'+q : '')),api('intrusion/matches?hours='+state.hours+(q ? '&'+q : ''))]);
    return held = {key,at:Date.now(),list,data};
  }

  function siteBlock(s) {
    const [tone,word] = badges[s.state] || badges.failed;
    const button = s.state==='needs' ? '<button type="button" data-open-decrypted>Open Decrypted traffic</button>'
      : `<button type="button" data-turn="${esc(s.site)}" class="${s.enabled ? '' : 'primary'}">${s.enabled ? 'Turn off' : 'Turn on'}</button>`;
    return `<article class="flow-site"><div class="op-row"><b>${esc(s.site)}</b><span class="badge ${tone}">${word}</span>${button}</div>
      <p>${esc(s.text)}${s.enabled && s.connector ? ` <small>${esc(s.connector)}</small>` : ''}</p>
      ${s.enabled && s.worked ? `<p><small>Last proof that it detects: ${ago(s.worked)}. Every minute it has to find a harmless test.</small></p>` : ''}
      ${s.state==='running' ? `<p><small>To try it, open <a href="https://example.com/stratum-detection-test" target="_blank" rel="noopener">example.com/stratum-detection-test</a> on a computer behind the firewall. A match shows here within two minutes. The address itself does not exist, and that is fine.</small></p>` : ''}
      ${s.notes.map(n => `<p class="ids-note">${esc(n)}</p>`).join('')}
      ${s.command ? `<div class="cap-command"><code>${esc(s.command)}</code><button type="button" data-copy>Copy</button></div>` : ''}</article>`;
  }

  function turn(s) {
    if (s.enabled) return opUI.panel('Turn off intrusion detection · '+s.site,`<p>Traffic at ${esc(s.site)} is no longer compared with rules. Matches so far stay until they are too old.</p><footer>${opUI.action('Turn off',true)}</footer>`,
      async () => { await api('intrusion/settings',{site:s.site,enabled:false}); $('guide').close(); again(true) });
    opUI.panel('Turn on intrusion detection · '+s.site,`<p>Suricata compares this site's decrypted traffic with the free Emerging Threats Open rules and with your own rules. It runs beside the connector and needs about 1 GB of free memory there.</p>
      <p>Stratum keeps the rule, the client, the site and the time of a match. The content that matched stays at the site and is not stored.</p>
      <p>A match is a warning. The traffic is a copy, so nothing is blocked.</p><footer>${opUI.action('Turn on',true)}</footer>`,
      async () => { await api('intrusion/settings',{site:s.site,enabled:true}); $('guide').close(); again(true) });
  }

  function ignore(r) {
    const name = r.client_name || r.client;
    opUI.panel('Ignore this rule',`<p><b>${esc(r.name)}</b></p>
      <label>Ignore it for<select name="scope">${opUI.options([['client',`${name} at ${r.site}`],['site',`Every client at ${r.site}`],...(held.list.whole ? [['all','Every client at every site']] : [])],'client')}</select></label>
      <label>Why? <input name="note" maxlength="300" autocomplete="off" placeholder="Optional"></label>
      <p>Its matches are hidden, and they raise no alert and no quarantine recommendation. You can undo this below.</p><footer>${opUI.action('Ignore',true)}</footer>`,
      async v => {
        await api('intrusion/ignored',{sid:r.sid,site:v.scope==='all' ? '' : r.site,client:v.scope==='client' ? r.client : '',note:v.note || ''});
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
    const now_ = bad.map(s => {
      const g = d.gaps.find(x => !x.ended && x.site===s.site);
      return `<p><b>${esc(s.site)}</b> ${esc(s.text)}${g ? ` Nothing has been compared since ${esc(clock(g.began))}.` : ''}</p>`;
    }).join('');
    const failing = bad.some(s => !['starting','quiet','partial'].includes(s.state));
    return `${bad.length ? `<div class="ids-health ${failing ? 'bad' : 'part'}" role="status"><strong>${failing ? 'Intrusion detection is not working' : bad.every(s => s.state==='starting') ? 'Intrusion detection is starting' : 'Intrusion detection does not see everything'}</strong>${now_}</div>` : ''}
      ${gaps.length ? `<details class="ids-gaps"><summary>${gaps.length===1 ? 'One time' : gaps.length+' times'} without detection in this period</summary><ul>${gaps.map(g => `<li><b>${esc(g.site)}</b> ${esc(clock(g.began))} to ${esc(clock(g.ended))}: ${esc(g.why)}.</li>`).join('')}</ul></details>` : ''}`;
  }

  function quiet(d,list) {
    const on = list.sites.filter(s => s.enabled), works = on.filter(s => s.state==='running');
    if (!on.length) return 'Nothing is compared yet. Turn it on for a site below.';
    if (state.severity && Object.values(d.counts).some(Boolean)) return 'No matches of this severity in this period.';
    if (works.length < on.length) return 'No matches, but not everything was compared. This does not mean that all is well.';
    return d.gaps.length ? 'No matches in the times when traffic was compared.' : `No matches. All traffic that arrived was compared${on.length > 1 ? ` at ${on.length} sites` : ''}.`;
  }

  function found(d,list) {
    const total = Object.values(d.counts).reduce((a,b) => a+b,0);
    const rows = d.rows.filter(r => !state.severity || r.severity===state.severity);
    const pick = [['','All',total],...Object.entries(words).map(([k,w]) => [k,w,d.counts[k]])];
    const many = !$('site').value && list.sites.length > 1;
    const body = !rows.length ? `<p class="net-quiet">${esc(quiet(d,list))}</p>`
      : table(['Severity','Rule','Client',...(many ? ['Site'] : []),'Seen with','Times','Last',''],rows.map(r => [badge(r.severity),`${esc(r.name)}<small>${r.own ? 'Your rule' : 'Rule '+r.sid}</small>`,
        `${esc(r.client_name || r.client)}${r.client_name ? `<small>${esc(r.client)}</small>` : ''}`,...(many ? [esc(r.site)] : []),`${esc(r.host || '–')}${r.port!==443 ? `<small>Port ${r.port}</small>` : ''}`,formatCount(r.hits),esc(ago(r.last_seen)),`<button type="button" data-ignore="${d.rows.indexOf(r)}">Ignore…</button>`]));
    return `<section class="panel hist flows"><div class="hist-head"><div class="segmented" role="group" aria-label="Severity">${pick.map(([k,w,n]) => `<button type="button" data-severity="${k}" aria-pressed="${k===state.severity}">${w} ${formatCount(n)}</button>`).join('')}</div>
      <div class="segmented" role="group" aria-label="Period">${periods.filter(([h]) => h <= Math.max(24,24*list.days)).map(([h,t]) => `<button type="button" data-hours="${h}" aria-pressed="${h===state.hours}">${t}</button>`).join('')}</div></div>
      <div class="flow-tables ids-found">${body}</div>
      ${d.ignored ? `<p class="net-note">${formatCount(d.ignored)} more ${d.ignored===1 ? 'match is' : 'matches are'} hidden by what you ignore.</p>` : ''}
      ${total > d.rows.length ? `<p class="net-note">The first ${d.rows.length} of ${formatCount(total)}. Choose a shorter period or one site to see the others.</p>` : ''}</section>`;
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

  const ignored = list => !list.ignored.length ? '' : `<h2>Ignored</h2><article class="flow-site">${table(['Rule','For','Since',''],list.ignored.map(i => [`${esc(i.name)}${i.note ? `<small>${esc(i.note)}</small>` : ''}`,
    esc([i.client || 'Every client',i.site || 'every site'].join(' at ')),`${esc(date(i.created))}<small>${esc(i.actor)}</small>`,i.site || list.whole ? `<button type="button" data-unignore="${esc(i.id)}">Stop ignoring</button>` : '']))}</article>`;

  async function page(root,current) {
    if (preview()) { root.innerHTML = demoOnly('Intrusion detection','This needs a Stratum server, a site connector and a firewall that sends it a decrypted copy.'); return }
    const {list,data} = await load();
    if (!current()) return;
    const key = JSON.stringify([list,data,state]);
    if (root.key===key && root.children.length) return;
    root.key = key;
    root.innerHTML = `${health(data,list)}${found(data,list)}<h2>Where it runs</h2>${list.sites.map(siteBlock).join('') || '<p>Add a site with a connector first.</p>'}<h2>Rules</h2>${own(list)}${ignored(list)}`;
    const on = (selector,act) => root.querySelectorAll(selector).forEach(e => { e.onclick = () => act(e) });
    const show = change => { Object.assign(state,change); again() };
    on('[data-severity]',e => show({severity:e.dataset.severity}));
    on('[data-hours]',e => show({hours:Number(e.dataset.hours)}));
    on('[data-turn]',e => turn(list.sites.find(s => s.site===e.dataset.turn)));
    on('[data-open-decrypted]',() => document.querySelector('button[data-page=decrypted]').click());
    on('[data-copy]',async e => { await navigator.clipboard.writeText(e.previousElementSibling.textContent); e.textContent = 'Copied' });
    on('[data-ignore]',e => ignore(data.rows[Number(e.dataset.ignore)]));
    on('[data-add]',() => edit(null));
    on('[data-edit]',e => edit(list.own.find(r => r.sid===Number(e.dataset.edit))));
    on('[data-delete]',e => { const r = list.own.find(x => x.sid===Number(e.dataset.delete)); opUI.panel('Delete rule',`<p>This deletes <b>${esc(r.name)}</b> and its matches.</p><footer>${opUI.action('Delete',true)}</footer>`,
      async () => { await api(`intrusion/rules/${r.sid}/delete`,{}); $('guide').close(); again(true) }) });
    on('[data-unignore]',async e => { e.disabled = true; await api(`intrusion/ignored/${encodeURIComponent(e.dataset.unignore)}/delete`,{}); again(true) });
  }
  return {page};
})();
operationsPages.intrusion = intrusionView.page;
