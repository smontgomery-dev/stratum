'use strict';

// Security › DNS lookups (dns_lookups.py): which client asked a Windows DNS server for which
// name, read by the DHCP/DNS agent there, and the names that are on a threat list. The page is
// for administrators: who looks up what is personal.
const dnsLookups = (() => {
  const esc = escapeText;
  const periods = [[1,'1 hour'],[24,'24 hours'],[168,'7 days'],[720,'30 days']];
  const state = {hours:24,words:'',client:null,own:false,failed:false,expected:false,note:''};
  const plural = (n,one,many = one+'s') => `${formatCount(n)} ${n===1 ? one : many}`;
  const mono = v => `<span class="mono">${esc(v)}</span>`;
  const table = (head,rows) => `<div class="table-scroll"><table class="hist-table"><thead><tr>${head.map(h => `<th>${h}</th>`).join('')}</tr></thead><tbody>${rows.map(r => `<tr>${r.map(c => `<td>${c}</td>`).join('')}</tr>`).join('')}</tbody></table></div>`;
  const seen = at => { const s = Math.max(0,now()-at); return `<span title="${esc(date(at))}">${s < 120 ? 'just now' : s < 5400 ? Math.round(s/60)+' min ago' : s < 172800 ? Math.round(s/3600)+' h ago' : Math.round(s/86400)+' days ago'}</span>` };
  const tones = {high:'error',medium:'partial',low:'stale'}, words = {high:'Serious',medium:'Medium',low:'Low'};
  const every = () => !$('site').value;
  // Every client on the page can be opened: its place in this list is on its button.
  let people = [];
  const client = r => {
    people.push({site:r.site,ip:r.client,mac:r.mac,name:r.called});
    return `<button type="button" class="link" data-client="${people.length-1}">${esc(r.called || r.client)}</button><small>${esc([r.called ? r.client : '',every() ? r.site : ''].filter(Boolean).join(' · '))}</small>`;
  };
  const name = value => `<button type="button" class="link mono dns-name" data-words="${esc(value.replace(/^\*\./,''))}" title="Show who asked for it">${esc(value)}</button>`;

  let held = {key:'',at:0,data:null};
  let log = {key:'',rows:[],total:0,capped:false,next:null,error:''};
  function again(fresh) {
    if (fresh) { held.at = 0; log.key = '' }
    $('operations-view').key = null;
    return showOperation();
  }
  const query = () => ({site:$('site').value,hours:state.hours,words:state.words,client:state.client?.ip || '',mac:state.client?.mac || '',own:state.own,failed:state.failed});
  async function load() {
    const site = $('site').value, key = JSON.stringify([tenant,site,state.hours]);
    const soon = held.data?.servers.some(s => s.state==='starting');
    if (held.key!==key || Date.now()-held.at >= (soon ? 10000 : 60000)) {
      held = {key,at:Date.now(),data:await api('dns-lookups?hours='+state.hours+(site ? '&site='+encodeURIComponent(site) : ''))};
      log.key = '';
    }
    const ask = query(), asked = JSON.stringify([tenant,ask]);
    if (log.key!==asked) {
      const pages = await api('dns-lookups/log',ask);
      log = {key:asked,...pages};
    }
    return held.data;
  }

  // ------------------------------------------------------------ findings

  function finding(x) {
    const lists = [...new Map(x.lists.map(l => [l.name,l])).values()];
    const why = lists.map(l => `${esc(l.name)}: ${esc(l.category)}${l.label ? ` (${esc(l.label)})` : ''}`).join('<br>');
    const never = x.failed >= x.hits;
    const about = x.relay ? 'This is a DNS server. It passes on what other computers ask, so one of its own clients asked for this name.'
      : x.address ? `The name itself is not listed, but it points to ${esc(x.address)}, which is. Harmless names can share an address with bad ones.`
      : never ? 'The DNS server gave no address, so this client did not reach it this way. Something on it still asked.'
      : 'The client got an address and may have connected. Check it for malware.';
    const target = {site:x.site,mac:x.mac,ip:x.client,name:x.called};
    const hold = !x.relay && !x.expected && quarantineView.can(target);
    return [`<span class="badge ${x.expected ? 'stale' : tones[x.severity]}">${x.expected ? 'Expected' : words[x.severity]}</span>`,
      `${name(x.name)}<small>${why}</small>`,
      client(x),
      `${plural(x.hits,'time')}<small>${about}</small>`,
      seen(x.last_seen),
      `<div class="drill-row-actions">${hold ? `<button type="button" data-hold="${esc(x.id)}">Quarantine</button>` : ''}<button type="button" data-expect="${esc(x.id)}">${x.expected ? 'Watch again' : 'Mark as expected'}</button></div>${x.expected && (x.note || x.expected_by) ? `<small>${esc([x.expected_by,x.note].filter(Boolean).join(': '))}</small>` : ''}`];
  }
  const head = ['','Name','Client','Lookups','Last seen',''];
  function findings(d) {
    const open = d.threats.filter(x => !x.expected), fine = d.threats.filter(x => x.expected);
    const reading = d.servers.some(s => s.state==='reading');
    return `<section class="panel"><div class="panel-title"><h2>Malicious names</h2></div>
      ${state.note ? `<p class="wclient-meta" role="status">${esc(state.note)}</p>` : ''}
      ${open.length ? table(head,open.map(finding)) : `<p class="wclient-meta">${!d.feeds ? 'Threat lists are turned off on this server, so names are not compared with them.' : d.total.hits ? 'No client asked for a name on a threat list in this period.' : reading ? 'Nothing was looked up in this period.' : noAgent(d) ? 'This page is filled by the DHCP/DNS agent, and there is none here yet.' : 'No lookups have arrived, so nothing was compared yet.'}</p>`}
      ${fine.length ? `<details class="ip-group" data-keep="expected" ${state.expected ? 'open' : ''}><summary>Marked as expected <b>${formatCount(fine.length)}</b></summary>${table(head,fine.map(finding))}</details>` : ''}</section>`;
  }

  // ------------------------------------------------------------ servers

  const badges = {reading:['online','Reading'],starting:['pending','Starting'],failed:['error','Not reading'],quiet:['error','Agent is quiet'],off:['stale','Off']};
  const says = s => ({reading:'Reads every lookup.'+(s.lost ? ` Windows had no room for ${plural(s.lost,'event')}, so counts are a little low.` : ''),
    starting:'The agent updates itself first and then starts, usually within minutes. Nothing to do on the server.',
    failed:s.text || 'The agent could not start reading.',
    quiet:'The agent has not reported lately. Check it under Sites › DHCP/DNS agents.',
    off:'Lookups at this server are not read.'}[s.state]);
  // Lookups in a firewall's log are on other pages, so an empty page here does not mean they are lost.
  const fromFirewall = d => noAgent(d) && d.firewall?.hits ? `<p class="wclient-meta"><b>The firewall's log has ${plural(d.firewall.hits,'lookup')} in this period.</b> Those are compared with the threat lists too, but they are under Firewall logs › DNS, not here. Matches show under Threat intelligence.</p>` : '';
  const noAgent = d => !d.servers.some(s => s.state!=='none');
  function servers(d) {
    const list = d.servers.filter(s => s.state!=='none');
    const setup = '<button type="button" data-agents>DHCP/DNS agents</button>';
    return `<section class="panel"><div class="panel-title"><h2>DNS servers</h2>${setup}</div>
      ${list.length ? table(['Server','Status','',''],list.map(s => [`<b>${esc(s.name)}</b><small>${esc([s.address,every() ? s.site : ''].filter(Boolean).join(' · '))}</small>`,
        `<span class="badge ${badges[s.state][0]}">${badges[s.state][1]}</span>`,esc(says(s)),
        `<div class="drill-row-actions"><button type="button" data-switch="${esc(s.id)}">${s.state==='off' ? 'Turn on' : 'Turn off'}</button><button type="button" data-clear="${esc(s.id)}">Delete stored data</button></div>`]))
        : `<p class="wclient-meta">Lookups are read on Windows DNS servers that have a DHCP/DNS agent, and ${every() ? 'no site has one' : 'this site has none'} yet. Add an agent on each DNS server your clients use.</p>`}
      ${fromFirewall(d)}
      <p class="wclient-meta">A client that uses another DNS server, or encrypted DNS in its browser, does not show here. Lookups are kept for ${plural(d.days,'day')} and only administrators see them.</p></section>`;
  }

  // ------------------------------------------------------------ figures

  function figures(d) {
    const t = d.total;
    if (!t.hits) return '';
    const facts = historyView.facts([['Lookups',formatCount(t.hits),t.failed ? `${formatCount(t.failed)} without an answer` : ''],['Clients',formatCount(t.clients)],['Different names',formatCount(t.names)],
      ['Malicious names',formatCount(new Set(d.threats.filter(x => !x.expected).map(x => x.name)).size)]]);
    const chart = historyView.chart(d.timeline,range(d),{title:'DNS lookups',format:formatCount,lines:[{key:'failed',name:'Without an answer',tone:'out'},{key:'hits',name:'Lookups',tone:'in'}]});
    return `${facts}${chart}<div class="flow-tables"><h3>Most used names</h3>${table(['Name','Clients','Lookups'],d.names.map(r => [name(r.name),formatCount(r.clients),formatCount(r.hits)]))}
      <h3>Most active clients</h3>${table(['Client','Different names','Lookups'],d.clients.map(r => [client(r)+(r.relay ? '<small>DNS server: asks for its own clients</small>' : ''),formatCount(r.names),formatCount(r.hits)]))}</div>`;
  }
  const range = d => ({start:d.since-d.since%d.width,end:Math.max(d.until,d.since+d.width),step:d.width});

  function lookups() {
    const rows = log.rows.map(r => [seen(r.last_seen),client(r),
      `${name(r.name)}${r.listed ? ' <span class="badge error">On a threat list</span>' : ''}${r.name.startsWith('*.') ? '<small>Many different names under this domain, counted together</small>' : ''}`,
      esc(r.types.replaceAll(',',', ')),
      `${formatCount(r.hits)}${r.failed ? `<small>${r.failed >= r.hits ? 'No answer' : formatCount(r.failed)+' without an answer'}</small>` : ''}`,esc(r.server || '')]);
    const some = state.words || state.client || state.failed;
    return `<section class="panel"><div class="panel-title"><h2>All lookups</h2></div>
      <form class="dns-search" role="search"><input type="search" name="words" maxlength="120" value="${esc(state.words)}" placeholder="Name, client or address" aria-label="Search lookups"><button type="submit">Search</button>
        <label class="inline"><input type="checkbox" name="failed" ${state.failed ? 'checked' : ''}> Without an answer</label>
        <label class="inline"><input type="checkbox" name="own" ${state.own ? 'checked' : ''}> Also your own domains</label></form>
      ${state.client ? `<div class="op-row flow-filters"><span>Showing only</span><button type="button" data-drop>${esc(state.client.name || state.client.ip || state.client.mac)} ${icon('close')}</button></div>` : ''}
      ${rows.length ? `${table(['Last seen','Client','Name','Type','Lookups','Server'],rows)}<p class="wclient-meta">${formatCount(log.rows.length)} of ${formatCount(log.total)}${log.capped ? ' or more' : ''}. One line per client, name and hour.${log.next!==null ? ' <button type="button" class="link" data-more>Show more</button>' : ''}</p>`
        : `<p class="wclient-meta">${some ? 'Nothing matches in this period.' : noAgent(held.data) ? 'No DHCP/DNS agent reports lookups here.' : 'No lookups in this period.'}</p>`}</section>`;
  }

  // ------------------------------------------------------------ page

  async function page(root,current) {
    if (preview()) { root.innerHTML = demoOnly('DNS lookups','This needs a Stratum server and a DHCP/DNS agent on a Windows DNS server.'); return }
    const [d,blocking] = await Promise.all([load(),dnsBlocking.load()]);
    if (!current()) return;
    const count = $('dns-count'), bad = new Set(d.threats.filter(x => !x.expected).map(x => x.name)).size;
    count.hidden = !bad;
    count.textContent = String(bad);
    count.title = plural(bad,'malicious name');
    const key = JSON.stringify([{...d,until:0},{...blocking,generated:0},log,state,$('site').value]);
    if (root.key===key && root.children.length) return;
    // A search being typed is not thrown away by the page's own refresh.
    const typed = root.querySelector('.dns-search [name=words]');
    if (typed && document.activeElement===typed && typed.value.trim()!==state.words) return;
    root.key = key;
    people = [];
    const working = d.servers.some(s => s.state==='reading');
    root.innerHTML = `<div class="dns-lookups">${working ? '' : servers(d)}
      <div class="hist-head"><span></span><div class="segmented" role="group" aria-label="Period">${periods.filter(([h]) => h <= Math.max(24,24*d.days)).map(([h,t]) => `<button type="button" data-hours="${h}" aria-pressed="${h===state.hours}">${t}</button>`).join('')}</div></div>
      ${findings(d)}${dnsBlocking.html(blocking)}
      ${d.total.hits ? `<section class="panel hist flows">${figures(d)}</section>` : ''}
      ${lookups()}${working ? servers(d) : ''}</div>`;
    const box = root.querySelector('.hist-chart');
    if (box) historyView.hover(box,d.timeline,range(d),p => [['Lookups',formatCount(p.hits)],['Without an answer',formatCount(p.failed)]]);
    dnsBlocking.bind(root,blocking);
    const on = (selector,event,act) => root.querySelectorAll(selector).forEach(e => { e[event] = x => act(e,x) });
    const show = change => { Object.assign(state,change); return again() };
    on('[data-hours]','onclick',e => show({hours:Number(e.dataset.hours)}));
    on('[data-client]','onclick',e => clientDetail.openFor(people[Number(e.dataset.client)]));
    on('[data-words]','onclick',async e => { await show({words:e.dataset.words,client:null}); root.querySelector('.dns-search')?.scrollIntoView({block:'start',behavior:'smooth'}) });
    on('[data-drop]','onclick',() => show({client:null}));
    on('.dns-search','onsubmit',(e,x) => { x.preventDefault(); e.words.blur(); show({words:e.words.value.trim()}) });
    on('.dns-search [type=checkbox]','onchange',e => show({[e.name]:e.checked}));
    on('[data-keep]','ontoggle',e => { state.expected = e.open });
    on('[data-agents]','onclick',() => clientDetail.manage($('site').value));
    on('[data-more]','onclick',async e => {
      e.disabled = true;
      const asked = log.key;
      try {
        const next = await api('dns-lookups/log',{...query(),offset:log.next});
        if (log.key===asked) log = {...log,rows:[...log.rows,...next.rows],next:next.next};
      } catch (error) { state.note = error.message }
      again();
    });
    on('[data-hold]','onclick',e => { const x = d.threats.find(t => t.id===e.dataset.hold); quarantineView.open({site:x.site,mac:x.mac,ip:x.client,name:x.called}) });
    on('[data-expect]','onclick',e => expect(d.threats.find(t => t.id===e.dataset.expect),e));
    on('[data-switch]','onclick',e => turn(d.servers.find(s => s.id===e.dataset.switch)));
    on('[data-clear]','onclick',e => clear(d.servers.find(s => s.id===e.dataset.clear)));
  }
  const done = () => { $('guide').close(); state.note = ''; again(true) };

  async function expect(x,button) {
    if (x.expected) {
      button.disabled = true;
      try { await api('dns-lookups/threats/'+encodeURIComponent(x.id),{expected:false}); state.note = '' } catch (error) { state.note = error.message }
      return again(true);
    }
    opUI.panel('Expected: '+x.name,`<p>Lookups of this name by ${esc(x.called || x.client)} raise no alert and no recommendation any more. Other clients are still watched.</p>
      <label>Why? <input name="note" maxlength="200" autocomplete="off" placeholder="Optional, for example: security test"></label><footer>${opUI.action('Mark as expected',true)}</footer>`,
      async v => { await api('dns-lookups/threats/'+encodeURIComponent(x.id),{expected:true,note:v.note || ''}); done() });
  }
  function turn(s) {
    const off = s.state!=='off';
    opUI.panel(`${off ? 'Stop reading' : 'Read'} DNS lookups · ${s.name}`,`<p>${off ? 'The agent stops within a few minutes. What is stored stays until it is too old, or until you delete it.'
      : 'The agent on this server reads which client asks for which name, and Stratum compares the names with its threat lists. No setting of the DNS server is changed. Tell the people who use this network if your rules ask for it.'}</p><footer>${opUI.action(off ? 'Turn off' : 'Turn on',true)}</footer>`,
      async () => { await api('dns-lookups/servers/'+encodeURIComponent(s.id),{enabled:!off}); done() });
  }
  function clear(s) {
    opUI.panel('Delete stored lookups · '+s.name,`<p>This deletes every stored lookup and finding of ${esc(s.name)}. Reading goes on if it is turned on.</p><footer>${opUI.action('Delete',true)}</footer>`,
      async () => { await api('dns-lookups/servers/'+encodeURIComponent(s.id)+'/clear',{}); done() });
  }
  // From a client's profile: only this client.
  function of(who) {
    Object.assign(state,{client:who,words:'',failed:false});
    held.at = 0;
    log.key = '';
    navigate('dnslookups');
  }
  return {page,of};
})();
operationsPages.dnslookups = dnsLookups.page;
