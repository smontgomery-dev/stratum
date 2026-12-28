'use strict';

// Security › Decrypted traffic: what a firewall's decrypted copy of traffic shows. The
// firewall sends the copy to a network card of a site connector, which adds it up and
// never sends contents (packet_probe.py); the hub stores the sums (decrypted.py). The
// setup steps are for an administrator to run: nothing here contacts the firewall.
const decryptedView = (() => {
  const esc = escapeText;
  const periods = [[1,'1 hour'],[24,'24 hours'],[168,'7 days'],[720,'30 days']];
  const state = {site:'',hours:24,client:'',host:'',vendor:'fortigate'};
  const scaled = n => {
    const units = ['B','KB','MB','GB','TB','PB'];
    let i = 0;
    n = Number(n || 0);
    while (n >= 1000 && i < units.length-1) { n /= 1000; i++ }
    return (i ? n.toFixed(n < 10 ? 1 : 0) : Math.round(n))+' '+units[i];
  };
  const table = (head,rows) => `<div class="table-scroll"><table class="hist-table"><thead><tr>${head.map(h => `<th>${h}</th>`).join('')}</tr></thead><tbody>${rows.map(r => `<tr>${r.map(c => `<td>${c}</td>`).join('')}</tr>`).join('')}</tbody></table></div>`;
  const ago = at => { const s = Math.max(0,now()-at); return s < 120 ? 'just now' : s < 5400 ? Math.round(s/60)+' min ago' : s < 172800 ? Math.round(s/3600)+' h ago' : date(at) };
  const plural = (n,one) => `${formatCount(n)} ${one}${n===1 ? '' : 's'}`;

  // ------------------------------------------------------------ setup
  // docs/decrypted-traffic.md lists the vendor pages these steps come from.
  const vendors = {
    fortigate:['FortiGate',`<ol>
        <li>Pick a free port that belongs to no switch, zone or aggregate. On small models, first remove it from the built-in switch (Network › Interfaces). It needs no address.</li>
        <li>Connect it to the Stratum Sensor's extra card, by its own cable or its own VLAN.</li>
        <li>In Policy &amp; Objects › Firewall Policy, open the policy your clients use to reach the internet. Set SSL inspection to a <b>full (deep) inspection</b> profile, and keep at least one security profile on, such as Web filter.</li>
        <li>Turn on <b>Decrypted traffic mirror</b>, accept Fortinet's terms, press <b>+</b> and choose the free port. Leave the destination MAC address at ff:ff:ff:ff:ff:ff and the traffic source at client.</li></ol>`,
      `config firewall decrypted-traffic-mirror
    edit "Stratum"
        set dstmac ff:ff:ff:ff:ff:ff
        set traffic-type ssl
        set traffic-source client
        set interface "<free-port>"
    next
end
config firewall policy
    edit <policy-id>
        set ssl-ssh-profile "<full-inspection-profile>"
        set decrypted-traffic-mirror "Stratum"
    next
end`],
    paloalto:['Palo Alto',`<ol>
        <li>Get the free <b>Decryption Port Mirror</b> license in Palo Alto's support portal, retrieve it under Device › Licenses, and restart the firewall.</li>
        <li>Device › Setup › Content-ID: turn on <b>Allow forwarding of decrypted content</b>. With several virtual systems, set it per system under Device › Virtual Systems.</li>
        <li>Network › Interfaces › Ethernet: set a free port to the type <b>Decrypt Mirror</b> and connect it to the Stratum Sensor's extra card, by its own cable or its own VLAN.</li>
        <li>Objects › Decryption Profile: choose that port under Decryption Mirroring. <b>Forwarded Only</b> leaves out what a security rule blocks.</li>
        <li>Policies › Decryption: use the profile in a rule whose action is Decrypt, then commit.</li></ol>`,'']
  };

  function guide() {
    const [,steps,commands] = vendors[state.vendor];
    return `<div class="op-row"><div class="segmented" role="group" aria-label="Firewall">${Object.entries(vendors).map(([k,v]) => `<button type="button" data-vendor="${k}" aria-pressed="${k===state.vendor}">${v[0]}</button>`).join('')}</div></div>
      ${steps}${commands ? `<details data-keep="cli"><summary>The same as commands</summary><pre><code>${esc(commands)}</code></pre></details>` : ''}
      <p><small>The copy leaves the firewall readable, so nothing else may be on that cable or VLAN. Clients must trust the firewall's certificate, or their browsers show warnings. Traffic over QUIC (HTTP/3) is not read: block UDP 443 to the internet and browsers use HTTPS instead. Leave banking and health sites out of decryption.</small></p>`;
  }

  const badges = {reading:['online','Reading'],starting:['stale','Starting'],waiting:['pending','Waiting for traffic'],silent:['stale','Quiet'],encrypted:['partial','Still encrypted'],
    command:['partial','One step left'],update:['partial','Update needed'],failed:['error','Not reading'],gone:['error','No Stratum Sensor'],offline:['error','Offline'],off:['stale','Off']};

  function siteBlock(s) {
    const [tone,word] = badges[s.state] || badges.failed, c = s.counts;
    const cards = s.connectors.some(k => k.cards.some(i => !i.own));
    const button = `<button type="button" data-settings="${esc(s.site)}" class="${s.enabled ? '' : 'primary'}">${s.enabled ? 'Settings' : 'Turn on'}</button>`;
    const blocked = s.connectors.filter(k => !k.ready);
    const locked = blocked.some(k => k.reason==='permission'), command = s.command || (!s.enabled && !cards && locked);
    const needs = s.enabled || cards ? '' : !s.connectors.length ? 'This needs a Stratum Sensor on Linux, and this site has none yet.'
      : locked ? 'The Stratum Sensor may not read network cards yet. Run the command below once on its computer.'
      : blocked.length===s.connectors.length ? blocked.every(k => k.reason==='windows') ? 'This needs a Stratum Sensor on Linux. A Stratum Sensor on Windows cannot read network cards.' : 'The Stratum Sensor has not reported its network cards yet. That follows once it runs the current version.'
      : 'The Stratum Sensor needs a second network card, with nothing on it but the cable from the firewall.';
    const figures = s.enabled && c.connections ? `<p><small>Since the reader started: ${plural(c.connections,'connection')}, ${plural(c.requests,'request')}${c.encrypted ? `, ${formatCount(c.encrypted)} still encrypted` : ''}${c.gaps ? `, ${plural(c.gaps,'gap')} in the copy` : ''}${c.dropped ? `, ${plural(c.dropped,'packet')} missed because the computer was busy` : ''}.</small></p>` : '';
    return `<article class="flow-site"><div class="op-row"><b>${esc(s.site)}</b><span class="badge ${tone}">${word}</span>${s.enabled || cards ? button : ''}${s.stored ? `<button type="button" data-clear-site="${esc(s.site)}">Delete stored data</button>` : ''}</div>
      <p>${esc(s.enabled ? s.text : needs || 'Off. Nothing is read.')}${s.enabled && s.connector_name ? ` <small>${esc(s.connector_name)}</small>` : ''}</p>${figures}
      ${command ? `<div class="cap-command"><code>${esc(s.command || state.command)}</code><button type="button" data-copy>Copy</button></div>` : ''}</article>`;
  }

  function settings(s) {
    const {panel,action,options} = opUI;
    const cards = s.connectors.flatMap(k => k.cards.filter(i => !i.own).map(i => [k.id+'|'+i.name,`${i.name}${i.address ? ' · '+i.address : ' · no address'}${i.up ? '' : ' · down'} (${k.name})`,!i.address && i.physical]));
    const chosen = s.connector ? s.connector+'|'+s.interface : (cards.find(c => c[2]) || cards[0])?.[0];
    panel('Decrypted traffic · '+s.site,
      `<label class="inline"><input type="checkbox" name="enabled" checked> Read decrypted traffic at this site</label>
       <label>Network card the firewall's copy arrives on<select name="card">${options(cards.map(c => c.slice(0,2)),chosen)}</select></label>
       <p>Use a card without an address that carries nothing else. Anything on it is read, also ordinary traffic of the computer.</p>
       <label class="inline"><input type="checkbox" name="agreed" ${s.enabled ? 'checked' : ''}> I have the right to inspect this traffic, and the people who use this network were told.</label>
       <p>Stratum keeps who used which site, how much, and findings. It never keeps page addresses, passwords, messages or files. Only administrators see it, and it is deleted after ${state.days} days.</p>
       <footer>${action('Save',true)}</footer>`,
      async values => {
        const [connector,iface] = String(values.card || '').split('|');
        await api('decrypted/settings',{site:s.site,enabled:values.enabled==='on',connector:connector || '',interface:iface || '',agreed:values.agreed==='on'});
        $('guide').close();
        again(true);
      });
  }

  // ------------------------------------------------------------ figures
  const tones = {high:'error',medium:'partial',low:'stale'}, words = {high:'High',medium:'Medium',low:'Low'};
  const pick = (kind,value,text) => `<button type="button" class="link" data-pick="${kind}" data-value="${esc(value)}" title="Show only ${esc(value)}">${text}</button>`;
  const client = (d,address) => `${state.client===address ? esc(d.names[address] || address) : pick('client',address,esc(d.names[address] || address))}${d.names[address] ? `<small>${esc(address)}</small>` : ''}`;
  const host = name => state.host===name ? esc(name) : pick('host',name,esc(name));

  function findings(d) {
    const kinds = [...new Map(d.findings.map(f => [f.kind,f])).values()];
    if (!kinds.length) return `<p class="net-quiet">Nothing to report in this period.${d.feeds ? '' : ' Threat lists are off, so sites are not compared with them.'}</p>`;
    return kinds.map(k => {
      const rows = d.findings.filter(f => f.kind===k.kind), all = d.counts[k.kind];
      return `<details class="dec-kind" data-keep="kind-${k.kind}" ${k.severity==='high' ? 'open' : ''}><summary><span class="badge ${tones[k.severity]}">${words[k.severity]}</span> <b>${esc(k.title)}</b> <small>${formatCount(all)}</small></summary>
        <p>${esc(k.advice)}</p>${table(['Client','Site','Detail',k.kind==='upload' ? 'Sent' : 'Times','Last'],rows.map(f => [client(d,f.client),host(f.host),esc(f.detail || '–'),k.kind==='upload' ? scaled(f.hits) : formatCount(f.hits),esc(ago(f.last_seen))]))}
        ${all > rows.length ? `<p class="net-note">The newest ${rows.length} of ${formatCount(all)}. Choose a client or a site to see the others.</p>` : ''}</details>`;
    }).join('');
  }

  function body(d) {
    const t = d.total;
    if (!t.requests && !t.sent && !t.received && !d.findings.length) return `<p class="net-quiet">No decrypted traffic in this period${state.client || state.host ? ' for this filter' : ''}.</p>`;
    const range = {start:d.since,end:Math.max(d.until,d.since+d.width),step:d.width};
    const points = d.timeline.map(r => ({at:r.at,got:r.received,sent:r.sent}));
    body.chart = {points,range};
    const facts = historyView.facts([['Requests',formatCount(t.requests),t.errors ? `${formatCount(t.errors)} answered with an error` : ''],['Downloaded',scaled(t.received)],['Uploaded',scaled(t.sent)],
      ['Findings',formatCount(Object.values(d.counts).reduce((a,b) => a+b,0))]]);
    const chart = points.length ? historyView.chart(points,range,{title:'Decrypted traffic',format:scaled,lines:[{key:'sent',name:'Uploaded',tone:'out'},{key:'got',name:'Downloaded',tone:'in'}]}) : '';
    const sites = table(['Site','Clients','Requests','Downloaded','Uploaded'],d.hosts.map(r => [r.host ? host(r.host)+(r.kind==='other' ? `<small>Not web traffic, port ${r.port}</small>` : '') : '–',formatCount(r.clients),formatCount(r.requests),scaled(r.received),scaled(r.sent)]));
    const people = table(['Client','Sites','Requests','Downloaded','Uploaded'],d.clients.map(r => [client(d,r.client),formatCount(r.hosts),formatCount(r.requests),scaled(r.received),scaled(r.sent)]));
    return `${facts}${chart}<div class="flow-tables"><h3>Findings</h3>${findings(d)}<h3>Sites</h3>${sites}<h3>Clients</h3>${people}</div>`;
  }

  // ------------------------------------------------------------ page
  let held = {key:'',at:0,list:null,data:null};
  function again(fresh) {
    if (fresh) held.at = 0;
    $('operations-view').key = null;
    showOperation();
  }
  const keyOf = () => JSON.stringify([tenant,$('site').value,state.site,state.hours,state.client,state.host]);
  async function load() {
    const site = $('site').value;
    const quick = held.list?.sites.some(s => ['starting','waiting'].includes(s.state));
    if (held.key===keyOf() && Date.now()-held.at < (quick ? 5000 : 30000)) return held;
    const list = await api('decrypted'+(site ? '?site='+encodeURIComponent(site) : ''));
    const shown = list.sites.filter(s => s.enabled || s.stored);
    if (!shown.some(s => s.site===state.site)) Object.assign(state,{site:shown[0]?.site || '',client:'',host:''});
    Object.assign(state,{days:list.days,command:list.command});
    const data = state.site ? await api('decrypted/summary?'+new URLSearchParams({site:state.site,hours:state.hours,client:state.client,host:state.host})) : null;
    return held = {key:keyOf(),at:Date.now(),list,data};
  }

  async function page(root,current) {
    if (preview()) { root.innerHTML = demoOnly('Decrypted traffic','This needs a Stratum server, a Stratum Sensor and a firewall that sends it a decrypted copy.'); return }
    const {list,data} = await load();
    if (!current()) return;
    const key = JSON.stringify([list,data,state]);
    if (root.key===key && root.children.length) return;
    const kept = new Map([...root.querySelectorAll('details[data-keep]')].map(e => [e.dataset.keep,e.open]));
    root.key = key;
    const shown = list.sites.filter(s => s.enabled || s.stored);
    const head = data ? `<div class="hist-head"><div class="hist-title flow-pick">${shown.length > 1 ? `<label>Site <select data-site>${opUI.options(shown.map(s => [s.site,s.site]),state.site)}</select></label>` : `<b>${esc(state.site)}</b>`}</div>
        <div class="segmented" role="group" aria-label="Period">${periods.filter(([h]) => h <= Math.max(24,24*list.days)).map(([h,t]) => `<button type="button" data-hours="${h}" aria-pressed="${h===state.hours}">${t}</button>`).join('')}</div></div>
      ${state.client || state.host ? `<div class="op-row flow-filters"><span>Showing only</span>${state.client ? `<button type="button" data-drop="client">${esc(data.names[state.client] || state.client)} ${icon('close')}</button>` : ''}${state.host ? `<button type="button" data-drop="host">${esc(state.host)} ${icon('close')}</button>` : ''}</div>` : ''}` : '';
    const working = list.sites.some(s => ['reading','silent'].includes(s.state));
    root.innerHTML = `${data ? `<section class="panel hist flows">${head}${body(data)}</section>` : `<p>A firewall that decrypts HTTPS can send a readable copy to the Stratum Sensor at its site. Stratum then shows which sites clients use, how much they move, and what needs a look: threat-listed sites, passwords in web addresses, downloaded programs, large uploads. Contents are never kept.</p>`}
      <h2>Where it is read</h2>${list.sites.map(siteBlock).join('') || '<p>Stratum Intake is not on here. Add it for this site under Administration › Plugins.</p>'}
      <details class="flow-site dec-guide" data-keep="guide" ${working ? '' : 'open'}><summary>Set up the firewall</summary>${guide()}</details>`;
    root.querySelectorAll('details[data-keep]').forEach(e => { if (kept.has(e.dataset.keep)) e.open = kept.get(e.dataset.keep) });
    const box = root.querySelector('.hist-chart');
    if (box) historyView.hover(box,body.chart.points,body.chart.range,p => [['Uploaded',scaled(p.sent)],['Downloaded',scaled(p.got)]]);
    const on = (selector,event,act) => root.querySelectorAll(selector).forEach(e => { e[event] = () => act(e) });
    const show = change => { Object.assign(state,change); again() };
    on('[data-site]','onchange',e => show({site:e.value,client:'',host:''}));
    on('[data-hours]','onclick',e => show({hours:Number(e.dataset.hours)}));
    on('[data-pick]','onclick',e => show({[e.dataset.pick]:e.dataset.value}));
    on('[data-drop]','onclick',e => show({[e.dataset.drop]:''}));
    on('[data-vendor]','onclick',e => show({vendor:e.dataset.vendor}));
    on('[data-copy]','onclick',async e => { await navigator.clipboard.writeText(e.previousElementSibling.textContent); e.textContent = 'Copied' });
    on('[data-settings]','onclick',e => settings(list.sites.find(s => s.site===e.dataset.settings)));
    on('[data-clear-site]','onclick',e => opUI.panel('Delete stored data · '+e.dataset.clearSite,`<p>This deletes every site, client and finding stored from decrypted traffic at ${esc(e.dataset.clearSite)}. Reading goes on if it is turned on.</p><footer>${opUI.action('Delete',true)}</footer>`,
      async () => { await api('decrypted/clear',{site:e.dataset.clearSite}); $('guide').close(); again(true) }));
  }
  return {page};
})();
operationsPages.decrypted = decryptedView.page;
