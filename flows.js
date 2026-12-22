'use strict';

// Flow analysis: who uses a link, for what, and with whom, per interface.
// Switches, routers and firewalls send NetFlow, IPFIX or sFlow to the connector of
// their site, which adds it up; the hub stores the sums (flow_analysis.py). Nothing
// here contacts a device: the setup steps are commands for an administrator to run.
const flowsView = (() => {
  const esc = escapeText;
  const periods = [[1,'1 hour'],[6,'6 hours'],[24,'24 hours'],[168,'7 days'],[720,'30 days'],[2160,'90 days']];
  const state = {exporter:'',interface:0,hours:1,host:'',app:'',appName:'',vendor:''};
  const scaled = (n,units) => {
    let i = 0;
    n = Number(n || 0);
    while (n >= 1000 && i < units.length-1) { n /= 1000; i++ }
    return (i ? n.toFixed(n < 10 ? 1 : 0) : Math.round(n))+' '+units[i];
  };
  const bytes = n => scaled(n,['B','KB','MB','GB','TB','PB']);
  const rate = n => scaled(n,['bps','Kbps','Mbps','Gbps','Tbps']);
  const percent = (n,all) => { const p = all ? 100*n/all : 0; return p && p < 1 ? '<1%' : Math.round(p)+'%' };
  const table = (head,rows) => `<div class="table-scroll"><table class="hist-table"><thead><tr>${head.map(h => `<th>${h}</th>`).join('')}</tr></thead><tbody>${rows.map(r => `<tr>${r.map(c => `<td>${c}</td>`).join('')}</tr>`).join('')}</tbody></table></div>`;

  // ------------------------------------------------------------ setup steps
  // ip: the connector. n and s: its NetFlow and sFlow ports. Checked against each
  // vendor's own documentation; docs/flow-analysis.md lists the sources.
  const steps = {
    iosxe:['Cisco Catalyst (IOS XE)','netflow',(ip,n) => `flow record STRATUM\n match ipv4 protocol\n match ipv4 source address\n match ipv4 destination address\n match transport source-port\n match transport destination-port\n match interface input\n collect interface output\n collect counter bytes long\n collect counter packets long\n!\nflow exporter STRATUM\n destination ${ip}\n source <management-interface>\n transport udp ${n}\n template data timeout 60\n option interface-table\n!\nflow monitor STRATUM\n exporter STRATUM\n cache timeout active 60\n record STRATUM\n!\ninterface <interface>\n ip flow monitor STRATUM input`,
      'Add the last two lines to every interface you want to see. Flow monitoring needs a license level that includes Flexible NetFlow.'],
    nxos:['Cisco Nexus (NX-OS)','netflow',(ip,n) => `feature netflow\nflow timeout 60\nflow record STRATUM\n  match ipv4 source address\n  match ipv4 destination address\n  match ip protocol\n  match transport source-port\n  match transport destination-port\n  collect counter bytes\n  collect counter packets\nflow exporter STRATUM\n  destination ${ip}\n  transport udp ${n}\n  source <management-interface>\n  version 9\n    template data timeout 60\n    option interface-table timeout 60\nflow monitor STRATUM\n  record STRATUM\n  exporter STRATUM\ninterface <interface>\n  ip flow monitor STRATUM input`,
      'Add the last two lines to every interface you want to see. If the connector is reached through another VRF, add use-vrf and its name after the destination address. Some models first need TCAM space for NetFlow, which can require a restart: check the NetFlow guide of your model.'],
    eos:['Arista EOS','sflow',(ip,_,s) => `sflow sample 16384\nsflow destination ${ip} ${s}\nsflow source-interface <management-interface>\nsflow run`,
      'sFlow then covers every interface.'],
    aoscx:['HPE Aruba CX','sflow',ip => `sflow\nsflow agent-ip <switch-address>\nsflow collector ${ip}\nsflow sampling 5000`,
      'sFlow then covers every interface. These switches send to UDP 6343 unless told otherwise, so keep the sFlow port at 6343 here.'],
    junos:['Juniper EX and QFX','sflow',(ip,_,s) => `set protocols sflow collector ${ip} udp-port ${s}\nset protocols sflow sample-rate ingress 1000\nset protocols sflow sample-rate egress 1000\nset protocols sflow interfaces <interface>`,
      'Repeat the last line for every interface you want to see, then commit.'],
    fortigate:['FortiGate','netflow',(ip,n) => `config system netflow\n    set active-flow-timeout 60\n    config collectors\n        edit 1\n            set collector-ip ${ip}\n            set collector-port ${n}\n            set source-ip <firewall-address>\n        next\n    end\nend\nconfig system interface\n    edit <interface>\n        set netflow-sampler both\n    next\nend`,
      'Repeat the interface part for each interface. These lines fit FortiOS 7.2.8, 7.4.2 and later. Older releases take collector-ip and collector-port directly under config system netflow, and count the timeout in minutes (use 1). FortiGate also names the applications it identified.'],
    mikrotik:['MikroTik RouterOS','netflow',(ip,n) => `/ip/traffic-flow/set enabled=yes active-flow-timeout=1m\n/ip/traffic-flow/target/add dst-address=${ip} port=${n} version=9`,
      'Traffic Flow then covers every interface.'],
    other:['Another device','netflow',(ip,n,s) => `NetFlow v5, NetFlow v9 or IPFIX:  ${ip}  UDP ${n}\nsFlow version 5:                 ${ip}  UDP ${s}`,
      'Export flows of 60 seconds at most (the active timeout), so that long transfers show up while they run. Send from the management address that Stratum polls, so the device gets its name.']
  };

  function connector(site) {
    const k = site.connectors.find(c => c.online && c.address) || site.connectors.find(c => c.address) || site.connectors[0];
    return {address:k?.address || '<connector-address>',netflow:k?.ports?.netflow || site.netflow_port,sflow:k?.ports?.sflow || site.sflow_port};
  }

  function guide(site) {
    const to = connector(site);
    const known = devices.find(d => d.site===site.site && steps[d.platform])?.platform;
    const vendor = steps[state.vendor] ? state.vendor : known || 'iosxe';
    const [,,write,note] = steps[vendor];
    return `<div class="op-row flow-guide"><label>Device <select data-vendor>${opUI.options(Object.entries(steps).map(([k,v]) => [k,v[0]]),vendor)}</select></label></div>
      <pre><code>${esc(write(to.address,to.netflow,to.sflow))}</code></pre><p>${esc(note)}</p>
      <p><small>Replace the parts in angle brackets. Stratum does not send these commands: review them and run them on the device yourself.</small></p>`;
  }

  // ------------------------------------------------------------ connector and senders
  const badges = {ready:['online','Listening'],pending:['stale','Starting'],offline:['error','Offline'],failed:['error','Port not open'],
    host:['partial','Port not published'],blocked:['partial','Firewall'],unsupported:['partial','Update needed'],off:['stale','Off']};
  const ago = at => { const s = Math.max(0,now()-at); return s < 120 ? 'just now' : s < 5400 ? Math.round(s/60)+' min ago' : s < 172800 ? Math.round(s/3600)+' h ago' : date(at) };

  function siteBlock(site,data) {
    const edit = admin ? `<button type="button" data-settings="${esc(site.site)}">${site.enabled ? 'Settings' : 'Turn on flow analysis'}</button>` : '';
    if (!site.enabled) return `<article class="flow-site"><div class="op-row"><b>${esc(site.site)}</b><span class="badge stale">Off</span>${edit}</div>
      <p>${site.connectors.length ? `See who uses each link and for what. The site's connector then listens for flow records on UDP ${site.netflow_port} (NetFlow, IPFIX) and UDP ${site.sflow_port} (sFlow).`
        : 'Flow analysis needs a site connector, and this site has none yet.'}${admin ? '' : ' An administrator can turn it on.'}</p></article>`;
    const senders = data.exporters.filter(x => x.site===site.site);
    const lines = site.connectors.map(k => {
      const [tone,word] = badges[k.state] || badges.pending;
      const dropped = Object.entries(k.refused).filter(([,n]) => n).map(([why,n]) => `${formatCount(n)} ${esc(why)}`).join(', ');
      return `<p><span class="badge ${tone}">${word}</span> <b>${esc(k.name)}</b>${k.address ? ` <small>${esc(k.address)}</small>` : ''} ${esc(k.text)}
        ${k.waiting.length ? `<br><small>Waiting for the record layout (template) of ${esc(k.waiting.join(', '))}. Devices repeat it every few minutes.</small>` : ''}
        ${dropped ? `<br><small>Packets not used: ${dropped}.</small>` : ''}</p>`;
    }).join('') || '<p>This site has no connector to receive flow records.</p>';
    const rows = senders.map(x => [`<b>${esc(x.name)}</b>${x.name===x.address ? '' : `<small>${esc(x.address)}</small>`}`,esc(x.kind)+(x.sampling > 1 ? `<small>1 in ${formatCount(x.sampling)} sampled</small>` : ''),
      bytes(x.bytes),`${esc(ago(x.last_seen))}${x.stale ? ' <span class="badge stale">Silent</span>' : ''}`,formatCount(x.lost),
      admin ? `<button type="button" data-forget="${esc(x.id)}">Remove</button>` : '']);
    return `<article class="flow-site"><div class="op-row"><b>${esc(site.site)}</b>${edit}</div>${lines}
      ${rows.length ? table(['Device','Format','Last 24 hours','Last record','Lost records',''],rows) : '<p>No device has sent flow records yet. They appear within a minute or two after the first one arrives.</p>'}
      <details data-keep="guide-${esc(site.site)}" ${rows.length ? '' : 'open'}><summary>Point a device here</summary>${guide(site)}</details></article>`;
  }

  function settings(site) {
    const {panel,action} = opUI;
    panel('Flow analysis · '+site.site,
      `<label class="inline"><input type="checkbox" name="enabled" checked> Receive flow records at this site</label>
       <label>NetFlow and IPFIX port (UDP)<input name="netflow_port" type="number" min="1" max="65535" required value="${site.netflow_port}"></label>
       <label>sFlow port (UDP)<input name="sflow_port" type="number" min="1" max="65535" required value="${site.sflow_port}"></label>
       <p>The connector accepts flow records only from addresses inside the site's management networks. A connector in Docker always uses the ports its host publishes. Turning this off keeps what was stored.</p>
       <footer>${action('Save',true)}</footer>`,
      async values => {
        await api('flows/settings',{site:site.site,enabled:values.enabled==='on',netflow_port:Number(values.netflow_port),sflow_port:Number(values.sflow_port)});
        $('guide').close();
        again(true);
      });
  }

  // ------------------------------------------------------------ figures
  const named = (d,address) => d.names[address] ? `${esc(d.names[address])}<small>${esc(address)}</small>` : esc(address);

  function ranking(rows,{label,sub,value,art,pick,all}) {
    const most = Math.max(1,...rows.map(value));
    return `<ol class="top-list">${rows.slice(0,10).map(r => `<li>${art(r)}<span class="top-name">${pick(r,label(r))}</span><small>${sub(r)}</small>
      <b>${bytes(value(r))}${all ? ` <small>${percent(value(r),all)}</small>` : ''}</b><i style="width:${Math.max(1,Math.round(100*value(r)/most))}%"></i></li>`).join('')}</ol>`;
  }

  function body(d) {
    const one = d.interface > 0, x = d.exporter, all = d.total.bytes;
    if (!all) return `<p class="net-quiet">No flow records in this period${state.host || state.app ? ' for this filter' : one ? ' for this interface' : ''}. ${x.stale ? `${esc(x.name)} last sent some ${esc(ago(x.last_seen))}.` : ''}</p>`;
    const points = d.timeline.map(t => ({at:t.bucket,rx:t.rx*8/t.seconds,tx:t.tx*8/t.seconds,all:(t.rx+t.tx)*8/t.seconds}));
    const range = {start:d.since,end:Math.max(d.until,d.since+d.width),step:d.width};
    body.chart = {points,range,one};
    const span = Math.max(60,Math.min(d.until,x.last_seen+60)-Math.max(d.since,d.timeline[0].bucket));
    const facts = historyView.facts([
      ...(one ? [['Received',bytes(d.total.rx),`average ${rate(d.total.rx*8/span)}`],['Sent',bytes(d.total.tx),`average ${rate(d.total.tx*8/span)}`]]
        : [['Traffic',bytes(all),`average ${rate(all*8/span)}`]]),
      ['Packets',scaled(d.total.packets,['','thousand','million','billion','trillion']).trim()],
      ['Busiest',rate(Math.max(...points.map(p => one ? Math.max(p.rx,p.tx) : p.all))),one ? 'in one direction' : ''],
      ['Read from',esc(x.kind),x.sampling > 1 ? `estimated from 1 in ${formatCount(x.sampling)} packets` : 'every packet']
    ]);
    const chart = historyView.chart(points,range,{title:one ? 'Interface traffic' : 'Traffic',format:rate,
      lines:one ? [{key:'tx',name:'Sent',tone:'out'},{key:'rx',name:'Received',tone:'in'}] : [{key:'all',name:'Traffic',tone:'out'}]});
    const hostButton = (address,text) => state.host===address ? text : `<button type="button" class="link" data-host="${esc(address)}" title="Show only ${esc(address)}">${text}</button>`;
    const talkers = d.clients_hidden ? '<p><small>Monitor-only access does not include client details.</small></p>'
      : ranking(d.talkers,{value:r => r.sent+r.received,art:() => appIcons.device(),all:0,
        label:r => esc(d.names[r.address] || r.address),pick:(r,text) => hostButton(r.address,text),
        sub:r => `${d.names[r.address] ? esc(r.address)+' · ' : ''}sent ${bytes(r.sent)}, received ${bytes(r.received)}`});
    const apps = ranking(d.applications,{value:r => r.bytes,art:r => appIcons.app(r.name),all,label:r => esc(r.name),
      pick:(r,text) => state.app===r.key ? text : `<button type="button" class="link" data-app="${esc(r.key)}" data-name="${esc(r.name)}" title="Show only ${esc(r.name)}">${text}</button>`,
      sub:r => (r.app ? 'Named by the device' : r.port ? `${esc(r.protocol)} ${r.port}` : esc(r.protocol))+` · ${formatCount(r.flows)} ${r.flows===1 ? 'record' : 'records'}`});
    const talks = d.clients_hidden ? '' : `<h3>Conversations</h3>${table(['Client','Server','Application','Client sent','Client received','Share'],d.conversations.map(c => [
      named(d,c.client),named(d,c.server),`${esc(c.name)}<small>${esc(c.protocol)}${c.port ? ' '+c.port : ''}</small>`,bytes(c.sent),bytes(c.received),percent(c.sent+c.received,all)]))}
      ${d.total.smaller ? `<p class="net-note">Smaller conversations are summed: ${bytes(d.total.smaller)} (${percent(d.total.smaller,all)}) is in the totals and applications but has no names here.</p>` : ''}`;
    const links = one || !d.interfaces.length ? '' : `<h3>Interfaces</h3>${table(['Interface','Received','Sent','Total'],d.interfaces.map(i => [
      `<button type="button" class="link hist-open" data-interface="${i.index}">${esc(i.name)}</button>${i.alias ? `<small>${esc(i.alias)}</small>` : ''}`,bytes(i.rx),bytes(i.tx),bytes(i.bytes)]))}
      <p class="net-note">As the interface sees it: received came in from the cable, sent went out to it.${d.interfaces.some(i => !i.known) ? ' Interfaces without a name are shown by the number the device gives them.' : ''}</p>`;
    return `${facts}${chart}<div class="top-grid flow-top"><div><h3>Top talkers</h3>${talkers}</div><div><h3>Top applications</h3>${apps}</div></div>
      <div class="flow-tables">${links}${talks}</div>`;
  }

  // ------------------------------------------------------------ page
  // The page is drawn again every few seconds; new figures come once a minute.
  let held = {key:'',at:0,list:null,data:null};
  function again(fresh) {
    if (fresh) held.at = 0;
    $('operations-view').key = null;
    showOperation();
  }
  async function load() {
    const site = $('site').value, key = JSON.stringify([tenant,site,state.exporter,state.interface,state.hours,state.host,state.app]);
    const quiet = !held.list?.exporters.length;
    if (held.key===key && Date.now()-held.at < (quiet ? 5000 : 30000)) return held;
    const list = await api('flows'+(site ? '?site='+encodeURIComponent(site) : ''));
    if (!list.exporters.some(x => x.id===state.exporter)) Object.assign(state,{exporter:list.exporters[0]?.id || '',interface:0,host:'',app:''});
    const data = state.exporter ? await api('flows/summary?'+new URLSearchParams({exporter:state.exporter,interface:state.interface,hours:state.hours,host:state.host,app:state.app})) : null;
    // The device may have been chosen just now: the next draw finds this answer.
    return held = {key:JSON.stringify([tenant,site,state.exporter,state.interface,state.hours,state.host,state.app]),at:Date.now(),list,data};
  }

  async function page(root,current) {
    if (preview()) { root.innerHTML = '<section class="op-box"><p role="status">Not in the offline demo. Flow analysis needs a Stratum server and a site connector that receives NetFlow or sFlow.</p></section>'; return }
    const {list,data} = await load();
    if (!current()) return;
    const key = JSON.stringify([list,data,state]);
    if (root.key===key && root.children.length) return;
    const open = new Set([...root.querySelectorAll('details[data-keep][open]')].map(e => e.dataset.keep)), before = root.querySelector('details[data-keep]') != null;
    const shut = new Set([...root.querySelectorAll('details[data-keep]:not([open])')].map(e => e.dataset.keep));
    root.key = key;
    const many = new Set(list.exporters.map(x => x.site)).size > 1;
    const face = data && data.interfaces.find(i => i.index===data.interface);
    const head = data ? `<div class="hist-head"><div class="hist-title flow-pick">
        <label>Device <select data-exporter>${opUI.options(list.exporters.map(x => [x.id,x.name+(many ? ' · '+x.site : '')]),data.exporter.id)}</select></label>
        <label>Interface <select data-face>${opUI.options([['0','All interfaces'],...data.interfaces.map(i => [String(i.index),i.name+(i.alias ? ' · '+i.alias : '')])],String(data.interface))}</select></label></div>
        <div class="segmented" role="group" aria-label="Period">${periods.filter(([h]) => h <= Math.max(48,24*list.days)).map(([h,t]) => `<button type="button" data-hours="${h}" aria-pressed="${h===state.hours}">${t}</button>`).join('')}</div></div>
      ${state.host || state.app ? `<div class="op-row flow-filters"><span>Showing only</span>${state.host ? `<button type="button" data-clear="host">${esc(data.names[state.host] || state.host)} ${icon('close')}</button>` : ''}${state.app ? `<button type="button" data-clear="app">${esc(state.appName)} ${icon('close')}</button>` : ''}</div>` : ''}` : '';
    const sites = list.sites.filter(s => s.enabled || s.connectors.length || list.sites.length===1);
    root.innerHTML = `${data ? `<section class="panel hist flows">${head}${body(data)}</section>` : '<p>See who uses each link, for which applications and with whom. Switches, routers and firewalls send NetFlow or sFlow to the connector at their site.</p>'}
      <h2>Devices that send flows</h2>${sites.map(s => siteBlock(s,list)).join('') || '<p>Add a site with a connector first.</p>'}`;
    if (before) for (const e of root.querySelectorAll('details[data-keep]')) {
      if (open.has(e.dataset.keep)) e.open = true;
      if (shut.has(e.dataset.keep)) e.open = false;
    }
    const box = root.querySelector('.hist-chart');
    if (box) {
      const {points,range,one} = body.chart;
      historyView.hover(box,points,range,p => one ? [['Sent',rate(p.tx)],['Received',rate(p.rx)]] : [['Traffic',rate(p.all)]]);
    }
    const on = (selector,event,act) => root.querySelectorAll(selector).forEach(e => { e[event] = () => act(e) });
    const show = change => { Object.assign(state,change); again() };
    on('[data-exporter]','onchange',e => show({exporter:e.value,interface:0,host:'',app:''}));
    on('[data-face]','onchange',e => show({interface:Number(e.value)}));
    on('[data-hours]','onclick',e => show({hours:Number(e.dataset.hours)}));
    on('[data-interface]','onclick',e => show({interface:Number(e.dataset.interface)}));
    on('[data-host]','onclick',e => show({host:e.dataset.host}));
    on('[data-app]','onclick',e => show({app:e.dataset.app,appName:e.dataset.name}));
    on('[data-clear]','onclick',e => show({[e.dataset.clear]:''}));
    on('[data-vendor]','onchange',e => show({vendor:e.value}));
    on('[data-settings]','onclick',e => settings(list.sites.find(s => s.site===e.dataset.settings)));
    on('[data-forget]','onclick',e => {
      const x = list.exporters.find(v => v.id===e.dataset.forget);
      opUI.panel('Remove '+x.name,`<p>This deletes the stored flows of ${esc(x.name)} (${esc(x.address)}). It comes back if the device still sends flow records.</p><footer>${opUI.action('Remove',true)}</footer>`,
        async () => { await api(`flows/exporters/${encodeURIComponent(x.id)}/remove`,{}); $('guide').close(); again(true) });
    });
    if (face) root.querySelector('[data-face]').title = face.name;
  }
  return {page};
})();
operationsPages.flows = flowsView.page;
