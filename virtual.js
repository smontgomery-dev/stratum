'use strict';

// Infrastructure › Virtual hosts: the virtual switches of every host, with their port
// groups, the virtual machines on them and the physical uplinks, and the traffic of every
// virtual adapter (virtual.py on the hub, drivers.EsxiHost and others on the poller).
// What differs between vendors is in words. Nothing here contacts
// a host. "Out" is what a machine sends, "In" is what it receives.
const virtualView = (() => {
  const esc = escapeText;
  const state = {tab:'switches', q:'', show:'all', sort:'out', open:null, hours:24};
  let past = null;
  // What each platform calls things. kinds name a virtual switch, lost an uplink without
  // a link, tools the guest agent, rate how its traffic is averaged.
  const words = {
    esxi:{name:'VMware ESXi',release:'ESXi ',tools:'VMware Tools',lost:'Link down',
      kinds:{standard:'Standard switch',distributed:'Distributed switch'},
      rate:'ESXi: the 20 seconds before the last poll.'},
    proxmox:{name:'Proxmox VE',release:'',tools:'Guest agent',up:'Turned on',lost:'Turned off',
      kinds:{bridge:'Linux bridge',ovs:'Open vSwitch bridge',sdn:'Software-defined network'},
      rate:'Proxmox VE: the time between the last two polls.',
      quiet:'Proxmox VE does not report the traffic, speed or cable state of physical adapters.'},
    hyperv:{name:'Microsoft Hyper-V',release:'',tools:'Integration services',lost:'Link down',
      kinds:{external:'External switch',internal:'Internal switch (host and machines)',private:'Private switch (machines only)'},
      rate:'Hyper-V: the time between the last two polls.'},
  };
  const say = h => words[h.platform] || {name:'Host',release:'',tools:'Guest agent',lost:'Link down',kinds:{},rate:''};
  const rate = n => {
    if (n == null) return '—';
    const units = ['bps','Kbps','Mbps','Gbps','Tbps'];
    let i = 0;
    while (n >= 1000 && i < units.length-1) { n /= 1000; i++ }
    return `${n.toLocaleString(undefined,{maximumFractionDigits:i && n < 100 ? 1 : 0})} ${units[i]}`;
  };
  const size = mb => mb == null ? '—' : mb >= 1024 ? `${(mb/1024).toLocaleString(undefined,{maximumFractionDigits:1})} GB` : `${mb} MB`;
  const span = s => {
    if (!Number.isFinite(s)) return '—';
    const d = Math.floor(s/86400), h = Math.floor(s%86400/3600);
    return d ? `${d} d ${h} h` : h ? `${h} h ${Math.floor(s%3600/60)} min` : `${Math.max(1,Math.floor(s/60))} min`;
  };
  const sum = (list,key) => list.reduce((n,x) => x[key] == null ? n : (n || 0)+x[key],null);
  const vlanName = v => v == null ? '' : v === 0 ? 'Untagged' : v === 4095 ? 'All VLANs' : `VLAN ${v}`;
  const powers = {on:['online','Running'],off:['stale','Off'],suspended:['partial','Suspended'],unknown:['pending','Unknown']};
  const flow = x => `<span class="vm-flow"><span title="Out">${icon('up')}<b>${rate(x.tx_bps)}</b></span><span title="In">${icon('down')}<b>${rate(x.rx_bps)}</b></span></span>`;
  const dot = power => `<i class="vm-dot ${powers[power][0]}" title="${powers[power][1]}"></i>`;
  const machineLink = (h,vm,extra='') => `<button class="link vm-name" data-open="${esc(h.id)}" data-vm="${esc(vm.id)}">${dot(vm.power)}<span>${esc(vm.name)}</span></button>${extra}`;

  // ------------------------------------------------------------ virtual switches
  function uplink(h,s,name) {
    const nic = h.report.nics.find(n => n.name === name);
    const peer = h.neighbors.find(n => n.port === name);
    const role = s.active.includes(name) ? 'Active' : s.standby.includes(name) ? 'Standby' : s.active.length+s.standby.length ? 'Unused' : '';
    const speed = nic?.mbps ? (nic.mbps >= 1000 ? nic.mbps/1000+' Gbps' : nic.mbps+' Mbps') : '';
    return `<li class="vs-uplink ${nic?.up ? '' : 'down'}"><button class="link vm-name" data-open="${esc(h.id)}" data-vm="host" data-nic="${esc(name)}">
        <i class="vm-dot ${nic?.up ? 'online' : 'error'}"></i><span>${esc(name)}</span></button>
      <small>${esc([nic?.up ? speed : say(h).lost,role].filter(Boolean).join(' · '))}</small>
      ${peer?.remote_name ? `<small class="vs-peer">${icon('switch')}${esc(peer.remote_name)}${peer.remote_port ? ' · '+esc(peer.remote_port) : ''}</small>` : ''}
      ${nic && !say(h).quiet ? flow(nic) : ''}</li>`;
  }
  function groupsOf(h,s) {
    const known = h.report.portgroups.filter(g => g.switch === s.name).map(g => ({...g}));
    // Distributed port groups are defined in vCenter: the host shows only the ones in use.
    const used = [...(h.report.vms || []).flatMap(v => v.nics),...h.report.kernel].filter(n => n.switch === s.name && n.portgroup);
    for (const n of used) if (!known.some(g => g.name === n.portgroup)) known.push({name:n.portgroup,vlan:null});
    return known.sort((a,b) => (a.vlan ?? 5000)-(b.vlan ?? 5000) || a.name.localeCompare(b.name));
  }
  function warnings(h,s) {
    const found = [];
    const lost = s.uplinks.filter(n => !h.report.nics.find(x => x.name === n)?.up);
    if (lost.length) found.push(`${lost.join(', ')} ${say(h).quiet ? lost.length > 1 ? 'are turned off' : 'is turned off' : lost.length > 1 ? 'have no link' : 'has no link'}`);
    else if (s.uplinks.length === 1 && s.kind !== 'sdn') found.push('One uplink: no redundancy');
    const open = [s.promiscuous && 'promiscuous mode',...h.report.portgroups.filter(g => g.switch === s.name && g.promiscuous && !s.promiscuous).map(g => `promiscuous mode on ${g.name}`)].filter(Boolean);
    if (open.length) found.push('Allows '+open.join(', '));
    return found;
  }
  function switchCard(h,s) {
    const groups = groupsOf(h,s), vms = h.report.vms || [];
    const rows = groups.map(g => {
      const members = vms.flatMap(vm => vm.nics.filter(n => n.switch === s.name && n.portgroup === g.name).map(n => ({vm,n})))
        .sort((a,b) => (b.vm.power === 'on')-(a.vm.power === 'on') || (b.n.tx_bps || 0)-(a.n.tx_bps || 0) || a.vm.name.localeCompare(b.vm.name));
      const kernel = h.report.kernel.filter(k => k.switch === s.name && k.portgroup === g.name);
      return `<li class="vs-group"><div class="vs-head"><b>${esc(g.name)}</b>${g.vlan == null || g.name === vlanName(g.vlan) ? '' : `<span class="vs-vlan">${esc(vlanName(g.vlan))}</span>`}
          <small>${members.length ? `${formatCount(members.length)} vNIC${members.length === 1 ? '' : 's'}` : kernel.length ? '' : 'Nothing connected'}</small></div>
        ${kernel.map(k => `<div class="vs-member"><span class="vm-name">${icon('shield')}<span>${esc(k.name)}</span></span><small>Host · ${esc(k.ip || 'no address')}</small></div>`).join('')}
        ${members.map(({vm,n}) => `<div class="vs-member ${vm.power === 'on' ? '' : 'off'}">${machineLink(h,vm,`<small>${esc(vm.nics.length > 1 ? n.label : n.ips.find(i => !i.includes(':')) || '')}${vm.power === 'on' && !n.connected ? ' · disconnected' : ''}</small>`)}${vm.power === 'on' ? flow(n) : `<small>${powers[vm.power][1]}</small>`}</div>`).join('')}</li>`;
    }).join('');
    const facts = [say(h).kinds[s.kind],s.detail,s.mtu && `MTU ${s.mtu}`,s.teaming && `Teaming: ${s.teaming.toLowerCase()}`].filter(Boolean);
    const warn = warnings(h,s);
    return `<section class="panel vs-card"><div class="panel-title"><h3>${esc(s.name)}</h3><small>${esc(facts.join(' · '))}</small>
        ${warn.map(w => `<span class="vs-warn">${icon('warning')}${esc(w)}</span>`).join('')}</div>
      <div class="vs-map"><ul class="vs-groups" aria-label="Port groups">${rows || '<li class="vs-group"><small>Nothing connected.</small></li>'}</ul>
        <div class="vs-bar" aria-hidden="true"><span>${esc(s.name)}</span></div>
        <ul class="vs-uplinks" aria-label="Physical uplinks">${s.uplinks.map(n => uplink(h,s,n)).join('') || `<li class="vs-uplink none"><b>No uplink</b><small>${/tunnelled/.test(s.detail || '') ? 'Leaves in a tunnel from the host’s own address' : 'Traffic stays on this host'}</small></li>`}</ul></div></section>`;
  }
  function hostHead(h) {
    const r = h.report, live = h.report && !h.current ? 'stale' : h.status;
    const meter = (label,n) => `<span class="vh-meter"><small>${label}</small><b>${n == null ? '—' : n+'%'}</b><span class="ups-bar"><i style="width:${n || 0}%"></i></span></span>`;
    const facts = [h.site,r?.cluster && 'Cluster '+r.cluster,h.model,h.release && say(h).release+h.release.replace(/ build .*/,''),h.uptime_seconds != null && 'Up '+span(h.uptime_seconds)].filter(Boolean);
    return `<div class="vh-head">${objectIcon('esxi')}<div><button class="link vm-name" data-host="${esc(h.id)}"><span>${esc(h.name)}</span></button><small>${esc(facts.join(' · '))}</small></div>
      <span class="badge ${live === 'online' ? 'online' : live === 'error' ? 'error' : live || 'pending'}">${live === 'stale' ? 'Last report '+esc(date(h.stamp)) : live === 'online' ? 'Online' : live === 'partial' ? 'Partial' : live === 'error' ? 'Poll failed' : 'Waiting'}</span>
      ${r?.maintenance ? '<span class="badge partial">Maintenance mode</span>' : ''}${r ? meter('CPU',r.cpu_pct)+meter('Memory',r.memory_pct) : ''}</div>`;
  }

  // ------------------------------------------------------------ virtual machines
  const sorts = {out:'Most sent',in:'Most received',name:'Name',cpu:'Processor',memory:'Memory'};
  function machines(hosts) {
    const q = state.q.trim().toLowerCase();
    const order = {out:v => -(v.tx || 0),in:v => -(v.rx || 0),cpu:v => -(v.vm.cpu_mhz || 0),memory:v => -(v.vm.memory_used_mb || 0),name:() => 0}[state.sort];
    return hosts.flatMap(h => (h.report?.vms || []).map(vm => ({h,vm,tx:sum(vm.nics,'tx_bps'),rx:sum(vm.nics,'rx_bps')})))
      .filter(({h,vm}) => (state.show === 'all' || (state.show === 'on') === (vm.power === 'on')) &&
        (!q || [vm.name,vm.guest,vm.hostname,h.name,...vm.nics.flatMap(n => [n.portgroup,n.switch,n.mac,...n.ips,n.vlan && 'vlan '+n.vlan])].some(x => String(x || '').toLowerCase().includes(q))))
      .sort((a,b) => order(a)-order(b) || a.vm.name.localeCompare(b.vm.name));
  }
  function machineTable(hosts) {
    const rows = machines(hosts), top = Math.max(1,...rows.map(r => Math.max(r.tx || 0,r.rx || 0)));
    const cell = n => `<span class="vm-rate"><b>${rate(n)}</b><span class="ups-bar"><i style="width:${Math.max(n ? 2 : 0,100*(n || 0)/top)}%"></i></span></span>`;
    const buttons = [['all','All'],['on','Running'],['off','Not running']].map(([k,v]) => `<button data-show="${k}" aria-pressed="${state.show === k}">${v}</button>`).join('');
    return `<div class="op-row vm-tools"><div class="segmented" role="group" aria-label="State">${buttons}</div>
        <label>Sort <select id="vm-sort">${Object.entries(sorts).map(([k,v]) => `<option value="${k}" ${state.sort === k ? 'selected' : ''}>${v}</option>`).join('')}</select></label>
        <label>Search <input id="vm-search" type="search" value="${esc(state.q)}" placeholder="Name, IP, MAC, port group or VLAN"></label></div>
      ${table(['Virtual machine','Host','Network','IP address','Out','In','CPU','Memory'],rows.map(({h,vm,tx,rx}) => [
        machineLink(h,vm,`<small>${esc(vm.guest || powers[vm.power][1])}</small>`),esc(h.name),
        vm.nics.map(n => `<span class="vm-net">${esc(n.portgroup || '—')}${n.vlan && n.portgroup !== vlanName(n.vlan) ? ` <span class="vs-vlan">${esc(vlanName(n.vlan))}</span>` : ''}</span>`).join('') || '—',
        esc(vm.ip || vm.nics.flatMap(n => n.ips)[0] || '—'),
        vm.power === 'on' ? cell(tx) : '—',vm.power === 'on' ? cell(rx) : '—',
        vm.power === 'on' && vm.cpu_mhz != null ? `${(vm.cpu_mhz/1000).toFixed(1)} GHz<br><small>${formatCount(vm.cpus)} vCPU</small>` : `<small>${formatCount(vm.cpus)} vCPU</small>`,
        vm.power === 'on' && vm.memory_used_mb != null ? `${size(vm.memory_used_mb)}<br><small>of ${size(vm.memory_mb)}</small>` : `<small>${size(vm.memory_mb)}</small>`]))}
      ${rows.length ? '' : '<p>No virtual machine matches.</p>'}`;
  }

  // ------------------------------------------------------------ one machine, or the uplinks
  const W = 1000;
  function ceiling(top) {
    const unit = 10**Math.floor(Math.log10(Math.max(1000,top)));
    return [1,2,3,4,5,7.5,10].map(n => n*unit).find(n => n >= top) || top;
  }
  function chart(points,label) {
    if (!points?.length) return '<p class="net-quiet">No traffic recorded in this period yet.</p>';
    const {start,end,step} = past.data, x = at => ((at+step/2-start)/(end-start)*W).toFixed(1);
    const top = ceiling(Math.max(...points.flatMap(p => [p.tx || 0,p.rx || 0])));
    const y = v => (100-Math.min(1,v/top)*97).toFixed(2);
    const line = key => {
      let d = '', last = null;
      for (const p of points) {
        if (p[key] == null) { last = null; continue }
        // A gap in polling stays a gap in the line.
        d += (last !== null && p.at-last <= Math.max(step,300)*1.5 ? 'L' : 'M')+x(p.at)+' '+y(p[key]);
        if (last === null) d += 'h1';
        last = p.at;
      }
      return d;
    };
    const clock = at => new Date(at*1000).toLocaleString([],state.hours > 168 ? {month:'short',day:'numeric',...(state.hours > 2160 ? {year:'numeric'} : {})} : state.hours > 24 ? {month:'short',day:'numeric',hour:'numeric'} : {hour:'numeric',minute:'2-digit'});
    const peak = key => rate(Math.max(...points.map(p => p[key] || 0)));
    return `<div class="net-charts vm-chart" tabindex="0" role="group" aria-label="${esc(label)}: traffic over time. Use the arrow keys to read values.">
      <div class="vm-legend"><span><i class="out"></i>Out <small>peak ${peak('tx_max')}</small></span><span><i class="in"></i>In <small>peak ${peak('rx_max')}</small></span></div>
      <div class="net-area" style="height:150px"><span class="net-top">${rate(top)}</span>
        <svg viewBox="0 0 ${W} 100" preserveAspectRatio="none" aria-hidden="true"><path class="net-grid" d="M0 .5H${W}M0 50H${W}M0 99.5H${W}"/>
        <path class="net-line vm-in" d="${line('rx')}"/><path class="net-line" d="${line('tx')}"/></svg></div>
      <div class="net-axis">${[0,.25,.5,.75,1].map(f => `<span>${esc(f === 1 ? 'Now' : clock(start+f*(end-start)))}</span>`).join('')}</div>
      <div class="net-cursor" hidden></div><div class="net-tip" role="status" hidden></div></div>`;
  }
  function hover(box,points) {
    const tip = box.querySelector('.net-tip'), cursor = box.querySelector('.net-cursor'), area = box.querySelector('.net-area');
    const {start,end,step} = past.data;
    let at = null;
    const show = i => {
      at = Math.max(0,Math.min(points.length-1,i));
      const p = points[at], left = area.offsetLeft+area.offsetWidth*Math.max(0,Math.min(1,(p.at+step/2-start)/(end-start)));
      cursor.hidden = tip.hidden = false;
      cursor.style.left = left+'px';
      tip.innerHTML = `<b>${esc(date(p.at))}</b><span>Out <b>${rate(p.tx)}</b></span><span>Highest out <b>${rate(p.tx_max)}</b></span><span>In <b>${rate(p.rx)}</b></span><span>Highest in <b>${rate(p.rx_max)}</b></span>`;
      tip.style.left = Math.max(8,Math.min(box.offsetWidth-tip.offsetWidth-8,left > box.offsetWidth/2 ? left-tip.offsetWidth-12 : left+12))+'px';
    };
    const hide = () => { cursor.hidden = tip.hidden = true; at = null };
    box.onpointermove = e => {
      const r = area.getBoundingClientRect(), t = start+(e.clientX-r.left)/r.width*(end-start)-step/2;
      show(points.reduce((best,p,i) => Math.abs(p.at-t) < Math.abs(points[best].at-t) ? i : best,0));
    };
    box.onpointerleave = box.onblur = hide;
    box.onkeydown = e => {
      if (e.key === 'Escape') return hide();
      const by = {ArrowLeft:-1,ArrowRight:1}[e.key];
      if (by) { e.preventDefault(); show((at ?? points.length)+by) }
    };
  }
  function detail(h,vm) {
    const r = h.report, host = state.open.vm === 'host';
    const nics = host ? r.nics.map(n => ({...n,key:n.name,label:n.name})) : vm.nics;
    const facts = host ? [] : [['State',powers[vm.power][1]],['Guest system',vm.guest],['Host name',vm.hostname],['IP address',vm.ip],
      ['Processor',`${formatCount(vm.cpus)} vCPU${vm.cpu_mhz != null && vm.power === 'on' ? ` · ${(vm.cpu_mhz/1000).toFixed(1)} GHz used` : ''}`],
      ['Memory',size(vm.memory_mb)+(vm.memory_used_mb != null && vm.power === 'on' ? ` · ${size(vm.memory_used_mb)} in use` : '')],
      ['Running for',vm.uptime_seconds != null && vm.power === 'on' ? span(vm.uptime_seconds) : null],[say(h).tools,vm.tools == null ? null : vm.tools ? 'Running' : 'Not running']].filter(([,v]) => v);
    const spans = [[1,'1 hour'],[24,'24 hours'],[168,'7 days'],[720,'30 days'],[2160,'90 days'],[8760,'1 year']].map(([k,v]) => `<button data-hours="${k}" aria-pressed="${state.hours === k}">${v}</button>`).join('');
    const cards = nics.map(n => {
      const about = host ? [n.up ? n.mbps ? (n.mbps >= 1000 ? n.mbps/1000+' Gbps' : n.mbps+' Mbps') : say(h).up || 'Link up' : say(h).lost,r.switches.filter(s => s.uplinks.includes(n.name)).map(s => s.name).join(', ') || 'Not used by a virtual switch',n.driver]
        : [n.portgroup,n.portgroup === vlanName(n.vlan) ? '' : vlanName(n.vlan),n.switch,n.type,n.connected || vm.power !== 'on' ? '' : 'Disconnected'];
      const drops = (n.rx_drops || 0)+(n.tx_drops || 0);
      return `<section class="panel vm-nic" data-adapter="${esc(n.key)}"><div class="panel-title"><h3>${esc(n.label)}</h3><small>${esc(about.filter(Boolean).join(' · '))}</small>${h.current && !(host && say(h).quiet) ? flow(n) : ''}</div>
        ${host && say(h).quiet ? '' : chart(past?.data?.adapters[n.key],n.label)}
        <p class="net-note">${n.mac ? `MAC ${esc(n.mac)}` : ''}${n.ips?.length ? ` · ${esc(n.ips.join(', '))}` : ''}${drops ? ` · <span class="error">${formatCount(drops)} packets dropped in the last 5 minutes</span>` : ''}</p></section>`;
    }).join('');
    return `<div class="op-row vm-back"><button data-back>${icon('left')}Back</button><div class="segmented" role="group" aria-label="Period">${spans}</div></div>
      <h2 class="vm-title">${host ? objectIcon('esxi')+`<span>${esc(h.name)} · physical adapters</span>` : dot(vm.power)+`<span>${esc(vm.name)}</span>`}</h2>
      ${host ? say(h).quiet ? `<p class="net-quiet">${esc(say(h).quiet)}</p>` : '' : `<p class="net-quiet">On ${esc(h.name)} · ${esc(h.site)}</p><dl class="ups-facts vm-facts">${facts.map(([k,v]) => `<div><dt>${k}</dt><dd>${esc(v)}</dd></div>`).join('')}</dl>`}
      ${cards || '<p>This virtual machine has no network adapter.</p>'}`;
  }

  // ------------------------------------------------------------ the page
  async function show(root,current) {
    if (preview()) { root.innerHTML = '<section class="op-box"><p role="status">Not in the offline demo. Virtual switches and machines are read from your virtualization hosts.</p></section>'; return }
    const site = $('site').value;
    const data = await api('virtual'+(site ? '?site='+encodeURIComponent(site) : ''));
    if (!current()) return;
    const h = state.open && data.hosts.find(x => x.id === state.open.host && x.report);
    const vm = h && state.open.vm !== 'host' ? h.report.vms?.find(v => v.id === state.open.vm) : null;
    if (state.open && (!h || state.open.vm !== 'host' && !vm)) state.open = null;
    if (state.open) {
      const want = {...state.open,hours:state.hours,stamp:h.stamp};
      if (JSON.stringify(past?.want) !== JSON.stringify(want)) {
        const read = await api(`virtual/traffic?device=${encodeURIComponent(want.host)}&vm=${encodeURIComponent(want.vm)}&hours=${want.hours}`);
        if (!current()) return;
        past = {want,data:read};
      }
    }
    const key = JSON.stringify([data.hosts,state,past?.want]);
    if (root.key === key && root.children.length) return;
    root.key = key;
    if (state.open) root.innerHTML = detail(h,vm);
    else {
      const read = data.hosts.filter(x => x.report), live = read.filter(x => x.current);
      const vms = read.flatMap(x => x.report.vms || []), running = live.flatMap(x => x.report.vms || []).filter(v => v.power === 'on');
      const used = live.flatMap(x => { const set = new Set(x.report.switches.flatMap(s => s.uplinks)); return x.report.nics.filter(n => set.has(n.name)) });
      const down = used.filter(n => !n.up).length;
      const tile = (label,value,tone='') => `<article class="op-box"><small>${label}</small><b class="${tone}">${value}</b></article>`;
      const add = admin && enrollmentEnabled ? '<button class="primary" id="esxi-add">Add host</button>' : '';
      const tabs = [['switches','Virtual switches'],['machines','Virtual machines']].map(([k,v]) => `<button data-tab="${k}" aria-pressed="${state.tab === k}">${v}</button>`).join('');
      const silent = x => x.report ? '' : `<p class="report-note">${esc(x.reason || 'Waiting for the first poll.')}</p>${x.status === 'error' ? `<button data-host="${esc(x.id)}">Open host</button>` : ''}`;
      root.innerHTML = !data.hosts.length
        ? `<section class="op-box"><p>No virtualization host is monitored at ${site ? 'this site' : 'any site'} yet. Add each host by its own address with a read-only account. Stratum then shows its virtual switches, port groups, virtual machines and the traffic of every vNIC. Supported: ${esc(Object.values(words).map(w => w.name).join(', '))}.</p>${add}</section>`
        : `<div class="vm-tiles">${tile('Hosts',formatCount(data.hosts.length))}${tile('Virtual machines running',`${formatCount(running.length)} <small>of ${formatCount(vms.length)}</small>`)}
            ${tile('Sent by virtual machines',rate(sum(running.flatMap(v => v.nics),'tx_bps')))}${tile('Received',rate(sum(running.flatMap(v => v.nics),'rx_bps')))}${tile('Uplinks down',formatCount(down),down ? 'error' : '')}</div>
          <div class="op-row vm-tabs"><div class="segmented" role="group" aria-label="View">${tabs}</div>${add}</div>
          ${state.tab === 'machines' ? machineTable(data.hosts) : data.hosts.map(x => `<section class="vh">${hostHead(x)}${silent(x)}${x.report ? x.report.switches.map(s => switchCard(x,s)).join('') || '<p>This host has no virtual switch.</p>' : ''}</section>`).join('')}
          <p class="net-quiet vm-foot">Traffic is each adapter's average. ${esc([...new Set(data.hosts.map(x => say(x).rate))].filter(Boolean).join(' '))} Stratum only reads from these hosts.</p>`;
    }
    const again = () => { root.key = null; return showOperation() };
    const on = (selector,act) => { for (const el of root.querySelectorAll(selector)) el.onclick = () => act(el) };
    on('[data-tab]',b => { state.tab = b.dataset.tab; again() });
    on('[data-show]',b => { state.show = b.dataset.show; again() });
    on('[data-hours]',b => { state.hours = Number(b.dataset.hours); again() });
    on('[data-host]',b => inspect(b.dataset.host,true));
    on('[data-back]',() => { state.open = null; again() });
    on('[data-open]',b => {
      state.open = {host:b.dataset.open,vm:b.dataset.vm};
      again().then(() => root.scrollIntoView({block:'start'}));
    });
    on('#esxi-add',() => enroll(false,{platform:'esxi',site,note:'Choose the vendor of the host. A read-only account is enough: Stratum does not need root or an administrator.'}));
    if (state.open) for (const box of root.querySelectorAll('.vm-chart')) hover(box,past.data.adapters[box.closest('[data-adapter]').dataset.adapter]);
    const search = root.querySelector('#vm-search'), sort = root.querySelector('#vm-sort');
    if (sort) sort.onchange = () => { state.sort = sort.value; again() };
    if (search) search.oninput = () => {
      state.q = search.value;
      const at = search.selectionStart;
      again().then(() => { const s = root.querySelector('#vm-search'); if (s) { s.focus(); s.setSelectionRange(at,at) } });
    };
  }

  // The device panel of a host: what it carries, its adapters, then the recent polls.
  function report(d,history) {
    const v = d.latest, x = v.esxi;
    const facts = x ? [['Virtual machines',x.vms == null ? null : `${formatCount(x.running)} running of ${formatCount(x.vms)}`],['Virtual switches',formatCount(x.switches)],
      ['Processor',x.cpu_pct == null ? null : x.cpu_pct+'%'],['Memory',x.memory_pct == null ? null : x.memory_pct+'%'],['Maintenance mode',x.maintenance ? 'On' : null]].filter(([,n]) => n) : [];
    const head = x ? `<h3>Virtualization</h3><dl class="ups-facts">${facts.map(([k,n]) => `<div><dt>${k}</dt><dd>${esc(n)}</dd></div>`).join('')}</dl>
      <p><button data-goto-esxi>Open virtual switches and machines</button></p>` : v.status === 'error' && v.fingerprint ? trustBox(d) : `<p>${esc(v.reason || 'Waiting for the first poll.')}</p>`;
    const nics = (v.ports || []).map(p => {
      const peer = (v.neighbors || []).find(n => n.port === p.port);
      return [esc(p.port),badge(connected(p) ? 'online' : 'error').replace(/>[^<]*<\/span>$/,`>${esc(connected(p) ? say(d).up || 'Up' : say(d).up ? say(d).lost : 'Down')}</span>`),esc(p.speed || '—'),esc(p.description || '—'),
        peer ? esc([peer.remote_name,peer.remote_port].filter(Boolean).join(' · ')) : '—',rate(p.tx_bps),rate(p.rx_bps)];
    });
    const log = history.length ? table(['Time','Result','Diagnostic'],history.map(h => [date(h.stamp),badge(h.status),esc(h.reason)])) : '<p>Waiting for the first poll.</p>';
    return [head,(nics.length ? '<h3>Physical adapters</h3>'+table(['Adapter','Link','Speed','Use','Connected to','Out','In'],nics) : '')+'<h3>Recent polls</h3>'+log];
  }
  // Clients and the network diagram show the same machines. One read serves both until a
  // host reports again; a failed read is repeated at a later refresh.
  let kept = null;
  const available = () => !currentUser.monitor_only && !preview() && scoped().some(isHost);
  const place = () => JSON.stringify([tenant,$('site').value,admin]);
  // Resolves to the hosts of the open site, or to null when they could not be read.
  function hosts() {
    if (!available()) return Promise.resolve([]);
    const at = place(), key = at+JSON.stringify(scoped().filter(isHost).map(d => d.id+':'+d.latest.stamp));
    if (kept?.key !== key || kept.failed && Date.now()-kept.at > refreshEvery-1000) {
      const entry = kept = {key,place:at,at:Date.now(),list:kept?.place === at ? kept.list : null};
      entry.wait = api('virtual?site='+encodeURIComponent($('site').value)).then(r => { entry.list = r?.hosts || [] },() => { entry.failed = true })
        .then(() => {
          if (page === 'diagram' && kept === entry) diagramPage();
          return entry.failed ? null : entry.list;
        });
    }
    return kept.wait;
  }
  // The hosts already read for the open site, or null while the first read runs.
  function snapshot() {
    if (!available()) return [];
    hosts();
    return kept.place === place() ? kept.list : null;
  }
  const failed = () => !!kept?.failed;
  document.addEventListener('click',e => {
    if (e.target.closest('[data-goto-esxi]')) { state.open = null; if ($('detail').open) $('detail').close(); navigate('esxi') }
    const vm = e.target.closest('[data-goto-vm]');
    if (vm) { state.open = {host:vm.dataset.vmHost,vm:vm.dataset.gotoVm}; navigate('esxi') }
  });
  return {page:show,report,available,hosts,snapshot,failed,vlanName};
})();
operationsPages.esxi = virtualView.page;
