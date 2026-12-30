'use strict';
// Monitoring: the landing page. Issues the switches raised (flaps, links and
// neighbors down, hardware faults) and the clients moving the most traffic.
const issuesView = (() => {
  const kinds = {
    device_down:['Device unreachable','device'],link_down:['Link down','port'],port_flap:['Port flapping','port'],
    err_disabled:['Port error-disabled','port'],neighbor_down:['Routing neighbor down','link'],
    route_flap:['Routing neighbor flapping','link'],hardware:['Hardware fault','hardware'],mac_flap:['MAC address flapping','sync'],
    cable_errors:['Damaged frames on a port','port'],link_slow:['Link slower than it should be','port'],optic_weak:['Fiber optic weakening','port'],fabric_down:['VXLAN fabric fault','link'],fabric_mismatch:['VXLAN settings differ between switches','link'],
    meraki_alert:['Meraki dashboard alert','warning'],
    ups_on_battery:['UPS on battery','power'],ups_battery:['UPS battery problem','power'],
    ups_bypass:['UPS not protecting its load','power'],ups_overload:['UPS load high','power']
  };
  const groups = {links:['link_down','port_flap','err_disabled','mac_flap','cable_errors','link_slow','optic_weak'],routing:['neighbor_down','route_flap','fabric_down','fabric_mismatch'],
    hardware:['hardware'],devices:['device_down','meraki_alert'],power:['ups_on_battery','ups_battery','ups_bypass','ups_overload']};
  const state = {range:'active',group:'',talkers:1,issues:null,traffic:null,at:0,key:'',error:'',open:''};
  const bytes = n => {
    if (n == null) return '—';
    const units = ['B','KB','MB','GB','TB','PB'];
    let i = 0;
    while (n >= 1000 && i < units.length-1) { n /= 1000; i++ }
    return (i ? n.toFixed(n < 10 ? 1 : 0) : n) + ' ' + units[i];
  };
  const bits = n => {
    if (n == null) return '—';
    const units = ['bps','Kbps','Mbps','Gbps','Tbps'];
    let i = 0;
    while (n >= 1000 && i < units.length-1) { n /= 1000; i++ }
    return (i ? n.toFixed(n < 10 ? 1 : 0) : Math.round(n)) + ' ' + units[i];
  };
  const windows = {active:24,day:24,week:168,month:720,quarter:2160,year:8760};
  const hoursFor = () => windows[state.range];
  async function load(force=false) {
    const site = $('site').value;
    const key = [tenant,site,hoursFor(),state.talkers].join('|');
    if (!force && key===state.key && Date.now()-state.at < refreshEvery-1000) return;
    state.key = key;
    state.at = Date.now();
    const q = s => s ? '&site='+encodeURIComponent(s) : '';
    try {
      const [found,traffic] = await Promise.all([api(`issues?hours=${hoursFor()}${q(site)}`),api(`talkers?hours=${state.talkers}${q(site)}`)]);
      if (key!==state.key) return;
      state.issues = found;
      state.traffic = traffic;
      state.error = '';
    } catch (e) {
      if (key!==state.key) return;
      state.error = e.message;
    }
    if (page==='monitoring') draw();
  }
  function tile(label,value,tone='',hint='') {
    return `<div class="health-metric ${tone}"><span>${label}</span><strong>${value==null ? '—' : formatCount(value)}</strong>${hint ? `<small>${escapeText(hint)}</small>` : ''}</div>`;
  }
  function issueRow(i) {
    const [title,glyph] = kinds[i.kind] || [i.title || i.kind,'warning'];
    const ended = i.closed != null;
    const tone = ended ? 'ended' : i.severity;
    const port = ['link_down','port_flap','err_disabled','cable_errors','link_slow','optic_weak'].includes(i.kind) ? ` data-interface="${escapeText(i.subject)}"` : '';
    const when = ended ? `Ended ${ago(i.closed)} ago` : i.opened===i.seen ? `Since ${ago(i.opened)} ago` : `Since ${ago(i.opened)} ago · last ${ago(i.seen)} ago`;
    const extra = i.detail || (i.changes > 1 ? `${formatCount(i.changes)} changes` : '');
    const open = state.open===i.id;
    return `<li class="issue ${tone}">
      <span class="health-dot" aria-hidden="true"></span>
      <div class="issue-main">
        <b>${alertArt(ended ? glyph : i.severity==='critical' && glyph==='warning' ? 'critical' : glyph)}<span>${escapeText(title)}</span>${i.subject ? `<code>${escapeText(i.subject)}</code>` : ''}</b>
        <small>${escapeText(when)}${extra ? ' · '+escapeText(extra) : ''} · <button class="link" data-before="${i.opened}" data-at="${escapeText(i.site)}">What changed before</button></small>
        ${open ? `<ol class="issue-changes" data-for="${escapeText(i.id)}"><li>Loading changes…</li></ol>` : ''}
      </div>
      <button class="issue-device" data-device="${escapeText(i.device)}"${port} title="Open ${escapeText(i.device_name)}">${icon('switch')}<span>${escapeText(i.device_name)}</span></button>
      <small class="issue-site">${escapeText(i.site)}</small>
      <span class="badge ${ended ? 'online' : i.severity==='critical' ? 'error' : 'partial'}">${ended ? 'Ended' : i.severity==='critical' ? 'Critical' : 'Warning'}</span>
      <span class="issue-source" title="${i.source==='syslog' ? 'Reported by the switch over syslog' : 'Seen by comparing polls'}">${i.source==='syslog' ? 'Syslog' : 'Poll'}</span>
      ${['port_flap','route_flap','link_down','neighbor_down'].includes(i.kind) ? `<button class="link" data-changes="${escapeText(i.id)}" aria-expanded="${open}">${open ? 'Hide changes' : 'Changes'}</button>` : '<span></span>'}
    </li>`;
  }
  function talkerRow(c,top,rank) {
    const total = c.rx + c.tx;
    const width = top ? Math.max(2,Math.round(100*total/top)) : 0;
    const glyph = c.kind==='wireless' ? 'wifi' : 'plug';
    const name = c.name || (c.kind==='shared' ? `${c.clients} clients` : c.ip || c.mac || 'Unknown client');
    const where = c.kind==='wireless' ? [c.ap ? 'AP '+c.ap : null,c.ssid].filter(Boolean).join(' · ') :
      [c.port,c.vlan ? 'VLAN '+c.vlan : null].filter(Boolean).join(' · ');
    const ids = [c.ip,c.mac].filter(Boolean).filter(v=>v!==name).join(' · ');
    const rate = c.rx_bps!=null ? `${bits(c.tx_bps)} ↓ · ${bits(c.rx_bps)} ↑ now` : state.talkers > 24 ? c.last ? `Last seen ${ago(c.last)} ago` : '' : 'Not seen in the last poll';
    return `<li>
      <span class="talker-rank">${rank}</span>
      <div class="talker-who"><b>${icon(glyph)}<span>${escapeText(name)}</span>${c.kind==='shared' ? '<em>Shared port</em>' : ''}</b>
        <small>${escapeText(ids || '—')}</small></div>
      <button class="talker-where" data-device="${escapeText(c.device)}"${c.kind!=='wireless' && c.port ? ` data-interface="${escapeText(c.port)}"` : ''}>
        <span>${escapeText(c.device_name)}</span><small>${escapeText(where || c.site)}</small></button>
      <div class="talker-volume" title="${escapeText(`Download ${bytes(c.tx)}, upload ${bytes(c.rx)}`)}">
        <strong>${bytes(total)}</strong>
        <span class="talker-bar" aria-hidden="true"><i style="width:${width}%"></i></span>
        <small>${bytes(c.tx)} ↓ · ${bytes(c.rx)} ↑</small></div>
      <small class="talker-rate">${escapeText(rate)}</small>
    </li>`;
  }
  function draw() {
    const view = $('monitoring-view');
    const data = state.issues, traffic = state.traffic;
    if (!data || !traffic) {
      view.innerHTML = state.error ? `<div class="panel">${empty('warning','Monitoring is unavailable',state.error,'<button id="issues-retry">Retry</button>')}</div>` :
        `<div class="panel">${empty('pulse','Loading monitoring','Reading issues and traffic for this view.')}</div>`;
      $('issues-retry')?.addEventListener('click',()=>load(true));
      return;
    }
    const s = data.summary;
    let list = data.issues;
    if (state.range==='active') list = list.filter(i=>i.closed==null);
    if (state.group) list = list.filter(i=>groups[state.group].includes(i.kind));
    const count = k => groups[k].reduce((n,kind)=>n+(s.kinds[kind]||0),0);
    const tone = s.critical ? 'error' : s.warning ? 'partial' : 'online';
    const headline = s.critical ? `${formatCount(s.critical)} critical issue${s.critical===1?'':'s'} need attention` :
      s.warning ? `${formatCount(s.warning)} warning${s.warning===1?'':'s'} to review` : 'No active issues';
    const detail = s.active ? `On ${formatCount(s.devices)} device${s.devices===1?'':'s'}${$('site').value ? ' at '+escapeText($('site').value) : ''}.` :
      'Switches have not raised any flaps, outages or hardware faults in this view.';
    const chip = (key,label) => `<button data-group="${key}" aria-pressed="${state.group===key}">${label} <small>${formatCount(key ? count(key) : s.active)}</small></button>`;
    const ranges = [['active','Active'],['day','24 hours'],['week','7 days'],['month','30 days'],['quarter','90 days'],['year','1 year']].map(([k,l])=>
      `<button data-range="${k}" aria-pressed="${state.range===k}">${l}</button>`).join('');
    const top = traffic.clients[0] ? traffic.clients[0].rx + traffic.clients[0].tx : 0;
    const emptyIssues = state.range==='active' ? empty('check','Nothing is wrong right now','Ended issues stay listed under the longer periods.')
      : empty('check','No issues in this window','Port flaps, links and neighbors going down, and hardware faults appear here.');
    const syslogHint = data.syslog_seen ? `Syslog last reported ${ago(data.syslog_seen)} ago.` :
      'No syslog received yet. Hardware faults, and flaps shorter than the poll interval, need switches to send syslog to their Stratum Relay.';
    view.innerHTML = `${adviceView.slot()}<div class="panel issue-summary ${tone}">
        <div class="health-state"><span class="health-pulse" aria-hidden="true"></span>
          <div><small>Issues${$('site').value ? ' · '+escapeText($('site').value) : ''}</small><strong>${headline}</strong><p>${detail}</p></div></div>
        <div class="health-metrics issue-metrics">
          ${tile('Links and ports',count('links'),count('links') ? 'partial' : '','Flaps, links down, error-disabled')}
          ${tile('Routing',count('routing'),count('routing') ? 'error' : '','Neighbors down or flapping')}
          ${tile('Hardware',count('hardware'),count('hardware') ? 'error' : '','Fans, power, temperature, modules')}
          ${tile('Unreachable',count('devices'),count('devices') ? 'error' : '','Devices failing to poll')}
        </div></div>
      <div class="monitoring-grid">
        <section class="panel issues-panel" aria-label="Issues">
          <div class="panel-title"><h2>Issues</h2><div class="segmented" role="group" aria-label="Time range">${ranges}</div></div>
          <div class="issue-filters" role="group" aria-label="Issue type">${chip('','All')}${chip('links','Links and ports')}${chip('routing','Routing')}${chip('hardware','Hardware')}${chip('devices','Unreachable')}${chip('power','UPS power')}</div>
          ${list.length ? `<ul class="issue-list">${list.map(issueRow).join('')}</ul>` : emptyIssues}
          <p class="view-note issue-note">${icon('shield')}<span>A port or neighbor that changes state ${formatCount(data.changes)} times within ${Math.round(data.window/60)} minutes is flapping. ${escapeText(syslogHint)}</span></p>
        </section>
        <section class="panel talkers-panel" aria-label="Top talkers">
          <div class="panel-title"><h2>Top talkers</h2><span class="count">${formatCount(traffic.client_count)}</span>
            <div class="segmented" role="group" aria-label="Traffic window">${[[1,'1 hour'],[24,'24 hours'],[168,'7 days'],[720,'30 days'],[2160,'90 days'],[8760,'1 year']].map(([h,t])=>`<button data-talkers="${h}" aria-pressed="${state.talkers===h}">${t}</button>`).join('')}</div></div>
          ${traffic.clients.length ? `<div class="talker-total"><span>Total measured</span><strong>${bytes(traffic.total.rx+traffic.total.tx)}</strong>
              <small>${bytes(traffic.total.tx)} download · ${bytes(traffic.total.rx)} upload · ${formatCount(traffic.reporting_devices)} reporting device${traffic.reporting_devices===1?'':'s'}</small></div>
            <ol class="talker-list">${traffic.clients.map((c,i)=>talkerRow(c,top,i+1)).join('')}</ol>`
            : empty('activity','No client traffic measured yet','Traffic appears after two polls of a switch that reports traffic per port, or of a Catalyst 9800.')}
          <p class="view-note issue-note">${icon('shield')}<span>Wired traffic is the rate of the client’s switch port where the switch reports it; ports to other switches, routers and access points are left out. Wireless traffic comes from Catalyst 9800 client counters. Download is toward the client.${admin ? '' : ' Viewers see shortened MAC addresses.'}</span></p>
        </section>
      </div>`;
    adviceView.mount();
    if (state.open) changes(state.open);
  }
  async function changes(id) {
    const box = $('monitoring-view').querySelector(`.issue-changes[data-for="${CSS.escape(id)}"]`);
    if (!box) return;
    try {
      const data = await api('issues/'+encodeURIComponent(id));
      if (!data.changes.length) { box.innerHTML = '<li>No recorded changes.</li>'; return }
      box.innerHTML = data.changes.map(c=>`<li class="${c.state}"><time title="${date(c.stamp)}">${ago(c.stamp)} ago</time>
        <span>${c.state==='up' ? 'Came up' : 'Went down'}</span><small>${c.source==='syslog' ? 'Syslog' : 'Poll'}</small></li>`).join('');
    } catch (e) { box.innerHTML = `<li>${escapeText(e.message)}</li>` }
  }
  $('monitoring-view').addEventListener('click',e=>{
    const b = e.target.closest('button');
    if (!b) return;
    if (b.dataset.range) { state.range = b.dataset.range; load(true); draw(); return }
    if (b.dataset.group !== undefined) { state.group = b.dataset.group; draw(); return }
    if (b.dataset.talkers) { state.talkers = Number(b.dataset.talkers); load(true); return }
    if (b.dataset.changes) { state.open = state.open===b.dataset.changes ? '' : b.dataset.changes; draw(); return }
    if (b.dataset.before) { timelineView.open({at:Number(b.dataset.before),site:b.dataset.at}); return }
    if (b.dataset.device && devices.some(d=>d.id===b.dataset.device)) inspect(b.dataset.device,b.dataset.interface || undefined);
  });
  return {
    page() { draw(); load() },
    reset() { state.issues = state.traffic = null; state.key = '' }
  };
})();
