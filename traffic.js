'use strict';

// Connector traffic: which site, and which of its connectors, sends the hub the most.
// The hub counts every exchange per connector in 10-minute buckets (hub_traffic.py):
// roughly how many bytes, and how many syslog lines, SNMP traps, firewall log lines
// and device results it carried. Nothing here contacts a site.
const trafficView = (() => {
  const esc = escapeText;
  const state = {view:'received', hours:'24', sort:'bytes'};
  const number = n => Number(n || 0).toLocaleString();
  const bytes = n => {
    n = Number(n || 0);
    if (!n) return '—';
    const units = ['B','KB','MB','GB','TB'];
    const i = Math.min(units.length - 1, Math.floor(Math.log(n) / Math.log(1024)));
    return (n / 1024 ** i).toFixed(i ? 1 : 0) + ' ' + units[i];
  };
  const options = (list, value) => list.map(([k,v]) => `<option value="${esc(k)}" ${String(value)===String(k)?'selected':''}>${esc(v)}</option>`).join('');
  const table = (head, rows, empty) => rows.length
    ? `<div class="table-scroll"><table><thead><tr>${head.map(h => `<th>${esc(h)}</th>`).join('')}</tr></thead><tbody>${rows.join('')}</tbody></table></div>`
    : `<p>${esc(empty)}</p>`;
  // Eight distinct colours for the busiest sites; the rest share grey.
  const palette = ['#2f6fde','#e5484d','#22a06b','#f59e0b','#8b5cf6','#0ea5e9','#ec4899','#84cc16'];
  const sorts = {bytes:'Data sent', lines:'Log lines and traps', exchanges:'Check-ins', results:'Device results'};

  // What makes a site loud, in words, from its share of each kind of line.
  function cause(row) {
    const parts = [['syslog','switch syslog'],['traps','SNMP traps'],['firewall','firewall logs']]
      .map(([k, label]) => [row[k], label]).filter(([n]) => n > 0).sort((a, b) => b[0] - a[0]);
    if (!parts.length) return row.results ? 'Device polling' : 'Check-ins only';
    const [top, label] = parts[0];
    return top / row.lines >= .6 ? `Mostly ${label}` : parts.slice(0, 2).map(p => p[1]).join(' and ');
  }

  function chart(data, top) {
    const buckets = [...new Set(data.timeline.map(t => t.bucket))].sort((a, b) => a - b);
    if (buckets.length < 2) return '';
    const colour = Object.fromEntries(top.map((s, i) => [s.site, palette[i]]));
    const totals = buckets.map(b => data.timeline.filter(t => t.bucket === b).reduce((n, t) => n + t.bytes, 0));
    const peak = Math.max(1, ...totals);
    const bar = (b, i) => {
      const parts = data.timeline.filter(t => t.bucket === b).sort((x, y) => (colour[y.site] ? 1 : 0) - (colour[x.site] ? 1 : 0));
      const tip = `${date(b)}: ${bytes(totals[i])}` + parts.filter(p => p.bytes).map(p => `\n${p.site}: ${bytes(p.bytes)}`).join('');
      return `<span title="${esc(tip)}" style="display:flex;flex-direction:column-reverse;flex:1;min-width:2px;height:90px">${parts.map(p =>
        `<i style="display:block;height:${(p.bytes / peak) * 100}%;background:${colour[p.site] || '#94a3b8'}"></i>`).join('')}</span>`;
    };
    const legend = top.map((s, i) => `<span style="display:inline-flex;align-items:center;gap:6px;margin-right:14px"><i style="width:10px;height:10px;border-radius:2px;background:${palette[i]}"></i>${esc(s.site)}</span>`).join('')
      + (data.sites.length > top.length ? '<span style="display:inline-flex;align-items:center;gap:6px"><i style="width:10px;height:10px;border-radius:2px;background:#94a3b8"></i>Other sites</span>' : '');
    return `<div aria-label="Data sent to the hub over time, by site" style="display:flex;gap:1px;align-items:flex-end;margin:12px 0 6px">${buckets.map(bar).join('')}</div>
      <p><small>${legend}</small></p>`;
  }

  function render(data) {
    const key = state.sort;
    const sites = [...data.sites].sort((a, b) => b[key] - a[key]);
    const connectors = [...data.connectors].sort((a, b) => b[key] - a[key]);
    const total = sites.reduce((n, s) => n + s[key], 0);
    const loudest = sites[0];
    const top = [...data.sites].slice(0, palette.length);
    const value = row => key === 'bytes' ? bytes(row.bytes) : number(row[key]);
    const meter = row => {
      const share = total ? row[key] / total : 0;
      return `<span style="display:flex;align-items:center;gap:8px"><span style="flex:1;min-width:60px;height:6px;border-radius:3px;background:color-mix(in srgb,currentColor 12%,transparent)">
        <i style="display:block;height:100%;width:${(share * 100).toFixed(1)}%;border-radius:3px;background:var(--accent,#2f6fde)"></i></span><small>${(share * 100).toFixed(share < .1 ? 1 : 0)}%</small></span>`;
    };
    // With one site in view, the loudest of its connectors is the useful answer.
    const one = sites.length === 1 && connectors.length > 1;
    const lead = one ? connectors[0] : loudest;
    const headline = lead && total
      ? `<article class="op-box"><small>${one ? 'Loudest Stratum Sensor' : 'Loudest site'}</small><b style="font-size:22px;display:block">${esc(one ? lead.name || lead.id : lead.site)}</b>
          <small>${value(lead)} · ${(lead[key] / total * 100).toFixed(0)}% of all ${esc(sorts[key].toLowerCase())} · ${esc(cause(lead))}</small></article>` : '';
    const tile = (label, v) => `<article class="op-box"><small>${label}</small><b style="font-size:22px;display:block">${v}</b></article>`;
    const sum = k => data.sites.reduce((n, s) => n + s[k], 0);
    return `<div class="op-grid">${headline}${tile('Data from all sites', bytes(sum('bytes')))}${tile('Log lines and traps', number(sum('lines')))}${tile('Device results', number(sum('results')))}</div>
      ${chart(data, top)}
      <h2>Sites</h2>${table(['Site', sorts[key], 'Share', 'Syslog', 'Traps', 'Firewall', 'Results', 'Stratum Sensors', 'Mostly'],
        sites.map(s => `<tr><td><b>${esc(s.site)}</b></td><td>${value(s)}</td><td style="min-width:120px">${meter(s)}</td><td>${number(s.syslog)}</td><td>${number(s.traps)}</td>
          <td>${number(s.firewall)}</td><td>${number(s.results)}</td><td>${number(s.connectors)}</td><td>${esc(cause(s))}</td></tr>`),
        'No Stratum Sensor has checked in during this window. Sites polled by the server itself do not appear here.')}
      <h2>Stratum Sensors</h2>${table(['Stratum Sensor', 'Site', sorts[key], 'Check-ins', 'Syslog', 'Traps', 'Firewall', 'Results', 'Last seen'],
        connectors.map(c => `<tr><td>${esc(c.name || c.id)}</td><td>${esc(c.site)}</td><td>${value(c)}</td><td>${number(c.exchanges)}</td><td>${number(c.syslog)}</td>
          <td>${number(c.traps)}</td><td>${number(c.firewall)}</td><td>${number(c.results)}</td><td>${c.last_seen ? esc(date(c.last_seen)) : '—'}</td></tr>`), 'Nothing yet.')}
      <p><small>Data is the size of each check-in as the hub reads it, before TLS. A Stratum Sensor that is idle still checks in every few seconds.</small></p>`;
  }

  const views = `<div class="segmented" role="group" aria-label="View">${[['received','Received'],['projected','Projected']].map(([k,v]) => `<button type="button" data-view="${k}" aria-pressed="false">${v}</button>`).join('')}</div>`;
  const wireViews = root => root.querySelectorAll('[data-view]').forEach(b => {
    b.setAttribute('aria-pressed', String(b.dataset.view === state.view));
    b.onclick = () => { state.view = b.dataset.view; root.key = null; showOperation() };
  });

  async function page(root, current) {
    if (preview()) { root.innerHTML = demoOnly('Stratum Sensor traffic','It needs the Stratum server and a Stratum Sensor.'); return }
    if (state.view === 'projected') return projectionView.page(root, () => current() && state.view === 'projected', views, wireViews);
    const p = new URLSearchParams({hours:state.hours});
    if ($('site').value) p.set('site', $('site').value);
    const data = await api('traffic/connectors?' + p);
    if (!current() || state.view !== 'received') return;
    const key = JSON.stringify([data, state]);
    if (root.key === key && root.children.length) return;
    root.key = key;
    const windows = [['1','Last hour'],['6','6 hours'],['24','24 hours'],['168','7 days'],['720','30 days'],['2160','90 days'],['8760','1 year']].filter(([h]) => Number(h) <= Math.max(168,24*data.days));
    root.innerHTML = `<div class="proj-views">${views}</div><p>Which sites and Stratum Sensors send the hub the most: syslog lines, SNMP traps, firewall logs and device results, counted per 10 minutes for ${formatCount(data.days)} days.
        Use it to find the site making the most noise.</p>
      <div class="op-row" style="justify-content:flex-end;gap:12px;flex-wrap:wrap">
        <label>Rank by <select id="traffic-sort">${options(Object.entries(sorts), state.sort)}</select></label>
        <label>Window <select id="traffic-hours">${options(windows, state.hours)}</select></label></div>
      ${render(data)}`;
    wireViews(root);
    root.querySelector('#traffic-hours').onchange = e => { state.hours = e.target.value; root.key = null; showOperation() };
    root.querySelector('#traffic-sort').onchange = e => { state.sort = e.target.value; root.key = null; showOperation() };
  }
  return {page, cause, bytes};
})();

// The Projected view: how much each site's connector will send and receive in the coming
// months, from the full days it was measured (traffic_forecast.py).
const projectionView = (() => {
  const esc = escapeText, W = 1000, DAY = 86400, {bytes} = trafficView;
  const state = {open:null, everyone:false, devices:'20', added:'10'};
  const types = {devices:'Device results',logs:'Syslog and SNMP traps',firewall:'Firewall logs',flows:'Flow records',decrypted:'Decrypted traffic findings',
    signins:'RADIUS',dhcp:'DHCP and DNS',captures:'Packet captures',checkins:'Check-ins and status'};
  const date = (at,options) => new Date(at*1000).toLocaleDateString([],{timeZone:'UTC',...(options || {year:'numeric',month:'short',day:'numeric'})});
  const range = t => t.high-t.low < .02*t.expected ? '' : `${bytes(t.low)} to ${bytes(t.high)}`;
  const speed = bps => bps==null ? '—' : bps >= 1e6 ? `${(bps/1e6).toFixed(1)} Mbps` : `${Math.max(1,Math.round(bps/1e3))} Kbps`;
  const ahead = days => days >= 360 ? 'In a year' : `In ${days/30} month${days===30 ? '' : 's'}`;
  const weekly = s => {
    if (s.state!=='measured') return '—';
    const n = s.next30.expected ? s.weekly/(s.next30.expected/30)*100 : 0;
    return Math.abs(n) < .05 ? 'Steady' : `${n > 0 ? '+' : '−'}${Math.abs(n).toFixed(1)}% a week`;
  };
  const basis = (s,least) => s.state==='measured' ? `Trend of ${formatCount(s.days)} days` : s.state==='early' ? `Early: ${s.days} of ${least} days`
    : s.state==='estimate' ? `Estimate from ${formatCount(s.devices)} device${s.devices===1 ? '' : 's'}` : 'Nothing measured yet';
  const plan = (model,idle,devices) => Object.fromEntries(['expected','low','high'].map(k => [k,30*(idle+devices*model[k])]));
  const count = value => Math.min(100000,Math.max(0,Math.floor(Number(value) || 0)));

  // ------------------------------------------------------------ all sites
  function list(data) {
    if (!data.sites.length) return empty('activity','No site has a Stratum Sensor yet','Sites that this server polls itself put no traffic on a Stratum Sensor.');
    return `<div class="table-scroll"><table class="hist-table proj-table"><thead><tr><th>Site</th><th>Last 30 days</th><th>Next 30 days</th><th>Later, a month</th><th>Trend</th><th>Busiest 10 minutes</th><th>Based on</th></tr></thead><tbody>${data.sites.map((s,i) =>
      `<tr><td><button type="button" class="link hist-open" data-open="${i}">${esc(s.site)}</button>${state.everyone ? `<small>${esc(s.organization)}</small>` : ''}</td>
        <td>${s.last30==null ? '—' : bytes(s.last30)}${s.last30 && s.last30_days < 30 ? `<small>${s.last30_days} day${s.last30_days===1 ? '' : 's'}</small>` : ''}</td>
        <td>${s.next30 ? `<b>${bytes(s.next30.expected)}</b><small>${range(s.next30)}</small>` : '—'}</td>
        <td>${s.later ? `<b>${bytes(s.later.expected)}</b><small>${ahead(s.later_days).toLowerCase()}</small>` : '—'}</td>
        <td>${weekly(s)}</td><td>${speed(s.peak_bps)}</td><td>${esc(basis(s,data.least))}</td></tr>`).join('')}</tbody></table></div>`;
  }
  function headline(data) {
    const known = data.sites.filter(s => s.next30);
    if (!known.length) return '';
    const missing = data.sites.length-known.length;
    return `<p class="cap-head"><b>About ${bytes(known.reduce((n,s) => n+s.next30.expected,0))} in the next 30 days</b><span>${formatCount(known.length)} site${known.length===1 ? '' : 's'}${missing ? `, ${formatCount(missing)} more without a figure yet` : ''}</span></p>`;
  }
  function planned(data) {
    if (!data.per_device) return '<p class="net-note">An estimate needs one site with devices that was measured for a full day.</p>';
    const t = plan(data.per_device,data.idle,count(state.devices)), n = data.per_device.sites;
    return `<p class="proj-answer"><b>About ${bytes(t.expected)} a month</b> <span>likely ${bytes(t.low)} to ${bytes(t.high)}</span></p>
      <p class="net-note">Based on what a device causes at ${n===1 ? 'the one site' : `the ${formatCount(n)} sites`} measured so far, plus the Stratum Sensor's own check-ins. Firewall logs, flow records and debug logging can add much more.</p>`;
  }
  const planner = data => `<section class="panel hist proj-plan"><div class="hist-head"><div class="hist-title"><h2>Plan a new site</h2></div><div class="hist-side"><label class="inline">Devices <input type="number" id="proj-devices" min="0" max="100000" value="${esc(state.devices)}"></label></div></div><div id="proj-planned">${planned(data)}</div></section>`;

  // ------------------------------------------------------------ one site
  const whole = (p,download) => p.up+(p.down ?? download ?? 0);
  function chart(data) {
    const past = data.points.map(p => ({at:p.at,used:whole(p,data.download),full:p.full})), next = data.ahead;
    if (!next.length) return '';
    const today = next[0].at, first = past.length ? past[0].at : today, end = next.at(-1).at+DAY;
    const top = Math.max(1,...past.map(p => p.used),...next.map(p => p.high))*1.04;
    const x = at => ((at-first)/(end-first)*W).toFixed(1), y = v => (100-Math.max(0,v)/top*97).toFixed(2);
    const runs = past.reduce((all,p,i) => { if (i && p.at-past[i-1].at <= DAY*1.5) all.at(-1).push(p); else all.push([p]); return all },[]);
    const line = runs.map(r => 'M'+r.map(p => `${x(p.at+DAY/2)} ${y(p.used)}`).join('L')+(r.length===1 ? 'h1' : '')).join('');
    const points = (key,list=next) => list.map(p => `${x(p.at+DAY/2)} ${y(p[key])}`).join('L');
    return `<div class="net-charts hist-chart cap-chart proj-chart" tabindex="0" role="group" aria-label="Traffic of ${esc(data.site.site)} per day, measured and projected. Use the arrow keys to read values.">
      <div class="net-area" style="height:240px"><span class="net-top">${bytes(top)} a day</span><svg viewBox="0 0 ${W} 100" preserveAspectRatio="none" aria-hidden="true"><path class="net-grid" d="M0 99.5H${W}M0 51.5H${W}"/>
        <path class="cap-now" d="M${x(today)} 0V100"/><path class="net-band" d="M${points('high')}L${points('low',[...next].reverse())}Z"/>
        <path class="net-line" d="${line}"/><path class="net-line cap-ahead" d="M${points('expected')}"/></svg></div>
      <div class="net-axis">${[0,.25,.5,.75,1].map(n => `<span>${esc(date(first+n*(end-first),{month:'short',day:'numeric'}))}</span>`).join('')}</div>
      <div class="net-cursor" hidden></div><div class="net-tip" role="status" hidden></div></div>
      <div class="vm-legend cap-legend"><span><i></i>Measured per day</span><span><i class="ahead"></i>Projected</span><span><i class="range"></i>Likely range</span></div>`;
  }
  function hover(root,data) {
    const box = root.querySelector('.proj-chart');
    if (!box) return;
    const all = [...data.points,...data.ahead];
    historyView.hover(box,all,{start:all[0].at,end:all.at(-1).at+DAY,step:DAY},p => p.up==null
      ? [['Projected',bytes(p.expected)],['Likely',`${bytes(p.low)} to ${bytes(p.high)}`]]
      : [['Upload',bytes(p.up)],['Download',p.down==null ? 'not counted yet' : bytes(p.down)],...(p.full ? [] : [['Stratum Sensor','away part of the day']])]);
  }
  const months = data => data.months.length ? `<h3>Month by month</h3><div class="table-scroll"><table class="hist-table"><thead><tr><th>Month</th><th>Projected</th><th>Likely range</th></tr></thead><tbody>${data.months.map(m =>
    `<tr><td>${esc(date(m.at,{month:'long',year:'numeric'}))}</td><td><b>${bytes(m.expected)}</b></td><td>${bytes(m.low)} to ${bytes(m.high)}</td></tr>`).join('')}</tbody></table></div>` : '';
  function content(data) {
    const all = Object.entries(data.types).sort((a,b) => b[1]-a[1]), sum = all.reduce((n,[,v]) => n+v,0);
    if (!sum) return '';
    return `<h3>What it sends, last 30 days</h3><ul class="cap-bars">${all.filter(([,v]) => v).map(([k,v]) => `<li><span>${esc(types[k] || k)}</span><b>${(v/sum*100).toFixed(v/sum < .1 ? 1 : 0)}%</b><i style="--part:${(v/sum*100).toFixed(1)}%"></i></li>`).join('')}</ul>`;
  }
  function added(data) {
    const s = data.site, base = s.later || s.next30, n = count(state.added);
    if (!data.per_device || !base) return '';
    const more = {expected:30*n*data.per_device.expected,low:30*n*data.per_device.low,high:30*n*data.per_device.high};
    return `<p class="proj-answer"><b>About ${bytes(base.expected+more.expected)} a month</b> <span>${bytes(more.expected)} more ${s.later ? ahead(s.later_days).toLowerCase() : 'in the next 30 days'}, likely ${bytes(more.low)} to ${bytes(more.high)}</span></p>`;
  }
  function detail(data) {
    const s = data.site;
    const why = s.state==='measured' ? `The trend compares the same weekdays since ${date(s.since)}.${s.changed ? ' The traffic jumped on that day, so only the days since then count.' : ''}`
      : s.state==='early' ? `A trend needs ${data.least} full days in a row of similar traffic, and this site has ${s.days}. Until then it is projected to stay as it is.${s.changed ? ` The traffic jumped on ${date(s.changed)}.` : ''}`
      : s.state==='estimate' ? 'No full day was measured here yet. This is what the same number of devices causes at other sites.' : 'No full day was measured here yet, and there is no other site to compare it with.';
    const more = data.per_device && s.next30 ? `<h3>If devices are added</h3><label class="proj-add">Devices <input type="number" id="proj-added" min="0" max="100000" value="${esc(state.added)}"></label><div id="proj-more">${added(data)}</div>` : '';
    return historyView.facts([['Next 30 days',s.next30 ? bytes(s.next30.expected) : '—',s.next30 ? range(s.next30) : ''],
      s.later && [ahead(s.later_days),`${bytes(s.later.expected)}`,`a month, ${range(s.later) || 'steady'}`],
      ['Last 30 days',s.last30==null ? '—' : bytes(s.last30),s.last30!=null && s.last30_days < 30 ? `${s.last30_days} days measured` : ''],
      ['Trend',weekly(s)],['Busiest 10 minutes',speed(s.peak_bps),s.peak_bps==null ? '' : 'upload, last 30 days']])
      +chart(data)+`<p class="net-note">${esc(why)} ${data.software ? `Software downloads came on top: ${bytes(data.software)} in the last 30 days. ` : ''}Figures include network headers, which are estimated. Remote consoles are not counted.</p>`
      +`<div class="cap-split proj-split">${[months(data),content(data)+more].filter(Boolean).map(part => `<div>${part}</div>`).join('')}</div>`;
  }

  // ------------------------------------------------------------ the page
  async function page(root,current,views,wire) {
    const scope = JSON.stringify([tenant,$('site').value]);
    if (root.projScope!==scope) { root.projScope = scope; Object.assign(state,{open:$('site').value ? {tenant,site:$('site').value} : null,everyone:false}) }
    const again = () => { root.key = null; showOperation() };
    const open = state.open;
    let data;
    try {
      data = open ? await api('traffic/projection/site?'+new URLSearchParams({site:open.site,organization:open.tenant})) : await api('traffic/projection'+(state.everyone ? '?everyone=true' : ''));
    } catch (error) {
      // A site that this server polls itself has no connector to project.
      if (!open || error.status!==404) throw error;
    }
    if (!current() || open!==state.open) return;
    const key = JSON.stringify(['projected',{...data,stamp:0},open,state.everyone]);
    if (root.key===key && root.children.length) return;
    // Typing in a planner is not interrupted by a refresh.
    if (root.key && root.contains(document.activeElement) && document.activeElement.matches('input')) return;
    root.key = key;
    const intro = `<div class="proj-views">${views}</div>`;
    if (open) {
      root.innerHTML = `${intro}<section class="panel hist cap"><div class="hist-head"><div class="hist-title"><button type="button" data-back>${icon('left')}All sites</button><h2>${esc(open.site)}</h2><span class="net-quiet">${data ? esc(`${data.site.organization} · ${formatCount(data.site.devices)} device${data.site.devices===1 ? '' : 's'}`) : ''}</span></div></div>
        ${data ? detail(data) : empty('activity','This site has no Stratum Sensor','This server polls it directly, so there is no Stratum Sensor traffic to project.')}</section>`;
      wire(root);
      root.querySelector('[data-back]').onclick = () => { state.open = null; again() };
      if (!data) return;
      if (data.ahead.length) hover(root,data);
      const field = root.querySelector('#proj-added');
      if (field) field.oninput = () => { state.added = field.value; root.querySelector('#proj-more').innerHTML = added(data) };
      return;
    }
    const whose = currentUser.organizations.length > 1 ? `<div class="segmented" role="group" aria-label="Organizations"><button type="button" data-everyone="" aria-pressed="${!state.everyone}">This organization</button><button type="button" data-everyone="1" aria-pressed="${state.everyone}">All organizations</button></div>` : '';
    root.innerHTML = `${intro}<p class="proj-views">How much traffic each site puts on the link between its Stratum Sensor and this server, and how much it will be. A client's own internet use is not part of it.</p>
      <section class="panel hist cap">${headline(data)}${whose ? `<div class="hist-head">${whose}</div>` : ''}<div class="proj-list">${list(data)}</div></section>${planner(data)}`;
    wire(root);
    root.querySelectorAll('[data-everyone]').forEach(b => { b.onclick = () => { state.everyone = !!b.dataset.everyone; again() } });
    root.querySelectorAll('[data-open]').forEach(b => { b.onclick = () => { const s = data.sites[Number(b.dataset.open)]; state.open = {tenant:s.tenant,site:s.site}; again() } });
    const field = root.querySelector('#proj-devices');
    field.oninput = () => { state.devices = field.value; root.querySelector('#proj-planned').innerHTML = planned(data) };
  }
  return {page};
})();
operationsPages['connector-traffic'] = trafficView.page;
