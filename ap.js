'use strict';

// Both the controller drawer and wireless inventory open this same scoped snapshot.
const refreshAccessPoint = (() => {
  const panel = $('ap-panel');
  const search = $('client-search');
  let target, report, ssid = null, generation = 0;

  function signal(rssi) {
    if (!Number.isInteger(rssi)) return '—';
    const level = rssi >= -55 ? 4 : rssi >= -67 ? 3 : rssi >= -75 ? 2 : 1;
    return `<span class="signal"><svg aria-hidden="true" viewBox="0 0 20 16">
      ${[1,2,3,4].map(i=>`<rect x="${(i-1)*5}" y="${16-i*4}" width="3" height="${i*4}" rx=".8"
        fill="${i<=level?'currentColor':'var(--border)'}"/>`).join('')}</svg>${rssi} dBm</span>`;
  }

  function radioLine(radio) {
    const value = radio.utilization;
    const label = radio.band || 'Radio '+radio.slot;
    const channel = radio.channel ? 'Channel '+radio.channel : 'Slot '+radio.slot;
    const meter = Number.isInteger(value)
      ? `<meter min="0" max="100" value="${value}" aria-label="${escapeText(label)} utilization"></meter><b>${value}%</b>`
      : '<span class="no-reading">Unavailable</span>';
    return `<div class="radio-line"><strong>${escapeText(label)}</strong><span>${escapeText(channel)}</span>${meter}</div>`;
  }

  function clients() {
    const list = report.clients;
    search.parentElement.hidden = !list?.length;
    const q = search.value.toLowerCase().trim();
    const filtered = list?.filter(c=>(ssid===null || c.ssid===ssid) &&
      [c.mac,c.ssid,c.hostname,c.ip].join(' ').toLowerCase().includes(q));
    $('client-count').textContent = formatCount(filtered?.length);
    const area = $('ap-clients');
    if (!filtered?.length) {
      area.textContent = !list ? 'Client associations unavailable.' : !list.length
        ? 'No clients connected.' : q ? 'No clients match your search.' : 'No clients on this SSID.';
      return;
    }
    const bands = new Map(report.radios?.map(r=>[r.slot,r.band]));
    const scroll = area.firstElementChild?.scrollTop || 0;
    area.innerHTML = table(['Client','SSID','Band','Channel','Signal strength'],filtered.map(c=>[
      c.id ? `<button class="ap-link station-link" data-station="${escapeText(c.id)}" data-controller="${escapeText(target.controller)}">
        <span>${escapeText(c.hostname || c.mac)}<small>${escapeText(c.ip || (c.hostname ? c.mac : 'Client details'))}</small></span>${icon('right')}</button>`
        : escapeText(c.mac),escapeText(c.ssid),escapeText(bands.get(c.slot)),formatCount(c.channel),signal(c.rssi)
    ]));
    area.firstElementChild.scrollTop = scroll;
  }

  function render() {
    const radios = report.radios?.slice().sort((a,b)=>a.slot-b.slot);
    $('ap-radios').innerHTML = radios?.length ? radios.map(radioLine).join('') : 'Radio measurements unavailable.';
    const networks = new Set(report.ssids || []);
    for (const c of report.clients || []) if (c.ssid) networks.add(c.ssid);
    if (!networks.has(ssid)) ssid = null;
    const group = $('ap-ssids');
    group.replaceChildren();
    if (!networks.size) group.textContent = report.ssids ? 'No SSIDs reported.' : 'SSID information unavailable.';
    else {
      for (const name of [null,...networks]) {
        const button = document.createElement('button');
        button.textContent = name ?? 'All';
        button.setAttribute('aria-pressed',String(name===ssid));
        button.onclick = () => {
          ssid = name;
          for (const item of group.children) item.setAttribute('aria-pressed',String(item===button));
          clients();
        };
        group.append(button);
      }
    }
    $('ap-message').hidden = true;
    $('ap-content').hidden = false;
    clients();
  }

  function unavailable(reason) {
    report = null;
    $('ap-content').hidden = true;
    $('ap-message').hidden = false;
    $('ap-message').textContent = reason;
    for (const id of ['ap-ssids','ap-radios','ap-clients','client-count']) $(id).replaceChildren();
  }

  async function refresh() {
    if (!panel.open || !target) return;
    const d = scoped().find(device=>device.id===target.controller);
    const p = d?.latest.access_points?.find(point=>point.id===target.ap);
    if (!p) return panel.close();
    const request = ++generation;
    $('ap-title').textContent = p.name || p.address || 'Access point';
    $('ap-actions').hidden = !admin || !wirelessSetup.capable(d);
    $('ap-config').onclick = () => wirelessSetup.open(d,'aps',p.name || '');
    const context = [p.address,d.name,d.site,date(d.latest.stamp)].filter(Boolean).join(' · ');
    $('ap-meta').innerHTML = apBadge(p)+'<span>'+escapeText(context)+'</span>';
    if (!inUse(d)) return unavailable('The controller is marked offline and not read.');
    if (noReport(d)) return unavailable('The controller report is stale. Waiting for a new poll.');
    if (!p.joined) return unavailable(p.joined===false
      ? 'This access point is not joined. Client and radio data are unavailable.'
      : 'AP join status unavailable.');
    if (report && report.stamp===d.latest.stamp) return;
    if (!report) unavailable('Loading access point…');
    try {
      const data = await api('devices/'+encodeURIComponent(d.id)+'/access-points/'+encodeURIComponent(p.id));
      if (!panel.open || request!==generation || !data) return;
      report = data;
      render();
    } catch(e) {
      if (request===generation && panel.open) unavailable(e.message);
    }
  }

  document.addEventListener('click',e=>{
    const button = e.target.closest('button[data-ap]');
    if (!button) return;
    target = {controller:button.dataset.controller,ap:button.dataset.ap};
    ssid = null;
    search.value = '';
    report = null;
    panel.showModal();
    panel.scrollTop = 0;
    notesView.mount($('ap-notes'),{kind:'ap',device:target.controller,ref:target.ap});
    refresh();
  });
  panel.onclose = () => {
    if ($('client-panel').open) $('client-panel').close();
    generation++;
    target = null;
    search.value = '';
    $('ap-meta').replaceChildren();
    $('ap-title').textContent = '';
    unavailable('');
  };
  search.oninput = () => { if (report) clients() };
  return refresh;
})();

// Client requests follow the current association, even when the original AP changes.
const refreshClient = (() => {
  const panel = $('client-panel');
  const chart = $('signal-chart');
  const range = $('signal-range');
  let target, report, generation = 0, hours = 1;

  const localStamp = stamp => new Date(stamp*1000).toLocaleString([],{
    month:'short',day:'numeric',hourCycle:'h23',hour:'2-digit',minute:'2-digit',second:'2-digit'
  });

  function plot() {
    if (!report || !panel.open) return;
    for (const button of range.children) button.setAttribute('aria-pressed',String(+button.dataset.hours===hours));
    const readout = $('signal-readout');
    const start = report.stamp - hours*3600;
    const samples = report.observations.filter(s=>s.stamp>=start);
    const valid = samples.filter(s=>Number.isInteger(s.rssi));
    readout.replaceChildren();
    chart.onpointermove = chart.onpointerdown = chart.onpointerleave = chart.onkeydown = null;
    if (!valid.length) {
      chart.removeAttribute('tabindex');
      chart.textContent = 'No signal readings in the selected period.';
      return;
    }
    const width = Math.max(200,chart.clientWidth), left = 34, right = width-9;
    const high = Math.max(-30,Math.ceil(Math.max(...valid.map(p=>p.rssi))/10)*10);
    const low = Math.min(-90,Math.floor(Math.min(...valid.map(p=>p.rssi))/10)*10);
    const x = stamp => left+(right-left)*(stamp-start)/(hours*3600);
    const y = rssi => 12+(high-rssi)/(high-low)*126;
    const time = stamp => new Date(stamp*1000).toLocaleString([], {hourCycle:'h23',...(hours>24?{month:'short',day:'numeric'}:{}),hour:'2-digit',minute:'2-digit'});
    let grid = '', lines = '', path = '', previous;
    for (let level=high; level>=low; level-=high-low>80?30:20) {
      grid += `<path d="M${left} ${y(level)}H${right}" stroke="var(--line)" stroke-dasharray="3 4"/>
        <text y="${y(level)+4}">${level}</text>`;
    }
    const ticks = hours>24 ? width>440 ? 3 : 2 : width>440 ? 6 : width>250 ? 3 : 2;
    for (let i=0;i<=ticks;i++) {
      const stamp = start+hours*3600*i/ticks;
      grid += `<text x="${x(stamp)}" y="164" text-anchor="${!i?'start':i===ticks?'end':'middle'}">${time(stamp)}</text>`;
    }
    function finishLine() {
      if (!previous) return;
      lines += `<path d="${path}V138H${x(previous.first)}Z" fill="url(#signal-fill)"/>
        <path class="signal-segment" d="${path}" fill="none" stroke="var(--green)" stroke-width="2" stroke-linejoin="round"/>`;
      if (previous.first===previous.stamp)
        lines += `<circle cx="${x(previous.stamp)}" cy="${y(previous.rssi)}" r="3" fill="var(--green)"/>`;
      previous = null;
      path = '';
    }
    for (const sample of samples) {
      if (!Number.isInteger(sample.rssi)) { finishLine(); continue }
      if (previous && sample.stamp-previous.stamp>report.interval*1.7) finishLine();
      path += (previous?'L':'M')+x(sample.stamp)+' '+y(sample.rssi);
      previous = {...sample,first:previous?.first ?? sample.stamp};
    }
    finishLine();
    chart.tabIndex = 0;
    chart.innerHTML = `<svg viewBox="0 0 ${width} 172" aria-hidden="true">
      <defs><linearGradient id="signal-fill" x1="0" y1="0" x2="0" y2="1">
        <stop stop-color="var(--green)" stop-opacity=".23"/><stop offset="1" stop-color="var(--green)" stop-opacity="0"/>
      </linearGradient></defs>
      <g fill="var(--muted)" font-size="11">${grid}</g>${lines}
      <g id="probe"><path d="M0 7V138" stroke="var(--muted)" stroke-dasharray="3 3"/>
        <circle r="4.5" fill="var(--green)" stroke="var(--panel)" stroke-width="2"/></g>
      </svg>`;
    let active;
    function select(i) {
      active = Math.max(0,Math.min(samples.length-1,i));
      const s = samples[active];
      const probe = $('probe');
      probe.setAttribute('transform','translate('+x(s.stamp)+' 0)');
      const dot = probe.querySelector('circle');
      if (Number.isInteger(s.rssi)) dot.setAttribute('cy',y(s.rssi));
      dot.setAttribute('visibility',Number.isInteger(s.rssi)?'visible':'hidden');
      const value = Number.isInteger(s.rssi) ? s.rssi+' dBm' : 'Unavailable';
      readout.innerHTML = `<strong>${value}</strong><span>${objectIcon('aps')}${escapeText(s.ap_name)} · ${time(s.stamp)}</span>`;
    }
    chart.onpointermove = chart.onpointerdown = e => {
      const pos = e.clientX-chart.getBoundingClientRect().left;
      let best = 0;
      for (let i=1;i<samples.length;i++)
        if (Math.abs(x(samples[i].stamp)-pos)<Math.abs(x(samples[best].stamp)-pos)) best=i;
      select(best);
    };
    chart.onpointerleave = () => select(samples.length-1);
    chart.onkeydown = e => {
      if (['ArrowLeft','ArrowRight'].includes(e.key)) {
        e.preventDefault();
        select(active+(e.key==='ArrowLeft'?-1:1));
      }
    };
    select(samples.length-1);
  }

  function render() {
    const c = report;
    $('client-message').hidden = true;
    $('client-content').hidden = false;
    for (const b of range.children) b.hidden = +b.dataset.hours>24 && b.dataset.hours>c.kept_days*24;
    $('client-title').textContent = c.hostname || c.mac;
    $('client-art').innerHTML = objectIcon('clients');
    $('client-meta').textContent = [c.controller,'Last poll '+localStamp(c.stamp)].join(' · ');
    const fields = [['Hostname',c.hostname,'devices'],['IP address',c.ip,'interfaces'],['MAC address',c.mac,'members'],
      ['Connected AP',c.ap_name,'aps'],['SSID',c.ssid,'ssids'],['Current signal',Number.isInteger(c.rssi)?c.rssi+' dBm':null,'wl-gauge']];
    $('client-facts').innerHTML = fields.map(([label,value,art])=>
      `<div><dt>${label}${objectIcon(art)}</dt><dd>${escapeText(value ?? 'Unavailable')}</dd></div>`).join('');
    const native = c.mobility?.length;
    const moves = native ? c.mobility : c.observations.filter((s,i,all)=>!i || s.ap_id!==all[i-1].ap_id);
    $('roam-source').textContent = (native?'Controller associations':'Observed from polls')+' · '+(c.kept_days>1?c.kept_days+' days':'24h');
    wifiHealth.mount($('client-health'),target);
    $('roaming').innerHTML = moves.map((s,i)=>{
      const previous = moves[i-1];
      const action = !previous ? (native?'Associated':'First seen') :
        native && previous.ap_name===s.ap_name ? 'Reassociated' : (native?'Roamed':'AP changed');
      return `<div class="move"><time>${localStamp(s.stamp)}</time><strong>${objectIcon('aps')}${escapeText(s.ap_name || 'Unknown AP')}</strong>
        <span>${action}</span></div>`;
    }).reverse().join('');
    plot();
  }

  function clear(reason) {
    report = null;
    $('client-content').hidden = true;
    wifiHealth.mount($('client-health'),null);
    $('client-title').textContent = 'Wireless client';
    $('client-message').hidden = false;
    $('client-message').textContent = reason;
    chart.onpointermove = chart.onpointerdown = chart.onpointerleave = chart.onkeydown = null;
    for (const id of ['client-meta','client-facts','signal-readout','signal-chart','roaming','roam-source']) $(id).replaceChildren();
  }

  async function refresh() {
    if (!target || !panel.open) return;
    const d = scoped().find(row=>row.id===target.controller);
    if (!d) return panel.close();
    const request = ++generation;
    if (!inUse(d)) return clear('The controller is marked offline and not read.');
    if (noReport(d)) return clear('The controller report is stale. Waiting for a new poll.');
    if (report && report.stamp===d.latest.stamp) return;
    try {
      const data = await api('devices/'+encodeURIComponent(d.id)+'/clients/'+encodeURIComponent(target.station));
      if (!data || !panel.open || request!==generation) return;
      report = data;
      render();
    } catch(e) {
      if (panel.open && request===generation) clear(e.message);
    }
  }

  range.onclick = e => {
    const value = e.target.closest('button')?.dataset.hours;
    if (value) { hours = Number(value); plot() }
  };
  // The AP drawer, the Clients page and Wi-Fi health open the same client panel.
  for (const id of ['site-clients-view','operations-view']) $(id).addEventListener('click',e => {
    const button = e.target.closest('[data-station]');
    if (button) open(button);
  });
  $('ap-clients').onclick = e => {
    const button = e.target.closest('[data-station]') || e.target.closest('tr')?.querySelector('[data-station]');
    if (button) open(button);
  };
  function open(button) {
    target = {...button.dataset};
    hours = 1;
    clear('Loading client…');
    panel.showModal();
    panel.scrollTop = 0;
    refresh();
  }
  panel.onclose = () => { generation++; target = null; clear('') };
  new ResizeObserver(plot).observe(panel);
  return refresh;
})();
