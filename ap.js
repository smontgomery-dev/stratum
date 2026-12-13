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
        fill="${i<=level?'currentColor':'#393f48'}"/>`).join('')}</svg>${rssi} dBm</span>`;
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
      [c.mac,c.ssid].join(' ').toLowerCase().includes(q));
    $('client-count').textContent = formatCount(filtered?.length);
    const area = $('ap-clients');
    if (!filtered?.length) {
      area.textContent = !list ? 'Client associations unavailable.' : !list.length
        ? 'No clients connected.' : q ? 'No clients match your search.' : 'No clients on this SSID.';
      return;
    }
    const bands = new Map(report.radios?.map(r=>[r.slot,r.band]));
    const scroll = area.firstElementChild?.scrollTop || 0;
    area.innerHTML = table(['Client MAC','SSID','Band','Channel','Signal strength'],filtered.map(c=>[
      escapeText(c.mac),escapeText(c.ssid),escapeText(bands.get(c.slot)),formatCount(c.channel),signal(c.rssi)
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
    const context = [p.address,d.name,d.site,date(d.latest.stamp)].filter(Boolean).join(' · ');
    $('ap-meta').innerHTML = apBadge(p)+'<span>'+escapeText(context)+'</span>';
    if (status(d)==='stale') return unavailable('The controller report is stale. Waiting for a new poll.');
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
    refresh();
  });
  panel.onclose = () => {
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
