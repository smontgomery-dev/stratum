'use strict';

// Wireless › Wi-Fi health (wifi_health.py): every wireless client with a verdict, the causes
// that several clients share, and, in the client's panels, why its Wi-Fi is bad and what to
// do. Readings a controller does not give are listed as missing, not guessed. Nothing here
// changes a controller.
const wifiHealth = (() => {
  const esc = escapeText;
  const verdicts = {poor:['error','Poor'],fair:['partial','Fair'],good:['online','Good'],unknown:['muted','Not enough data']};
  const marks = {ok:['online','Fine'],info:['muted','Note'],warn:['partial','Look at this'],bad:['error','Problem'],unknown:['muted','Not reported']};
  const wheres = {client:'At the client',ap:'At the access point',network:'In the network'};
  const state = {verdict:'',code:'',query:'',all:false,scope:null};
  const plural = (n,one,many=one+'s') => `${formatCount(n)} ${n===1 ? one : many}`;
  const badge = ([tone,text]) => `<span class="badge ${tone}">${esc(text)}</span>`;

  // ------------------------------------------------------------ one client

  const finding = f => `<li class="wh-finding ${esc(f.severity)}"><div class="wh-title"><b>${esc(f.title)}</b><small>${esc(wheres[f.where] || '')}</small></div>
    <p>${esc(f.text)}</p><p class="wh-fix"><b>What to do</b> ${esc(f.fix)}</p></li>`;
  function card(d) {
    const main = d.findings.filter(f=>f.severity!=='info'), notes = d.findings.filter(f=>f.severity==='info');
    const missing = d.checks.filter(c=>c.state==='unknown'), read = d.checks.filter(c=>c.state!=='unknown');
    const line = main.length ? `${plural(main.length,'thing')} to look at, most likely cause first.`
      : d.verdict==='good' ? 'Nothing Stratum can see is wrong with this client’s Wi-Fi right now.'
      : 'The controller did not report enough about this client to judge its Wi-Fi.';
    const rate = d.rate_mbps ? ` Link speed ${formatCount(d.rate_mbps)} Mbps${d.streams ? ` with ${plural(d.streams,'stream')}` : ''}.` : '';
    return `<div class="wh-card"><div class="wh-head"><h3>Wi-Fi health</h3>${badge(verdicts[d.verdict] || verdicts.unknown)}</div>
      <p class="wh-line">${esc(line+rate)}</p>
      ${d.findings.length ? `<ol class="wh-findings">${[...main,...notes].map(finding).join('')}</ol>` : ''}
      <details class="wh-checks"${main.length ? '' : ' open'}><summary>What was checked (${read.length} of ${d.checks.length} reported)</summary><ul>
        ${[...read,...missing].map(c=>`<li><span>${esc(c.label)}${c.text ? `<small>${esc(c.text)}</small>` : ''}</span><b>${esc(c.value || '')}</b>${badge(marks[c.state] || marks.unknown)}</li>`).join('')}</ul></details></div>`;
  }
  // Fills a box in a client's panel. The box stays hidden when there is nothing to say.
  async function mount(box, target) {
    if (!box) return;
    box.wifiAsk = target;
    if (!target?.controller || !target.station) { box.hidden = true; box.replaceChildren(); return }
    if (!box.childElementCount) box.hidden = true;
    let html;
    try { html = card(await api(`devices/${encodeURIComponent(target.controller)}/clients/${encodeURIComponent(target.station)}/health`)) }
    catch (error) { html = `<div class="wh-card"><div class="wh-head"><h3>Wi-Fi health</h3></div><p class="wh-line">${esc(error.message)}</p></div>` }
    if (box.wifiAsk!==target) return;
    // A refresh with the next poll keeps the list open or closed as it was.
    const open = box.querySelector('.wh-checks')?.open;
    box.innerHTML = html;
    if (open!==undefined && box.querySelector('.wh-checks')) box.querySelector('.wh-checks').open = open;
    box.hidden = false;
  }

  // ------------------------------------------------------------ the page

  function coverage(data) {
    const lines = [];
    const old = data.controllers.filter(c=>!c.current), blind = data.controllers.filter(c=>c.current && !c.reads_clients);
    const names = list => esc(list.map(c=>c.name).join(', '));
    if (old.length) lines.push(`<b>${names(old)}</b>: the last report is too old, so ${old.length===1 ? 'its' : 'their'} clients are not listed.`);
    if (blind.length) lines.push(`<b>${names(blind)}</b>: Aruba controllers give Stratum their access points and SSIDs, but no single clients.`);
    if (data.controllers.some(c=>c.platform==='unifi')) lines.push('<b>UniFi</b> does not report how long a move between access points takes. Signal and channel use need a console that accepts the API key for its older reads.');
    if (data.controllers.some(c=>c.platform==='fortiap')) lines.push('<b>FortiGate</b> does not report how long a move between access points takes.');
    return lines.length ? `<section class="panel"><div class="panel-title"><h2>What is missing</h2></div><ul class="wh-missing">${lines.map(l=>`<li>${l}</li>`).join('')}</ul></section>` : '';
  }
  function draw(root, data) {
    const every = !$('site').value, t = data.totals;
    if (!data.controllers.length) {
      root.innerHTML = `<section class="panel">${empty('wifi','No wireless controller yet','Add your wireless controller on Devices. Wi-Fi health then explains why a client’s wireless is bad.')}</section>`;
      return;
    }
    if (state.code && !data.causes.some(c=>c.code===state.code)) state.code = '';
    const tile = (key,label,n) => `<button type="button" class="metric" data-verdict="${key}" aria-pressed="${state.verdict===key}"><span>${esc(label)}</span><strong>${formatCount(n)}</strong></button>`;
    const cause = c => `<li class="${c.poor ? 'bad' : 'warn'}"><button type="button" data-code="${esc(c.code)}" aria-pressed="${state.code===c.code}">
      <span class="wh-title"><b>${esc(c.title)}</b><small>${esc(wheres[c.where] || '')}</small></span><strong>${plural(c.clients,'client')}</strong></button>
      <p>${esc(c.fix)}</p><small>${c.aps.length<5 ? 'On' : 'Most on'} ${c.aps.map(a=>`${esc(a.name || 'an unnamed access point')}${every && a.site ? `, ${esc(a.site)}` : ''} (${formatCount(a.n)})`).join(' · ')}</small></li>`;
    root.innerHTML = `<div class="wifi-health">
      <section class="panel"><div class="wclient-stats">${tile('','Wireless clients',data.total)}${tile('poor','Poor',t.poor)}${tile('fair','Fair',t.fair)}${tile('good','Good',t.good)}${t.unknown ? tile('unknown','Not enough data',t.unknown) : ''}</div>
        <p class="wclient-meta">From the last report of each controller, and where each client was in the last hour.</p></section>
      ${data.causes.length ? `<section class="panel"><div class="panel-title"><h2>Main causes</h2></div><p class="wclient-meta">Choose one to see its clients. A cause that many clients share on one access point is best fixed there.</p><ul class="wh-causes">${data.causes.map(cause).join('')}</ul></section>` : ''}
      <section class="panel"><div class="panel-title"><h2>Clients</h2><input type="search" aria-label="Find a wireless client" placeholder="Name, address, access point or SSID" value="${esc(state.query)}"></div>
        <div class="wh-clients"></div></section>${coverage(data)}</div>`;
    const rows = () => {
      const q = state.query.trim().toLowerCase();
      const found = data.clients.filter(c=>(!state.verdict || c.verdict===state.verdict) && (!state.code || c.codes.includes(state.code)) &&
        (!q || [c.hostname,c.ip,c.mac,c.ap_name,c.ssid,c.cause].some(v=>String(v || '').toLowerCase().includes(q))));
      const list = state.all ? found : found.slice(0,50), box = root.querySelector('.wh-clients');
      const filter = state.code ? `<p class="wclient-meta">Only clients with “${esc(data.causes.find(c=>c.code===state.code).title)}”. <button type="button" class="link" data-clear>Show all causes</button></p>` : '';
      box.innerHTML = filter+(list.length ? table(['Client',...(every ? ['Site'] : []),'Health','Most likely cause','Access point','Signal'],list.map(c=>[
        `<button type="button" class="ap-link" data-station="${esc(c.id)}" data-controller="${esc(c.controller)}"><span>${esc(c.hostname || c.mac)}<small>${esc(c.ip || (c.hostname ? c.mac : 'No address'))}</small></span>${icon('right')}</button>`,
        ...(every ? [esc(c.site)] : []),badge(verdicts[c.verdict]),
        c.cause ? `<div class="wh-cause">${esc(c.cause)}${c.codes.length>1 ? ` <small>and ${c.codes.length-1} more</small>` : ''}</div>` : '—',
        `${esc(c.ap_name || '—')}<small class="port-sub">${esc([c.ssid,c.band].filter(Boolean).join(' · '))}</small>`,Number.isInteger(c.rssi) ? `${c.rssi} dBm` : '—']))
        : `<p class="wclient-meta">${data.total ? 'No client matches.' : 'No wireless client in the current reports.'}</p>`)+
        (found.length>list.length ? `<p class="wclient-meta"><button type="button" class="link" data-all>Show all ${formatCount(found.length)}</button></p>` : '')+
        (data.total>data.clients.length ? `<p class="wclient-meta">The ${formatCount(data.clients.length)} worst of ${formatCount(data.total)} clients are listed.</p>` : '');
      const clear = box.querySelector('[data-clear]'), all = box.querySelector('[data-all]');
      if (clear) clear.onclick = () => { state.code = ''; draw(root,data) };
      if (all) all.onclick = () => { state.all = true; rows() };
    };
    rows();
    const pick = (name,key) => root.querySelectorAll(`[data-${name}]`).forEach(b=>b.onclick = () => {
      state[key] = state[key]===b.dataset[name] ? '' : b.dataset[name];
      state.all = false;
      draw(root,data);
      root.querySelector(`[data-${name}="${b.dataset[name]}"]`)?.focus();
    });
    pick('verdict','verdict');
    pick('code','code');
    root.querySelector('input[type=search]').oninput = e => { state.query = e.target.value; state.all = false; rows() };
  }

  async function show(root, current) {
    const scope = JSON.stringify([tenant,$('site').value]);
    if (state.scope!==scope) Object.assign(state,{verdict:'',code:'',query:'',all:false,scope});
    let data;
    try { data = await api('wireless/health'+($('site').value ? '?site='+encodeURIComponent($('site').value) : '')) }
    catch (error) {
      if (!current()) return;
      root.innerHTML = `<section class="panel">${empty('warning','This page is unavailable',error.message)}</section>`; root.wifiKey = null;
      return;
    }
    if (!current()) return;
    // Drawing again would take the focus out of the search field.
    const key = scope+JSON.stringify(data);
    if (key===root.wifiKey && root.querySelector('.wifi-health')) return;
    const typing = document.activeElement?.matches?.('.wifi-health input[type=search]');
    root.wifiKey = key;
    draw(root,data);
    if (typing) { const s = root.querySelector('input[type=search]'); s?.focus(); s?.setSelectionRange(s.value.length,s.value.length) }
  }
  return {page:show,mount};
})();
operationsPages['wl-health'] = wifiHealth.page;
