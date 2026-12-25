'use strict';

// Infrastructure › UPS power: every UPS at the site, read through its network management
// card over SNMP at each poll (drivers.SnmpUps: UPS-MIB RFC 1628, APC PowerNet-MIB).
// Built from the device list the console already holds; nothing here contacts a UPS.
// The device panel of a UPS uses report() below in place of the switch face.
const upsView = (() => {
  const esc = escapeText;
  const state = {show:'all', q:''};
  const sources = {mains:'On mains', battery:'On battery', bypass:'On bypass', boost:'On mains · boosting low voltage',
    trim:'On mains · trimming high voltage', off:'Output off', other:'Unknown output state'};
  const batteries = {normal:'Normal', low:'Low', depleted:'Depleted', fault:'Fault'};
  const tests = {passed:'Passed', warning:'Passed with a warning', failed:'Failed', aborted:'Aborted', running:'Running now', none:'Never run'};
  const makers = {apc:'APC', eaton:'Eaton', cyberpower:'CyberPower', vertiv:'Vertiv', tripplite:'Tripp Lite'};
  const span = s => {
    if (!Number.isFinite(s) || s < 0) return '—';
    const h = Math.floor(s / 3600), m = Math.round(s % 3600 / 60);
    return h ? `${h} h ${m} min` : `${m} min`;
  };
  const number = (n, unit) => n == null ? null : Number(n).toLocaleString(undefined, {maximumFractionDigits:1}) + unit;

  // One word for the state a person acts on, and its tone.
  function condition(d) {
    const u = d.latest?.ups, s = status(d);
    if (s === 'ignored') return ['pending', 'Marked offline'];
    if (s === 'pending') return ['pending', 'Waiting for the first poll'];
    if (s === 'error') return ['error', 'Not answering'];
    if (!u) return ['partial', 'No UPS data'];
    const stale = s === 'stale' ? ' at last poll' : '';
    if (u.source === 'battery') return ['error', 'On battery' + stale];
    if (u.battery === 'depleted' || u.battery === 'fault' || u.battery === 'low') return ['error', 'Battery ' + batteries[u.battery].toLowerCase() + stale];
    if (u.source === 'off') return ['error', 'Output off' + stale];
    if (u.source === 'bypass') return ['partial', 'On bypass' + stale];
    if (u.replace || u.test === 'failed') return ['partial', (u.replace ? 'Replace battery' : 'Self-test failed') + stale];
    if (u.load != null && u.load >= 90) return ['partial', 'Load high' + stale];
    if (s === 'stale') return ['stale', 'Stale'];
    return ['online', u.source ? sources[u.source] : 'Online'];
  }
  const rank = d => ({error:0, partial:1, stale:2, pending:3, online:4})[condition(d)[0]] ?? 5;

  function meter(label, value, tone, text) {
    if (value == null) return `<div class="ups-meter"><small>${label}</small><b>—</b></div>`;
    const width = Math.max(0, Math.min(100, value));
    return `<div class="ups-meter ${tone}"><small>${label}</small><b>${text}</b><span class="ups-bar"><i style="width:${width}%"></i></span></div>`;
  }
  const chargeTone = n => n == null ? '' : n < 25 ? 'error' : n < 60 ? 'partial' : 'online';
  const loadTone = n => n == null ? '' : n >= 90 ? 'error' : n >= 75 ? 'partial' : 'online';

  // Facts in a definition grid: shared by the page card and the device panel.
  function facts(u) {
    const rows = [
      ['Runtime left', u.runtime == null ? null : span(u.runtime)],
      ['Time on battery', u.source === 'battery' && u.on_battery != null ? span(u.on_battery) : null],
      ['Battery', u.battery ? batteries[u.battery] : null],
      ['Replace battery', u.replace == null ? null : u.replace ? 'Yes' : 'No'],
      ['Battery temperature', number(u.battery_temp, ' °C')],
      ['Battery voltage', number(u.battery_volts, ' V')],
      ['Input', u.in_volts == null ? null : number(u.in_volts, ' V') + (u.in_hz != null ? ' · ' + number(u.in_hz, ' Hz') : '') + (u.phases > 1 ? ` · ${u.phases} phases` : '')],
      ['Output', u.out_volts == null ? null : number(u.out_volts, ' V') + (u.out_hz != null ? ' · ' + number(u.out_hz, ' Hz') : '')],
      ['Output power', u.watts == null ? null : number(u.watts, ' W') + (u.rated_watts ? ' of ' + number(u.rated_watts, ' W') : '')],
      ['Rating', u.va || u.rated_watts ? [number(u.va, ' VA'), number(u.rated_watts, ' W')].filter(Boolean).join(' · ') : null],
      ['Last self-test', u.test ? tests[u.test] + (u.test_date ? ' · ' + u.test_date : '') : null],
    ].filter(([, v]) => v != null);
    return `<dl class="ups-facts">${rows.map(([k, v]) => `<div><dt>${k}</dt><dd>${esc(v)}</dd></div>`).join('')}</dl>`;
  }
  const alarms = u => u?.alarms?.length ? `<ul class="ups-alarms">${u.alarms.map(a => `<li>${icon('warning')}${esc(a)}</li>`).join('')}</ul>` : '';
  const mark = d => {
    const vendor = d.latest?.ups?.vendor;
    return typeof firewallVendors !== 'undefined' && makers[vendor] ? firewallVendors.vendor(vendor) : objectIcon('ups');
  };

  function card(d) {
    const u = d.latest?.ups, [tone, word] = condition(d);
    const maker = u ? (makers[u.vendor] || u.maker || 'UPS') : platformRegistry[d.platform]?.label;
    const body = u ? `<div class="ups-meters">
        ${meter('Charge', u.charge, chargeTone(u.charge), u.charge == null ? '—' : u.charge + '%')}
        ${meter('Load', u.load, loadTone(u.load), u.load == null ? '—' : u.load + '%')}</div>
      ${facts(u)}${alarms(u)}`
      : `<p class="report-note">${esc(d.latest?.reason || (status(d) === 'pending' ? 'The first poll is queued.' : 'The card answered without UPS values.'))}</p>`;
    return `<article class="ups-card ${tone}" tabindex="0" role="button" data-device="${esc(d.id)}" aria-label="${esc(d.name)}: ${esc(word)}">
      <header>${mark(d)}<div><b>${esc(d.name)}</b><small>${esc([maker, d.latest?.model, d.site].filter(Boolean).join(' · '))}</small></div>
        <span class="badge ${tone}">${esc(word)}</span></header>${body}</article>`;
  }

  async function page(root, current) {
    if (!current()) return;
    const site = $('site').value;
    const all = devices.filter(d => isUps(d) && (!site || d.site === site));
    const q = state.q.trim().toLowerCase();
    const alerting = d => ['error', 'partial'].includes(condition(d)[0]);
    const shown = all.filter(d => (state.show === 'all' || (state.show === 'alert' ? alerting(d) : inUse(d) && d.latest?.ups?.source === 'battery')) &&
        (!q || [d.name, d.site, d.address, d.latest?.model, d.latest?.ups?.maker].some(v => String(v || '').toLowerCase().includes(q))))
      .sort((a, b) => rank(a) - rank(b) || a.site.localeCompare(b.site) || a.name.localeCompare(b.name));
    const key = JSON.stringify([all.map(d => [d.id, d.latest?.stamp, status(d)]), state, site]);
    if (root.key === key && root.children.length) return;
    root.key = key;
    const live = all.filter(d => d.latest?.ups && !noReport(d));
    const onBattery = live.filter(d => d.latest.ups.source === 'battery').length;
    const problems = all.filter(alerting).length;
    const runtimes = live.map(d => d.latest.ups.runtime).filter(Number.isFinite);
    const watts = live.map(d => d.latest.ups.watts).filter(Number.isFinite);
    const tile = (label, value, tone='', hint='') => `<article class="op-box"><small>${label}</small><b class="${tone}" style="font-size:26px;display:block">${value}</b>${hint ? `<small>${esc(hint)}</small>` : ''}</article>`;
    const add = admin && enrollmentEnabled && location.protocol !== 'file:' ? '<button class="primary" id="ups-add">Add UPS</button>' : '';
    const empty = !all.length ? `<section class="op-box"><p>No UPS is monitored at ${site ? 'this site' : 'any site'} yet. Add one with its network management card's address and a read-only SNMP user. Stratum reads APC, Eaton, CyberPower, Vertiv, Tripp Lite and any card that publishes the standard UPS-MIB (RFC 1628).</p>${add}</section>` : '';
    root.innerHTML = `<p>Battery, runtime, load and input power of every UPS, read from its network card over SNMP at each poll. Stratum only reads; it never switches a UPS, its outlets or a self-test.</p>
      <div class="fw-tiles" style="display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:12px;margin:12px 0">
        ${tile('UPS units', formatCount(all.length))}${tile('On battery', formatCount(onBattery), onBattery ? 'error' : 'online')}
        ${tile('Need attention', formatCount(problems), problems ? 'partial' : '')}
        ${tile('Shortest runtime', runtimes.length ? span(Math.min(...runtimes)) : '—', runtimes.length && Math.min(...runtimes) < 600 ? 'error' : '')}
        ${tile('Power drawn', watts.length ? number(watts.reduce((a, b) => a + b, 0), ' W') : '—', '', watts.length < live.length && watts.length ? 'Units that report it' : '')}</div>
      ${empty}
      ${all.length ? `<div class="op-row" style="justify-content:space-between">
        <div class="segmented" role="group">${[['all','All'],['alert','Need attention'],['battery','On battery']].map(([k, v]) => `<button data-show="${k}" aria-pressed="${state.show === k}">${v}</button>`).join('')}</div>
        <span class="op-row">${add}<label>Search <input id="ups-search" type="search" value="${esc(state.q)}" placeholder="Name, model or site"></label></span></div>
      <div class="ups-grid">${shown.map(card).join('') || '<p>No UPS matches.</p>'}</div>` : ''}`;
    for (const b of root.querySelectorAll('[data-show]')) b.onclick = () => { state.show = b.dataset.show; root.key = null; showOperation() };
    const search = root.querySelector('#ups-search');
    if (search) search.oninput = () => {
      state.q = search.value; root.key = null;
      const at = search.selectionStart;
      showOperation().then(() => { const s = root.querySelector('#ups-search'); if (s) { s.focus(); s.setSelectionRange(at, at) } });
    };
    for (const c of root.querySelectorAll('.ups-card')) {
      c.onclick = () => inspect(c.dataset.device, true);
      c.onkeydown = e => { if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); inspect(c.dataset.device, true) } };
    }
    const addButton = root.querySelector('#ups-add');
    if (addButton) addButton.onclick = () => enroll(false, {platform:'ups-apc', site, note:'Choose the UPS maker, then enter its network card address and SNMP details.'});
  }

  // The device panel of a UPS: its power state, then the recent polls.
  function report(d, history) {
    const u = d.latest?.ups, [tone, word] = condition(d);
    const head = u ? `<h3>Power</h3><p class="ups-state"><span class="badge ${tone}">${esc(word)}</span></p>
      <div class="ups-meters">${meter('Charge', u.charge, chargeTone(u.charge), u.charge == null ? '—' : u.charge + '%')}
        ${meter('Load', u.load, loadTone(u.load), u.load == null ? '—' : u.load + '%')}</div>${facts(u)}${alarms(u)}
      <p class="report-note">Read over ${u.mib === 'powernet' ? 'APC PowerNet-MIB' : 'UPS-MIB (RFC 1628)'}. <button class="link" data-goto-ups>Open UPS power</button></p>`
      : `<h3>Power</h3><p>${esc(d.latest?.reason || 'No UPS values reported yet.')}</p>`;
    const log = history.length ? table(['Time', 'Result', 'Diagnostic'], history.map(h => [date(h.stamp), badge(h.status), esc(h.reason)])) : '<p>Waiting for the first poll.</p>';
    return [head, '<h3>Recent polls</h3>' + log];
  }
  document.addEventListener('click', e => {
    if (e.target.closest('[data-goto-ups]')) { $('detail').close(); navigate('ups') }
  });
  return {page, report, condition};
})();
operationsPages.ups = upsView.page;
