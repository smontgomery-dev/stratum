'use strict';

// Troubleshooting › Cables and optics (link_health.py): ports that take damaged frames,
// run slower than before or get less light, with the history of each. Nothing here
// changes a device.
const cablesView = (() => {
  const {esc, panel} = opUI;
  const state = {kind:'', query:'', all:false, note:''};
  const DAY = 86400, W = 1000;
  const plural = (n, one, many = one + 's') => `${formatCount(n)} ${n === 1 ? one : many}`;
  const kinds = {errors:'Damaged frames', slow:'Wrong speed', optic:'Weak or bad light'};
  const dbm = n => n == null ? '—' : `${n.toFixed(1)} dBm`;
  const again = () => { $('operations-view').cablesKey = null; return showOperation() };

  // ------------------------------------------------------------ the history of one port

  // One series over time: bars from zero for damaged frames, a line for light, where the
  // values are negative. A gap in the readings stays a gap.
  function plot({title, points, key, range, low, high, bars, limit, top}) {
    const {start, end, step} = range, span = end - start;
    const x = at => (at + step / 2 - start) / span * W;
    const y = v => 98 - (Math.min(high, Math.max(low, v)) - low) / (high - low) * 94;
    const known = points.filter(p => p[key] != null);
    let marks;
    if (bars) {
      const wide = Math.max(2, step / span * W - 3);
      marks = known.filter(p => p[key]).map(p => `<rect class="cable-bar" x="${(x(p.at) - wide / 2).toFixed(1)}" width="${wide.toFixed(1)}" y="${Math.min(96, y(p[key])).toFixed(1)}" height="${Math.max(2, 98 - y(p[key])).toFixed(1)}"/>`).join('');
    } else {
      const runs = [];
      known.forEach((p, i) => { if (i && p.at - known[i - 1].at <= step * 1.5) runs.at(-1).push(p); else runs.push([p]) });
      marks = `<path class="net-line" d="${runs.map(r => 'M' + r.map(p => `${x(p.at).toFixed(1)} ${y(p[key]).toFixed(1)}`).join('L') + (r.length === 1 ? 'h1' : '')).join('')}"/>`;
    }
    const line = limit != null && limit > low && limit < high ? `<path class="cable-limit" d="M0 ${y(limit).toFixed(1)}H${W}"/>` : '';
    const tick = at => new Date(at * 1000).toLocaleString([], step >= DAY ? {month:'short', day:'numeric', timeZone:'UTC'} : {weekday:'short', hour:'numeric'});
    return `<h3 class="cable-title">${esc(title)}</h3><div class="net-charts cable-chart" tabindex="0" role="group" aria-label="${esc(title)}. Use the arrow keys to read values.">
      <div class="net-area" style="height:120px"><span class="net-top">${top}</span><svg viewBox="0 0 ${W} 100" preserveAspectRatio="none" aria-hidden="true"><path class="net-grid" d="M0 .5H${W}M0 50H${W}M0 99.5H${W}"/>${line}${marks}</svg>
        ${line ? `<span class="cable-limit-name" style="top:${y(limit).toFixed(1)}%">Warning level ${dbm(limit)}</span>` : ''}</div>
      <div class="net-axis">${[0, .25, .5, .75, 1].map(f => `<span>${esc(tick(start + f * span))}</span>`).join('')}</div>
      <div class="net-cursor" hidden></div><div class="net-tip" role="status" hidden></div></div>`;
  }

  function charts(box, data, unit) {
    const step = unit === 'days' ? DAY : 3600, length = unit === 'days' ? 90 : 48;
    const last = data[unit].at(-1)?.at ?? data.stamp - data.stamp % step;
    const range = {start:last - (length - 1) * step, end:last + step, step};
    const points = data[unit].filter(p => p.at >= range.start);
    const per = unit === 'days' ? 'day (UTC)' : 'hour';
    const lit = points.filter(p => p.rx != null), parts = [];
    let quiet = '';
    if (data.counts_errors) {
      const most = Math.max(10, ...points.map(p => p.errors));
      if (!points.some(p => p.errors)) quiet = `<p class="wclient-meta">No damaged frames in the last ${unit === 'days' ? '90 days' : '48 hours'}.</p>`;
      else parts.push([plot({title:`Damaged frames per ${per}`, points, key:'errors', range, low:0, high:most, bars:true, top:formatCount(most)}),
        points, p => [['Damaged frames', formatCount(p.errors)]]]);
    }
    if (lit.length) {
      const limit = data.optic?.rx_low_warn ?? data.optic?.rx_low_alarm ?? null;
      const values = [...lit.map(p => p.rx), ...(limit == null ? [] : [limit])];
      const low = Math.floor(Math.min(...values) - 1), high = Math.ceil(Math.max(...values) + 1);
      parts.push([plot({title:`Received light, average per ${per}`, points, key:'rx', range, low, high, limit, top:dbm(high)}),
        lit, p => [['Received', dbm(p.rx)], ['Sent', dbm(p.tx)], ...(p.temp == null ? [] : [['Temperature', `${p.temp} °C`]])]]);
    }
    box.innerHTML = points.length ? quiet + parts.map(p => p[0]).join('') || '<p class="wclient-meta">This device reports neither damaged frames nor light levels.</p>'
      : '<p class="wclient-meta">No readings yet. They arrive about every 15 minutes.</p>';
    if (points.length) box.querySelectorAll('.cable-chart').forEach((b, i) => historyView.hover(b, parts[i][1], range, parts[i][2]));
  }

  function lanes(o) {
    if (!o || o.lanes.length < 2) return '';
    return table(['Lane', 'Received', 'Sent'], o.lanes.map(l => [String(l.lane), l.rx != null && l.rx <= -30 ? 'No light' : dbm(l.rx), dbm(l.tx)]));
  }

  async function open(device, port) {
    const form = panel(port, `<p class="wclient-meta">Loading…</p>`);
    let data;
    try { data = await api(`devices/${encodeURIComponent(device)}/links?port=${encodeURIComponent(port)}`) }
    catch (error) { form.innerHTML = empty('warning', 'No history', error.message); return }
    const o = data.optic, rx = o?.lanes.map(l => l.rx).filter(v => v != null && v > -30);
    const fact = (name, value) => value ? [[name, esc(value)]] : [];
    form.innerHTML = `<div class="cable-detail"><p>${esc(data.device_name)} · ${esc(data.site)}${data.description ? ` · ${esc(data.description)}` : ''}</p>
      ${data.problems.map(problem).join('')}
      ${historyView.facts([...fact('Speed', data.speed || (data.up ? '' : 'No link')), ...fact('Duplex', data.duplex === 'half' ? 'Half' : data.duplex === 'full' ? 'Full' : ''), ...fact('Connected to', data.peer),
        ...fact('Received light', rx?.length ? dbm(Math.min(...rx)) : ''), ...fact('Transceiver', o?.type), ...fact('Temperature', o?.temp != null ? `${o.temp} °C` : '')])}
      <div class="segmented" role="group" aria-label="Period"><button type="button" data-unit="days" aria-pressed="true">90 days</button><button type="button" data-unit="hours" aria-pressed="false">48 hours</button></div>
      <div class="cable-charts"></div>${lanes(o)}
      ${data.reset ? `<p class="wclient-meta">Marked as fixed ${ago(data.reset.stamp)} ago by ${esc(data.reset.actor)}. Older readings no longer count.</p>` : ''}
      <div class="cable-actions"><button type="button" data-port>Open port</button>${admin && data.problems.length ? '<button type="button" class="primary" data-fixed>Mark as fixed</button>' : ''}</div><div role="alert"></div></div>`;
    const box = form.querySelector('.cable-charts');
    charts(box, data, 'days');
    form.querySelectorAll('[data-unit]').forEach(b => b.onclick = () => {
      form.querySelectorAll('[data-unit]').forEach(x => x.setAttribute('aria-pressed', String(x === b)));
      charts(box, data, b.dataset.unit);
    });
    form.querySelector('[data-port]').onclick = () => { $('guide').close(); inspect(device, port) };
    const done = form.querySelector('[data-fixed]');
    if (done) done.onclick = () => fixed(device, port);
  }

  function fixed(device, port) {
    panel(`Mark ${port} as fixed`, `<p>Use this after you replaced the cable or transceiver, or when the port is fine as it is. Stratum forgets the old readings of this port and takes its present speed and light as normal. If the problem is still there, it shows again.</p>${opUI.action('Mark as fixed', true)}`,
      async () => {
        await api(`devices/${encodeURIComponent(device)}/links/fixed`, {port});
        $('guide').close(); state.note = `${port} is judged again from now on.`; again();
      });
  }

  // ------------------------------------------------------------ the page

  function problem(p) {
    return `<div class="cable-problem ${p.severity}">${icon('warning')}<div><strong>${esc(kinds[p.kind])}</strong>
      <p>${esc(p.text)}${p.since ? `, for ${ago(p.since)}` : ''}.</p><p><b>What to do:</b> ${esc(p.action)}</p></div></div>`;
  }
  const ref = x => `data-device-id="${esc(x.device)}" data-port-id="${esc(x.port)}"`;
  function card(x, every) {
    return `<article class="cable-card"><div class="cable-head"><div><button type="button" class="link" data-history ${ref(x)}>${esc(x.device_name)} <span class="mono">${esc(x.port)}</span></button>
        <small>${[every ? x.site : '', x.peer ? `to ${x.peer}` : '', x.description, x.speed].filter(Boolean).map(esc).join(' · ')}</small></div>
        <span class="cable-actions"><button type="button" data-history ${ref(x)}>History</button>${admin ? `<button type="button" data-fixed ${ref(x)}>Mark as fixed</button>` : ''}</span></div>
      ${x.problems.map(problem).join('')}</article>`;
  }
  // How far the light is above the warning level. 10 dB and more is a full bar.
  function room(x) {
    if (x.margin == null) return '<span class="muted">No limits reported</span>';
    const tone = x.margin < 0 ? 'bad' : x.margin < 2 ? 'low' : '';
    return `<span class="cable-room ${tone}"><i aria-hidden="true"><b style="width:${Math.round(Math.max(3, Math.min(10, x.margin) * 10))}%"></b></i>${x.margin < 0 ? `${Math.abs(x.margin).toFixed(1)} dB under` : `${x.margin.toFixed(1)} dB`}</span>`;
  }
  function coverage(c) {
    const rows = [
      ['Port speed', c.devices, `${plural(c.devices, 'device')}, every vendor`, 'No device with ports has been polled yet'],
      ['Damaged frames', c.errors, `${plural(c.errors, 'device')} ${c.errors === 1 ? 'counts' : 'count'} them`, 'No device reports error counters yet'],
      ['Light levels', c.light, `${plural(c.light, 'device')} ${c.light === 1 ? 'reports' : 'report'} transceivers with light levels`, 'No transceiver reports light levels yet'],
    ];
    return `<section class="panel"><div class="panel-title"><h2>What Stratum can see</h2></div>
      <ul class="lan-sources">${rows.map(([name, n, on, off]) => `<li class="${n ? 'on' : ''}"><i aria-hidden="true">${n ? '✓' : '–'}</i><span><b>${name}</b><small>${n ? on : off}.</small></span></li>`).join('')}</ul>
      ${c.waiting ? `<p class="wclient-meta">${plural(c.waiting, 'device has', 'devices have')} sent nothing for more than a day.</p>` : ''}
      <p class="wclient-meta">Damaged frames and light are read about every 15 minutes from Cisco IOS, IOS XE and NX-OS, Arista EOS and Juniper Junos. SONiC, Dell OS10 and switches over SNMP give damaged frames only. Other platforms are checked for speed only.</p></section>`;
  }

  function draw(root, data) {
    const every = !$('site').value, c = data.counts;
    const tile = (kind, label, value) => `<button type="button" class="metric ${value ? 'weak' : ''}" data-kind="${kind}" aria-pressed="${state.kind === kind}"><span>${label}</span><strong>${formatCount(value)}</strong></button>`;
    const shown = data.problems.filter(x => !state.kind || x.problems.some(p => p.kind === state.kind));
    const list = state.all ? shown : shown.slice(0, 25);
    root.innerHTML = `<div class="cables">
      <section class="panel"><div class="wclient-stats">${tile('', 'Ports to look at', data.problems.length)}${Object.entries(kinds).map(([k, name]) => tile(k, name, c[k])).join('')}</div>
        ${state.note ? `<p class="wclient-meta" role="status">${esc(state.note)}</p>` : ''}
        ${list.map(x => card(x, every)).join('') || `<p class="wclient-meta">${data.coverage.devices ? 'No failing cable or optic found.' : 'No readings yet. They start with the next poll of a switch.'}</p>`}
        ${shown.length > list.length ? `<p class="wclient-meta"><button type="button" class="link" data-all>Show all ${formatCount(shown.length)}</button></p>` : ''}</section>
      ${data.optics.length ? `<section class="panel"><div class="panel-title"><h2>Fiber optics</h2><input type="search" aria-label="Find a transceiver" placeholder="Device, port or type" value="${esc(state.query)}"></div>
        <p class="wclient-meta">Weakest first. The reserve is how far the received light is above the warning level of the transceiver.</p><div class="cable-optics"></div></section>` : ''}
      ${coverage(data.coverage)}</div>`;
    const rows = () => {
      const q = state.query.trim().toLowerCase();
      const found = data.optics.filter(x => !q || [x.device_name, x.port, x.peer, x.description, x.optic.type].some(v => String(v || '').toLowerCase().includes(q)));
      const box = root.querySelector('.cable-optics');
      if (!box) return;
      const least = (o, key) => { const v = o.lanes.map(l => l[key]).filter(n => n != null && n > -30); return v.length ? Math.min(...v) : null };
      box.innerHTML = found.length ? table(['Port', ...(every ? ['Site'] : []), 'Reserve', 'Connected to', 'Received', 'Sent', 'Temperature'], found.slice(0, 200).map(x => [
        `<button type="button" class="link" data-history ${ref(x)}>${esc(x.device_name)} <span class="mono">${esc(x.port)}</span></button>${x.optic.type ? `<small class="port-sub">${esc(x.optic.type)}</small>` : ''}`,
        ...(every ? [esc(x.site)] : []), room(x), esc(x.peer || x.description || '—'), dbm(least(x.optic, 'rx')), dbm(least(x.optic, 'tx')), x.optic.temp == null ? '—' : `${x.optic.temp} °C`]))
        + (found.length > 200 || data.optic_count > data.optics.length ? `<p class="wclient-meta">The 200 weakest are shown. Search to find another one.</p>` : '') : '<p class="wclient-meta">No transceiver matches.</p>';
      box.querySelectorAll('[data-history]').forEach(b => b.onclick = () => open(b.dataset.deviceId, b.dataset.portId));
    };
    rows();
    const on = (query, run) => root.querySelectorAll(query).forEach(b => b.onclick = () => run(b));
    on('.cable-card [data-history]', b => open(b.dataset.deviceId, b.dataset.portId));
    on('.cable-card [data-fixed]', b => fixed(b.dataset.deviceId, b.dataset.portId));
    on('[data-kind]', b => { state.kind = state.kind === b.dataset.kind ? '' : b.dataset.kind; draw(root, data); root.querySelector(`[data-kind="${b.dataset.kind}"]`)?.focus() });
    on('[data-all]', () => { state.all = true; draw(root, data) });
    const search = root.querySelector('input[type=search]');
    if (search) search.oninput = () => { state.query = search.value; rows() };
  }

  async function show(root, current) {
    let data;
    try { data = await api('links?site=' + encodeURIComponent($('site').value)) }
    catch (error) {
      if (!current()) return;
      root.innerHTML = `<section class="panel">${empty('warning', 'This page is unavailable', error.message)}</section>`; root.cablesKey = null;
      return;
    }
    if (!current()) return;
    const key = JSON.stringify([admin, tenant, state.note, $('site').value, data]);
    // Drawing again would take the focus out of the search field.
    if (key === root.cablesKey && root.querySelector('.cables')) return;
    const typing = document.activeElement?.matches?.('.cables input[type=search]');
    root.cablesKey = key;
    draw(root, data);
    if (typing) { const s = root.querySelector('input[type=search]'); s?.focus(); s?.setSelectionRange(s.value.length, s.value.length) }
  }
  return {page:show, open};
})();
operationsPages.cables = cablesView.page;
