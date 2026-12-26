'use strict';

// Troubleshooting › Ping and traceroute: ping a device from the site's connector, or see
// the way to it, and watch the answers come in. The server side is pings.py. See docs/ping-test.md.
const pingTests = (() => {
  const {esc, options} = opUI;
  const fresh = () => ({kind:'ping', connector:'', device:'', address:'', count:'10', size:'56'});
  const state = {form:fresh(), site:'', open:'', error:'', busy:false, timer:0};
  const again = () => { $('operations-view').key = null; return showOperation() };
  const running = t => t.state === 'queued' || t.state === 'running';
  const ms = n => n == null ? '—' : `${n} ms`;
  const counts = [['5','5 pings'],['10','10 pings'],['30','30 pings'],['60','60 pings (1 minute)']];
  const sizes = [['56','Normal (56 bytes)'],['512','512 bytes'],['1472','Full size (1,472 bytes)']];
  const kinds = [['ping','Ping'],['trace','Traceroute']];
  const failures = {
    waiting:'Nothing picked up the test. An older Stratum Sensor can run it after it has updated itself to this version. See Site settings, Stratum Sensors.',
    lost:'The Stratum Sensor stopped reporting before the test finished. Its link to Stratum may have dropped.',
    blocked:'The Stratum Sensor refused this address because it is outside its management networks.',
    icmp:'This host does not let Stratum send pings.',
    route:'This host has no network route to the address.',
    failed:'The test stopped on an unexpected error.'
  };
  const target = t => t.name || t.address;
  const router = r => r.name || r.address;
  const heard = t => t.hops.filter(h => h.routers.length);
  const from = t => t.runner ? t.connector || 'Stratum Sensor' : 'Stratum server';

  // What the figures mean: [badge tone, short word, sentence].
  function verdict(t) {
    if (t.state === 'failed') return ['error', 'Failed', failures[t.error] || failures.failed];
    if (t.kind === 'trace') {
      const last = heard(t).at(-1), at = last ? router(last.routers.at(-1)) : '';
      if (t.ending === 'reached') return ['online', 'Reached', `Reached in ${t.hops.length} ${t.hops.length === 1 ? 'hop' : 'hops'}.`];
      if (t.port) return ['partial', 'Ignores pings', `The device did not answer the traceroute, but TCP port ${t.port} at this address did. It is most likely up and ignores pings, so the end of the way is not visible.`];
      if (t.ending === 'refused') return ['error', 'Unreachable', `${at} reported that this address cannot be reached from there. Check its routes, its rules and whether the device is on.`];
      if (!last) return ['error', 'No answer', 'No router on the way answered, and neither did the device. The first gateway may block traceroutes.'];
      return ['error', 'Not reached', `The last answer came from ${at}, hop ${last.hop}. Behind it the traffic is blocked or lost, or the routers there do not answer traceroutes.`];
    }
    if (t.lost === t.sent) return t.port
      ? ['partial', 'Ignores pings', `No ping was answered, but TCP port ${t.port} at this address was. The device is most likely up and ignores pings.`]
      : ['error', 'No answer', 'Nothing answered. The device is off or not connected, the address is wrong, or a firewall in between blocks it.'];
    if (t.lost) return ['partial', `${t.lost} of ${t.sent} lost`, `${t.lost} of ${t.sent} pings got no answer within a second. Run a longer test to see if it repeats. Some devices also skip pings when they are busy.`];
    return ['online', 'All answered', `Every ping was answered, in ${t.average_ms} ms on average.`];
  }

  function drawForm(data) {
    const f = state.form, traced = f.kind === 'trace', remote = data.runner === 'connector', typed = f.device === 'address';
    const usable = data.connectors.filter(c => c.connected);
    if (!usable.some(c => c.id === f.connector)) f.connector = usable[0]?.id || '';
    if (!(typed && remote) && !data.devices.some(d => d.id === f.device)) f.device = data.devices[0]?.id || (remote ? 'address' : '');
    const other = f.device === 'address', source = remote ? f.connector : '';
    const busy = state.busy || data.tests.some(t => running(t) && t.runner === source);
    const site = esc($('site').value);
    const ready = remote ? usable.length : data.devices.length;
    const note = !remote ? `<b>${site}</b> has no Stratum Sensor. The Stratum server reaches its devices itself, so it runs the test.`
      : traced ? 'Shows every router between the Stratum Sensor and the device. Takes up to half a minute.' : 'The pings leave from the Stratum Sensor’s host at the site, one each second.';
    const away = data.connectors.filter(c => !c.connected);
    return `<section class="op-box"><h2>Test the way to a device</h2>
      ${ready ? `<form id="ping-form"><div class="cap-fields">
        <label>Test<select name="kind" id="ping-kind">${options(kinds, f.kind)}</select></label>
        ${remote ? `<label>From<select name="connector" id="ping-connector">${options(usable.map(c => [c.id, c.name]), f.connector)}</select></label>` : ''}
        <label>To<select name="device" id="ping-device">${options([...data.devices.map(d => [d.id, `${d.name} · ${d.address}`]), ...(remote ? [['address', 'Another address…']] : [])], f.device)}</select></label>
        ${other ? `<label>IPv4 address<input name="address" id="ping-address" maxlength="15" inputmode="decimal" autocomplete="off" placeholder="10.0.0.20" required value="${esc(f.address)}"></label>` : ''}
        ${traced ? '' : `<label>Send<select name="count" id="ping-count">${options(counts, f.count)}</select></label>
        <label>Packet size<select name="size" id="ping-size">${options(sizes, f.size)}</select></label>`}</div>
        <div class="cap-start"><button type="submit" id="ping-start" class="primary" ${busy ? 'disabled' : ''}>${busy ? 'Running…' : traced ? 'Start traceroute' : 'Start ping'}</button><p>${note}</p></div></form>`
      : `<p>${remote ? 'No Stratum Sensor is connected, so nothing at this site can ping now.' : 'This site has no devices with an address to ping yet.'}</p>`}
      ${ready && away.length ? `<p class="speed-note">Not connected now: ${away.map(c => esc(c.name)).join(', ')}.</p>` : ''}
      ${state.error ? `<p class="speed-error" role="alert">${esc(state.error)}</p>` : ''}</section>`;
  }

  function bars(t) {
    const top = Math.max(...t.replies.map(r => r ?? 0), 1);
    const items = Array.from({length:t.count}, (_, i) => {
      if (i >= t.replies.length) return '<li class="next"></li>';
      const r = t.replies[i];
      return r == null ? `<li class="lost" title="Ping ${i + 1}: no answer"></li>` : `<li style="--part:${(r / top * 100).toFixed(1)}%" title="Ping ${i + 1}: ${r} ms"></li>`;
    });
    const label = `${t.sent} pings sent, ${t.lost} lost${t.high_ms == null ? '' : `, slowest ${t.high_ms} ms`}`;
    return `<ul class="ping-bars" role="img" aria-label="${label}">${items.join('')}</ul>
      <div class="ping-scale"><span>One bar per ping${t.high_ms == null ? '' : `, the tallest is ${t.high_ms} ms`}</span>${t.lost ? '<span>Striped: no answer</span>' : ''}</div>`;
  }

  function hops(t) {
    if (!t.hops.length) return '';
    // Silent hops at the end say no more than the verdict does.
    const shown = running(t) ? t.hops : t.hops.slice(0, heard(t).at(-1)?.hop || 0);
    const rows = shown.map(h => [h.hop,
      h.routers.map(r => r.name ? `${esc(r.name)}<small class="port-sub">${esc(r.address)}</small>` : esc(r.address)).join('<br>') + (h.own ? `<small class="port-sub">The ${t.runner ? 'connector' : 'server'}’s own computer</small>` : '') || '<span class="hop-silent">No answer</span>',
      h.ms.some(n => n != null) ? h.ms.map(n => n ?? '–').join(' / ') + ' ms' : '—']);
    const rest = t.hops.length - shown.length;
    return `${rows.length ? `<div class="ping-hops">${table(['Hop','Router','3 answers'], rows)}</div>` : ''}${rest && rows.length ? `<p class="speed-note">The next ${rest} hops did not answer.</p>` : ''}`;
  }

  function drawTrace(t) {
    const live = running(t), n = t.hops.length;
    const [tone, word, text] = live ? ['pending', t.state === 'queued' ? 'Waiting' : `Hop ${n + 1}`, t.state === 'queued' ? `Waiting for ${from(t)} to start.` : 'The traceroute is running.'] : verdict(t);
    const some = t.hops.some(h => h.routers.length && h.ms.includes(null));
    return `<section class="op-box ping-result"><h2>Way to ${esc(target(t))} <span class="badge ${tone}">${esc(word)}</span></h2>
      <p class="ping-verdict" ${live ? '' : 'role="status"'}>${esc(text)}</p>${hops(t)}
      ${some && !live ? '<p class="speed-note">A missing answer in the middle is normal. Many routers answer only some of these probes.</p>' : ''}
      <p class="speed-note">${t.name ? esc(t.address) + ' · ' : ''}From ${esc(from(t))} · ${esc(date(t.created))} by ${esc(t.actor)}</p></section>`;
  }

  function drawOne(t) {
    if (t.kind === 'trace') return drawTrace(t);
    const live = running(t), [tone, word, text] = live ? ['pending', t.state === 'queued' ? 'Waiting' : `${t.sent} of ${t.count} sent`, t.state === 'queued' ? `Waiting for ${from(t)} to start.` : 'The test is running.'] : verdict(t);
    const tile = (label, value, note = '') => `<div class="speed-tile"><span>${label}</span><b>${value}</b>${note ? `<em>${note}</em>` : ''}</div>`;
    const figure = n => n == null ? '—' : `${n} <small>ms</small>`;
    return `<section class="op-box ping-result"><h2>${esc(target(t))} <span class="badge ${tone}">${esc(word)}</span></h2>
      <p class="ping-verdict" ${live ? '' : 'role="status"'}>${esc(text)}</p>
      ${t.sent ? `<div class="speed-tiles">${tile('Lost', `${Math.round(t.lost / t.sent * 100)}<small>%</small>`, `${t.lost} of ${t.sent}`)}${t.average_ms == null ? '' : tile('Average', figure(t.average_ms)) + tile('Fastest', figure(t.low_ms)) + tile('Slowest', figure(t.high_ms)) + tile('Jitter', figure(t.jitter_ms))}</div>${bars(t)}` : ''}
      <p class="speed-note">${t.name ? esc(t.address) + ' · ' : ''}From ${esc(from(t))} · ${formatCount(t.size)} bytes · ${esc(date(t.created))} by ${esc(t.actor)}</p></section>`;
  }

  function drawList(tests, chosen) {
    if (tests.length < 2) return '';
    const rows = tests.map(t => {
      const [tone, word] = running(t) ? ['pending', 'Running'] : verdict(t);
      const traced = t.kind === 'trace', end = traced && t.ending === 'reached' ? t.hops.at(-1).ms.filter(n => n != null) : [];
      const average = end.length ? Math.round(end.reduce((a, b) => a + b) / end.length * 10) / 10 : null;
      return [esc(date(t.created)), traced ? 'Traceroute' : 'Ping', `${esc(target(t))}${t.name ? `<small class="port-sub">${esc(t.address)}</small>` : ''}`, esc(from(t)), `<span class="badge ${tone}">${esc(word)}</span>`, ms(traced ? average : t.average_ms), ms(traced && end.length ? Math.max(...end) : t.high_ms),
        t.id === chosen.id ? '<small>Shown above</small>' : `<span class="cap-actions"><button type="button" data-show="${esc(t.id)}" aria-label="Show the ${traced ? 'traceroute' : 'ping'} to ${esc(target(t))} from ${esc(date(t.created))}">Show</button></span>`];
    });
    return `<section class="op-box ping-history"><h2>Recent tests</h2>${table(['Time','Test','To','From','Result','Average','Slowest',''], rows)}</section>`;
  }

  async function start() {
    const f = state.form, site = $('site').value, other = f.device === 'address';
    state.busy = true; state.error = '';
    try {
      if (preview()) window.previewData('pings/start?' + new URLSearchParams({site, kind:f.kind, device:f.device, address:f.address, count:f.count, size:f.size}), tenant);
      else await api('pings', {site, kind:f.kind, connector:f.connector || null, device:other ? null : f.device, address:other ? f.address.trim() : null, count:+f.count, size:+f.size});
      state.open = '';
    } catch (error) { state.error = error.message }
    state.busy = false;
    if (page === 'ping') again();
  }

  function wire(root) {
    const form = root.querySelector('#ping-form');
    if (form) {
      form.oninput = e => { if (e.target.name in state.form) state.form[e.target.name] = e.target.value };
      form.onchange = e => { if (['kind','connector','device'].includes(e.target.name)) again() };
      form.onsubmit = e => { e.preventDefault(); form.querySelector('[type=submit]').disabled = true; start() };
    }
    for (const b of root.querySelectorAll('[data-show]')) b.onclick = () => { state.open = b.dataset.show; again().then(() => root.querySelector('.ping-result')?.scrollIntoView({block:'nearest'})) };
  }

  async function view(root, current) {
    clearTimeout(state.timer);
    const site = $('site').value;
    if (!site) { root.innerHTML = '<section class="op-box"><p>Create a site first. These tests run from one site\'s Stratum Sensor.</p></section>'; return }
    if (state.site !== tenant + '|' + site) Object.assign(state, {site:tenant + '|' + site, form:fresh(), open:'', error:'', busy:false});
    const data = await api('pings?site=' + encodeURIComponent(site));
    if (!current()) return;
    if (data.tests.some(running)) state.timer = setTimeout(() => { if (page === 'ping' && !document.hidden) showOperation() }, 1000);
    // The console refreshes on its own: only a difference draws again.
    const key = JSON.stringify([data, state.open, state.error, state.busy]);
    if (root.key === key && root.children.length) return;
    root.key = key;
    const chosen = data.tests.find(t => t.id === state.open) || data.tests[0];
    // Replies arrive every second: leave the form alone while someone is using it.
    const form = drawForm(data), old = root.querySelector('#ping-tests');
    const held = root.contains(document.activeElement) ? document.activeElement : null;
    if (old && old.form === form && held?.closest('#ping-form')) {
      for (const part of old.querySelectorAll('.ping-result,.ping-history')) part.remove();
      old.insertAdjacentHTML('beforeend', chosen ? drawOne(chosen) + drawList(data.tests, chosen) : '');
    } else {
      root.innerHTML = `<div id="ping-tests">${form}${chosen ? drawOne(chosen) + drawList(data.tests, chosen) : ''}</div>`;
      root.querySelector('#ping-tests').form = form;
      if (held?.id) $(held.id)?.focus();
    }
    wire(root);
  }
  document.addEventListener('visibilitychange', () => { if (!document.hidden && page === 'ping' && !$('shell').hidden) showOperation() });
  return {view};
})();
operationsPages.ping = pingTests.view;
