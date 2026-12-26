'use strict';

// Troubleshooting › Packet capture: capture for up to a minute on a connector's network
// card or a switch port, look at the first packets and download the pcap file. The
// server side is packet_captures.py. See docs/packet-capture.md.
const packetCaptures = (() => {
  const {esc, options} = opUI;
  const fresh = () => ({place:'', interface:'', seconds:'30', length:'128', packets:'1000', protocol:'any', host:'', port:''});
  const state = {form:fresh(), open:'', detail:null, note:'', error:'', busy:false, timer:0, site:''};
  const again = () => { $('operations-view').key = null; return showOperation() };
  const plural = (n, one) => `${formatCount(n)} ${one}${n === 1 ? '' : 's'}`;
  const bytes = n => n < 1024 ? n + ' B' : n < 1048576 ? (n / 1024).toFixed(n < 10240 ? 1 : 0) + ' KB' : (n / 1048576).toFixed(1) + ' MB';
  const running = c => c.state === 'queued' || c.state === 'running';
  const command = 'sudo STRATUM_CAPTURE=1 sh /opt/stratum-site/install.sh';
  const lengths = {128:'Headers only (128 bytes)', 512:'First 512 bytes', 65535:'Whole packets'};
  const protocols = [['any','Everything'],['tcp','TCP'],['udp','UDP'],['icmp','ICMP (ping)'],['arp','ARP']];
  const stops = {packets:'Stopped at the packet limit', size:'Stopped at 3 MB', interface:'Stopped: the interface went down'};

  // Every place a capture can run on: [value, label, interfaces].
  function places(data) {
    const cards = data.connectors.filter(c => c.connected && c.ready && c.interfaces.length).map(c => ['connector:' + c.id, c.name,
      c.interfaces.map(i => [i.name, [i.name, i.address, i.up ? '' : 'down'].filter(Boolean).join(' · ')])]);
    const switches = data.switches_on ? data.switches.filter(s => s.trusted && s.ports.length).map(s => ['switch:' + s.id, s.name, s.ports.map(p => [p, p])]) : [];
    return {cards, switches, all:[...cards, ...switches]};
  }

  // Why something at this site cannot capture, with what to do about it.
  function hints(data) {
    const list = [], off = data.connectors.filter(c => c.connected && !c.ready);
    const named = items => items.map(i => `<b>${esc(i.name)}</b>`).join(', ');
    const locked = off.filter(c => c.reason === 'permission');
    if (locked.length) list.push(`<p>${named(locked)} may not read network traffic yet. Run this once on its host:</p><div class="cap-command"><code>${esc(command)}</code><button type="button" data-copy>Copy</button></div>`);
    const windows = off.filter(c => c.reason === 'windows');
    if (windows.length) list.push(`<p>${named(windows)} runs on Windows, where the Stratum Sensor cannot capture on the computer's network card.</p>`);
    const waiting = off.filter(c => !c.reason);
    if (waiting.length) list.push(`<p>${named(waiting)} has not reported its network cards yet. That follows once the Stratum Sensor has updated itself to this version.</p>`);
    const away = data.connectors.filter(c => !c.connected);
    if (away.length) list.push(`<p>${named(away)} is not connected.</p>`);
    if (data.switches.length && !data.switches_on) list.push(`<p>Captures on switch ports are off. ${accessible('settings') ? 'Turn them on in <button type="button" class="link" data-settings>Settings › Device writes</button>.' : 'A platform administrator can turn them on in Settings › Device writes.'}</p>`);
    const unknown = data.switches_on ? data.switches.filter(s => !s.trusted) : [];
    if (unknown.length) list.push(`<p>To capture on ${unknown.length > 3 ? plural(unknown.length, 'more switch').replace('switchs', 'switches') : named(unknown)}, open Routing on the device page and trust the SSH key first.</p>`);
    if (!data.switches.length && !data.connectors.length) list.push('<p>This site has no Stratum Sensor and no Catalyst switch with IOS XE, so there is nothing to capture on yet.</p>');
    return list.join('');
  }

  function drawForm(data) {
    const f = state.form, {cards, switches, all} = places(data);
    if (!all.some(p => p[0] === f.place)) f.place = all[0]?.[0] || '';
    const place = all.find(p => p[0] === f.place), notes = hints(data);
    if (place && !place[2].some(([name]) => name === f.interface)) f.interface = place[2][0][0];
    const onSwitch = f.place.startsWith('switch:');
    if (onSwitch && f.packets === '10000') f.packets = '2000';
    const group = (label, list) => list.length ? `<optgroup label="${label}">${options(list, f.place)}</optgroup>` : '';
    const limits = onSwitch ? ['100','1000','2000'] : ['100','1000','10000'];
    if (!limits.includes(f.packets)) f.packets = '1000';
    const busy = state.busy || data.captures.some(c => running(c) && `${c.source}:${c.target}` === f.place);
    return `<section class="op-box cap-box"><h2>New capture</h2>
      ${place ? `<form id="cap-form"><div class="cap-fields">
        <label>Capture on<select name="place" id="cap-place">${group('Stratum Sensors', cards)}${group('Switches', switches)}</select></label>
        <label>${onSwitch ? 'Port' : 'Network card'}<select name="interface" id="cap-interface">${options(place[2], f.interface)}</select></label>
        <label>For<select name="seconds" id="cap-seconds">${options([['10','10 seconds'],['30','30 seconds'],['60','1 minute']], f.seconds)}</select></label>
        <label>At most<select name="packets" id="cap-packets">${options(limits.map(n => [n, formatCount(+n) + ' packets']), f.packets)}</select></label>
        <label>Keep<select name="length" id="cap-length">${options(Object.entries(lengths), f.length)}</select></label>
        <label>Protocol<select name="protocol" id="cap-protocol">${options(protocols, f.protocol)}</select></label>
        <label>IP or MAC address<input name="host" id="cap-host" maxlength="64" placeholder="Any" autocomplete="off" value="${esc(f.host)}"></label>
        <label>TCP or UDP port<input name="port" id="cap-port" type="number" min="1" max="65535" placeholder="Any" value="${esc(f.port)}" ${['icmp','arp'].includes(f.protocol) ? 'disabled' : ''}></label></div>
        <div class="cap-start"><button type="submit" class="primary" ${busy ? 'disabled' : ''}>${busy ? 'Capturing…' : 'Start capture'}</button>
        <p>${onSwitch ? 'The switch captures on this port in both directions. Its configuration does not change.' : 'This sees the traffic of the Stratum Sensor’s own host. To see a switch port of any brand, mirror that port to this network card.'}
        ${f.length === '128' ? '' : 'Captured packets can hold passwords and private content.'}</p></div></form>` : ''}
      ${state.error ? `<p class="speed-error" role="alert">${esc(state.error)}</p>` : ''}
      ${notes ? `<div class="cap-hints">${notes}</div>` : ''}</section>`;
  }

  const filter = s => [s.protocol === 'any' ? '' : s.protocol.toUpperCase(), s.host, s.port ? 'port ' + s.port : ''].filter(Boolean).join(', ') || 'Everything';
  function result(c) {
    if (c.state === 'queued') return '<span class="badge pending">Waiting</span>';
    if (c.state === 'running') return '<span class="badge pending">Capturing</span>';
    if (c.state === 'failed') return `<span class="badge error">Failed</span><small class="port-sub">${esc(c.reason)}</small>`;
    return c.summary.packets ? `${plural(c.summary.packets, 'packet')}<small class="port-sub">${bytes(c.summary.bytes)} on the wire</small>` : '<span class="badge muted">No packets</span>';
  }

  function drawList(data) {
    const rows = data.captures.map(c => [
      `${esc(date(c.requested))}<small class="port-sub">by ${esc(c.actor)}</small>`, `${esc(c.name)}<small class="port-sub">${esc(c.interface)}</small>`,
      esc(filter(c.settings)), result(c),
      running(c) ? '' : `<span class="cap-actions">${c.summary?.packets ? `<button type="button" data-open="${esc(c.id)}" aria-label="View the packets of ${esc(c.interface)}">View</button><button type="button" data-file="${esc(c.id)}">Download</button>` : ''}<button type="button" data-remove="${esc(c.id)}">Remove</button></span>`]);
    return `<section class="op-box cap-list"><h2>Captures</h2><p role="status">${esc(state.note)}</p>
      ${rows.length ? table(['Started','Captured on','Filter','Result',''], rows) : '<p>No captures at this site yet.</p>'}
      <p class="speed-note">Captures are stored encrypted, only administrators can open them, and they are deleted after ${data.keep_days} days. Starting, viewing and downloading are in the audit log.</p></section>`;
  }

  function drawOne(c) {
    const s = c.summary, total = s.pairs.reduce((n, p) => Math.max(n, p[2]), 1);
    const facts = [
      ['Packets', formatCount(s.packets)], ['On the wire', bytes(s.bytes)], ['Time covered', s.span_ms < 1000 ? s.span_ms + ' ms' : (s.span_ms / 1000).toFixed(1) + ' s'],
      ['Filter', esc(filter(c.settings))], ['Kept', esc(lengths[c.settings.length])], ['Started', `${esc(date(c.requested))} by ${esc(c.actor)}`]];
    const notes = [stops[s.stopped] && stops[s.stopped] + '. There may have been more traffic.',
      s.dropped && `The host was too busy to keep up and missed ${plural(s.dropped, 'packet')}.`,
      s.seen != null && `The switch captured ${plural(s.seen, 'packet')}. ${plural(s.packets, 'packet')} matched the filter.`,
      s.untimed && 'The switch gave no usable times, so every packet has the start time.',
      s.left && 'The capture point STRATUM may still be on the switch. Remove it there with: no monitor capture STRATUM'].filter(Boolean);
    const rows = c.packets.map((p, i) => [String(i + 1), (p.ms / 1000).toFixed(6), esc(p.src), esc(p.dst), esc(p.protocol), String(p.size), p.vlan == null ? '' : String(p.vlan), esc(p.info)]);
    return `<div class="op-row"><button type="button" data-back>All captures</button><button type="button" class="primary" data-file="${esc(c.id)}">Download pcap</button><button type="button" data-remove="${esc(c.id)}">Remove</button></div>
      <p role="status">${esc(state.note)}</p>
      <section class="op-box"><h2>${esc(c.name)} · ${esc(c.interface)}</h2>
        <dl class="speed-facts cap-facts">${facts.map(([k, v]) => `<div><dt>${k}</dt><dd>${v}</dd></div>`).join('')}</dl>
        ${notes.map(n => `<p class="speed-note">${esc(n)}</p>`).join('')}
        <div class="cap-split"><div><h3>Protocols</h3><ul class="cap-bars">${s.protocols.map(([name, n]) => `<li><span>${esc(name)}</span><i style="--part:${n / s.packets * 100}%"></i><b>${formatCount(n)}</b></li>`).join('')}</ul></div>
        <div><h3>Busiest pairs</h3><ul class="cap-bars">${s.pairs.map(([a, b, n]) => `<li><span>${esc(a)} and ${esc(b)}</span><i style="--part:${n / total * 100}%"></i><b>${bytes(n)}</b></li>`).join('')}</ul></div></div></section>
      <section class="op-box cap-packets"><h2>${c.packets.length < s.packets ? `First ${formatCount(c.packets.length)} packets` : 'Packets'}</h2>
        <p class="speed-note">Open the downloaded file in Wireshark for every detail.</p>
        ${table(['No.','Time (s)','From','To','Protocol','Bytes','VLAN','Details'], rows)}</section>`;
  }

  async function download(id) {
    const headers = {};
    if (tenant) headers['X-Stratum-Organization'] = tenant;
    if (siteChoice) headers['X-Stratum-Site'] = encodeURIComponent(siteChoice);
    const r = await fetch(`./packet-captures/${encodeURIComponent(id)}/file`, {headers});
    if (!r.ok) throw Error((await r.json().catch(() => ({}))).detail || 'The file could not be downloaded.');
    const link = document.createElement('a');
    link.href = URL.createObjectURL(await r.blob());
    link.download = r.headers.get('Content-Disposition')?.match(/filename="([^"]+)"/)?.[1] || 'capture.pcap';
    link.click();
    setTimeout(() => URL.revokeObjectURL(link.href), 1000);
  }

  async function start() {
    const f = state.form, [source, target] = f.place.split(/:(.*)/s);
    state.busy = true; state.error = ''; state.note = '';
    try {
      await api('packet-captures', {source, target, interface:f.interface, seconds:+f.seconds, packets:+f.packets, length:+f.length, protocol:f.protocol,
        host:f.host.trim() || null, port:f.port && !['icmp','arp'].includes(f.protocol) ? +f.port : null});
    } catch (error) { state.error = error.message }
    state.busy = false;
    if (page === 'packet-captures') again();
  }

  function wire(root) {
    const attempt = work => async () => { try { await work() } catch (e) { root.querySelector('[role=status]').textContent = e.message } };
    const each = (name, work) => { for (const b of root.querySelectorAll(`[data-${name}]`)) b.onclick = attempt(() => work(b.dataset[name], b)) };
    const f = root.querySelector('#cap-form');
    if (f) {
      f.oninput = e => { if (e.target.name in state.form) state.form[e.target.name] = e.target.value };
      f.onchange = e => { if (['place','protocol','length'].includes(e.target.name)) again() };
      f.onsubmit = e => { e.preventDefault(); f.querySelector('[type=submit]').disabled = true; start() };
    }
    each('open', id => { state.open = id; state.note = ''; return again().then(() => window.scrollTo(0, 0)) });
    each('back', () => { state.open = ''; state.note = ''; return again() });
    each('file', download);
    each('settings', () => { settingsTab = 'writes'; navigate('settings') });
    each('copy', async (_, b) => { await navigator.clipboard.writeText(command); b.textContent = 'Copied' });
    each('remove', async id => {
      if (!confirm('Remove this capture and its packets?')) return;
      await api(`packet-captures/${encodeURIComponent(id)}/remove`, {});
      state.open = ''; state.note = 'Capture removed.'; await again();
    });
  }

  async function view(root, current) {
    clearTimeout(state.timer);
    if (preview()) { root.innerHTML = '<section class="op-box"><p>Sign in to a Stratum server to capture packets.</p></section>'; return }
    const site = $('site').value;
    if (!site) { root.innerHTML = '<section class="op-box"><p>Create a site first. A capture runs on one site\'s Stratum Sensor or switch.</p></section>'; return }
    if (state.site !== tenant + '|' + site) Object.assign(state, {site:tenant + '|' + site, form:fresh(), open:'', detail:null, note:'', error:''});
    const data = await api('packet-captures?site=' + encodeURIComponent(site));
    if (!current()) return;
    if (data.captures.some(running)) state.timer = setTimeout(() => { if (current() && !document.hidden) showOperation() }, 1500);
    const known = data.captures.find(c => c.id === state.open);
    if (!known) state.open = '';
    // The console refreshes on its own: only a difference draws again.
    const {stamp, ...rest} = data, key = JSON.stringify([known || rest, state.note, state.error, state.busy]);
    if (root.key === key && root.children.length) return;
    if (known && state.detail?.id !== known.id) {
      state.detail = await api('packet-captures/' + encodeURIComponent(known.id));
      if (!current() || state.open !== known.id) return;
    }
    root.key = key;
    const held = root.contains(document.activeElement) ? document.activeElement.id : '';
    root.innerHTML = `<div id="packet-captures">${known ? drawOne(state.detail) : drawForm(data) + drawList(data)}</div>`;
    wire(root);
    if (held) $(held)?.focus();
  }
  document.addEventListener('visibilitychange', () => { if (!document.hidden && page === 'packet-captures' && !$('shell').hidden) showOperation() });
  return {view};
})();
operationsPages['packet-captures'] = packetCaptures.view;
