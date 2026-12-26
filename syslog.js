'use strict';

// Syslog and SNMP trap analysis, and Stratum's own System log. Devices send to
// the connector at their site; the connector forwards inside its encrypted hub
// link. Nothing here contacts a device.

// What a connector says about its listeners. `ports` holds the ports devices send
// to and `conflicts` who holds a taken one; connectors before 0.9.0 send neither.
function receiverPorts(s) {
  const names = {udp:'Syslog UDP',tls:'Syslog TLS',tcp:'Syslog TCP',snmp:'SNMPv3 traps UDP'};
  const standard = {udp:514,tls:6514,snmp:162};
  const port = k => s.ports ? s.ports[k] : standard[k];
  const title = k => [names[k] || k, port(k)].filter(Boolean).join(' ');
  const listening = Object.keys(s.listening || {});
  const notes = [];
  if (s.ports) for (const k of ['udp','snmp']) if (listening.includes(k) && port(k) !== standard[k])
    notes.push(`Set ${k === 'udp' ? 'syslog' : 'SNMP traps'} to UDP port ${port(k)} on the devices.`);
  for (const [k,c] of Object.entries(s.conflicts || {}))
    notes.push(`${names[k] || k} ${c.port} is held by ${c.owner || 'another program'} on the Stratum Sensor's computer. ${k in {udp:1,snmp:1} ? 'Free it, or choose another port with Change ports and set it on the devices.' : 'Free it.'}`);
  return {
    ports: listening.map(title),
    failed: Object.entries(s.failed || {}).map(([k,v]) => `${s.ports ? title(k) : k}: ${v}`),
    notes,
  };
}

// The ports a site connector receives on (receiver_ports.py). One setting per
// connector, edited from Add firewall, Receivers and the Connectors dialog.
const intakePorts = (() => {
  const esc = escapeText;
  const names = {syslog:'Syslog', traps:'SNMP traps'};
  const states = {own:['online','Listening'], applied:['online','Listening'], blocked:['partial','Blocked by Windows Firewall'],
    pending:['partial','Waiting for the Stratum Sensor'], failed:['error','Port not available'], offline:['stale','Stratum Sensor offline'],
    unsupported:['error','Stratum Sensor too old'], host:['partial','Action needed on the host'], off:['error','Not listening']};
  const load = site => api('connectors/ports?site='+encodeURIComponent(site || ''));
  // The port to configure on a device: the one chosen here, else the one in use.
  const target = item => item.requested || item.port;
  const list = (people, count=people.length) => people.slice(0,6).join(', ') + (count > 6 ? ` and ${count-6} more` : '');

  // What to say before a shared port changes.
  function warning(connector, kind, port) {
    const item = connector[kind], n = item.sender_count;
    const who = n ? `${n} ${n === 1 ? 'device' : 'devices'} sent to it in the last 7 days: ${list(item.senders, n)}. Set the new port on ${n === 1 ? 'it' : 'them'} too, or ${n === 1 ? 'its' : 'their'} messages stop arriving.`
      : 'No other device has sent to it in the last 7 days. Any that is set up for it needs the new port too.';
    return `This port belongs to Stratum Sensor ${connector.name} and is shared by everything that sends ${kind === 'syslog' ? 'syslog' : 'SNMP traps'} to it. ${who}` +
      (connector.runtime === 'docker' ? ' This Stratum Sensor runs in Docker: you also have to run one command on its host.' : '');
  }
  // Commands are ready to use only when the connector listens and devices reach it.
  function lines(connector, kinds) {
    return kinds.map(k => {
      const item = connector[k], [tone, word] = states[item.state];
      return `<div class="op-row"><span>${esc(names[k])}: UDP ${esc(target(item))}</span><span class="badge ${tone}">${esc(word)}</span></div>
        <p><small>${esc(item.text)}</small></p>` +
        (item.requested && item.actual && item.actual !== item.requested ? `<p><small>Requested UDP ${esc(item.requested)}, in use UDP ${esc(item.actual)}.</small></p>` : '') +
        (item.behind.length ? `<p class="error">Not heard from since the port changed from ${esc(item.before)}: ${esc(list(item.behind))}. Set UDP ${esc(target(item))} on ${item.behind.length === 1 ? 'it' : 'them'}.</p>` : '');
    }).join('') + (connector.step ? `<p>${esc(connector.step.where)}:</p><pre><code>${esc(connector.step.command)}</code></pre>` : '');
  }

  // An editor inside `box`. Typing is never lost: only the status part is redrawn.
  function editor(box, {site, id='', kinds=['syslog'], changed=()=>{}}) {
    let data = null, timer = 0, stopped = false, failure = '';
    const pick = () => data?.connectors.find(c => c.id === id) || data?.connectors[0];
    const input = k => box.querySelector(`[data-port="${k}"]`);
    const typed = k => Number(input(k)?.value);
    const dirty = k => !!pick() && !!input(k) && !input(k).disabled && input(k).value.trim() !== String(target(pick()[k]));
    const anyDirty = () => kinds.some(dirty);
    const problem = () => {
      for (const k of kinds) if (dirty(k) && !(/^\d+$/.test(input(k).value.trim()) && typed(k) >= 1 && typed(k) <= 65535)) return `Enter a ${names[k]} port from 1 to 65535.`;
      return '';
    };
    function build() {
      const c = pick();
      if (!c) {
        box.innerHTML = `<p role="status">${failure ? esc(failure) : 'No Stratum Sensor is paired at this site yet. Pair one first: it receives the messages, on UDP 514 unless you change it.'}</p>`;
        return;
      }
      const locked = !data.can_change;
      box.innerHTML = (data.connectors.length > 1 && !kinds.includes('traps') ? `<label>Stratum Sensor that receives the messages<select data-connector>${
          data.connectors.map(x => `<option value="${esc(x.id)}" ${x.id === c.id ? 'selected' : ''}>${esc(x.name)}${x.address ? ' · '+esc(x.address) : ''}</option>`).join('')}</select></label>` : '') +
        kinds.map(k => `<label>${esc(names[k])} port (UDP) on Stratum Sensor ${esc(c.name)}<input data-port="${k}" inputmode="numeric" maxlength="5" autocomplete="off" value="${esc(target(c[k]))}" ${locked ? 'disabled' : ''}></label>`).join('') +
        (locked ? '<p><small>An organization administrator can change this port.</small></p>' : '') +
        '<div data-warn role="status"></div><div data-state></div>' +
        (locked ? '' : `<p><button type="button" data-save-port hidden>Change port</button> <button type="button" data-clear-port hidden>Use the Stratum Sensor's own setting</button></p>`);
      const choose = box.querySelector('[data-connector]');
      if (choose) choose.onchange = () => { id = choose.value; build() };
      for (const k of kinds) input(k).oninput = () => { failure = ''; draw() };
      const save = box.querySelector('[data-save-port]'), clear = box.querySelector('[data-clear-port]');
      if (save) save.onclick = () => run(store);
      if (clear) clear.onclick = () => run(() => send(Object.fromEntries(kinds.filter(k => pick()[k].requested).map(k => [k, null]))));
      draw();
    }
    function draw() {
      const c = pick();
      if (!c || !box.querySelector('[data-state]')) return changed(null);
      const moved = kinds.filter(dirty), wrong = problem();
      box.querySelector('[data-warn]').innerHTML = (failure || wrong ? `<p class="error">${esc(failure || wrong)}</p>` : '') +
        (wrong ? '' : moved.map(k => `<p><b>${esc(warning(c, k, typed(k)))}</b></p>`).join(''));
      box.querySelector('[data-state]').innerHTML = lines(c, kinds);
      const save = box.querySelector('[data-save-port]'), clear = box.querySelector('[data-clear-port]');
      if (save) save.hidden = !moved.length || !!wrong;
      if (clear) clear.hidden = !!moved.length || !kinds.some(k => c[k].requested);
      const main = c[kinds[0]], unsaved = dirty(kinds[0]) && !wrong;
      changed({connector:c, address:c.address, port:unsaved ? typed(kinds[0]) : target(main), unsaved, ready:!unsaved && main.ready, state:main.state, text:main.text});
    }
    async function send(body) {
      const c = pick();
      await api('connectors/'+encodeURIComponent(c.id)+'/ports', body);
      failure = '';
      await refresh(true);
    }
    async function store() {
      const wrong = problem();
      if (wrong) throw Error(wrong);
      const moved = kinds.filter(dirty);
      if (moved.length) await send(Object.fromEntries(moved.map(k => [k, typed(k)])));
    }
    async function run(work) {
      const buttons = [...box.querySelectorAll('button')];
      buttons.forEach(b => b.disabled = true);
      try { await work() } catch (error) { failure = error.message; draw() }
      finally { buttons.forEach(b => b.disabled = false) }
    }
    async function refresh(saved=false) {
      clearTimeout(timer);
      try {
        const next = await load(site);
        if (stopped || !box.isConnected) return;
        const keep = data && !saved && anyDirty(), first = !data || next.connectors.length !== data.connectors.length;
        const before = keep ? kinds.map(k => input(k).value) : null;
        data = next;
        if (first) { build(); if (before) kinds.forEach((k,i) => { if (input(k)) input(k).value = before[i] }) }
        else if (!keep) for (const k of kinds) if (document.activeElement !== input(k) || saved) input(k).value = target(pick()[k]);
        draw();
      } catch (error) {
        if (stopped) return;
        if (!data) { failure = error.message; build() }
        if (saved) throw error;
      } finally {
        const c = pick();
        // Quick while something is moving, slow once it has settled.
        if (!stopped && box.isConnected) timer = setTimeout(() => refresh().catch(() => {}), c && kinds.every(k => c[k].ready) ? 10000 : 3000);
      }
    }
    box.innerHTML = '<p role="status">Loading the Stratum Sensor…</p>';
    refresh();
    return {store, dirty:anyDirty, stop:() => { stopped = true; clearTimeout(timer) }};
  }

  function open(site, id, name) {
    const form = opUI.panel('Receiving ports · ' + name,
      `<p>The UDP ports this Stratum Sensor receives syslog and SNMP traps on. Change one when another program on its computer needs 514 or 162. Until a port is set here, the Stratum Sensor keeps the one from its own installation.</p><div data-ports></div><footer><button type="submit">Close</button></footer>`,
      () => { edit.stop(); $('guide').close(); if (operationsPages[page]) showOperation() });
    const edit = editor(form.querySelector('[data-ports]'), {site, id, kinds:['syslog','traps']});
    return edit;
  }
  return {load, editor, open, target, states, warning};
})();

// What a site connector receives on each of its listeners (listeners.py): how much,
// from whom, and what it refused and why. Opened from the Connectors dialog and
// from Receivers, by someone finding out why a device does not show up.
const connectorTraffic = (() => {
  const esc = escapeText;
  const verdicts = {receiving:['online','Receiving'], refused:['error','Refusing'], failed:['error','Port problem'], pending:['partial','Starting'],
    quiet:['stale','Quiet'], silent:['muted','Nothing yet'], offline:['stale','Stratum Sensor offline']};
  const load = (site, connector='') => api('connectors/listeners?'+new URLSearchParams({site:site || '', connector}));
  const names = list => list.map(l => l.label).join(', ');

  // The line on a connector's card.
  function line(c) {
    if (!c || !c.online || !c.counted) return '';
    const by = v => c.listeners.filter(l => l.verdict === v);
    const on = by('receiving'), bad = by('refused');
    return `<span class="version">${on.length ? '<span class="badge online">Receiving</span> '+esc(names(on)) : 'Nothing received in the last 10 minutes'}${
      bad.length ? ` <span class="badge error">Refusing</span> ${esc(names(bad))}` : ''}</span>`;
  }

  function bars(l, updated) {
    const all = l.minutes.map((n, i) => n + (l.missed[i] || 0)), peak = Math.max(...all, 0);
    if (!peak) return '';
    const end = Math.floor(updated / 60);
    return `<div class="heard-bars" role="img" aria-label="${esc(`${l.label}: ${formatCount(l.hour)} received and ${formatCount(l.hour_refused)} refused in the last hour, per minute`)}">${all.map((n, i) => {
      const refused = l.missed[i] || 0, at = new Date((end - all.length + 1 + i) * 60000).toLocaleTimeString([], {hour:'numeric', minute:'2-digit'});
      return `<span title="${esc(`${at}: ${formatCount(n - refused)} received${refused ? `, ${formatCount(refused)} refused` : ''}`)}"><i class="no" style="height:${refused / peak * 100}%"></i><i style="height:${(n - refused) / peak * 100}%"></i></span>`;
    }).join('')}</div><p class="heard-axis"><span>1 hour ago</span><span>Most in a minute: ${formatCount(peak)}</span><span>Now</span></p>`;
  }

  function sender(l, s) {
    const who = s.name ? `<b>${esc(s.name)}</b><small>${esc(s.address)}</small>`
      : `<b>${esc(s.address)}</b>${s.unknown && s.received ? '<small>Not a device in Stratum, so its messages are not kept</small>' : ''}`;
    return `<tr><td>${who}</td><td>${formatCount(s.received)}</td><td>${s.refused ? `${formatCount(s.refused)}<small>${esc(s.reason)}</small>` : '0'}</td>
      <td>${esc(date(Math.max(s.last || 0, s.last_refused || 0)))}</td></tr>`;
  }

  function listener(c, l) {
    const [tone, word] = verdicts[l.verdict];
    const facts = [];
    if (c.counted) {
      if (c.online) facts.push(`${formatCount(l.hour)} in the last hour`);
      facts.push(`${formatCount(l.received)} since the Stratum Sensor started`);
      if (l.refused) facts.push(`${formatCount(l.refused)} refused`);
    }
    if (l.last) facts.push('last received '+date(l.last));
    const silent = l.verdict === 'silent' && l.state === 'ready' ? `<p class="heard-note">No packet has reached this port. Check that devices send to ${esc(c.address || 'the Stratum Sensor')} on ${esc(l.protocol)} ${esc(l.port || '')}, and that no firewall on the way blocks it.${
      l.kind === 'tls' ? ' A device that does not trust the Stratum Sensor’s certificate stops before it sends anything, and shows as nothing here.' : ''}</p>` : '';
    return `<article class="heard"><div class="op-row"><b>${esc(l.label)}</b><span>${esc(l.protocol)}${l.port ? ' '+esc(l.port) : ''}</span><span class="badge ${tone}">${esc(word)}</span></div>
      ${l.state === 'ready' ? '' : `<p class="error">${esc(l.text)}</p>`}
      ${facts.length ? `<p class="heard-facts">${esc(facts.join(' · '))}</p>` : ''}
      ${c.online ? bars(l, c.updated) : ''}${c.counted ? silent : ''}
      ${l.reasons.length ? `<ul class="heard-reasons">${l.reasons.map(r => `<li><b>${esc(r.reason[0].toUpperCase()+r.reason.slice(1))}: ${formatCount(r.count)}</b>${r.help ? `<small>${esc(r.help)}</small>` : ''}</li>`).join('')}</ul>` : ''}
      ${l.senders.length ? `<details data-kind="${esc(l.kind)}"><summary>${formatCount(l.sender_count)} ${l.sender_count === 1 ? 'sender' : 'senders'}</summary><div class="table-scroll"><table><thead><tr><th>Sender</th><th>Received</th><th>Refused</th><th>Last heard</th></tr></thead>
        <tbody>${l.senders.map(s => sender(l, s)).join('')}</tbody></table></div>${l.sender_count > l.senders.length ? `<p class="heard-note">The latest ${l.senders.length} are shown.</p>` : ''}</details>` : ''}</article>`;
  }

  function draw(box, c) {
    if (!c) { box.innerHTML = '<p role="status">This Stratum Sensor is no longer paired.</p>'; return }
    const open = new Set([...box.querySelectorAll('details[open]')].map(d => d.dataset.kind));
    const order = ['refused','failed','receiving','pending','quiet','silent','offline'];
    const sorted = [...c.listeners].sort((a, b) => order.indexOf(a.verdict) - order.indexOf(b.verdict));
    const html = `${c.online ? '' : `<p class="error">The Stratum Sensor is offline${c.last_seen ? ', last seen '+esc(date(c.last_seen)) : ''}. This is what it reported before.</p>`}
      ${c.counted ? `<p class="heard-note">Updated ${esc(date(c.updated))}${c.since ? ' · counting since the Stratum Sensor started, '+esc(date(c.since)) : ''}</p>`
        : `<p role="status">${c.online ? 'This Stratum Sensor has not reported counts yet. That takes up to a minute after it connects. If nothing appears, update the Stratum Sensor: older versions do not count per sender.' : 'This Stratum Sensor has not reported counts.'}</p>`}
      ${sorted.map(l => listener(c, l)).join('') || '<p>This Stratum Sensor does not listen for anything.</p>'}
      ${c.off.length ? `<details data-kind="off"><summary>Not listening for: ${esc(names(c.off))}</summary><ul class="heard-reasons">${c.off.map(o => `<li><b>${esc(o.label)}</b><small>${esc(o.text)}</small></li>`).join('')}</ul></details>` : ''}
      <p class="heard-note">SNMP polling is not listed: there the Stratum Sensor asks the devices, so nothing arrives on a port.</p>`;
    if (box.shown === html) return;
    box.shown = html;
    box.innerHTML = html;
    box.querySelectorAll('details').forEach(d => { d.open = open.has(d.dataset.kind) });
  }

  function open(site, id, name) {
    let timer = 0, stopped = false;
    const form = opUI.panel('What it receives · ' + name,
      '<p>Everything that reaches this Stratum Sensor’s ports, also what it refuses. Updates by itself.</p><div data-heard><p role="status">Loading…</p></div><footer><button type="submit">Close</button></footer>',
      () => { stopped = true; clearTimeout(timer); $('guide').close() });
    const box = form.querySelector('[data-heard]');
    async function refresh() {
      try {
        const data = await load(site, id);
        if (!stopped && box.isConnected) draw(box, data.connectors[0]);
      } catch (error) {
        if (!stopped && box.isConnected && !box.shown) box.innerHTML = `<p class="error">${esc(error.message)}</p>`;
      }
      if (!stopped && box.isConnected && $('guide').open) timer = setTimeout(refresh, 5000);
    }
    refresh();
  }
  return {load, line, open};
})();

const syslogView = (() => {
  const esc = escapeText;
  const kindNames = {
    port_flap:'Port flapping', route_flap:'Routing neighbor flapping', link_down:'Link down', link_up:'Link up',
    neighbor_down:'Routing neighbor down', neighbor_up:'Routing neighbor up', err_disabled:'Port err-disabled',
    mac_flap:'MAC address flapping', duplex_mismatch:'Duplex mismatch', hardware:'Hardware or environment',
    stp_change:'Spanning tree change', auth_failure:'Failed sign-ins on device', config_change:'Configuration changed',
    resource:'CPU or memory pressure', duplicate_address:'Duplicate IP address', client_security:'Client security violation', redundancy:'Redundancy state change',
    device_restart:'Device restarted', log_spike:'Unusual log volume', other_error:'Other error', info:'Informational'};
  const toneClass = {critical:'error', warning:'partial', info:'stale'};
  const sevNames = ['Emergency','Alert','Critical','Error','Warning','Notice','Info','Debug'];
  const sevTone = s => s <= 3 ? 'error' : s === 4 ? 'partial' : 'stale';
  const title = kind => kindNames[kind] || kind.replaceAll('_',' ');
  const state = {hours:'24', severity:'7', kind:'', device:'', q:'', older:[]};
  const options = (list, value) => list.map(([k,v]) => `<option value="${esc(k)}" ${String(value)===String(k)?'selected':''}>${esc(v)}</option>`).join('');
  const query = extra => {
    const p = new URLSearchParams({hours:state.hours, ...extra});
    if ($('site').value) p.set('site',$('site').value);
    return p.toString();
  };

  function tiles(s) {
    const errors = ['emergency','alert','critical','error'].reduce((n,k)=>n+(s.severity[k]||0),0);
    const tile = (label,value,tone='') => `<article class="op-box"><small>${label}</small><b class="${tone}" style="font-size:26px;display:block">${value.toLocaleString()}</b></article>`;
    return `<div class="op-grid">${tile('Messages',s.total)}${tile('Errors and worse',errors,errors?'error':'')}
      ${tile('Warnings',s.severity.warning||0,s.severity.warning?'partial':'')}${tile('Findings',s.findings.length,s.findings.some(f=>f.tone==='critical')?'error':'')}</div>`;
  }

  function finding(f, i) {
    const where = [f.name || 'Unknown device', f.subject].filter(Boolean).join(' · ');
    const when = f.count > 1 ? `${f.count} times · ${date(f.first)} to ${date(f.last)}` : date(f.last);
    return `<article><div class="op-row"><span class="badge ${toneClass[f.tone]}">${f.tone==='critical'?'Act now':f.tone==='warning'?'Check':'Info'}</span>
      <b>${esc(title(f.kind))}</b><span>${esc(where)}${f.site ? ' · '+esc(f.site) : ''}</span></div>
      <p><small>${esc(when)}</small></p><p>${esc(f.hint)}</p>
      ${f.example ? `<p><code>${esc(f.example)}</code></p>` : ''}
      ${f.device ? `<button data-finding="${i}">Show messages</button>` : ''}</article>`;
  }

  function messageRows(list) {
    return list.map(m => `<tr><td>${date(m.stamp)}</td><td>${esc(m.device_name || m.source)}</td>
      <td><span class="badge ${sevTone(m.severity)}">${sevNames[m.severity]}</span></td><td>${esc(title(m.kind))}${m.subject ? ' · '+esc(m.subject) : ''}</td>
      <td><code>${esc(m.message)}</code>${m.tag ? `<br><small>${esc(m.tag)} · ${esc(m.transport)}</small>` : ''}</td></tr>`).join('');
  }

  async function messages(root, current, append=false) {
    const extra = {severity:state.severity, kind:state.kind, device:state.device, q:state.q};
    if (append && state.older.length) extra.before = state.older.at(-1).stamp;
    const data = await api('syslog/messages?' + query(extra));
    if (!current()) return;
    state.older = append ? state.older.concat(data.messages) : data.messages;
    const box = root.querySelector('#syslog-messages');
    box.innerHTML = state.older.length ? `<div class="table-scroll"><table><thead><tr><th>Received</th><th>Device</th><th>Severity</th><th>Event</th><th>Message</th></tr></thead>
      <tbody>${messageRows(state.older)}</tbody></table></div>${data.messages.length >= 200 ? '<button id="syslog-older">Load older</button>' : ''}`
      : '<p>No messages match these filters.</p>';
    const older = box.querySelector('#syslog-older');
    if (older) older.onclick = () => messages(root, current, true);
  }

  function setup(status, ports) {
    if (!admin) return '';
    const byId = Object.fromEntries((ports?.connectors || []).map(c => [c.id, c]));
    const receivers = status.receivers.map(r => {
      const s = r.status || {};
      const {ports:open, failed, notes} = receiverPorts(s);
      const refused = Object.entries(s.refused || {}).map(([k,v]) => `${k} ${v}`);
      const fresh = now() - r.updated < 300;
      const cert = s.certificate ? `<button data-cert="${esc(r.name)}">Download TLS certificate</button>` : '';
      return `<article><div class="op-row"><b>${esc(r.connector || r.name)}</b><span>${esc(r.site)}</span>
        <span class="badge ${fresh ? 'online' : 'stale'}">${fresh ? 'Reporting' : 'Last report '+date(r.updated)}</span></div>
        <p>${open.length ? 'Listening: '+esc(open.join(', ')) : 'No listeners. Reinstall the Stratum Sensor from Sites to add syslog and trap intake.'}</p>
        ${failed.length ? `<p class="error">Could not start: ${esc(failed.join('; '))}</p>` : ''}
        <p><small>Buffered ${s.buffered || 0} · received ${esc(Object.entries(s.received || {}).map(([k,v])=>k+' '+v).join(', ') || 'nothing yet')}
        ${s.snmp ? ' · SNMPv3 user loaded' : ''}${s.mutual_tls ? ' · device certificates required' : ''}</small></p>
        ${notes.map(n => `<p><b>${esc(n)}</b></p>`).join('')}
        ${byId[r.name] ? portLine(byId[r.name], ports.can_change) : ''}
        ${refused.length ? `<p><small>Refused: ${esc(refused.join(', '))}</small></p>` : ''}<button data-heard="${esc(r.name)}" data-site="${esc(r.site)}" data-name="${esc(r.connector || r.name)}">What it receives</button> ${cert}</article>`;
    }).join('') || '<p>No Stratum Sensor has reported yet. Syslog and traps are received by the Stratum Sensor, so each site that sends logs needs one.</p>';
    const unknown = status.unknown.length ? `<h2>Unknown senders</h2><p>These addresses sent syslog but are not enrolled devices at the Stratum Sensor's site. Their messages were not kept. Enroll the device, or set the device's logging source interface to its management address.</p>
      <div class="table-scroll"><table><thead><tr><th>Address</th><th>Host name</th><th>Site</th><th>Messages</th><th>Last seen</th></tr></thead><tbody>
      ${status.unknown.map(u => `<tr><td>${esc(u.source)}</td><td>${esc(u.host)}</td><td>${esc(u.site)}</td><td>${u.count}</td><td>${date(u.last_seen)}</td></tr>`).join('')}</tbody></table></div>` : '';
    const sites = locations.filter(s => !$('site').value || s.name === $('site').value);
    const snmp = sites.map(s => {
      const set = status.snmp[s.name];
      return `<article class="op-row"><b>${esc(s.name)}</b><span>${set ? `User ${esc(set.username)} · ${esc(set.auth.toUpperCase())} / AES-128 · set ${date(set.updated)}` : 'No SNMPv3 trap user'}</span>
        <button data-snmp="${esc(s.name)}">${set ? 'Change' : 'Set up'}</button></article>`;
    }).join('');
    return `<h2>Receivers</h2><p>Point devices at their Stratum Sensor's address: syslog over TLS on TCP 6514 where supported, otherwise UDP 514, and SNMPv3 traps on UDP 162, unless the Stratum Sensor below names other ports.
      The Stratum Sensor forwards everything inside its encrypted link, so the main Stratum server opens no syslog or SNMP ports. Messages are kept ${status.retention_days} days.</p>${receivers}
      ${unknown}<h2>SNMPv3 traps</h2><p>Only SNMPv3 with authentication and encryption (authPriv) is accepted. Enter the same user and secrets you set on the switches; the switch setup wizard can create them for you.</p>${snmp}
      <details><summary>Example device configuration</summary>${examples(ports)}</details>`;
  }

  // A port asked for in the console that is not in use yet, and devices left behind.
  function portLine(c, may) {
    const open = ['syslog','traps'].filter(k => c[k].requested && !c[k].ready);
    const behind = ['syslog','traps'].flatMap(k => c[k].behind.map(n => `${n} (now UDP ${intakePorts.target(c[k])})`));
    return open.map(k => `<p><span class="badge ${intakePorts.states[c[k].state][0]}">${esc(intakePorts.states[c[k].state][1])}</span> UDP ${esc(c[k].requested)}: ${esc(c[k].text)}</p>`).join('') +
      (behind.length ? `<p class="error">Not heard from since the port changed: ${esc(behind.join(', '))}</p>` : '') +
      (may ? `<button data-ports="${esc(c.id)}">Change ports</button>` : '');
  }

  function examples(ports) {
    const ip = '&lt;connector-ip&gt;';
    // The first connector's ports; the standard ones need no keyword.
    const c = ports?.connectors?.[0];
    const log = c ? intakePorts.target(c.syslog) : 514, trap = c ? intakePorts.target(c.traps) : 162;
    const on = (port, standard, words) => port === standard ? '' : words;
    const udp = on(trap, 162, ` udp-port ${trap}`);
    const blocks = {
      'Cisco IOS XE': `logging host ${ip}${on(log, 514, ` transport udp port ${log}`)}\nlogging trap informational\nlogging source-interface &lt;mgmt-interface&gt;\nservice timestamps log datetime msec localtime show-timezone\nsnmp-server group STRATUM v3 priv\nsnmp-server user stratum STRATUM v3 auth sha &lt;AUTH-SECRET&gt; priv aes 128 &lt;PRIV-SECRET&gt;\nsnmp-server enable traps snmp linkdown linkup coldstart warmstart\nsnmp-server host ${ip} version 3 priv stratum${udp}`,
      'Cisco NX-OS': `logging server ${ip} 6${on(log, 514, ` port ${log}`)} use-vrf management\nsnmp-server user stratum network-operator auth sha &lt;AUTH-SECRET&gt; priv aes-128 &lt;PRIV-SECRET&gt;\nsnmp-server host ${ip} traps version 3 priv stratum${udp}\nsnmp-server host ${ip} use-vrf management${udp}`,
      'Arista EOS': `logging host ${ip}${on(log, 514, ` ${log} protocol udp`)}\nlogging trap informational\nsnmp-server group STRATUM v3 priv\nsnmp-server user stratum STRATUM v3 auth sha &lt;AUTH-SECRET&gt; priv aes &lt;PRIV-SECRET&gt;\nsnmp-server host ${ip} version 3 priv stratum${udp}\nsnmp-server enable traps`,
      'Juniper Junos': `set system syslog host ${ip} any info\n${on(log, 514, `set system syslog host ${ip} port ${log}\n`)}set snmp v3 usm local-engine user stratum authentication-sha authentication-password &lt;AUTH-SECRET&gt;\nset snmp v3 usm local-engine user stratum privacy-aes128 privacy-password &lt;PRIV-SECRET&gt;\nset snmp v3 target-address STRATUM address ${ip}\n${on(trap, 162, `set snmp v3 target-address STRATUM port ${trap}\n`)}set snmp v3 target-address STRATUM tag-list stratum\nset snmp v3 target-address STRATUM target-parameters STRATUM\nset snmp v3 target-parameters STRATUM parameters message-processing-model v3 security-model usm security-level privacy security-name stratum\nset snmp v3 notify STRATUM type trap tag stratum`,
    };
    return Object.entries(blocks).map(([name, text]) => `<h3>${name}</h3><pre><code>${text}</code></pre>`).join('') + (c && (log !== 514 || trap !== 162) ? `<p>With the ports of Stratum Sensor ${esc(c.name)}: syslog UDP ${log}, traps UDP ${trap}.</p>` : '') +
      '<p>Check each line against your release. Syslog over TLS needs the Stratum Sensor certificate in a device trust store first.</p>';
  }

  function snmpForm(site, current) {
    const {panel, field, action} = opUI;
    const form = panel('SNMPv3 trap user · ' + site,
      field('username','User name',null,current?.username || 'stratum') +
      field('auth','Authentication',[['sha','SHA-1 (HMAC-SHA-96)'],['sha224','SHA-224'],['sha256','SHA-256'],['sha384','SHA-384'],['sha512','SHA-512']],current?.auth || 'sha') +
      field('priv','Privacy',[['aes','AES-128']],'aes') +
      `<label>Authentication secret<input type="password" name="auth_password" minlength="8" maxlength="128" required autocomplete="off"></label>
       <label>Privacy secret<input type="password" name="priv_password" minlength="8" maxlength="128" required autocomplete="off"></label>
       <p>Stored encrypted. The Stratum Sensor receives them over its encrypted link within about a minute and keeps them in memory only. Traps sent before then are refused.</p>` +
      `<footer>${current ? '<button type="button" data-remove>Remove</button>' : ''}${action('Save',true)}</footer>`,
      async values => {
        await api('syslog/snmp', {site, ...values});
        $('guide').close(); showOperation();
      });
    const remove = form.querySelector('[data-remove]');
    if (remove) remove.onclick = async () => { await api('syslog/snmp', {site, enabled:false}); $('guide').close(); showOperation() };
  }

  function download(name, text) {
    const link = document.createElement('a');
    link.href = URL.createObjectURL(new Blob([text], {type:'application/x-pem-file'}));
    link.download = name;
    link.click();
    setTimeout(() => URL.revokeObjectURL(link.href), 1000);
  }

  async function page(root, current) {
    if (preview()) { root.innerHTML = demoOnly('Syslog and traps','Syslog analysis needs the Stratum server and a Stratum Sensor.'); return }
    const [summary, status, ports] = await Promise.all([api('syslog/summary?' + query({})), admin ? api('syslog/status') : null, admin ? intakePorts.load($('site').value).catch(() => null) : null]);
    if (!current()) return;
    const key = JSON.stringify([summary, status, ports, state.hours]);
    if (root.key === key && root.children.length) return;
    root.key = key;
    const devices = [...new Map(summary.devices.filter(d=>d.device).map(d => [d.device, d.name || d.device])).entries()];
    root.innerHTML = `<div class="op-row" style="justify-content:flex-end">
        <label>Window <select id="syslog-hours">${options([['1','Last hour'],['6','6 hours'],['24','24 hours'],['168','7 days'],['720','30 days'],['2160','90 days'],['8760','1 year']], state.hours)}</select></label></div>
      ${tiles(summary)}
      <h2>Findings</h2>${summary.findings.length ? summary.findings.map(finding).join('') : '<p>No problems found in this window.</p>'}
      ${summary.devices.length ? `<h2>Busiest devices</h2><div class="table-scroll"><table><thead><tr><th>Device</th><th>Site</th><th>Errors</th><th>Warnings</th><th>All</th><th>Last</th></tr></thead><tbody>
        ${summary.devices.map(d => `<tr><td><button class="link" data-device="${esc(d.device)}">${esc(d.name || d.device)}</button></td><td>${esc(d.site)}</td><td>${d.errors}</td><td>${d.warnings}</td><td>${d.total}</td><td>${date(d.last)}</td></tr>`).join('')}</tbody></table></div>` : ''}
      <h2>Messages</h2><form id="syslog-filter" class="op-row">
        <label>Severity <select name="severity">${options(sevNames.map((n,i)=>[String(i), i===7 ? 'All' : n+' and worse']).reverse(), state.severity)}</select></label>
        <label>Event <select name="kind">${options([['','All events'], ...Object.keys(kindNames).filter(k=>!['port_flap','route_flap','log_spike'].includes(k)).map(k=>[k,title(k)])], state.kind)}</select></label>
        <label>Device <select name="device">${options([['','All devices'], ...devices], state.device)}</select></label>
        <label>Search <input name="q" maxlength="120" value="${esc(state.q === '' ? '' : state.q)}"></label><button class="primary">Apply</button></form>
      <div id="syslog-messages"></div>${setup(status || {receivers:[],unknown:[],snmp:{}}, ports)}`;
    root.querySelector('#syslog-hours').onchange = e => { state.hours = e.target.value; root.key = null; showOperation() };
    const filter = root.querySelector('#syslog-filter');
    filter.onsubmit = e => { e.preventDefault(); Object.assign(state, Object.fromEntries(new FormData(filter))); messages(root, current) };
    const show = (device, kind='') => { Object.assign(state, {device, kind, severity:'7', q:''});
      for (const [k,v] of Object.entries({device, kind, severity:'7', q:''})) filter.elements[k].value = v;
      messages(root, current).then(() => root.querySelector('#syslog-messages').scrollIntoView({behavior:'smooth'})) };
    for (const b of root.querySelectorAll('[data-finding]')) b.onclick = () => {
      const f = summary.findings[b.dataset.finding];
      show(f.device, {port_flap:'link_down', route_flap:'neighbor_down', log_spike:''}[f.kind] ?? f.kind);
    };
    for (const b of root.querySelectorAll('[data-device]')) b.onclick = () => show(b.dataset.device);
    for (const b of root.querySelectorAll('[data-snmp]')) b.onclick = () => snmpForm(b.dataset.snmp, status.snmp[b.dataset.snmp]);
    for (const b of root.querySelectorAll('[data-ports]')) b.onclick = () => {
      const c = ports.connectors.find(x => x.id === b.dataset.ports);
      intakePorts.open(c.site, c.id, c.name);
    };
    for (const b of root.querySelectorAll('[data-heard]')) b.onclick = () => connectorTraffic.open(b.dataset.site, b.dataset.heard, b.dataset.name);
    for (const b of root.querySelectorAll('[data-cert]')) b.onclick = () => {
      const r = status.receivers.find(x => x.name === b.dataset.cert);
      download('stratum-syslog-' + (r.site || 'site').replace(/[^\w.-]+/g,'-') + '.pem', r.status.certificate);
    };
    await messages(root, current);
  }

  // ---------------------------------------------------------------- System log
  const ev = {level:'', category:'', q:'', hours:'24'};
  const levelTone = {critical:'error', error:'error', warning:'partial', info:'online', debug:'stale'};
  async function events(root, current) {
    const data = await api('events?' + new URLSearchParams(ev));
    if (!current()) return;
    const key = JSON.stringify([data.events, ev]);
    if (root.key === key && root.children.length) return;
    root.key = key;
    const counts = data.last_day;
    root.innerHTML = `<p>Stratum's own events from every service: sign-ins, polling, Stratum Sensors, alerts, syslog intake and internal errors.
        Warnings, errors and key events are kept here; everything is also written to the container logs as JSON lines. When the console shows an error reference, search for it here.</p>
      <div class="op-grid">${['error','warning','info'].map(l => `<article class="op-box"><small>${{error:'Errors',warning:'Warnings',info:'Info events'}[l]} in 24 hours</small><b class="${counts[l] && l!=='info' ? levelTone[l] : ''}" style="font-size:26px;display:block">${(counts[l]||0) + (l==='error' ? (counts.critical||0) : 0)}</b></article>`).join('')}</div>
      <form id="events-filter" class="op-row">
        <label>Level <select name="level">${options([['','All'],['warning','Warnings and worse'],['error','Errors and worse']], ev.level)}</select></label>
        <label>Category <select name="category">${options([['','All'], ...data.categories.map(c=>[c,c])], ev.category)}</select></label>
        <label>Window <select name="hours">${options([['1','Last hour'],['24','24 hours'],['168','7 days'],['720','30 days'],['2160','90 days'],['8760','1 year']], ev.hours)}</select></label>
        <label>Search <input name="q" maxlength="120" value="${esc(ev.q || '')}" placeholder="Text, user, event ID or reference"></label><button class="primary">Apply</button></form>
      ${data.events.length ? data.events.map(e => `<details><summary><span class="badge ${levelTone[e.level]}">${esc(e.level)}</span>
        ${new Date(e.stamp).toLocaleString()} · <b>${esc(shownName(e.message))}</b> · ${esc(e.service)} · ID <code>${esc(e.event_id ?? '')}</code> <code>${esc(e.event)}</code>${e.actor ? ' · '+esc(e.actor) : ''}</summary>
        ${e.request_id ? `<p>Reference <code>${esc(e.request_id)}</code></p>` : ''}
        ${e.detail.fields ? `<pre><code>${esc(JSON.stringify(e.detail.fields, null, 2))}</code></pre>` : ''}
        ${e.detail.error ? `<pre><code>${esc(e.detail.error)}</code></pre>` : ''}</details>`).join('') : '<p>No events match these filters.</p>'}
      <details><summary>Event types and IDs</summary><div class="table-scroll"><table><thead><tr><th>ID</th><th>Event</th><th>Category</th><th>Level</th><th>Meaning</th></tr></thead><tbody>
        ${Object.entries(data.catalog).sort((a,b)=>a[1].id-b[1].id).map(([n,e]) => `<tr><td>${e.id}</td><td><code>${esc(n)}</code></td><td>${esc(e.category)}</td><td>${esc(e.level)}</td><td>${esc(e.summary)}</td></tr>`).join('')}
        </tbody></table></div></details>`;
    const form = root.querySelector('#events-filter');
    form.onsubmit = e => { e.preventDefault(); Object.assign(ev, Object.fromEntries(new FormData(form))); showOperation() };
  }
  return {page, events};
})();
operationsPages.syslog = syslogView.page;
operationsPages.events = syslogView.events;
