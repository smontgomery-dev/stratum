// Configure one switch without its command line (switch_config.py). The dialog reads what
// the switch has, lists it by topic, and every change goes the same way: a short form, one
// review with what it does, and Apply. The server plans, checks and reads back each change.
const switchSetup = (() => {
  const TOPICS = {
    ports:['Ports'], vlans:['VLANs','VLAN'], interfaces:['IP interfaces','IP interface'], routes:['Static routes','route'],
    lags:['Link aggregation','port-channel'], stp:['Spanning tree'], acls:['Access lists','access list'], vrfs:['VRFs'],
  };
  const EMPTY = {
    vlans:'This switch has no VLANs.', interfaces:'No IP interfaces yet. Add one to give a VLAN a gateway address.',
    routes:'No static routes yet. Add one for the default route, the way to everything else.',
    lags:'No port-channels yet. Add one to use several cables to the same device as one link.',
    acls:'No access lists yet. Add one to choose what traffic may pass.',
  };
  const FRESH = 120; // Seconds a read is shown again without asking the switch.
  const WAIT = 180000, UNDOING = 25*60000; // As in portconfig.js.
  let d = null, view = null, topic = 'ports', run = 0;
  let wired = null, shown = '', find = '', wanted = '';
  const chosen = new Set(); // Ports ticked on the Ports page.

  const esc = v => escapeText(v ?? '');
  const base = () => 'devices/'+d.id+'/switch-config';
  const capable = x => !!x && !x.parent && !preview() && (platformRegistry[x.platform]?.capabilities || []).includes('switch_config');
  const pending = job => ['queued','sending'].includes(job?.state);
  const state = () => view.state;
  // Whether the platform takes a field, and Stratum an interface of this kind.
  const takes = (t, field) => !(view.gaps[t] || []).includes(field);
  const pane = () => $('ss-pane') || $('switch-setup-body');

  // ---------------------------------------------------------------- the frame
  // The switch as the last poll left it.
  const device = () => devices.find(x => x.id === d.id) || d;
  const portList = () => (device().latest.ports || []).filter(portConfig.physical);
  // The same menu on every switch, whatever its make. A topic Stratum cannot change on
  // this switch's software yet stays in its place and says so.
  const MENU = [['Switch', ['ports','lags']], ['Network', ['vlans','interfaces','routes','vrfs']], ['Protection', ['stp','acls']]];
  const has = t => t === 'ports' ? true : t === 'vrfs' ? portConfig.vrfCapable(d) : view.topics.includes(t);
  const os = () => platforms[d.platform] || d.platform;
  function frame() {
    const count = t => t === 'ports' ? portList().length : !has(t) || ['stp','vrfs'].includes(t) ? '' : state()[t].length;
    const item = t => `<button type="button" data-topic="${t}"${t === topic ? ' aria-current="true"' : ''}${has(t) ? '' : ' class="ss-off"'}>${TOPICS[t][0]}<small>${count(t)}</small></button>`;
    $('switch-setup-body').innerHTML = `<div class="ss-frame"><nav class="ss-nav" aria-label="What to configure">
      ${MENU.map(([name, list]) => `<span class="ss-group">${name}</span>${list.map(item).join('')}`).join('')}
      <span class="ss-group">More</span>
      ${writesCommands(d) ? '<button type="button" id="ss-more" title="OSPF, BGP and other protocols. Stratum writes the commands and you run them in the console.">Routing protocols</button>' : ''}
      <button type="button" id="ss-console">Command line</button>
      </nav><section id="ss-pane" aria-live="polite"></section></div>`;
    for (const b of document.querySelectorAll('.ss-nav [data-topic]')) b.onclick = () => { go(b.dataset.topic) };
    $('ss-console').onclick = () => { leave(); openConsole(d) };
    if ($('ss-more')) $('ss-more').onclick = () => { leave(); configureSwitch(d, null, 'OSPF') };
  }
  function absent() {
    pane().innerHTML = `<div class="ss-head"><h3>${TOPICS[topic][0]}</h3></div>
      <div class="pc-note"><b>Not from Stratum on ${esc(os())} yet</b><p>The steps for ${esc(TOPICS[topic][0].toLowerCase())} are the same on every switch, but Stratum does not have the ${esc(os())} commands for them yet. Until it does, use the command line of this switch.</p></div>
      <div class="actions"><button type="button" id="ss-shell">Open the command line</button></div>`;
    $('ss-shell').onclick = () => { leave(); openConsole(d) };
  }
  function go(t) {
    portConfig.release();
    topic = t; run++; frame(); list();
  }
  const leave = () => $('switch-setup').close();
  const note = n => n ? `<div class="pc-note ${n.ok ? 'ok' : 'failed'}" role="${n.ok ? 'status' : 'alert'}">${esc(n.text)}</div>` : '';
  function waiting(title, text) {
    pane().innerHTML = `<div class="pc-wait" role="status"><i class="pc-spinner" aria-hidden="true"></i><div><b>${esc(title)}</b><p>${esc(text)}</p></div></div>`;
  }
  function stopped(title, text, action = '', act) {
    $('switch-setup-body').innerHTML = `<div class="pc-note failed" role="alert"><b>${esc(title)}</b><p>${esc(text)}</p></div>
      <div class="actions"><button type="button" id="ss-close">Close</button>${action ? `<button type="button" class="primary" id="ss-act">${esc(action)}</button>` : ''}</div>`;
    $('ss-close').onclick = leave;
    if (action) $('ss-act').onclick = act;
  }

  // ---------------------------------------------------------------- reading the switch
  async function follow(sent, mine) {
    const started = Date.now();
    let found = sent, told = false;
    while (pending(found.job)) {
      const undoing = found.job.code === 'undoing';
      if (undoing && !told) { told = true; waiting('Waiting for '+d.name, found.job.message) }
      if (Date.now()-started > (undoing ? UNDOING : WAIT)) throw Error('The switch has not answered yet. Try again shortly.');
      await new Promise(done => setTimeout(done, undoing ? 5000 : Date.now()-started < 10000 ? 500 : 1500));
      if (mine !== run || !$('switch-setup').open) return null;
      found = await api(base());
    }
    return mine === run ? found : null;
  }
  // With a port name it opens on that port, as the switch page does for a clicked port.
  async function open(picked, first = 'ports', onePort = '') {
    d = picked; topic = first; wanted = onePort; view = null; wired = null; shown = find = ''; chosen.clear();
    $('switch-setup-title').textContent = 'Configure '+d.name;
    $('switch-setup-context').textContent = [platforms[d.platform], d.latest.model, d.site].filter(Boolean).join(' · ');
    $('switch-setup-body').innerHTML = '';
    if (!$('switch-setup').open) $('switch-setup').showModal();
    load();
  }
  async function load(again = false) {
    const mine = ++run;
    $('switch-setup-body').innerHTML = '';
    waiting('Reading '+d.name+'…', 'Getting its configuration. A large switch takes up to a minute.');
    try {
      let found = await api(base());
      if (mine !== run) return;
      if (found.blocked && !pending(found.job)) return blocked(found);
      const fresh = found.state && Date.now()/1000-found.read < FRESH;
      if (!pending(found.job) && (again || !fresh)) found = await api(base()+'/read', {});
      found = await follow(found, mine);
      if (!found) return;
      show(found);
    } catch (err) { if (mine === run) stopped('Could not read the switch', err.message, 'Try again', () => load(true)) }
  }
  function show(found) {
    view = found;
    const failed = view.job?.state === 'failed';
    if (view.offer) return trust();
    if (!view.state) return stopped('Could not read the switch', view.job?.message || 'The switch did not answer.', 'Try again', () => load(true));
    if (topic === 'ports' && !portList().length) topic = 'vlans';
    frame();
    const first = topic === 'ports' && wanted && portList().some(p => p.port === wanted) ? wanted : '';
    wanted = '';
    if (first && !failed) { const mine = ++run; wires(mine, device()).then(ok => ok && mine === run && port(first)) }
    else list(failed ? {text:view.job.message} : null);
  }
  function blocked(found) {
    stopped('This switch cannot be configured now', found.blocked, found.can_enable ? 'Turn on port changes' : '', async e => {
      e.target.disabled = true;
      try { await api('settings/device-writes', {enabled:true, name:'ports'}); load() }
      catch (err) { stopped('Port changes are still off', err.message) }
    });
  }
  function trust() {
    const o = view.offer;
    $('switch-setup-body').innerHTML = `<h3>${o.changed ? 'The identity of this switch has changed' : 'Confirm this is your switch'}</h3>
      ${o.changed ? '<div class="pc-note warn">Its SSH key is not the one you trusted before. That is normal after a hardware swap or a reset. Otherwise, find out why before you continue.</div>' : ''}
      <p class="pc-hint">Stratum configures this switch over SSH and has to be sure that it talks to the right one. This is a one-time step. Compare the fingerprint with the switch if you can.</p>
      <p class="ss-print"><small>${esc(o.algorithm)}</small><code>${esc(o.fingerprint)}</code></p>
      <div id="ss-error" class="alert" role="alert" hidden></div>
      <div class="actions"><button type="button" id="ss-close">Close</button><button type="button" class="primary" id="ss-act">Trust and continue</button></div>`;
    $('ss-close').onclick = leave;
    $('ss-act').onclick = async e => {
      const mine = ++run;
      e.target.disabled = true;
      try {
        const sent = await api(base()+'/trust', {fingerprint:o.fingerprint});
        if (mine !== run) return;
        waiting('Reading '+d.name+'…', 'Getting its configuration. A large switch takes up to a minute.');
        const found = await follow(sent, mine);
        if (found) show(found);
      } catch (err) { if (mine === run) stopped('Could not read the switch', err.message, 'Try again', () => load(true)) }
    };
  }

  // ---------------------------------------------------------------- the ports
  // Every port with its state and what is plugged in, from the last poll. One click opens
  // a port: what it is doing, who is on it, and all of its settings.
  const STATES = {
    live:['up','Up'], slow:['up','Up','At 10 or 100 Mb/s only'], down:['down','Down','Nothing connected'],
    disabled:['admin','Admin down','Turned off in its settings'], fault:['blocked','Blocked','Shut by the switch after an error'],
    blocked:['blocked','Blocked','By spanning tree, to stop a loop'], warn:['down','Down'], unknown:['down','Unknown','The switch did not say'],
  };
  const GROUPS = [['','All'], ['up','Up'], ['down','Down'], ['admin','Admin down'], ['blocked','Blocked']];
  function portState(p) {
    const tone = switchFace.state(p), [group, label, why = ''] = STATES[tone] || STATES.unknown;
    return {tone, group, label, why:p.security_locked ? 'Port security lock: an unknown device was plugged in' : tone === 'warn' ? linkName(p.state) : why};
  }
  const badge = (p, model) => { const s = portState(p); return `<span class="port-status ss-state ${s.group}">${switchFace.glyph(s.tone, switchFace.optical(model, p.port))}${s.label}</span>` };
  // What is on the other end: a neighbor that names itself, else the devices seen here.
  function attached(p) {
    const peers = wired.peers.get(p.port) || [], rows = wired.rows.get(p.port) || [];
    const out = peers.map(n => ({name:n.remote_name || n.remote_address || 'Unnamed neighbor', detail:[n.platform, n.remote_port && 'its port '+n.remote_port, n.remote_name && n.remote_address].filter(Boolean).join(' · '), kind:'topology'}));
    // Behind a neighbor, the addresses belong to what hangs off it.
    if (!out.length || rows.length <= 2) for (const e of rows) out.push({name:e.name || e.ip || e.mac, detail:[e.name && e.ip, e.name || e.ip ? e.mac : '', e.vlan && 'VLAN '+e.vlan].filter(Boolean).join(' · '), kind:'desktop'});
    return {list:out, more:peers.length && rows.length > 2 ? rows.length : 0, known:wired.current || peers.length > 0};
  }
  function attachedCell(p) {
    const a = attached(p);
    if (!a.list.length) return a.more ? `${a.more} devices behind it` : '<span class="ss-none">—</span>';
    return `${esc(a.list[0].name)}${small([a.list[0].detail.split(' · ')[0], a.list.length > 1 && `and ${a.list.length-1} more`].filter(Boolean).join(' · '))}`;
  }
  // What is plugged in where, read once for each poll of the switch.
  async function wires(mine, dev) {
    if (wired && wired.stamp === dev.latest.stamp) return true;
    const found = await monitor.forDevice(dev);
    if (mine !== run || topic !== 'ports') return false;
    wired = Object.assign(found, {stamp:dev.latest.stamp});
    return true;
  }
  // Like the switch ports page of a Meraki dashboard: the front of the switch, then every
  // port in a table. Click a port to open it, or tick several and edit them together.
  async function ports(said) {
    const mine = ++run, dev = device();
    if (!await wires(mine, dev)) return;
    const all = portList(), every = dev.latest.ports || [], model = dev.latest.model, count = g => all.filter(p => !g || portState(p).group === g).length;
    const q = find.trim().toLowerCase(), can = portConfig.capable(dev);
    for (const name of chosen) if (!all.some(p => p.port === name)) chosen.delete(name);
    const rows = all.filter(p => (!shown || portState(p).group === shown)
      && (!q || [p.port, p.description, p.vlan, portState(p).label].join(' ').toLowerCase().includes(q) || monitor.matches(wired.search.get(p.port), q)));
    const stale = !['online','partial'].includes(status(dev));
    const face = switchFace.render(dev).replace('id="ports"', 'id="ss-ports"').replace('id="face-window"', 'id="ss-face-window"');
    const type = p => ({Trunk:'Trunk', Routed:'Routed', Unknown:'—'})[portMode(p)] || 'Access';
    const tick = p => can ? `<input type="checkbox" class="ss-pick" data-pick="${esc(p.port)}" aria-label="Select ${esc(p.port)}"${chosen.has(p.port) ? ' checked' : ''}>` : '';
    pane().innerHTML = `${note(said)}<div class="ss-head"><h3>Ports</h3><span class="ss-asof">As the switch reported ${lastPoll(dev)}</span></div>
      ${stale ? '<div class="pc-note warn">Stratum cannot reach this switch now. This is what it last reported.</div>' : ''}
      ${face.includes('chassis') ? `<div class="ss-face">${face}</div>` : ''}
      <div class="ss-filter"><div class="segmented" role="group" aria-label="Show ports by state">${GROUPS.map(([g, label]) => `<button type="button" data-group="${g}" aria-pressed="${g === shown}">${label}<small>${count(g)}</small></button>`).join('')}</div>
        <input type="search" id="ss-find" value="${esc(find)}" placeholder="Port, device or address" aria-label="Find a port or what is connected"></div>
      ${can ? `<div class="ss-bar" id="ss-bar"></div>` : ''}
      ${rows.length ? table(['', 'Port','Status','Type','VLAN','Connected to',''], rows.map(p => { const s = portState(p); return [
        tick(p), `<button type="button" class="ss-open" data-port="${esc(p.port)}">${esc(brief(p.port))}</button>${small(p.description)}`,
        `${badge(p, model)}${small(s.group === 'up' ? [p.speed, s.why].filter(Boolean).join(' · ') : s.why)}`,
        type(p), esc(portMode(p).replace(/^VLAN /, '').replace(/^(Trunk|Routed|Unknown)$/, '—')), attachedCell(p), icon('right')] })) : '<p class="ss-empty">No port fits.</p>'}`;
    const boxes = () => [...pane().querySelectorAll('.ss-pick')];
    // The selection: on the switch face, in the table and in the bar above it.
    function mark() {
      for (const b of pane().querySelectorAll('#ss-ports button[data-port]')) b.setAttribute('aria-pressed', String(chosen.has(every[b.dataset.port]?.port)));
      for (const b of boxes()) b.checked = chosen.has(b.dataset.pick);
      if (!$('ss-bar')) return;
      const n = chosen.size;
      $('ss-bar').innerHTML = n ? `<b>${n === 1 ? '1 port selected' : n+' ports selected'}</b><button type="button" class="primary" id="ss-edit">${n === 1 ? 'Edit' : 'Edit '+n+' ports'}</button><button type="button" id="ss-clear">Clear</button>`
        : `<span>Click a port to open it. Tick ports to change several at once.</span><button type="button" id="ss-all">Select all ${rows.length}</button>`;
      if (!n && $('ss-all')) $('ss-all').onclick = () => { for (const p of rows) chosen.add(p.port); mark() };
      if (n) { $('ss-edit').onclick = () => n === 1 ? port([...chosen][0]) : several(); $('ss-clear').onclick = () => { chosen.clear(); mark() } }
    }
    for (const b of pane().querySelectorAll('[data-group]')) b.onclick = () => { shown = b.dataset.group; ports() };
    $('ss-find').oninput = e => { const at = e.target.selectionStart; find = e.target.value; ports().then(() => { $('ss-find')?.focus(); $('ss-find')?.setSelectionRange(at, at) }) };
    let last = null;
    for (const tr of pane().querySelectorAll('tbody tr')) tr.onclick = e => {
      const box = e.target.closest('.ss-pick');
      if (!box) return port(tr.querySelector('[data-port]').dataset.port);
      // Shift-click takes the range, like "interface range".
      const list = boxes(), at = list.indexOf(box), from = list.findIndex(b => b.dataset.pick === last);
      for (const b of e.shiftKey && from >= 0 ? list.slice(Math.min(at, from), Math.max(at, from)+1) : [box]) box.checked ? chosen.add(b.dataset.pick) : chosen.delete(b.dataset.pick);
      last = box.dataset.pick;
      mark();
    };
    // On the face a click opens the port, and Ctrl or Shift adds it to the selection.
    if ($('ss-ports')) $('ss-ports').onclick = e => {
      const name = every[e.target.closest('button[data-port]')?.dataset.port]?.port;
      if (!name || !all.some(p => p.port === name)) return;
      if (can && (e.ctrlKey || e.metaKey || e.shiftKey)) { chosen.has(name) ? chosen.delete(name) : chosen.add(name); return mark() }
      port(name);
    };
    mark();
  }
  // Several ports of this switch, with the same form and the same steps.
  function several() {
    const names = portList().map(p => p.port).filter(name => chosen.has(name));
    run++;
    pane().innerHTML = `<div class="ss-head"><button type="button" class="pc-link" id="ss-back">${icon('left')}Ports</button></div>
      <div class="ss-port"><h3>${names.length} ports</h3><span>${esc(few(names.map(brief), 8))}</span></div>
      <div class="pc-host" id="ss-host"></div>`;
    const back = () => { portConfig.release(); chosen.clear(); ports() };
    $('ss-back').onclick = back;
    portConfig.many(device(), names, {el:$('ss-host'), close:back});
  }
  function port(name, said) {
    const mine = ++run, dev = device(), all = portList(), at = all.findIndex(p => p.port === name), p = all[at];
    if (!p) return ports();
    const s = portState(p), a = attached(p), can = portConfig.capable(dev);
    const secured = (platformRegistry[dev.platform]?.capabilities || []).includes('port_security') && !/^(po|port-channel|ae|lag|trk)/i.test(p.port);
    // Shut and turned on again, which also lifts a block the switch put on the port.
    const again = !can || s.group === 'admin' || /^(po|port-channel)/i.test(p.port) ? '' : s.group === 'blocked' ? 'Turn the port back on' : 'Restart port';
    const facts = [s.group === 'up' && p.speed, s.why, p.description].filter(Boolean);
    pane().innerHTML = `${note(said)}<div class="ss-head"><button type="button" class="pc-link" id="ss-back">${icon('left')}Ports</button>
        <span class="ss-step"><button type="button" class="icon" id="ss-prev" aria-label="Previous port"${at ? '' : ' disabled'}>${icon('left')}</button><button type="button" class="icon" id="ss-following" aria-label="Next port"${at < all.length-1 ? '' : ' disabled'}>${icon('right')}</button></span></div>
      <div class="ss-port"><h3>${esc(p.port)}</h3>${badge(p, dev.latest.model)}<span>${esc(facts.join(' · '))}</span>${again ? `<button type="button" id="ss-bounce">${again}</button>` : ''}</div>
      <div id="ss-doing"></div>
      <section class="ss-conn"><h4>Connected to</h4>${a.list.length ? a.list.slice(0, 6).map(x => `<div>${icon(x.kind)}<b>${esc(x.name)}</b><small>${esc(x.detail)}</small></div>`).join('')
        +(a.list.length > 6 || a.more ? `<p class="pc-hint">${a.more || a.list.length} devices were seen on this port. All of them are under Clients.</p>` : '')
        : `<p class="ss-none">${s.group !== 'up' ? 'Nothing: the port has no link.' : a.known ? 'The port is up, but no device has been seen on it yet.' : 'This switch did not report what is on its ports.'}</p>`}</section>
      <h4 class="ss-sub">Settings</h4>
      ${can ? '<div class="pc-host" id="ss-host"></div>' : `<p class="ss-none">Stratum does not change port settings on ${esc(platforms[dev.platform] || dev.platform)} yet. Use the command line for this port.</p>`}
      ${secured ? '<h4 class="ss-sub">Port security</h4><div id="ss-secure">'+portSecurity(p, wired, dev).replace('id="secure-add"', 'data-secure-add')+'</div>' : ''}`;
    // The same panel and steps as on the switch page (workflow "port_security").
    const lockStep = (extra) => startWorkflow('port_security', {device:dev, port:p, site:dev.site, ...extra});
    for (const b of pane().querySelectorAll('#ss-secure [data-secure-add]')) b.onclick = () => lockStep({fields:{action:'add'}});
    for (const b of pane().querySelectorAll('#ss-secure [data-secure-lock]')) b.onclick = () => lockStep({fields:{action:b.dataset.secureLock}});
    for (const b of pane().querySelectorAll('#ss-secure [data-secure-remove]'))
      b.onclick = () => lockStep({entry:(wired.secure.get(p.port) || []).find(e => e.mac === b.dataset.secureRemove)});
    const leavePort = to => () => { portConfig.release(); to() };
    $('ss-back').onclick = leavePort(() => ports());
    $('ss-prev').onclick = leavePort(() => port(all[at-1].port));
    $('ss-following').onclick = leavePort(() => port(all[at+1].port));
    if (again) $('ss-bounce').onclick = () => bounce(p, again, mine);
    if (can) portConfig.open(dev, p.port, {el:$('ss-host'), close:() => { if (mine === run) ports() }});
  }

  async function bounce(p, label, mine) {
    const box = $('ss-doing'), url = 'devices/'+d.id+'/port-bounce', lifts = label !== 'Restart port';
    const fail = text => { if (mine === run) box.innerHTML = `<div class="pc-note failed" role="alert">${esc(text)}</div>` };
    $('ss-bounce').disabled = true;
    try {
      const {plan} = await api(url, {port:p.port});
      if (mine !== run) return;
      box.innerHTML = `<div class="pc-note warn"><b>${lifts ? 'Turn '+esc(p.port)+' back on?' : 'Restart '+esc(p.port)+'?'}</b>
        ${impact.tabs(`<p>Stratum shuts the port and turns it on again. ${plan.warnings.map(esc).join(' ')}${lifts ? ' If what caused the block is still there, the switch blocks the port again.' : ''}</p>`, [{device:d.id, port:p.port}], 'bounce')}
        ${plan.approval ? '<label>Reason for the approver<input id="ss-reason" maxlength="300" autocomplete="off" placeholder="Optional"></label>' : ''}
        <div class="actions"><button type="button" id="ss-no">Cancel</button><button type="button" class="primary" id="ss-yes">${plan.approval ? 'Send for approval' : label}</button></div></div>`;
      $('ss-no').onclick = () => { portConfig.release(); port(p.port) };
      $('ss-yes').onclick = async () => {
        try {
          const sent = await api(url, {port:p.port, confirm:true, reason:$('ss-reason')?.value.trim() || ''});
          if (mine !== run) return;
          if (sent.asked) { approvalsView.refresh(); portConfig.release(); return port(p.port, {ok:true, text:sent.asked.message}) }
          box.innerHTML = '<div class="pc-wait" role="status"><i class="pc-spinner" aria-hidden="true"></i><div><b>Restarting the port…</b><p>This takes about 15 seconds.</p></div></div>';
          const started = Date.now();
          let job = sent.job;
          while (pending(job)) {
            if (Date.now()-started > (job.code === 'undoing' ? UNDOING : WAIT)) throw Error('The switch has not answered yet. Look at the port again shortly.');
            await new Promise(done => setTimeout(done, 1500));
            if (mine !== run || !$('switch-setup').open) return;
            job = (await api('devices/'+d.id+'/port-config?port='+encodeURIComponent(p.port))).job;
          }
          await sync().catch(() => {});
          if (mine !== run) return;
          portConfig.release();
          port(p.port, {ok:job.state === 'done', text:job.message});
        } catch (err) { fail(err.message) }
      };
    } catch (err) { fail(err.message); if ($('ss-bounce')) $('ss-bounce').disabled = false }
  }

  // ---------------------------------------------------------------- the lists
  const keyOf = (t, x) => t === 'routes' ? [x.vrf, x.prefix, x.next_hop].join('|') : String(['vlans','lags'].includes(t) ? x.id : x.name);
  const few = (names, n = 4) => names.length > n ? names.slice(0, n).join(', ')+` and ${names.length-n} more` : names.join(', ');
  // GigabitEthernet1/0/1 as Gi1/0/1.
  const brief = name => name.replace(/^(TwentyFiveGigE|TwoGigabitEthernet|FiveGigabitEthernet|HundredGigE|FortyGigabitEthernet|TenGigabitEthernet|GigabitEthernet|FastEthernet|Ethernet)(?=\d)/, w => ({TwentyFiveGigE:'Twe', HundredGigE:'Hu'}[w] || w.slice(0,2)));
  const small = text => text ? `<small>${esc(text)}</small>` : '';
  const place = prefix => prefix === '0.0.0.0/0' ? 'Everywhere else (default)' : prefix;
  const usedOn = name => state().interfaces.filter(x => [x.acl_in, x.acl_out].includes(name)).map(x => x.name);
  const vlanName = id => { const v = state().vlans.find(x => x.id === id); return v?.name ? `${id} ${v.name}` : String(id) };
  const ROWS = {
    vlans:() => [['VLAN','Name'], x => [`<strong>${x.id}</strong>`, esc(x.name) || '<span class="ss-none">No name</span>'],
      x => x.id === 1 ? 'Built in' : ''],
    interfaces:() => [['Interface','Address','State'], x => [
      `<strong>${esc(x.name)}</strong>${small(x.description)}`,
      `${esc([x.address, ...x.secondary].filter(Boolean).join(', ')) || '<span class="ss-none">None</span>'}${small([x.vrf && 'VRF '+x.vrf, x.relays.length && 'DHCP from '+x.relays.join(', '), x.acl_in && 'In: '+x.acl_in, x.acl_out && 'Out: '+x.acl_out].filter(Boolean).join(' · '))}`,
      x.name === view.managed ? 'On, used by Stratum' : x.enabled ? 'On' : 'Shut down'], x => x.kind === 'management' ? 'Management port' : view.kinds.includes(x.kind) ? '' : 'Changed in the console'],
    routes:() => [['To','Next hop'], x => [`<strong>${esc(place(x.prefix))}</strong>${small([x.vrf && 'VRF '+x.vrf, x.name].filter(Boolean).join(' · '))}`,
      `${esc(x.next_hop)}${small(x.distance ? 'Distance '+x.distance : '')}`], x => x.locked ? 'Has settings for the console' : ''],
    lags:() => [['Port-channel','Ports','VLANs'], x => [`<strong>${x.id}</strong>${small(x.description)}`,
      `<span title="${esc(x.members.join(', '))}">${esc(few(x.members.map(brief))) || 'None'}</span>${small({active:'LACP', passive:'LACP (passive)', on:'Without LACP', mixed:'Different LACP modes'}[x.lacp])}`,
      x.mode === 'access' ? 'VLAN '+esc(vlanName(x.access_vlan)) : x.mode === 'trunk' ? `Trunk${small(x.allowed_vlans === 'all' ? 'All VLANs' : 'VLANs '+(x.allowed_vlans.length > 40 ? x.allowed_vlans.slice(0, 40)+'…' : x.allowed_vlans))}` : 'Routed'],
      x => ['access','trunk'].includes(x.mode) ? '' : 'See IP interfaces'],
    acls:() => [['Access list','Rules','Used on'], x => [`<strong>${esc(x.name)}</strong>`, x.count, esc(few(usedOn(x.name))) || '<span class="ss-none">Nothing here</span>'],
      () => ''],
  };
  function list(said) {
    if (topic === 'ports') return ports(said);
    if (!has(topic)) return absent();
    if (topic === 'vrfs') {
      pane().innerHTML = '<div class="ss-head"><h3>VRFs</h3></div><div class="pc-host ss-whole" id="ss-host"></div>';
      return portConfig.vrfs(d, {el:$('ss-host'), close:() => go('ports')});
    }
    if (topic === 'stp') return stpForm(said);
    const [heads, cells, fixed] = ROWS[topic](), items = state()[topic];
    // An access list Stratum cannot rewrite can still be removed.
    const canEdit = x => !(topic === 'acls' && !x.rules) && !(topic === 'vlans' && (d.platform === 'junos' || !takes('vlans', 'name')));
    const act = x => fixed(x) ? `<span class="ss-none">${fixed(x)}</span>` : `<span class="ss-acts">${canEdit(x) ? `<button type="button" data-edit="${esc(keyOf(topic, x))}">Change</button>` : ''}${topic === 'interfaces' && x.name === view.managed ? '' : `<button type="button" data-remove="${esc(keyOf(topic, x))}">Remove</button>`}</span>`;
    pane().innerHTML = `${note(said)}<div class="ss-head"><h3>${TOPICS[topic][0]}</h3><button type="button" id="ss-again" title="Read the switch again">${icon('sync')}Read again</button><button type="button" class="primary" id="ss-add">Add ${TOPICS[topic][1]}</button></div>
      ${topic === 'routes' && state().routing !== null ? `<p class="ss-switch">Routing between VLANs is <b>${state().routing ? 'on' : 'off'}</b>.<button type="button" id="ss-routing">Turn ${state().routing ? 'off' : 'on'}</button></p>` : ''}
      ${items.length ? table([...heads, ''], items.map(x => [...cells(x), act(x)])) : `<p class="ss-empty">${EMPTY[topic]}</p>`}`;
    $('ss-again').onclick = () => load(true);
    $('ss-add').onclick = () => FORMS[topic](null);
    if ($('ss-routing')) $('ss-routing').onclick = () => review({topic:'routing', values:{enabled:!state().routing}}, () => list());
    const find = key => items.find(x => keyOf(topic, x) === key);
    for (const b of pane().querySelectorAll('[data-edit]')) b.onclick = () => FORMS[topic](find(b.dataset.edit));
    for (const b of pane().querySelectorAll('[data-remove]')) b.onclick = () => review({topic, key:b.dataset.remove, remove:true}, () => list());
  }

  // ---------------------------------------------------------------- the forms
  const input = (name, label, value, hint = '', extra = '') => `<label>${label}<input name="${name}" autocomplete="off" spellcheck="false" value="${esc(value)}" placeholder="${esc(hint)}" ${extra}></label>`;
  // A field this switch's software has no setting for: in its place, greyed out.
  const none = label => `<label>${label}<input disabled placeholder="—"><small class="pc-why">Not available on ${esc(os())}</small></label>`;
  const options = (rows, value) => rows.map(([k, text]) => `<option value="${esc(k)}"${String(k) === String(value) ? ' selected' : ''}>${esc(text)}</option>`).join('');
  const select = (name, label, rows, value) => `<label>${label}<select name="${name}">${options(rows, value)}</select></label>`;
  const number = v => v.trim() === '' ? null : /^\d+$/.test(v.trim()) ? +v : v.trim();
  const words = v => v.split(/[\s,;]+/).filter(Boolean);
  // One form: draw it, collect its values, and hand them to the review. Going back shows
  // what was typed.
  function form(t, title, html, collect, item, wire = () => {}) {
    pane().innerHTML = `<form id="ss-form" novalidate>${portConfig.steps(1)}<h3>${esc(title)}</h3>${html}
      <div id="ss-error" class="alert" role="alert" hidden></div>
      <div class="actions"><button type="button" id="ss-back">Back</button><button class="primary" id="ss-next">Review</button></div></form>`;
    const f = $('ss-form'), el = f.elements;
    wire(f, el);
    $('ss-back').onclick = () => { run++; list() };
    f.onsubmit = async e => {
      e.preventDefault();
      const kept = [...pane().childNodes], change = {topic:t, key:item ? keyOf(t, item) : '', values:collect(el, f)};
      await review(change, () => pane().replaceChildren(...kept));
    };
    f.querySelector('input:not([type=checkbox]),select')?.focus();
  }
  function say(text) {
    const box = $('ss-error');
    if (!box) return list({text});
    box.textContent = text; box.hidden = false;
    box.scrollIntoView({block:'nearest'});
  }
  const FORMS = {
    vlans(x) {
      form('vlans', x ? 'VLAN '+x.id : 'Add a VLAN', `<div class="pc-grid">
        ${x ? '' : input('id', 'VLAN number', '', '20', 'inputmode="numeric"')}
        ${takes('vlans', 'name') ? input('name', 'Name', x?.name, 'GUESTS', 'maxlength="32"') : none('Name')}</div>
        ${x ? '' : '<p class="pc-hint">A new VLAN interrupts nothing. Put ports in it with Ports, and give it a gateway address under IP interfaces.</p>'}`,
        el => ({id:x ? x.id : number(el.id.value), name:el.name?.value || ''}), x);
    },
    interfaces(x) {
      const s = state(), have = new Set(s.interfaces.map(i => i.name.toLowerCase().replace(' ', '')));
      const vlans = s.vlans.filter(v => !have.has('vlan'+v.id) && !s.interfaces.some(i => i.other.includes('VLAN '+v.name))).map(v => [v.id, 'VLAN '+vlanName(v.id)]);
      const ports = s.ports.filter(p => p.channel === null && p.mode !== 'routed').map(p => [p.name, p.name]);
      const lists = value => [['', 'None'], ...s.acls.map(a => [a.name, a.name]), ...(value && !s.acls.some(a => a.name === value) ? [[value, value]] : [])];
      const vrfs = [['', 'Default'], ...s.vrfs.map(v => [v, v])], fixed = x && x.name === view.managed;
      const more = x && (x.vrf || x.relays.length || x.acl_in || x.acl_out);
      form('interfaces', x ? x.name : 'Add an IP interface', `
        ${fixed ? '<div class="pc-note">Stratum reaches this switch at this address, so its address, VRF and state stay as they are.</div>' : ''}
        ${x ? '' : `<div class="pc-grid">${select('kind', 'For', [['vlan','A VLAN'], ['port','One port, as a routed link'], ['loopback','A loopback']].filter(k => view.kinds.includes(k[0])), 'vlan')}
          <span data-kind="vlan">${select('vlan', 'VLAN', vlans, vlans.find(v => v[0] !== 1)?.[0])}</span>
          <span data-kind="port" hidden>${select('port', 'Port', ports, '')}</span>
          <span data-kind="loopback" hidden>${input('loopback', 'Number', '0', '0', 'inputmode="numeric"')}</span></div>`}
        <div class="pc-grid">${input('address', 'IP address and mask', x?.address, '10.0.20.1/24', fixed ? 'readonly' : '')}
        ${takes('interfaces', 'description') ? input('description', 'Description', x?.description, 'Optional', 'maxlength="64"') : none('Description')}</div>
        ${x?.secondary.length ? `<p class="pc-hint">Also has ${esc(x.secondary.join(', '))}, which stays.</p>` : ''}
        <details class="pc-more" open><summary>More settings</summary><div class="pc-grid">
        ${takes('interfaces', 'relays') ? `<label>DHCP servers (relay)<input name="relays" autocomplete="off" spellcheck="false" value="${esc(x?.relays.join(', '))}" placeholder="Optional, 10.0.10.5"></label>` : none('DHCP servers (relay)')}
        ${!takes('interfaces', 'vrf') ? none('VRF') : fixed ? '' : select('vrf', 'VRF', vrfs, x?.vrf || '')}
        ${view.topics.includes('acls') ? select('acl_in', 'Access list, traffic in', lists(x?.acl_in), x?.acl_in || '')+select('acl_out', 'Access list, traffic out', lists(x?.acl_out), x?.acl_out || '') : none('Access list, traffic in')+none('Access list, traffic out')}
        ${x && !fixed && takes('interfaces', 'enabled') ? select('enabled', 'State', [['1','On'], ['','Shut down']], x.enabled ? '1' : '') : ''}</div>
        ${takes('interfaces', 'relays') ? '<p class="pc-hint">Set DHCP servers when they are in another network than the devices on this interface.</p>' : ''}</details>
        ${x?.other.length ? `<p class="pc-hint">Other settings of this interface stay as they are: ${esc(few(x.other, 6))}.</p>` : ''}`,
        el => {
          const kind = x ? x.kind : el.kind.value;
          return {kind, number:x || kind === 'port' ? null : number(el[kind].value), port:kind === 'port' ? x?.name || el.port.value : '',
            address:el.address.value, description:el.description?.value || '', relays:words(el.relays?.value || ''),
            vrf:el.vrf ? el.vrf.value : x?.vrf || '', acl_in:el.acl_in?.value || '', acl_out:el.acl_out?.value || '', enabled:el.enabled ? !!el.enabled.value : x ? x.enabled : true};
        }, x, (f, el) => {
          if (el.kind) el.kind.onchange = () => { for (const box of f.querySelectorAll('[data-kind]')) box.hidden = box.dataset.kind !== el.kind.value };
        });
    },
    routes(x) {
      const s = state();
      form('routes', x ? 'Route to '+place(x.prefix) : 'Add a static route', `<div class="pc-grid">
        ${input('prefix', 'Traffic to', x ? x.prefix : s.routes.some(r => r.prefix === '0.0.0.0/0' && !r.vrf) ? '' : '0.0.0.0/0', '10.20.0.0/16')}
        ${input('next_hop', 'Goes to (next hop)', x?.next_hop, '10.0.10.254')}</div>
        <p class="pc-hint">0.0.0.0/0 is the default route: all traffic without a better match.</p>
        <details class="pc-more" open><summary>More settings</summary><div class="pc-grid">
        ${takes('routes', 'distance') ? input('distance', 'Distance', x?.distance, 'Default', 'inputmode="numeric"') : none('Distance')}
        ${takes('routes', 'name') ? input('name', 'Name', x?.name, 'Optional', 'maxlength="50"') : none('Name')}
        ${takes('routes', 'vrf') ? select('vrf', 'VRF', [['', 'Default'], ...s.vrfs.map(v => [v, v])], x?.vrf || '') : none('VRF')}</div>
        <p class="pc-hint">A route with a higher distance is a backup: it is used when the others are gone.</p></details>`,
        el => ({prefix:el.prefix.value, next_hop:el.next_hop.value, distance:number(el.distance?.value || ''), name:el.name?.value || '', vrf:el.vrf?.value || ''}), x);
    },
    lags(x) {
      const s = state(), free = s.ports.filter(p => x?.members.includes(p.name) || p.channel === null && p.mode !== 'routed');
      const first = d.platform === 'junos' ? 0 : 1; // Junos counts ae0, ae1, …
      const next = [...Array(99).keys()].map(n => n+first).find(n => !s.lags.some(l => l.id === n));
      form('lags', x ? 'Port-channel '+x.id : 'Add a port-channel', `
        ${x ? '' : `<div class="pc-grid">${input('id', 'Number', next, '1', 'inputmode="numeric"')}
        ${select('lacp', 'Agree with the other end', [['active','With LACP (recommended)'], ['on','No, always on']], 'active')}</div>`}
        <fieldset class="pc-group"><legend>Ports</legend><div class="ss-ports">${free.map(p => `<label class="pc-check" title="${esc(p.name)}"><input type="checkbox" name="members" value="${esc(p.name)}"${x?.members.includes(p.name) ? ' checked' : ''}><span>${esc(brief(p.name))}</span></label>`).join('') || '<p>No free ports.</p>'}</div></fieldset>
        ${x ? '' : `<div class="pc-grid">${select('mode', 'Carries', [['trunk','Several VLANs (trunk)'], ['access','One VLAN']], 'trunk')}
        <span data-mode="access" hidden>${select('access_vlan', 'VLAN', s.vlans.map(v => [v.id, 'VLAN '+vlanName(v.id)]), 1)}</span>
        <span data-mode="trunk">${['os10','sonic','aoss'].includes(d.platform) ? input('allowed_vlans', 'Allowed VLANs', '', '10,20,30-40') : input('allowed_vlans', 'Allowed VLANs', 'all', '10,20,30-40, or all')}</span>
        <span data-mode="trunk">${input('native_vlan', 'Native VLAN (untagged)', '1', '1', 'inputmode="numeric"')}</span></div>`}
        ${input('description', 'Description', x?.description, 'Optional', 'maxlength="64"')}
        ${x ? '<p class="pc-hint">To change its VLANs, open this port-channel under Ports.</p>' : ''}`,
        (el, f) => ({id:x ? x.id : number(el.id.value), description:el.description.value, members:[...f.querySelectorAll('[name=members]:checked')].map(b => b.value),
          ...(x ? {} : {lacp:el.lacp.value, mode:el.mode.value, access_vlan:+el.access_vlan.value || 1, native_vlan:number(el.native_vlan.value) ?? 1, allowed_vlans:el.allowed_vlans.value})}),
        x, (f, el) => {
          if (el.mode) el.mode.onchange = () => { for (const box of f.querySelectorAll('[data-mode]')) box.hidden = box.dataset.mode !== el.mode.value };
        });
    },
    acls(x) {
      const blank = {action:'deny', protocol:'ip', source:'any', destination:'any', port:'', established:false, log:false};
      const start = x ? x.rules : [blank, {...blank, action:'permit'}];
      const host = v => v.replace(/\/32$/, '');
      const row = r => `<tr><td><select name="action" aria-label="Action">${options([['permit','Allow'], ['deny','Block']], r.action)}</select></td>
        <td><select name="protocol" aria-label="Traffic">${options([['ip','All'], ['tcp','TCP'], ['tcp+','TCP replies'], ['udp','UDP'], ['icmp','Ping']].filter(o => o[0] !== 'tcp+' || takes('acls', 'established')), r.established ? 'tcp+' : r.protocol)}</select></td>
        <td><input name="source" aria-label="From" autocomplete="off" spellcheck="false" value="${esc(host(r.source))}"></td>
        <td><input name="destination" aria-label="To" autocomplete="off" spellcheck="false" value="${esc(host(r.destination))}"></td>
        <td><input name="port" aria-label="Port" autocomplete="off" spellcheck="false" value="${esc(r.port)}" placeholder="Any" maxlength="11"></td>
        <td class="ss-acts" data-log="${r.log ? 1 : ''}"><button type="button" class="icon" data-do="up" aria-label="Move rule up">${icon('up')}</button><button type="button" class="icon" data-do="drop" aria-label="Remove rule">${icon('close')}</button></td></tr>`;
      form('acls', x ? 'Access list '+x.name : 'Add an access list', `
        ${x ? '' : input('name', 'Name', '', 'GUESTS-IN', 'maxlength="63"')}
        <div class="scroll"><table class="ss-rules"><thead><tr><th>Action</th><th>Traffic</th><th>From</th><th>To</th><th>Port</th><th></th></tr></thead><tbody>${start.map(row).join('')}</tbody></table></div>
        <button type="button" id="ss-rule">Add a rule</button>
        <p class="pc-hint">The first rule that fits decides, from the top. What no rule fits is blocked. From and To take any, an address such as 10.0.10.5, or a network such as 10.0.20.0/24.</p>`,
        (el, f) => ({name:x ? x.name : el.name.value, rules:[...f.querySelectorAll('tbody tr')].map(tr => {
          const v = n => tr.querySelector(`[name=${n}]`).value.trim();
          return {action:v('action'), protocol:v('protocol').replace('+', ''), established:v('protocol') === 'tcp+', source:v('source') || 'any', destination:v('destination') || 'any', port:v('port'), log:!!tr.lastElementChild.dataset.log};
        })}), x, f => {
          const rows = f.querySelector('tbody'), ports = () => { for (const tr of rows.children) tr.querySelector('[name=port]').disabled = !/^(tcp|udp)/.test(tr.querySelector('[name=protocol]').value) };
          rows.onchange = ports;
          rows.onclick = e => {
            const b = e.target.closest('[data-do]'), tr = b?.closest('tr');
            if (!b) return;
            if (b.dataset.do === 'up') tr.previousElementSibling?.before(tr); else tr.remove();
          };
          // Above the last rule, which usually is about everything else.
          $('ss-rule').onclick = () => {
            const last = rows.lastElementChild;
            if (last) last.insertAdjacentHTML('beforebegin', row(blank)); else rows.innerHTML = row(blank);
            ports();
          };
          ports();
        });
    },
  };
  const PRIORITY = [[4096,'Root (4096)'], [8192,'Backup root (8192)'], [32768,'Normal (32768)']];
  function stpForm(said) {
    const s = state().stp, whole = mode => ['mst','mstp','rstp'].includes(mode); // drivers.STP_WHOLE
    const priorities = value => PRIORITY.some(p => p[0] === value) ? PRIORITY : [[value, String(value)], ...PRIORITY];
    if (!view.stp_modes.includes(s.mode)) return pane().innerHTML = `${note(said)}<h3>Spanning tree</h3><p class="ss-empty">This switch uses mode ${esc(s.mode)}, which Stratum leaves alone.</p>`;
    const row = r => `<div class="ss-stp">${input('vlans', 'VLANs', r.vlans, '10,20,30-40')}${select('each', 'This switch is', priorities(r.priority), r.priority)}<button type="button" class="icon" data-drop aria-label="Remove">${icon('close')}</button></div>`;
    form('stp', 'Spanning tree', `<p class="pc-hint">Spanning tree stops loops between switches. The switch in the middle of the network should be the root, and all switches should use the same mode.</p>
      <div class="pc-grid">${select('mode', 'Mode', view.stp_modes.map(m => [m, ({'rapid-pvst':'Rapid PVST+ (per VLAN)', pvst:'PVST+ (per VLAN, slower)', mst:'MST (all VLANs together)', mstp:'MST (all VLANs together)', rstp:'RSTP (all VLANs together)'})[m]]), s.mode)}
      <span data-whole>${select('priority', 'This switch is', priorities(s.priority), s.priority)}</span></div>
      <div data-each><div id="ss-each">${s.vlans.map(row).join('')}</div><button type="button" id="ss-rule">Choose the role for VLANs</button>
      <p class="pc-hint">VLANs you do not list keep the normal role.</p></div>`,
      (el, f) => whole(el.mode.value) ? {mode:el.mode.value, priority:+el.priority.value, vlans:s.vlans}
        : {mode:el.mode.value, priority:s.priority, vlans:[...f.querySelectorAll('.ss-stp')].map(x => ({vlans:x.querySelector('input').value.replace(/\s/g, ''), priority:+x.querySelector('select').value}))},
      null, (f, el) => {
        const sort = () => { f.querySelector('[data-whole]').hidden = !whole(el.mode.value); f.querySelector('[data-each]').hidden = whole(el.mode.value) };
        el.mode.onchange = sort; sort();
        $('ss-back').hidden = true;
        $('ss-rule').onclick = () => $('ss-each').insertAdjacentHTML('beforeend', row({vlans:state().vlans.map(v => v.id).join(','), priority:4096}));
        $('ss-each').onclick = e => e.target.closest('[data-drop]')?.closest('.ss-stp').remove();
        if (said) f.insertAdjacentHTML('beforebegin', note(said));
      });
  }

  // ---------------------------------------------------------------- the review
  async function review(change, back, without = false) {
    const mine = ++run, button = $('ss-next');
    if (button) button.disabled = true;
    if ($('ss-error')) $('ss-error').hidden = true;
    let plan;
    try { ({plan} = await api(base(), change)) }
    catch (err) { return mine === run ? say(err.message) : undefined }
    finally { if (button) button.disabled = false }
    if (mine !== run) return;
    const add = !plan.changes.some(c => c.before), gone = change.remove;
    const label = gone ? 'Remove' : 'Apply';
    pane().innerHTML = `<form id="ss-form" novalidate>${portConfig.steps(2)}<h3 class="ci-keep">${esc(plan.title)}</h3>${impact.tabs(`
      <table class="pc-changes"><tbody>${plan.changes.map(c => `<tr><th>${esc(c.label)}</th><td>${add ? esc(c.after) : gone ? esc(c.before) : `<s>${esc(c.before || 'None')}</s> ${esc(c.after)}`}</td></tr>`).join('')}</tbody></table>
      ${plan.warnings.map(w => `<div class="pc-note warn">${esc(w)}</div>`).join('')}
      ${without ? '<div class="pc-note warn">Without automatic undo: if this cuts Stratum off, somebody has to put the settings back at the switch.</div>' : plan.undo_note ? `<p class="pc-hint">${esc(plan.undo_note)}</p>` : ''}`, [{device:d.id}], 'change', {topic:change.topic, before:plan.before, after:plan.after})}
      ${portConfig.commands(d, plan.lines)}
      ${view.can_save ? '<label class="pc-check"><input type="checkbox" name="save" checked><span>Save to startup, so it survives a restart</span></label>' : ''}
      ${view.approval ? '<label>Reason for the approver<input name="reason" maxlength="300" autocomplete="off" placeholder="Optional"></label>' : ''}
      ${plan.needs_confirm || without ? '<label class="pc-check pc-confirm"><input type="checkbox" name="confirm"><span>I have read this and want to continue</span></label>' : ''}
      <div id="ss-error" class="alert" role="alert" hidden></div>
      <div class="actions"><button type="button" id="ss-back">Back</button><button class="primary" id="ss-next">${view.approval ? 'Send for approval' : label}</button></div></form>`;
    const f = $('ss-form'), el = f.elements;
    portConfig.wireCopy(f, plan.lines);
    $('ss-back').onclick = () => { run++; back() };
    if (el.confirm) { $('ss-next').disabled = true; el.confirm.onchange = () => $('ss-next').disabled = !el.confirm.checked }
    f.onsubmit = async e => {
      e.preventDefault();
      if ($('ss-next').disabled) return;
      const now = ++run, body = {...change, approve:plan.digest, confirm:true, save:!!el.save?.checked, without_undo:without, reason:el.reason?.value.trim() || ''};
      $('ss-next').disabled = $('ss-back').disabled = true;
      let sent;
      try { sent = await api(base(), body) }
      catch (err) {
        if (now !== run) return;
        $('ss-next').disabled = $('ss-back').disabled = false;
        return say(err.message);
      }
      if (sent.asked) { approvalsView.refresh(); view = sent; return list({ok:true, text:sent.asked.message}) }
      waiting(plan.title+'…', 'Sending it to '+d.name+', then reading it back over a new connection.');
      try {
        const found = await follow(sent, now);
        if (!found) return;
        const ok = found.job.state === 'done';
        view = found;
        if (ok) sync().catch(() => {});
        if (found.job.code === 'no_undo') return undoless(change, back, found.job.message);
        if (!found.state) return show(found);
        frame();
        list({ok, text:ok ? `${plan.title}: ${found.job.message}` : found.job.message});
      } catch (err) { if (now === run) stopped('No answer yet', err.message, 'Read again', () => load(true)) }
    };
    pane().scrollIntoView({block:'nearest'});
  }
  function undoless(change, back, text) {
    pane().innerHTML = `<div class="pc-note failed" role="alert">${esc(text)}</div>
      <div class="actions"><button type="button" id="ss-back">Back</button><button type="button" id="ss-act">Review without automatic undo</button></div>`;
    $('ss-back').onclick = () => list();
    $('ss-act').onclick = () => review(change, () => list(), true);
  }

  $('switch-setup').addEventListener('close', () => { run++; portConfig.release() });
  return {open, capable};
})();
