'use strict';

// Administration › Device testing: read one real device, see which parts Stratum could
// read, compare them with the device, and record what was tried by hand (the lab
// checklist). The server side is device_tests.py. See docs/device-testing.md.
const deviceTests = (() => {
  const {esc, panel, action} = opUI;
  const state = {test:'', note:'', timer:0};
  const badge = (tone, text) => `<span class="badge ${tone}">${text}</span>`;
  const plural = (n, one) => `${formatCount(n)} ${one}${n === 1 ? '' : 's'}`;
  const label = p => platformRegistry[p]?.label || p;
  const again = () => { const root = $('operations-view'); root.key = null; return showOperation() };
  const at = t => `<span title="${esc(date(t))}">${ago(t)} ago</span>`;
  const running = t => ['queued','running'].includes(t.state);

  // [name, what one of them is called, what to compare on the device]
  const checks = {
    connect:['Sign-in', '', ''],
    identity:['Model, serial, release and host name', '', 'Compare them with the device.'],
    release:['Release is one Stratum is tested with', '', ''],
    uptime:['Uptime', '', 'Compare it with the device.'],
    ports:['Ports', 'port', 'Compare the number, a few names, and which are up.'],
    neighbors:['Neighbors (LLDP and CDP)', 'neighbor', 'Compare with the neighbor table on the device.'],
    macs:['Learned MAC addresses', 'address', 'Uplinks are left out, so this is lower than the full table.'],
    routing:['Routing tables', 'row', 'Compare the route count and the BGP or OSPF neighbors.'],
    aps:['Access points', 'access point', 'Compare with the list on the controller.'],
    stations:['Wireless clients', 'client', 'Compare with the client count on the controller.'],
    ssids:['Configured SSIDs', 'SSID', 'Compare with the list on the controller.'],
    health:['Processor, memory and sessions', '', 'Compare with the firewall dashboard.'],
    vpn:['VPN tunnels', 'tunnel', 'Compare the number and which are up.'],
    wan:['Internet links', 'link', 'Compare with the firewall.'],
    fortiswitches:['FortiSwitches behind it', 'switch', 'Compare with the FortiGate.'],
    ups:['Battery charge, runtime and load', '', 'Compare with the display of the UPS.'],
    vms:['Virtual machines', 'machine', 'Compare with the host.'],
    vswitches:['Virtual switches', 'switch', 'Compare with the host.'],
    vmtraffic:['Traffic per virtual machine', 'network card', 'Machines that are off have none.'],
    backup:['Configuration backup', 'line', 'Compare the line count with the running configuration. Lines with secrets count too.'],
  };
  const states = {
    pass:['online','Read'], partial:['partial','Partly read'], empty:['pending','Read, nothing there'],
    unread:['partial','Not read'], fail:['error','Failed'], release:['muted','Not for this release'], hostkey:['partial','SSH key not trusted'],
  };
  const why = {
    empty:'The table is empty. Right only when the device really has none.',
    unread:'The device\'s answer was not understood. See the replies below.',
    release:'Not read from this release.',
    hostkey:'Trust its SSH key under Routing on the device page, then test again.',
  };
  const backupWhy = {offline:'The device stopped answering.', timeout:'The device took too long.', denied:'The sign-in may not read the configuration.', too_large:'The configuration is too large.',
    release:'Stratum does not read backups from this release.', token:'The API token was refused.', certificate:'The certificate could not be checked.', incomplete:'The configuration arrived incomplete.', unreadable:'The configuration could not be read.'};
  const fields = {model:'model', serial:'serial number', release:'release', hostname:'host name', charge:'charge', runtime:'runtime', load:'load'};
  const troubled = c => ['partial','unread','fail','hostkey'].includes(c.state);

  const lab = {
    clients:['Find a client', 'Search a computer you can see under Clients. Check its switch and port.'],
    traffic:['Traffic numbers', 'Copy a large file through one port and compare the traffic with the device\'s counters.'],
    backup:['Read a backup', 'Back up the device and compare it with its running configuration.'],
    syslog:['Receive its logs', 'Unplug an unused port or sign in, and check that the syslog message arrives.'],
    flows:['Receive its flows', 'Send NetFlow or sFlow and check the top talkers in Flow analysis.'],
    wifi:['Follow a wireless client', 'Walk with a phone to another access point and check the change.'],
    vpn:['Drop a tunnel', 'Take a test tunnel down at the other end, and up again.'],
    vms:['Follow a virtual machine', 'Start and stop a test machine and check both.'],
    unplug:['Unplug and alert', 'Unplug a test port or the management cable. The alert should arrive, then clear.'],
    console:['Console', 'Open the console, run a show command, close it.'],
    port:['Change a port', 'Change the description and VLAN of an unused port. Check it on the device.'],
    save:['Save the configuration', 'Use Save, then check the startup configuration on the device.'],
    restart:['Restart', 'Restart the device and check its return and new uptime.'],
    firmware:['Update firmware', 'Update a lab switch and check its release afterwards.'],
    rollout:['Roll out firmware in waves', 'Plan a rollout for two or more lab switches. The pilot goes first, the next wave waits, and Roll back restores the old release.'],
    capture:['Capture packets', 'Capture 30 seconds on a busy port and open it in Wireshark. Check that no capture point is left (show monitor capture).'],
    approval:['Change a port with approvals on', 'Turn on Approvals and change an unused port. Nothing may change until a second administrator approves.'],
    phone:['Bounce a port from the phone', 'Bounce an unused port from the phone app. Check it on the device.'],
    restore:['Go back to an earlier backup', 'Change an unused port on the device, then choose Go back to this in Config backups. Paste the lines and compare a new backup.'],
    battery:['Run on battery', 'Pull the mains plug for a minute. Battery power, then mains again.'],
  };

  // ---------------------------------------------------------- starting a test

  async function start(id) {
    const made = await api(`devices/${encodeURIComponent(id)}/test`, {});
    state.test = made.id; state.note = '';
    if (page === 'device-tests') await again(); else navigate('device-tests');
  }

  function choose(data) {
    const site = $('site').value;
    const ready = devices.filter(d => !site || d.site === site).filter(d => !data.platforms[d.platform]?.blocked)
      .sort((a, b) => a.site.localeCompare(b.site) || collator.compare(a.name, b.name));
    if (!ready.length) { panel('Test a device', '<p>Add a device first. Devices read through a FortiGate, UniFi console or the Meraki cloud can’t be tested alone.</p>'); return }
    panel('Test a device', `<label>Device<select name="device">${ready.map(d => `<option value="${esc(d.id)}">${esc(d.name)} · ${esc(d.site)} · ${esc(label(d.platform))}</option>`).join('')}</select></label>
      <p><small>Reads the device once and changes nothing. Up to two minutes.</small></p><footer>${action('Start test', true)}</footer>`,
      async f => { await start(f.device); $('guide').close() });
  }

  // The test link on a device's page.
  function ask(d) {
    panel('Test ' + d.name, `<p>Reads the device once and changes nothing.</p>
      <p>Kept for 30 days. Addresses, names, serial numbers and passwords are replaced before it leaves the site.</p><footer>${action('Start test', true)}</footer>`,
      async () => { await start(d.id); $('guide').close(); $('detail').close() });
  }
  const supported = d => !d.parent && !d.platform.startsWith('meraki') && !['fortiswitch','fortiap','unifi-device'].includes(d.platform);

  // ---------------------------------------------------------- the list

  function outcome(t) {
    if (t.state === 'queued') return badge('pending', 'Waiting');
    if (t.state === 'running') return badge('pending', 'Testing');
    if (t.state === 'failed') return badge('error', 'Did not finish');
    const all = Object.values(t.report.checks), bad = all.filter(troubled).length;
    if (t.report.checks.connect?.state === 'fail') return badge('error', 'Could not read it');
    return bad ? badge('partial', `${bad} of ${plural(all.length, 'check')} to look at`) : badge('online', 'Everything was read');
  }
  const verdicts = {matches:['online','Matches the device'], differs:['error','Differs']};
  const verdict = t => t.verdict ? badge(...verdicts[t.verdict]) : t.state === 'done' && t.report.checks.connect?.state !== 'fail' ? badge('muted', 'Not compared yet') : '—';

  function drawList(root, data) {
    const site = $('site').value, here = x => !site || x.site === site;
    const tests = data.tests.filter(here), results = data.results.filter(here);
    const present = new Set(devices.filter(here).map(d => d.platform));
    const shown = Object.entries(data.platforms).filter(([p, v]) => v.items.length && (present.has(p) || results.some(r => r.platform === p)));
    const rows = tests.map(t => [
      `<button class="link" data-open="${esc(t.id)}">${esc(t.name)}</button><small class="port-sub">${severalSites() ? esc(t.site)+' · ' : ''}${esc(label(t.platform))}</small>`,
      outcome(t), esc(t.release || '—'), verdict(t), at(t.requested)]);
    const changes = new Set(data.changes);
    root.innerHTML = `<div id="device-tests">
      <div class="op-row"><p>Reads one of your devices and shows what works.</p><button type="button" class="primary" data-new>Test a device</button></div>
      <p role="status">${esc(state.note)}</p>
      <h2>Tests</h2>${rows.length ? table(['Device','Result','Release','Compared by you','Started'], rows) : '<p>No device has been tested yet.</p>'}
      <h2>Lab checklist</h2><p>Try these by hand, on a device that may go down, and record the result.</p>
      ${shown.length ? shown.map(([p, v]) => {
        const mine = results.filter(r => r.platform === p), done = v.items.filter(i => mine.some(r => r.item === i)).length;
        return `<details class="op-box" data-lab="${esc(p)}"><summary><b>${esc(label(p))}</b> <small>${done} of ${v.items.length} tried</small></summary>${v.items.map(i => {
          const tried = mine.filter(r => r.item === i), last = tried[0];
          return `<article class="check-result"><div><b>${esc(lab[i][0])}</b>${changes.has(i) ? ' <small class="lab-note">Changes or interrupts the device</small>' : ''}<p>${esc(lab[i][1])}</p>
            ${tried.slice(0, 5).map(r => `<small>${r.outcome === 'works' ? 'Worked' : 'Problem'} on ${esc(r.name)}${r.release ? ', ' + esc(r.release) : ''}, ${at(r.stamp)} by ${esc(r.actor)}${r.note ? ': ' + esc(r.note) : ''} <button type="button" class="link" data-forget="${esc(r.id)}">Remove</button></small>`).join('')}</div>
            ${last ? badge(last.outcome === 'works' ? 'online' : 'error', last.outcome === 'works' ? 'Works' : 'Problem') : badge('muted', 'Not tried')}
            <button type="button" data-record="${esc(i)}" data-platform="${esc(p)}">Record</button></article>`}).join('')}</details>`}).join('') : '<p>The checklist needs a device to try it on.</p>'}</div>`;
    root.querySelector('[data-new]').onclick = () => choose(data);
    for (const b of root.querySelectorAll('[data-open]')) b.onclick = () => { state.test = b.dataset.open; state.note = ''; again() };
    for (const box of root.querySelectorAll('[data-lab]')) {
      box.open = opened.has(box.dataset.lab);
      box.ontoggle = () => box.open ? opened.add(box.dataset.lab) : opened.delete(box.dataset.lab);
    }
    for (const b of root.querySelectorAll('[data-record]')) b.onclick = () => record(b.dataset.record, b.dataset.platform);
    for (const b of root.querySelectorAll('[data-forget]')) b.onclick = async () => {
      if (!confirm('Remove this result from the checklist?')) return;
      try { await api(`lab-results/${encodeURIComponent(b.dataset.forget)}/remove`, {}); await again() }
      catch (e) { root.querySelector('[role=status]').textContent = e.message }
    };
  }
  const opened = new Set();

  function record(item, platform) {
    const site = $('site').value;
    const ready = devices.filter(d => d.platform === platform && (!site || d.site === site));
    if (!ready.length) { panel(lab[item][0], '<p>No device of this kind yet.</p>'); return }
    panel(lab[item][0], `<p>${esc(lab[item][1])}</p>
      <label>Device<select name="device">${ready.map(d => `<option value="${esc(d.id)}">${esc(d.name)} · ${esc(d.site)}</option>`).join('')}</select></label>
      <label>What happened<select name="outcome"><option value="works">It worked</option><option value="problem">There was a problem</option></select></label>
      <label>Note<textarea name="note" rows="3" maxlength="1000" placeholder="What you saw. Needed when there was a problem."></textarea></label><footer>${action('Save', true)}</footer>`, async f => {
      await api('lab-results', {device:f.device, item, outcome:f.outcome, note:f.note});
      $('guide').close(); await again();
    });
  }

  // ---------------------------------------------------------- one test

  function line(key, c) {
    const [name, one, compare] = checks[key] || [key, '', ''];
    let [tone, text] = states[c.state];
    if (key === 'connect') text = c.state === 'pass' ? 'Signed in' : 'Failed';
    if (key === 'release') [tone, text] = c.state === 'pass' ? ['online','Yes'] : ['partial','No'];
    const many = c.count && one ? one === 'address' ? `${formatCount(c.count)} address${c.count === 1 ? '' : 'es'}` : one === 'switch' ? `${formatCount(c.count)} switch${c.count === 1 ? '' : 'es'}` : plural(c.count, one) : '';
    const said = [many && many + '.', c.missing?.length && `Missing: ${c.missing.map(m => fields[m]).join(', ')}.`,
      key === 'release' && c.state === 'fail' && 'This test shows what works on it anyway.', c.code ? backupWhy[c.code] : c.state === 'empty' && one === 'network card' ? '' : why[c.state],
      c.state === 'pass' || c.state === 'partial' ? compare : ''].filter(Boolean).join(' ');
    return `<article class="check-result"><div><b>${esc(name)}</b>${said ? `<p>${esc(said)}</p>` : ''}</div>${badge(tone, text)}</article>`;
  }

  const asked = e => e.kind === 'http' ? [e.method, e.path + (e.query ? '?' + e.query : ''), e.command].filter(Boolean).join(' ') : e.command;
  const answered = e => e.note ? {'not kept':'Not kept', 'too large':'Too large to keep'}[e.note] || 'Left out, it may hold private data'
    : e.status === null || e.status === undefined ? 'No answer' : typeof e.status === 'number' ? 'HTTP ' + e.status : e.status === 'ok' ? 'Answered' : 'Refused';

  function show(reply) {
    if (reply.text) return reply.text;
    const body = reply.json ?? reply.snmp;
    return body === undefined || body === null ? 'There was no content.' : JSON.stringify(body, null, 2);
  }

  function drawOne(root, t, keep) {
    const report = t.report, base = 'device-tests/' + encodeURIComponent(t.id);
    const device = devices.find(d => d.id === t.device);
    const kept = t.exchanges;
    root.innerHTML = `<div id="device-tests"><div class="op-row"><button type="button" data-back>All tests</button>${device ? '<button type="button" data-device>Open device</button>' : ''}
        ${running(t) ? '' : `${device ? '<button type="button" data-repeat>Test again</button>' : ''}<button type="button" data-remove>Remove</button>`}</div>
      <h2>${esc(t.name)}</h2><p>${[label(t.platform), t.model, t.release, t.site].filter(Boolean).map(esc).join(' · ')}<br><small>Started ${at(t.requested)} by ${esc(t.actor)}${report ? `, took ${report.seconds} seconds` : ''}</small></p>
      <p>${outcome(t)}</p><p role="status">${t.state === 'queued' ? 'Waiting for the site to pick up the test.' : t.state === 'running' ? 'Reading the device. This takes up to two minutes.' : t.state === 'failed' ? esc(t.reason) : ''}</p>
      ${report ? `${report.reason && report.status !== 'online' ? `<p>Reason: ${esc(report.reason)}</p>` : ''}
        ${Object.entries(report.checks).map(([k, c]) => line(k, c)).join('')}
        ${report.checks.connect?.state === 'fail' ? '' : `<div class="op-box"><h3>Is it right?</h3><p>Stratum read something. Whether it is right, only you can see. ${device ? 'Compare it here with the device itself.' : ''}</p>
          <p>${verdict(t)}${t.verdict ? ` <small>${at(t.judged)} by ${esc(t.judged_by)}</small>` : ''}${t.note ? `<br>${esc(t.note)}` : ''}</p>
          <div class="op-row"><button type="button" data-verdict="matches">It matches</button><button type="button" data-verdict="differs">Something differs</button></div></div>`}
        <h3>What the device sent</h3>${kept?.length ? `<p>Kept for ${keep} days. Addresses, names, serial numbers and passwords were removed at the site. Look through it before you share it.</p>
          <p><button type="button" data-download>Download capture</button></p>
          ${table(['Request','Answer','Size','Time',''], kept.map((e, i) => [`<code>${esc(asked(e))}</code>`, answered(e) + (e.trimmed ? ' (shortened)' : ''), e.kind === 'snmp' ? plural(e.size, 'value') : e.size < 1024 ? e.size + ' B' : Math.round(e.size / 1024) + ' KB', e.ms + ' ms', e.note || !e.size ? '' : `<button type="button" data-reply="${i}">View</button>`]))}`
          : `<p>${kept ? 'The device sent nothing that could be kept.' : `Kept for ${keep} days and now gone. The result stays.`}</p>`}` : ''}</div>`;
    const status = root.querySelector('[role=status]');
    const guarded = work => async () => { try { await work() } catch (e) { status.textContent = e.message; status.scrollIntoView({block:'center'}) } };
    const on = (name, work) => { const b = root.querySelector(`[data-${name}]`); if (b) b.onclick = guarded(work) };
    on('back', () => { state.test = ''; return again() });
    on('device', () => inspect(device.id, true));
    on('repeat', () => start(device.id));
    on('remove', async () => {
      if (!confirm('Remove this test and what the device sent?')) return;
      await api(base + '/remove', {}); state.test = ''; state.note = 'Test removed.'; await again();
    });
    on('download', async () => {
      const file = await api(base + '/capture'), link = document.createElement('a');
      link.href = URL.createObjectURL(new Blob([JSON.stringify(file, null, 1)], {type:'application/json'}));
      link.download = `capture-${t.platform}-${(t.release || 'unknown').replace(/[^A-Za-z0-9.]+/g, '-').slice(0, 40)}-${t.id.slice(0, 6)}.json`;
      link.click();
      setTimeout(() => URL.revokeObjectURL(link.href), 1000);
    });
    for (const b of root.querySelectorAll('[data-reply]')) b.onclick = guarded(async () => {
      const reply = await api(`${base}/exchanges/${b.dataset.reply}`);
      panel('Reply', `<p><code>${esc(asked(reply))}</code></p><pre class="backup-text">${esc(show(reply))}</pre>`);
    });
    for (const b of root.querySelectorAll('[data-verdict]')) b.onclick = () => {
      const differs = b.dataset.verdict === 'differs';
      panel(differs ? 'Something differs' : 'It matches', `<label>${differs ? 'What differs' : 'Note (optional)'}<textarea name="note" rows="3" maxlength="1000" ${differs ? 'required' : ''} placeholder="${differs ? 'Port 12 shows down but is up' : ''}"></textarea></label><footer>${action('Save', true)}</footer>`, async f => {
        await api(base + '/verdict', {verdict:b.dataset.verdict, note:f.note}); $('guide').close(); await again();
      });
    };
  }

  async function view(root, current) {
    clearTimeout(state.timer);
    if (preview()) { root.innerHTML = '<div id="device-tests"><p>Sign in to Stratum Core to test a real device.</p></div>'; return }
    const data = await api('device-tests');
    if (!current()) return;
    const site = $('site').value;
    const known = data.tests.find(t => t.id === state.test && (!site || t.site === site));
    if (!known) state.test = '';
    if (data.tests.some(running)) state.timer = setTimeout(() => { if (current()) showOperation() }, 2000);
    // The console refreshes on its own: only a difference draws again.
    const key = JSON.stringify([known || [data, state.note], site, devices.map(d => [d.id, d.name, d.site])]);
    if (root.key === key && root.children.length) return;
    if (known) {
      const detail = await api('device-tests/' + encodeURIComponent(known.id));
      if (!current() || known.id !== state.test) return;
      root.key = key; drawOne(root, detail, data.keep_days);
    } else { root.key = key; drawList(root, data) }
  }
  document.addEventListener('click', e => {
    const d = devices.find(x => x.id === e.target.closest?.('[data-device-test]')?.dataset.deviceTest);
    if (d) ask(d);
  });
  return {view, supported};
})();
operationsPages['device-tests'] = deviceTests.view;
