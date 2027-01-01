'use strict';

// Security › Segmentation: whether the guest, camera and phone networks of a site can reach
// its servers, and the rules that close the gaps. The server side is segmentation.py.
// See docs/segmentation.md.
const segmentationView = (() => {
  const {esc, options} = opUI;
  const state = {error:'', all:false};
  const plural = (n, one, many = one + 's') => `${formatCount(n)} ${n === 1 ? one : many}`;
  const badge = (tone, text) => `<span class="badge ${tone}">${esc(text)}</span>`;
  const again = () => { $('operations-view').segKey = null; return showOperation() };
  const day = at => new Date(at * 1000).toLocaleDateString([], {year:'numeric', month:'short', day:'numeric'});
  const tones = {high:'error', medium:'partial', low:'stale'}, words = {high:'Serious', medium:'Medium', low:'Low'};
  const some = (list, n = 3) => list.length > n ? `${list.slice(0, n).join(', ')} and ${formatCount(list.length - n)} more` : list.join(', ');
  const at = x => x.name ? `${x.name} (${x.server})` : x.server;
  const live = x => !x.accepted && x.severity;

  // ------------------------------------------------------------ one check in words

  function ports(x) {
    const text = x.opened.map(([protocol, low, high]) => `${protocol.toUpperCase()} ${low === high ? low : low <= 1 && high === 65535 ? 'every port' : `${low} to ${high}`}`);
    return some(x.opened_count > text.length ? [...text, ...Array(x.opened_count - text.length).fill('')] : text, 6);
  }
  const using = x => x.seen.filter(s => !s.needed);
  const use = s => `${s.service || s.protocol.toUpperCase()} (${s.port}) on ${at(s)}`;

  function heading(x, a, b) {
    if (x.state === 'open') return `${a.label} can reach everything in ${b.label}`;
    if (x.state === 'partly') return `${a.label} can reach part of ${b.label}`;
    return `${a.label} reaches ${b.label}`;
  }
  function reason(x) {
    const out = [];
    if (x.state === 'open' || x.state === 'partly') {
      if (x.state === 'partly') out.push(`${x.exact ? 'Open' : 'Open, for some addresses or under some conditions'}: ${ports(x)}.${x.risky.length ? ` That includes ${some(x.risky)}.` : ''}`);
      if (x.by.length) out.push('Let through by ' + some(x.by.map(r => r.kind === 'firewall' && r.rule ? `rule ${r.name ? `${r.name} (ID ${r.rule})` : `ID ${r.rule}`} on ${r.device}${r.users ? ', for signed-in users' : ''}` : `${r.text} on ${r.device}`)) + '.');
      else out.push(`${some(x.path)} routes between them without an access list.`);
    } else if (x.state === 'blocked' || x.state === 'needed') out.push('The rules block this, but connections get an answer. There is another way between the two networks.');
    else out.push('The rules in between cannot be read, but connections get an answer.');
    if (using(x).length) out.push(`In use in the last day: ${some(using(x).map(use))}.`);
    return out;
  }
  function card(s, x, a, b, i) {
    const manual = x.state === 'open' || x.state === 'partly'
      ? 'Block traffic between the two networks where it is routed, and allow only what is needed.'
      : 'Look for a device in both networks, or a router Stratum does not read.';
    return `<li class="ids-finding ${x.severity}" data-check="${esc(s.site)}|${esc(x.source)}&gt;${esc(x.target)}"><h3>${esc(heading(x, a, b))}</h3>${badge(tones[x.severity], words[x.severity])}
      ${$('site').value ? '' : `<small>${esc(s.site)}</small>`}${reason(x).map(t => `<p>${esc(t)}</p>`).join('')}${x.plan ? '' : `<p><b>What to do:</b> ${esc(manual)}</p>`}
      <div class="ids-actions">${x.plan ? `<button type="button" class="primary" data-plan="${i}">Show the rules to add</button>` : ''}<button type="button" data-accept="${i}">This is meant to be so…</button></div></li>`;
  }

  // ------------------------------------------------------------ what is missing

  const missing = {
    gateway:() => ['No gateway known', 'No known device routes for this network. Add its router or firewall.'],
    controller:m => ['Rules not read', `${m.device || 'The controller'} manages this network, and UniFi and Meraki rules are not read. Check there that it is isolated.`],
    gateways:m => ['Two gateways', `${m.device} and another device both route for this network. Enter the gateway on IP addresses.`],
    rules:m => ['Rules not read', `No rules of ${m.device}. It needs a REST API token with Read on Firewall.`],
    vendor:m => ['Rules not read', `Only FortiGate rules are read. Check ${m.device} by hand.`],
    zones:m => ['Zones not read', `A rule on ${m.device} may name a zone. Shown after the Stratum Relay is updated.`],
    vdom:m => ['VDOM not clear', `${m.device} has several VDOMs, and no rule names these interfaces.`],
    mode:m => ['Policy-based mode', `${m.device} uses policy-based mode, which is not compared.`],
    backup:m => ['Access lists not read', `Needs a configuration backup of ${m.device}. Turn it on under Configuration › Backups.`],
    hop:m => ['Next router not known', `${m.device} sends this traffic to ${m.hop || 'another router'}, which is not read.`],
    loop:m => ['Routing loop', `The routing tables send this traffic back to ${m.device}.`],
    many:m => ['Too many rules', `The rules of ${m.device} name too many ports to compare.`],
  };
  function unknown(sites) {
    const held = new Map();
    for (const s of sites) for (const x of s.checks) if (x.state === 'unknown' && !x.accepted) for (const m of x.missing) {
      const [head, text] = missing[m.why](m), key = head + text;
      if (!held.has(key)) held.set(key, {head, text, pairs:new Set()});
      held.get(key).pairs.add(`${s.of[x.source].label} to ${s.of[x.target].label}${$('site').value ? '' : `, ${s.site}`}`);
    }
    if (!held.size) return '';
    return `<section class="panel"><div class="panel-title"><h2>What Stratum cannot tell</h2></div><ul class="sec-lines">${[...held.values()].map(x =>
      `<li class="sec-line seg-gap"><span class="sec-name"><b>${esc(x.head)}</b></span><span class="sec-state"><span>${esc(x.text)}</span><small>${esc(some([...x.pairs], 4))}</small></span></li>`).join('')}</ul></section>`;
  }

  // ------------------------------------------------------------ the tables

  function cell(x) {
    if (!x) return '<span class="muted">—</span>';
    if (x.accepted) return badge('stale', 'Meant to be so');
    if (x.proved && !['open', 'partly'].includes(x.state)) return badge(tones[x.severity], 'In use');
    return {open:badge(tones[x.severity] || 'partial', 'Open'), partly:badge(tones[x.severity] || 'stale', 'Partly open'), needed:badge('online', 'Only what it needs'),
      blocked:badge('online', 'Blocked'), unknown:badge('pending', 'Not known')}[x.state];
  }
  function matrix(s) {
    if (!s.checks.length) return '';
    const by = new Map(s.checks.map(x => [x.source + '>' + x.target, x]));
    const from = s.networks.filter(n => s.checks.some(x => x.source === n.prefix)), to = s.networks.filter(n => s.checks.some(x => x.target === n.prefix));
    const name = n => `${esc(n.name || (n.vlan ? 'VLAN ' + n.vlan : n.prefix))}<small>${esc(n.name && n.vlan ? 'VLAN ' + n.vlan : n.name || n.vlan ? n.prefix : '')}</small>`;
    return `<section class="op-box scan-table seg-matrix"><h2>Who can reach what${$('site').value ? '' : ` at ${esc(s.site)}`}</h2>
      <div class="scroll"><table><thead><tr><th scope="col">From</th>${to.map(n => `<th scope="col">${name(n)}</th>`).join('')}</tr></thead>
      <tbody>${from.map(a => `<tr><th scope="row">${name(a)}</th>${to.map(b => `<td>${cell(by.get(a.prefix + '>' + b.prefix))}</td>`).join('')}</tr>`).join('')}</tbody></table></div></section>`;
  }
  const how = {name:'From its name', devices:'From its devices', controller:'Set on the controller', person:'Set by a person', stratum:'Made by Stratum'};
  function networks(s, {roles, groups}) {
    const picked = n => n.how === 'person' ? n.role : '';
    const list = n => groups.map(([label, of]) => `<optgroup label="${esc(label)}">${options(of.map(r => [r, roles[r]]), picked(n))}</optgroup>`).join('');
    return `<section class="op-box scan-table"><h2>What each network is for</h2><p>A guess from names and devices. Correct it where it is wrong: the check depends on it.</p>
      ${s.networks.length ? table(['Network', 'Used for', 'Devices', 'Servers'], s.networks.map(n => [
        `${esc(n.name || (n.vlan ? 'VLAN ' + n.vlan : n.prefix))}<small>${esc([n.name && n.vlan ? 'VLAN ' + n.vlan : '', n.prefix].filter(Boolean).join(' · '))}</small>`,
        `<select data-role="${esc(n.prefix)}" aria-label="What ${esc(n.label)} is for">${options([['', n.guess ? roles[n.guess] + (n.how === 'stratum' ? '' : ' (guess)') : 'Not known']], picked(n))}${list(n)}</select>${n.how ? `<small>${how[n.how]}</small>` : ''}`,
        formatCount(n.devices),
        n.server_count ? `${esc(some(n.servers.map(x => x.what), 2))}` : '<span class="muted">None known</span>']))
        : '<p>No networks yet. Add them under Network › IP addresses, or wait for routing tables and DHCP.</p>'}</section>`;
  }
  function mixed(sites) {
    const rows = sites.flatMap(s => s.mixed.map(m => ({...m, s, net:s.of[m.room]})));
    if (!rows.length) return '';
    return `<section class="panel"><div class="panel-title"><h2>In the same network as servers</h2></div><p class="wclient-meta">No firewall rule works within one network. Move these to their own.</p><ul class="sec-lines">${rows.map(r =>
      `<li class="sec-line seg-gap"><span class="sec-name"><b>${plural(r.count, r.kind === 'camera' ? 'camera' : 'phone')}</b></span><span class="sec-state"><span>${esc(r.net.label)}</span><small>${esc($('site').value ? '' : r.s.site)}</small></span></li>`).join('')}</ul></section>`;
  }

  // ------------------------------------------------------------ the rules to add

  async function plan(s, x) {
    const query = keep => 'segmentation/plan?' + new URLSearchParams({site:s.site, source:x.source, target:x.target, ...(keep ? {keep:keep.join(',')} : {})});
    const form = opUI.panel(`Block ${s.of[x.source].label} from ${s.of[x.target].label}`, '<div data-body><p role="status">Working out the rules…</p></div>');
    const body = form.querySelector('[data-body]');
    let turn = 0;
    const draw = p => {
      body.innerHTML = `${p.connections.length ? `<p>Everything not ticked here stops.</p><ul class="seg-keep">${p.connections.map(k => `<li><label><input type="checkbox" value="${esc(k.key)}" ${k.keep ? 'checked' : ''}> <span>${esc(k.what)} <small>${esc(k.protocol.toUpperCase())} ${k.port} on ${esc(at(k))}${k.clients ? `, used by ${plural(k.clients, 'device')} in the last day` : ', not seen in use'}</small></span></label></li>`).join('')}</ul>`
          : '<p>Nothing known needs this connection. All of it stops.</p>'}
        <p>Paste these lines on ${esc(p.device.name)} yourself${p.device.kind === 'switch' ? ', in configuration mode' : ''}.</p>
        <div class="q-lines"><pre>${esc(p.lines)}</pre></div><button type="button" data-copy>Copy</button>
        <ul class="seg-notes">${p.notes.map(n => `<li>${esc(n)}</li>`).join('')}</ul><p class="speed-error" role="alert" data-bad></p>`;
      body.querySelector('[data-copy]').onclick = async e => {
        try { await navigator.clipboard.writeText(p.lines); e.target.textContent = 'Copied' } catch { e.target.textContent = 'Select the text to copy it' }
      };
      const boxes = [...body.querySelectorAll('.seg-keep input')];
      boxes.forEach((b, i) => b.onchange = () => read(boxes.filter(e => e.checked).map(e => e.value), i));
    };
    const read = async (keep, focus) => {
      const mine = ++turn;
      try {
        const p = await api(query(keep));
        if (mine !== turn || !body.isConnected) return;
        draw(p);
        if (focus != null) body.querySelectorAll('.seg-keep input')[focus]?.focus();
      } catch (error) {
        if (mine !== turn || !body.isConnected) return;
        // Lines that no longer fit the ticks must not be pasted.
        body.innerHTML = `<p class="speed-error" role="alert">${esc(error.message)}</p>`;
      }
    };
    await read();
  }
  function accept(s, x) {
    opUI.panel('Mark as meant to be so', `<p><b>${esc(heading(x, s.of[x.source], s.of[x.target]))}</b></p><p>No longer a finding, until something else opens between these networks.</p>
      <label>Why (optional)<input name="note" maxlength="200" placeholder="Cameras record to this server"></label><footer>${opUI.action('Mark', true)}</footer>`,
      async v => { await api('segmentation/accept', {site:s.site, source:x.source, target:x.target, note:v.note}); $('guide').close(); securityOverview.stale(); again() });
  }

  // ------------------------------------------------------------ the page

  function draw(root, data) {
    const sites = data.sites, one = $('site').value && sites[0];
    const all = sites.flatMap(s => s.checks.map(x => ({s, x})));
    const found = all.filter(({x}) => live(x)), kept = all.filter(({x}) => x.accepted);
    const serious = found.filter(({x}) => x.severity !== 'low'), blind = all.filter(({x}) => x.state === 'unknown' && !x.accepted && !x.proved).length;
    const closed = all.filter(({x}) => ['blocked', 'needed'].includes(x.state) && !x.proved).length;
    const lead = !sites.some(s => s.networks.length) ? 'Stratum knows no networks here yet.'
      : !all.length ? 'Nothing to compare yet. Say below what each network is for.'
      : serious.length ? `${plural(serious.length, 'connection')} between networks should not be open.`
      : blind ? 'No gap found, but not everything could be checked.' : 'No network reaches one it should be kept from.';
    const tile = (label, n, bad) => `<div class="metric ${bad && n ? 'weak' : ''}"><span>${label}</span><strong>${formatCount(n)}</strong></div>`;
    const shown = state.all ? found : found.slice(0, 20);
    root.innerHTML = `<div class="ipam seg"><section class="panel"><div class="wclient-stats">${tile('Open', serious.length, true)}${tile('Closed', closed)}${tile('Not known', blind)}</div>
        <p class="wclient-meta" role="status">${icon(serious.length ? 'warning' : 'check')} ${esc(lead)}</p>${state.error ? `<p class="speed-error" role="alert">${esc(state.error)}</p>` : ''}</section>
      ${found.length ? `<section class="panel hist flows"><div class="flow-tables ids-found"><ul class="ids-findings">${shown.map(({s, x}) => card(s, x, s.of[x.source], s.of[x.target], all.findIndex(y => y.x === x))).join('')}</ul></div>${shown.length < found.length ? `<p class="net-note"><button type="button" class="link" data-all>Show all ${formatCount(found.length)}</button></p>` : ''}</section>` : ''}
      ${mixed(sites)}${sites.map(matrix).join('')}${unknown(sites)}
      ${kept.length ? `<section class="panel"><div class="panel-title"><h2>Meant to be so</h2></div><ul class="fwr-kept">${kept.map(({s, x}) => `<li><span><b>${esc(s.of[x.source].label)} to ${esc(s.of[x.target].label)}</b><small>${esc([$('site').value ? '' : s.site, x.accepted.actor, day(x.accepted.updated), x.accepted.note].filter(Boolean).join(', '))}</small></span><button type="button" data-reopen="${all.findIndex(y => y.x === x)}">Check again</button></li>`).join('')}</ul></section>` : ''}
      ${one ? networks(one, data) : '<p class="wclient-meta">Choose one site at the top to correct what its networks are for.</p>'}
      <p class="fwr-foot">From routing tables, FortiGate rules, backed-up access lists and flow records. IPv4 only.${one && !one.flows ? ' No flow records here, so connections in use are unknown.' : ''}</p></div>`;
    const on = (query, work) => root.querySelectorAll(query).forEach(b => b.onclick = () => work(b));
    on('[data-plan]', b => plan(all[b.dataset.plan].s, all[b.dataset.plan].x));
    on('[data-accept]', b => accept(all[b.dataset.accept].s, all[b.dataset.accept].x));
    on('[data-all]', () => { state.all = true; again() });
    on('[data-reopen]', b => save(b, 'segmentation/accept', {site:all[b.dataset.reopen].s.site, source:all[b.dataset.reopen].x.source, target:all[b.dataset.reopen].x.target, accept:false}));
    root.querySelectorAll('[data-role]').forEach(b => b.onchange = () => save(b, 'segmentation/role', {site:one.site, prefix:b.dataset.role, role:b.value}));
  }
  async function save(control, path, body) {
    control.disabled = true;
    try { await api(path, body); state.error = '' } catch (error) { state.error = error.message }
    securityOverview.stale();
    again();
  }

  async function show(root, current) {
    if (preview()) { root.innerHTML = demoOnly('Segmentation', 'It compares the networks and rules of a real site.'); return }
    // A purpose is being chosen: do not take the list away.
    if (root.segKey && document.activeElement?.matches?.('[data-role]') && root.contains(document.activeElement)) return;
    const data = await api('segmentation?site=' + encodeURIComponent($('site').value));
    if (!current()) return;
    const key = JSON.stringify([$('site').value, data.sites, state]);
    if (root.segKey === key && root.querySelector('.seg')) return;
    root.segKey = key;
    for (const s of data.sites) s.of = Object.fromEntries(s.networks.map(n => [n.prefix, n]));
    draw(root, data);
  }
  return {page:show, focus:() => { state.all = true; $('operations-view').segKey = null }};
})();
operationsPages.segmentation = segmentationView.page;
