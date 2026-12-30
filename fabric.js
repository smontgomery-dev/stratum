'use strict';

// Network › VXLAN fabric (fabric.py): the Nexus switches that carry networks between each
// other over EVPN, what differs between them, and adding or removing a network or a tenant
// on several at once. The change of each switch goes the way of every switch change
// (switch_config.py): read, review, apply, read back.
const fabricView = (() => {
  const {esc, panel, action} = opUI;
  const WAIT = 180000;
  const state = {query:'', all:{}};
  let data = null, run = 0;
  const plural = (n, one, many = one + 's') => `${formatCount(n)} ${n === 1 ? one : many}`;
  const again = () => { $('operations-view').fabricKey = null; return showOperation() };
  const list = names => names.length > 6 ? names.slice(0, 6).join(', ') + ` and ${names.length - 6} more` : names.join(', ');

  // ---------------------------------------------------------------- the page

  const dot = up => `<i class="fab-dot ${up == null ? 'unknown' : up ? 'up' : 'down'}" aria-hidden="true"></i>`;
  const count = x => x == null ? '—' : `<span class="fab-count">${dot(x.all ? x.up === x.all : null)}${x.up} of ${x.all}</span>`;
  const leafs = f => f.switches.filter(s => s.role === 'leaf');

  function problem(p) {
    return `<div class="cable-problem ${p.severity}">${icon('warning')}<div><strong><button type="button" class="link" data-switch="${esc(p.device)}">${esc(p.name)}</button></strong>
      <p>${esc(p.text)}${p.since ? `, for ${ago(p.since)}` : ''}.</p><p><b>What to do:</b> ${esc(p.action)}</p></div></div>`;
  }

  // Which switches have it: one column each while they fit, a count after that.
  function where(f, row) {
    const on = leafs(f);
    const cell = s => {
      const x = row.leafs[s.id];
      if (!x) return '<span class="muted" title="Not on this switch">–</span>';
      const word = x.up == null ? 'state not known' : x.up ? 'up' : 'down';
      return `<span class="fab-cell" role="img" aria-label="${x.vlan ? `VLAN ${x.vlan}, ` : ''}${word}" title="${esc(s.name)}: ${x.vlan ? `VLAN ${x.vlan}, ` : ''}${word}">${dot(x.up)}${x.vlan ? esc(x.vlan) : '<small>yes</small>'}</span>`;
    };
    if (on.length <= 8) return on.map(cell);
    const has = on.filter(s => row.leafs[s.id]), down = has.filter(s => row.leafs[s.id].up === false);
    return [`<span title="${esc(has.map(s => s.name).join(', '))}">${has.length} of ${on.length}</span>${down.length ? `<small class="fab-down">down on ${esc(list(down.map(s => s.name)))}</small>` : ''}`];
  }
  const columns = f => leafs(f).length <= 8 ? leafs(f).map(s => esc(s.name)) : ['Switches'];
  function acts(kind, key, row, f) {
    if (!admin || data.blocked) return [];
    const more = leafs(f).some(s => !row.leafs[s.id]);
    return [`<span class="fab-acts">${more ? `<button type="button" data-extend="${kind}" data-key="${esc(key)}">Add to a switch</button>` : ''}<button type="button" data-remove="${kind}" data-key="${esc(key)}">Remove</button></span>`];
  }

  function networks(f) {
    const q = state.query.trim().toLowerCase();
    const found = f.networks.filter(n => !q || [n.vni, n.name, n.gateway, n.vrf, ...Object.values(n.leafs).map(x => x.vlan)].some(v => String(v ?? '').toLowerCase().includes(q)));
    const shown = state.all[f.id] ? found : found.slice(0, 50);
    if (!f.networks.length) return '<p class="wclient-meta">No networks yet.</p>';
    if (!found.length) return '<p class="wclient-meta">No network matches.</p>';
    return table(['Network', 'Gateway', 'Tenant', ...columns(f), ...(admin && !data.blocked ? [''] : [])], shown.map(n => [
      `<b>${esc(n.name || 'VNI ' + n.vni)}</b>${n.name ? `<small class="port-sub">VNI ${n.vni}</small>` : ''}`,
      n.gateway ? `<span class="mono">${esc(n.gateway)}</span>` : '<span class="muted">None</span>', esc(n.vrf || '—'), ...where(f, n), ...acts('networks', n.vni, n, f)]))
      + (found.length > shown.length ? `<p class="wclient-meta"><button type="button" class="link" data-all="${esc(f.id)}">Show all ${formatCount(found.length)}</button></p>` : '');
  }
  function tenants(f) {
    if (!f.tenants.length) return '<p class="wclient-meta">No tenants. Networks without one do not reach each other through the fabric.</p>';
    return table(['Tenant', 'VNI', ...columns(f), ...(admin && !data.blocked ? [''] : [])], f.tenants.map(t => [`<b>${esc(t.name)}</b>`, String(t.vni), ...where(f, t), ...acts('tenants', t.name, t, f)]));
  }
  function switches(f) {
    const pair = Object.fromEntries(f.pairs.flatMap(([a, b]) => [[a, b], [b, a]]));
    const name = Object.fromEntries(f.switches.map(s => [s.id, s.name]));
    const sites = new Set(f.switches.map(s => s.site)).size > 1;
    return table(['Switch', ...(sites ? ['Site'] : []), 'Role', 'Tunnel address', 'Tunnels up', 'EVPN neighbors up', 'AS', 'NX-OS', 'Last read'], f.switches.map(s => [
      `<button type="button" class="link" data-switch="${esc(s.id)}">${esc(s.name)}</button>${pair[s.id] ? `<small class="port-sub">vPC pair with ${esc(name[pair[s.id]])}</small>` : ''}`,
      ...(sites ? [esc(s.site)] : []), s.role === 'leaf' ? 'Leaf' : 'Spine',
      s.role === 'leaf' ? `${dot(s.up)}<span class="mono">${esc(s.vtep || '—')}</span>${s.shared ? `<small class="port-sub">shared ${esc(s.shared)}</small>` : ''}` : '—',
      s.role === 'leaf' ? count(s.peers) : '—', count({up:s.sessions.filter(x => x.up).length, all:s.sessions.length}), esc(s.asn || '—'), esc(s.release || '—'),
      `${s.read ? ago(s.read) + ' ago' : '—'}${s.fresh ? '' : '<small class="fab-down">out of date</small>'}${s.configured ? '' : '<small class="fab-down">settings not read</small>'}`]));
  }

  function fabric(f) {
    const tile = (label, value, bad) => `<div class="metric ${bad ? 'weak' : ''}"><span>${label}</span><strong>${formatCount(value)}</strong></div>`;
    const tools = admin && !data.blocked ? `<span class="fab-tools"><button type="button" data-add="tenants">Add tenant</button><button type="button" class="primary" data-add="networks">Add network</button></span>` : '';
    return `<div class="fabric" data-fabric="${esc(f.id)}">
      <section class="panel"><div class="panel-title"><h2>${esc(f.title)}</h2>${tools}</div>
        <div class="wclient-stats">${tile('Problems', f.problem_count, f.problem_count)}${tile('Switches', f.switches.length)}${tile('Networks', f.networks.length)}${tile('Tenants', f.tenants.length)}</div>
        ${f.problems.length ? `<div class="fab-problems">${f.problems.slice(0, state.all['p' + f.id] ? 300 : 10).map(problem).join('')}</div>` : '<p class="wclient-meta">Every tunnel and EVPN neighbor is up, and the switches agree with each other.</p>'}
        ${f.problems.length > 10 && !state.all['p' + f.id] ? `<p class="wclient-meta"><button type="button" class="link" data-all="p${esc(f.id)}">Show ${f.problem_count > 300 ? 'the first 300' : `all ${f.problem_count}`}</button></p>` : ''}</section>
      <section class="panel"><div class="panel-title"><h2>Networks</h2>${f.networks.length > 8 ? `<input type="search" aria-label="Find a network" placeholder="Name, VNI, VLAN or address" value="${esc(state.query)}">` : ''}</div>
        <p class="wclient-meta">The number under a switch is the VLAN the network has there.</p><div class="fab-networks">${networks(f)}</div></section>
      <section class="panel"><div class="panel-title"><h2>Tenants</h2></div>${tenants(f)}</section>
      <section class="panel"><div class="panel-title"><h2>Switches</h2></div>${switches(f)}</section></div>`;
  }

  function none() {
    const text = data.nexus ? `None of the ${plural(data.nexus, 'Nexus switch', 'Nexus switches')} here ${data.nexus === 1 ? 'is' : 'are'} part of a VXLAN fabric. Stratum looks once an hour. To build one, open Operations › Wizards: it has the settings for spine and leaf switches.`
      : 'Stratum manages VXLAN and EVPN on Cisco Nexus switches. Add one under Network › Devices and it shows up here with its fabric.';
    return `<section class="panel">${empty('topology', 'No VXLAN fabric', text)}</section>`;
  }

  function draw(root) {
    root.innerHTML = `<div class="fabrics">${admin && data.blocked && data.fabrics.length ? `<p class="fab-blocked">${icon('warning')}<span>${esc(data.blocked)}</span></p>` : ''}${data.fabrics.map(fabric).join('') || none()}</div>`;
    root.querySelectorAll('[data-fabric]').forEach(box => {
      const f = data.fabrics.find(x => x.id === box.dataset.fabric);
      const wire = () => {
        const on = (query, act) => box.querySelectorAll(query).forEach(b => b.onclick = () => act(b));
        on('[data-switch]', b => inspect(b.dataset.switch));
        on('[data-all]', b => { state.all[b.dataset.all] = true; draw(root) });
        on('[data-add]', b => form(f, b.dataset.add));
        on('[data-extend]', b => extend(f, b.dataset.extend, b.dataset.key));
        on('[data-remove]', b => remove(f, b.dataset.remove, b.dataset.key));
      };
      wire();
      const search = box.querySelector('input[type=search]');
      if (search) search.oninput = () => { state.query = search.value; box.querySelector('.fab-networks').innerHTML = networks(f); wire() };
    });
  }

  async function show(root, current) {
    let found;
    try { found = await api('fabric?site=' + encodeURIComponent($('site').value)) }
    catch (error) {
      if (!current()) return;
      root.innerHTML = `<section class="panel">${empty('warning', 'This page is unavailable', error.message)}</section>`; root.fabricKey = null;
      return;
    }
    if (!current()) return;
    const key = JSON.stringify([admin, tenant, $('site').value, found]);
    // Drawing again would take the focus out of the search field.
    if (key === root.fabricKey && root.querySelector('.fabrics')) return;
    const typing = document.activeElement?.matches?.('.fabrics input[type=search]');
    root.fabricKey = key; data = found;
    draw(root);
    if (typing) { const s = root.querySelector('input[type=search]'); s?.focus(); s?.setSelectionRange(s.value.length, s.value.length) }
  }

  // ---------------------------------------------------------------- the dialog

  // Each step replaces the content of the one dialog.
  const step = (title, html, submit) => panel(title, `<div class="pc-host fab-step">${html}</div>`, submit);
  const foot = (primary, back = 'Back') => `<footer>${back ? `<button type="button" id="fab-back">${back}</button>` : ''}${primary ? action(primary, true) : ''}</footer>`;
  const shut = () => { run++; $('guide').close() };
  const back = act => { if ($('fab-back')) $('fab-back').onclick = act };
  const live = mine => mine === run && $('guide').open;
  const word = kind => kind === 'networks' ? 'network' : 'tenant';

  // The switches to choose from. The two of a vPC pair go together.
  function picker(f, on, chosen) {
    const mate = Object.fromEntries(f.pairs.flatMap(([a, b]) => [[a, b], [b, a]]));
    const name = Object.fromEntries(f.switches.map(s => [s.id, s.name]));
    return `<fieldset class="fab-pick"><legend>Switches</legend>${on.length > 3 ? '<button type="button" class="link" id="fab-all">Choose all</button>' : ''}
      ${on.map(s => `<label class="pc-check"><input type="checkbox" name="switch" value="${esc(s.id)}"${chosen.includes(s.id) ? ' checked' : ''}><span>${esc(s.name)}${mate[s.id] ? `<small>vPC pair with ${esc(name[mate[s.id]])}</small>` : ''}</span></label>`).join('')}</fieldset>`;
  }
  function picking(f, el) {
    const boxes = [...el.querySelectorAll('[name=switch]')];
    const mate = Object.fromEntries(f.pairs.flatMap(([a, b]) => [[a, b], [b, a]]));
    for (const b of boxes) b.onchange = () => { const other = boxes.find(x => x.value === mate[b.value]); if (other) other.checked = b.checked };
    if ($('fab-all')) $('fab-all').onclick = () => { for (const b of boxes) b.checked = true };
    return () => {
      const ids = boxes.filter(b => b.checked).map(b => b.value);
      if (!ids.length) throw Error('Choose at least one switch.');
      return ids;
    };
  }

  // How the networks here number their VNIs: VLAN 30 and VNI 10030 suggest VNI 10040 for VLAN 40.
  function offset(f) {
    const seen = {};
    for (const n of f.networks) for (const x of Object.values(n.leafs)) if (x.vlan) seen[n.vni - x.vlan] = (seen[n.vni - x.vlan] || 0) + 1;
    const [best] = Object.entries(seen).sort((a, b) => b[1] - a[1]);
    return best && (best[1] > 1 || f.networks.length === 1) ? Number(best[0]) : null;
  }

  function form(f, kind, was = {}, chosen = null) {
    run++;
    const on = leafs(f), net = kind === 'networks', v = (key, or = '') => esc(was[key] ?? or);
    const usual = key => { const c = {}; for (const n of f.networks) c[n[key]] = (c[n[key]] || 0) + 1; return Object.entries(c).sort((a, b) => b[1] - a[1])[0]?.[0] };
    const mtu = was.mtu ?? (net ? usual('mtu') ?? 1500 : 9216), arp = was.arp ?? usual('arp') === 'true';
    const multicast = f.networks.some(n => n.flood && n.flood !== 'bgp');
    const names = f.tenants.map(t => t.name);
    const el = step(net ? 'Add a network' : 'Add a tenant', `
      <p>${net ? 'A network is one VLAN that every switch you choose carries, wherever a device is plugged in. All of them answer at the same gateway address.' : 'A tenant is a separate routing table (VRF). Its networks reach each other through the fabric and stay apart from the networks of other tenants.'}</p>
      <div class="pc-grid">
      ${net ? `<label>Name<input name="name" maxlength="32" autocomplete="off" value="${v('name')}" placeholder="app-servers"></label>` : `<label>Name<input name="name" required maxlength="32" autocomplete="off" value="${v('name')}" placeholder="prod"></label>`}
      <label>VLAN<input name="vlan" required inputmode="numeric" pattern="[0-9]{1,4}" autocomplete="off" value="${v('vlan')}" placeholder="${net ? 40 : 900}"></label>
      <label>VNI<input name="vni" required inputmode="numeric" pattern="[0-9]{1,8}" autocomplete="off" value="${v('vni')}" placeholder="${net ? 10040 : 50900}"></label>
      ${net ? `<label>Tenant<select name="vrf"><option value="">${names.length ? 'None, only connect the switches' : 'No tenant yet'}</option>${names.map(n => `<option${(was.vrf ?? (names.length === 1 ? n : '')) === n ? ' selected' : ''}>${esc(n)}</option>`).join('')}</select></label>
      <label>Gateway address<input name="gateway" autocomplete="off" value="${v('gateway')}" placeholder="10.0.40.1/24"></label>` : ''}
      </div>
      <p class="pc-hint">${net ? 'The VNI is the number of the network in the whole fabric. Without a gateway address the switches only connect the VLAN, and something else routes it.' : 'The switches need a VLAN and a VNI of their own for the tenant. Choose numbers that nothing else uses.'}</p>
      ${picker(f, on, chosen || on.map(s => s.id))}
      <details class="pc-more"${was.rt || was.flood ? ' open' : ''}><summary>More settings</summary><div class="pc-grid">
        <label>Largest packet (MTU)<input name="mtu" inputmode="numeric" pattern="[0-9]{4}" value="${esc(mtu)}"></label>
        <label>Route target<input name="rt" autocomplete="off" value="${v('rt')}" placeholder="Automatic"></label>
        ${net ? `<label>Multicast group for broadcasts<input name="flood" autocomplete="off" value="${v('flood')}" placeholder="${multicast ? '239.1.1.40' : 'Not used in this fabric'}"></label>
        <label class="pc-check"><input type="checkbox" name="arp"${arp ? ' checked' : ''}><span>The switch answers ARP requests itself (ARP suppression)</span></label>` : ''}</div></details>
      ${foot('Continue', 'Cancel')}`, async values => {
      const ids = picked(), whole = key => Number(values[key]);
      const sent = {name:values.name.trim(), vlan:whole('vlan'), vni:whole('vni'), mtu:whole('mtu'), rt:values.rt.trim()};
      if (net) Object.assign(sent, {vrf:values.vrf, gateway:values.gateway.trim(), flood:values.flood.trim(), arp:!!values.arp && !!values.gateway.trim()});
      if (net && !sent.gateway) sent.vrf = '';
      await prepare({f, kind, values:sent, ids, title:`Add ${word(kind)} ${sent.name || sent.vni}`, back:() => form(f, kind, sent, ids)});
    });
    const picked = picking(f, el), step_ = net ? offset(f) : null, vni = el.querySelector('[name=vni]');
    vni.oninput = () => { vni.dataset.own = vni.value ? '1' : '' };
    if (was.vni) vni.dataset.own = '1';
    if (step_ != null) el.querySelector('[name=vlan]').oninput = e => { if (!vni.dataset.own) vni.value = e.target.value && Number(e.target.value) + step_ > 0 ? Number(e.target.value) + step_ : '' };
    back(shut);
  }

  // The same network or tenant on more switches, with the settings it has.
  function extend(f, kind, key, chosen = null, then = null) {
    run++;
    const net = kind === 'networks', x = f[kind].find(r => String(net ? r.vni : r.name) === String(key));
    const lacks = leafs(f).filter(s => !x.leafs[s.id]), vlans = Object.values(x.leafs).map(l => l.vlan).filter(Boolean);
    const vlan = vlans.sort((a, b) => vlans.filter(v => v === b).length - vlans.filter(v => v === a).length)[0] ?? '';
    const name = net ? x.name || 'VNI ' + x.vni : x.name;
    const fact = (label, value) => value ? `<tr><th>${label}</th><td>${esc(value)}</td></tr>` : '';
    const el = step(`Add ${name} to more switches`, `<p>They get the same settings as the switches that have it.</p>
      <table class="pc-changes"><tbody>${fact('VNI', x.vni)}${net ? fact('Tenant', x.vrf) + fact('Gateway on every switch', x.gateway) : ''}</tbody></table>
      <label>VLAN on these switches<input name="vlan" required inputmode="numeric" pattern="[0-9]{1,4}" value="${esc(vlan)}"></label>
      ${picker(f, lacks, chosen || (lacks.length === 1 ? [lacks[0].id] : []))}${foot('Continue', 'Cancel')}`, async values => {
      const ids = picked();
      const sent = net ? {name:x.name, vni:x.vni, vlan:Number(values.vlan), vrf:x.vrf, gateway:x.gateway, mtu:x.mtu, arp:x.arp && !!x.gateway, flood:x.flood, rt:x.rt}
        : {name:x.name, vni:x.vni, vlan:Number(values.vlan), mtu:x.mtu, rt:x.rt};
      await prepare({f, kind, values:sent, ids, title:`Add ${word(kind)} ${name}`, back:() => extend(f, kind, key, ids, then), then});
    });
    const picked = picking(f, el);
    back(shut);
  }

  function remove(f, kind, key) {
    run++;
    const net = kind === 'networks', x = f[kind].find(r => String(net ? r.vni : r.name) === String(key));
    const has = leafs(f).filter(s => x.leafs[s.id]), name = net ? x.name || 'VNI ' + x.vni : x.name;
    const el = step(`Remove ${name}`, `<p>Choose where it goes. Switches that you leave out keep it.</p>${picker(f, has, has.length === 1 ? [has[0].id] : [])}${foot('Continue', 'Cancel')}`,
      async () => prepare({f, kind, key:String(net ? x.vni : x.name), gone:true, ids:picked(), title:`Remove ${word(kind)} ${name}`, back:() => remove(f, kind, key)}));
    const picked = picking(f, el);
    back(shut);
  }

  // ---------------------------------------------------------------- read, review, apply

  const names = (job, ids) => ids.map(id => job.f.switches.find(s => s.id === id)?.name || id);
  const busy = s => ['queued', 'sending'].includes(s.job?.state) && s.job.code !== 'undoing';
  function rows(job, found, text) {
    return `<ul class="fab-run">${job.ids.map(id => {
      const s = found.find(x => x.device === id) || {}, [tone, said] = text(s);
      return `<li class="${tone}"><i aria-hidden="true">${tone === 'ok' ? '✓' : tone === 'failed' ? '!' : ''}</i><div><b>${esc(names(job, [id])[0])}</b><small>${esc(said)}</small></div></li>`;
    }).join('')}</ul>`;
  }
  function stopped(job, text, retry) {
    step('This did not work', `<div class="pc-note failed" role="alert">${esc(text)}</div>${foot(retry && 'Try again')}`, retry);
    back(job.back);
  }
  // Until no switch is busy any more. draws shows how each stands.
  async function follow(job, mine, found, draws) {
    const started = Date.now();
    for (;;) {
      draws(found);
      if (!found.some(busy)) return found;
      if (Date.now() - started > WAIT) return found;
      await new Promise(done => setTimeout(done, Date.now() - started < 10000 ? 700 : 2000));
      if (!live(mine)) return null;
      found = (await api('fabric/status?devices=' + encodeURIComponent(job.ids.join(',')))).switches;
      if (!live(mine)) return null;
    }
  }

  async function prepare(job, fresh = false) {
    const mine = ++run;
    const draws = found => step(job.title, `<p>Reading what each switch has now. Nothing is changed yet.</p>${rows(job, found, s => s.error ? ['failed', s.error] : busy(s) || !s.device ? ['busy', 'Reading…'] : ['ok', 'Read'])}`);
    draws([]);
    try {
      const first = (await api('fabric/read', {devices:job.ids, fresh})).switches;
      if (!live(mine)) return;
      const found = await follow(job, mine, first, draws);
      if (!found) return;
      const silent = found.filter(s => s.error || busy(s) || (s.job?.state === 'failed' && s.job.kind === 'read') || !s.read);
      if (silent.length) return partly(job, silent.map(s => ({device:s.device, error:s.error || s.job?.message || 'The switch did not answer.'})), () => prepare(job, true));
      // A network needs its tenant on the same switch first.
      const vrf = !job.gone && job.kind === 'networks' && job.values.vrf, lack = vrf ? found.filter(s => !s.vrfs.includes(vrf)).map(s => s.device) : [];
      if (lack.length) return tenantFirst(job, vrf, lack);
      job.can_save = found.some(s => s.can_save); job.approval = found.some(s => s.approval);
      await review(job);
    } catch (error) { if (live(mine)) stopped(job, error.message, () => prepare(job, true)) }
  }

  function tenantFirst(job, vrf, lack) {
    const who = esc(list(names(job, lack)));
    step('The tenant comes first', `<div class="pc-note warn">${who} ${lack.length === 1 ? 'does' : 'do'} not have the tenant ${esc(vrf)} yet, so the gateway would have nowhere to go.</div>
      <p>Add the tenant there now. After that you come back to this network.</p>${foot('Add the tenant')}`, () => extend(job.f, 'tenants', vrf, lack, () => prepare(job, true)));
    back(job.back);
  }

  // Some switches cannot take part. The others still can.
  function partly(job, bad, retry) {
    const out = new Set(bad.map(x => x.device)), rest = job.ids.filter(id => !out.has(id));
    step('Not possible on every switch', `${bad.map(x => `<div class="pc-note failed" role="alert"><b>${esc(names(job, [x.device])[0])}</b>${esc(x.error)}</div>`).join('')}
      ${rest.length ? `<p>Nothing has been changed. You can go on with ${esc(list(names(job, rest)))} only.</p>` : '<p>Nothing has been changed.</p>'}
      ${retry ? '<p><button type="button" id="fab-retry">Read again</button></p>' : ''}${foot(rest.length && 'Leave out and continue')}`, () => prepare({...job, ids:rest}));
    if ($('fab-retry')) $('fab-retry').onclick = retry;
    back(job.back);
  }

  const request = (job, more) => ({topic:job.kind, remove:!!job.gone, key:job.key || '', values:job.values || {}, targets:job.ids.map(device => ({device})), ...more});
  async function review(job) {
    const mine = ++run, plans = (await api('fabric/change', request(job))).switches;
    if (!live(mine)) return;
    const bad = plans.filter(p => p.error);
    if (bad.length) return partly(job, bad);
    const first = plans[0].plan, all = plans.length;
    // The same sentence once, with the switches it is about.
    const said = new Map();
    for (const p of plans) for (const w of p.plan.warnings) said.set(w, [...(said.get(w) || []), p.name]);
    const same = plans.every(p => p.plan.lines.join() === first.lines.join());
    const f = step(first.title, `<p>On <b>${esc(plans.map(p => p.name).join(', '))}</b></p>
      <table class="pc-changes"><tbody>${first.changes.map(c => `<tr><th>${esc(c.label)}</th><td>${esc(job.gone ? c.before : c.after)}</td></tr>`).join('')}</tbody></table>
      ${[...said].map(([w, who]) => `<div class="pc-note warn">${who.length < all ? `<b>${esc(list(who))}</b>` : ''}${esc(w)}</div>`).join('')}
      ${[...new Set(plans.map(p => p.plan.undo_note).filter(Boolean))].map(n => `<p class="pc-hint">${esc(n)}</p>`).join('')}
      <details class="pc-more"><summary>Show commands</summary>${(same ? [plans[0]] : plans).map(p => `${same ? '' : `<p><b>${esc(p.name)}</b></p>`}<pre>${esc(p.plan.lines.join('\n'))}</pre>`).join('')}</details>
      ${job.can_save ? '<label class="pc-check"><input type="checkbox" name="save" checked><span>Save to startup, so it survives a restart</span></label>' : ''}
      ${job.approval ? '<label>Reason for the approver<input name="reason" maxlength="300" autocomplete="off" placeholder="Optional"></label>' : ''}
      ${plans.some(p => p.plan.needs_confirm) ? '<label class="pc-check pc-confirm"><input type="checkbox" name="confirm" required><span>I have read this and want to continue</span></label>' : ''}
      ${foot(job.approval ? 'Send for approval' : (job.gone ? 'Remove' : 'Add') + ` on ${plural(all, 'switch', 'switches')}`)}`, async v => {
      const sent = (await api('fabric/change', request(job, {targets:plans.map(p => ({device:p.device, approve:p.plan.digest})), confirm:true, save:!!v.save, reason:(v.reason || '').trim()}))).switches;
      await applied(job, sent);
    });
    back(job.back);
    f.closest('dialog').scrollTop = 0;
  }

  async function applied(job, sent) {
    const mine = ++run, refused = sent.filter(s => s.error);
    if (sent.some(s => s.asked)) {
      approvalsView.refresh();
      step('Sent for approval', `<div class="pc-note ok" role="status">A second administrator decides under Configuration › Approvals. Nothing is sent to a switch before that.</div>${refused.map(x => `<div class="pc-note failed"><b>${esc(names(job, [x.device])[0])}</b>${esc(x.error)}</div>`).join('')}${foot('', 'Close')}`);
      return back(shut);
    }
    const errors = Object.fromEntries(refused.map(x => [x.device, x.error]));
    const how = s => errors[s.device] || s.error ? ['failed', errors[s.device] || s.error] : busy(s) || !s.job ? ['busy', 'Sending it, then reading it back…']
      : s.job.state === 'done' ? ['ok', s.job.message] : [s.job.code === 'undoing' ? 'busy' : 'failed', s.job.message];
    const draws = found => step(job.title + '…', `<p>You can close this. The switches go on, and the page shows the result.</p>${rows(job, found, how)}`);
    try {
      const found = await follow(job, mine, sent.map(s => ({...s, job:s.job || {state:'queued'}})), draws);
      if (!found) return;
      sync().catch(() => {});
      again();
      const failed = found.filter(s => how(s)[0] !== 'ok').map(s => s.device);
      const next = !failed.length && job.then;
      step(failed.length ? failed.length === job.ids.length ? 'This did not work' : `Done on ${job.ids.length - failed.length} of ${job.ids.length} switches` : 'Done',
        `${rows(job, found, how)}${failed.length && failed.length < job.ids.length ? '<p class="pc-hint">The others keep the change. The page shows which switches have it.</p>' : ''}${foot(failed.length ? 'Try again there' : next && 'Go on with the network', 'Close')}`,
        failed.length ? () => prepare({...job, ids:failed}, true) : next || undefined);
      back(shut);
    } catch (error) { if (live(mine)) stopped(job, error.message, () => prepare(job, true)) }
  }

  return {page:show};
})();
operationsPages.fabric = fabricView.page;
