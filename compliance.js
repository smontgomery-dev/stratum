'use strict';

// Configuration › Compliance: baselines, which devices drifted from them, and for one
// device what differs with lines to paste. Nothing is sent to a device (compliance.py).
// See docs/compliance.md.
const complianceView = (() => {
  const {esc, panel, action} = opUI;
  const state = {device:'', show:'all', q:'', note:'', timer:0};
  const states = {ok:['online','Meets baseline'], drifted:['error','Drifted'], failing:['partial','Does not meet it'], partial:['pending','Not fully checked'],
    waiting:['pending','Comparing'], nobackup:['muted','No backup yet'], unreadable:['stale','Backup unreadable'], none:['muted','No baseline']};
  const marks = {pass:['online','Pass'], fail:['error','Fail'], unknown:['pending',"Can't tell"], na:['muted','Not applicable']};
  const badge = ([tone, text]) => `<span class="badge ${tone}">${text}</span>`;
  const plural = (n, one) => `${formatCount(n)} ${one}${n === 1 ? '' : 's'}`;
  const label = p => platformRegistry[p]?.label || p;
  const list = names => names.slice(0, 3).join(', ') + (names.length > 3 ? ` and ${names.length - 3} more` : '');
  const again = () => { const root = $('operations-view'); root.key = null; return showOperation() };

  function covers(b) {
    const where = b.everywhere ? 'All sites' : list(b.sites);
    return where + ' · ' + (b.platforms.length ? list(b.platforms.map(label)) : 'All platforms');
  }

  // ---------------------------------------------------------- baseline form

  const wants = (key, kind, o) => kind === 'servers' ? `<label>Servers, one per line<textarea name="${key}.values" rows="2" placeholder="Any server counts when this is empty">${esc((o.values || []).join('\n'))}</textarea></label>
      <label class="inline"><input type="checkbox" name="${key}.only" ${o.only ? 'checked' : ''}> No other servers</label>`
    : kind === 'minutes' ? `<label>Close after at most (minutes)<input type="number" name="${key}.minutes" min="1" max="1440" value="${o.minutes || 15}"></label>`
    : kind === 'text' ? `<label>Text it must contain<input name="${key}.text" maxlength="500" value="${esc(o.text || '')}" placeholder="Any banner counts when this is empty"></label>` : '';

  function lineRow(line, platforms) {
    const one = line.platforms?.length === 1 ? line.platforms[0] : '';
    return `<fieldset class="own-line" data-platforms="${esc(JSON.stringify(line.platforms || []))}"><select data-line="mode" aria-label="Rule"><option value="require">Must have</option><option value="forbid" ${line.mode === 'forbid' ? 'selected' : ''}>Must not have</option></select>
      <input data-line="text" maxlength="300" value="${esc(line.text || '')}" placeholder="no ip source-route" aria-label="Line">
      <input data-line="under" maxlength="200" value="${esc(line.under || '')}" placeholder="Under, such as interface Gi* (optional)" aria-label="Under this heading">
      <select data-line="platform" aria-label="Platform"><option value="">${line.platforms?.length > 1 ? 'Chosen platforms' : 'Every platform'}</option>${platforms.map(p => `<option value="${p}" ${p === one ? 'selected' : ''}>${esc(label(p))}</option>`).join('')}</select>
      <button type="button" data-drop aria-label="Remove this line">Remove</button></fieldset>`;
  }

  function edit(data, b) {
    // An administrator of single sites only sets baselines for the site being viewed.
    const names = currentUser.sites ? [currentUser.scope] : locations.map(s => s.name);
    const alone = names.length === 1;
    const groups = Object.entries(Object.groupBy(Object.entries(data.catalog), ([, c]) => c.group));
    const picked = new Set(b.sites);
    const used = [...new Set(data.devices.map(d => d.platform))];
    const platforms = data.platforms.filter(p => used.includes(p) || b.platforms.includes(p) || b.lines.some(l => l.platforms?.includes(p)));
    const form = panel(b.id ? 'Edit baseline' : 'New baseline', `<label>Name<input name="name" maxlength="80" required value="${esc(b.name)}" placeholder="Access switches"></label>
      <h3>Applies to</h3>
      ${names.length > 1 ? `<label class="inline"><input type="checkbox" name="everywhere" ${b.everywhere ? 'checked' : ''}> All sites, including new ones</label>
        <div class="pick-list" data-sites>${names.map(s => `<label class="inline"><input type="checkbox" name="site" value="${esc(s)}" ${picked.has(s) ? 'checked' : ''}> ${esc(s)}</label>`).join('')}</div>` : ''}
      ${platforms.length > 1 ? `<details ${b.platforms.length ? 'open' : ''}><summary>Only some platforms</summary><div class="pick-list">${platforms.map(p => `<label class="inline"><input type="checkbox" name="platform" value="${p}" ${b.platforms.includes(p) ? 'checked' : ''}> ${esc(label(p))}</label>`).join('')}</div></details>` : ''}
      <h3>Checks</h3>${groups.map(([group, items]) => `<h4>${esc(group)}</h4>${items.map(([key, c]) => `<div class="check-pick"><label class="inline"><input type="checkbox" name="check" value="${key}" ${b.checks[key] ? 'checked' : ''}> <span><b>${esc(c.name)}</b><small>${esc(c.why)}</small></span></label>
        ${c.option ? `<div class="check-option">${wants(key, c.option, b.checks[key] || {})}</div>` : ''}</div>`).join('')}`).join('')}
      <h3>Your own lines</h3><p><small>Exactly as they appear in a backup. * stands for anything. Backups leave out lines with passwords, keys, communities and user names, so those can't be checked.</small></p>
      <div data-lines>${b.lines.map(l => lineRow(l, platforms)).join('')}</div><button type="button" data-add>Add a line</button>
      <footer>${b.id ? '<button type="button" data-remove>Delete baseline</button>' : ''}${action('Save baseline', true)}</footer>`, async () => {
      const f = new FormData(form), checks = {};
      for (const key of f.getAll('check')) checks[key] = {
        values:(f.get(key + '.values') || '').split(/[\s,;]+/).filter(Boolean), only:f.has(key + '.only'),
        ...(f.get(key + '.minutes') ? {minutes:Number(f.get(key + '.minutes'))} : {}), text:f.get(key + '.text') || ''};
      const lines = [...form.querySelectorAll('.own-line')].map(row => {
        const of = k => row.querySelector(`[data-line=${k}]`).value.trim(), before = JSON.parse(row.dataset.platforms);
        return {mode:of('mode'), text:of('text'), under:of('under'), platforms:of('platform') ? [of('platform')] : before.length > 1 ? before : []};
      }).filter(l => l.text);
      const everywhere = f.has('everywhere');
      await api('compliance/baselines', {id:b.id || '', name:f.get('name'), everywhere, checks, lines, platforms:f.getAll('platform'),
        sites:everywhere ? [] : alone ? names : f.getAll('site')});
      $('guide').close(); state.note = 'Baseline saved.'; await again();
    });
    const sites = form.querySelector('[data-sites]'), all = form.elements.everywhere;
    const tidy = () => {
      if (sites) sites.hidden = all.checked;
      for (const box of form.querySelectorAll('[name=check]')) {
        const option = box.closest('.check-pick').querySelector('.check-option');
        if (option) option.hidden = !box.checked;
      }
    };
    form.onchange = tidy; tidy();
    form.querySelector('[data-add]').onclick = () => {
      form.querySelector('[data-lines]').insertAdjacentHTML('beforeend', lineRow({}, platforms));
      form.querySelector('.own-line:last-child [data-line=text]').focus();
    };
    form.querySelector('[data-lines]').onclick = e => e.target.closest('[data-drop]')?.closest('.own-line').remove();
    const drop = form.querySelector('[data-remove]');
    if (drop) drop.onclick = async () => {
      if (!confirm(`Delete the baseline “${b.name}”? Accepted exceptions go with it. Devices are not changed.`)) return;
      try { await api(`compliance/baselines/${encodeURIComponent(b.id)}/remove`, {}); $('guide').close(); state.note = 'Baseline deleted.'; await again() }
      catch (e) { form.querySelector('[role=alert]').textContent = e.message }
    };
  }

  const blank = () => ({id:'', name:'', everywhere:!currentUser.sites && locations.length > 1, sites:$('site').value ? [$('site').value] : [], platforms:[], lines:[], checks:{}});
  const starter = () => ({...blank(), name:'Security basics', checks:Object.fromEntries(['ntp','logging','ssh','telnet','http','timeout','banner','snmp_community'].map(k => [k, {}]))});

  function create(data) {
    const ready = data.devices.filter(d => d.stamp && (!$('site').value || d.site === $('site').value));
    const form = panel('New baseline', `<div class="lock-kinds"><label><input type="radio" name="from" value="basics" checked><span><b>Security basics</b><br><small>Time, logs, SSH only, idle timeout, a banner and no SNMP communities. You can change it on the next page.</small></span></label>
      ${ready.length ? `<label><input type="radio" name="from" value="device"><span><b>Copy a device you trust</b><br><small>Starts from the checks its newest backup meets, with its own servers and timeout.</small></span></label>` : ''}
      <label><input type="radio" name="from" value="empty"><span><b>Empty</b></span></label></div>
      ${ready.length ? `<label data-device hidden>Device<select name="device">${ready.map(d => `<option value="${esc(d.id)}">${esc(d.name)} · ${esc(d.site)}</option>`).join('')}</select></label>` : ''}
      <footer>${action('Continue', true)}</footer>`, async f => {
      if (f.from !== 'device') return edit(data, f.from === 'basics' ? starter() : blank());
      const d = ready.find(x => x.id === f.device);
      const found = await api(`devices/${encodeURIComponent(d.id)}/compliance/suggestion`);
      edit(data, {...blank(), name:`Like ${d.name}`.slice(0, 80), checks:found.checks});
    });
    form.onchange = () => { const box = form.querySelector('[data-device]'); if (box) box.hidden = form.elements.from.value !== 'device' };
  }

  // ---------------------------------------------------------- every device

  const tone = {drifted:0, failing:1, unreadable:2, partial:3, waiting:4, nobackup:5, ok:6, none:7};
  const shows = {all:() => true, bad:d => ['drifted','failing'].includes(d.state), ok:d => d.state === 'ok', rest:d => !['drifted','failing','ok'].includes(d.state)};

  function csv(rows, names) {
    const cell = v => { const s = String(v ?? ''); return '"' + (/^[=+\-@\t]/.test(s) ? "'" + s : s).replaceAll('"', '""') + '"' };
    const lines = [['Device','Site','Platform','Status','Failing checks','Baselines','Backup'], ...rows.map(d => [d.name, d.site, label(d.platform), states[d.state][1],
      d.failing.map(x => x.name).join('; '), d.baselines.map(b => names.get(b) || '').join('; '), d.stamp ? new Date(d.stamp * 1000).toISOString() : ''])];
    const link = document.createElement('a');
    link.href = URL.createObjectURL(new Blob(['\ufeff' + lines.map(r => r.map(cell).join(',')).join('\r\n')], {type:'text/csv'}));
    link.download = `compliance-${new Date().toISOString().slice(0, 10)}.csv`;
    link.click();
    setTimeout(() => URL.revokeObjectURL(link.href), 1000);
  }

  function drawAll(root, data) {
    const site = $('site').value;
    const all = data.devices.filter(d => !site || d.site === site);
    const baselines = data.baselines.filter(b => !site || b.everywhere || b.sites.includes(site));
    const names = new Map(data.baselines.map(b => [b.id, b.name]));
    const q = state.q.trim().toLowerCase();
    const shown = all.filter(d => shows[state.show](d) && (!q || [d.name, d.site, ...d.failing.map(x => x.name)].join(' ').toLowerCase().includes(q)))
      .sort((a, b) => tone[a.state] - tone[b.state] || a.site.localeCompare(b.site) || collator.compare(a.name, b.name));
    const n = s => all.filter(d => s.includes(d.state)).length;
    const tile = (text, value, color='') => `<article class="op-box"><small>${text}</small><b class="${value ? color : ''}">${formatCount(value)}</b></article>`;
    const rows = shown.map(d => [
      `<button class="link" data-open="${esc(d.id)}">${esc(d.name)}</button><small class="port-sub">${esc(d.site)} · ${esc(label(d.platform))}</small>`,
      badge(states[d.state]) + (d.counts.accepted ? `<small class="port-sub">${plural(d.counts.accepted,'accepted exception')}</small>` : ''),
      d.failing.length ? esc(list(d.failing.map(x => x.name))) : d.state === 'nobackup' ? '<button class="link" data-backups>Set up backups</button>' : '—',
      d.failing.length ? (t => `<span title="${esc(date(t))}">${ago(t)} ago</span>`)(Math.min(...d.failing.map(x => x.since))) : '—',
      d.stamp ? `<span title="${esc(date(d.stamp))}">${ago(d.stamp)} ago</span>` : '—']);
    const elsewhere = new Map();
    if (site) for (const d of data.devices) if (d.site !== site && shows.bad(d)) elsewhere.set(d.site, (elsewhere.get(d.site) || 0) + 1);
    const others = [...elsewhere].sort((a, b) => b[1] - a[1]).slice(0, 12);
    root.innerHTML = `<div id="compliance-overview">
      <p>A baseline says how devices should be configured. Every new backup is compared with it. Stratum never changes a device because of it.</p>
      ${baselines.length ? `<div class="backup-tiles">${tile('Meet their baseline', n(['ok']), 'online')}${tile('Drifted after a change', n(['drifted']), 'error')}${tile('Do not meet it yet', n(['failing']), 'partial')}${tile('No backup yet', n(['nobackup']))}</div>` : ''}
      ${others.length ? `<p>Other sites that need attention: ${others.map(([name, n]) => `<button type="button" class="link" data-other="${esc(name)}">${esc(name)}</button> (${n})`).join(', ')}</p>` : ''}
      <div class="op-row"><h2>Baselines</h2><button type="button" class="${baselines.length ? '' : 'primary'}" data-new>New baseline</button></div>
      ${baselines.map(b => `<article class="backup-version"><div><b>${esc(b.name)}</b><small>${esc(covers(b))}</small></div><small>${plural(Object.keys(b.checks).length + b.lines.length,'check')}</small>
        ${b.editable ? `<button type="button" data-edit="${esc(b.id)}">Edit</button>` : '<small>Set for the organization</small>'}</article>`).join('') || '<p>None yet. Start with the security basics or copy a device you trust.</p>'}
      <p role="status" class="backup-status">${esc(state.note)}</p>
      ${baselines.length && all.length ? `<h2>Devices</h2><div class="op-row backup-tools"><div class="segmented" role="group" aria-label="Show">${[['all','All'],['bad','Need attention'],['ok','Meet it'],['rest','Not checked']].map(([k, t]) =>
          `<button type="button" data-show="${k}" aria-pressed="${state.show === k}">${t}</button>`).join('')}</div>
          <div class="op-row"><input id="compliance-search" type="search" value="${esc(state.q)}" placeholder="Search device, site or check" aria-label="Search device, site or check"><button type="button" data-csv>Download CSV</button></div></div>
        ${data.pending ? `<p>Comparing ${plural(data.pending,'more device')}…</p>` : ''}
        ${rows.length ? table(['Device','Status','Failing checks','Since','Backup'], rows) : '<p>No device matches.</p>'}` : ''}</div>`;
    root.querySelector('[data-new]').onclick = () => create(data);
    for (const b of root.querySelectorAll('[data-edit]')) b.onclick = () => edit(data, data.baselines.find(x => x.id === b.dataset.edit));
    for (const b of root.querySelectorAll('[data-open]')) b.onclick = () => { state.device = b.dataset.open; state.note = ''; again() };
    for (const b of root.querySelectorAll('[data-other]')) b.onclick = () => { state.note = ''; $('site').value = b.dataset.other; navigate('compliance') };
    for (const b of root.querySelectorAll('[data-backups]')) b.onclick = () => navigate('backups');
    for (const b of root.querySelectorAll('[data-show]')) b.onclick = () => { state.show = b.dataset.show; drawAll(root, data) };
    const search = root.querySelector('#compliance-search');
    if (search) {
      search.oninput = () => {
        const at = search.selectionStart;
        state.q = search.value; drawAll(root, data);
        const next = root.querySelector('#compliance-search');
        next.focus(); next.setSelectionRange(at, at);
      };
      root.querySelector('[data-csv]').onclick = () => csv(shown, names);
    }
  }

  // ---------------------------------------------------------- one device

  function drawOne(root, data) {
    const {device:d, items} = data;
    const order = {fail:0, unknown:1, pass:2, na:3};
    const lines = items.filter(x => x.state === 'fail' && !x.accepted).flatMap(x => x.fix);
    const failing = items.filter(x => x.state === 'fail' && !x.accepted).length;
    root.innerHTML = `<div class="op-row"><button type="button" data-back>All devices</button><h2>${esc(d.name)}</h2></div>
      <p>${data.stamp ? `Compared with the backup of ${esc(date(data.stamp))}. <button type="button" class="link" data-backups>Backups and what changed</button>` : 'No backup yet, so there is nothing to compare. <button type="button" class="link" data-backups>Set up backups</button>'}</p>
      ${data.readable ? '' : '<p>This backup could not be compared.</p>'}${data.baselines.length ? '' : '<p>No baseline applies to this device.</p>'}
      <p role="status" class="backup-status">${esc(state.note)}</p>
      ${data.baselines.map(b => { const mine = items.map((x, i) => ({...x, i})).filter(x => x.baseline === b.id).sort((x, y) => (!!x.accepted - !!y.accepted) * (x.state === 'fail' && y.state === 'fail') || order[x.state] - order[y.state]);
        return mine.length ? `<h2>${esc(b.name)}</h2>${mine.map(x => `<article class="check-result"><div><b>${esc(x.name)}</b><p>${esc(x.words)}</p>
          ${x.state === 'fail' && !x.accepted && x.since ? `<small>${x.drifted ? 'Broken by the change backed up' : 'Failing since'} ${esc(date(x.since))}</small>` : ''}
          ${x.accepted ? `<small>Accepted by ${esc(x.accepted.by)} on ${esc(date(x.accepted.at))}: ${esc(x.accepted.reason)}</small>` : ''}
          ${x.fix.length && !x.accepted ? `<pre class="backup-text">${esc(x.fix.join('\n'))}</pre>` : ''}</div>
          ${x.accepted && x.state === 'fail' ? badge(['muted','Accepted']) : badge(marks[x.state])}
          ${x.accepted ? `<button type="button" data-undo="${x.i}">Undo</button>` : x.state === 'fail' ? `<button type="button" data-accept="${x.i}">Accept</button>` : ''}</article>`).join('')}` : '' }).join('')}
      ${lines.length ? `<div class="op-box"><h2>Lines to paste</h2><p>For ${plural(failing,'failing check')}, where Stratum knows the lines. Review them, then paste them in configuration mode. Work from the console if a line touches how you are connected. Stratum sends nothing.</p>
        <pre class="backup-text">${esc(lines.join('\n'))}</pre><button type="button" data-copy>Copy</button></div>` : ''}`;
    const base = `devices/${encodeURIComponent(d.id)}/compliance/exceptions`;
    root.querySelector('[data-back]').onclick = () => { state.device = ''; state.note = ''; again() };
    root.querySelector('[data-backups]').onclick = () => backupsView.open(d.id);
    for (const b of root.querySelectorAll('[data-accept]')) b.onclick = () => {
      const x = items[b.dataset.accept];
      panel('Accept “' + x.name + '”', `<p>${esc(d.name)} may differ from the baseline here. It no longer counts as failing and raises no alert.</p><label>Reason<input name="reason" maxlength="200" required></label>${action('Accept', true)}`, async f => {
        await api(base, {baseline:x.baseline, item:x.key, reason:f.reason});
        $('guide').close(); await again();
      });
    };
    for (const b of root.querySelectorAll('[data-undo]')) b.onclick = async () => {
      const x = items[b.dataset.undo];
      try { await api(base, {baseline:x.baseline, item:x.key}); await again() } catch (e) { root.querySelector('[role=status]').textContent = e.message }
    };
    const copy = root.querySelector('[data-copy]');
    if (copy) copy.onclick = async () => {
      try { await navigator.clipboard.writeText(lines.join('\n')); copy.textContent = 'Copied' } catch { copy.textContent = 'Select the text to copy it' }
    };
  }

  async function page(root, current) {
    clearTimeout(state.timer);
    if (preview()) { root.innerHTML = '<div id="compliance-overview"><p>Sign in to a Stratum server to compare configurations with a baseline.</p></div>'; return }
    const data = await api('compliance');
    if (!current()) return;
    const known = data.devices.find(d => d.id === state.device && (!$('site').value || d.site === $('site').value));
    if (!known) state.device = '';
    // The console refreshes on its own: only a difference draws again or reads details.
    const key = JSON.stringify([state.device, known || data, locations.map(s => s.name)]);
    if (root.key === key && root.children.length) return;
    if (known) {
      const detail = await api('devices/' + encodeURIComponent(known.id) + '/compliance');
      if (!current() || known.id !== state.device) return;
      root.key = key; drawOne(root, detail);
    } else {
      root.key = key; drawAll(root, data);
      if (data.pending) state.timer = setTimeout(() => { if (current()) showOperation() }, 1000);
    }
  }
  return {page};
})();
operationsPages.compliance = complianceView.page;
