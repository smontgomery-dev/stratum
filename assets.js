'use strict';

// Administration › Lifecycle (assets.py): when the vendor stops supporting each model,
// and which warranty or support contract covers each device. Dates come from the vendors'
// notices or are typed in here. Nothing on this page changes a device.
const assetView = (() => {
  const {esc, field, panel, action} = opUI;
  const rows = 50;
  const state = {tab:'devices', show:'all', site:'', q:'', start:0, note:''};
  let shown = null;
  const plural = (n, one, many = one + 's') => `${formatCount(n)} ${n === 1 ? one : many}`;
  const again = () => { $('operations-view').assetKey = null; return showOperation() };
  // Contracts and model dates count for the whole organization.
  const orgAdmin = () => admin && !currentUser.scope;
  const written = iso => { const [y, m, d] = iso.split('-').map(Number); return new Date(y, m - 1, d).toLocaleDateString(undefined, {year:'numeric', month:'short', day:'numeric'}) };
  const left = (iso, today) => Math.round((Date.parse(iso) - Date.parse(today)) / 86400000);
  function span(days) {
    const n = Math.abs(days);
    if (!n) return 'today';
    const text = n < 60 ? plural(n, 'day') : n < 730 ? plural(Math.round(n / 30.4), 'month') : plural(Math.round(n / 365.25), 'year');
    return days < 0 ? text + ' ago' : 'in ' + text;
  }
  const chip = (tone, text) => `<span class="badge ${tone}">${esc(text)}</span>`;
  const sub = text => text ? `<small class="port-sub">${text}</small>` : '';
  const HARDWARE = {ended:['error', 'Support ended'], security_ended:['error', 'No security fixes'], ending:['partial', 'Ends within a year'], supported:['online', 'Supported']};
  const COVER = {covered:['online', 'Covered'], soon:['partial', 'Ending soon'], ended:['error', 'Not covered'], check:['partial', 'Check serial'], planned:['pending', 'Starts later']};
  const CONTRACT = {ok:['online', 'In force'], soon:['partial', 'Ending soon'], ended:['error', 'Ended'], check:['partial', 'Enter new end date'], planned:['pending', 'Starts later']};

  // ------------------------------------------------------------ pieces

  function hardware(d, today) {
    const h = d.hardware, s = d.hardware_state;
    if (!h || !s) return `<span class="muted">${d.model ? 'No date known' : 'Model not reported'}</span>`;
    const end = h.support || h.security;
    return chip(...HARDWARE[s]) + sub(`${s === 'security_ended' && h.support ? 'Support until ' : ''}${esc(written(end))} · ${span(left(end, today))}`);
  }
  function coverage(d, today) {
    if (d.coverage === 'none') return '<span class="muted">Nothing entered</span>';
    const lines = [], entered = x => x.check ? [`Entered for serial ${esc(x.serial)}`] : [];
    if (d.asset.warranty_end) lines.push(`${esc(d.asset.warranty || 'Warranty')} ${left(d.asset.warranty_end, today) < 0 ? 'ended' : 'until'} ${esc(written(d.asset.warranty_end))}`, ...entered(d.asset));
    for (const c of d.contracts) lines.push(`${esc(c.name)} ${c.state === 'ended' ? 'ended' : 'until'} ${esc(written(c.ends))}`, ...entered(c));
    let [tone, text] = COVER[d.coverage];
    if (d.coverage === 'check' && !d.asset.check && !d.contracts.some(c => c.check)) text = 'Check renewal';
    return chip(tone, text) + lines.map(sub).join('');
  }
  const source = m => !m.dates ? '—' : m.dates.typed ? `Entered here${m.dates.source ? ` · <a href="${esc(m.dates.source)}" target="_blank" rel="noopener noreferrer">Source</a>` : ''}`
    : `<a href="${esc(m.dates.source)}" target="_blank" rel="noopener noreferrer">Vendor notice</a>`;
  const when = {contract:x => x.renews ? 'Contract renews itself' : 'Contract ends', warranty:() => 'Warranty ends', support:() => 'Vendor support ends', security:() => 'Security fixes end'};

  function coming(data) {
    const list = data.coming, first = list.slice(0, 8);
    if (!list.length) return '';
    const line = x => `<li><time datetime="${esc(x.date)}">${esc(written(x.date))}</time><span><b>${esc(x.title)}</b><small>${when[x.kind](x)}${x.kind === 'warranty' && x.devices > 1 ? '' : x.device ? '' : ` · ${plural(x.devices, 'device')}`}</small></span><em>${span(x.days)}</em></li>`;
    return `<section class="panel"><div class="panel-title"><h2>Next 12 months</h2></div><ol class="asset-next">${first.map(line).join('')}</ol>
      ${list.length > 8 ? `<details class="asset-rest"><summary>${plural(list.length - 8, 'more date')}</summary><ol class="asset-next">${list.slice(8, 200).map(line).join('')}</ol></details>` : ''}</section>`;
  }

  // ------------------------------------------------------------ page

  const FILTERS = {all:['All', () => true], attention:['Needs attention', d => d.attention], uncovered:['No coverage', d => ['none', 'ended'].includes(d.coverage)], undated:['No support date', d => !d.hardware_state]};
  const TABS = {devices:'Devices', models:'Models', contracts:'Contracts'};

  function deviceList(data, words) {
    const list = data.devices.filter(d => FILTERS[state.show][1](d) && words([d.name, d.model, d.serial, d.site, d.asset.warranty, ...d.contracts.map(c => c.name)]));
    if (state.start >= list.length) state.start = 0;
    const part = list.slice(state.start, state.start + rows);
    const cells = part.map(d => [
      `<button class="link" data-open="${esc(d.id)}">${esc(d.name)}</button>${sub(esc(d.site))}`,
      `${esc(d.model || '—')}${sub(d.serial ? `<span class="mono">${esc(d.serial)}</span>` : 'No serial number reported')}`,
      hardware(d, data.today), coverage(d, data.today),
      ...(admin ? [`<button type="button" data-dates="${esc(d.id)}">Edit</button>`] : [])]);
    return `<div class="wclient-tools">${search('Name, model, serial or contract')}${sitePick(data)}
        <div class="segmented" role="group" aria-label="Show">${Object.entries(FILTERS).map(([k, [t]]) => `<button type="button" data-show="${k}" aria-pressed="${state.show === k}">${t}</button>`).join('')}</div></div>
      <p class="wclient-meta" role="status">${esc(state.note || plural(list.length, 'device'))}</p>
      ${cells.length ? `<div class="ip-table">${table(['Device', 'Model', 'Vendor support', 'Warranty and contracts', ...(admin ? ['Change'] : [])], cells)}</div>`
        : data.devices.length ? empty('search', 'No device matches', 'Try another search or filter.') : empty('switch', 'No devices yet', 'Add a device first. Its model and serial number are read at the first poll.')}
      <div class="discovery-foot" ${list.length > rows ? '' : 'hidden'}><small>${state.start + 1}–${Math.min(state.start + rows, list.length)} of ${formatCount(list.length)}</small>
        <button data-step="-1" ${state.start ? '' : 'disabled'}>Previous</button><button data-step="1" ${state.start + rows < list.length ? '' : 'disabled'}>Next</button></div>`;
  }
  function modelList(data, words) {
    const list = data.models.map((m, n) => [m, n]).filter(([m]) => words([m.model, m.vendor, m.dates?.name]));
    const cell = iso => iso ? esc(written(iso)) : '—';
    const cells = list.map(([m, n]) => [`${esc(m.model)}${sub(esc(m.vendor || ''))}`, formatCount(m.devices),
      m.state ? chip(...HARDWARE[m.state]) : '<span class="muted">No date known</span>',
      cell(m.dates?.sale), cell(m.dates?.security || m.dates?.support), cell(m.dates?.support), source(m),
      ...(orgAdmin() ? [`<button type="button" data-model="${n}">${m.dates ? 'Change' : 'Add dates'}</button>`] : [])]);
    return `<div class="wclient-tools">${search('Model or vendor')}</div>
      <p class="wclient-meta" role="status">${esc(state.note || `Stratum knows published dates for many Cisco, Meraki, Arista, Aruba and Palo Alto Networks models, checked ${written(data.reviewed)}. “No date known” does not mean supported: look it up and add it.`)}</p>
      ${cells.length ? `<div class="ip-table">${table(['Model', 'Devices', 'State', 'End of sale', 'Last security fixes', 'End of support', 'Source', ...(orgAdmin() ? ['Change'] : [])], cells)}</div>` : empty('search', 'No model matches', 'Models show here after the first poll of a device.')}`;
  }
  function contractList(data, words) {
    const list = data.contracts.filter(c => words([c.name, c.vendor, c.number, c.note]));
    const cells = list.map(c => [`<b>${esc(c.name)}</b>${sub(esc([c.vendor, c.number].filter(Boolean).join(' · ')))}${sub(esc(c.note || ''))}`,
      chip(...CONTRACT[c.state]), `${esc(written(c.ends))}${sub(`${span(left(c.ends, data.today))}${c.renews ? ' · renews itself' : ''}`)}`,
      `${formatCount(c.devices)}${c.swapped ? sub(`${formatCount(c.swapped)} with a new serial number`) : ''}`,
      ...(orgAdmin() ? [`<button type="button" data-contract="${esc(c.id)}">Change</button>`] : [])]);
    return `<div class="wclient-tools">${search('Contract, vendor or number')}${orgAdmin() ? `<button type="button" class="primary" data-contract="">${icon('plus')}Add contract</button>` : ''}</div>
      <p class="wclient-meta" role="status">${esc(state.note || plural(list.length, 'contract'))}</p>
      ${cells.length ? `<div class="ip-table">${table(['Contract', 'State', 'Ends', 'Devices', ...(orgAdmin() ? ['Change'] : [])], cells)}</div>`
        : data.contracts.length ? empty('search', 'No contract matches', 'Try another search.') : empty('archive', 'No contracts yet', orgAdmin() ? 'Add a support contract and choose the devices it covers.' : 'An organization administrator can add support contracts.')}`;
  }
  const search = hint => `<div class="field filter">${icon('search')}<input id="asset-search" type="search" maxlength="120" autocomplete="off" value="${esc(state.q)}" aria-label="Search" placeholder="${hint}"></div>`;
  const sitePick = data => data.sites.length > 1 ? `<select data-site aria-label="Site"><option value="">All sites</option>${opUI.options(data.sites, state.site)}</select>` : '';

  function draw(root, data) {
    const q = state.q.trim().toLowerCase(), words = parts => !q || parts.join(' ').toLowerCase().includes(q);
    const count = test => data.devices.filter(test).length;
    const tile = (label, value, weak) => `<div class="metric ${weak && value ? 'weak' : ''}"><span>${label}</span><strong>${formatCount(value)}</strong></div>`;
    root.innerHTML = `<div class="ipam assets"><section class="panel"><div class="wclient-stats">
        ${tile('Past vendor support', count(d => ['ended', 'security_ended'].includes(d.hardware_state)), true)}${tile('Support ends within a year', count(d => d.hardware_state === 'ending'), true)}
        ${tile('Coverage ending or to check', count(d => ['soon', 'check'].includes(d.coverage)), true)}${tile('No coverage', count(d => ['none', 'ended'].includes(d.coverage)))}</div></section>
      ${coming(data)}
      <section class="panel"><div class="panel-title"><div class="segmented" role="group" aria-label="List">${Object.entries(TABS).map(([k, t]) => `<button type="button" data-tab="${k}" aria-pressed="${state.tab === k}">${t}</button>`).join('')}</div>
        <span class="asset-files">${admin ? '<button type="button" data-import>Import CSV</button>' : ''}<button type="button" data-csv>${icon('download')}Export CSV</button></span></div>
      ${{devices:deviceList, models:modelList, contracts:contractList}[state.tab](data, words)}</section></div>`;
    const redraw = () => draw(root, data);
    on(root, '[data-tab]', b => { Object.assign(state, {tab:b.dataset.tab, q:'', start:0, note:''}); redraw() });
    on(root, '[data-show]', b => { Object.assign(state, {show:b.dataset.show, start:0, note:''}); redraw() });
    on(root, '[data-step]', b => { state.start += Number(b.dataset.step) * rows; redraw() });
    on(root, '[data-open]', b => inspect(b.dataset.open));
    on(root, '[data-dates]', b => edit(data.devices.find(d => d.id === b.dataset.dates), () => again()));
    on(root, '[data-model]', b => editModel(data.models[Number(b.dataset.model)]));
    on(root, '[data-contract]', b => editContract(data, data.contracts.find(c => c.id === b.dataset.contract)));
    on(root, '[data-import]', () => importFile());
    on(root, '[data-csv]', () => exportFile(data));
    const pick = root.querySelector('[data-site]');
    if (pick) pick.onchange = () => { Object.assign(state, {site:pick.value, start:0, note:''}); again() };
    const input = root.querySelector('#asset-search');
    input.oninput = () => {
      const at = input.selectionStart;
      Object.assign(state, {q:input.value, start:0, note:''});
      redraw();
      const next = root.querySelector('#asset-search');
      next.focus(); next.setSelectionRange(at, at);
    };
  }
  function on(root, selector, run) { for (const el of root.querySelectorAll(selector)) el.onclick = () => run(el) }

  // ------------------------------------------------------------ changes

  const dateField = (name, label, value = '', needed = false) => `<label>${label}<input type="date" name="${name}" min="1990-01-01" max="2100-12-31" value="${esc(value || '')}" ${needed ? 'required' : ''}></label>`;
  const textField = (name, label, value = '') => field(name, label, null, value || '', true);

  function edit(d, done) {
    const a = d.asset, moved = a.check ? `<p class="alert">This was entered for serial number ${esc(a.serial)}. The device now reports ${esc(d.serial)}. Save it only if it is right for the new hardware.</p>` : '';
    panel(`Warranty of ${d.name}`, `${moved}<p>${esc([d.model, d.serial && 'Serial ' + d.serial].filter(Boolean).join(' · ') || 'Model and serial number were not reported.')}</p>
      ${dateField('purchased', 'Bought on', a.purchased)}${dateField('warranty_end', 'Warranty ends', a.warranty_end)}${textField('warranty', 'Kind of warranty, for example Next business day', a.warranty)}${textField('note', 'Note', a.note)}
      <p>Clear every field to remove it. Support contracts are under Administration › Lifecycle › Contracts.</p>` + action('Save', true), async v => {
      await api('lifecycle/devices/' + encodeURIComponent(d.id), v);
      $('guide').close();
      state.note = `${d.name} saved.`;
      await done();
    });
  }
  function editModel(m) {
    const typed = m.dates?.typed, v0 = m.dates || {};
    const form = panel(`Support dates of ${m.model}`, `<p>These count for ${plural(m.devices, 'device')} of this model in your organization${m.dates && !typed ? ' and replace the vendor’s dates below' : ''}.</p>
      ${dateField('sale', 'End of sale', v0.sale)}${dateField('security', 'Last security fixes, if the vendor gives another date', v0.security)}${dateField('support', 'End of support', v0.support)}
      <label>Where you found it<input type="url" name="source" maxlength="500" placeholder="https://…" value="${esc(v0.source || '')}"></label>
      ${action('Save', true)}${typed ? '<button type="button" data-clear>Remove my dates</button>' : ''}`, async v => {
      await api('lifecycle/models', {model:m.model, ...v});
      $('guide').close(); state.note = `${m.model} saved.`; again();
    });
    on(form, '[data-clear]', async b => {
      b.disabled = true;
      try { await api('lifecycle/models', {model:m.model}); $('guide').close(); state.note = `Your dates for ${m.model} are removed.`; again() }
      catch (error) { form.querySelector('[role=alert]').textContent = error.message; b.disabled = false }
    });
  }
  async function editContract(narrow, c) {
    // The list on the page can be narrowed to a site. A contract is saved with every device it covers.
    let data = narrow;
    if (state.site) {
      try { data = await api('lifecycle') } catch (error) { state.note = error.message; return again() }
      c = c && data.contracts.find(x => x.id === c.id);
    }
    const chosen = new Set(c ? data.devices.filter(d => d.contracts.some(x => x.id === c.id)).map(d => d.id) : []);
    const swapped = c ? data.devices.filter(d => d.contracts.some(x => x.id === c.id && x.check)) : [];
    const form = panel(c ? `Change ${c.name}` : 'Add support contract', `${swapped.length ? `<p class="alert">${esc(swapped.slice(0, 5).map(d => d.name).join(', '))}${swapped.length > 5 ? ` and ${swapped.length - 5} more` : ''} ${swapped.length === 1 ? 'has' : 'have'} a new serial number. Tell the vendor, or clear the device below. Saving confirms the new serial number is covered.</p>` : ''}
      ${field('name', 'Name', null, c?.name || '')}${textField('vendor', 'Vendor or reseller', c?.vendor)}${textField('number', 'Contract number', c?.number)}
      ${dateField('starts', 'Starts', c?.starts)}${dateField('ends', 'Ends', c?.ends, true)}
      <label>Tell me this many days before<input type="number" name="notice" min="1" max="730" required value="${c?.notice || 90}"></label>
      <label class="inline"><input type="checkbox" name="renews" ${c?.renews ? 'checked' : ''}> Renews itself unless it is cancelled</label>${textField('note', 'Note', c?.note)}
      <fieldset class="asset-pick"><legend>Devices it covers <b data-count></b></legend><input type="search" data-find aria-label="Find a device" placeholder="Find by name, model, serial or site"><div data-list></div>
        <div class="op-row"><button type="button" data-all>Choose all shown</button><button type="button" data-none>Clear all shown</button></div></fieldset>
      ${action('Save', true)}${c ? '<button type="button" class="danger" data-remove>Delete contract</button>' : ''}`, async v => {
      await api('lifecycle/contracts', {id:c?.id || '', name:v.name, vendor:v.vendor, number:v.number, note:v.note, starts:v.starts, ends:v.ends, notice:Number(v.notice), renews:!!v.renews, devices:[...chosen]});
      $('guide').close(); state.note = `${v.name} saved.`; again();
    });
    const find = form.querySelector('[data-find]'), list = form.querySelector('[data-list]');
    const matching = () => { const q = find.value.trim().toLowerCase(); return data.devices.filter(d => !q || [d.name, d.model, d.serial, d.site].join(' ').toLowerCase().includes(q)) };
    const show = () => {
      const all = matching();
      form.querySelector('[data-count]').textContent = `(${formatCount(chosen.size)})`;
      list.innerHTML = all.slice(0, 100).map(d => `<label class="inline"><input type="checkbox" value="${esc(d.id)}" ${chosen.has(d.id) ? 'checked' : ''}> <span>${esc(d.name)}<small>${esc([d.model, d.serial, d.site].filter(Boolean).join(' · '))}</small></span></label>`).join('')
        + (all.length > 100 ? `<p>${formatCount(all.length - 100)} more. Search to narrow the list. The buttons below count for all ${formatCount(all.length)}.</p>` : all.length ? '' : '<p>No device matches.</p>');
    };
    find.oninput = show;
    // Enter in the search field must not save the contract.
    find.onkeydown = e => { if (e.key === 'Enter') e.preventDefault() };
    list.onchange = e => { chosen[e.target.checked ? 'add' : 'delete'](e.target.value); form.querySelector('[data-count]').textContent = `(${formatCount(chosen.size)})` };
    on(form, '[data-all]', () => { for (const d of matching()) chosen.add(d.id); show() });
    on(form, '[data-none]', () => { for (const d of matching()) chosen.delete(d.id); show() });
    on(form, '[data-remove]', async () => {
      if (!confirm(`Delete ${c.name}? Its ${plural(chosen.size, 'device')} will no longer show as covered by it.`)) return;
      try { await api(`lifecycle/contracts/${encodeURIComponent(c.id)}/remove`, {}); $('guide').close(); state.note = `${c.name} deleted.`; again() }
      catch (error) { form.querySelector('[role=alert]').textContent = error.message }
    });
    show();
  }

  // ------------------------------------------------------------ files

  function importFile() {
    let text = '', ready = false;
    const form = panel('Import warranties and contracts', `<p>Choose a CSV file. Its first row names the columns: <b>Serial</b> or <b>Device</b>, and any of <b>Purchased</b>, <b>Warranty end</b>, <b>Warranty</b>, <b>Contract</b> and <b>Note</b>. Export CSV gives you a file to fill in.</p>
      <p>Empty cells change nothing. A contract must exist here first.</p>
      <label>File<input type="file" name="file" accept=".csv,.txt,text/csv" required></label>
      <label data-order hidden>Dates such as 03/04/2027 are written<select name="order"><option value="">Choose…</option><option value="mdy">Month first (March 4)</option><option value="dmy">Day first (3 April)</option></select></label>
      <div data-result role="status"></div>${action('Check file', true)}`, async v => {
      const r = await api('lifecycle/import', {text, order:v.order || '', apply:ready});
      if (r.applied) { $('guide').close(); state.note = `${plural(r.ready, 'device')} updated.`; return again() }
      form.querySelector('[data-order]').hidden = !r.ask_order && !v.order;
      ready = !r.ask_order && r.ready > 0;
      form.querySelector('[data-result]').innerHTML = r.ask_order ? '<p>Say how the dates in this file are written, then check it again.</p>'
        : `<p><b>${plural(r.ready, 'device')} ready</b>: ${formatCount(r.warranties)} with warranty details, ${formatCount(r.contracts)} for a contract.</p>
          ${r.problems.length ? `<p>${plural(r.problems.length + r.more_problems, 'row')} will be left out:</p><ul class="asset-problems">${r.problems.map(p => `<li>Row ${p.line}, ${esc(p.device || 'no name')}: ${esc(p.why)}</li>`).join('')}</ul>` : ''}`;
      form.querySelector('[type=submit]').textContent = ready ? `Import ${plural(r.ready, 'device')}` : 'Check file';
    });
    const reset = () => { ready = false; form.querySelector('[data-result]').textContent = ''; form.querySelector('[type=submit]').textContent = 'Check file' };
    form.elements.order.onchange = reset;
    form.elements.file.onchange = async e => {
      reset(); text = '';
      const file = e.target.files[0];
      if (!file) return;
      if (file.size > 2000000) { form.querySelector('[role=alert]').textContent = 'The file is larger than 2 MB.'; e.target.value = ''; return }
      form.querySelector('[role=alert]').textContent = '';
      text = await file.text();
    };
  }
  function exportFile(data) {
    // A leading =, +, - or @ would run as a formula in a spreadsheet.
    const cell = v => { const s = String(v ?? ''); return `"${(/^[=+\-@\t\r]/.test(s) ? "'" + s : s).replaceAll('"', '""')}"` };
    const lines = [['Device', 'Site', 'Model', 'Serial', 'End of sale', 'Last security fixes', 'End of support', 'Purchased', 'Warranty', 'Warranty end', 'Contract', 'Contract end', 'Note'],
      ...data.devices.map(d => [d.name, d.site, d.model, d.serial, d.hardware?.sale, d.hardware?.security || d.hardware?.support, d.hardware?.support, d.asset.purchased, d.asset.warranty, d.asset.warranty_end, d.contracts[0]?.name, d.contracts[0]?.ends, d.asset.note])];
    const link = document.createElement('a');
    link.href = URL.createObjectURL(new Blob(['\ufeff' + lines.map(l => l.map(cell).join(',')).join('\r\n')], {type:'text/csv'}));
    link.download = `lifecycle-${data.today}.csv`;
    link.click();
    setTimeout(() => URL.revokeObjectURL(link.href), 1000);
  }

  // ------------------------------------------------------------ on the device page

  async function detail(d) {
    const el = $('asset-state');
    if (el.dataset.device !== d.id) { el.hidden = true; el.dataset.device = d.id; el.markup = '' }
    if (preview()) return;
    let x;
    try { x = await api('lifecycle/devices/' + encodeURIComponent(d.id)) } catch { return }
    if (selected !== d.id) return;
    const today = new Date().toISOString().slice(0, 10);
    const markup = `<dl><div><dt>Vendor support</dt><dd>${hardware(x, today)}</dd></div><div><dt>Warranty and contracts</dt><dd>${coverage(x, today)}</dd></div></dl>${admin ? '<button type="button" data-dates>Edit warranty</button>' : ''}`;
    el.hidden = false;
    if (el.markup === markup) return;
    el.markup = markup; el.innerHTML = markup;
    on(el, '[data-dates]', () => edit(x, () => { state.note = ''; return detail(d) }));
  }

  async function show(root, current) {
    if (preview()) { root.innerHTML = '<h2>Lifecycle</h2><p>This page needs the Stratum server, which keeps support dates, warranties and contracts.</p>'; return }
    if (root.assetTenant !== tenant) { Object.assign(state, {show:'all', site:'', q:'', start:0, note:''}); root.assetTenant = tenant; root.assetKey = null }
    if (!root.children.length) root.innerHTML = `<section class="panel">${empty('activity', 'Reading support dates', 'Comparing models, warranties and contracts.')}</section>`;
    const site = state.site;
    let data;
    try { data = await api('lifecycle?site=' + encodeURIComponent(site)) }
    catch (error) {
      if (!current()) return;
      root.innerHTML = `<section class="panel">${empty('warning', 'Support dates are unavailable', error.message)}</section>`; root.assetKey = null;
      return;
    }
    if (!current() || site !== state.site) return;
    const key = JSON.stringify([admin, state, data]);
    if (key === root.assetKey && root.children.length) return;
    // Typing in the search field is not interrupted by the regular refresh.
    if (shown && root.children.length && document.activeElement?.id === 'asset-search' && JSON.stringify(shown) === JSON.stringify(data)) return;
    root.assetKey = key; shown = data;
    const focus = document.activeElement?.id === 'asset-search' && document.activeElement.selectionStart;
    draw(root, data);
    if (focus !== false) { $('asset-search').focus(); $('asset-search').setSelectionRange(focus, focus) }
  }
  return {page:show, detail};
})();
operationsPages.lifecycle = assetView.page;
