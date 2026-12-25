'use strict';

// Configuration › Config backups: how every device's backups are doing, schedules by
// site, and for one device its versions, what changed between them and a restore plan.
// Backups are read with the device's normal poll (backups.py). See docs/config-backups.md.
const backupsView = (() => {
  const {esc, field, panel, action} = opUI;
  const state = {device:'', show:'all', q:'', picked:new Set(), note:''};
  const hours = [[0,'Off'],[1,'Every hour'],[6,'Every 6 hours'],[12,'Every 12 hours'],[24,'Every day'],[168,'Every week']];
  const every = n => hours.find(([h]) => h === n)?.[1] || `Every ${n} hours`;
  const states = {ok:['online','Backed up'], once:['muted','No schedule'], waiting:['pending','Waiting for the first backup'],
    late:['error','Overdue'], failing:['error','Failing'], offline:['stale','Device not answering'], ignored:['muted','Marked offline'], setup:['partial','Needs setup'], off:['muted','No schedule']};
  const bad = d => ['late','failing','setup','offline'].includes(d.state);
  const badge = s => `<span class="badge ${states[s][0]}">${states[s][1]}</span>`;
  const plural = (n, one) => `${formatCount(n)} ${one}${n === 1 ? '' : 's'}`;
  const amount = v => v.added == null && v.removed == null ? '' : v.added || v.removed
    ? `<span class="backup-delta"><ins>+${formatCount(v.added || 0)}</ins> <del>−${formatCount(v.removed || 0)}</del></span>` : '<span class="backup-delta">order only</span>';
  const again = () => { const root = $('operations-view'); root.key = null; return showOperation() };

  function open(id) { state.device = id; state.note = ''; navigate('backups'); }

  // ---------------------------------------------------------- every device

  function siteRow(site, data) {
    const own = data.devices.filter(d => d.site === site && d.own).length;
    const total = data.devices.filter(d => d.site === site).length;
    const now = data.policies[site] || 0;
    return `<form class="backup-site" data-site="${esc(site)}"><b>${esc(site)}</b><small>${plural(total,'device')}${own ? ` · ${own} with ${own === 1 ? 'its' : 'their'} own schedule` : ''}</small>
      <select name="hours" aria-label="Backup schedule for ${esc(site)}">${hours.map(([h, t]) => `<option value="${h}" ${h === now ? 'selected' : ''}>${t}</option>`).join('')}</select>
      <span class="op-row"><button type="submit">Save</button>${locations.length > 1 ? `<button type="submit" value="all">Save for all ${formatCount(locations.length)} sites</button>` : ''}</span></form>`;
  }

  function drawAll(root, data) {
    const site = $('site').value;
    const all = data.devices.filter(d => !site || d.site === site);
    const without = data.without.filter(d => !site || d.site === site);
    const sites = locations.map(s => s.name).filter(s => !site || s === site);
    const ids = new Set(all.map(d => d.id));
    for (const id of state.picked) if (!ids.has(id)) state.picked.delete(id);
    const week = data.now - 7 * 86400;
    const shows = {all:() => true, problem:bad, none:d => ['off','once'].includes(d.state), changed:d => d.changed > week};
    const q = state.q.trim().toLowerCase();
    const rank = d => bad(d) ? 0 : d.state === 'waiting' ? 1 : ['off','once'].includes(d.state) ? 2 : 3;
    const shown = all.filter(d => shows[state.show](d) && (!q || (d.name + ' ' + d.site).toLowerCase().includes(q)))
      .sort((a, b) => rank(a) - rank(b) || a.site.localeCompare(b.site) || collator.compare(a.name, b.name));
    const count = k => all.filter(shows[k]).length;
    const tile = (label, value, tone='') => `<article class="op-box"><small>${label}</small><b class="${tone}">${formatCount(value)}</b></article>`;
    const elsewhere = new Map();
    if (site) for (const d of data.devices) if (d.site !== site && bad(d)) elsewhere.set(d.site, (elsewhere.get(d.site) || 0) + 1);
    const others = [...elsewhere].sort((a, b) => b[1] - a[1]).slice(0, 12);
    const reasons = Object.entries(Object.groupBy(without, d => d.why));
    const rows = shown.map(d => [
      `<input type="checkbox" data-pick="${esc(d.id)}" aria-label="Select ${esc(d.name)}" ${state.picked.has(d.id) ? 'checked' : ''}>`,
      `<button class="link" data-open="${esc(d.id)}">${esc(d.name)}</button><small class="port-sub">${esc(d.site)} · ${esc(platformRegistry[d.platform]?.label || d.platform)}</small>`,
      badge(d.state) + (d.why ? `<small class="port-sub">${esc(d.why)}</small>` : ''),
      d.hours ? every(d.hours) + `<small class="port-sub">${d.own ? 'Own schedule' : "Site's schedule"}</small>` : 'Off',
      d.good ? `<span title="${esc(date(d.good))}">${ago(d.good)} ago</span>` : '—',
      d.changed ? `<span title="${esc(date(d.changed))}">${ago(d.changed)} ago</span> ${amount(d)}` : '—',
      formatCount(d.versions)]);
    root.innerHTML = `<div id="backup-overview">
      <p>Stratum reads each configuration with the device's normal poll and stores a version when something changed, encrypted and without passwords and keys.</p>
      <div class="backup-tiles">${tile('Backed up on schedule', all.filter(d => d.state === 'ok').length, 'online')}${tile('Need attention', count('problem'), count('problem') ? 'error' : '')}
        ${tile('No schedule', count('none'), count('none') ? 'partial' : '')}${tile('Changed in 7 days', count('changed'))}</div>
      ${sites.length ? `<details class="backup-sites" ${count('none') ? 'open' : ''}><summary>Schedule by site</summary>
        <p>Every device at the site follows it, including ones you add later. A schedule set on a single device stays.</p>
        ${sites.map(s => siteRow(s, data)).join('')}</details>` : ''}
      ${others.length ? `<p>Other sites that need attention: ${others.map(([name, n]) => `<button type="button" class="link" data-other="${esc(name)}">${esc(name)}</button> (${n})`).join(', ')}</p>` : ''}
      ${all.length ? `<div class="op-row backup-tools"><div class="segmented" role="group" aria-label="Show">${[['all','All'],['problem','Need attention'],['none','No schedule'],['changed','Changed']].map(([k, t]) =>
          `<button type="button" data-show="${k}" aria-pressed="${state.show === k}">${t}</button>`).join('')}</div>
          <input id="backup-search" type="search" value="${esc(state.q)}" placeholder="Search device or site" aria-label="Search device or site"></div>
        <div class="op-row backup-bulk" ${state.picked.size ? '' : 'hidden'}><b></b><select aria-label="Schedule for the selected devices"><option value="site">Site's schedule</option>${hours.map(([h, t]) => `<option value="${h}">${t}</option>`).join('')}</select>
          <button type="button" data-bulk="schedule">Set schedule</button><button type="button" data-bulk="capture">Back up now</button></div>
        <p role="status" class="backup-status">${esc(state.note)}</p>
        ${rows.length ? table(['Select','Device','Status','Schedule','Last backup','Last change','Versions'],rows) : '<p>No device matches.</p>'}`
        : '<p>No device here can be backed up yet. Add a switch, wireless controller or FortiGate.</p>'}
      ${reasons.length ? `<details><summary>${plural(without.length,'device')} without backups of their own</summary>${reasons.map(([why, list]) =>
        `<p><b>${esc(why)}</b><br>${list.slice(0,40).map(d => esc(d.name)).join(', ')}${list.length > 40 ? ` and ${list.length - 40} more` : ''}</p>`).join('')}</details>` : ''}</div>`;

    // table() repeats its headings on every cell for phones, so the box goes in afterwards.
    const first = root.querySelector('#backup-overview th');
    if (first) first.innerHTML = '<input type="checkbox" id="backup-pick-all" aria-label="Select all shown">';
    const status = root.querySelector('.backup-status');
    const say = text => { state.note = text; if (status) status.textContent = text; };
    const send = async (path, body, words) => {
      try { await api(path, body); say(words); await again() } catch (e) { if (status) say(e.message); else alert(e.message) }
    };
    for (const b of root.querySelectorAll('[data-open]')) b.onclick = () => { state.device = b.dataset.open; state.note = ''; again() };
    for (const b of root.querySelectorAll('[data-show]')) b.onclick = () => { state.show = b.dataset.show; drawAll(root, data) };
    for (const f of root.querySelectorAll('.backup-site')) f.onsubmit = e => {
      e.preventDefault();
      const n = Number(f.elements.hours.value), name = f.dataset.site;
      const words = n ? every(n).toLowerCase() : 'schedule off';
      if (e.submitter?.value !== 'all') return send('backups/policy', {site:name, hours:n}, `${name}: ${words}.`);
      if (confirm(`Set the backup schedule of all ${locations.length} sites to “${every(n)}”? Schedules set on single devices stay.`))
        send('backups/policy', {site:'', hours:n}, `All sites: ${words}.`);
    };
    for (const b of root.querySelectorAll('[data-other]')) b.onclick = () => { state.note = ''; $('site').value = b.dataset.other; navigate('backups') };
    const search = root.querySelector('#backup-search');
    if (search) search.oninput = () => {
      const at = search.selectionStart;
      state.q = search.value; drawAll(root, data);
      const next = root.querySelector('#backup-search');
      next.focus(); next.setSelectionRange(at, at);
    };
    const bar = root.querySelector('.backup-bulk'), boxes = [...root.querySelectorAll('[data-pick]')], master = root.querySelector('#backup-pick-all');
    const picked = () => {
      bar.hidden = !state.picked.size;
      bar.querySelector('b').textContent = plural(state.picked.size,'device') + ' selected';
      if (master) {
        const on = boxes.filter(b => b.checked).length;
        master.checked = on && on === boxes.length; master.indeterminate = on > 0 && on < boxes.length;
      }
    };
    for (const box of boxes) box.onchange = () => { state.picked[box.checked ? 'add' : 'delete'](box.dataset.pick); picked() };
    if (master) master.onchange = () => { for (const b of boxes) { b.checked = master.checked; state.picked[b.checked ? 'add' : 'delete'](b.dataset.pick) } picked() };
    if (bar) {
      picked();
      for (const b of bar.querySelectorAll('[data-bulk]')) b.onclick = () => {
        const list = [...state.picked], value = bar.querySelector('select').value;
        const body = b.dataset.bulk === 'capture' ? {immediate:true} : value === 'site' ? {follow:true} : {hours:Number(value)};
        const words = b.dataset.bulk === 'capture' ? `Backup of ${plural(list.length,'device')} requested. It runs with the next poll.` : `Schedule of ${plural(list.length,'device')} saved.`;
        state.picked.clear();
        send('backups/devices', {devices:list, ...body}, words);
      };
    }
  }

  // ---------------------------------------------------------- one device

  function save(name, text) {
    const link = document.createElement('a');
    link.href = URL.createObjectURL(new Blob([text + '\n'], {type:'text/plain'}));
    link.download = name;
    link.click();
    setTimeout(() => URL.revokeObjectURL(link.href), 1000);
  }
  async function copy(button, text) {
    try { await navigator.clipboard.writeText(text); button.textContent = 'Copied' } catch { button.textContent = 'Select the text to copy it' }
  }
  const stampName = (name, v) => `${name.replace(/[^\w.-]+/g,'_')}-${new Date(v.stamp * 1000).toISOString().slice(0,16).replace(/[:T]/g,'-')}`;

  function read(name, v, config) {
    const lines = config.split('\n');
    const form = panel('Configuration · ' + date(v.stamp), `<div class="op-row"><input type="search" placeholder="Find lines" aria-label="Find lines"><button type="button" data-copy>Copy</button><button type="button" data-save>Download</button><small data-count></small></div>
      <p><small>Lines marked [redacted] held a password, key or name and are not stored.</small></p><pre class="backup-text"></pre>`);
    const find = form.querySelector('input'), box = form.querySelector('pre'), count = form.querySelector('[data-count]');
    const draw = () => {
      const q = find.value.trim().toLowerCase();
      const hits = q ? lines.filter(l => l.toLowerCase().includes(q)) : lines;
      box.textContent = hits.join('\n');
      count.textContent = q ? `${formatCount(hits.length)} of ${plural(lines.length,'line')}` : plural(lines.length,'line');
    };
    find.oninput = draw; draw();
    form.querySelector('[data-copy]').onclick = e => copy(e.target, config);
    form.querySelector('[data-save]').onclick = () => save(stampName(name, v) + '.txt', config);
  }

  function plan(name, v, r) {
    const text = r.lines.join('\n');
    const form = panel('Back to ' + date(v.stamp), `<p>${r.supported ? `Lines that take ${esc(name)} from its backup of ${esc(date(r.current))} to this version.` : ''}</p>
      ${r.supported ? r.lines.length ? `<div class="op-row"><button type="button" data-copy>Copy</button><button type="button" data-save>Download</button></div><pre class="backup-text">${esc(text)}</pre>` : '<p>No lines to paste.</p>' : ''}
      ${r.manual.length ? `<h3>Do by hand</h3><ul>${r.manual.map(m => `<li>${esc(m)}</li>`).join('')}</ul>` : ''}
      ${r.supported ? '<h3>Before you paste</h3>' : ''}<ul>${r.notes.map(n => `<li>${esc(n)}</li>`).join('')}</ul>`);
    const c = form.querySelector('[data-copy]');
    if (c) { c.onclick = () => copy(c, text); form.querySelector('[data-save]').onclick = () => save(stampName(name, v) + '-restore.txt', text) }
  }

  function difference(r, before, after) {
    const cell = (line, text) => `<td><small>${line || ''}</small> ${esc(text)}</td>`;
    const body = r.rows.map(row => row[0] === 'skip' ? `<tr class="backup-skip"><td colspan="2">${plural(row[1],'unchanged line')}</td></tr>`
      : `<tr class="${row[0]}">${cell(row[1], row[2])}${cell(row[3], row[4])}</tr>`).join('');
    const same = !r.rows.some(row => !['equal','skip'].includes(row[0]));
    return `<div class="op-row"><h2>What changed</h2>${amount(r)}<button type="button" class="link" data-close-diff>Close</button></div>
      ${same ? '<p>These versions are the same.</p>' : `<div class="op-scroll"><table class="op-diff"><thead><tr><th>${esc(date(before.stamp))}</th><th>${esc(date(after.stamp))}</th></tr></thead><tbody>${body}</tbody></table></div>`}`;
  }

  function drawOne(root, id, name, data) {
    const {versions, schedule:s} = data;
    const base = 'devices/' + encodeURIComponent(id);
    const st = s.state || 'off';
    const list = versions.map(v => [v.id, date(v.stamp) + (v.note ? ' · ' + v.note : '')]);
    const value = s.own ? String(s.hours) : 'site';
    root.innerHTML = `<div class="op-row"><button type="button" id="backup-back">All devices</button><h2>${esc(name)}</h2>${badge(st)}</div>
      <div class="op-box"><p>${s.why ? esc(s.why) + (s.fails > 1 ? ` ${s.fails} tries since the last good backup.` : '') + ' ' : ''}Last backup ${s.good ? esc(date(s.good)) : 'not yet'}.${s.due ? (s.due * 1000 <= Date.now() ? ' The next one runs with the next poll.' : ` Next one after ${esc(date(s.due))}.`) : ''}</p>
      <form class="op-row" id="backup-schedule"><select name="hours" aria-label="Schedule"><option value="site" ${value === 'site' ? 'selected' : ''}>Site's schedule${!s.own && s.hours ? ' · ' + every(s.hours).toLowerCase() : ''}</option>${hours.map(([h, t]) => `<option value="${h}" ${value === String(h) ? 'selected' : ''}>${t}</option>`).join('')}</select>
        ${action('Save schedule')}<button type="button" class="primary" id="capture">Back up now</button><span role="status">${esc(state.note)}</span></form></div>
      <div id="backup-diff"></div>
      <h2>Versions</h2>${versions.length > 1 ? `<details><summary>Compare any two versions</summary><form class="op-row" id="backup-compare">${field('left','Before',list,list[1][0])}${field('right','After',list,list[0][0])}${action('Compare')}</form></details>` : ''}
      ${versions.map((v, i) => `<article class="backup-version"><div><b>${esc(date(v.stamp))}</b><small>${[i === 0 ? 'Newest' : '', v.release ? esc(v.release) : '', v.kept ? 'Always kept' : ''].filter(Boolean).join(' · ')}</small>${v.note ? `<p>${esc(v.note)}</p>` : ''}</div>
        ${i === versions.length - 1 ? '<span class="backup-delta">First version</span>' : amount(v)}
        <div class="op-row">${i < versions.length - 1 ? `<button type="button" data-diff="${i}">What changed</button>` : ''}<button type="button" data-read="${i}">View</button>
          ${i ? `<button type="button" data-restore="${i}">Go back to this</button>` : ''}<button type="button" data-note="${i}">Note</button></div></article>`).join('') || '<p>No versions yet. Choose a schedule or select Back up now.</p>'}`;
    const status = root.querySelector('[role=status]'), zone = $('backup-diff');
    const guard = work => async (...a) => { try { await work(...a) } catch (e) { status.textContent = e.message } };
    const send = guard(async (body, words) => { await api(base + '/backups', body); state.note = words; await again() });
    $('backup-back').onclick = () => { state.device = ''; state.note = ''; again() };
    $('backup-schedule').onsubmit = e => {
      e.preventDefault();
      const v = e.target.elements.hours.value;
      send(v === 'site' ? {follow:true} : {hours:Number(v)}, 'Saved.');
    };
    $('capture').onclick = () => send({immediate:true}, 'Requested. It runs with the next poll.');
    const show = guard(async (before, after) => {
      zone.textContent = 'Comparing…';
      try {
        const r = await api(`${base}/comparison?left=${encodeURIComponent(before.id)}&right=${encodeURIComponent(after.id)}&context=3`);
        if (!zone.isConnected) return;
        zone.innerHTML = difference(r, before, after);
        zone.querySelector('[data-close-diff]').onclick = () => zone.replaceChildren();
        zone.scrollIntoView({block:'nearest'});
      } catch (e) { zone.replaceChildren(); throw e }
    });
    const on = (key, work) => { for (const b of root.querySelectorAll(`[data-${key}]`)) b.onclick = guard(() => work(versions[b.dataset[key]], Number(b.dataset[key]))) };
    on('diff', (v, i) => show(versions[i + 1], v));
    on('read', async v => read(name, v, (await api(`${base}/backups/${v.id}`)).config));
    on('restore', async v => plan(name, v, await api(`${base}/backups/${v.id}/restore`)));
    on('note', v => {
      panel('Note · ' + date(v.stamp), `<label>Note<input name="note" maxlength="200" value="${esc(v.note || '')}" placeholder="Before the core upgrade"></label>
        <label class="inline"><input type="checkbox" name="kept" ${v.kept ? 'checked' : ''}> Always keep this version</label>
        <p><small>Other versions go after the time in Settings › History. The newest 10 always stay.</small></p>${action('Save', true)}`, async f => {
        await api(`${base}/backups/${v.id}/note`, {note:f.note, kept:!!f.kept});
        $('guide').close(); await again();
      });
    });
    const compare = $('backup-compare');
    if (compare) compare.onsubmit = e => {
      e.preventDefault();
      const pick = n => versions.find(v => v.id === compare.elements[n].value);
      show(pick('left'), pick('right'));
    };
  }

  async function page(root, current) {
    if (preview()) { root.innerHTML = '<div id="backup-overview"><p>Sign in to a Stratum server to back up configurations.</p></div>'; return }
    const id = state.device, known = devices.find(d => d.id === id);
    if (id && (!known || $('site').value && known.site !== $('site').value)) { state.device = ''; return page(root, current) }
    const data = await api(id ? 'devices/' + encodeURIComponent(id) + '/backups' : 'backups');
    if (!current() || id !== state.device) return;
    // "now" moves with every read: only what is shown decides about drawing again.
    const key = JSON.stringify([id, {...data, now:0}, locations.map(s => s.name)]);
    if (root.key === key && root.children.length) return;
    root.key = key;
    if (id) drawOne(root, id, known.name, data); else drawAll(root, data);
  }
  return {page, open};
})();
operationsPages.backups = backupsView.page;
