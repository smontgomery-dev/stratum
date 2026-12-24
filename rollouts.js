'use strict';

// Site firmware rollouts (firmware_rollouts.py) on the Firmware page.
//  - One software release for many Catalyst 9000 switches at a site: a pilot, then waves.
//    The server checks every switch, copies the images ahead, compares each switch's links
//    before it commits, and pauses the rollout when something goes wrong.
//  - rollouts.start({site, devices, version}) opens the same dialog from a patching plan
//    on the CVE page with its switches and release filled in.
//  - Uploads and times come from schedules.js, which owns the image library.
const rollouts = (() => {
  const esc = escapeText;
  const state = {list:null, key:'', html:'', timer:0, error:'', open:new Set(), draft:null, follow:0};
  const OPEN = ['scheduled','running','paused'];
  const BUSY = ['activating','reloading','committing','aborting','reverting'];
  const BAD = ['failed','missed','rolled_back','not_back'];
  const NOT_STARTED = ['','queued','download','check','copy','verify','add','ready'];
  const chips = {scheduled:['Scheduled','stale'], running:['Running','stale'], paused:['Paused','error'], done:['Finished','online'], cancelled:['Cancelled','muted']};
  const chip = s => `<span class="badge ${chips[s][1]}">${chips[s][0]}</span>`;
  const plural = (n, word, many = word+'s') => `${formatCount(n)} ${n === 1 ? word : many}`;
  const span = m => m%60 === 0 ? plural(m/60, 'hour') : m+' minutes';
  const numbers = v => (String(v || '').match(/^(\d+)\.(\d+)\.(\d+)/) || []).slice(1).map(Number).join('.');
  const catalyst = model => /^C9[2-6]/i.test(model || '');
  const siteName = () => $('site')?.value && $('site').value !== 'all' ? $('site').value : '';

  // ------------------------------------------------------------ Firmware page
  function mount() {
    const el = $('firmware-rollouts');
    if (!el || preview()) return;
    const key = tenant+'|'+siteName();
    if (state.key !== key) Object.assign(state, {key, list:null, error:''});
    state.html = '';
    draw();
    load();
  }
  async function load() {
    clearTimeout(state.timer);
    const key = state.key;
    try {
      const list = await api('software/rollouts'+(siteName() ? '?site='+encodeURIComponent(siteName()) : ''));
      if (state.key !== key) return;
      state.list = list; state.error = '';
    } catch (err) { if (!state.list) state.error = err.message }
    if (readRoute().page !== 'firmware') return;
    draw();
    const live = state.list?.some(r => r.state === 'running' || r.state === 'scheduled' && r.jobs.some(j => j.state === 'staging') || r.jobs.some(j => BUSY.includes(j.state)));
    state.timer = setTimeout(function again() {
      if (readRoute().page !== 'firmware' || $('shell')?.hidden) return;
      if (document.hidden) { state.timer = setTimeout(again, 5000); return }
      load();
    }, live ? 5000 : 30000);
  }
  function draw() {
    const el = $('firmware-rollouts');
    if (!el) return;
    const list = state.list || [];
    const open = list.filter(r => OPEN.includes(r.state)), past = list.filter(r => !OPEN.includes(r.state));
    const html = `<div class="op-row"><h2>Site rollouts</h2>${admin ? `<button class="primary" data-rollout-new>${icon('plus')}New rollout</button>` : ''}</div>
      <p>Upgrade the Catalyst 9000 switches of a site in waves. A switch that loses its links goes back to its old release, and the rollout stops.</p>
      ${state.error ? `<p class="alert" role="alert">${esc(state.error)}</p>` : ''}
      ${open.map(card).join('')}
      ${state.list && !open.length ? '<p class="muted">No rollout is planned or running.</p>' : ''}
      ${past.length ? `<details class="rollout-past" data-rollout-open="past" ${state.open.has('past') ? 'open' : ''}><summary>Earlier rollouts (${past.length})</summary>${past.map(card).join('')}</details>` : ''}`;
    // Redraw only on a change, and never under someone's hands.
    if (html === state.html || el.contains(document.activeElement) && document.activeElement.matches('input,select')) return;
    state.html = html;
    el.innerHTML = html;
    el.querySelectorAll('details[data-rollout-open]').forEach(d => d.ontoggle = () => state.open[d.open ? 'add' : 'delete'](d.dataset.rolloutOpen));
  }

  function card(r) {
    const c = r.counts, live = OPEN.includes(r.state);
    const share = n => c.total ? n/c.total*100 : 0;
    const waves = [...new Set(r.jobs.map(j => j.wave))];
    const rows = waves.flatMap(w => r.jobs.filter(j => j.wave === w).map((j,i) => [
      i ? '' : `<b>${w === 1 && waves.length > 1 && r.kind === 'upgrade' ? 'Pilot' : 'Wave '+w}</b>`,
      devices.some(d => d.id === j.device) ? `<button class="link" data-device="${esc(j.device)}">${esc(j.device_name)}</button>` : esc(j.device_name),
      esc(j.from_version || '—'),
      scheduled.chip(j.state)+(j.state === 'staging' && ['download','copy'].includes(j.step) ? ` <small>${j.progress}%</small>` : ''),
      `<small>${esc(j.detail)}</small>`, jobActions(r, j)]));
    const buttons = !admin ? '' : [
      r.state === 'paused' ? `<button class="primary" data-rollout-act="resume">${icon('sync')}Resume now</button>` : '',
      ['scheduled','running'].includes(r.state) ? '<button data-rollout-act="pause">Pause</button>' : '',
      live ? '<button class="danger" data-rollout-act="cancel">Cancel rollout</button>' : '',
      r.rollback.possible && r.state !== 'scheduled' && r.state !== 'running' ? `<button data-rollout-act="rollback" ${r.rollback.missing.length ? 'disabled' : ''}>Roll back ${plural(c.done,'switch','switches')}</button>` : '',
    ].join('');
    const later = admin && r.state === 'paused' ? `<details class="rollout-later" data-rollout-open="later:${esc(r.id)}" ${state.open.has('later:'+r.id) ? 'open' : ''}><summary>Resume in another maintenance window</summary>
      <div class="task-row"><label>Date<input type="date" data-rollout-date></label><label>Time (${esc(r.abbr || 'site time')})<input type="time" value="02:00" data-rollout-time></label>
      <button data-rollout-act="later">Resume then</button></div></details>` : '';
    const needs = r.rollback.possible && r.rollback.missing.length && !live
      ? `<small class="muted">To roll back, first upload the image of ${esc(r.rollback.missing.join(', '))} in Scheduled tasks.</small>` : '';
    const facts = [r.site, scheduled.localLabel(r), plural(c.total,'switch','switches'), plural(r.waves,'wave'), 'by '+r.actor];
    return `<section class="task-card rollout ${r.state}" data-rollout="${esc(r.id)}"><div class="task-card-head">${icon('chip')}<div>
        <strong>${r.kind === 'rollback' ? 'Rollback' : 'Upgrade'} to ${esc(r.version)}</strong><small>${esc(facts.join(' · '))}</small></div>${chip(r.state)}</div>
      <p class="rollout-now" ${r.state === 'paused' ? 'role="alert"' : 'role="status"'}>${esc(r.detail)}</p>
      <div class="rollout-bar" role="progressbar" aria-label="Switches updated" aria-valuemin="0" aria-valuemax="${c.total}" aria-valuenow="${c.done}">
        <span class="ok" style="width:${share(c.done)}%"></span><span class="bad" style="width:${share(c.bad)}%"></span></div>
      <small class="muted">${formatCount(c.done)} of ${formatCount(c.total)} updated${c.bad ? ' · '+formatCount(c.bad)+' with a problem' : ''}${c.skipped ? ' · '+formatCount(c.skipped)+' left out' : ''}</small>
      <details class="rollout-jobs" data-rollout-open="${esc(r.id)}" ${state.open.has(r.id) ? 'open' : ''}><summary>Switches and waves</summary>${table(['Wave','Switch','From','State','What is happening',''], rows)}
        <details class="task-log" data-rollout-open="log:${esc(r.id)}" ${state.open.has('log:'+r.id) ? 'open' : ''}><summary>Activity</summary><ul>${r.log.slice().reverse().map(([t,x]) =>
          `<li><time>${esc(scheduled.siteTime(t, r.timezone, false))}</time>${esc(x)}</li>`).join('')}</ul></details></details>
      ${later}${buttons || needs ? `<div class="actions">${needs}${buttons}</div>` : ''}<p class="alert" data-rollout-error role="alert" hidden></p></section>`;
  }
  function jobActions(r, j) {
    if (!admin || !OPEN.includes(r.state) || j.acked) return '';
    const never = ['failed','missed'].includes(j.state) && NOT_STARTED.includes(j.step);
    const b = (act, label) => `<button class="link" data-rollout-job="${act}" data-id="${esc(j.id)}" data-name="${esc(j.device_name)}">${label}</button>`;
    return (never ? b('retry','Try again') : '')+(never || ['staging','staged'].includes(j.state) ? b('skip','Leave out') : '');
  }

  document.addEventListener('click', async e => {
    if (e.target.closest('[data-rollout-new]')) return start({site:siteName()});
    const box = e.target.closest('[data-rollout]');
    const act = e.target.closest('[data-rollout-act]'), one = e.target.closest('[data-rollout-job]');
    if (!box || !act && !one) return;
    const r = state.list.find(x => x.id === box.dataset.rollout);
    let what = act?.dataset.rolloutAct || one.dataset.rolloutJob, body = {};
    const ask = {
      cancel:`Cancel the rollout to ${r.version}?\n\nSwitches already updated keep the new release. The others are not changed.`,
      rollback:`Return ${plural(r.counts.done,'switch','switches')} to the release they ran before?\n\nThe image is copied first, then the switches reload in the same waves without waiting for a maintenance window. Expect an outage on each switch.${r.state === 'paused' ? ' The switches still waiting for this upgrade are left out.' : ''}`,
      resume:`Resume the rollout now?\n\nThe next wave reloads its switches as soon as it is ready.`,
      skip:`Leave ${one?.dataset.name} out of this rollout? It is not changed.`,
    }[what];
    if (ask && !confirm(ask)) return;
    if (one) body = {job:one.dataset.id};
    const note = box.querySelector('[data-rollout-error]');
    const fail = text => { note.textContent = text; note.hidden = false };
    if (what === 'later') {
      body = {date:box.querySelector('[data-rollout-date]').value, time:box.querySelector('[data-rollout-time]').value};
      if (!body.date || !body.time) return fail('Choose a date and a time.');
      what = 'resume';
    }
    const button = act || one;
    button.disabled = true;
    try { await api(`software/rollouts/${r.id}/${what}`, body); document.activeElement?.blur?.(); await load() }
    catch (err) { button.disabled = false; fail(err.message) }
  });

  // ------------------------------------------------------------ new rollout
  function dialog() {
    let el = $('rollout-dialog');
    if (el) return el;
    document.body.insertAdjacentHTML('beforeend', `<dialog id="rollout-dialog" aria-labelledby="rollout-title"><div class="dialog-head"><h2 id="rollout-title">New rollout</h2>
      <button class="icon" aria-label="Close" data-draft="close">${icon('close')}</button></div><div id="rollout-body"></div></dialog>`);
    el = $('rollout-dialog');
    el.addEventListener('close', () => { clearTimeout(state.follow); state.draft = null });
    el.addEventListener('click', onClick);
    el.addEventListener('change', onChange);
    return el;
  }
  function start({site = '', devices:picked = null, version = ''} = {}) {
    const own = [...new Set(scoped().filter(d => d.platform === 'iosxe' && !d.parent).map(d => d.site))];
    state.draft = {site:site || (own.length === 1 ? own[0] : ''), sites:own, chosen:picked ? new Set(picked) : null, version, image:'', wave:{}, touched:false,
      review:null, error:'', date:'', time:'02:00', window:240, soak:15, abort:90, backup:true, asked:false, busy:false, html:''};
    const el = dialog();
    render();
    if (!el.open) el.showModal();
    if (state.draft.site) review();
  }

  async function review() {
    const d = state.draft;
    clearTimeout(state.follow);
    if (!d?.site) return;
    const turn = d.turn = (d.turn || 0) + 1;
    try {
      const r = await api('software/rollouts/review', {site:d.site, image:d.image, devices:d.chosen ? [...d.chosen] : [], clocks:!d.asked});
      if (state.draft !== d || d.turn !== turn) return;
      const first = !d.review;
      d.asked = true; d.review = r; d.error = '';
      d.chosen ||= new Set(r.devices.filter(x => x.model).map(x => x.id));
      if (!d.date && r.timezone) d.date = tomorrow(r.timezone);
      if (first && !d.image && r.images.length) {
        // The release the patching plan asked for, else the one that clears the most CVEs.
        const fits = r.images.filter(i => i.present && i.fits.some(id => d.chosen.has(id)));
        const best = fits.find(i => d.version && numbers(i.version) === numbers(d.version)) || (d.version ? null : fits.slice().sort((a,b) => (b.cves?.cleared || 0)-(a.cves?.cleared || 0))[0]);
        if (best) { d.image = best.id; return review() }
      }
      if (!d.touched) {
        d.wave = {};
        r.waves.forEach((w,i) => w.forEach(id => { d.wave[id] = i+1 }));
      } else {
        const last = Math.max(1, ...Object.values(d.wave));
        for (const id of r.waves.flat()) d.wave[id] ||= last;
      }
    } catch (err) { if (state.draft === d) d.error = err.message }
    if (state.draft !== d) return;
    render();
    // The clock checks ride on the next polls.
    const waiting = d.review?.devices.some(x => d.chosen?.has(x.id) && x.clock === 'checking');
    state.follow = setTimeout(review, waiting ? 4000 : 30000);
  }
  function tomorrow(zone) {
    return new Intl.DateTimeFormat('en-CA',{timeZone:zone,year:'numeric',month:'2-digit',day:'2-digit'}).format(new Date((now()+86400)*1000));
  }
  const usable = d => d.review.devices.filter(x => d.chosen.has(x.id) && !x.problems.length);
  function grouped(d) {
    const out = new Map();
    for (const x of usable(d)) {
      const n = d.wave[x.id] || 1;
      if (!out.has(n)) out.set(n, []);
      out.get(n).push(x);
    }
    return [...out].sort((a,b) => a[0]-b[0]).map(x => x[1]);
  }

  function clears(i) {
    const c = i.cves;
    if (!c) return '';
    if (c.state !== 'scanned') return c.state === 'pending' ? 'CVEs checked on the next refresh' : '';
    return `Clears ${plural(c.cleared,'CVE')}${c.cleared_kev ? ' ('+formatCount(c.cleared_kev)+' known exploited)' : ''}, ${formatCount(c.remaining)} remain`;
  }

  function render() {
    const body = $('rollout-body'), d = state.draft;
    if (!body || !d) return;
    const html = view(d);
    if (html === d.html) return;
    d.html = html;
    const focus = document.activeElement?.id, top = body.querySelector('.rollout-pick')?.scrollTop;
    body.innerHTML = html;
    if (focus && $(focus)) $(focus).focus();
    if (top) body.querySelector('.rollout-pick').scrollTop = top;
  }
  function view(d) {
    const r = d.review;
    const choice = `<label>Site<select id="rollout-site"><option value="" ${d.site ? '' : 'selected'} disabled>Choose a site</option>${
      [...new Set([d.site, ...d.sites])].filter(Boolean).sort(collator.compare).map(s => `<option ${s === d.site ? 'selected' : ''}>${esc(s)}</option>`).join('')}</select></label>`;
    const error = d.error ? `<p class="alert" role="alert">${esc(d.error)}</p>` : '';
    if (!d.site) return `<div class="task-form">${d.sites.length ? choice : empty('chip','No Catalyst 9000 switches here','Rollouts are for Cisco Catalyst 9000 switches running IOS XE.')}</div>`;
    if (!r) return `<div class="task-form">${choice}</div>${error || `<div class="empty">${icon('sync')}<b>Checking the switches</b></div>`}`;
    if (!r.devices.length) return `<div class="task-form">${choice}</div>${empty('chip','No Catalyst 9000 switches here','Rollouts are for Cisco Catalyst 9000 switches running IOS XE.')}`;
    const off = r.enabled ? '' : `<p class="task-off">${icon('lock')}<span>Scheduled software updates are off. A platform administrator turns them on in Settings › Device writes.</span></p>`;
    const zone = r.timezone ? '' : `<div class="task-zone missing">${icon('pin')}<div><strong>Set the time zone of ${esc(d.site)}</strong><p>The maintenance window is in the site’s local time.</p>
      <div class="task-row"><select id="rollout-zone" aria-label="Time zone">${(d.zones || []).map(z => `<option ${z === d.zone ? 'selected' : ''}>${esc(z)}</option>`).join('')}</select><button data-draft="zone">Save time zone</button></div></div></div>`;
    if (!r.timezone && !d.zones) zones(d);

    const image = r.images.find(i => i.id === d.image);
    const wanted = d.version && !r.images.some(i => numbers(i.version) === numbers(d.version));
    const release = `<label>Release<select id="rollout-image"><option value="" disabled ${image ? '' : 'selected'}>${r.images.length ? 'Choose an image' : 'No image uploaded yet'}</option>${
      r.images.map(i => { const n = i.fits.filter(id => d.chosen.has(id)).length;
        return `<option value="${esc(i.id)}" ${i.id === d.image ? 'selected' : ''} ${n && i.present ? '' : 'disabled'}>${esc(i.version)} · ${esc(i.models)}${n ? ' · fits '+n+' of '+d.chosen.size : ' · fits none of these switches'}</option>` }).join('')}</select></label>`;
    const about = `${image && clears(image) ? `<p class="rollout-cves ${image.cves?.remaining_p1 ? 'bad' : ''}">${icon('shield')}<span>${esc(clears(image))}${image.cves?.remaining_p1 ? `. ${plural(image.cves.remaining_p1,'of them is','of them are')} rated patch now, so a newer release may be better` : ''}.</span></p>` : ''}
      ${wanted ? `<p class="report-note-muted">The patching plan asks for ${esc(d.version)}. Upload that image first.</p>` : ''}${uploadBlock(d, wanted || !r.images.length)}`;

    const max = Math.min(30, Math.max(1, ...Object.values(d.wave)) + 1);
    const waveOf = Object.fromEntries(usable(d).map(x => [x.id, d.wave[x.id] || 1]));
    const rows = r.devices.map(x => {
      const on = d.chosen.has(x.id), ok = on && !x.problems.length;
      const beside = ok ? x.near.filter(id => waveOf[id] === waveOf[x.id]).map(id => r.devices.find(y => y.id === id).name) : [];
      const notes = [...x.problems.map(p => ['error',p]), ...(on ? x.warnings.filter(w => !d.backup || !w.startsWith('No configuration backup')).map(w => ['partial',w]) : []),
        ...(beside.length ? [['partial',`Cabled to ${beside.join(', ')} in the same wave. One can cut the other off while it reloads.`]] : [])];
      const status = !notes.length ? on ? `<span class="badge online">${x.clock === 'checking' ? 'Checking clock' : 'Ready'}</span>` : ''
        : `<ul class="rollout-notes">${notes.map(([tone,text]) => `<li class="${tone}">${esc(text)}</li>`).join('')}</ul>`;
      return [`<label class="rollout-switch"><input type="checkbox" id="pick-${esc(x.id)}" data-pick="${esc(x.id)}" ${on ? 'checked' : ''}><span><b>${esc(x.name)}</b><small>${esc([x.model, x.release].filter(Boolean).join(' · ') || 'Not polled yet')}</small></span></label>`,
        ok && d.image ? `<select id="wave-${esc(x.id)}" data-wave="${esc(x.id)}" aria-label="Wave of ${esc(x.name)}">${Array.from({length:max},(_,i) => `<option value="${i+1}" ${waveOf[x.id] === i+1 ? 'selected' : ''}>${i ? 'Wave '+(i+1) : 'Pilot'}</option>`).join('')}</select>` : '<small class="muted">Not included</small>', status];
    });
    const pick = (id, label, value, list) => `<label>${label}<select id="${id}">${list.map(m => `<option value="${m}" ${m === value ? 'selected' : ''}>${m ? span(m) : 'No wait'}</option>`).join('')}</select></label>`;
    const waves = grouped(d), total = waves.flat().length;
    const large = waves.find(w => w.length > r.wave_max);
    const ready = r.enabled && r.timezone && image && total && !large && d.date && d.time && !d.busy;
    const summary = large ? `A wave holds up to ${r.wave_max} switches. Move some to another wave.` : !image ? 'Choose a release.' : !total ? 'No switch is ready. Check the notes above.'
      : `${plural(total,'switch goes','switches go')} to ${image.version} in ${plural(waves.length,'wave')}. The images are copied now, and nothing reloads before the start. The first wave is ${waves[0].map(x => x.name).slice(0,3).join(', ')}${waves[0].length > 3 ? ' and '+(waves[0].length-3)+' more' : ''}.`;
    const affects = image ? waves.map((w,i) => ({targets:w.map(x => ({device:x.id})), effect:'restart',
      title:waves.length > 1 ? (i ? 'Wave '+(i+1) : 'Pilot')+' · '+w.map(x => x.name).slice(0,3).join(', ')+(w.length > 3 ? ` and ${w.length-3} more` : '') : ''})) : [];
    return impact.tabs(`${off}${zone}<div class="task-form"><div class="task-row">${choice}${release}</div>${about}
      <h3>Switches</h3><div class="rollout-pick">${table(['Switch','Wave','Checks'], rows)}</div>
      <p class="report-note-muted">Switches at the edge go first and the ones that carry others last. Each switch is checked again right before its wave.</p>
      <h3>Maintenance window</h3>
      <div class="task-row"><label>Date<input type="date" id="rollout-date" value="${esc(d.date)}"></label>
        <label>Start (${esc(r.now?.abbr || 'site time')})<input type="time" id="rollout-time" value="${esc(d.time)}"></label>
        ${pick('rollout-window','No new wave after',d.window,[60,120,180,240,360,480,720])}</div>
      <div class="task-row">${pick('rollout-soak','Watch each wave for',d.soak,[0,5,15,30,60,120])}${pick('rollout-abort','Switch rolls back by itself after',d.abort,[60,90,120,180,240])}</div>
      <label class="check"><input type="checkbox" id="rollout-backup" ${d.backup ? 'checked' : ''}><span>Back up each configuration first<small>Kept in Config backups. Your backup schedule does not change.</small></span></label>
      <p class="task-preview ${large ? 'bad' : ''}" aria-live="polite">${esc(summary)}</p>${error}
      <div class="actions"><button data-draft="close">Close</button><button class="primary" data-draft="create" ${ready ? '' : 'disabled'}>${icon('chip')}Schedule rollout</button></div></div>`, affects, '', null, 'Rollout');
  }
  function uploadBlock(d, open) {
    const u = scheduled.uploading();
    if (u) {
      const pct = u.size ? Math.floor(100*u.sent/u.size) : 0;
      return `<div class="task-upload"><strong>${u.hashing ? 'Checking' : 'Uploading'} ${esc(u.name)}</strong><div class="task-bar"><span style="width:${Math.max(2,pct)}%"></span></div><small>${u.hashing ? 'Computing checksums on the server…' : pct+'%'}</small></div>`;
    }
    if (currentUser.scope) return open ? '<p class="report-note-muted">An organization administrator uploads images.</p>' : '';
    return `<details class="task-upload-open" ${open || d.uploadOpen ? 'open' : ''}><summary>${icon('upload')}Upload a Cisco image</summary>
      <div class="task-row"><label>Image file<input type="file" id="rollout-file" accept=".bin"></label>
      <label>Cisco’s MD5 or SHA-512 (recommended)<input id="rollout-published" maxlength="140" spellcheck="false" placeholder="From the Cisco download page"></label>
      <button data-draft="upload">${icon('upload')}Upload</button></div></details>`;
  }
  async function zones(d) {
    d.zones = [];
    try { d.zones = await api('timezones') } catch { return }
    d.zone = Intl.DateTimeFormat().resolvedOptions().timeZone;
    if (state.draft === d) render();
  }

  function onChange(e) {
    const d = state.draft, el = e.target;
    if (!d) return;
    if (el.id === 'rollout-site') { Object.assign(d, {site:el.value, chosen:null, image:'', review:null, asked:false, touched:false, wave:{}, date:''}); render(); return review() }
    if (el.id === 'rollout-image') { d.image = el.value; d.touched = false; return review() }
    if (el.dataset.pick) {
      d.chosen[el.checked ? 'add' : 'delete'](el.dataset.pick);
      // An empty choice means every switch to the server, so nothing is asked then.
      return d.chosen.size ? review() : render();
    }
    if (el.dataset.wave) { d.wave[el.dataset.wave] = Number(el.value); d.touched = true; return render() }
    if (el.id === 'rollout-zone') { d.zone = el.value; return }
    const field = {'rollout-date':'date','rollout-time':'time'}[el.id], number = {'rollout-window':'window','rollout-soak':'soak','rollout-abort':'abort'}[el.id];
    if (field) d[field] = el.value;
    if (number) d[number] = Number(el.value);
    if (el.id === 'rollout-backup') d.backup = el.checked;
    if (field || number || el.id === 'rollout-backup') render();
  }
  async function onClick(e) {
    const what = e.target.closest('[data-draft]')?.dataset.draft, d = state.draft;
    if (!what) return;
    if (what === 'close') return $('rollout-dialog').close();
    if (what === 'zone') {
      try { await api('sites/'+encodeURIComponent(d.site)+'/timezone', {timezone:$('rollout-zone').value}); return review() }
      catch (err) { d.error = err.message; return render() }
    }
    if (what === 'upload') {
      const file = $('rollout-file').files[0];
      if (!file) { d.error = 'Choose the image file first.'; return render() }
      d.error = '';
      const redraw = setInterval(() => { if (state.draft === d) render() }, 1000);
      try { await scheduled.uploadImage(file, $('rollout-published').value, async () => { d.error = scheduled.uploadError() }) }
      finally { clearInterval(redraw) }
      if (state.draft !== d) return;
      if (d.error) return render();
      d.image = ''; d.review = null;
      return review();
    }
    if (what === 'create') {
      d.busy = true; d.error = ''; render();
      try {
        const made = await api('software/rollouts', {site:d.site, image:d.image, waves:grouped(d).map(w => w.map(x => x.id)), date:d.date, time:d.time,
          window_minutes:d.window, soak_minutes:d.soak, abort_minutes:d.abort, backup:d.backup});
        if (made.asked) {
          // Change approvals are on: nothing is scheduled until somebody else approves.
          $('rollout-dialog').close();
          window.refreshApprovals?.();
          return navigate('approvals');
        }
        state.open.add(made.id);
        $('rollout-dialog').close();
        if (readRoute().page === 'firmware') load(); else navigate('firmware');
      } catch (err) { d.busy = false; d.error = err.message; render() }
    }
  }

  return {mount, start, catalyst};
})();
