'use strict';

// Scheduled restarts and software updates (reboots.py, software_updates.py).
//  - The device page has a Schedule button. Its dialog has a Restart tab and, for Catalyst
//    9000 switches, a Software update tab. Times are entered and shown in the site's time
//    zone; the server converts them to UTC and refuses times that a daylight saving change
//    skips or repeats.
//  - Opening the dialog starts a live clock check on the device's next poll. Nothing can
//    be scheduled until the device clock is within two minutes of Stratum's and NTP, if
//    configured, is synchronized.
//  - Operations › Scheduled tasks lists every restart and update at the site, and holds
//    the software image library (chunked uploads, so large images pass proxies).
const scheduled = (() => {
  const esc = escapeText;
  const state = {device:null, tab:'restart', restart:null, software:null, zones:null, busy:false,
    uploading:null, timer:0, opened:0, error:'', notice:''};
  const ABORT_CHOICES = [30,45,60,90,120];
  const OPEN_UPDATE = ['staging','staged','activating','reloading','committing'];
  const OPEN_RESTART = ['scheduled','sending','sent','down'];

  // ------------------------------------------------------------ shared formatting
  const browserZone = () => { try { return Intl.DateTimeFormat().resolvedOptions().timeZone || '' } catch { return '' } };
  function siteTime(stamp, zone, withZone = true) {
    if (!stamp) return '—';
    try {
      return new Date(stamp*1000).toLocaleString(undefined, {timeZone:zone || undefined, weekday:'short', month:'short',
        day:'numeric', hour:'numeric', minute:'2-digit', ...(withZone ? {timeZoneName:'short'} : {})});
    } catch { return date(stamp) }
  }
  function localLabel(item) {
    // "Sat, Dec 20, 2:00 AM CST" from the stored wall time and abbreviation.
    const [d, t] = String(item.local || item.local_time || '').split('T');
    if (!d) return '—';
    const moment = new Date(d+'T'+(t||'00:00')+':00');
    const text = moment.toLocaleString(undefined,{weekday:'short',month:'short',day:'numeric',hour:'numeric',minute:'2-digit'});
    return text + (item.abbr ? ' ' + item.abbr : '');
  }
  function until(stamp) {
    const s = Math.round(stamp - now());
    if (s <= 0) return 'now';
    const d = Math.floor(s/86400), h = Math.floor(s%86400/3600), m = Math.floor(s%3600/60);
    return 'in ' + [d && d+' day'+(d>1?'s':''), h && h+' hour'+(h>1?'s':''), !d && m && m+' minute'+(m>1?'s':'')].filter(Boolean).join(' ') || 'in under a minute';
  }
  const offsetText = s => {
    const a = Math.abs(Number(s || 0));
    const v = a < 90 ? a.toFixed(a < 10 ? 1 : 0)+' s' : a < 5400 ? Math.round(a/60)+' min' : a < 172800 ? (a/3600).toFixed(1)+' h' : Math.round(a/86400)+' days';
    return (Number(s) > 0 ? '+' : Number(s) < 0 ? '−' : '') + v;
  };
  const sizeText = n => n >= 1073741824 ? (n/1073741824).toFixed(2)+' GB' : n >= 1048576 ? (n/1048576).toFixed(1)+' MB' : Math.round(n/1024)+' KB';
  const ntpText = {synced:'NTP synchronized', unsynced:'NTP not synchronized', none:'No NTP configured', unknown:'NTP status not read on this platform'};
  const stateText = {
    scheduled:['Scheduled','stale'], sending:['Sending now','stale'], sent:['Restarting','stale'], down:['Restarting','stale'],
    done:['Done','online'], not_back:['Not back','error'], failed:['Failed','error'], missed:['Missed','error'], cancelled:['Cancelled','muted'],
    staging:['Copying image','stale'], staged:['Ready','online'], activating:['Activating','stale'], reloading:['Reloading','stale'],
    committing:['Committing','stale'], rolled_back:['Rolled back','error'],
  };
  const chip = s => { const [t,k] = stateText[s] || [s,'muted']; return `<span class="badge ${k}">${esc(t)}</span>` };

  // ------------------------------------------------------------ dialog
  function dialog() {
    let el = $('task-dialog');
    if (el) return el;
    document.body.insertAdjacentHTML('beforeend', `<dialog id="task-dialog" aria-labelledby="task-title"><div class="dialog-head"><h2 id="task-title">Schedule</h2>
      <button class="icon" aria-label="Close" data-task-close>${icon('close')}</button></div><div id="task-body"></div></dialog>`);
    el = $('task-dialog');
    el.addEventListener('click', onClick);
    el.addEventListener('change', onChange);
    el.addEventListener('input', onInput);
    el.addEventListener('close', () => { clearTimeout(state.timer); state.device = null; detailStatus() });
    return el;
  }

  async function open(d, tab = 'restart') {
    state.device = d; state.tab = tab; state.restart = state.software = null; state.error = state.notice = '';
    state.opened = Date.now();
    const el = dialog();
    $('task-title').textContent = 'Schedule · ' + d.name;
    render();
    if (!el.open) el.showModal();
    await load();
    // A fresh clock check every time the dialog opens, unless one is under way.
    const restarting = ['sending','sent','down'].includes(state.restart?.pending?.state)
      || ['activating','reloading','committing'].includes(state.software?.pending?.state);
    if (admin && !restarting && state.restart?.support === 'api' && state.restart.clock?.state !== 'checking') checkClock();
    else follow();
  }

  async function load() {
    const d = state.device;
    if (!d) return;
    try {
      const [restart, software] = await Promise.all([
        api('devices/'+d.id+'/restart'),
        d.platform === 'iosxe' && !d.parent ? api('devices/'+d.id+'/software') : null,
        zones(),  // the time zone picker lists every zone from the start
      ]);
      if (state.device !== d) return;
      // A notice describes the step it was shown for; drop it once the task moves on.
      const was = [state.restart?.pending?.state, state.software?.pending?.state].join();
      if (state.restart && was !== [restart?.pending?.state, software?.pending?.state].join()) state.notice = '';
      state.restart = restart; state.software = software;
      if (state.tab === 'software' && !software?.supported) state.tab = 'restart';
    } catch (err) { state.error = err.message }
    render();
  }

  async function checkClock() {
    const d = state.device;
    try { state.restart = await api('devices/'+d.id+'/clock', {}); state.error = '' }
    catch (err) { state.error = err.message }
    render(); follow();
  }

  function follow() {
    clearTimeout(state.timer);
    const r = state.restart, s = state.software;
    const active = r?.clock?.state === 'checking' || OPEN_RESTART.includes(r?.pending?.state) && r?.pending?.state !== 'scheduled'
      || ['staging','activating','reloading','committing'].includes(s?.pending?.state);
    if (!state.device || !$('task-dialog')?.open) return;
    state.timer = setTimeout(async () => { await load(); follow() }, active ? 3000 : 20000);
  }

  function zoneBlock(info) {
    const zone = info?.timezone;
    if (zone) {
      return `<div class="task-zone">${icon('pin')}<span><strong>Site time:</strong> ${esc(info.site)} uses ${esc(zone)}
        (${esc(info.now?.abbr || '')}, ${esc(info.now?.offset || '')}). It is now ${esc(siteTime(now(), zone))}.</span>
        ${admin ? '<button class="link" data-task="zone-edit">Change</button>' : ''}</div>`;
    }
    return zoneEditor(info, true);
  }
  function zoneEditor(info, missing = false) {
    const guess = info?.timezone || browserZone();
    const zones = state.zones?.length ? state.zones : [guess].filter(Boolean);
    return `<div class="task-zone edit ${missing ? 'missing' : ''}">${icon('pin')}<div>
      <strong>${missing ? 'Set the time zone of '+esc(info?.site || 'this site') : 'Time zone of '+esc(info?.site || 'this site')}</strong>
      <p>${missing ? 'Scheduled tasks run at the site’s local time, so Stratum needs to know it. Daylight saving is handled for you.' : 'Every scheduled task at this site uses it.'}</p>
      <div class="zone-pick"><div class="field filter">${icon('search')}<input id="task-zone-find" type="search" maxlength="60" spellcheck="false" autocomplete="off"
        aria-label="Search time zones" placeholder="Search a city, region or offset, such as Chicago or GMT-6" ${admin ? '' : 'disabled'}></div>
      <select id="task-zone" size="7" aria-label="Time zone" ${admin ? '' : 'disabled'}>${zoneOptions(zones, guess)}</select>
      ${admin ? '<button class="primary" data-task="zone-save">Save time zone</button>' : ''}</div></div></div>`;
  }
  // Every zone the server accepts, grouped by region, with today's UTC offset.
  const offsets = new Map();
  function zoneOffset(zone) {
    if (!offsets.has(zone)) {
      let text = '';
      try { text = new Intl.DateTimeFormat('en-US',{timeZone:zone,timeZoneName:'shortOffset'}).formatToParts(new Date()).find(p=>p.type==='timeZoneName')?.value || '' } catch { /* not in this browser */ }
      offsets.set(zone, text);
    }
    return offsets.get(zone);
  }
  function zoneOptions(zones, chosen, find = '') {
    const words = find.toLowerCase().replace(/_/g,' ').split(/\s+/).filter(Boolean);
    const groups = new Map();
    for (const zone of zones) {
      const label = zone.replace(/_/g,' '), off = zoneOffset(zone);
      const text = (label+' '+off).toLowerCase();
      if (!words.every(w=>text.includes(w))) continue;
      const region = zone.includes('/') ? zone.split('/')[0] : 'Other';
      if (!groups.has(region)) groups.set(region, []);
      groups.get(region).push(`<option value="${esc(zone)}" ${zone===chosen ? 'selected' : ''}>${esc(label.split('/').slice(1).join(' / ') || label)}${off ? ' ('+esc(off)+')' : ''}</option>`);
    }
    return [...groups].map(([region,list])=>`<optgroup label="${esc(region)}">${list.join('')}</optgroup>`).join('')
      || '<option value="" disabled>No matching time zone</option>';
  }
  function filterZones() {
    const pick = $('task-zone'), find = $('task-zone-find');
    if (!pick || !find || !state.zones?.length) return;
    const chosen = pick.value;
    pick.innerHTML = zoneOptions(state.zones, chosen, find.value);
    // One match left: take it, so Save works straight after typing.
    if (!pick.value && pick.options.length===1 && !pick.options[0].disabled) pick.selectedIndex = 0;
    pick.querySelector('option:checked')?.scrollIntoView({block:'nearest'});
  }
  // Commands that set NTP on Cisco IOS and IOS XE, typed in the remote console one line per click.
  const NTP_SERVER = /^(?=.{1,253}$)[A-Za-z0-9](?:[A-Za-z0-9.-]*[A-Za-z0-9])?$|^[0-9A-Fa-f:]{3,39}$/;
  const clockFixable = d => admin && ['iosxe','ios'].includes(d?.platform) && typeof openConsole==='function';

  function clockBlock(info) {
    const c = info?.clock || {state:'none'};
    if (c.state === 'checking' || c.state === 'none') {
      return `<div class="task-clock checking" role="status"><span class="spinner" aria-hidden="true"></span>
        <div><strong>Checking the device clock…</strong><p>Stratum reads it on the next poll and compares it with its own clock.</p></div></div>`;
    }
    const ok = c.state === 'ok';
    const facts = ok || c.offset != null ? `<p>${c.offset != null ? 'Clock '+esc(offsetText(c.offset))+' from Stratum' : ''}${c.offset != null ? ' · ' : ''}${esc(ntpText[c.ntp] || '')}
      · checked ${esc(date(c.checked))}${ok && !c.fresh ? ' · <b>older than 10 minutes</b>' : ''}</p>` : '';
    return `<div class="task-clock ${ok ? 'ok' : 'bad'}" role="status">${icon(ok ? 'check' : 'warning')}
      <div><strong>${ok ? 'Device clock is right' : 'Device clock needs attention'}</strong>
      ${ok ? '' : `<p>${esc(c.message || '')}</p>`}${facts}</div>
      ${admin ? '<button data-task="clock">Check again</button>' : ''}</div>
      ${!ok && c.ntp !== 'synced' && clockFixable(state.device) ? `<div class="task-zone task-fix">${icon('gear')}<div><strong>Fix the clock with NTP</strong>
        <p>Opens the remote console with the NTP commands ready. Each line is typed when you choose <b>Type next line</b>; nothing is sent on its own.</p>
        <div class="task-row"><input id="task-ntp" value="216.239.35.0" maxlength="253" spellcheck="false" autocomplete="off" aria-label="NTP server">
        <button class="primary" data-task="clock-fix">Open console with commands</button></div>
        <p>216.239.35.0 is Google Public NTP (time.google.com). Use your own server or firewall address if the switch has no route to the internet.</p></div></div>` : ''}`;
  }

  function tabs() {
    const sw = state.software?.supported;
    if (!sw) return '';
    return `<div class="settings-tabs task-tabs" role="tablist">
      <button role="tab" data-task-tab="restart" aria-selected="${state.tab==='restart'}">${icon('power')}Restart</button>
      <button role="tab" data-task-tab="software" aria-selected="${state.tab==='software'}">${icon('chip')}Software update</button></div>`;
  }

  function defaults(info, hours) {
    // Tomorrow 02:00 site time, a common maintenance window.
    const zone = info?.timezone;
    if (!zone) return {date:'', time:'02:00'};
    const parts = new Intl.DateTimeFormat('en-CA',{timeZone:zone,year:'numeric',month:'2-digit',day:'2-digit'})
      .format(new Date((now()+hours*3600)*1000));
    return {date:parts, time:'02:00'};
  }

  function render() {
    const body = $('task-body');
    if (!body) return;
    const r = state.restart;
    if (!r) {
      body.innerHTML = state.error ? `<p class="alert">${esc(state.error)}</p>` : `<div class="empty">${icon('sync')}<b>Loading</b></div>`;
      return;
    }
    const focused = document.activeElement?.id;
    const values = Object.fromEntries([...body.querySelectorAll('input,select')].filter(i=>i.id).map(i=>[i.id, i.type==='checkbox' ? i.checked : i.value]));
    body.innerHTML = tabs() + (state.tab === 'software' ? softwareView() : restartView())
      + (state.error ? `<p class="alert" role="alert">${esc(state.error)}</p>` : '')
      + (state.notice ? `<p class="task-notice" role="status">${esc(state.notice)}</p>` : '');
    // Keep what the person typed across refreshes.
    for (const [id, v] of Object.entries(values)) {
      const el = $(id);
      if (!el || el.type === 'file') continue;
      if (el.type === 'checkbox') el.checked = v; else if (v !== '' || el.tagName === 'SELECT') el.value = v;
    }
    if ($('task-zone-find')?.value) filterZones();
    $('task-zone')?.querySelector('option:checked')?.scrollIntoView({block:'nearest'});
    if (focused && $(focused)) $(focused).focus();
    previewLine();
  }

  // ------------------------------------------------------------ restart tab
  function restartView() {
    const r = state.restart, d = state.device;
    if (r.support === 'manual') return `<p>Stratum cannot restart ${esc(platforms[d.platform] || d.platform)} through its API.
      Run <code>${esc(r.detail)}</code> in the Remote console at the time you want.</p>`;
    if (r.support === 'unifi') return `<p>${esc(r.detail)}</p>`;
    if (r.support !== 'api') return '<p>Stratum cannot restart this device.</p>';
    const pending = r.pending;
    const head = `<p class="task-lead">Stratum restarts ${esc(d.name)} at the time you choose, in the site’s time zone. Right before it
      restarts, it checks the device clock again and does nothing if the clock is off.</p>`;
    const blocked = r.blocked ? `<p class="alert">${esc(r.blocked)}</p>` : '';
    const card = pending ? restartCard(pending, r) : '';
    const form = !pending && admin && !r.blocked && r.timezone ? restartForm(r) : '';
    const past = r.history?.length ? `<details class="task-history"><summary>Earlier restarts (${r.history.length})</summary>
      ${r.history.map(h=>`<div class="task-past">${chip(h.state)}<span>${esc(localLabel(h))} · ${esc(h.reason)} · ${esc(h.actor)}</span>
      <small>${esc(h.outcome || (h.cancelled_by ? 'Cancelled by '+h.cancelled_by : ''))}</small></div>`).join('')}</details>` : '';
    const restarting = ['sending','sent','down'].includes(pending?.state);
    return head + blocked + zoneBlock(r) + (state.editZone ? zoneEditor(r) : '') + (restarting ? '' : clockBlock(r)) + card + form + past;
  }

  function restartCard(p, r) {
    const steps = [
      ['scheduled','Scheduled', 'For '+localLabel(p)+' ('+until(p.at)+')'],
      ['sending','Clock checked and restart sent', p.sent ? siteTime(p.sent, r.timezone) : ''],
      ['down','Device restarting', ''],
      ['done','Back online', ''],
    ];
    const order = ['scheduled','sending','sent','down','done'];
    const at = order.indexOf(p.state);
    return `<section class="task-card"><div class="task-card-head">${icon('power')}<div><strong>Restart ${esc(localLabel(p))}</strong>
      <small>${esc(p.reason)} · scheduled by ${esc(p.actor)}${p.save_first ? ' · saves the configuration first' : ''}</small></div>${chip(p.state)}</div>
      <ol class="task-steps">${steps.map(([k,t,sub],i)=>{
        const idx = order.indexOf(k), done = at > idx || (k==='sending' && at >= 2), now_ = k===p.state || (k==='down' && p.state==='sent');
        return `<li class="${done ? 'done' : now_ ? 'now' : ''}"><span></span><div>${esc(t)}${sub ? '<small>'+esc(sub)+'</small>' : ''}</div></li>`;
      }).join('')}</ol>
      ${p.late ? '<p class="alert">Not back after 45 minutes. Check the device’s power and uplink, or its console.</p>' : ''}
      ${p.outcome ? `<p class="task-outcome">${esc(p.outcome)}</p>` : ''}
      ${p.state==='scheduled' && admin ? `<div class="actions"><button class="danger" data-task="restart-cancel" data-id="${esc(p.id)}">Cancel restart</button></div>` : ''}</section>`;
  }

  function restartForm(r) {
    const d = defaults(r, 24);
    const ready = r.clock?.state === 'ok' && r.clock?.fresh;
    return `<form id="task-restart" class="task-form" novalidate>
      <div class="task-row"><label>Date<input type="date" id="restart-date" value="${esc(d.date)}" required></label>
      <label>Time (${esc(r.now?.abbr || 'site time')})<input type="time" id="restart-time" value="${esc(d.time)}" step="60" required></label></div>
      <label>Reason<input id="restart-reason" maxlength="160" placeholder="For example: clear a memory leak" required></label>
      ${r.save_supported ? `<label class="check"><input type="checkbox" id="restart-save" checked><span>Save the running configuration first
        <small>Recommended. Unsaved changes are lost at restart otherwise.</small></span></label>` : ''}
      <p class="task-preview" id="restart-preview" aria-live="polite"></p>
      <div class="actions"><button type="submit" class="primary" id="restart-submit" ${ready ? '' : 'disabled'}>${icon('power')}Schedule restart</button></div>
      ${ready ? '' : '<p class="report-note-muted">Scheduling opens once the clock check passes.</p>'}</form>`;
  }

  // ------------------------------------------------------------ software tab
  function softwareView() {
    const s = state.software, r = state.restart, d = state.device;
    if (!s) return '<div class="empty">'+icon('sync')+'<b>Loading</b></div>';
    const pending = s.pending;
    // While the switch reloads it does not answer, so the live model, release and clock would read as faults.
    const reloading = ['activating','reloading','committing'].includes(pending?.state);
    const release = s.release || pending?.from_version;
    const lead = reloading ? `<p class="task-lead">${esc(d.name)} is being updated to ${esc(pending.image.version)}. It does not answer while it
      reloads; Stratum commits the new release once the switch is back, or the switch rolls back to ${esc(pending.from_version || 'its previous release')} on its own.</p>`
      : `<p class="task-lead">Updates ${esc(d.name)} (${esc(s.model || 'Catalyst')}, ${esc(release || 'release unknown')}) to a release you upload.
      Stratum copies and checks the image on the switch <b>now</b>, so the maintenance window only activates it. If the switch does not come
      back where Stratum can confirm it, it rolls back to ${esc(s.release || 'its current release')} on its own.</p>`;
    const card = pending ? updateCard(pending, s) : '';
    const form = !pending && admin && s.timezone ? updateForm(s, r) : '';
    const past = s.history?.length ? `<details class="task-history"><summary>Earlier updates (${s.history.length})</summary>
      ${s.history.map(h=>`<div class="task-past">${chip(h.state)}<span>${esc(h.image.version)} · ${esc(localLabel(h))} · ${esc(h.actor)}</span>
      <small>${esc(h.detail)}</small></div>`).join('')}</details>` : '';
    return lead + zoneBlock(s) + (state.editZone ? zoneEditor(s) : '') + (reloading ? '' : clockBlock(r)) + card + form + past;
  }

  function updateCard(p, s) {
    const order = ['staging','staged','activating','reloading','committing','done'];
    const at = order.indexOf(p.state);
    const steps = [
      ['staging','Copy, check and add the image', p.state==='staging' ? p.detail : p.staged ? 'Done '+siteTime(p.staged, s.timezone) : 'No effect on the running switch'],
      ['staged','Wait for the maintenance window', localLabel(p)+(p.state==='staged' ? ' ('+until(p.at)+')' : '')],
      ['activating','Check clock, save configuration, activate', 'The switch reloads. Expect an outage.'],
      ['reloading','Switch reloads on '+p.image.version, p.state==='reloading' ? p.detail : 'Auto-rollback after '+p.abort_minutes+' minutes unless Stratum commits'],
      ['committing','Commit the new release', 'Once the switch answers twice on '+p.image.version],
    ];
    const bar = p.state==='staging' && ['download','copy'].includes(p.step)
      ? `<div class="task-bar" role="progressbar" aria-valuemin="0" aria-valuemax="100" aria-valuenow="${p.progress}"><span style="width:${Math.max(2,p.progress)}%"></span></div>` : '';
    const log = p.log?.length ? `<details class="task-log"><summary>Activity</summary><ul>${p.log.slice().reverse().map(([t,x])=>
      `<li><time>${esc(siteTime(t, s.timezone, false))}</time>${esc(x)}</li>`).join('')}</ul></details>` : '';
    return `<section class="task-card"><div class="task-card-head">${icon('chip')}<div><strong>Update to ${esc(p.image.version)} · ${esc(localLabel(p))}</strong>
      <small>${esc(p.image.filename)} · from ${esc(p.from_version || 'unknown')} · scheduled by ${esc(p.actor)}</small></div>${chip(p.state)}</div>
      <ol class="task-steps">${steps.map(([k,t,sub],i)=>`<li class="${at > i ? 'done' : at === i ? 'now' : ''}"><span></span><div>${esc(t)}<small>${esc(sub || '')}</small></div></li>`).join('')}</ol>
      ${bar}${log}
      ${['staging','staged'].includes(p.state) && admin ? `<div class="actions"><button class="danger" data-task="update-cancel" data-id="${esc(p.id)}">Cancel update</button></div>` : ''}</section>`;
  }

  function updateForm(s, r) {
    const fitting = s.images.filter(i=>i.fits && !i.same);
    const others = s.images.filter(i=>!i.fits || i.same);
    const d = defaults(s, 24);
    const problems = s.problems || [];
    const ready = !problems.length && r.clock?.state === 'ok' && r.clock?.fresh && fitting.length;
    const options = (fitting.length ? '' : '<option value="" selected disabled>No newer image for this model. Upload one below.</option>')
      + fitting.map(i=>`<option value="${esc(i.id)}">${esc(i.version)} · ${esc(i.filename)}${i.older ? ' (older than the switch)' : ''}</option>`).join('')
      + others.map(i=>`<option disabled>${esc(i.version)} · ${esc(i.filename)} — ${i.same ? 'already running' : 'for '+esc(i.models)}</option>`).join('');
    return `<form id="task-update" class="task-form" novalidate>
      ${problems.length ? `<ul class="task-problems">${problems.map(p=>`<li>${icon('warning')}<span>${esc(p)}</span></li>`).join('')}</ul>` : ''}
      <label>Image${s.images.length ? `<select id="update-image">${options}</select>` : ''}</label>
      ${uploadBlock()}
      <div class="task-row"><label>Date<input type="date" id="update-date" value="${esc(d.date)}"></label>
      <label>Time (${esc(s.now?.abbr || 'site time')})<input type="time" id="update-time" value="${esc(d.time)}" step="60"></label></div>
      <label>Roll back automatically if not confirmed within<select id="update-abort">${ABORT_CHOICES.map(m=>`<option value="${m}" ${m===60?'selected':''}>${m} minutes</option>`).join('')}</select></label>
      <small>The switch's own install timer. Stratum commits as soon as the switch answers on the new release; if it can't, the switch returns to ${esc(s.release || 'its current release')} by itself.</small>
      <p class="task-preview" id="update-preview" aria-live="polite"></p>
      <div class="actions"><button type="submit" class="primary" id="update-submit" ${ready ? '' : 'disabled'}>${icon('chip')}Schedule update</button></div></form>`;
  }

  function uploadBlock() {
    const u = state.uploading;
    if (u) {
      const pct = u.size ? Math.floor(100*u.sent/u.size) : 0;
      return `<div class="task-upload"><strong>${u.hashing ? 'Checking ' : 'Uploading '}${esc(u.name)}</strong>
        <div class="task-bar" role="progressbar" aria-valuemin="0" aria-valuemax="100" aria-valuenow="${pct}"><span style="width:${Math.max(2,pct)}%"></span></div>
        <small>${u.hashing ? 'Computing MD5, SHA-256 and SHA-512 on the server…' : sizeText(u.sent)+' of '+sizeText(u.size)+' · '+pct+'%'}</small>
        ${u.hashing ? '' : '<button type="button" class="link" data-task="upload-stop">Stop</button>'}</div>`;
    }
    return `<details class="task-upload-open"${state.software?.images?.length ? '' : ' open'}><summary>${icon('download')}Upload a Cisco image</summary>
      <p>Use the original file name from Cisco, for example <code>cat9k_lite_iosxe.17.12.04.SPA.bin</code> for a Catalyst 9200 or
      <code>cat9k_iosxe.17.12.04.SPA.bin</code> for a 9300. Images are kept for the whole organization.</p>
      <label>Image file<input type="file" id="update-file" accept=".bin"></label>
      <label>Cisco’s published MD5 or SHA-512 (recommended)<input id="update-published" maxlength="140" spellcheck="false" placeholder="From the Cisco download page"></label>
      <div class="actions"><button type="button" data-task="upload">Upload</button></div></details>`;
  }

  // ------------------------------------------------------------ preview line
  function previewLine() {
    for (const kind of ['restart','update']) {
      const out = $(kind+'-preview');
      if (!out) continue;
      const info = kind === 'restart' ? state.restart : state.software;
      const dv = $(kind+'-date')?.value, tv = $(kind+'-time')?.value;
      if (!dv || !tv || !info?.timezone) { out.textContent = ''; continue }
      const stamp = wallToUtc(dv, tv, info.timezone);
      if (stamp == null) { out.textContent = 'That time does not happen at the site (clocks change). Choose another.'; out.className = 'task-preview bad'; continue }
      const utc = new Date(stamp*1000).toISOString().slice(11,16);
      const soon = kind === 'restart' ? 300 : 900;
      out.className = 'task-preview' + (stamp < now()+soon ? ' bad' : '');
      out.textContent = stamp < now()+soon
        ? (kind === 'restart' ? 'Choose a time at least 5 minutes from now.' : 'Choose a time at least 15 minutes from now; a few hours gives the copy time to finish.')
        : (kind === 'restart' ? 'Restarts ' : 'Activates ') + siteTime(stamp, info.timezone) + ' · ' + utc + ' UTC · ' + until(stamp);
    }
  }
  function wallToUtc(dv, tv, zone) {
    // The UTC instant whose wall time in zone is dv tv (two passes cover DST); null if skipped.
    const target = Date.parse(dv+'T'+tv+':00Z');
    if (Number.isNaN(target)) return null;
    const off = t => { const p = Object.fromEntries(new Intl.DateTimeFormat('en-US',{timeZone:zone,hourCycle:'h23',year:'numeric',month:'2-digit',day:'2-digit',hour:'2-digit',minute:'2-digit',second:'2-digit'}).formatToParts(new Date(t)).map(x=>[x.type,x.value]));
      return Date.UTC(+p.year,+p.month-1,+p.day,+p.hour%24,+p.minute,+p.second) - t };
    let t = target - off(target);
    t = target - off(t);
    // A wall time that clocks skip has no instant; the server says so too.
    return t + off(t) === target ? t/1000 : null;
  }

  // ------------------------------------------------------------ actions
  async function act(fn) {
    if (state.busy) return;
    state.busy = true; state.error = ''; state.notice = '';
    try { await fn() } catch (err) { state.error = err.message }
    state.busy = false;
    render(); follow();
  }

  async function onClick(e) {
    if (e.target.closest('[data-task-close]')) return $('task-dialog').close();
    const tab = e.target.closest('[data-task-tab]');
    if (tab) { state.tab = tab.dataset.taskTab; state.error = state.notice = ''; return render() }
    const btn = e.target.closest('[data-task]');
    if (!btn) return;
    const d = state.device, what = btn.dataset.task;
    if (what === 'clock') return checkClock();
    if (what === 'clock-fix') {
      const server = $('task-ntp').value.trim();
      if (!NTP_SERVER.test(server)) { state.error = 'Enter the NTP server as an IP address or a host name.'; return render() }
      $('task-dialog').close();
      return openConsole(d, ['configure terminal', 'ntp server '+server, 'end', 'show ntp associations', 'show clock detail']);
    }
    if (what === 'zone-edit') { state.editZone = !state.editZone; await zones(); return render() }
    if (what === 'zone-save') return act(async () => {
      const zone = $('task-zone').value.trim();
      await zones();
      if (!state.zones.includes(zone)) throw Error('Choose a time zone from the list, such as America/Chicago.');
      const site = (state.restart || state.software).site;
      await api('sites/'+encodeURIComponent(site)+'/timezone', {timezone:zone});
      const s = locations.find(x=>x.name===site); if (s) s.timezone = zone;
      state.editZone = false; state.notice = 'Time zone saved.';
      await load();
    });
    if (what === 'restart-cancel') return act(async () => {
      state.restart = await api('restarts/'+btn.dataset.id+'/cancel', {});
      state.notice = 'Restart cancelled. Nothing was sent to the device.';
    });
    if (what === 'update-cancel') return act(async () => {
      state.software = await api('software/jobs/'+btn.dataset.id+'/cancel', {});
      state.notice = 'Update cancelled.';
    });
    if (what === 'upload') return uploadImage();
    if (what === 'upload-stop' && state.uploading) { state.uploading.stop = true; return }
  }

  function onChange(e) { if (/-(date|time)$/.test(e.target.id)) previewLine() }
  function onInput(e) {
    if (/-(date|time)$/.test(e.target.id)) previewLine();
    if (e.target.id === 'task-zone-find') filterZones();
  }

  document.addEventListener('submit', e => {
    if (e.target.id === 'task-restart') {
      e.preventDefault();
      act(async () => {
        const reason = $('restart-reason').value.trim();
        if (!reason) throw Error('Enter a reason. It appears in the change log.');
        state.restart = await api('devices/'+state.device.id+'/restart', {date:$('restart-date').value, time:$('restart-time').value,
          reason, save:$('restart-save') ? $('restart-save').checked : false});
        state.notice = 'Restart scheduled.';
      });
    }
    if (e.target.id === 'task-update') {
      e.preventDefault();
      act(async () => {
        const image = $('update-image')?.value;
        if (!image) throw Error('Upload an image for this switch first.');
        state.software = await api('devices/'+state.device.id+'/software', {image, date:$('update-date').value,
          time:$('update-time').value, abort_minutes:Number($('update-abort').value)});
        state.notice = 'Update scheduled. Stratum is copying the image to the switch now.';
      });
    }
  });

  async function zones() {
    if (!state.zones) { try { state.zones = await api('timezones') } catch { state.zones = [] } }
    return state.zones;
  }

  async function uploadImage(file = $('update-file')?.files?.[0], published = $('update-published')?.value || '', after = load) {
    if (!file) { state.error = 'Choose the image file first.'; return render() }
    state.error = '';
    const u = state.uploading = {name:file.name, size:file.size, sent:0, stop:false};
    render(); libraryDraw();
    try {
      const start = await api('software/uploads', {filename:file.name, size:file.size});
      let offset = 0, tries = 0;
      while (offset < file.size) {
        if (u.stop) throw Error('Upload stopped.');
        const blob = file.slice(offset, offset + start.chunk);
        let r;
        try {
          r = await fetch('./software/uploads/'+start.id+'?offset='+offset, {method:'PUT',
            headers:{'X-Stratum':'1','Content-Type':'application/octet-stream',
              ...(tenant ? {'X-Stratum-Organization':tenant} : {}), ...(siteChoice ? {'X-Stratum-Site':encodeURIComponent(siteChoice)} : {})},
            body:blob, signal:AbortSignal.timeout(300000)});
        } catch { r = null }
        if (!r || !r.ok) {
          if (++tries > 5) throw Error((await r?.json().catch(()=>null))?.detail || 'The upload kept failing. Check the connection and try again.');
          await new Promise(ok=>setTimeout(ok, 2000*tries));
          continue;
        }
        tries = 0;
        offset = (await r.json()).received;
        u.sent = offset;
        render(); libraryDraw();
      }
      u.hashing = true; render(); libraryDraw();
      const image = await api('software/uploads/'+start.id+'/finish', {published:published.trim()}, AbortSignal.timeout(600000));
      state.notice = image.filename + ' uploaded and checked' + (image.published ? ' against Cisco’s '+(image.published === 'md5' ? 'MD5' : 'SHA-512') : '') + '.';
    } catch (err) { state.error = err.message }
    state.uploading = null;
    await after();
    libraryDraw();
  }

  // ------------------------------------------------------------ device page line
  async function detailStatus(d = devices.find(x=>x.id===selected)) {
    const el = $('task-state'), button = $('switch-schedule');
    if (!el || !button) return;
    const supported = d && !d.parent && !isController(d) && location.protocol !== 'file:';
    button.hidden = !supported || !(admin || preview());
    el.hidden = true;
    if (!supported) return;
    button.onclick = () => open(d);
    try {
      const [r, s] = await Promise.all([api('devices/'+d.id+'/restart'), d.platform === 'iosxe' ? api('devices/'+d.id+'/software') : null]);
      if (selected !== d.id) return;
      const parts = [];
      if (r.pending) parts.push(`${chip(r.pending.state)} Restart ${esc(localLabel(r.pending))}`);
      if (s?.pending) parts.push(`${chip(s.pending.state)} Update to ${esc(s.pending.image.version)} ${esc(localLabel(s.pending))}`);
      el.innerHTML = parts.map(p=>`<button class="task-line" data-open-task>${p}${icon('right')}</button>`).join('');
      el.hidden = !parts.length;
      el.onclick = e => { if (e.target.closest('[data-open-task]')) open(d, s?.pending && !r.pending ? 'software' : 'restart') };
    } catch { el.hidden = true }
  }

  // ------------------------------------------------------------ Scheduled tasks page
  const pageState = {restarts:null, jobs:null, images:null, error:'', key:''};
  async function page() {
    const view = $('tasks-view');
    const key = tenant + '|' + ($('site')?.value || '');
    if (pageState.key !== key) { pageState.restarts = pageState.jobs = pageState.images = null; pageState.key = key }
    draw_();
    if (preview()) return;
    try {
      const site = $('site')?.value && $('site').value !== 'all' ? $('site').value : '';
      const q = site ? '?site='+encodeURIComponent(site) : '';
      const [restarts, jobs, images] = await Promise.all([api('restarts'+q), api('software/jobs'+q), admin ? api('software/images') : []]);
      Object.assign(pageState, {restarts, jobs, images, error:''});
    } catch (err) { pageState.error = err.message }
    if (readRoute().page === 'tasks' && view) draw_();
  }
  function draw_() {
    const view = $('tasks-view');
    if (!view) return;
    if (preview()) { view.innerHTML = `<section class="panel">${empty('history','Scheduled tasks need the Stratum server','Restarts and software updates run through the server and its site connectors.')}</section>`; return }
    if (!pageState.restarts) { view.innerHTML = `<section class="panel">${empty('sync','Loading scheduled tasks',pageState.error)}</section>`; return }
    const zoneOf = site => locations.find(s=>s.name===site)?.timezone || '';
    const rows = [
      ...pageState.restarts.map(r=>({kind:'Restart', at:r.at, state:r.state, device:r.device, name:r.device_name, site:r.site,
        when:localLabel(r), what:r.reason, by:r.actor, detail:r.outcome || '', zone:r.timezone})),
      ...pageState.jobs.map(j=>({kind:'Software update', at:j.at, state:j.state, device:j.device, name:j.device_name, site:j.site,
        when:localLabel(j), what:j.image.version+' · '+j.image.filename, by:j.actor, detail:j.detail, zone:j.timezone, progress:j.state==='staging' ? j.progress : null})),
    ];
    const upcoming = rows.filter(r=>[...OPEN_RESTART, ...OPEN_UPDATE].includes(r.state)).sort((a,b)=>a.at-b.at);
    const past = rows.filter(r=>!upcoming.includes(r)).sort((a,b)=>b.at-a.at).slice(0,40);
    const line = r => [
      `<button class="link" data-task-device="${esc(r.device)}" data-task-kind="${r.kind==='Restart' ? 'restart' : 'software'}">${esc(r.name)}</button>`,
      esc(r.kind), `${esc(r.when)}${zoneOf(r.site) && zoneOf(r.site)!==r.zone ? '' : ''}<small class="muted"> ${esc(r.site)}</small>`,
      chip(r.state) + (r.progress != null ? ` <small>${r.progress}%</small>` : ''), esc(r.what), `<small>${esc(r.detail)}</small>`];
    const heads = ['Device','Task','When (site time)','State','What','Details'];
    view.innerHTML = `<p>Restarts and software updates at ${$('site')?.value && $('site').value!=='all' ? esc($('site').value) : 'every site'}, in each site’s own time zone.
      Schedule one from a device page with <b>Schedule</b>.</p>
      <section class="panel"><div class="panel-title"><h2>Upcoming</h2><span class="count">${upcoming.length}</span></div>
        ${upcoming.length ? table(heads, upcoming.map(line)) : empty('history','Nothing scheduled','Open a device and choose Schedule to plan a restart or a software update.')}</section>
      <section class="panel"><div class="panel-title"><h2>Finished</h2><span class="count">${past.length}</span></div>
        ${past.length ? table(heads, past.map(line)) : empty('check','No finished tasks yet','')}</section>
      ${admin ? '<section class="panel" id="software-library"></section>' : ''}
      ${pageState.error ? `<p class="alert">${esc(pageState.error)}</p>` : ''}`;
    libraryDraw();
  }
  function libraryDraw() {
    const el = $('software-library');
    if (!el || !pageState.images) return;
    const u = state.uploading;
    el.innerHTML = `<div class="panel-title"><h2>Software images</h2><span class="count">${pageState.images.length}</span></div>
      <p class="report-note-muted">Cisco Catalyst 9000 install images (cat9k_iosxe, cat9k_lite_iosxe). Kept on the Stratum server and sent to a switch, or to a site connector, only for a scheduled update.</p>
      ${pageState.images.length ? table(['Image','Release','For','Size','Checksums','Uploaded',''], pageState.images.map(i=>[
        `<code>${esc(i.filename)}</code>${i.present ? '' : ' <span class="badge error">File missing</span>'}`, esc(i.version), esc(i.models), esc(sizeText(i.size)),
        `<small class="mono" title="SHA-512 ${esc(i.sha512)}">MD5 ${esc(i.md5)}</small>${i.published ? ' <span class="badge online">Matches Cisco</span>' : ''}`,
        `${esc(date(i.stamp))}<small class="muted block">by ${esc(i.actor)}</small>`,
        i.in_use ? '<small>In use</small>' : `<button class="link danger" data-image-delete="${esc(i.id)}">Delete</button>`])) : ''}
      ${u ? uploadBlock() : `<div class="task-row library-upload"><label>Image file<input type="file" id="library-file" accept=".bin"></label>
        <label>Cisco’s MD5 or SHA-512 (recommended)<input id="library-published" maxlength="140" spellcheck="false"></label>
        <button data-library-upload>${icon('download')}Upload</button></div>`}`;
  }
  document.addEventListener('click', async e => {
    const dev = e.target.closest('[data-task-device]');
    if (dev) {
      const d = devices.find(x=>x.id===dev.dataset.taskDevice);
      if (d) open(d, dev.dataset.taskKind);
      return;
    }
    if (e.target.closest('[data-library-upload]')) {
      const file = $('library-file')?.files?.[0];
      if (!file) { pageState.error = 'Choose the image file first.'; return draw_() }
      await uploadImage(file, $('library-published')?.value || '', async () => {
        try { pageState.images = await api('software/images') } catch {}
        pageState.error = state.error; state.error = '';
        draw_();
      });
      return;
    }
    if (e.target.closest('#software-library [data-task="upload-stop"]') && state.uploading) { state.uploading.stop = true; return }
    const del = e.target.closest('[data-image-delete]');
    if (del) {
      del.disabled = true;
      try { await api('software/images/'+del.dataset.imageDelete+'/delete', {}); pageState.images = await api('software/images') }
      catch (err) { pageState.error = err.message }
      draw_();
    }
  });

  return {open, page, detailStatus};
})();
