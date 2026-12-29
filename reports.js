'use strict';

// Overview › Reports: the organization's weekly PDF report, when it is made, who gets it
// by email, and the reports made so far (reports.py). See docs/reports.md.
const reportsView = (() => {
  const {esc, options} = opUI;
  const weekdays = ['Monday','Tuesday','Wednesday','Thursday','Friday','Saturday','Sunday'];
  const state = {note:'', zones:null, timer:0};
  const here = Intl.DateTimeFormat().resolvedOptions().timeZone;
  const again = () => { $('operations-view').key = null; return showOperation() };
  const people = n => `${formatCount(n)} ${n === 1 ? 'person' : 'people'}`;
  const share = n => n == null ? '—' : Number(n.toFixed(3)) + '%';
  const clock = h => `${String(h).padStart(2,'0')}:00`;
  // Days belong to the report's own time zone, whoever looks at them.
  const inZone = (at, zone, more={}) => new Date(at * 1000).toLocaleDateString([], {timeZone:zone, month:'short', day:'numeric', ...more});
  const span = r => `${inZone(r.started, r.timezone)} to ${inZone(r.ended - 1, r.timezone, {year:'numeric'})}`;

  function status(r) {
    if (r.state === 'queued') return `<span class="badge pending">Being made</span>${r.problem ? `<small class="port-sub">${esc(r.problem)} Stratum tries again.</small>` : ''}`;
    if (r.state === 'sending') return `<span class="badge pending">Sending</span>${r.problem ? `<small class="port-sub">${esc(r.problem)} Stratum tries again.</small>` : ''}`;
    if (r.state === 'failed') return `<span class="badge error">${r.bytes ? 'Not emailed' : 'Failed'}</span><small class="port-sub">${esc(r.problem || '')}</small>`;
    return r.emailed ? `<span class="badge online">Emailed</span><small class="port-sub">to ${people(r.recipients.length)}, ${esc(date(r.emailed))}</small>` : '<span class="badge online">Ready</span>';
  }

  function form(data) {
    const s = data.schedule || {enabled:false, weekday:0, hour:7, timezone:here, recipients:data.suggested};
    const zones = state.zones?.includes(s.timezone) || !s.timezone ? state.zones || [] : [s.timezone, ...state.zones || []];
    const next = s.due ? new Date(s.due * 1000).toLocaleString([], {timeZone:s.timezone, weekday:'long', month:'long', day:'numeric', hour:'numeric', minute:'2-digit'}) : '';
    return `<form class="op-box report-form"><div class="op-row"><h2>Schedule</h2><span class="badge ${s.due ? 'online' : 'muted'}">${s.due ? 'On' : 'Off'}</span>${next ? `<small>Next report ${esc(next)} (${esc(s.timezone)})</small>` : ''}</div>
      <label class="inline"><input type="checkbox" name="enabled" ${s.enabled || !data.schedule ? 'checked' : ''}> Make a report every week</label>
      ${data.flare || s.flare ? `<label class="inline"><input type="checkbox" name="flare" ${s.flare ? 'checked' : ''}> Make a Stratum Flare report on the 1st of every month, at the same time${s.flare_due ? `, next on ${esc(inZone(s.flare_due, s.timezone, {year:'numeric'}))}` : ''}</label>` : ''}
      <div class="report-when"><label>Day<select name="weekday">${options(weekdays.map((d, i) => [String(i), d]), String(s.weekday))}</select></label>
        <label>Time<select name="hour">${options(Array.from({length:23}, (_, i) => [String(i + 1), clock(i + 1)]), String(s.hour))}</select></label>
        <label>Time zone<select name="timezone" required>${options(zones, s.timezone)}</select></label></div>
      <label>Email it to <small>(one address per line; leave empty to only keep it here)</small><textarea name="recipients" rows="3" maxlength="6000" spellcheck="false">${esc(s.recipients.join('\n'))}</textarea></label>
      <p>Anyone on this list gets the whole report, with device names and open risks. The weekly report covers the seven full days before the day it is made${data.flare ? ', the one about Stratum Flare the month before: how many attackers your firewalls blocked, and which ones other clients caught first, without their names' : ''}.</p>
      ${data.mailbox ? `<p>Sent from ${esc(data.sender)}.</p>` : '<p class="alert">No mailbox is connected, so reports are kept here but not emailed. <button type="button" class="link" data-alerts>Set up email delivery</button></p>'}
      <div class="op-row"><button type="submit" class="primary">Save schedule</button></div><p role="alert"></p></form>`;
  }

  function list(data) {
    if (!data.reports.length) return empty('history','No reports yet','Make one now, or save a schedule and the first one appears here on its day.');
    const can = data.schedule?.recipients.length && data.mailbox;
    const weekly = data.reports.filter(r => r.kind !== 'flare'), monthly = data.reports.filter(r => r.kind === 'flare');
    const about = r => `<b>${esc(span(r))}</b><small class="port-sub">${r.scheduled ? 'Scheduled' : 'Made by ' + esc(r.actor)}, ${esc(date(r.created))}</small>`;
    const file = r => r.bytes ? `<span class="op-row"><button type="button" data-pdf="${esc(r.id)}">${icon('download')}PDF</button>${can && ['done','failed'].includes(r.state) ? `<button type="button" class="link" data-email="${esc(r.id)}">${r.emailed ? 'Email again' : 'Email'}</button>` : ''}</span>` : '—';
    const n = (r, k) => r.summary ? formatCount(r.summary[k]) : '—';
    return (weekly.length ? table(['Week','Polls answered','Internet','Open issues','Health score','Status','Report'], weekly.map(r => {
      const s = r.summary;
      return [about(r),
        s ? share(s.answered) : '—', s ? share(s.internet) : '—',
        s ? `${formatCount(s.open_issues)}${s.critical_issues ? `<small class="port-sub">${formatCount(s.critical_issues)} critical</small>` : ''}` : '—',
        s?.score ?? '—', status(r),
        file(r)];
    })) : '') + (monthly.length ? `<h3>Stratum Flare</h3>${table(['Time','Attackers blocked','Caught first at other clients','Connections blocked','Status','Report'], monthly.map(r => [about(r), n(r, 'blocked'), n(r, 'elsewhere'), r.summary ? formatCount(r.summary.in + r.summary.out) : '—', status(r), file(r)]))}` : '');
  }

  async function save(id) {
    const headers = {};
    if (tenant) headers['X-Stratum-Organization'] = tenant;
    const r = await fetch(`./reports/${encodeURIComponent(id)}/pdf`, {headers, signal:AbortSignal.timeout(60000)});
    if (!r.ok) throw Error((await r.json().catch(() => ({}))).detail || 'The report could not be downloaded.');
    const link = document.createElement('a');
    link.href = URL.createObjectURL(await r.blob());
    link.download = r.headers.get('Content-Disposition')?.match(/filename="([^"]+)"/)?.[1] || 'weekly-report.pdf';
    link.click();
    setTimeout(() => URL.revokeObjectURL(link.href), 1000);
  }

  function draw(root, data) {
    const making = data.reports.some(r => r.state === 'queued');
    root.innerHTML = `<div id="report-page"><p>A PDF for the whole organization: uptime of devices and internet connections, how full ports and devices are, and the open risks.</p>
      ${form(data)}<div class="op-row report-head"><h2>Reports</h2><span class="op-row"><button type="button" data-make ${making ? 'disabled' : ''}>${making ? 'Making a report…' : 'Make a report now'}</button>${data.flare ? `<button type="button" data-make-flare ${making ? 'disabled' : ''}>Stratum Flare, last 30 days</button>` : ''}</span></div>
      <p role="status">${esc(state.note)}</p><div data-list>${list(data)}</div></div>`;
    const say = text => { state.note = text; root.querySelector('[role=status]').textContent = text };
    const box = root.querySelector('form');
    box.onsubmit = async e => {
      e.preventDefault();
      const f = box.elements, button = e.submitter, warn = box.querySelector('[role=alert]');
      warn.textContent = '';
      button.disabled = true;
      try {
        const recipients = f.recipients.value.split(/[\s,;]+/).filter(Boolean);
        await api('reports/schedule', {enabled:f.enabled.checked, weekday:Number(f.weekday.value), hour:Number(f.hour.value), timezone:f.timezone.value, recipients, flare:!!f.flare?.checked});
        state.note = f.enabled.checked ? 'Schedule saved.' : 'Weekly reports are off.';
        root.dataset.dirty = '';
        await again();
      } catch (error) { warn.textContent = error.message; button.disabled = false }
    };
    box.oninput = () => { root.dataset.dirty = '1' };
    const alerts = box.querySelector('[data-alerts]');
    if (alerts) alerts.onclick = () => navigate('alerts');
    for (const b of root.querySelectorAll('[data-make],[data-make-flare]')) b.onclick = async e => {
      e.target.disabled = true;
      try {
        await api('reports', {timezone:box.elements.timezone.value, ...('makeFlare' in b.dataset ? {kind:'flare'} : {})});
        state.note = 'The report is being made. It appears below in a moment.';
        await again();
      } catch (error) { say(error.message); e.target.disabled = false }
    };
    wire(root, data, say);
  }

  function wire(root, data, say) {
    for (const b of root.querySelectorAll('[data-pdf]')) b.onclick = async () => {
      b.disabled = true;
      try { await save(b.dataset.pdf) } catch (error) { say(error.message) } finally { b.disabled = false }
    };
    for (const b of root.querySelectorAll('[data-email]')) b.onclick = async () => {
      const to = data.schedule.recipients;
      if (!confirm(`Email this report to ${to.join(', ')}?`)) return;
      try { await api(`reports/${encodeURIComponent(b.dataset.email)}/email`, {send:true}); state.note = `Sending to ${people(to.length)}.`; await again() }
      catch (error) { say(error.message) }
    };
  }

  async function show(root, current) {
    if (preview()) { root.innerHTML = '<div id="report-page"><p>Sign in to Stratum Core to make weekly reports.</p></div>'; return }
    const [data, zones] = await Promise.all([api('reports'), state.zones || api('timezones').catch(() => null)]);
    if (!current()) return;
    state.zones = zones;
    // A report that is being made or sent is followed without waiting for the next refresh.
    clearTimeout(state.timer);
    if (data.reports.some(r => ['queued','sending'].includes(r.state) && !r.problem)) state.timer = setTimeout(() => { if (page === 'reports') showOperation() }, 4000);
    const key = JSON.stringify([tenant, data, !!zones]);
    if (root.key === key && root.children.length) return;
    root.key = key;
    // Typed but unsaved schedule changes stay: then only the list is drawn again.
    if (root.dataset.dirty === '1' && root.querySelector('#report-page form') && root.reportTenant === tenant) {
      const making = data.reports.some(r => r.state === 'queued'), make = root.querySelector('[data-make]');
      make.disabled = making; make.textContent = making ? 'Making a report…' : 'Make a report now';
      if (root.querySelector('[data-make-flare]')) root.querySelector('[data-make-flare]').disabled = making;
      root.querySelector('[data-list]').innerHTML = list(data);
      wire(root, data, text => { state.note = text; root.querySelector('[role=status]').textContent = text });
      return;
    }
    if (root.reportTenant !== tenant) state.note = '';
    root.reportTenant = tenant;
    root.dataset.dirty = '';
    draw(root, data);
    if (!data.reports.some(r => r.state !== 'done')) state.note = '';
  }
  return {page:show};
})();
operationsPages.reports = reportsView.page;

// One site as a PDF, made on the click (site_documentation.py). See docs/site-documentation.md.
const siteDocument = (() => {
  const state = {site:'', tenant:'', page:'', busy:false, note:''};
  const mine = () => state.tenant === tenant && state.page === page;
  // The site pages are drawn again after each poll, so the button and the line below it
  // take their words from here.
  const label = site => mine() && state.busy && state.site === site ? 'Making the PDF…' : '';
  const line = site => `<p id="site-document-status" class="site-document-status" role="status">${escapeText(note(site))}</p>`;
  const note = site => mine() && (!site || state.site === site) ? state.note : '';

  async function fetchPdf(site) {
    // Someone with access to single sites opens this one, whichever is chosen above.
    const headers = {'X-Stratum-Site':encodeURIComponent(site)};
    if (tenant) headers['X-Stratum-Organization'] = tenant;
    const query = new URLSearchParams({site, timezone:Intl.DateTimeFormat().resolvedOptions().timeZone});
    const r = await fetch('./documentation?' + query, {headers, signal:AbortSignal.timeout(120000)})
      .catch(() => { throw Error('Cannot reach Stratum Core. Check the connection and retry.') });
    if (!r.ok) throw Error((await r.json().catch(() => ({}))).detail || 'The document could not be made.');
    const link = document.createElement('a');
    link.href = URL.createObjectURL(await r.blob());
    link.download = r.headers.get('Content-Disposition')?.match(/filename="([^"]+)"/)?.[1] || 'site-documentation.pdf';
    link.click();
    setTimeout(() => URL.revokeObjectURL(link.href), 1000);
  }

  async function make(site) {
    if (state.busy) return;
    Object.assign(state, {site, tenant, page, busy:true, note:`Making the documentation of ${site}…`});
    drawDirectory();
    try {
      await fetchPdf(site);
      state.note = `The documentation of ${site} is in your downloads.`;
    } catch (error) { state.note = error.message }
    state.busy = false;
    if (mine()) drawDirectory();
  }
  return {make, line, label};
})();
