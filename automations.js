'use strict';
// Operations › Automations (automations.py, automation_catalog.py).
// Tabs: Overview, My automations, Template library, Execution history, Scheduled jobs,
// Pending approvals, Settings. The guided builder lays a workflow out as connected
// blocks (WHEN, IF, THEN, OTHERWISE, FINALLY, ON RECOVERY) and shows the server's
// plain-English summary before anything is enabled. Every action is a fixed definition
// from the catalog. Only Block the client at the firewall changes anything on a device.
const automationsView = (() => {
  const esc = escapeText;
  const TABS = [['overview','Overview'],['mine','My automations'],['templates','Template library'],
    ['history','Execution history'],['scheduled','Scheduled jobs'],['approvals','Pending approvals'],['settings','Settings']];
  const SECTIONS = [
    ['then','THEN','Actions when the conditions are met'],
    ['otherwise','OTHERWISE','Actions when they are not'],
    ['finally','FINALLY','Notifications and reporting, after either branch'],
    ['recovery','ON RECOVERY','When the trigger clears'],
  ];
  const DAYS = ['Mon','Tue','Wed','Thu','Fri','Sat','Sun'];
  const statusTone = {enabled:'online', disabled:'muted', suspended:'error', archived:'muted'};
  const statusText = {enabled:'Enabled', disabled:'Disabled', suspended:'Suspended', archived:'Archived'};
  const runTone = {succeeded:'online', failed:'error', blocked:'error', running:'stale', waiting:'stale', queued:'stale', skipped:'muted', cancelled:'muted'};
  const runText = {succeeded:'Succeeded', failed:'Failed', blocked:'Blocked', running:'Running', waiting:'Waiting', queued:'Queued', skipped:'Skipped', cancelled:'Cancelled'};
  const stepMark = {done:['check','online'], failed:['close','error'], skipped:['right','muted'], simulated:['flask','partial'],
    running:['sync','stale'], waiting:['history','stale'], pending:['dots','muted'], cancelled:['close','muted']};
  const kindText = {event:'Event', schedule:'Schedule', manual:'Run now', recovery:'Recovery', simulation:'Simulation', retry:'Retry'};
  const riskTone = {informational:'muted', low:'online', moderate:'partial', high:'error', critical:'error'};
  const state = {tab:'overview', catalog:null, list:null, overview:null, runs:null, run:null, scheduled:null, settings:null,
    destinations:null, deliveries:null, filters:{q:'', site:'', category:'', platform:'', status:'', owner:''},
    historyFilter:{automation:'', state:''}, every:false, notice:'', error:'', key:''};
  let draft = null, summaryTimer = 0;

  const level = () => currentUser.level || (currentUser.platform_admin ? 'global' : currentUser.role === 'admin' ? (currentUser.scope ? 'site' : 'organization') : 'read');
  const canCreate = () => ['global','organization','site'].includes(level());
  const orgAdmin = () => ['global','organization'].includes(level());
  const orgName = id => (currentUser.organizations || []).find(o => o.id === id)?.name || id;
  const option = (value, label, selected, disabled=false) =>
    `<option value="${esc(value)}"${selected ? ' selected' : ''}${disabled ? ' disabled' : ''}>${esc(label)}</option>`;
  const badge = (tone, text) => `<span class="badge ${tone}">${esc(text)}</span>`;
  const ago = stamp => {
    if (!stamp) return '—';
    const s = Math.round(now() - stamp);
    if (s < 0) { const f = -s; return 'in ' + (f < 3600 ? Math.max(1, Math.round(f/60)) + ' min' : f < 172800 ? Math.round(f/3600) + ' h' : Math.round(f/86400) + ' days') }
    return s < 60 ? 'just now' : s < 3600 ? Math.round(s/60) + ' min ago' : s < 172800 ? Math.round(s/3600) + ' h ago' : Math.round(s/86400) + ' days ago';
  };
  const duration = s => s == null ? '—' : s < 60 ? s + ' s' : s < 3600 ? Math.round(s/60) + ' min' : (s/3600).toFixed(1) + ' h';

  async function load(force=false) {
    const jobs = [];
    if (!state.catalog) jobs.push(api('automations/catalog').then(c => state.catalog = c));
    if (force || !state.list) jobs.push(api('automations').then(l => state.list = l));
    if (state.tab === 'overview' && (force || !state.overview)) jobs.push(api('automations/overview').then(o => state.overview = o));
    if (state.tab === 'history' && (force || !state.runs)) {
      const q = new URLSearchParams({...state.historyFilter, every: state.every ? 'true' : 'false'});
      jobs.push(api('automations/runs?' + q).then(r => state.runs = r));
    }
    if (state.tab === 'scheduled' && (force || !state.scheduled)) jobs.push(api('automations/scheduled').then(s => state.scheduled = s));
    if ((state.tab === 'settings' || !state.destinations) && (force || !state.destinations)) jobs.push(api('automations/destinations').then(d => state.destinations = d));
    if (state.tab === 'settings' && (force || !state.settings)) {
      jobs.push(api('automations/settings').then(s => state.settings = s));
      if (orgAdmin()) jobs.push(api('automations/deliveries').then(d => state.deliveries = d));
    }
    await Promise.all(jobs);
  }

  async function render(root, current) {
    root.classList.add('ops', 'automations');
    if (location.protocol === 'file:') {
      root.innerHTML = `<section class="panel">${empty('sync','Automations need the Stratum server','Workflows run in the server’s worker against live monitoring data.')}</section>`;
      return;
    }
    const key = tenant + '|' + siteChoice;
    if (state.key !== key) Object.assign(state, {key, list:null, overview:null, runs:null, run:null, scheduled:null, settings:null, destinations:null, deliveries:null});
    if (!root.querySelector('.auto-tabs')) root.innerHTML = '<p role="status">Loading automations…</p>';
    try { await load() } catch (e) { state.error = e.message }
    if (!current()) return;
    draw(root);
  }

  function draw(root = $('operations-view')) {
    if (state.notice !== state.shown) { state.shown = state.notice; state.noticeAt = Date.now() }
    const stoppedNote = state.overview?.stopped || '';
    root.innerHTML = `<div class="auto-head">
        <div class="segmented auto-tabs" role="tablist" aria-label="Automations">${TABS.map(([k,label]) =>
          `<button role="tab" data-auto-tab="${k}" aria-selected="${state.tab===k}" aria-pressed="${state.tab===k}">${label}${
            k==='approvals' && state.overview?.pending_approvals ? ` <small>${state.overview.pending_approvals}</small>` : ''}</button>`).join('')}</div>
        ${canCreate() ? `<button class="primary" data-auto-new>${icon('plus')}New automation</button>` : ''}
      </div>
      ${stoppedNote ? `<p class="alert auto-stop" role="alert">${icon('warning')}${esc(stoppedNote)}</p>` : ''}
      ${state.notice ? `<p class="auto-notice" role="status">${esc(state.notice)}</p>` : ''}
      ${state.error ? `<p class="alert" role="alert">${esc(state.error)}</p>` : ''}
      <div class="auto-body">${body()}</div>`;
    if (Date.now() - (state.noticeAt || 0) > 15000) state.notice = '';
    state.error = '';
    bind(root);
  }

  function body() {
    if (!state.catalog || !state.list) return '<p role="status">Loading…</p>';
    switch (state.tab) {
      case 'overview': return overviewTab();
      case 'mine': return tableBlock(true);
      case 'templates': return templatesTab();
      case 'history': return state.run ? runTab(state.run) : historyTab();
      case 'scheduled': return scheduledTab();
      case 'approvals': return approvalsTab();
      case 'settings': return settingsTab();
    }
    return '';
  }

  // ------------------------------------------------------------ overview
  function overviewTab() {
    const o = state.overview;
    if (!o) return '<p role="status">Loading…</p>';
    const saved = o.minutes_saved >= 120 ? (o.minutes_saved/60).toFixed(1) + ' h' : o.minutes_saved + ' min';
    const tile = (label, value, tone='', hint='') => `<div class="auto-kpi"><small>${label}</small><b class="${tone}">${value}</b>${hint ? `<small>${hint}</small>` : ''}</div>`;
    return `<div class="auto-kpis">
        ${tile('Enabled', `${o.enabled}<small> / ${o.total}</small>`)}
        ${tile('Successful', o.succeeded, '', 'last 30 days')}
        ${tile('Failed', o.failed, o.failed ? 'error' : '', 'last 30 days')}
        ${tile('Pending approvals', o.pending_approvals)}
        ${tile('Scheduled', o.scheduled)}
        ${tile('Estimated time saved', o.minutes_saved ? saved : '—', '', 'from per-step estimates')}
      </div>
      <div class="auto-split">
        <section class="panel"><div class="panel-title"><h2>Recent activity</h2><button class="link" data-auto-tab="history">All executions</button></div>
          ${o.recent.length ? `<ul class="auto-activity">${o.recent.map(r => `<li><button class="link" data-run="${esc(r.id)}">${esc(r.automation_name)}</button>
            <span>${esc(r.trigger_text)}</span>${badge(runTone[r.state], runText[r.state])}<small>${ago(r.created)}</small></li>`).join('')}</ul>`
            : `<p class="auto-empty">No executions yet.</p>`}
        </section>
        <section class="panel"><div class="panel-title"><h2>Open incidents</h2><span class="count">${o.incidents.length}</span></div>
          ${o.incidents.length ? `<ul class="auto-activity">${o.incidents.map(i => `<li><b>${esc(i.title)}</b><span>${esc(i.site || '')}${i.parent ? ' · part of ' + esc(i.parent) : ''}</span>
            ${badge(i.severity === 'critical' ? 'error' : i.severity === 'major' ? 'partial' : 'muted', i.severity)}<small>${ago(i.opened)}</small></li>`).join('')}</ul>`
            : `<p class="auto-empty">No open incidents from automations.</p>`}
        </section>
      </div>
      ${tableBlock(false)}`;
  }

  // ------------------------------------------------------------ automation table
  function filtered(mine) {
    const f = state.filters;
    const q = f.q.trim().toLowerCase();
    return state.list.filter(a =>
      (!mine || !f.owner || a.owner === f.owner) && (!f.owner || a.owner === f.owner) &&
      (!q || [a.name, a.trigger_label, a.category, a.owner, a.site_text].join(' ').toLowerCase().includes(q)) &&
      (!f.site || !a.sites.length || a.sites.includes(f.site)) &&
      (!f.category || a.category === f.category) && (!f.status || a.status === f.status) &&
      (!f.platform || a.platforms.includes(f.platform)));
  }
  function tableBlock(mine) {
    const f = state.filters;
    if (mine && f.owner === '' && state.list.some(a => a.owner === currentUser.name)) f.owner = currentUser.name;
    const rows = filtered(mine);
    const categories = [...new Set(state.list.map(a => a.category).filter(Boolean))].sort();
    const owners = [...new Set(state.list.map(a => a.owner))].sort();
    const plats = [...new Set(state.list.flatMap(a => a.platforms))].sort();
    const filters = `<form class="auto-filters" data-auto-filters>
        <label class="auto-search">${icon('search')}<input name="q" type="search" placeholder="Search automations" value="${esc(f.q)}" aria-label="Search automations"></label>
        <select name="site" aria-label="Site">${option('', 'Every site', !f.site)}${locations.map(s => option(s.name, s.name, f.site === s.name)).join('')}</select>
        <select name="category" aria-label="Category">${option('', 'Every category', !f.category)}${categories.map(c => option(c, c, f.category === c)).join('')}</select>
        <select name="platform" aria-label="Device platform">${option('', 'Every platform', !f.platform)}${plats.map(p => option(p, p, f.platform === p)).join('')}</select>
        <select name="status" aria-label="Status">${option('', 'Any status', !f.status)}${Object.entries(statusText).map(([k,v]) => option(k, v, f.status === k)).join('')}</select>
        <select name="owner" aria-label="Owner">${option('', 'Any owner', !f.owner)}${owners.map(o => option(o, o === currentUser.name ? o + ' (you)' : o, f.owner === o)).join('')}</select>
      </form>`;
    const line = a => {
      const controls = a.can_manage ? `<details class="auto-menu"><summary aria-label="Actions for ${esc(a.name)}">${icon('dots')}</summary><div>
          ${a.status === 'enabled' ? `<button data-act="disable" data-id="${a.id}">Disable</button>` : a.status !== 'archived' ? `<button data-act="enable" data-id="${a.id}">Enable…</button>` : ''}
          ${a.status !== 'archived' ? `<button data-act="run" data-id="${a.id}">Run now</button>` : ''}
          <button data-act="simulate" data-id="${a.id}">Simulate</button>
          ${a.status !== 'archived' ? `<button data-act="edit" data-id="${a.id}">Edit</button>` : ''}
          <button data-act="duplicate" data-id="${a.id}">Duplicate</button>
          <button data-act="history" data-id="${a.id}">View history</button>
          ${a.status !== 'archived' ? `<button data-act="archive" data-id="${a.id}" class="danger">Archive</button>` : ''}
        </div></details>` : `<button class="link" data-act="history" data-id="${a.id}">History</button>`;
      return [
        `<button class="link auto-name" data-act="${a.can_manage && a.status !== 'archived' ? 'edit' : 'history'}" data-id="${a.id}">${esc(a.name)}</button>${a.category ? `<small class="muted block">${esc(a.category)}</small>` : ''}${a.problem ? `<small class="block auto-problem">${esc(a.problem)}</small>` : ''}`,
        badge(statusTone[a.status], statusText[a.status]),
        esc(orgName(a.organization)),
        esc(a.site_text),
        esc(a.trigger_label),
        `${a.actions.length} <small class="muted">· ${badge(riskTone[a.risk], a.risk)}</small>`,
        a.last_run ? `${ago(a.last_run)}${a.last_state ? `<small class="block">${badge(runTone[a.last_state] || 'muted', runText[a.last_state] || a.last_state)}</small>` : ''}` : '—',
        a.next_run ? ago(a.next_run) : '—',
        a.success_rate == null ? '—' : a.success_rate + '%',
        esc(a.owner),
        controls,
      ];
    };
    const tableHtml = rows.length ? table(['Automation','Status','Organization','Site scope','Trigger','Actions','Last execution','Next execution','Success','Owner',''], rows.map(line))
      : state.list.length ? `<p class="auto-empty">No automation matches these filters.</p>`
      : `<div class="auto-empty">${empty('sync','No automations yet', canCreate() ? 'Start from a template or build your own. New automations start disabled.' : 'Administrators create automations.',
          canCreate() ? `<button data-auto-tab="templates">Template library</button>` : '')}</div>`;
    return `<section class="panel auto-table"><div class="panel-title"><h2>${mine ? 'My automations' : 'Automations'}</h2><span class="count">${rows.length}</span>
      <label class="inline auto-archived"><input type="checkbox" data-archived ${state.showArchived ? 'checked' : ''}> Show archived</label></div>${filters}${tableHtml}</section>`;
  }

  // ------------------------------------------------------------ templates
  function templatesTab() {
    const t = state.catalog.templates;
    return `<section class="panel"><div class="panel-title"><h2>Template library</h2><span class="count">${t.length}</span></div>
      <p class="auto-lead">Every template is created disabled. Choose sites and a destination, review the summary, then enable it.</p>
      <div class="auto-templates">${t.map(x => `<details class="auto-template">
        <summary><span class="auto-num">${esc(x.number)}</span><b>${esc(x.name)}</b><span class="muted">${esc(x.category)}</span>${badge(riskTone[x.risk], 'Risk: ' + x.risk)}</summary>
        <p>${esc(x.description)}</p>
        <dl class="auto-facts">
          <div><dt>Business purpose</dt><dd>${esc(x.purpose)}</dd></div>
          <div><dt>Prerequisites</dt><dd>${x.prerequisites.map(esc).join('<br>')}</dd></div>
          <div><dt>Supported platforms</dt><dd>${esc(x.platforms)}</dd></div>
          <div><dt>Trigger</dt><dd>${esc(state.catalog.triggers[x.definition.trigger.type].label)}</dd></div>
          <div><dt>Conditions</dt><dd>${x.definition.conditions.rules.length ? x.definition.conditions.rules.map(r => esc(ruleText(r))).join('<br>') : 'None'}</dd></div>
          <div><dt>Actions</dt><dd>${SECTIONS.flatMap(([k,label]) => (x.definition[k] || []).map(s => `<small class="muted">${label}</small> ${esc(actionLabel(s.action))}`)).join('<br>')}</dd></div>
          <div><dt>Approval</dt><dd>${esc(x.approval)}</dd></div>
          <div><dt>Recovery behavior</dt><dd>${esc(x.recovery_behavior)}</dd></div>
          <div><dt>Configurable</dt><dd>${x.configurable.map(esc).join(', ')}</dd></div>
        </dl>
        ${canCreate() ? `<p><button class="primary" data-use-template="${esc(x.id)}">Use this template</button></p>` : ''}
      </details>`).join('')}</div></section>`;
  }

  // ------------------------------------------------------------ history
  function historyTab() {
    const rows = state.runs || [];
    const f = state.historyFilter;
    return `<section class="panel"><div class="panel-title"><h2>Execution history</h2><span class="count">${rows.length}</span>
        <form class="auto-filters inline" data-history-filters>
          <select name="automation" aria-label="Automation">${option('', 'Every automation', !f.automation)}${state.list.map(a => option(a.id, a.name, f.automation === a.id)).join('')}</select>
          <select name="state" aria-label="Result">${option('', 'Any result', !f.state)}${Object.entries(runText).map(([k,v]) => option(k, v, f.state === k)).join('')}</select>
          ${level() === 'global' ? `<label class="inline"><input type="checkbox" name="every" ${state.every ? 'checked' : ''}> Every organization</label>` : ''}
          <button type="button" data-refresh>${icon('sync')}Refresh</button>
        </form></div>
      ${rows.length ? table(['Started','Automation','Trigger','Organization','Site','Kind','Result','Duration'], rows.map(r => [
        `<button class="link" data-run="${esc(r.id)}">${esc(date(r.started || r.created))}</button>`,
        esc(r.automation_name), esc(r.trigger_text), esc(orgName(r.tenant)), esc(r.site || '—'), esc(kindText[r.kind] || r.kind),
        badge(runTone[r.state], runText[r.state]) + (r.error ? `<small class="block auto-problem">${esc(r.error)}</small>` : ''),
        duration(r.duration)]))
        : `<p class="auto-empty">No executions match.</p>`}</section>`;
  }

  function runTab(r) {
    const steps = r.steps.map(s => {
      const [glyph, tone] = stepMark[s.state] || ['dots','muted'];
      return `<li class="auto-step ${tone}"><span class="auto-dot ${tone}" title="${esc(s.state)}">${icon(glyph)}</span>
        <div><div class="auto-step-head"><small class="muted">${esc(s.section.toUpperCase())}</small><b>${esc(s.label)}</b>${badge(tone, s.state)}
          ${s.attempts > 1 ? `<small class="muted">${s.attempts} attempts</small>` : ''}${s.finished && s.started ? `<small class="muted">${duration(s.finished - s.started)}</small>` : ''}</div>
          ${s.summary ? `<p>${esc(s.summary)}</p>` : ''}
          ${s.lines?.length ? `<ul class="auto-lines">${s.lines.map(l => `<li>${esc(l)}</li>`).join('')}</ul>` : ''}
          ${s.preview ? `<details class="auto-preview"><summary>Message${r.kind === 'simulation' ? ' that would be sent' : ''}</summary><b>${esc(s.preview.subject)}</b><pre>${esc(s.preview.body)}</pre></details>` : ''}
        </div></li>`;
    }).join('');
    return `<section class="panel auto-run">
      <div class="panel-title"><button class="link" data-back>${icon('left')}Execution history</button><h2>${esc(r.automation_name)}</h2>${badge(runTone[r.state], runText[r.state])}
        ${r.retry ? `<button data-retry="${esc(r.id)}">${icon('sync')}Retry failed steps</button>` : ''}
        ${['queued','waiting','running'].includes(r.state) && canCreate() ? `<button class="danger" data-cancel-run="${esc(r.id)}">Cancel</button>` : ''}</div>
      <dl class="auto-facts auto-run-facts">
        <div><dt>Trigger event</dt><dd>${esc(r.trigger_text)}</dd></div>
        <div><dt>Kind</dt><dd>${esc(kindText[r.kind] || r.kind)}${r.version ? ` · version ${r.version}` : ''}</dd></div>
        <div><dt>Started</dt><dd>${esc(date(r.started || r.created))}</dd></div>
        <div><dt>Duration</dt><dd>${duration(r.duration)}</dd></div>
        <div><dt>Organization and site</dt><dd>${esc(orgName(r.organization))} · ${esc(r.site || 'every site in scope')}</dd></div>
        <div><dt>Devices involved</dt><dd>${r.devices.length ? r.devices.length : '—'}</dd></div>
        <div><dt>Acting as</dt><dd>${esc(r.actor)}</dd></div>
        <div><dt>Approval</dt><dd>${esc(r.approval)}</dd></div>
        <div><dt>Result</dt><dd>${esc(r.result || r.error || '—')}</dd></div>
        <div><dt>Rollback</dt><dd>${esc(r.rollback)}</dd></div>
      </dl>
      ${r.conditions.length ? `<h3>Conditions evaluated <small class="muted">· branch ${esc((r.branch || '').toUpperCase())}</small></h3>
        <ul class="auto-conditions">${r.conditions.map(c => `<li>${icon(c.passed ? 'check' : 'close')}<span>${esc(c.rule)}</span><small class="muted">current value ${esc(c.value)}</small></li>`).join('')}</ul>` : ''}
      <h3>Timeline</h3><ol class="auto-steps">${steps || '<li class="auto-empty">No steps ran.</li>'}</ol>
    </section>`;
  }

  // ------------------------------------------------------------ scheduled, approvals
  function scheduledTab() {
    const rows = state.scheduled || [];
    return `<section class="panel"><div class="panel-title"><h2>Scheduled jobs</h2><span class="count">${rows.length}</span>
        <button class="link" data-go-tasks>Scheduled tasks page</button></div>
      ${rows.length ? table(['Next run (site time)','Automation','Site','Schedule','In'], rows.map(s => [
        `${esc((s.local || '').replace('T', ' '))} <small class="muted">${esc(s.abbr || '')}</small>`,
        `<button class="link" data-act="edit" data-id="${esc(s.automation)}">${esc(s.name)}</button>`,
        esc(s.site || 'Every site'), esc(s.trigger.replace(/^it is /, '')), esc(ago(s.at))]))
        : `<p class="auto-empty">No scheduled automation is enabled.</p>`}</section>`;
  }

  function approvalsTab() {
    return `<section class="panel"><div class="panel-title"><h2>Pending approvals</h2><span class="count">0</span></div>
      <p class="auto-empty">Nothing waits for approval. Automations do not ask for approval yet. If your organization requires a second administrator for changes, an automation does not block clients either.</p></section>`;
  }

  // ------------------------------------------------------------ settings
  function settingsTab() {
    const s = state.settings;
    if (!s) return '<p role="status">Loading…</p>';
    const dests = state.destinations || [];
    const kindName = {email:'Email', teams:'Microsoft Teams', webhook:'Signed webhook'};
    const destTable = dests.length ? table(['Name','Kind','Sends to','Last delivery','Problem', ''], dests.map(d => [
      esc(d.name), esc(kindName[d.kind]), esc(d.hint), d.delivered ? ago(d.delivered) : '—', d.problem ? `<span class="auto-problem">${esc(d.problem)}</span>` : '—',
      s.can_manage ? `<button class="link" data-dest-test="${esc(d.id)}">Send test</button> <button class="link danger" data-dest-remove="${esc(d.id)}" data-name="${esc(d.name)}">Remove</button>` : ''])) : `<p class="auto-empty">No destinations yet.</p>`;
    const p = s.platform;
    return `<section class="panel"><div class="panel-title"><h2>Notification destinations</h2><span class="count">${dests.length}</span></div>
        <p class="auto-lead">Destinations belong to this organization only. Addresses and webhook URLs are stored encrypted and never shown again.</p>
        ${destTable}
        ${s.can_manage ? `<form class="auto-form auto-dest" data-dest-form>
          <label>Name<input name="name" required maxlength="80" placeholder="Network operations"></label>
          <label>Kind<select name="kind">${option('teams','Microsoft Teams (Workflows or incoming webhook)',true)}${option('email','Email')}${option('webhook','Signed webhook (HTTPS)')}</select></label>
          <label data-kind-field="url">Address<input name="url" type="url" maxlength="2000" placeholder="https://…" spellcheck="false"></label>
          <label data-kind-field="email" hidden>Recipients<input name="recipients" maxlength="1000" placeholder="noc@example.com, oncall@example.com"></label>
          <button class="primary" type="submit">Add destination</button>
          <p class="auto-hint">Teams: create a <b>Post to a channel when a webhook request is received</b> workflow in Teams and paste its address. Email is sent from the organization’s Google Workspace or Microsoft 365 mailbox (Alerts › Email delivery). Webhooks are signed with HMAC-SHA256 (<code>X-Stratum-Signature</code>); the signing secret is shown once.</p>
        </form>` : ''}
      </section>
      ${state.deliveries?.length ? `<section class="panel"><div class="panel-title"><h2>Recent deliveries</h2></div>
        ${table(['Queued','Destination','Subject','Outcome','Attempts','Problem'], state.deliveries.slice(0, 25).map(d => [ago(d.stamp), esc(d.destination || '—'), esc(d.subject),
          badge(d.outcome === 'sent' ? 'online' : d.outcome === 'failed' ? 'error' : 'stale', d.outcome), d.attempts, esc(d.problem || '')]))}</section>` : ''}
      <section class="panel"><div class="panel-title"><h2>Organization</h2></div>
        <div class="auto-row"><div><b>Stop this organization’s automations</b><p class="auto-hint">Stops every run and trigger until resumed. Running steps stop before their next step.</p></div>
        ${s.can_manage ? `<button class="${s.organization.suspended ? 'primary' : 'danger'}" data-org-stop="${s.organization.suspended ? 'resume' : 'stop'}">${s.organization.suspended ? 'Resume automations' : 'Stop automations'}</button>`
          : badge(s.organization.suspended ? 'error' : 'online', s.organization.suspended ? 'Stopped' : 'Running')}</div>
      </section>
      ${p ? `<section class="panel"><div class="panel-title"><h2>Platform</h2><small class="muted">Global administrators</small></div>
        <div class="auto-row"><div><b>Emergency stop</b><p class="auto-hint">Stops automations of every organization at once.</p></div>
          <button class="${p.suspended ? 'primary' : 'danger'}" data-platform-stop="${p.suspended ? 'resume' : 'stop'}">${p.suspended ? 'Lift emergency stop' : 'Stop all automations'}</button></div>
        <form class="auto-form" data-platform-form>
          <h3>Limits</h3>
          <div class="auto-grid3">
            <label>Concurrent runs per organization<input type="number" name="concurrency" min="1" max="64" value="${p.concurrency}"></label>
            <label>Event runs per site per hour<input type="number" name="site_hour" min="1" max="10000" value="${p.site_hour}"></label>
            <label>Event runs per automation per hour<input type="number" name="automation_hour" min="1" max="10000" value="${p.automation_hour}"></label>
          </div>
          <label>Approved webhook hosts <small class="muted">· one per line; empty allows any public HTTPS host</small><textarea name="webhook_hosts" rows="2">${esc(p.webhook_hosts.join('\n'))}</textarea></label>
          <h3>Fallback email server (SMTP)</h3><p class="auto-hint">Used only by organizations without a Google Workspace or Microsoft 365 mailbox under Alerts › Email delivery.</p>
          <div class="auto-grid3">
            <label>SMTP host<input name="host" value="${esc(p.smtp.host)}" placeholder="smtp.office365.com"></label>
            <label>Port<input type="number" name="port" value="${p.smtp.port}" min="1" max="65535"></label>
            <label>Security<select name="security">${option('starttls','STARTTLS', p.smtp.security === 'starttls')}${option('tls','TLS', p.smtp.security === 'tls')}</select></label>
            <label>From address<input name="sender" value="${esc(p.smtp.sender)}" placeholder="stratum@example.com"></label>
            <label>User name<input name="username" value="${esc(p.smtp.username)}" autocomplete="off"></label>
            <label>Password<input type="password" name="password" autocomplete="new-password" placeholder="${p.smtp.password_set ? 'Stored · leave empty to keep' : ''}"></label>
          </div>
          <footer><button class="primary" type="submit">Save platform settings</button></footer>
        </form></section>` : ''}`;
  }

  // ------------------------------------------------------------ builder
  const actionLabel = key => state.catalog?.actions[key]?.label || key;
  function ruleText(r) {
    const meta = state.catalog.conditions[r.field] || {label:r.field};
    const op = state.catalog.operators[r.op] || r.op;
    const v = Array.isArray(r.value) ? r.value.join(', ') : r.value;
    return `${meta.label} ${op} ${v}${r.op === 'between' ? ' and ' + r.value2 : ''}`;
  }
  const defaults = params => Object.fromEntries((params || []).map(p => [p.name, Array.isArray(p.default) ? [...p.default] : p.default]));

  function blank() {
    return {name:'', description:'', category:'', sites: siteChoice && siteChoice !== 'all' ? [siteChoice] : [],
      trigger:{type:'device.offline', params:defaults(state.catalog.triggers['device.offline'].params)},
      conditions:{match:'all', rules:[]}, then:[], otherwise:[], finally:[], recovery:[], options:{cooldown_minutes:30}};
  }

  function openBuilder(definition, id=null, template=null) {
    draft = {id, template, def: JSON.parse(JSON.stringify(definition)), summary:'', error:'', status:null};
    let dlg = $('auto-builder');
    if (!dlg) {
      document.body.insertAdjacentHTML('beforeend', `<dialog id="auto-builder" class="auto-dialog" aria-labelledby="auto-builder-title">
        <div class="dialog-head"><h2 id="auto-builder-title">New automation</h2><button class="icon" aria-label="Close" data-builder-close>${icon('close')}</button></div>
        <form id="auto-builder-form" novalidate></form></dialog>`);
      dlg = $('auto-builder');
      dlg.addEventListener('click', builderClick);
      dlg.addEventListener('change', builderChange);
      dlg.addEventListener('input', builderInput);
      $('auto-builder-form').addEventListener('submit', e => e.preventDefault());
    }
    $('auto-builder-title').textContent = id ? 'Edit automation' : template ? 'New automation from template' : 'New automation';
    drawBuilder();
    if (!dlg.open) dlg.showModal();
    refreshSummary();
  }

  function field(p, value, path) {
    const name = `data-path="${esc(path)}"`;
    const label = `<span>${esc(p.label)}${p.unit ? ` <small class="muted">${esc(p.unit)}</small>` : ''}</span>`;
    if (p.type === 'bool') return `<label class="inline auto-check"><input type="checkbox" ${name} ${value ? 'checked' : ''}> ${esc(p.label)}</label>`;
    if (p.type === 'choice') return `<label>${label}<select ${name}>${p.options.map(([k,v]) => option(k, v, value === k)).join('')}</select></label>`;
    if (p.type === 'destination') {
      const list = (state.destinations || []).filter(d => p.kinds.includes(d.kind));
      return `<label>${label}<select ${name} required>${option('', list.length ? 'Choose…' : 'No destination of this kind yet', !value)}${list.map(d => option(d.id, d.name, value === d.id)).join('')}</select></label>`;
    }
    if (p.type === 'days') return `<fieldset class="auto-days"><legend>${label}</legend>${DAYS.map((d,i) =>
      `<label class="inline"><input type="checkbox" data-day="${i}" ${name} ${(value || []).includes(i) ? 'checked' : ''}> ${d}</label>`).join('')}</fieldset>`;
    if (p.type === 'zone') return `<label>${label}<input ${name} list="auto-zones" value="${esc(value)}" spellcheck="false" title="“site” uses each site’s own time zone"></label>`;
    const type = p.type === 'int' ? 'number' : p.type === 'time' ? 'time' : p.type === 'datetime' ? 'datetime-local' : 'text';
    const limits = p.type === 'int' ? ` min="${p.min ?? ''}" max="${p.max ?? ''}"` : '';
    return `<label>${label}<input type="${type}" ${name}${limits} value="${esc(value ?? '')}"${p.max && p.type === 'text' ? ` maxlength="${p.max}"` : ''}></label>`;
  }

  function stepBlock(section, s, i, count) {
    const a = state.catalog.actions[s.action];
    const fits = v => !v.triggers.length || v.triggers.includes(draft.def.trigger.type);
    const groups = {};
    for (const [k, v] of Object.entries(state.catalog.actions)) (groups[v.group] ||= []).push([k, v]);
    const select = `<select data-step-action="${section}:${i}" aria-label="Action">${Object.entries(groups).map(([g, list]) =>
      `<optgroup label="${esc(g)}">${list.map(([k, v]) => option(k, v.label + (!v.available ? ' (not yet available)' : fits(v) ? '' : ` (needs the trigger ${v.triggers.map(t => state.catalog.triggers[t].label).join(' or ')})`), k === s.action, !v.available || !fits(v))).join('')}</optgroup>`).join('')}</select>`;
    const params = (a?.params || []).filter(p => !(p.name === 'when' && section === 'recovery'));
    return `<li class="auto-block-step">
      <div class="auto-step-tools"><span class="auto-step-num">${i + 1}</span>${select}
        ${badge(riskTone[a?.risk] || 'muted', a?.read_only ? 'Read-only' : a?.risk || '')}
        <button type="button" class="icon" data-step-move="${section}:${i}:-1" aria-label="Move up" ${i === 0 ? 'disabled' : ''}>${icon('up')}</button>
        <button type="button" class="icon" data-step-move="${section}:${i}:1" aria-label="Move down" ${i === count - 1 ? 'disabled' : ''}>${icon('down')}</button>
        <button type="button" class="icon" data-step-remove="${section}:${i}" aria-label="Remove step">${icon('close')}</button></div>
      ${params.length ? `<div class="auto-params">${params.map(p => field(p, s.params[p.name], `${section}.${i}.${p.name}`)).join('')}</div>` : ''}
      ${a?.hint ? `<p class="auto-hint">${esc(a.hint)}</p>` : ''}
    </li>`;
  }

  function drawBuilder() {
    const d = draft.def, c = state.catalog;
    const trig = c.triggers[d.trigger.type];
    const groups = {};
    for (const [k, v] of Object.entries(c.triggers)) (groups[v.group] ||= []).push([k, v]);
    const all = !d.sites.length;
    const orgWide = orgAdmin();
    const sitesHtml = `<fieldset class="auto-sites"><legend>Sites</legend>
      ${orgWide ? `<label class="inline"><input type="checkbox" data-all-sites ${all ? 'checked' : ''}> Every site of ${esc(orgName(tenant || currentUser.tenant))}, including new ones</label>` : ''}
      <div class="auto-site-list" ${all && orgWide ? 'hidden' : ''}>${locations.map(s => `<label class="inline"><input type="checkbox" data-site="${esc(s.name)}" ${d.sites.includes(s.name) ? 'checked' : ''}> ${esc(s.name)}</label>`).join('')}</div>
    </fieldset>`;
    const rule = (r, i) => {
      const meta = c.conditions[r.field];
      const input = (v, n) => meta?.options ? `<select data-rule="${i}:${n}">${meta.options.map(o => option(o, o, String(v) === o)).join('')}</select>`
        : `<input data-rule="${i}:${n}" value="${esc(Array.isArray(v) ? v.join(', ') : v ?? '')}" aria-label="Value">`;
      return `<li class="auto-rule"><select data-rule="${i}:field" aria-label="Field">${Object.entries(c.conditions).map(([k, v]) => option(k, v.label + (v.available ? '' : ' (not yet available)'), k === r.field, !v.available)).join('')}</select>
        <select data-rule="${i}:op" aria-label="Comparison">${(meta?.ops || []).map(o => option(o, c.operators[o], o === r.op)).join('')}</select>
        ${input(r.value, 'value')}${r.op === 'between' ? `<span>and</span>${input(r.value2, 'value2')}` : ''}
        <button type="button" class="icon" data-rule-remove="${i}" aria-label="Remove condition">${icon('close')}</button></li>`;
    };
    const sections = SECTIONS.filter(([k]) => k !== 'recovery' || c.recovers.includes(d.trigger.type));
    $('auto-builder-form').innerHTML = `
      <div class="auto-builder">
        <div class="auto-builder-main">
          <div class="auto-grid2">
            <label>Name<input data-path="name" required maxlength="120" value="${esc(d.name)}" placeholder="Switch offline investigation"></label>
            <label>Category<input data-path="category" maxlength="60" value="${esc(d.category)}" placeholder="Availability"></label>
          </div>
          ${sitesHtml}
          <ol class="auto-flow">
            <li class="auto-block when"><div class="auto-block-head"><span class="auto-tag">WHEN</span><b>Trigger</b></div>
              <select data-trigger aria-label="Trigger">${Object.entries(groups).map(([g, list]) => `<optgroup label="${esc(g)}">${list.map(([k, v]) =>
                option(k, v.label + (v.available ? '' : ' (not yet available)'), k === d.trigger.type, !v.available)).join('')}</optgroup>`).join('')}</select>
              <p class="auto-hint">${esc(trig.source)}</p>
              ${trig.params.length ? `<div class="auto-params">${trig.params.map(p => field(p, d.trigger.params[p.name], 'trigger.' + p.name)).join('')}</div>` : ''}
            </li>
            <li class="auto-block if"><div class="auto-block-head"><span class="auto-tag">IF</span><b>Conditions</b>
              <select data-match aria-label="Match">${option('all','All of these',d.conditions.match==='all')}${option('any','Any of these',d.conditions.match==='any')}</select></div>
              ${d.conditions.rules.length ? `<ul class="auto-rules">${d.conditions.rules.map(rule).join('')}</ul>` : '<p class="auto-hint">No conditions: every trigger event runs THEN. Missing or stale data never satisfies a condition.</p>'}
              <button type="button" class="link" data-rule-add>${icon('plus')}Add condition</button>
            </li>
            ${sections.map(([k, tag, hint]) => `<li class="auto-block ${k}"><div class="auto-block-head"><span class="auto-tag">${tag}</span><b>${esc(hint)}</b></div>
              ${d[k].length ? `<ol class="auto-step-list">${d[k].map((s, i) => stepBlock(k, s, i, d[k].length)).join('')}</ol>` : ''}
              <button type="button" class="link" data-step-add="${k}">${icon('plus')}Add step</button></li>`).join('')}
          </ol>
          <label class="auto-cooldown"><span>Cooldown <small class="muted">minutes between runs for the same device or subject</small></span><input type="number" min="0" max="10080" data-path="options.cooldown_minutes" value="${esc(d.options.cooldown_minutes ?? 30)}"></label>
          <datalist id="auto-zones"><option value="site">${['UTC','America/New_York','America/Chicago','America/Denver','America/Los_Angeles','Europe/London','Europe/Berlin','Asia/Tokyo','Australia/Sydney'].map(z => `<option value="${z}">`).join('')}</datalist>
        </div>
        <aside class="auto-summary"><h3>Summary</h3><p id="auto-summary-text" aria-live="polite">${esc(draft.summary || '…')}</p>
          <p class="alert" id="auto-builder-error" role="alert" ${draft.error ? '' : 'hidden'}>${esc(draft.error)}</p>
          <p class="auto-hint">Everything runs by itself once enabled. Block the client at the firewall is the only action that changes anything on a device.</p>
          <div class="auto-summary-actions">
            <button type="button" data-builder-save>${draft.id ? 'Save changes' : 'Save disabled'}</button>
            <button type="button" class="primary" data-builder-enable>Save and enable…</button>
          </div></aside>
      </div>`;
  }

  function setPath(path, value) {
    const parts = path.split('.');
    let target = draft.def;
    if (parts[0] === 'trigger') { draft.def.trigger.params[parts[1]] = value; return }
    if (SECTIONS.some(([k]) => k === parts[0])) { draft.def[parts[0]][Number(parts[1])].params[parts[2]] = value; return }
    while (parts.length > 1) target = target[parts.shift()];
    target[parts[0]] = value;
  }

  function readInput(el) {
    const path = el.dataset.path;
    if (el.dataset.day != null) {
      const boxes = [...el.closest('fieldset').querySelectorAll('[data-day]')];
      return setPath(path, boxes.filter(b => b.checked).map(b => Number(b.dataset.day)));
    }
    if (el.type === 'checkbox') return setPath(path, el.checked);
    if (el.type === 'number') return setPath(path, el.value === '' ? '' : Number(el.value));
    setPath(path, el.value);
  }

  function builderInput(e) {
    const el = e.target;
    if (el.dataset.path) { readInput(el); refreshSummary() }
    if (el.dataset.rule) { ruleInput(el); refreshSummary() }
  }

  function ruleInput(el) {
    const [i, key] = el.dataset.rule.split(':');
    const r = draft.def.conditions.rules[Number(i)];
    if (key === 'field') {
      r.field = el.value; r.op = state.catalog.conditions[el.value].ops[0];
      r.value = state.catalog.conditions[el.value].options?.[0] || ''; delete r.value2;
      return drawBuilder();
    }
    if (key === 'op') { r.op = el.value; return drawBuilder() }
    r[key] = r.op === 'in' ? el.value.split(',').map(x => x.trim()).filter(Boolean) : el.value;
  }

  function builderChange(e) {
    const el = e.target, d = draft.def;
    if (el.matches('[data-trigger]')) {
      d.trigger = {type: el.value, params: defaults(state.catalog.triggers[el.value].params)};
      if (!state.catalog.recovers.includes(el.value)) d.recovery = [];
      drawBuilder(); return refreshSummary();
    }
    if (el.matches('[data-match]')) { d.conditions.match = el.value; return refreshSummary() }
    if (el.matches('[data-all-sites]')) { d.sites = el.checked ? [] : []; drawBuilder(); return refreshSummary() }
    if (el.matches('[data-site]')) {
      d.sites = [...$('auto-builder-form').querySelectorAll('[data-site]:checked')].map(b => b.dataset.site);
      return refreshSummary();
    }
    if (el.matches('[data-step-action]')) {
      const [k, i] = el.dataset.stepAction.split(':');
      d[k][Number(i)] = {action: el.value, params: defaults(state.catalog.actions[el.value].params)};
      drawBuilder(); return refreshSummary();
    }
    if (el.dataset.rule) { ruleInput(el); return refreshSummary() }
    if (el.dataset.path) { readInput(el); refreshSummary() }
  }

  async function builderClick(e) {
    const t = e.target.closest('button');
    if (!t) return;
    const d = draft.def;
    if (t.matches('[data-builder-close]')) return $('auto-builder').close();
    if (t.dataset.stepAdd) {
      const k = t.dataset.stepAdd;
      const first = k === 'finally' || k === 'recovery' ? 'notify.email' : 'diag.site';
      d[k].push({action:first, params:defaults(state.catalog.actions[first].params)});
      drawBuilder(); refreshSummary();
      $('auto-builder-form').querySelectorAll(`[data-step-action^="${k}:"]`)[d[k].length - 1]?.focus();
      return;
    }
    if (t.dataset.stepMove) {
      const [k, i, dir] = t.dataset.stepMove.split(':'); const a = Number(i), b = a + Number(dir);
      [d[k][a], d[k][b]] = [d[k][b], d[k][a]];
      drawBuilder(); refreshSummary();
      $('auto-builder-form').querySelector(`[data-step-move="${k}:${b}:${dir}"]`)?.focus();
      return;
    }
    if (t.dataset.stepRemove) { const [k, i] = t.dataset.stepRemove.split(':'); d[k].splice(Number(i), 1); drawBuilder(); return refreshSummary() }
    if (t.matches('[data-rule-add]')) { d.conditions.rules.push({field:'device_role', op:'equals', value:'switch'}); drawBuilder(); return refreshSummary() }
    if (t.dataset.ruleRemove) { d.conditions.rules.splice(Number(t.dataset.ruleRemove), 1); drawBuilder(); return refreshSummary() }
    if (t.matches('[data-builder-save]')) return save(false);
    if (t.matches('[data-builder-enable]')) return save(true);
  }

  function payload() { return {...draft.def, template: draft.template} }

  function refreshSummary() {
    clearTimeout(summaryTimer);
    summaryTimer = setTimeout(async () => {
      try {
        const r = await api('automations/summary', payload());
        draft.summary = r.summary; draft.error = '';
      } catch (e) { draft.error = e.message }
      const text = $('auto-summary-text'), err = $('auto-builder-error');
      if (!text) return;
      text.textContent = draft.error ? 'Complete the workflow to see its summary.' : draft.summary;
      err.hidden = !draft.error; err.textContent = draft.error;
    }, 350);
  }

  async function save(enable) {
    const err = $('auto-builder-error');
    try {
      const summary = (await api('automations/summary', payload())).summary;
      if (enable && !confirm(`Enable this automation?\n\n${summary}\n\nIt starts acting on new events and schedules at once.`)) return;
      const r = draft.id ? await api('automations/' + draft.id, payload()) : await api('automations', payload());
      const id = draft.id || r.id;
      if (enable) await api(`automations/${id}/status`, {status:'enabled', confirm:true});
      $('auto-builder').close();
      state.tab = 'mine';
      state.notice = enable ? 'Saved and enabled.' : draft.id ? (r.status === 'disabled' && !enable ? 'Saved. The scope or trigger changed, so it was disabled for review.' : 'Saved.') : 'Saved as disabled. Enable it when ready.';
      await refresh();
    } catch (e) { err.hidden = false; err.textContent = e.message }
  }

  // ------------------------------------------------------------ events
  async function refresh() {
    Object.assign(state, {list:null, overview:null, runs:null, scheduled:null, settings:null, destinations:null, deliveries:null});
    try { await load(true) } catch (e) { state.error = e.message }
    if (page !== 'automations') return;
    draw();
  }

  async function act(kind, id) {
    const a = state.list.find(x => x.id === id);
    try {
      if (kind === 'edit') {
        const full = await api('automations/' + id);
        return openBuilder(full.definition, id, full.template);
      }
      if (kind === 'history') { state.tab = 'history'; state.historyFilter = {automation:id, state:''}; state.runs = null; state.run = null; return refresh() }
      if (kind === 'enable') {
        const full = await api('automations/' + id);
        if (!confirm(`Enable “${full.name}”?\n\n${full.summary}`)) return;
        await api(`automations/${id}/status`, {status:'enabled', confirm:true});
        state.notice = `${full.name} is enabled.`;
      }
      if (kind === 'disable') { await api(`automations/${id}/status`, {status:'disabled'}); state.notice = `${a.name} is disabled; queued and waiting runs were cancelled.` }
      if (kind === 'archive') {
        if (!confirm(`Archive “${a.name}”? It stops and moves out of the list. Its history is kept.`)) return;
        await api(`automations/${id}/status`, {status:'archived'}); state.notice = `${a.name} is archived.`;
      }
      if (kind === 'duplicate') { await api(`automations/${id}/duplicate`, {name:''}); state.notice = `A disabled copy of ${a.name} was created.` }
      if (kind === 'run') { const r = await api(`automations/${id}/run`, {}); return openRun(r.id, `${a.name} was queued to run now.`) }
      if (kind === 'simulate') {
        const r = await api(`automations/${id}/simulate`, {});
        state.tab = 'history'; state.run = r; state.notice = 'Simulation with current monitoring data. Nothing was sent and no device was contacted.';
        return draw();
      }
    } catch (e) { state.error = e.message }
    await refresh();
  }

  async function openRun(id, notice='') {
    try { state.run = await api('automations/runs/' + id); state.tab = 'history'; state.notice = notice }
    catch (e) { state.error = e.message }
    draw();
  }

  function bind(root) {
    root.onclick = async e => {
      const b = e.target.closest('button');
      if (!b) return;
      if (b.dataset.autoTab) { state.tab = b.dataset.autoTab; state.run = null; state.notice = ''; draw(); await load(); return draw() }
      if (b.matches('[data-auto-new]')) { await ensureDestinations(); return openBuilder(blank()) }
      if (b.dataset.act) { b.closest('details')?.removeAttribute('open'); if (['edit'].includes(b.dataset.act)) await ensureDestinations(); return act(b.dataset.act, b.dataset.id) }
      if (b.dataset.run) return openRun(b.dataset.run);
      if (b.matches('[data-back]')) { state.run = null; state.runs = null; await load(); return draw() }
      if (b.matches('[data-refresh]')) { state.runs = null; await load(); return draw() }
      if (b.dataset.retry) { try { const r = await api(`automations/runs/${b.dataset.retry}/retry`, {}); return openRun(r.id, 'Retry queued from the first failed step.') } catch (err) { state.error = err.message; return draw() } }
      if (b.dataset.cancelRun) { try { await api(`automations/runs/${b.dataset.cancelRun}/cancel`, {}); return openRun(b.dataset.cancelRun, 'Cancelled.') } catch (err) { state.error = err.message; return draw() } }
      if (b.dataset.useTemplate) {
        await ensureDestinations();
        const t = state.catalog.templates.find(x => x.id === b.dataset.useTemplate);
        const def = JSON.parse(JSON.stringify(t.definition));
        return openBuilder({...blank(), ...def, name:t.name, description:t.description, category:t.category}, null, t.id);
      }
      if (b.matches('[data-go-tasks]')) return navigate('tasks');
      if (b.dataset.destTest) { try { await api(`automations/destinations/${b.dataset.destTest}/test`, {}); state.notice = 'Test notification queued. Recent deliveries shows the outcome.' } catch (err) { state.error = err.message } return refresh() }
      if (b.dataset.destRemove) {
        if (!confirm(`Remove the destination ${b.dataset.name}?`)) return;
        try { await api(`automations/destinations/${b.dataset.destRemove}/remove`, {}); state.notice = 'Destination removed.' } catch (err) { state.error = err.message }
        return refresh();
      }
      if (b.dataset.orgStop) {
        const stop = b.dataset.orgStop === 'stop';
        if (stop && !confirm('Stop every automation of this organization now?')) return;
        try { await api('automations/settings/organization', {suspended:stop}) } catch (err) { state.error = err.message }
        return refresh();
      }
      if (b.dataset.platformStop) {
        const stop = b.dataset.platformStop === 'stop';
        if (stop && !confirm('Emergency stop: stop the automations of every organization now?')) return;
        try { await api('automations/settings/platform', {suspended:stop}) } catch (err) { state.error = err.message }
        return refresh();
      }
    };
    for (const menu of root.querySelectorAll('details.auto-menu')) menu.ontoggle = () => {
      if (!menu.open) return;
      for (const other of root.querySelectorAll('details.auto-menu[open]')) if (other !== menu) other.open = false;
      const at = menu.querySelector('summary').getBoundingClientRect(), list = menu.querySelector('div');
      list.style.top = Math.min(at.bottom + 4, innerHeight - list.offsetHeight - 8) + 'px';
      list.style.left = Math.max(8, at.right - list.offsetWidth) + 'px';
    };
    root.querySelector('[data-auto-filters]')?.addEventListener('input', e => {
      state.filters[e.target.name] = e.target.value;
      const pos = e.target.selectionStart;
      const focus = e.target.name;
      draw();
      const el = $('operations-view').querySelector(`[data-auto-filters] [name="${focus}"]`);
      el?.focus(); if (pos != null && el?.setSelectionRange) el.setSelectionRange(pos, pos);
    });
    root.querySelector('[data-archived]')?.addEventListener('change', async e => {
      state.showArchived = e.target.checked;
      state.list = await api('automations' + (state.showArchived ? '?archived=true' : ''));
      draw();
    });
    root.querySelector('[data-history-filters]')?.addEventListener('change', async e => {
      if (e.target.name === 'every') state.every = e.target.checked; else state.historyFilter[e.target.name] = e.target.value;
      state.runs = null; await load(); draw();
    });
    const destForm = root.querySelector('[data-dest-form]');
    if (destForm) {
      const kind = destForm.querySelector('[name=kind]');
      const sync = () => { destForm.querySelector('[data-kind-field=url]').hidden = kind.value === 'email'; destForm.querySelector('[data-kind-field=email]').hidden = kind.value !== 'email' };
      kind.onchange = sync; sync();
      destForm.onsubmit = async e => {
        e.preventDefault();
        const f = Object.fromEntries(new FormData(destForm));
        try {
          const r = await api('automations/destinations', {name:f.name, kind:f.kind, url:f.url || '', recipients:(f.recipients || '').split(/[,;\s]+/).filter(Boolean)});
          state.notice = r.signing_secret ? `Destination added. Signing secret, shown once: ${r.signing_secret}` : 'Destination added. Send a test to check it.';
        } catch (err) { state.error = err.message }
        await refresh();
      };
    }
    const platformForm = root.querySelector('[data-platform-form]');
    if (platformForm) platformForm.onsubmit = async e => {
      e.preventDefault();
      const f = Object.fromEntries(new FormData(platformForm));
      try {
        await api('automations/settings/platform', {
          concurrency:Number(f.concurrency), site_hour:Number(f.site_hour), automation_hour:Number(f.automation_hour),
          webhook_hosts:f.webhook_hosts.split(/\s+/).filter(Boolean),
          smtp:{host:f.host, port:Number(f.port) || 587, security:f.security, sender:f.sender, username:f.username, password:f.password}});
        state.notice = 'Platform settings saved.';
      } catch (err) { state.error = err.message }
      await refresh();
    };
  }

  async function ensureDestinations() {
    if (!state.destinations) { try { state.destinations = await api('automations/destinations') } catch { state.destinations = [] } }
    if (!state.catalog) state.catalog = await api('automations/catalog');
  }

  async function openAutomation(id) {
    state.tab = 'history'; state.historyFilter = {automation:id, state:''}; state.runs = null; state.run = null;
    navigate('automations');
  }

  const closeMenus = e => { for (const d of document.querySelectorAll('details.auto-menu[open]')) if (!d.contains(e.target)) d.open = false };
  document.addEventListener('click', closeMenus);
  document.addEventListener('scroll', closeMenus, true);

  return {page: render, openAutomation};
})();
operationsPages.automations = automationsView.page;
