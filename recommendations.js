'use strict';
// Recommendations: findings from Stratum's documented rules (recommendations.py)
// and, where an organization turned it on, reviews by its own AI server
// (ai_review.py). The AI only advises; nothing here changes a device.
const recommendationsView = (() => {
  const esc = escapeText;
  const sevTone = {critical:'error',high:'error',medium:'partial',low:'stale'};
  const sevName = {critical:'Critical',high:'High',medium:'Medium',low:'Low'};
  const days = ['Monday','Tuesday','Wednesday','Thursday','Friday','Saturday','Sunday'];
  const state = {task:'review', tab:'findings', category:'', severity:'', open:'', report:null, ai:null, note:'', models:null};
  const pages = {devices:'Devices',interfaces:'Interfaces',wizards:'Wizards',firmware:'Firmware',syslog:'Syslog',
    monitoring:'Stratum Pulse',routing:'Routing',backups:'Config backups',alerts:'Alerts',compliance:'Compliance',
    locations:'Sites',settings:'Settings',wireless:'Wireless',aps:'Access points'};
  const query = () => $('site').value ? '?site='+encodeURIComponent($('site').value) : '';

  // Plain text with a few Markdown forms. Escaped first, so nothing from the AI becomes markup.
  function prose(text) {
    const lines = esc(text || '').split('\n');
    let html = '', list = '';
    const close = () => { if (list) { html += `</${list}>`; list = '' } };
    const inline = s => s.replace(/\*\*(.+?)\*\*/g,'<b>$1</b>').replace(/`([^`]+)`/g,'<code>$1</code>');
    for (const raw of lines) {
      const line = raw.trimEnd();
      let m;
      if ((m = line.match(/^#{1,4}\s+(.*)/))) { close(); html += `<h3>${inline(m[1])}</h3>`; continue }
      if ((m = line.match(/^\s*[-*]\s+(.*)/))) { if (list!=='ul') { close(); html += '<ul>'; list = 'ul' } html += `<li>${inline(m[1])}</li>`; continue }
      if ((m = line.match(/^\s*\d+[.)]\s+(.*)/))) { if (list!=='ol') { close(); html += '<ol>'; list = 'ol' } html += `<li>${inline(m[1])}</li>`; continue }
      close();
      if (line.trim()) html += `<p>${inline(line)}</p>`;
    }
    close();
    return html;
  }

  function scoreTile(label, s, hint) {
    const tone = s.score >= 90 ? 'online' : s.score >= 75 ? 'partial' : 'error';
    return `<article class="op-box"><small>${esc(label)}</small><b class="${tone}" style="font-size:26px;display:block">${s.score} <small>/ 100 · ${s.grade}</small></b><small>${esc(hint)}</small></article>`;
  }

  function findingRow(x) {
    const open = state.open === x.id;
    const where = [x.device_name, x.subject && !x.subject.includes(':') ? x.subject : '', x.site].filter(Boolean).join(' · ') || 'Organization';
    return `<details ${open ? 'open' : ''} data-finding="${esc(x.id)}"><summary class="op-row">
        <span class="badge ${sevTone[x.severity]}">${sevName[x.severity]}</span><b>${esc(x.title)}</b><span>${esc(where)}</span></summary>
      <p>${esc(x.action)}</p>
      ${x.evidence.length ? `<dl class="settings-facts">${x.evidence.map(e=>`<div><dt>${esc(e.label)}</dt><dd>${
        /^https:\/\//.test(String(e.value)) ? `<a href="${esc(e.value)}" target="_blank" rel="noopener noreferrer">Vendor notice</a>` : esc(e.value)}</dd></div>`).join('')}</dl>` : ''}
      <p><small>Rule <code>${esc(x.rule)}</code> · ${esc(x.criterion)}</small></p>
      ${x.page && pages[x.page] ? `<p><button data-go="${esc(x.page)}">${icon('arrow')}Open ${esc(pages[x.page])}</button></p>` : ''}
    </details>`;
  }

  function findingsTab(root, data) {
    const c = data.overall.counts;
    let list = data.findings;
    if (state.category) list = list.filter(x=>x.category===state.category);
    if (state.severity) list = list.filter(x=>x.severity===state.severity);
    const cats = Object.entries(data.categories).map(([k,v])=>[k,v,data.findings.filter(x=>x.category===k).length]).filter(r=>r[2]);
    const sites = Object.entries(data.sites);
    return `<div class="op-grid">
        ${scoreTile($('site').value ? 'Site health' : 'Organization health', data.overall, `${formatCount(data.overall.devices)} devices · last ${data.window_days} days`)}
        <article class="op-box"><small>Critical and high</small><b class="${c.critical+c.high ? 'error' : ''}" style="font-size:26px;display:block">${formatCount(c.critical+c.high)}</b><small>Fix first</small></article>
        <article class="op-box"><small>Medium</small><b class="${c.medium ? 'partial' : ''}" style="font-size:26px;display:block">${formatCount(c.medium)}</b><small>Plan</small></article>
        <article class="op-box"><small>Low</small><b style="font-size:26px;display:block">${formatCount(c.low)}</b><small>Improve when convenient</small></article></div>
      ${sites.length > 1 ? `<details><summary>Health by site</summary>${table(['Site','Score','Critical','High','Medium','Low','Devices'],
        sites.map(([n,s])=>[esc(n),`${s.score} (${s.grade})`,s.counts.critical,s.counts.high,s.counts.medium,s.counts.low,s.devices]))}</details>` : ''}
      <form class="op-row" id="rec-filter">
        <label>Category <select name="category"><option value="">All</option>${cats.map(([k,v,n])=>`<option value="${k}" ${state.category===k?'selected':''}>${esc(v)} (${n})</option>`).join('')}</select></label>
        <label>Severity <select name="severity"><option value="">All</option>${Object.entries(sevName).map(([k,v])=>`<option value="${k}" ${state.severity===k?'selected':''}>${v}</option>`).join('')}</select></label>
      </form>
      ${list.length ? list.map(findingRow).join('') : `<article>${empty('check','No recommendations here','Nothing in this view matched a rule.')}</article>`}
      <p class="view-note">${icon('shield')}<span>Findings come from fixed, documented rules (criteria version ${esc(data.criteria_version)}, lifecycle table reviewed ${esc(data.lifecycle_reviewed)}). The score starts at 100 and loses 20 per critical, 8 per high, 3 per medium and 1 per low finding. See docs/recommendations.md.</span></p>`;
  }

  const tasks = {review:'Site review', incident:'Incident brief', capacity:'Port capacity'};
  const openAI = () => {
    state.tab = 'ai';
    state.report = null;
    navigate('recommendations');
  };
  const scopeKey = () => JSON.stringify([currentUser.name,tenant,$('site').value]);
  const localSettings = () => platformAdmin && accessible('settings')
    ? '<button type="button" data-local-settings>Server settings '+icon('arrow')+'</button>' : '';

  async function siteAI(site) {
    const dialog = $('site-ai'), body = $('site-ai-body'), key = scopeKey();
    const live = () => dialog.open && key===scopeKey() && dialog.dataset.site===site;
    dialog.dataset.site = site;
    $('site-ai-title').textContent = 'Stratum Intelligence · '+site;
    body.textContent = 'Loading site settings…';
    dialog.onclose = () => { body.replaceChildren(); delete dialog.dataset.site; };
    dialog.showModal();
    try {
      const data = await api('recommendations/ai');
      if (!live() || !data) return;
      const server = data.central, s = data.sites.find(row=>row.site===site);
      if (!s) throw Error('This site is unavailable.');
      if (!server?.revision) {
        body.innerHTML = '<p>'+ (data.connection ? 'This organization uses an existing connection. Manage reviews under Recommendations.' :
          'A platform administrator must save a local server before this site can use it.')+'</p><div class="actions">'+localSettings()+'<button type="button" id="ai-reviews">AI reviews</button></div>';
        $('ai-reviews').onclick = () => { dialog.close(); openAI() };
        const settings = body.querySelector('[data-local-settings]');
        if (settings) settings.onclick = () => { dialog.close(); openLocalAISettings() };
        return;
      }
      body.innerHTML = `<form id="site-ai-form">
        <div class="site-ai-summary"><span>${icon('spark')} ${esc(server.model)}</span><span class="badge ${server.enabled?'online':'stale'}">${server.enabled?'Server enabled':'Server paused'}</span></div>
        <label class="site-ai-check"><input name="enabled" type="checkbox" ${s.enabled?'checked':''} ${server.enabled || s.enabled?'':'disabled'}>Enable AI for this site</label>
        <p>${server.enabled ? 'Only this site’s data is sent. Reports are advisory and never change network settings.' : 'Your administrator paused requests. You can still turn off AI for this site before requests resume.'}</p>
        <fieldset ${server.enabled?'':'disabled'}>
          <label>Site review schedule<select name="schedule"><option value="off">On demand</option><option value="daily">Daily</option><option value="weekly">Weekly</option></select></label>
          <div class="site-ai-time">
            <label>Day<select name="weekday">${days.map((d,i)=>`<option value="${i}">${d}</option>`).join('')}</select></label>
            <label>Hour (UTC)<select name="hour">${Array.from({length:24},(_,h)=>`<option value="${h}">${String(h).padStart(2,'0')}:00</option>`).join('')}</select></label>
          </div>
          <label class="site-ai-check"><input type="checkbox" name="configs" ${s.configs?'checked':''}>Include sanitized configuration backups</label>
          <p>Site reviews include device names, addresses, links, findings and issue history. Backups may still contain sensitive details. Incident and capacity reports always exclude backups.</p>
        </fieldset>
        <div class="actions"><button type="submit" class="primary" ${server.enabled?'':'disabled'}>Save site settings</button>
        <button type="button" id="ai-reviews">AI reviews ${icon('arrow')}</button></div>
        <small role="status"></small></form>`;
      const form = $('site-ai-form'), f = form.elements;
      f.schedule.value = s.schedule;
      f.hour.value = s.hour;
      f.weekday.value = s.weekday;
      const update = () => {
        form.querySelector('fieldset').disabled = !server.enabled || !f.enabled.checked;
        form.querySelector('[type=submit]').disabled = !server.enabled && (!s.enabled || f.enabled.checked);
        f.weekday.parentElement.hidden = f.schedule.value!=='weekly';
        f.hour.parentElement.hidden = f.schedule.value==='off';
      };
      form.onchange = update;
      update();
      $('ai-reviews').onclick = () => { dialog.close(); openAI(); };
      form.onsubmit = async e => {
        e.preventDefault();
        if (!live() || (!server.enabled && f.enabled.checked)) return;
        const submit = form.querySelector('[type=submit]');
        submit.disabled = true;
        try {
          const enabled = f.enabled.checked;
          await api('recommendations/ai/sites',{site, enabled, revision:server.revision,
            schedule:enabled ? f.schedule.value : 'off', hour:Number(f.hour.value), weekday:Number(f.weekday.value),
            configs:enabled && f.configs.checked});
          if (!live()) return;
          dialog.close();
          if (page==='recommendations') showOperation();
        } catch (err) { form.querySelector('[role=status]').textContent = err.message; }
        finally { update(); }
      };
    } catch (err) { if (live()) body.textContent = err.message; }
  }

  function centralSites(data) {
    const c = data.central;
    const items = data.sites.filter(s=>!$('site').value || s.site===$('site').value);
    const status = !c?.revision ? 'Not configured' : c.enabled ? 'Enabled' : 'Paused';
    const rows = items.map(s=>[
      `<button class="link" data-site-ai="${esc(s.site)}">${esc(s.site)}</button>`,
      `<span class="badge ${s.enabled && c?.enabled?'online':'offline'}">${!s.enabled?'Off':status}</span>`,
      !s.enabled ? '—' : s.due ? esc(s.schedule)+' · '+date(s.due) : 'On demand',
      s.enabled && s.configs ? 'Included' : 'Excluded',
      `<div class="row-actions"><button data-site-ai="${esc(s.site)}">Settings</button>${s.enabled && c?.enabled ?
        `<button data-preview="${esc(s.site)}">Preview</button><button class="primary" data-run="${esc(s.site)}">Run now</button>` : ''}</div>`
    ]);
    return `<article class="ai-local-overview"><div class="site-ai-summary"><h2>${icon('spark')} Stratum Intelligence</h2>${localSettings()}</div>
      <p>${!c?.revision ? 'Set up a central LAN server in Settings → Stratum Intelligence, then enable sites individually.' :
        esc(c.model)+' · '+status+' · Each request uses one site. No device changes.'}</p>
      ${c?.revision ? `<label>On-demand report<select id="ai-task">${Object.entries(tasks).map(([id,label])=>`<option value="${id}" ${state.task===id?'selected':''}>${label}</option>`).join('')}</select></label>
        <small id="ai-task-note"></small>
        ${rows.length ? table(['Site','AI','Site review','Backups','Actions'],rows) : '<p>Create a site to start.</p>'}` : ''}</article>`;
  }

  function aiTab(data) {
    if (!data) return `<article>${empty('sync','Loading AI review','')}</article>`;
    const c = data.connection;
    const reports = state.reports || [];
    const connForm = data.can_connect ? `<article><h2>Connection</h2>
      <form id="ai-connection" class="settings-form">
        <label>Server address<input name="url" required maxlength="300" placeholder="https://ai.example.net or http://10.0.0.5:3000" value="${esc(c?.url || '')}"></label>
        <label>API<select name="api"><option value="openwebui" ${c?.api!=='openai'?'selected':''}>Open WebUI (/api/chat/completions)</option>
          <option value="openai" ${c?.api==='openai'?'selected':''}>Ollama or other OpenAI-compatible (/v1/chat/completions)</option></select></label>
        <label>Model<input name="model" required maxlength="200" list="ai-models" placeholder="llama3.1:70b" value="${esc(c?.model || '')}">
          <datalist id="ai-models">${(state.models || []).map(m=>`<option value="${esc(m)}">`).join('')}</datalist></label>
        <label>API key<input name="api_key" type="password" autocomplete="off" maxlength="500" placeholder="${c?.has_key ? 'Saved. Leave empty to keep it.' : 'From Open WebUI: Settings, Account, API keys'}"></label>
        <label>Timeout (seconds)<input name="timeout" type="number" min="10" max="1800" value="${c?.timeout || 300}"></label>
        <label>CA certificate (optional, PEM)<textarea name="ca" rows="3" placeholder="${c?.has_ca ? 'Saved. Leave empty to keep it.' : 'Only for a private certificate authority'}"></textarea></label>
        <div class="actions"><button class="primary">Save</button><button type="button" id="ai-test" ${c ? '' : 'disabled'}>Test connection</button>
          ${c ? '<button type="button" id="ai-remove">Remove</button>' : ''}<small role="status">${esc(state.note)}</small></div>
        <p>https is required unless the server has a private address. The key is encrypted at rest and never shown again.</p>
      </form></article>` : `<article><h2>Connection</h2><p>${c ? `${esc(c.url)} · ${esc(c.model)}` : 'Not set up. An organization administrator saves the connection.'}</p></article>`;
    const siteRows = data.sites.map(s=>`<form class="op-row ai-site" data-site="${esc(s.site)}">
        <b>${esc(s.site)}</b>
        <label class="inline"><input type="checkbox" name="enabled" ${s.enabled?'checked':''} ${c?'':'disabled'}> On</label>
        <label>Schedule<select name="schedule"><option value="off">On demand only</option><option value="daily" ${s.schedule==='daily'?'selected':''}>Daily</option><option value="weekly" ${s.schedule==='weekly'?'selected':''}>Weekly</option></select></label>
        <label>Day<select name="weekday">${days.map((d,i)=>`<option value="${i}" ${s.weekday===i?'selected':''}>${d}</option>`).join('')}</select></label>
        <label>Hour (UTC)<input name="hour" type="number" min="0" max="23" value="${s.hour}"></label>
        <label class="inline"><input type="checkbox" name="configs" ${s.configs?'checked':''}> Include configurations</label>
        <button class="primary">Save</button>
        <button type="button" data-run="${esc(s.site)}" ${s.enabled?'':'disabled'}>Review now</button>
        <button type="button" data-preview="${esc(s.site)}">What is sent</button>
        <small>${s.enabled && s.due ? 'Next '+date(s.due) : s.enabled ? 'On demand' : 'Off'}</small></form>`).join('');
    const history = reports.length ? table(['Requested','Site','Report','By','Model','Score','State'],reports.map(r=>[
        `<button class="link" data-report="${esc(r.id)}">${date(r.stamp)}</button>`,esc(r.site),tasks[r.task] || tasks.review,esc(r.actor || 'Schedule'),esc(r.model),
        r.score ?? '—',`<span class="badge ${r.state==='done'?'online':r.state==='failed'?'error':'partial'}">${r.state==='done'?'Ready':r.state==='failed'?'Failed':'Running'}</span>`]))
      : empty('history','No reviews yet','Enable a site, then run a report or set a schedule.');
    const open = state.report ? `<article class="ai-report"><h2>${tasks[state.report.task] || tasks.review} · ${esc(state.report.site)} · ${date(state.report.stamp)}</h2>
        <p><small>${esc(state.report.model)} · ${formatCount(state.report.findings)} findings sent · ${state.report.sent_bytes ? Math.round(state.report.sent_bytes/1024)+' KB' : '—'} · advice only, nothing was applied</small></p>
        ${state.report.error ? `<p class="alert">${esc(state.report.error)}</p>` : prose(state.report.advice)}</article>` : '';
    const sections = data.central || !c ? centralSites(data) : `${platformAdmin ? '<article><h2>Organization connection</h2>'+localSettings()+'</article>' : ''}${connForm}<article><h2>Sites</h2><p>Each site is off until you turn it on. A review sends the site's findings, devices, links, issues and log counts, with real names and addresses. Configurations are added only when you tick them, and passwords, keys and community strings are removed first.</p>${siteRows}</article>
      `;
    return `${sections}${open}<article><h2>Reviews</h2>${history}</article>`;
  }

  async function renderPage(root, current) {
    root.classList.add('ops');
    const tabs = admin ? `<div class="settings-tabs" role="tablist">${[['findings','Findings'],['ai','AI review']].map(([k,v])=>
      `<button role="tab" data-rec-tab="${k}" aria-selected="${state.tab===k}">${v}</button>`).join('')}</div>` : '';
    if (state.tab==='ai' && admin) {
      const [ai, listed] = await Promise.all([api('recommendations/ai'), api('recommendations/ai/reviews'+query())]);
      if (!current()) return;
      if (state.context!==scopeKey()) { state.report = null; state.models = null; state.note = ''; }
      state.context = scopeKey();
      state.ai = ai;
      state.reports = listed.reports;
      root.innerHTML = tabs + aiTab(ai);
      if (state.reports.some(r=>r.state==='running')) setTimeout(()=>{ if (current()) showOperation() },5000);
    } else {
      const data = await api('recommendations'+query());
      if (!current()) return;
      root.innerHTML = tabs + findingsTab(root, data);
    }
    bind(root);
  }

  function bind(root) {
    root.querySelectorAll('[data-rec-tab]').forEach(b=>b.onclick=()=>{ state.tab = b.dataset.recTab; state.note = ''; showOperation() });
    const filter = root.querySelector('#rec-filter');
    if (filter) filter.onchange = () => { Object.assign(state, Object.fromEntries(new FormData(filter))); showOperation() };
    root.querySelectorAll('[data-go]').forEach(b=>b.onclick=()=>navigate(b.dataset.go));
    root.querySelectorAll('details[data-finding]').forEach(d=>d.ontoggle=()=>{ if (d.open) state.open = d.dataset.finding });
    root.querySelectorAll('[data-local-settings]').forEach(b=>b.onclick=openLocalAISettings);
    root.querySelectorAll('[data-site-ai]').forEach(b=>b.onclick=()=>siteAI(b.dataset.siteAi));
    const task = root.querySelector('#ai-task');
    if (task) {
      task.onchange = () => {
        state.task = task.value;
        $('ai-task-note').textContent = {
          review:'Findings, devices, links and issues. Includes backups only when permitted.',
          incident:'Seven days of issues and log counts with device status. No configuration data.',
          capacity:'Port availability and current throughput. No configuration data.'
        }[state.task]+' Preview downloads the selected report input as JSON.';
      };
      task.onchange();
    }
    const conn = root.querySelector('#ai-connection');
    if (conn) conn.onsubmit = async e => {
      e.preventDefault();
      const f = Object.fromEntries(new FormData(conn));
      const body = {url:f.url, api:f.api, model:f.model, timeout:Number(f.timeout), api_key:f.api_key || null, ca:f.ca.trim() || null};
      try { await api('recommendations/ai/connection', body); state.note = 'Saved' } catch (err) { state.note = err.message }
      showOperation();
    };
    const test = root.querySelector('#ai-test');
    if (test) test.onclick = async () => {
      state.note = 'Testing…';
      try {
        const r = await api('recommendations/ai/connection/test', {});
        state.models = r.models || null;
        state.note = r.ok ? (r.model_found ? `Connected. ${r.models.length} models available, including the selected one.` : `Connected, but the selected model is not in the server's list of ${r.models.length}.`) : r.detail;
      } catch (err) { state.note = err.message }
      showOperation();
    };
    const remove = root.querySelector('#ai-remove');
    if (remove) remove.onclick = async () => {
      if (!confirm('Remove the AI connection? Every site is turned off.')) return;
      await api('recommendations/ai/connection/remove', {});
      state.note = 'Removed';
      showOperation();
    };
    root.querySelectorAll('form.ai-site').forEach(form => form.onsubmit = async e => {
      e.preventDefault();
      const f = new FormData(form);
      try {
        await api('recommendations/ai/sites', {site:form.dataset.site, enabled:f.has('enabled'), schedule:f.get('schedule'),
          hour:Number(f.get('hour')), weekday:Number(f.get('weekday')), configs:f.has('configs')});
      } catch (err) { alert(err.message) }
      showOperation();
    });
    root.querySelectorAll('[data-run]').forEach(b=>b.onclick=async()=>{
      b.disabled = true;
      try { await api('recommendations/ai/reviews', {site:b.dataset.run,task:task?.value || 'review'}) } catch (err) { alert(err.message) }
      showOperation();
    });
    root.querySelectorAll('[data-preview]').forEach(b=>b.onclick=async()=>{
      let data;
      try { data = await api('recommendations/ai/preview?site='+encodeURIComponent(b.dataset.preview)+'&task='+(task?.value || 'review')); }
      catch (err) { alert(err.message); return; }
      const text = JSON.stringify(data, null, 2);
      const blob = new Blob([text], {type:'application/json'});
      const link = document.createElement('a');
      link.href = URL.createObjectURL(blob);
      link.download = `ai-review-${b.dataset.preview}.json`;
      link.click();
      setTimeout(()=>URL.revokeObjectURL(link.href),1000);
    });
    root.querySelectorAll('[data-report]').forEach(b=>b.onclick=async()=>{
      const scope = scopeKey();
      const result = await api('recommendations/ai/reviews/'+encodeURIComponent(b.dataset.report));
      if (scope!==scopeKey() || page!=='recommendations') return;
      state.report = result;
      await showOperation();
      root.querySelector('.ai-report')?.scrollIntoView({block:'nearest'});
    });
  }
  return {page:renderPage,openAI,siteAI,prose};
})();
operationsPages.recommendations = recommendationsView.page;
