'use strict';
// Security › Suspicious clients: access ports and wired clients that behave oddly
// (suspicious.py). Signals come from polls, syslog and the MAC tables Stratum
// already keeps. The organization's own AI server can review them (ai_review.py,
// kind "clients"). Nothing here changes a device.
const suspiciousView = (() => {
  const esc = escapeText;
  const sevTone = {high:'error',medium:'partial',low:'stale'};
  const sevName = {high:'High',medium:'Medium',low:'Low'};
  const rank = {high:3,medium:2,low:1};
  const units = {port_replug:['unplug','unplugs'],many_macs:['MAC','MACs'],mac_two_ports:['port','ports'],ip_two_macs:['MAC','MACs'],
    mac_many_ips:['IP','IPs'],security_logs:['message','messages'],duplicate_ip:['message','messages'],random_mac:['MAC','MACs'],after_hours:['night','nights']};
  const counted = f => f.count==null || !units[f.rule] ? '' : `${formatCount(f.count)} ${units[f.rule][f.count===1?0:1]}`;
  const state = {rule:'', severity:'', q:'', expected:false, open:'', marking:'', report:null, note:''};
  const query = () => $('site').value ? '?site='+encodeURIComponent($('site').value) : '';
  const ago = s => { if (!s) return '—'; const m = Math.max(0,Math.round((now()-s)/60)); return m<60 ? m+' min ago' : m<2880 ? Math.round(m/60)+' h ago' : Math.round(m/1440)+' days ago' };

  function tabs() {
    return `<div class="security-tabs"><button data-page="security" aria-pressed="false">Port security</button>
      ${admin||preview()?'<button data-page="acls" aria-pressed="false">ACLs</button>':''}<button data-page="cves" aria-pressed="false">CVEs</button>
      <button data-page="suspicious" aria-pressed="true">Suspicious clients</button></div>`;
  }

  function tile(label, value, hint, tone='') {
    return `<article class="op-box"><small>${esc(label)}</small><b class="${tone}" style="font-size:26px;display:block">${formatCount(value)}</b><small>${esc(hint)}</small></article>`;
  }

  function matches(f) {
    if (!state.expected && f.expected) return false;
    if (state.rule && f.rule!==state.rule) return false;
    if (state.severity && f.severity!==state.severity) return false;
    if (!state.q) return true;
    const hay = [f.device_name,f.port,f.site,f.title,...f.macs,...f.ips,...f.clients.flatMap(c=>[c.mac,c.ip,c.name])].join(' ').toLowerCase();
    return hay.includes(state.q.toLowerCase());
  }

  function clientsTable(f) {
    if (!f.clients.length) return '';
    const more = f.clients_total > f.clients.length ? `<p><small>${formatCount(f.clients_total-f.clients.length)} more on this port.</small></p>` : '';
    return `<h4>On this port now</h4>${table(['MAC','IP','Name','VLAN'],f.clients.map(c=>[`<code>${esc(c.mac)}</code>`,esc(c.ip),esc(c.name),esc(c.vlan)]))}${more}`;
  }

  function row(f) {
    const where = [f.device_name, f.port, f.site].filter(Boolean).join(' · ');
    const also = f.signals_on_port > 1 ? `<span class="badge partial" title="Independent signals on the same port">${f.signals_on_port} signals on this port</span>` : '';
    const ids = [...f.macs.map(m=>`<code>${esc(m)}</code>`), ...f.ips.map(i=>`<code>${esc(i)}</code>`)].join(' ');
    const marking = state.marking===f.id;
    const actions = [
      f.device && f.port && devices.some(d=>d.id===f.device) ? `<button data-inspect="${esc(f.device)}" data-port="${esc(f.port)}">${icon('arrow')}Open port</button>` : '',
      admin && !f.expected && !marking ? `<button data-mark="${esc(f.id)}">Mark as expected</button>` : '',
      admin && f.expected ? `<button data-reset="${esc(f.id)}">Watch again</button>` : '',
    ].join('');
    return `<details ${state.open===f.id?'open':''} data-finding="${esc(f.id)}" class="suspect ${f.expected?'expected':''}"><summary class="op-row">
        <span class="badge ${sevTone[f.severity]}">${sevName[f.severity]}</span><b>${esc(f.title)}</b><span>${esc(where)}</span>
        ${counted(f) ? `<small>${counted(f)}</small>` : ''}${also}${f.expected ? '<span class="badge stale">Expected</span>' : ''}<small>${f.last ? esc(ago(f.last)) : ''}</small></summary>
      <p>${esc(f.why)}</p>
      ${ids ? `<p>${ids}</p>` : ''}
      ${f.evidence.length ? `<dl class="settings-facts">${f.evidence.map(e=>`<div><dt>${esc(e.label)}</dt><dd>${esc(e.value)}</dd></div>`).join('')}</dl>` : ''}
      ${clientsTable(f)}
      <p><b>Check:</b> ${esc(f.check)}</p>
      ${f.expected ? `<p><small>Marked expected by ${esc(f.expected.actor)} on ${date(f.expected.stamp)}${f.expected.note ? ': '+esc(f.expected.note) : ''}</small></p>` : ''}
      ${marking ? `<form class="op-row" data-mark-form="${esc(f.id)}"><label>Why is this expected? <input name="note" maxlength="200" placeholder="Hot desk dock, lab hub, VM host…"></label>
        <button class="primary">Mark as expected</button><button type="button" data-cancel>Cancel</button></form>` : ''}
      ${actions ? `<p class="op-row">${actions}</p>` : ''}
    </details>`;
  }

  function aiCard(ai) {
    if (!admin) return '';
    const site = $('site').value;
    let body;
    if (!ai) body = '<p>Loading…</p>';
    else if (!ai.connected) body = `<p>Connect your organization's AI server first: Operations › Recommendations › AI review. Stratum sends these findings to that server only, never to a public service.</p>
      <p><button data-go="recommendations">${icon('arrow')}Open AI review settings</button></p>`;
    else if (!site) body = '<p>Choose a site at the top to ask the AI about its clients.</p>';
    else if (!ai.sites[site]) body = `<p>AI review is off for ${esc(site)}. Turn it on in Operations › Recommendations › AI review.</p>
      <p><button data-go="recommendations">${icon('arrow')}Open AI review settings</button></p>`;
    else {
      const reports = ai.reports || [];
      const running = reports.some(r=>r.state==='running');
      body = `<p>Sends this site's suspicious-client findings, with the MAC and IP addresses and names on each flagged port, to ${esc(ai.model)} on your AI server. It answers with what looks hostile, what is likely benign and what to check. Advice only.</p>
        <p class="op-row"><button class="primary" id="suspect-ai" ${running?'disabled':''}>${running?'Reviewing…':'Ask AI about these clients'}</button>
        <button id="suspect-ai-preview">What is sent</button><small role="status">${esc(state.note)}</small></p>
        ${reports.length ? table(['Requested','By','Model','Findings','State'],reports.slice(0,10).map(r=>[
          `<button class="link" data-report="${esc(r.id)}">${date(r.stamp)}</button>`,esc(r.actor || 'Schedule'),esc(r.model),formatCount(r.findings ?? 0),
          `<span class="badge ${r.state==='done'?'online':r.state==='failed'?'error':'partial'}">${r.state==='done'?'Ready':r.state==='failed'?'Failed':'Running'}</span>`])) : ''}`;
    }
    const open = state.report ? `<div class="ai-report"><h3>Review of ${esc(state.report.site)} · ${date(state.report.stamp)}</h3>
      <p><small>${esc(state.report.model)} · ${formatCount(state.report.findings ?? 0)} findings sent · advice only, nothing was changed</small></p>
      ${state.report.error ? `<p class="alert">${esc(state.report.error)}</p>` : recommendationsView.prose(state.report.advice)}</div>` : '';
    return `<article class="suspect-ai"><h2>${icon('wand')}AI review</h2>${body}${open}</article>`;
  }

  function render(root, d, ai) {
    d.findings.sort((a,b)=>rank[b.severity]-rank[a.severity] || b.signals_on_port-a.signals_on_port || (b.last||0)-(a.last||0));
    const list = d.findings.filter(matches);
    const rules = Object.entries(d.rules).map(([k,v])=>[k,v.title,d.findings.filter(f=>f.rule===k && (state.expected||!f.expected)).length]).filter(r=>r[2]);
    const t = d.thresholds;
    root.querySelector('#suspect-body').innerHTML = `<div class="op-grid">
        ${tile('High', d.counts.high, 'Look now', d.counts.high?'error':'')}
        ${tile('Medium', d.counts.medium, 'Look today', d.counts.medium?'partial':'')}
        ${tile('Low', d.counts.low, 'Worth knowing')}
        ${tile('Access ports watched', d.watched.access_ports, `${formatCount(d.watched.switches)} switches`)}</div>
      <form class="op-row" id="suspect-filter">
        <label>Signal <select name="rule"><option value="">All signals</option>${rules.map(([k,v,n])=>`<option value="${k}" ${state.rule===k?'selected':''}>${esc(v)} (${n})</option>`).join('')}</select></label>
        <label>Severity <select name="severity"><option value="">All</option>${Object.entries(sevName).map(([k,v])=>`<option value="${k}" ${state.severity===k?'selected':''}>${v}</option>`).join('')}</select></label>
        <input name="q" type="search" placeholder="Switch, port, MAC, IP or name" aria-label="Find a client" value="${esc(state.q)}">
        ${d.expected ? `<label class="inline"><input type="checkbox" name="expected" ${state.expected?'checked':''}> Show ${formatCount(d.expected)} marked expected</label>` : ''}
      </form>
      <div id="suspect-list">${list.length ? list.map(row).join('') : `<article>${empty('check','Nothing suspicious here','No access port or client matched a signal in this view.')}</article>`}</div>
      ${aiCard(ai)}
      <p class="view-note">${icon('shield')}<span>Only access ports count: trunks, port channels and ports facing switches, routers or access points are skipped.
        Replugs: ${t.replug_24h.low}, ${t.replug_24h.medium} and ${t.replug_24h.high} unplugs in 24 hours for low, medium and high. MACs per port: ${t.macs_per_port.low}, ${t.macs_per_port.medium} and ${t.macs_per_port.high} (an IP phone adds one).
        A MAC with ${t.ips_per_mac} or more IP addresses counts as a router at a desk. ${d.time_zone ? `After hours is ${esc(t.night)}.` : 'Set a site time zone (Site settings) to also flag after-hours plug-ins.'}
        Polling sees a replug only if it lasts past a poll; send syslog to Stratum to catch every one. See docs/suspicious-clients.md.</span></p>`;
    bind(root, d, ai);
  }

  function bind(root, d, ai) {
    const f = root.querySelector('#suspect-filter');
    const apply = () => {
      const v = new FormData(f);
      Object.assign(state,{rule:v.get('rule')||'', severity:v.get('severity')||'', q:v.get('q')||'', expected:v.has('expected')});
      root.querySelector('#suspect-list').innerHTML = d.findings.filter(matches).map(row).join('') || `<article>${empty('check','Nothing suspicious here','No access port or client matched a signal in this view.')}</article>`;
      bindRows(root, d, ai);
    };
    f.onchange = apply; f.onsubmit = e => { e.preventDefault(); apply() };
    f.querySelector('[name=q]').oninput = apply;
    root.querySelectorAll('[data-go]').forEach(b=>b.onclick=()=>navigate(b.dataset.go));
    const run = root.querySelector('#suspect-ai');
    if (run) run.onclick = async () => {
      run.disabled = true; state.note = '';
      try { await api('suspicious/ai',{site:$('site').value}); state.note = 'Started. This can take a few minutes.' } catch (err) { state.note = err.message }
      showOperation();
    };
    const pre = root.querySelector('#suspect-ai-preview');
    if (pre) pre.onclick = async () => {
      const data = await api('suspicious/ai/preview?site='+encodeURIComponent($('site').value));
      const blob = new Blob([JSON.stringify(data,null,2)],{type:'application/json'});
      const a = document.createElement('a');
      a.href = URL.createObjectURL(blob); a.download = `suspicious-clients-${$('site').value}.json`; a.click();
      setTimeout(()=>URL.revokeObjectURL(a.href),1000);
    };
    root.querySelectorAll('[data-report]').forEach(b=>b.onclick=async()=>{
      state.report = await api('recommendations/ai/reviews/'+encodeURIComponent(b.dataset.report));
      render(root, d, ai);
    });
    bindRows(root, d, ai);
  }

  function bindRows(root, d, ai) {
    root.querySelectorAll('details[data-finding]').forEach(x=>x.ontoggle=()=>{ if (x.open) state.open = x.dataset.finding });
    root.querySelectorAll('[data-inspect]').forEach(b=>b.onclick=()=>inspect(b.dataset.inspect,b.dataset.port));
    root.querySelectorAll('[data-mark]').forEach(b=>b.onclick=()=>{ state.marking = b.dataset.mark; state.open = b.dataset.mark; render(root, d, ai) });
    root.querySelectorAll('[data-cancel]').forEach(b=>b.onclick=()=>{ state.marking = ''; render(root, d, ai) });
    root.querySelectorAll('[data-mark-form]').forEach(form=>form.onsubmit=async e=>{
      e.preventDefault();
      try { await api('suspicious/expected',{finding:form.dataset.markForm, note:form.elements.note.value.trim() || null}) } catch (err) { alert(err.message); return }
      state.marking = '';
      showOperation();
    });
    root.querySelectorAll('[data-reset]').forEach(b=>b.onclick=async()=>{
      b.disabled = true;
      try { await api('suspicious/expected/reset',{finding:b.dataset.reset}) } catch (err) { b.disabled = false; alert(err.message); return }
      showOperation();
    });
  }

  let timer = 0;
  async function page(root, current) {
    root.classList.add('ops');
    if (!root.querySelector('#suspect-body')) {
      root.innerHTML = `<section id="security-view" class="op-box">${tabs()}
        <div id="suspect-body"><p role="status">Looking for suspicious clients…</p></div></section>`;
    }
    const [d, ai] = await Promise.all([api('suspicious'+query()), admin ? api('suspicious/ai'+query()).catch(()=>null) : null]);
    if (!current()) return;
    render(root, d, ai);
    const count = $('suspect-count');
    count.hidden = !d.counts.high; count.textContent = String(d.counts.high); count.title = d.counts.high+' high-severity suspicious clients';
    clearTimeout(timer);
    if (ai?.reports?.some(r=>r.state==='running')) timer = setTimeout(()=>{ if (current()) showOperation() },8000);
  }
  return {page};
})();
operationsPages.suspicious = suspiciousView.page;
