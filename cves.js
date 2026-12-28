'use strict';
// CVEs: the releases switches run, matched against NVD, CISA KEV and FIRST EPSS on
// the server (threat_intel.py), with patching plans. Advice only: nothing here
// changes a device. A Catalyst 9000 plan opens a site rollout (rollouts.js) with its
// switches and release filled in; other plans go to the Firmware upgrade workflow.
const cveView = (() => {
  const esc = escapeText;
  const tone = {1:'error',2:'error',3:'partial',4:'stale'};
  const state = {tab:'plans', priority:'', release:'', kev:false, q:'', open:'', data:null};
  const query = () => $('site').value ? '?site='+encodeURIComponent($('site').value) : '';
  const nvd = id => `https://nvd.nist.gov/vuln/detail/${encodeURIComponent(id)}`;
  const link = (url,label) => /^https:\/\//.test(url) ? `<a href="${esc(url)}" target="_blank" rel="noopener noreferrer">${esc(label)}</a>` : esc(label);
  const badge = (rank,label) => `<span class="badge ${tone[rank]}">${esc(label)}</span>`;
  const pct = v => v==null ? '—' : (v*100).toFixed(v<0.01?2:1)+'%';
  const shortDay = iso => iso ? new Date(iso+'T00:00:00Z').toLocaleDateString(undefined,{timeZone:'UTC',year:'numeric',month:'short',day:'numeric'}) : '—';
  const platformName = id => platforms[id] || id;
  const releaseName = r => { const i = r.indexOf(' '); return platformName(r.slice(0,i))+r.slice(i) };

  function tile(label, value, hint, cls='') {
    return `<article class="op-box"><small>${esc(label)}</small><b class="${cls}" style="font-size:26px;display:block">${formatCount(value)}</b><small>${esc(hint)}</small></article>`;
  }

  function sources(s) {
    const src = s.sources;
    const parts = [
      `NVD ${src.nvd ? date(src.nvd) : 'not yet'}`,
      `CISA KEV ${src.kev ? date(src.kev) : 'not yet'}`,
      `FIRST EPSS ${src.epss ? date(src.epss) : 'not yet'}`,
    ];
    if (src.csaf) parts.push(`Cisco advisories (CSAF, ${formatCount(src.csaf_documents)}) ${date(src.csaf)}`);
    if (src.pan) parts.push(`Palo Alto advisories ${date(src.pan)}`);
    if (s.psirt) parts.push(`Cisco openVuln ${src.psirt ? date(src.psirt) : 'not yet'}`);
    return parts.join(' · ');
  }

  function header(d) {
    const s = d.state;
    const busy = s.running || s.pending;
    const status = !d.enabled ? 'Threat intelligence is off on this server.'
      : busy ? 'Refreshing threat intelligence. NVD allows a few queries a minute, so this can take several minutes.'
      : s.finished ? `Last refresh ${date(s.finished)}` : 'No refresh yet.';
    return `<div class="op-row cve-tools">
        <p role="status">${esc(status)}</p>
        <span class="cve-actions">
        ${platformAdmin && d.enabled ? `<button id="cve-refresh" ${busy?'disabled':''}>${icon('sync')}Refresh now</button>` : ''}
        ${platformAdmin ? `<label class="inline"><input type="checkbox" id="cve-auto" ${s.auto?'checked':''} ${d.enabled?'':'disabled'}> Refresh daily</label>` : ''}
        <button id="cve-csv" ${d.findings.length?'':'disabled'}>${icon('download')}Download plan (CSV)</button></span>
      </div>`;
  }

  function nextSteps(d) {
    if (!d.next_steps.length) return '';
    // Several steps can end in a refresh. One link is enough.
    const refresh = d.next_steps.findIndex(n=>n.action==='refresh');
    return `<article class="cve-next"><h2>Next steps</h2><ol>${d.next_steps.map((n,i)=>`<li class="${esc(n.tone)}"><span>${esc(n.text)}</span>${
      n.page ? ` <button class="link" data-page="${esc(n.page)}">Open ${esc(titles[n.page]||n.page)}</button>` : ''}${
      i===refresh && platformAdmin && d.enabled ? ' <button class="link" data-cve-refresh>Refresh now</button>' : ''}</li>`).join('')}</ol></article>`;
  }

  function devicesById(d) { return Object.fromEntries(d.devices.map(x=>[x.id,x])) }

  function planCard(p, d, byId) {
    const open = state.open === 'plan:'+p.platform+p.version;
    const c = p.counts;
    const counts = [c.kev ? `<b class="error">${c.kev} known exploited</b>` : '', c.p1 ? `${c.p1} patch now` : '', c.p2 ? `${c.p2} high` : '',
      c.p3 ? `${c.p3} medium` : '', c.p4 ? `${c.p4} low` : ''].filter(Boolean).join(' · ');
    const t = p.target;
    const targetText = !t ? 'No firmware target set' : t.state!=='scanned' ? `Target ${esc(t.version)} · ${esc(t.note||'checked on the next refresh')}`
      : t.same ? `Target ${esc(t.version)} is the running release` : `Target ${esc(t.version)} clears ${t.cleared} of ${c.total}${t.remaining.length?` · ${t.remaining.length} still open`:''}`;
    const life = p.lifecycle && ['security_ended','older','maintenance_ended','ending'].includes(p.lifecycle.state)
      ? `<p class="cve-life">${icon('warning')}<span>${{security_ended:'Security support for this train has ended.',older:'This train is older than every train the vendor still lists.',
        maintenance_ended:'Maintenance releases for this train have ended; security fixes continue until '+shortDay(p.lifecycle.security)+'.',
        ending:'Security support for this train ends '+shortDay(p.lifecycle.security)+'.'}[p.lifecycle.state]} ${p.lifecycle.source?link(p.lifecycle.source,'Vendor notice'):''}</span></p>` : '';
    const names = ids => ids.map(id=>byId[id]).filter(Boolean);
    const steps = p.steps.map(s=>`<li><b>${esc(s.title)}.</b> ${esc(s.text)}${
      s.items?.length ? `<ul>${s.items.map(i=>`<li>${esc(i)}</li>`).join('')}</ul>` : ''}${
      s.link ? ` ${link(s.link, s.link_label||'Vendor fixes')}` : ''}${
      s.page ? ` <button class="link" data-page="${esc(s.page)}">Open ${esc(titles[s.page]||s.page)}</button>` : ''}</li>`).join('');
    const waves = [[p.pilot], ...p.waves].map((w,i)=>`<li><b>${i?'Wave '+(i+1):'Pilot'}</b> ${names(w).map(x=>esc(x.name)+' <small>'+esc(x.site)+'</small>').join(', ')}</li>`).join('');
    const rolling = p.devices.map(id=>d.upgrading?.[id]).filter(Boolean);
    const runs = [...new Map(rolling.map(r=>[r.rollout,r])).values()];
    const viaRollout = p.platform==='iosxe' && p.models.some(rollouts.catalyst);
    const sites = [...new Set(names(p.devices.filter(id=>!d.upgrading?.[id])).filter(x=>rollouts.catalyst(x.model)).map(x=>x.site))];
    const canPlan = !viaRollout && admin && t && t.state==='scanned' && !t.same && !t.remaining_p1;
    return `<details class="cve-plan" data-open="plan:${esc(p.platform+p.version)}" ${open?'open':''}>
      <summary class="op-row">${badge(p.priority,p.priority_label)}<b>${esc(platformName(p.platform))} ${esc(p.version)}</b>
        <span>${formatCount(p.devices.length)} switch${p.devices.length===1?'':'es'} · ${esc(p.sites.join(', '))}</span>
        <span>${counts}</span><span>Patch by ${shortDay(p.deadline)}</span>${rolling.length ? '<span class="badge stale">Upgrade planned</span>' : ''}</summary>
      <div class="cve-plan-body">
        <p>${esc(p.models.join(', ')||'Model not reported')} · ${targetText}${p.fixed.length?' · NVD fixed in '+esc(p.fixed.slice(0,4).join(', ')):''}</p>
        ${life}
        <h3>Remediation steps</h3><ol class="cve-steps">${steps}</ol>
        <h3>Rollout</h3><ul class="cve-waves">${waves}</ul>
        ${p.advisories.length ? `<h3>Advisories</h3><p>${p.advisories.map(a=>link(a.url,a.cve)).join(' · ')}</p>` : ''}
        ${runs.map(r=>`<p>${icon('chip')} ${formatCount(rolling.filter(x=>x.rollout===r.rollout).length)} of these switches at ${esc(r.site)} go to ${esc(r.version)} in a site rollout${r.state==='paused'?', which is <b class="error">paused</b>':''}. <button class="link" data-page="firmware">Open rollout</button></p>`).join('')}
        <p class="op-row">${viaRollout && admin ? sites.slice(0,6).map(s=>`<button class="primary" data-cve-rollout="${esc(p.platform)}|${esc(p.version)}" data-site="${esc(s)}">${icon('chip')}Upgrade ${sites.length>1||p.sites.length>1?esc(s):'these switches'}</button>`).join('') : ''}${canPlan ? `<button class="primary" data-cve-plan="${esc(p.platform)}|${esc(p.version)}">${icon('sync')}Plan upgrade to ${esc(t.version)}</button>` : ''}
          <button data-page="firmware">${icon('arrow')}Open Firmware</button>
          <button data-cve-show="${esc(p.platform)}|${esc(p.version)}">Show the ${formatCount(c.total)} CVEs</button></p>
      </div></details>`;
  }

  function plansTab(d) {
    if (!d.plans.length) return `<article>${empty('check', d.state.finished ? 'No patching needed' : 'Nothing scanned yet',
      d.state.finished ? 'No published CVE matches a release in this scope.' : 'Plans appear after the first threat-intelligence refresh.')}</article>`;
    const byId = devicesById(d);
    return d.plans.map(p=>planCard(p,d,byId)).join('');
  }

  function filtered(d) {
    const q = state.q.trim().toLowerCase();
    return d.findings.filter(f=>(!state.priority || String(f.priority)===state.priority) && (!state.kev || f.kev) &&
      (!state.release || f.releases.includes(state.release)) &&
      (!q || [f.id,f.summary,f.cwe,...f.releases].join(' ').toLowerCase().includes(q)));
  }

  function findingCard(f, byId) {
    const open = state.open === f.id;
    const hit = f.devices.map(id=>byId[id]).filter(Boolean);
    return `<details data-open="${esc(f.id)}" ${open?'open':''}><summary class="op-row">
        ${badge(f.priority,f.priority_label)}<b>${esc(f.id)}</b>
        ${f.kev ? '<span class="badge error">Known exploited</span>' : ''}${f.kev?.ransomware ? '<span class="badge error">Ransomware</span>' : ''}
        <span>${f.score!=null?`CVSS ${f.score} ${esc(f.severity||'')}`:'No CVSS yet'} · EPSS ${pct(f.epss?.[0])}</span>
        <span>${formatCount(hit.length)} switch${hit.length===1?'':'es'} · patch by ${shortDay(f.deadline)}${f.overdue?' <b class="error">overdue</b>':''}</span></summary>
      <p>${esc(f.summary)}</p>
      <dl class="settings-facts">
        <div><dt>Why this priority</dt><dd>${esc(f.reason)}</dd></div>
        ${f.kev ? `<div><dt>CISA KEV</dt><dd>Added ${shortDay(f.kev.added)}${f.kev.due?' · due '+shortDay(f.kev.due):''}${f.kev.action?' · '+esc(f.kev.action):''}</dd></div>` : ''}
        <div><dt>Affected releases</dt><dd>${esc(f.releases.map(releaseName).join(', '))}</dd></div>
        ${f.fixed.length ? `<div><dt>Fixed in (NVD)</dt><dd>${esc(f.fixed.join(', '))}</dd></div>` : ''}
        ${f.advisory ? `<div><dt>Cisco advisory</dt><dd>${link(f.advisory.url, f.advisory.id || 'Advisory')}${f.advisory.sir ? ' · '+esc(f.advisory.sir) : ''}</dd></div>` : ''}
        ${f.vendor_fixed?.length ? `<div><dt>First fixed (Cisco)</dt><dd>${esc(f.vendor_fixed.join(', '))}</dd></div>` : ''}
        ${f.cwe ? `<div><dt>Weakness</dt><dd>${esc(f.cwe)}</dd></div>` : ''}
        <div><dt>First seen here</dt><dd>${shortDay(f.first_seen)}</dd></div>
        <div><dt>Switches</dt><dd>${hit.map(x=>`<button class="link" data-device="${esc(x.id)}">${esc(x.name)}</button>`).join(', ')}</dd></div>
      </dl>
      <p>${link(nvd(f.id),'NVD record')}${f.refs.map(r=>' · '+link(r.url, r.tags.includes('Vendor Advisory')?'Vendor advisory':r.tags[0]||'Reference')).join('')}</p>
    </details>`;
  }

  function findingsList(d) {
    const list = filtered(d);
    const byId = devicesById(d);
    return `<p><small>${formatCount(list.length)} of ${formatCount(d.findings.length)} CVEs</small></p>
      ${list.length ? list.slice(0,200).map(f=>findingCard(f,byId)).join('') : `<article>${empty('check','No matching CVEs','Change the filters, or refresh threat intelligence.')}</article>`}`;
  }

  function findingsTab(d) {
    const releases = [...new Set(d.findings.flatMap(f=>f.releases))].sort();
    return `<form class="op-row" id="cve-filter">
        <label>Priority <select name="priority"><option value="">All</option>${d.policy.map(p=>`<option value="${p.rank}" ${state.priority===String(p.rank)?'selected':''}>${esc(p.label)} · ${esc(p.name)}</option>`).join('')}</select></label>
        <label>Release <select name="release"><option value="">All</option>${releases.map(r=>`<option value="${esc(r)}" ${state.release===r?'selected':''}>${esc(releaseName(r))}</option>`).join('')}</select></label>
        <label class="inline"><input type="checkbox" name="kev" ${state.kev?'checked':''}> Known exploited only</label>
        <input type="search" name="q" value="${esc(state.q)}" placeholder="Find a CVE, weakness or text" aria-label="Find a CVE">
      </form><div id="cve-list">${findingsList(d)}</div>`;
  }

  function devicesTab(d) {
    const rank = Object.fromEntries(d.findings.map(f=>[f.id,f]));
    const rows = d.devices.map(x=>{
      const mine = x.cves.map(id=>rank[id]).filter(Boolean);
      const worst = mine.reduce((m,f)=>Math.min(m,f.priority),5);
      const kev = mine.filter(f=>f.kev).length;
      const stateCell = x.state==='scanned' ? (mine.length ? badge(worst, d.policy[worst-1].label) : '<span class="badge online">Clear</span>')
        : x.state==='pending' ? '<span class="badge pending">Next refresh</span>' : `<span class="badge stale" title="${esc(x.note)}">Not matched</span>`;
      return [deviceLink({...x, latest:{}}), esc(x.site), esc(platformName(x.platform)), esc(x.version||'—'), stateCell,
        x.state==='scanned' ? `${formatCount(mine.length)}${kev?` · <b class="error">${kev} KEV</b>`:''}` : `<small>${esc(x.note||'—')}</small>`];
    });
    return rows.length ? table(['Switch','Site','Platform','Release','Exposure','CVEs'],rows) : `<article>${empty('devices','No switches in this scope','')}</article>`;
  }

  function csv(d) {
    const byId = devicesById(d);
    const cell = v => {
      let s = String(v ?? '');
      if (/^[=+\-@\t\r]/.test(s)) s = "'"+s; // Spreadsheet formula injection.
      return '"'+s.replaceAll('"','""')+'"';
    };
    const plans = Object.fromEntries(d.plans.map(p=>[p.platform+'|'+p.version,p]));
    const head = ['Priority','CVE','CVSS','Severity','EPSS','Known exploited','KEV due','Patch by','Switch','Site','Platform','Release','Target','Target clears it','Fixed in (NVD)','Advisory'];
    const lines = [head.map(cell).join(',')];
    for (const f of d.findings) for (const id of f.devices) {
      const x = byId[id]; if (!x) continue;
      const p = plans[x.platform+'|'+x.version];
      const t = p?.target;
      lines.push([f.priority_label,f.id,f.score,f.severity,f.epss?.[0],f.kev?'yes':'no',f.kev?.due,f.deadline,x.name,x.site,
        platformName(x.platform),x.version,t?.version,t && t.state==='scanned' ? (t.remaining.includes(f.id)?'no':'yes') : '',
        f.fixed.join(' '),f.refs[0]?.url||nvd(f.id)].map(cell).join(','));
    }
    const blob = new Blob([lines.join('\r\n')],{type:'text/csv'});
    const a = document.createElement('a');
    a.href = URL.createObjectURL(blob);
    a.download = `stratum-cve-plan-${$('site').value||'all-sites'}-${new Date().toISOString().slice(0,10)}.csv`;
    a.click();
    setTimeout(()=>URL.revokeObjectURL(a.href),1000);
  }

  function render(root, d) {
    const kev = d.findings.filter(f=>f.kev).length;
    const p1 = d.findings.filter(f=>f.priority===1).length;
    const p2 = d.findings.filter(f=>f.priority===2).length;
    const hit = d.devices.filter(x=>x.state==='scanned' && x.cves.length).length;
    const scanned = d.devices.filter(x=>x.state==='scanned').length;
    const tabs = [['plans','Patching plans',d.plans.length],['findings','Vulnerabilities',d.findings.length],['devices','Switches',d.devices.length]];
    root.querySelector('#cve-body').innerHTML = header(d) +
      `<div class="op-grid cve-tiles">
        ${tile('Known exploited', kev, 'CISA KEV · patch first', kev?'error':'')}
        ${tile('Patch now', p1, 'KEV or CVSS 9+ · 7 days', p1?'error':'')}
        ${tile('High', p2, 'CVSS 7+ or EPSS 10%+ · 30 days', p2?'partial':'')}
        ${tile('Affected switches', hit, `${formatCount(scanned)} of ${formatCount(d.devices.length)} matched`, hit?'partial':'')}
      </div>` + nextSteps(d) +
      `<div class="settings-tabs cve-tabs" role="tablist">${tabs.map(([k,v,n])=>`<button role="tab" data-cve-tab="${k}" aria-selected="${state.tab===k}">${v} <small>${formatCount(n)}</small>${k==='findings' ? ' <small data-tab-alert="cves" hidden></small>' : ''}</button>`).join('')}</div>
      <div id="cve-tab">${state.tab==='findings' ? findingsTab(d) : state.tab==='devices' ? devicesTab(d) : plansTab(d)}</div>
      <p class="view-note">${icon('shield')}<span>Matched by release from ${esc(sources(d.state))}. NVD cannot see configuration, so confirm each affected feature before treating a switch as exposed.
        Priority policy: ${d.policy.map(p=>`${esc(p.label)} ${esc(p.name)} within ${p.days} days`).join(' · ')}. Only vendor, product and release are sent to NVD.</span></p>` +
      (platformAdmin ? `<details class="cve-settings"><summary>Optional: faster refresh and Cisco fixed releases</summary>
        <p><small>Nothing here is needed. Every source above is open and keyless: NVD, CISA KEV, FIRST EPSS, Cisco's public CSAF advisories and Palo Alto's public advisories.</small></p>
        <form id="cve-key" class="op-row">
          <label>NVD API key <input name="key" type="password" autocomplete="off" maxlength="100" ${d.state.api_key_env?'disabled':''}
            placeholder="${d.state.api_key_env ? 'Set on the server (STRATUM_NVD_API_KEY)' : d.state.api_key ? 'Saved. Enter a new key to replace it.' : 'Not needed'}"></label>
          ${d.state.api_key_env ? '' : `<button class="primary">Save key</button>${d.state.api_key ? '<button type="button" id="cve-key-remove">Remove key</button>' : ''}`}
          <small role="status"></small>
        </form>
        <p><small>Without a key Stratum stays inside NVD's public limit of about five queries every 30 seconds, so a refresh takes roughly 6 seconds per release in use. A free key only makes it faster. The key is encrypted at rest and never shown again. ${link('https://nvd.nist.gov/developers/request-an-api-key','Request a key')}</small></p>
        <form id="cve-psirt" class="op-row">
          <label>Cisco PSIRT client ID <input name="id" autocomplete="off" maxlength="100" ${d.state.psirt_env?'disabled':''} placeholder="${d.state.psirt_env ? 'Set on the server' : d.state.psirt ? 'Saved' : 'Optional'}"></label>
          <label>Client secret <input name="secret" type="password" autocomplete="off" maxlength="200" ${d.state.psirt_env?'disabled':''}></label>
          ${d.state.psirt_env ? '' : `<button class="primary">Save</button>${d.state.psirt ? '<button type="button" id="cve-psirt-remove">Remove</button>' : ''}`}
          <small role="status"></small>
        </form>
        <p><small>Not needed: Cisco's public CSAF advisories are already checked. A Cisco openVuln API client only adds the first fixed release for each advisory. Only the OS type and release are sent. ${link('https://developer.cisco.com/docs/psirt/getting-started/','Register a client')}</small></p>
      </details>` : '');
    bind(root, d);
    securityOverview.marks();
  }

  function bind(root, d) {
    root.querySelectorAll('[data-cve-tab]').forEach(b=>b.onclick=()=>{ state.tab=b.dataset.cveTab; render(root,d) });
    root.querySelectorAll('details[data-open]').forEach(x=>x.ontoggle=()=>{ if (x.open) state.open=x.dataset.open });
    const f = root.querySelector('#cve-filter');
    if (f) {
      const apply = () => {
        const v = new FormData(f);
        Object.assign(state,{priority:v.get('priority')||'', release:v.get('release')||'', kev:v.has('kev'), q:v.get('q')||''});
        root.querySelector('#cve-list').innerHTML = findingsList(d);
        root.querySelectorAll('#cve-list details[data-open]').forEach(x=>x.ontoggle=()=>{ if (x.open) state.open=x.dataset.open });
      };
      f.onchange = apply; f.onsubmit = e => { e.preventDefault(); apply() };
      f.querySelector('[name=q]').oninput = apply;
    }
    const refresh = async b => {
      b.disabled = true;
      try { await api('cves/refresh',{}) } catch (err) { b.disabled = false; alert(err.message); return }
      showOperation();
    };
    root.querySelectorAll('#cve-refresh,[data-cve-refresh]').forEach(b=>b.onclick=()=>refresh(b));
    const auto = root.querySelector('#cve-auto');
    if (auto) auto.onchange = async () => {
      try { await api('cves/settings',{auto:auto.checked}) } catch (err) { auto.checked=!auto.checked; alert(err.message) }
    };
    const keyForm = root.querySelector('#cve-key');
    const saveKey = async value => {
      const note = keyForm.querySelector('[role=status]');
      try { await api('cves/settings',{auto:d.state.auto, nvd_key:value}); note.textContent = value ? 'Saved' : 'Removed'; showOperation() }
      catch (err) { note.textContent = err.message }
    };
    if (keyForm) {
      keyForm.onsubmit = e => { e.preventDefault(); const v = keyForm.elements.key.value.trim(); if (v) saveKey(v) };
      const remove = root.querySelector('#cve-key-remove');
      if (remove) remove.onclick = () => saveKey('');
    }
    const psirt = root.querySelector('#cve-psirt');
    const savePsirt = async (id, secret) => {
      const note = psirt.querySelector('[role=status]');
      try { await api('cves/settings',{auto:d.state.auto, psirt_id:id, psirt_secret:secret}); note.textContent = id ? 'Saved' : 'Removed'; showOperation() }
      catch (err) { note.textContent = err.message }
    };
    if (psirt) {
      psirt.onsubmit = e => { e.preventDefault(); const id = psirt.elements.id.value.trim(), secret = psirt.elements.secret.value.trim(); if (id && secret) savePsirt(id, secret) };
      const remove = root.querySelector('#cve-psirt-remove');
      if (remove) remove.onclick = () => savePsirt('', '');
    }
    const dl = root.querySelector('#cve-csv');
    if (dl) dl.onclick = () => csv(d);
    root.querySelectorAll('[data-cve-show]').forEach(b=>b.onclick=()=>{
      const [platform,version] = b.dataset.cveShow.split('|');
      Object.assign(state,{tab:'findings', release:platform+' '+version, priority:'', kev:false, q:''});
      render(root,d);
    });
    root.querySelectorAll('[data-cve-rollout]').forEach(b=>b.onclick=()=>{
      const [platform,version] = b.dataset.cveRollout.split('|');
      const p = d.plans.find(x=>x.platform===platform && x.version===version);
      const t = p.target;
      rollouts.start({site:b.dataset.site, devices:d.devices.filter(x=>p.devices.includes(x.id) && x.site===b.dataset.site && rollouts.catalyst(x.model) && !d.upgrading?.[x.id]).map(x=>x.id),
        version:t && !t.same && !t.remaining_p1 ? t.version : ''});
    });
    root.querySelectorAll('[data-cve-plan]').forEach(b=>b.onclick=()=>{
      const [platform,version] = b.dataset.cvePlan.split('|');
      const p = d.plans.find(x=>x.platform===platform && x.version===version);
      const ids = p.devices.filter(id=>scoped().some(x=>x.id===id));
      const sites = [...new Set(d.devices.filter(x=>ids.includes(x.id)).map(x=>x.site))];
      // The firmware workflow plans one site at a time; the other sites follow from the same plan.
      startWorkflow('firmware',{site:sites[0],platform,ids,fields:{version:p.target.version}});
    });
  }

  let timer = 0;
  async function page(root, current) {
    root.classList.add('ops');
    if (!root.querySelector('#cve-body')) {
      root.innerHTML = `<section id="security-view" class="op-box">
        <div id="cve-body"><p role="status">Loading threat intelligence…</p></div></section>`;
    }
    if (preview()) {
      root.querySelector('#cve-body').innerHTML = `<article>${empty('shield','Not in the offline demo','CVE matching needs a Stratum server that can reach NVD, CISA and FIRST, or internal mirrors of them.')}</article>`;
      return;
    }
    const d = await api('cves'+query());
    if (!current()) return;
    state.data = d;
    render(root, d);
    clearTimeout(timer);
    const s = d.state;
    if (s.running || s.pending) timer = setTimeout(()=>{ if (current()) showOperation() },10000);
  }
  // Opens one vulnerability in its tab.
  const focus = id => Object.assign(state,{tab:'findings',priority:'',release:'',kev:false,q:id,open:id});
  return {page,focus};
})();
operationsPages.cves = cveView.page;
