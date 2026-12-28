'use strict';

// Configuration › Approvals: changes that wait for a second administrator
// (approvals.py). Nobody can approve their own. See docs/approvals.md.
const approvalsView = (() => {
  const {esc, field, panel, action} = opUI;
  const states = {pending:['partial','Waiting for approval'], approved:['pending','Approved'], sent:['pending','Sending'], done:['online','Done'],
    failed:['error','Not applied'], rejected:['error','Rejected'], cancelled:['muted','Withdrawn'], expired:['stale','Expired']};
  let timer = 0, needed = false;
  const badge = r => {
    const [tone, text] = states[r.state];
    return `<span class="badge ${tone}">${r.state === 'done' && ['port','client','replace'].includes(r.kind) ? 'Applied' : text}</span>`;
  };
  const again = () => { const root = $('operations-view'); root.key = null; return showOperation() };
  const heading = r => [r.device_name, r.title].filter(Boolean).map(esc).join(' · ') || esc(r.label);

  function content(r) {
    const changes = r.changes.length ? `<ul class="approval-changes">${r.changes.map(c =>
      `<li><span>${esc(c.label)}</span>${c.before ? esc(c.before) + ' → ' : ''}<b>${esc(c.after)}</b></li>`).join('')}</ul>` : '';
    const lines = r.devices.filter(d => d.lines?.length);
    return (r.reason ? `<p class="approval-reason">“${esc(r.reason)}”</p>` : '') + changes
      + (lines.length ? `<details data-lines="${esc(r.id)}"><summary>${r.kind === 'console' ? 'Planned lines' : 'Configuration lines'}</summary>${lines.map(d =>
        `<small>${esc(d.name)}</small><pre>${esc(d.lines.join('\n'))}</pre>`).join('')}</details>` : '')
      + r.warnings.map(w => `<p class="approval-warning">${esc(w)}</p>`).join('');
  }
  // With what it would affect in a tab of its own, for the person who decides (impact.js).
  function weighed(html, rows) {
    const waiting = rows.filter(r => r.state === 'pending' && r.impact).map(r => r.impact);
    if (!waiting.length) return html;
    if (waiting.length === 1) return impact.tabs(html, waiting[0].several || [waiting[0]], '', null, 'Change');
    // The ports of a bulk change are one question: together they can cut both ways out.
    const off = waiting.some(x => x.effect === 'shut' || x.change?.after.enabled === false && x.change.before.enabled !== false);
    return impact.tabs(html, waiting.flatMap(x => x.targets), off ? 'shut' : waiting[0].effect, null, 'Change');
  }
  function answer(r) {
    if (!r.decided_by) return '';
    const word = ['rejected'].includes(r.state) ? 'Rejected' : 'Approved';
    return `${word} by ${esc(r.decided_by)} on ${esc(date(r.decided))}${r.note ? `: “${esc(r.note)}”` : ''}`;
  }
  function card(r) {
    const until = r.state === 'approved' && r.kind === 'console' ? `Open until ${esc(date(r.expires))}` : r.can_start ? `Start it before ${esc(date(r.expires))}` : '';
    return `<article class="approval" data-id="${esc(r.id)}"><div class="op-row"><b>${heading(r)}</b>${badge(r)}</div>
      <small>${esc(r.label)}${r.site ? ' · ' + esc(r.site) : ''} · asked by ${r.mine ? 'you' : esc(r.actor)} on ${esc(date(r.created))}</small>
      ${weighed(content(r), [r])}${[answer(r), esc(r.result), until].filter(Boolean).map(t => `<p>${t}</p>`).join('')}
      <footer>${r.can_approve ? '<button type="button" class="primary" data-do="approve">Approve</button><button type="button" data-do="reject">Reject</button>' : ''}
        ${r.can_start ? '<button type="button" class="primary" data-do="start">Start change</button>' : ''}
        ${r.can_cancel ? `<button type="button" data-do="cancel">${r.state === 'pending' ? 'Withdraw' : r.kind === 'console' ? 'End access' : 'Take back approval'}</button>` : ''}
        ${r.state === 'pending' && r.mine ? '<span>Another administrator has to approve this.</span>' : ''}</footer></article>`;
  }
  function row(r) {
    return `<details class="approval-past" data-past="${esc(r.id)}"><summary class="op-row"><b>${heading(r)}</b>${badge(r)}<small>${esc(r.label)} · ${esc(r.actor)} · ${esc(date(r.created))}</small></summary>
      ${content(r)}${[answer(r), esc(r.result)].filter(Boolean).map(t => `<p>${t}</p>`).join('')}</details>`;
  }

  // ---------------------------------------------------------------- bulk port changes
  // The ports of one bulk change (port_config.bulk) are one card with one answer.
  function group(list) {
    const held = new Map();
    for (const r of list) {
      const key = r.batch || r.id;
      held.has(key) ? held.get(key).push(r) : held.set(key, [r]);
    }
    return [...held.values()].map(rows => rows.sort((a, b) => a.position-b.position));
  }
  const plural = (n, word) => n+' '+word+(n === 1 ? '' : word.endsWith('ch') ? 'es' : 's');
  const names = rows => [...new Set(rows.map(r => r.device_name || 'a removed switch'))];
  function bulkTitle(rows) {
    const on = names(rows);
    return esc(plural(rows.length, 'port')+' on '+(on.length === 1 ? on[0] : plural(on.length, 'switch')));
  }
  function bulkBadge(rows) {
    const count = state => rows.filter(r => r.state === state).length;
    const one = Object.keys(states).find(s => count(s) === rows.length);
    if (one && !(one === 'approved')) return badge(rows[0]);
    if (count('pending')) return `<span class="badge partial">${count('pending')} waiting for approval</span>`;
    if (count('approved') || count('sent')) return `<span class="badge pending">Sending, ${count('done')} of ${rows.length} applied</span>`;
    return `<span class="badge ${count('done') ? 'partial' : 'error'}">${count('done')} of ${rows.length} applied</span>`;
  }
  function bulkContent(rows, open=false) {
    const first = rows[0], wanted = new Map(), warned = new Map(), several = names(rows).length > 1;
    for (const r of rows) {
      for (const c of r.changes) wanted.set(c.label+'\n'+c.after, (wanted.get(c.label+'\n'+c.after) || 0)+1);
      for (const w of r.warnings) warned.set(w, [...(warned.get(w) || []), r.title]);
    }
    const some = n => n === rows.length ? '' : ` <small>on ${plural(n, 'port')}</small>`;
    const answered = !['pending'].includes(first.state);
    const lost = rows.filter(r => r.saves && r.state === 'failed' && rows.some(x => x.device === r.device && x.state === 'done'));
    return (first.reason ? `<p class="approval-reason">“${esc(first.reason)}”</p>` : '')
      + `<ul class="approval-changes">${[...wanted].map(([k, n]) => { const [label, after] = k.split('\n'); return `<li><span>${esc(label)}</span><b>${esc(after)}</b>${some(n)}</li>` }).join('')}</ul>`
      + [...warned].map(([w, on]) => `<p class="approval-warning">${on.length === rows.length ? '' : esc(on.slice(0, 5).join(', ')+(on.length > 5 ? ` and ${on.length-5} more` : ''))+': '}${esc(w)}</p>`).join('')
      + `<details data-lines="${esc(first.batch)}"${open ? ' open' : ''}><summary>Each port</summary><ul class="approval-ports">${rows.map(r =>
        `<li><b>${esc((several ? (r.device_name || '')+' · ' : '')+r.title)}</b><span>${r.changes.map(c => `${esc(c.label)}: ${c.before ? esc(c.before)+' → ' : ''}${esc(c.after)}`).join('<br>')}</span>${answered ? `<em>${badge(r)}${r.result && r.state !== 'done' ? `<small>${esc(r.result)}</small>` : ''}</em>` : ''}</li>`).join('')}</ul></details>`
      + `<details data-lines="${esc(first.batch)}-cli"><summary>Configuration lines</summary>${rows.flatMap(r => r.devices).map(d => `<small>${esc(d.name)}</small><pre>${esc(d.lines.join('\n'))}</pre>`).join('')}</details>`
      + (lost.length ? `<p class="approval-warning">Not saved to startup on ${esc(names(lost).join(', '))}. Use Save to startup on the switch page.</p>` : '');
  }
  function bulkCard(rows) {
    const r = rows[0], waiting = rows.filter(x => x.state === 'pending');
    return `<article class="approval" data-batch="${esc(r.batch)}"><div class="op-row"><b>${bulkTitle(rows)}</b>${bulkBadge(rows)}</div>
      <small>Bulk port change${[...new Set(rows.map(x => x.site))].map(s => ' · '+esc(s)).join('')} · asked by ${r.mine ? 'you' : esc(r.actor)} on ${esc(date(r.created))}</small>
      ${weighed(bulkContent(rows), rows)}${answer(r) ? `<p>${answer(r)}</p>` : ''}
      <footer>${waiting.some(x => x.can_approve) ? `<button type="button" class="primary" data-bulk="approve">Approve ${plural(waiting.length, 'port')}</button><button type="button" data-bulk="reject">Reject</button>` : ''}
        ${waiting.some(x => x.can_cancel) ? '<button type="button" data-bulk="cancel">Withdraw</button><span>Another administrator has to approve this.</span>' : ''}</footer></article>`;
  }
  function bulkRow(rows) {
    const r = rows[0];
    return `<details class="approval-past" data-past="${esc(r.batch)}"><summary class="op-row"><b>${bulkTitle(rows)}</b>${bulkBadge(rows)}<small>Bulk port change · ${esc(r.actor)} · ${esc(date(r.created))}</small></summary>
      ${bulkContent(rows)}${answer(r) ? `<p>${answer(r)}</p>` : ''}</details>`;
  }
  async function bulkAct(rows, what, button) {
    // Only the ports on the screen are answered.
    const ids = rows.filter(r => r.state === 'pending').map(r => r.id);
    const send = async note => { await api('approvals/batch', {what, ids, note}); await again(); refresh() };
    if (what === 'cancel') {
      button.disabled = true;
      return send('').catch(err => failed(button, err));
    }
    const shown = rows.filter(r => r.state === 'pending'), yes = what === 'approve';
    panel(yes ? 'Approve change' : 'Reject change',
      `<h3>${bulkTitle(shown)}</h3><p>${yes ? 'The ports are changed as soon as you approve, one after another on each switch.' : 'Nothing is sent to the switches.'}</p>${yes ? `<div class="approval-review">${weighed(bulkContent(shown, true), shown)}</div>` : ''}${field('note', 'Note · optional', null, '', true)}<footer>${action(yes ? 'Approve '+plural(shown.length, 'port') : 'Reject', true)}</footer>`,
      async values => { await send(values.note); $('guide').close() });
  }
  function failed(button, err) {
    button.disabled = false;
    const box = document.createElement('p');
    box.className = 'approval-error';
    box.setAttribute('role', 'alert');
    box.textContent = err.message;
    const holder = button.closest('.approval');
    holder.querySelector('.approval-error')?.remove();
    holder.append(box);
  }

  function ask(r, what) {
    const sends = ['port','vlan','vrf','switch','firewall','wireless','client','replace'].includes(r.kind);
    const text = what === 'reject' ? 'Nothing is sent to the device.'
      : r.kind === 'console' ? `${r.actor} can open a configure-mode console on ${r.device_name || 'this switch'}. ${r.title}, starting now.`
      : r.kind === 'policy' ? 'Administrators can push changes on their own again. Changes already waiting still need approval.'
      : sends ? 'The change is sent to the device as soon as you approve it.'
      : ['rollout','firmware'].includes(r.kind) ? 'It is scheduled as soon as you approve it, and the image is copied to the switches right away. The switches reload at the start time.'
      : `${r.actor} can start this change for the next 24 hours.`;
    const form = panel(what === 'approve' ? 'Approve change' : 'Reject change',
      `<h3>${heading(r)}</h3><p>${esc(text)}</p>${what === 'approve' ? `<div class="approval-review">${weighed(content(r), [r])}</div>` : ''}${field('note', 'Note · optional', null, '', true)}<footer>${action(what === 'approve' ? 'Approve' : 'Reject', true)}</footer>`,
      async values => {
        await api(`approvals/${encodeURIComponent(r.id)}/${what}`, {note:values.note});
        $('guide').close();
        await again();
        refresh();
      });
    for (const d of form.querySelectorAll('details[data-lines]')) d.open = true;
  }
  async function act(r, what, button) {
    if (what === 'approve' || what === 'reject') return ask(r, what);
    button.disabled = true;
    try {
      const done = await api(`approvals/${encodeURIComponent(r.id)}/${what}`, {});
      if (what === 'start') {
        window.refreshChanges?.();
        if (done.kind === 'guard') observeChange(done.job.id);
        else { window.reloadVpc?.(); $('vpc-open').click() }
      }
      await again();
      refresh();
    } catch (err) { failed(button, err) }
  }
  function policy(on) {
    panel(on ? 'Require approvals' : 'Turn off approvals',
      (on ? `<p>Every administrator, including you, needs another administrator to approve:</p>
        <ul><li>Port changes and new VLANs</li><li>Putting a client in quarantine, and releasing it before its timer</li><li>Changes applied by Stratum ChangeGuard, including vPC</li><li>Opening a console in configure mode</li></ul>
        <p>This covers every site in the organization. Turning it off again needs a second administrator too.</p>`
        : `<p>Another administrator has to approve this.</p>${field('reason', 'Reason · optional', null, '', true)}`)
      + `<footer>${action(on ? 'Require approvals' : 'Send for approval', true)}</footer>`,
      async values => {
        await api('approvals/policy', {required:on, reason:values.reason || ''});
        $('guide').close();
        await again();
        refresh();
      });
  }

  async function page(root, current) {
    clearTimeout(timer);
    if (preview()) { root.innerHTML = demoOnly('Approvals','Change approvals need Stratum Core, which holds each change for a second administrator.'); return }
    const data = await api('approvals');
    if (!data || !current()) return;
    const p = data.policy, site = $('site').value;
    const here = data.requests.filter(r => !site || !r.site || r.site === site);
    const elsewhere = data.requests.filter(r => r.can_approve && !here.includes(r)).length;
    // A bulk change stays open until its last port is answered and sent.
    const groups = group(here);
    const open = groups.filter(rows => rows.some(r => ['pending','approved'].includes(r.state) || (r.active && r.state === 'sent')));
    const past = groups.filter(rows => !open.includes(rows));
    const draw = (one, many) => rows => rows.length > 1 ? many(rows) : one(rows[0]);
    if (here.some(r => r.active)) timer = setTimeout(() => { if (readRoute().page === 'approvals' && !$('guide').open) showOperation() }, 2000);
    const key = JSON.stringify([data.policy, data.requests, site]);
    if (root.children.length && root.key === key) return;
    root.key = key;
    const opened = new Set([...root.querySelectorAll('details[open]')].map(d => d.dataset.lines || d.dataset.past));
    root.innerHTML = `<div id="approvals"><article class="approval-policy"><div class="op-row"><h2>Change approvals</h2><span class="badge ${p.required ? 'online' : 'muted'}">${p.required ? 'Required' : 'Off'}</span></div>
      <p>${p.required ? 'Port and configuration changes wait here until a second administrator approves them. Nobody can approve their own.' : 'Administrators push port and configuration changes on their own. Turn this on to have a second administrator approve them first.'}</p>
      ${p.required && !p.others ? '<p class="approval-warning">There is no other administrator with Full organization access, so nobody can approve your changes. Add one under Administrators.</p>' : ''}
      ${!p.required && !p.others && p.can_change ? '<p class="approval-warning">Add a second administrator with Full organization access before you turn this on.</p>' : ''}
      <footer>${p.can_change ? `<button type="button" id="approval-policy" class="${p.required ? '' : 'primary'}" ${!p.required && !p.others ? 'disabled' : ''}>${p.required ? 'Turn off' : 'Require approvals'}</button>` : ''}
      ${p.can_change && !p.others ? '<button type="button" id="approval-people">Administrators</button>' : ''}
      ${p.updated ? `<small>Last changed by ${esc(p.actor)} on ${esc(date(p.updated))}</small>` : ''}</footer></article>
      ${elsewhere ? `<p>${elsewhere} more ${elsewhere === 1 ? 'request waits' : 'requests wait'} at other sites. Choose All sites to see ${elsewhere === 1 ? 'it' : 'them'}.</p>` : ''}
      ${open.length ? `<h2>Open</h2>${open.map(draw(card, bulkCard)).join('')}` : p.required ? '<p>No changes are waiting.</p>' : ''}
      ${past.length ? `<h2>History</h2>${past.map(draw(row, bulkRow)).join('')}` : ''}</div>`;
    for (const d of root.querySelectorAll('details')) if (opened.has(d.dataset.lines || d.dataset.past)) d.open = true;
    if ($('approval-policy')) $('approval-policy').onclick = () => policy(!p.required);
    if ($('approval-people')) $('approval-people').onclick = () => navigate('members');
    for (const b of root.querySelectorAll('[data-do]')) b.onclick = () => act(here.find(r => r.id === b.closest('.approval').dataset.id), b.dataset.do, b);
    for (const b of root.querySelectorAll('[data-bulk]')) b.onclick = () => bulkAct(open.find(rows => rows[0].batch === b.closest('.approval').dataset.batch), b.dataset.bulk, b);
  }

  // The sidebar count: requests this person can approve, and approved ones to start.
  async function refresh() {
    if (!admin || preview()) return;
    const scope = tenant;
    try {
      const data = await api('approvals/summary');
      if (!data || tenant !== scope) return;
      needed = data.required;
      const n = data.waiting + data.ready;
      $('approval-count').hidden = !n;
      $('approval-count').textContent = n;
    } catch { /* the next refresh tries again */ }
  }

  // The terminal's request for a configure-mode console.
  function consoleForm(d, info, plan, done) {
    const form = document.createElement('form');
    form.id = 'console-approval';
    form.className = 'console-form';
    form.innerHTML = info.waiting ? '<p>Your request is waiting for a second administrator. </p><div class="actions"><button type="button" data-open-approvals>Open Approvals</button><button type="button" class="primary" data-check>Check again</button></div>'
      : `<p>A second administrator has to approve configure mode on this switch.${plan.length ? ' The reviewed lines go with the request.' : ''}</p>
        <label>Reason<input name="reason" maxlength="300" required autocomplete="off"></label>
        <label>Open for<select name="hours">${info.hours.map(h => `<option value="${h}">${h} hour${h === 1 ? '' : 's'}</option>`).join('')}</select></label>
        <div class="actions"><button class="primary">Ask for approval</button></div><p role="alert"></p>`;
    form.onsubmit = async event => {
      event.preventDefault();
      const go = form.querySelector('button.primary');
      go.disabled = true;
      try {
        await api('devices/'+d.id+'/console-approval', {reason:form.reason.value, hours:Number(form.hours.value), lines:plan.join('\n')});
        done();
      } catch (err) { form.querySelector('[role=alert]').textContent = err.message; go.disabled = false }
    };
    const link = form.querySelector('[data-open-approvals]');
    if (link) link.onclick = () => { $('detail').close(); navigate('approvals') };
    if (info.waiting) form.querySelector('[data-check]').onclick = done;
    return form;
  }
  return {page, refresh, consoleForm, required: () => needed};
})();
operationsPages.approvals = approvalsView.page;
window.refreshApprovals = approvalsView.refresh;
