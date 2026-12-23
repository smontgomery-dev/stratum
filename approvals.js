'use strict';

// Configuration › Approvals: changes that wait for a second administrator
// (approvals.py). Nobody can approve their own. See docs/approvals.md.
const approvalsView = (() => {
  const {esc, field, panel, action} = opUI;
  const states = {pending:['partial','Waiting for approval'], approved:['pending','Approved'], sent:['pending','Sending'], done:['online','Done'],
    failed:['error','Not applied'], rejected:['error','Rejected'], cancelled:['muted','Withdrawn'], expired:['stale','Expired']};
  let timer = 0;
  const badge = r => {
    const [tone, text] = states[r.state];
    return `<span class="badge ${tone}">${r.state === 'done' && r.kind === 'port' ? 'Applied' : text}</span>`;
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
  function answer(r) {
    if (!r.decided_by) return '';
    const word = ['rejected'].includes(r.state) ? 'Rejected' : 'Approved';
    return `${word} by ${esc(r.decided_by)} on ${esc(date(r.decided))}${r.note ? `: “${esc(r.note)}”` : ''}`;
  }
  function card(r) {
    const until = r.state === 'approved' && r.kind === 'console' ? `Open until ${esc(date(r.expires))}` : r.can_start ? `Start it before ${esc(date(r.expires))}` : '';
    return `<article class="approval" data-id="${esc(r.id)}"><div class="op-row"><b>${heading(r)}</b>${badge(r)}</div>
      <small>${esc(r.label)}${r.site ? ' · ' + esc(r.site) : ''} · asked by ${r.mine ? 'you' : esc(r.actor)} on ${esc(date(r.created))}</small>
      ${content(r)}${[answer(r), esc(r.result), until].filter(Boolean).map(t => `<p>${t}</p>`).join('')}
      <footer>${r.can_approve ? '<button type="button" class="primary" data-do="approve">Approve</button><button type="button" data-do="reject">Reject</button>' : ''}
        ${r.can_start ? '<button type="button" class="primary" data-do="start">Start change</button>' : ''}
        ${r.can_cancel ? `<button type="button" data-do="cancel">${r.state === 'pending' ? 'Withdraw' : r.kind === 'console' ? 'End access' : 'Take back approval'}</button>` : ''}
        ${r.state === 'pending' && r.mine ? '<span>Another administrator has to approve this.</span>' : ''}</footer></article>`;
  }
  function row(r) {
    return `<details class="approval-past" data-past="${esc(r.id)}"><summary class="op-row"><b>${heading(r)}</b>${badge(r)}<small>${esc(r.label)} · ${esc(r.actor)} · ${esc(date(r.created))}</small></summary>
      ${content(r)}${[answer(r), esc(r.result)].filter(Boolean).map(t => `<p>${t}</p>`).join('')}</details>`;
  }

  function ask(r, what) {
    const sends = ['port','vlan'].includes(r.kind);
    const text = what === 'reject' ? 'Nothing is sent to the device.'
      : r.kind === 'console' ? `${r.actor} can open a configure-mode console on ${r.device_name || 'this switch'}. ${r.title}, starting now.`
      : r.kind === 'policy' ? 'Administrators can push changes on their own again. Changes already waiting still need approval.'
      : sends ? 'The change is sent to the switch as soon as you approve it.'
      : ['rollout','firmware'].includes(r.kind) ? 'It is scheduled as soon as you approve it, and the image is copied to the switches right away. The switches reload at the start time.'
      : `${r.actor} can start this change for the next 24 hours.`;
    const form = panel(what === 'approve' ? 'Approve change' : 'Reject change',
      `<h3>${heading(r)}</h3><p>${esc(text)}</p>${what === 'approve' ? `<div class="approval-review">${content(r)}</div>` : ''}${field('note', 'Note · optional', null, '', true)}<footer>${action(what === 'approve' ? 'Approve' : 'Reject', true)}</footer>`,
      async values => {
        await api(`approvals/${encodeURIComponent(r.id)}/${what}`, {note:values.note});
        $('guide').close();
        await again();
        refresh();
      });
    for (const d of form.querySelectorAll('details')) d.open = true;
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
    } catch (err) {
      button.disabled = false;
      const box = document.createElement('p');
      box.className = 'approval-error';
      box.setAttribute('role', 'alert');
      box.textContent = err.message;
      const holder = button.closest('.approval');
      holder.querySelector('.approval-error')?.remove();
      holder.append(box);
    }
  }
  function policy(on) {
    panel(on ? 'Require approvals' : 'Turn off approvals',
      (on ? `<p>Every administrator, including you, needs another administrator to approve:</p>
        <ul><li>Port changes and new VLANs</li><li>Changes applied by ChangeGuard, including vPC</li><li>Opening a console in configure mode</li></ul>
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
    if (preview()) { root.innerHTML = '<p>Approvals need the Stratum server.</p>'; return }
    const data = await api('approvals');
    if (!data || !current()) return;
    const p = data.policy, site = $('site').value;
    const here = data.requests.filter(r => !site || !r.site || r.site === site);
    const elsewhere = data.requests.filter(r => r.can_approve && !here.includes(r)).length;
    const open = here.filter(r => ['pending','approved'].includes(r.state) || (r.active && r.state === 'sent'));
    const past = here.filter(r => !open.includes(r));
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
      ${open.length ? `<h2>Open</h2>${open.map(card).join('')}` : p.required ? '<p>No changes are waiting.</p>' : ''}
      ${past.length ? `<h2>History</h2>${past.map(row).join('')}` : ''}</div>`;
    for (const d of root.querySelectorAll('details')) if (opened.has(d.dataset.lines || d.dataset.past)) d.open = true;
    if ($('approval-policy')) $('approval-policy').onclick = () => policy(!p.required);
    if ($('approval-people')) $('approval-people').onclick = () => navigate('members');
    for (const b of root.querySelectorAll('[data-do]')) b.onclick = () => act(here.find(r => r.id === b.closest('.approval').dataset.id), b.dataset.do, b);
  }

  // The sidebar count: requests this person can approve, and approved ones to start.
  async function refresh() {
    if (!admin || preview()) return;
    const scope = tenant;
    try {
      const data = await api('approvals/summary');
      if (!data || tenant !== scope) return;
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
  return {page, refresh, consoleForm};
})();
operationsPages.approvals = approvalsView.page;
window.refreshApprovals = approvalsView.refresh;
