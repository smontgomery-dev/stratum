'use strict';

// Offboard a switch (remove it with its credentials, optionally keeping an encrypted
// archive) or replace its hardware (RMA swap). The undo lines are shown for
// the administrator to paste. After a swap, replacement.js puts the ports back.
const offboardView = (() => {
  const esc = escapeText;
  const dialog = () => $('offboard-dialog');
  const body = () => $('offboard-body');
  const fail = text => { const box = $('offboard-error'); box.hidden = !text; box.textContent = text || '' };
  const code = lines => lines.length ? `<div class="offboard-code"><pre><code>${esc(lines.join('\n'))}</code></pre>
    <button type="button" data-copy>Copy</button></div>` : '<p>No configuration to paste for this platform.</p>';
  const notes = list => list.length ? `<ul class="offboard-notes">${list.map(n=>`<li>${esc(n)}</li>`).join('')}</ul>` : '';
  const count = (n, one, many) => `${Number(n||0).toLocaleString()} ${n===1 ? one : many}`;

  function open(title, html) {
    $('offboard-title').textContent = title;
    body().innerHTML = html;
    fail();
    body().onclick = async e => {
      const copy = e.target.closest('[data-copy]');
      if (!copy) return;
      const text = copy.parentElement.querySelector('code').textContent;
      try { await navigator.clipboard.writeText(text); copy.textContent = 'Copied' }
      catch { fail('Select the lines and copy them with your keyboard.') }
    };
    if (!dialog().open) dialog().showModal();
    dialog().scrollTop = 0;
  }

  function steps(active) {
    return `<ol class="offboard-steps">${['Switch configuration','History and SNMP','Confirm'].map((s,i)=>
      `<li class="${i===active?'active':i<active?'done':''}">${esc(s)}</li>`).join('')}</ol>`;
  }

  // ---------------------------------------------------------------- offboard

  async function offboard(d) {
    const state = {vrf:'', api:false, history:'archive', snmp:'keep'};
    let plan;
    open('Offboard '+d.name, '<p>Loading…</p>');
    async function load() {
      const q = new URLSearchParams({vrf:state.vrf, api:state.api ? 'off' : ''});
      plan = await api('devices/'+d.id+'/offboard?'+q);
    }
    try { await load() } catch (err) { return fail(err.message) }

    function first() {
      open('Offboard '+d.name, steps(0) + `
        <p>${esc(d.name)} · ${esc(d.address)} · ${esc(platforms[d.platform]||d.platform)} · ${esc(d.site)}${plan.device.serial ? ' · Serial '+esc(plan.device.serial) : ''}</p>
        <p>If the switch stays in service elsewhere, paste these lines on it to remove what Switch setup added: the SNMPv3 user and the syslog and trap hosts that point at this site's Stratum Sensor${plan.collectors.length ? ' ('+esc(plan.collectors.join(', '))+')' : ''}. Skip this step if the switch is already unplugged or will be wiped.</p>
        <form id="offboard-config" class="offboard-form">
          <label>Management VRF <input name="vrf" maxlength="32" value="${esc(state.vrf)}" placeholder="Same as in Switch setup, or blank"></label>
          <label class="inline"><input type="checkbox" name="api" ${state.api?'checked':''}> Also turn off the management API Stratum used</label>
        </form>
        ${code(plan.config)}${notes(plan.notes)}
        <div class="actions"><button type="button" data-close-offboard>Cancel</button><button type="button" class="primary" id="offboard-next">Next</button></div>`);
      const form = $('offboard-config');
      form.onchange = async () => {
        state.vrf = form.vrf.value.trim(); state.api = form.api.checked;
        try { await load(); first() } catch (err) { fail(err.message) }
      };
      form.onsubmit = e => e.preventDefault();
      $('offboard-next').onclick = second;
    }

    function second() {
      const c = plan.counts, others = plan.snmp.other_switches;
      open('Offboard '+d.name, steps(1) + `
        <p>Stratum holds ${count(c.backups,'config backup','config backups')}, ${count(c.issues,'issue','issues')} (${c.issues_open} open) and ${count(c.messages,'syslog message','syslog messages')} for this switch${c.members ? ' and '+count(c.members,'device read through it','devices read through it') : ''}.</p>
        <form id="offboard-choices" class="offboard-form">
          <fieldset><legend>History</legend>
            <label class="inline"><input type="radio" name="history" value="archive" ${state.history==='archive'?'checked':''}>
              Keep an encrypted archive: backups (up to 50), issues and recent syslog. Find it under Operations › Offboarded switches and delete it any time.</label>
            <label class="inline"><input type="radio" name="history" value="delete" ${state.history==='delete'?'checked':''}>
              Delete everything now. Only the audit log keeps a line that it was offboarded.</label>
          </fieldset>
          ${plan.snmp.site_user ? `<fieldset><legend>Site SNMPv3 user</legend>
            <label class="inline"><input type="radio" name="snmp" value="keep" ${state.snmp==='keep'?'checked':''}>
              Keep it. The Stratum Sensor drops traps and syslog from this address once the switch is gone, and lists the address under unknown senders if it keeps sending.</label>
            <label class="inline"><input type="radio" name="snmp" value="rotate" ${state.snmp==='rotate'?'checked':''}>
              Rotate it so this switch's copy stops authenticating.${others ? ' '+count(others,'other switch','other switches')+' at this site must get the new secrets from Switch setup again.' : ''}</label>
          </fieldset>` : ''}
        </form>
        <p>Either way Stratum deletes the switch's stored credentials, stops polling it, closes its issues, clears its alert state and stops matching its syslog. The diagram drops it at the next refresh; neighbors keep showing it as an unmanaged device until their next poll.</p>
        <div class="actions"><button type="button" id="offboard-back">Back</button><button type="button" class="primary" id="offboard-next">Next</button></div>`);
      const form = $('offboard-choices');
      form.onchange = () => { state.history = form.history.value; if (form.snmp) state.snmp = form.snmp.value };
      $('offboard-back').onclick = first;
      $('offboard-next').onclick = third;
    }

    function third() {
      open('Offboard '+d.name, steps(2) + `
        <ul class="offboard-notes">
          <li>${state.history==='archive' ? 'History is archived, encrypted, then removed from live views.' : 'History is deleted permanently.'}</li>
          <li>Stored credentials for ${esc(d.address)} are deleted.</li>
          ${plan.snmp.site_user ? `<li>Site SNMPv3 user: ${state.snmp==='rotate' ? 'rotated' : 'kept'}.</li>` : ''}
        </ul>
        <form id="offboard-confirm" class="offboard-form">
          <label>Type <b>${esc(d.name)}</b> to confirm <input name="confirm" required autocomplete="off" maxlength="64"></label>
          <div class="actions"><button type="button" id="offboard-back">Back</button><button class="danger primary" id="offboard-go">Offboard switch</button></div>
        </form>`);
      $('offboard-back').onclick = second;
      $('offboard-confirm').onsubmit = async e => {
        e.preventDefault();
        $('offboard-go').disabled = true;
        try {
          const result = await api('devices/'+d.id+'/offboard',{history:state.history,snmp:state.snmp,confirm:e.target.confirm.value});
          $('detail').close();
          open(d.name+' offboarded', `<p>${esc(d.name)} is no longer in Stratum.${result.archive ? ' Its history is under Operations › Offboarded switches.' : ''}${result.snmp_rotated ? ' The site SNMPv3 user was rotated; run Switch setup again on the other switches at '+esc(d.site)+'.' : ''}</p>
            ${plan.config.length ? '<p>If the switch is still running, paste the removal lines from the first step.</p>'+code(plan.config) : ''}
            <div class="actions"><button type="button" class="primary" data-close-offboard>Done</button></div>`);
          sync();
        } catch (err) { fail(err.message); $('offboard-go').disabled = false }
      };
    }
    first();
  }

  // ---------------------------------------------------------------- replace

  async function replace(d) {
    const sameSite = devices.filter(x => x.id!==d.id && x.site===d.site && !x.parent);
    const choices = Object.entries(platforms).filter(([k])=>!['unifi-device','meraki','meraki-ms','meraki-mx','fortiswitch','fortiap'].includes(k) && (k==='unifi')===(d.platform==='unifi'));
    open('Replace '+d.name, `
      <p>Swap ${esc(d.name)} for new hardware, for example after an RMA. The name, site, config backups and issue history stay. Next, Stratum puts the VLANs and port settings back from the last backup and checks that every link returns.</p>
      <p>Give the new switch a management address and a login first, so Stratum can reach it.</p>
      <form id="replace-form" class="offboard-form" autocomplete="off">
        <fieldset><legend>New switch</legend>
          <label class="inline"><input type="radio" name="source" value="new" checked> Enter its address and credentials</label>
          <label class="inline"><input type="radio" name="source" value="existing" ${sameSite.length?'':'disabled'}> Use a switch already added at ${esc(d.site)}</label>
        </fieldset>
        <div id="replace-new">
          <label>Management address <input name="address" inputmode="decimal" placeholder="${esc(d.address)}" required></label>
          <label>Platform <select name="platform">${choices.map(([k,v])=>`<option value="${esc(k)}" ${k===d.platform?'selected':''}>${esc(v)}</option>`).join('')}</select></label>
          <label>Username <input name="username" maxlength="100" required></label>
          <label>Password <input name="password" type="password" maxlength="512" required autocomplete="new-password"></label>
          <button type="button" id="replace-test">Test connection</button><span id="replace-test-state" role="status"></span>
        </div>
        <div id="replace-existing" hidden>
          <label>Switch <select name="device">${sameSite.map(x=>`<option value="${esc(x.id)}">${esc(x.name)} · ${esc(x.address)}</option>`).join('')}</select></label>
          <small>Its entry is merged into ${esc(d.name)}: Stratum keeps its address, platform and credentials and drops its short history.</small>
        </div>
        <fieldset><legend>Port names</legend>
          <small>Only if the new model names ports differently. Ports with the same number are matched without this.</small>
          <div class="offboard-pair"><input name="old" maxlength="40" placeholder="Old prefix, e.g. GigabitEthernet1/0/"><input name="new" maxlength="40" placeholder="New prefix, e.g. GigabitEthernet2/0/"></div>
        </fieldset>
        <label>Type <b>${esc(d.name)}</b> to confirm <input name="confirm" required maxlength="64"></label>
        <div class="actions"><button type="button" data-close-offboard>Cancel</button><button class="primary" id="replace-go">Replace hardware</button></div>
      </form>`);
    const form = $('replace-form');
    const existing = () => form.source.value==='existing';
    form.onchange = () => {
      $('replace-new').hidden = existing();
      $('replace-existing').hidden = !existing();
      for (const n of ['address','username','password']) form[n].required = !existing();
    };
    $('replace-test').onclick = async () => {
      const s = $('replace-test-state');
      s.textContent = 'Checking…';
      try {
        const r = await api('devices/test-connection',{platform:form.platform.value,address:form.address.value.trim(),site:d.site,
          username:form.username.value,password:form.password.value},AbortSignal.timeout(28000));
        s.textContent = r.status==='error' ? r.reason : [r.status==='partial' ? 'Connected · partial identity' : 'Connection verified',r.model,r.serial && 'Serial '+r.serial,r.release].filter(Boolean).join(' · ');
      } catch (err) { s.textContent = err.message }
    };
    form.onsubmit = async e => {
      e.preventDefault();
      $('replace-go').disabled = true;
      const data = {confirm:form.confirm.value, rename: form.old.value.trim() && form.new.value.trim() ? [{old:form.old.value.trim(),new:form.new.value.trim()}] : []};
      if (existing()) data.device = form.device.value;
      else Object.assign(data,{address:form.address.value.trim(),platform:form.platform.value,username:form.username.value,password:form.password.value});
      try {
        const r = await api('devices/'+d.id+'/replace',data);
        form.password.value = '';
        $('detail').close();
        // Platforms Stratum cannot write to get the descriptions to paste.
        if (r.restore.length && !['iosxe','ios','nxos','eos','aoscx','cbs'].includes(r.platform)) {
          open(d.name+' replaced', `<p>${esc(d.name)} now points at ${esc(r.address)} (${esc(platforms[r.platform]||r.platform)}).</p>
            <h3>Port descriptions</h3><p>Paste on the new switch to carry over the descriptions the old unit last reported.</p>${code(r.restore)}
            <div class="actions"><button type="button" class="primary" id="replace-next">Next: check the links</button></div>`);
          $('replace-next').onclick = () => replacementView.open(d);
        } else replacementView.open(d);
        sync();
      } catch (err) { fail(err.message); $('replace-go').disabled = false }
    };
  }

  // ---------------------------------------------------------------- archives page

  async function page(root, current) {
    const site = $('site').value;
    const list = await api('archives'+(site ? '?site='+encodeURIComponent(site) : ''));
    if (!current()) return;
    const reasons = {offboarded:'Offboarded', replaced:'Hardware replaced'};
    root.innerHTML = `<div class="ops"><p>Switches removed from Stratum with their history kept, and the identity of replaced hardware. Archives are encrypted and only administrators can read them.</p>
      ${list.length ? `<div class="table-scroll"><table><thead><tr><th>When</th><th>Switch</th><th>Site</th><th>Event</th><th>Hardware</th><th>Kept</th><th></th></tr></thead><tbody>
      ${list.map(a=>`<tr><td>${esc(date(a.stamp))}<br><small>${esc(a.actor)}</small></td><td>${esc(a.name)}<br><small>${esc(a.address)} · ${esc(platforms[a.platform]||a.platform)}</small></td>
        <td>${esc(a.site)}</td><td>${esc(reasons[a.reason])}${a.summary.replaced_by ? '<br><small>Now '+esc(a.summary.replaced_by)+'</small>' : ''}</td>
        <td>${esc([a.summary.model,a.summary.serial && 'Serial '+a.summary.serial,a.summary.release].filter(Boolean).join(' · ')||'—')}</td>
        <td>${a.reason==='offboarded' ? esc(`${a.summary.versions} backups · ${a.summary.issues} issues · ${a.summary.messages} messages`) : '—'}</td>
        <td><button data-archive="${esc(a.id)}">Open</button></td></tr>`).join('')}</tbody></table></div>`
      : '<p>Nothing archived yet. Offboard or replace a switch from its device page.</p>'}</div>`;
    root.onclick = e => { const b = e.target.closest('[data-archive]'); if (b) show(b.dataset.archive, root, current) };
  }

  async function show(id, root, current) {
    let a;
    try { a = await api('archives/'+id) } catch (err) { return fail(err.message) }
    const issueRows = (a.issues||[]).slice(0,200).map(i=>`<tr><td>${esc(date(i.opened))}</td><td>${esc(i.kind.replaceAll('_',' '))}</td><td>${esc(i.subject)}</td><td>${i.closed ? esc(date(i.closed)) : 'Open at removal'}</td></tr>`).join('');
    const msgRows = (a.messages||[]).slice(0,200).map(m=>`<tr><td>${esc(date(m.stamp))}</td><td>${esc(m.kind)}</td><td><code>${esc(m.message)}</code></td></tr>`).join('');
    open(a.name+' · archive', `
      <p>${esc(a.address)} · ${esc(platforms[a.platform]||a.platform)} · ${esc(a.site)} · ${esc(a.reason==='replaced' ? 'Hardware replaced' : 'Offboarded')} ${esc(date(a.stamp))} by ${esc(a.actor)}</p>
      <dl>${Object.entries({Model:a.latest?.model,Serial:a.latest?.serial,Release:a.latest?.release,Hostname:a.latest?.hostname,'Last poll':a.latest?.stamp && date(a.latest.stamp)})
        .map(([k,v])=>`<div><dt>${k}</dt><dd>${esc(v||'—')}</dd></div>`).join('')}</dl>
      ${a.restore?.length ? '<h3>Port descriptions for the new unit</h3>'+code(a.restore) : ''}
      ${(a.versions||[]).length ? `<h3>Config backups</h3><ul class="offboard-notes">${a.versions.map(v=>`<li>${esc(date(v.stamp))}${v.release ? ' · '+esc(v.release) : ''}
        <button type="button" data-version="${esc(v.id)}">Show</button></li>`).join('')}</ul><div id="archive-config"></div>` : ''}
      ${issueRows ? `<h3>Issues</h3><div class="table-scroll"><table><thead><tr><th>Opened</th><th>Issue</th><th>Where</th><th>Closed</th></tr></thead><tbody>${issueRows}</tbody></table></div>` : ''}
      ${msgRows ? `<h3>Syslog (newest ${Math.min(200,a.messages.length)} of ${a.messages.length})</h3><div class="table-scroll"><table><thead><tr><th>Received</th><th>Event</th><th>Message</th></tr></thead><tbody>${msgRows}</tbody></table></div>` : ''}
      <div class="actions"><button type="button" class="danger" id="archive-delete">Delete archive</button><button type="button" class="primary" data-close-offboard>Close</button></div>`);
    body().addEventListener('click', async e => {
      const v = e.target.closest('[data-version]');
      if (!v) return;
      try { $('archive-config').innerHTML = code((await api('archives/'+id+'/versions/'+v.dataset.version)).config.split('\n')) }
      catch (err) { fail(err.message) }
    });
    $('archive-delete').onclick = async () => {
      if (!confirm('Delete this archive permanently? Its config backups, issues and syslog cannot be recovered.')) return;
      try { await api('archives/'+id+'/delete',{}); dialog().close(); if (current()) page(root, current) }
      catch (err) { fail(err.message) }
    };
  }

  // ---------------------------------------------------------------- quick delete

  // Remove a device and its history in one step. The Delete button unlocks after a
  // 10-second countdown so a stray click cannot remove a device.
  function remove(d) {
    const kind = isController(d) ? 'controller' : 'switch';
    open('Delete '+d.name, `<p>${esc(d.name)} · ${esc(d.address)} · ${esc(platforms[d.platform]||d.platform)} · ${esc(d.site)}</p>
      <ul class="offboard-notes"><li>The ${kind}, its poll history and its stored credentials are deleted permanently.</li>
        <li>Nothing is changed on the device. Use Offboard instead to keep an archive or to get removal lines to paste on it.</li></ul>
      <div class="actions"><button type="button" data-close-offboard>Cancel</button><button type="button" class="danger primary" id="delete-go" disabled></button></div>`);
    const go = $('delete-go');
    let left = 10;
    const tick = () => {
      if (!go.isConnected || !dialog().open) return clearInterval(timer);
      go.textContent = left > 0 ? 'Delete in '+left+'s' : 'Delete '+kind;
      go.disabled = left > 0;
      if (left-- <= 0) clearInterval(timer);
    };
    const timer = setInterval(tick, 1000);
    tick();
    go.onclick = async () => {
      go.disabled = true;
      try {
        await api('devices/'+d.id+'/offboard',{history:'delete',snmp:'keep',confirm:d.name});
        $('detail').close();
        open(d.name+' deleted', `<p>${esc(d.name)} is no longer in Stratum.</p>
          <div class="actions"><button type="button" class="primary" data-close-offboard>Done</button></div>`);
        sync();
      } catch (err) { fail(err.message); go.disabled = false }
    };
  }

  document.addEventListener('click', e => { if (e.target.closest('[data-close-offboard]')) dialog().close() });
  // ---------------------------------------------------------------- marked offline

  // Ignored until someone turns it on again (offline.py). Nothing is removed.
  function offline(d) {
    const away = !inUse(d), members = devices.filter(x=>x.parent===d.id).length;
    const with_ = members ? ` ${count(members,'device','devices')} read through it ${members===1?'goes':'go'} with it.` : '';
    open((away ? 'Back in use: ' : 'Mark offline: ')+d.name, away ? `
      <p>Stratum polls ${esc(d.name)} again and raises issues and alerts for it as before.</p>
      <form id="offline-form" class="offboard-form"><div class="actions"><button type="button" data-close-offboard>Cancel</button><button class="primary" id="offline-go">Back in use</button></div></form>` : `
      <p>Stratum ignores ${esc(d.name)} until you put it back in use: no polls, no issues, no alerts, and it is left out of health counts.${with_}</p>
      <ul class="offboard-notes"><li>It stays in the device list with its history, backups and sign-in. Its open issues are closed.</li>
        <li>Nothing is changed on the device. For planned work with an end time, use a maintenance window under Alerts instead.</li></ul>
      <form id="offline-form" class="offboard-form"><label>Reason (optional) <input name="note" maxlength="200" autocomplete="off" placeholder="For example: in storage until spring"></label>
        <div class="actions"><button type="button" data-close-offboard>Cancel</button><button class="primary" id="offline-go">Mark offline</button></div></form>`);
    $('offline-form').onsubmit = async e => {
      e.preventDefault();
      $('offline-go').disabled = true;
      try {
        await api('devices/'+d.id+'/offline',{offline:!away,note:e.target.note?.value.trim() || ''});
        dialog().close();
        await sync();
        if ($('detail').open) inspect(d.id);
      } catch (err) { fail(err.message); if ($('offline-go')) $('offline-go').disabled = false }
    };
  }
  // The line on the device's own page. parent: what it is read through, if anything.
  function marked(d, parent) {
    const why = d.offline_note ? ` Reason: ${esc(d.offline_note.replace(/\.$/,''))}.` : '';
    const through = parent && !inUse(parent) ? ` It comes back together with ${esc(parent.name)}.` : '';
    return `<p class="report-note">Marked offline by ${esc(d.offline_by||'an administrator')} on ${esc(date(d.offline_at))}. Stratum does not poll it and raises no issues or alerts for it.${why}${through}${d.latest.stamp ? ' Readings below are the last ones before that.' : ''}</p>`;
  }

  return {offboard, replace, remove, offline, marked, page, open};
})();
operationsPages.offboarded = offboardView.page;
