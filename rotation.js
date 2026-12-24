'use strict';

// Configuration › Switch passwords (credential_rotation.py): change the login Stratum
// uses, or a site's SNMP user, on many switches. The first switch goes alone, and every
// switch has to accept the new one before its old one goes. See docs/credential-rotation.md.
const rotationView = (() => {
  const {esc, field, panel, action} = opUI;
  const ITEMS = {queued:['muted','Waiting'], sending:['pending','Changing'], unsure:['partial','Checking'], done:['online','Changed'],
    skipped:['stale','Not changed'], failed:['error','Not changed'], locked:['error','Locked out'], cancelled:['muted','Not started']};
  const ENDS = {waiting:['partial','Waiting for approval'], running:['pending','Running'], done:['online','Finished'], cancelled:['muted','Stopped']};
  const OPEN = ['queued','sending','unsure'];
  const plural = (n, one, many = one+'s') => `${formatCount(n)} ${n === 1 ? one : many}`;
  const switches = n => plural(n, 'switch', 'switches');
  const mark = ([tone, text]) => `<span class="badge ${tone}">${text}</span>`;
  const chosen = new Set();
  let timer = 0, words = '', home = '';
  const again = () => showOperation();

  // ------------------------------------------------------------ one rotation

  const what = r => r.kind === 'snmp' ? 'SNMP user' : 'Login password';
  const count = (r, ...states) => r.items.filter(i => states.includes(i.state)).length;
  function status(r) {
    if (r.halted) return mark(['error', 'Needs you']);
    if (r.state === 'running' && r.can_finish) return mark(['partial', 'Not finished']);
    if (r.state === 'done' && count(r, 'done') < r.items.length) return mark(['partial', `${count(r, 'done')} of ${r.items.length} changed`]);
    return mark(ENDS[r.state]);
  }
  function item(r, i) {
    const soon = i.retry && i.retry > now() ? ` Next try at ${esc(new Date(i.retry*1000).toLocaleTimeString())}.` : '';
    return `<li><b>${esc(i.name)}</b><span>${esc(i.message)}${soon}</span><em>${mark(ITEMS[i.state])}${i.warn ? mark(['partial', 'Check']) : ''}
      ${i.can_show ? `<button type="button" data-show="${esc(i.id)}" data-of="${esc(r.id)}">Show password</button>` : ''}</em></li>`;
  }
  function note(r) {
    if (r.state === 'waiting') return 'Nothing has been sent yet. Another administrator has to approve it.';
    if (r.state !== 'running') return '';
    if (r.halted && count(r, 'unsure')) return 'Stratum is finding out which password works on one switch. No other switch is started until then.';
    if (r.halted && r.can_continue) return `Paused because of the problem below. ${switches(count(r, 'queued'))} not started. Look at it first, then go on or stop here.`;
    if (r.can_finish) return 'Some switches still have the old SNMP secrets. Stratum accepts both until you try them again or finish without them.';
    if (r.halted) return 'Look at the problem below, then close this rotation.';
    if (!count(r, 'done', 'skipped', 'failed', 'locked')) return 'The first switch goes alone. The others follow when it works.';
    return '';
  }
  function buttons(r) {
    const act = (step, label, primary) => `<button type="button" class="${primary ? 'primary' : ''}" data-step="${step}" data-of="${esc(r.id)}">${label}</button>`;
    return [
      r.state === 'waiting' ? '<button type="button" data-go="approvals">Open approvals</button>' : '',
      r.can_continue ? act('continue', 'Go on with the others', true) : '',
      r.halted && !r.can_continue && !r.can_finish && !count(r, ...OPEN) ? act('continue', 'Close', true) : '',
      r.can_finish ? act('retry', 'Try again', true) + act('finish', 'Finish without them') : '',
      r.can_cancel ? act('cancel', 'Stop here') : '',
    ].join('');
  }
  const about = r => `${r.site ? esc(r.site)+' · ' : ''}started by ${esc(r.actor)} on ${esc(date(r.created))}`;
  // Problems first, then what runs, then what is finished.
  const weight = i => ['locked','failed','unsure','sending','skipped'].indexOf(i.state)+1 || (i.warn ? 6 : 7);
  const list = r => `<ul class="rotation-items">${[...r.items].sort((a, b) => weight(a)-weight(b)).map(i => item(r, i)).join('')}</ul>`;
  function card(r) {
    const text = note(r), ended = r.items.length-count(r, ...OPEN);
    return `<section class="panel rotation-run"><div class="panel-title"><h2>${r.kind === 'snmp' ? 'Changing the SNMP user' : 'Changing the login password'} · ${switches(r.items.length)}</h2>${status(r)}</div>
      <p class="wclient-meta">${about(r)}${r.state === 'running' ? ` · ${ended} of ${r.items.length} handled` : ''}${r.reason ? ` · “${esc(r.reason)}”` : ''}</p>
      ${r.state === 'running' ? `<progress max="${r.items.length}" value="${ended}" aria-label="Switches handled"></progress>` : ''}
      ${text ? `<p class="rotation-note" role="status">${esc(text)}</p>` : ''}${list(r)}
      <footer>${buttons(r)}</footer></section>`;
  }
  const past = r => `<details class="rotation-past" data-past="${esc(r.id)}"><summary><b>${what(r)} · ${switches(r.items.length)}</b>${status(r)}<small>${about(r)}</small></summary>
    ${r.reason ? `<p>“${esc(r.reason)}”</p>` : ''}${list(r)}</details>`;

  // ------------------------------------------------------------ starting one

  const how = snmp => `<ol class="rotation-how"><li>The first switch goes alone.</li><li>${snmp ? 'Stratum asks each switch for an answer with the new secrets.' : 'Stratum signs in to each switch with the new password.'}</li>
    <li>If that fails, the old ${snmp ? 'secrets are' : 'password is'} put back and the rotation pauses.</li><li>The configuration is saved to startup, including other unsaved changes on the switch.</li></ol>`;
  const send = async (path, body) => {
    const data = await api(path, body);
    $('guide').close();
    chosen.clear();
    window.refreshApprovals?.();
    await again();
    return data;
  };
  function logins(data, rows) {
    const accounts = [...new Set(rows.map(s => s.account))];
    const form = panel('Change login password', `<p>Changes the password of <b>${esc(accounts.slice(0, 4).join(', '))}</b>${accounts.length > 4 ? ' and others' : ''} on ${switches(rows.length)}: ${esc(rows.slice(0, 8).map(s => s.name).join(', '))}${rows.length > 8 ? ` and ${rows.length-8} more` : ''}. Other accounts and the enable password stay as they are.</p>
      <fieldset class="asset-pick"><legend>New password</legend>
        <label class="inline"><input type="radio" name="mode" value="random" checked> <span>A different random password for each switch</span></label>
        <label class="inline"><input type="radio" name="mode" value="typed"> <span>One password that I type</span></label>
        <div data-typed hidden><label>New password<input type="password" name="password" maxlength="64" autocomplete="new-password"></label>
          <label>Type it again<input type="password" name="repeat" maxlength="64" autocomplete="new-password"></label><p>${esc(data.rule)}</p></div></fieldset>
      <p>Random passwords can be looked up here afterwards. Each look is written to the audit log.</p>
      ${field('reason', 'Reason · optional', null, '', true)}${how(false)}
      <footer>${action(data.approval ? 'Send for approval' : 'Change password', true)}</footer>`, async v => {
      const typed = v.mode === 'typed';
      if (typed && !v.password) throw Error('Type the new password.');
      if (typed && v.password !== v.repeat) throw Error('The two passwords are not the same.');
      await send('credentials/logins', {devices:rows.map(s => s.id), reason:v.reason, ...(typed ? {password:v.password} : {})});
    });
    for (const radio of form.querySelectorAll('[name=mode]')) radio.onchange = () => {
      form.querySelector('[data-typed]').hidden = form.mode.value !== 'typed';
    };
  }
  function snmp(data, user) {
    const all = data.switches.filter(s => s.site === user.site), fits = all.filter(s => !s.snmp_blocked), not = all.filter(s => s.snmp_blocked);
    panel(`Change SNMP user at ${user.site}`, `<p>Stratum makes new secrets for <b>${esc(user.username)}</b>. Until every switch has them, it accepts the old and the new ones.</p>
      <fieldset class="asset-pick"><legend>Switches</legend>${fits.length ? `<div data-list>${fits.map(s => `<label class="inline"><input type="checkbox" name="device" value="${esc(s.id)}" checked> <span>${esc(s.name)}</span></label>`).join('')}</div>` : '<p>No switch at this site can be changed from here.</p>'}</fieldset>
      ${not.length ? `<details><summary>${switches(not.length)} left out</summary><ul class="rotation-left">${not.map(s => `<li><b>${esc(s.name)}</b> ${esc(s.snmp_blocked)}</li>`).join('')}</ul></details>` : ''}
      ${user.by_hand.length ? `<p class="approval-warning">These are read with the same user and have to be changed by hand, on the device and with Edit in Stratum: ${esc(user.by_hand.join(', '))}.</p>` : ''}
      ${field('reason', 'Reason · optional', null, '', true)}${how(true)}
      <footer>${fits.length ? action(data.approval ? 'Send for approval' : 'Change SNMP user', true) : ''}</footer>`, async (v, form) => {
      const devices = [...form.querySelectorAll('[name=device]:checked')].map(box => box.value);
      if (!devices.length) throw Error('Choose at least one switch.');
      await send('credentials/snmp', {site:user.site, devices, reason:v.reason});
    });
  }
  async function show(button) {
    const found = await api(`credentials/${encodeURIComponent(button.dataset.of)}/show`, {item:button.dataset.show});
    if (!found) return;
    const form = panel(`Password of ${found.name}`, `<p>Account <b class="mono">${esc(found.account)}</b>. This look is in the audit log.</p>${found.passwords.map(p =>
      `<label>${esc(p.label)}<input class="mono" readonly value="${esc(p.password)}"></label>`).join('')}<footer><button type="button" data-done>Close</button></footer>`);
    form.querySelectorAll('input').forEach(box => box.onfocus = () => box.select());
    const forget = () => form.replaceChildren();
    $('guide').addEventListener('close', forget, {once:true});
    form.querySelector('[data-done]').onclick = () => $('guide').close();
  }

  // ------------------------------------------------------------ the page

  function picker(box, data, rows) {
    const usable = rows.filter(s => !s.blocked);
    for (const id of [...chosen]) if (!usable.some(s => s.id === id)) chosen.delete(id);
    const shown = () => rows.filter(s => !words || [s.name, s.site, s.account, platforms[s.platform]].join(' ').toLowerCase().includes(words));
    box.innerHTML = `<div class="panel-title"><h2>Login password</h2><button type="button" class="primary" data-change></button></div>
      <p class="wclient-meta">The account Stratum signs in with. Choose the switches to change.</p>
      ${rows.length ? `<div class="rotation-find"><input type="search" aria-label="Find a switch" placeholder="Find by name, site, account or platform" value="${esc(words)}"><button type="button" data-all>Choose all shown</button><button type="button" data-none>Clear</button></div><div data-rows></div>`
        : empty('switch', 'No switches here', 'Add a switch first, or choose another site.')}`;
    const button = box.querySelector('[data-change]');
    const tally = () => { button.disabled = !chosen.size || !data.enabled; button.textContent = chosen.size ? `Change password on ${switches(chosen.size)}` : 'Change password' };
    tally();
    button.onclick = () => logins(data, rows.filter(s => chosen.has(s.id)));
    if (!rows.length) return;
    const draw = () => {
      const now_ = shown();
      box.querySelector('[data-rows]').innerHTML = now_.length ? table(['Switch','Site','Account','Last changed'], now_.map(s => [
        `<label class="rotation-pick"><input type="checkbox" value="${esc(s.id)}" ${chosen.has(s.id) ? 'checked' : ''} ${s.blocked ? 'disabled' : ''}><span>${esc(s.name)}<small>${esc(platforms[s.platform] || s.platform)}</small></span></label>${s.blocked ? `<small class="rotation-why">${esc(s.blocked)}</small>` : ''}`,
        esc(s.site), s.account ? `<span class="mono">${esc(s.account)}</span>` : '—', s.changed ? esc(date(s.changed)) : '<span class="muted">Never from here</span>'])) : '<p class="wclient-meta">No switch matches.</p>';
      box.querySelectorAll('[data-rows] input').forEach(tick => tick.onchange = () => { tick.checked ? chosen.add(tick.value) : chosen.delete(tick.value); tally() });
    };
    draw();
    box.querySelector('[type=search]').oninput = e => { words = e.target.value.trim().toLowerCase(); draw() };
    box.querySelector('[data-all]').onclick = () => { shown().filter(s => !s.blocked).forEach(s => chosen.add(s.id)); draw(); tally() };
    box.querySelector('[data-none]').onclick = () => { chosen.clear(); draw(); tally() };
  }
  function users(box, data, rows) {
    box.innerHTML = `<div class="panel-title"><h2>SNMP user</h2></div><p class="wclient-meta">Each site has one SNMPv3 user, for traps and SNMP reads. Stratum makes the new secrets itself.</p>
      ${rows.length ? table(['Site','User','Last changed',''], rows.map((u, i) => [esc(u.site), `<span class="mono">${esc(u.username)}</span>`, u.updated ? esc(date(u.updated)) : '—',
        `<button type="button" data-snmp="${i}" ${data.enabled ? '' : 'disabled'}>Change…</button>`])) : empty('activity', 'No SNMP user yet', 'Switch setup makes one for a site when you turn on SNMP there.')}`;
    box.querySelectorAll('[data-snmp]').forEach(b => b.onclick = () => snmp(data, rows[Number(b.dataset.snmp)]));
  }
  function state(box, data) {
    box.hidden = data.enabled;
    box.innerHTML = data.enabled ? '' : `<div class="panel-title"><h2>Password changes are off</h2></div><p class="wclient-meta">Stratum does not change passwords on switches until this is turned on. Try it on one spare switch first.</p>
      <footer>${data.can_enable ? '<button type="button" class="primary" data-on>Turn on</button>' : '<span>A platform administrator can turn it on in Settings › Device writes.</span>'}</footer>`;
    const on = box.querySelector('[data-on]');
    if (on) on.onclick = () => panel('Turn on password changes', `<p>Administrators of every organization on this server can then change switch passwords from here. You can turn it off again in Settings › Device writes.</p><footer>${action('Turn on', true)}</footer>`,
      async () => { await api('settings/device-writes', {enabled:true, name:'logins'}); $('guide').close(); await again() });
  }
  function runs(box, rows) {
    box.innerHTML = rows.map(card).join('');
    wire(box);
  }
  function ended(box, rows) {
    const open = new Set([...box.querySelectorAll('details[open]')].map(d => d.dataset.past));
    box.hidden = !rows.length;
    box.innerHTML = `<div class="panel-title"><h2>Earlier</h2></div>${rows.map(past).join('')}`;
    box.querySelectorAll('details').forEach(d => d.open = open.has(d.dataset.past));
    wire(box);
  }
  function wire(box) {
    const run = (query, job) => box.querySelectorAll(query).forEach(b => b.onclick = async () => {
      b.disabled = true;
      box.querySelector('.rotation-error')?.remove();
      try { await job(b) }
      catch (err) {
        const line = document.createElement('p');
        line.className = 'rotation-error';
        line.setAttribute('role', 'alert');
        line.textContent = err.message;
        (b.closest('.rotation-run,.rotation-past') || box).append(line);
      }
      finally { b.disabled = false }
    });
    run('[data-go]', b => navigate(b.dataset.go));
    run('[data-show]', show);
    run('[data-step]', async b => { await api(`credentials/${encodeURIComponent(b.dataset.of)}/step`, {what:b.dataset.step}); await again() });
  }

  async function page(root, current) {
    clearTimeout(timer);
    if (preview()) { root.innerHTML = '<p>Switch passwords need the Stratum server.</p>'; return }
    const data = await api('credentials');
    if (!data || !current()) return;
    const site = $('site').value, here = s => !site || !s || s === site;
    const mine = r => here(r.site) && (r.site || !site || r.items.some(i => i.site === site));
    const rotations = data.rotations.filter(mine), active = rotations.filter(r => ['waiting','running'].includes(r.state));
    if (home !== tenant+'\n'+site) { home = tenant+'\n'+site; chosen.clear(); words = '' }
    if (!root.querySelector('.rotation')) root.innerHTML = '<div class="rotation"><section class="panel" data-part="state"></section><div data-part="runs"></div><section class="panel" data-part="logins"></section><section class="panel" data-part="snmp"></section><section class="panel" data-part="ended"></section></div>';
    // Each part is drawn only when it changed, so a running rotation does not disturb typing.
    const part = (name, value, draw) => {
      const box = root.querySelector(`[data-part=${name}]`), key = JSON.stringify(value);
      if (box.key !== key) { box.key = key; draw(box) }
    };
    const rows = data.switches.filter(s => here(s.site)), sites = data.snmp.filter(u => here(u.site));
    part('state', [data.enabled, data.can_enable], box => state(box, data));
    part('runs', active, box => runs(box, active));
    part('logins', [rows, data.enabled, data.approval], box => picker(box, data, rows));
    part('snmp', [sites, rows, data.enabled, data.approval], box => users(box, data, sites));
    const old = rotations.filter(r => !active.includes(r));
    part('ended', old, box => ended(box, old));
    if (active.length) {
      const wait = active.some(r => r.items.some(i => i.state === 'sending')) ? 2000 : 8000;
      timer = setTimeout(function next() {
        if (readRoute().page !== 'switch-passwords') return;
        $('guide').open ? timer = setTimeout(next, 2000) : showOperation();
      }, wait);
    }
  }
  return {page};
})();
operationsPages['switch-passwords'] = rotationView.page;
