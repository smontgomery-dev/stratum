'use strict';

// Configuration › Device logins: the accounts Stratum has for itself on devices, and how
// often they get a new password (service_accounts.py). Part of the page in rotation.js.
//  - GET, POST service-accounts; POST service-accounts/interval
const serviceAccounts = (() => {
  const {esc, panel, action} = opUI;
  const names = rows => esc(rows.slice(0, 8).map(d => d.name).join(', ')) + (rows.length > 8 ? ` and ${rows.length-8} more` : '');
  const count = n => `${formatCount(n)} ${n === 1 ? 'device' : 'devices'}`;
  const post = async (rows, what) => {
    await api('service-accounts', {devices:rows.map(d => d.id), what});
    $('guide').close();
    window.refreshApprovals?.();
  };

  function row(d, off) {
    const badge = d.busy ? ['pending','Working'] : d.managed ? d.problem ? ['partial','Check'] : ['online','By Stratum'] : d.wanted ? d.problem ? ['error','Not made'] : ['pending','Waiting'] : ['stale','Typed login'];
    const when = d.managed ? d.next ? `Next ${esc(date(d.next))}` : 'Not rotated' : '';
    return [
      `${esc(d.name)}<small>${esc(d.platform)}${d.account ? ` · <span class="mono">${esc(d.account)}</span>` : ''}</small>${d.problem ? `<small class="own-bad">${esc(d.problem)}</small>` : ''}`,
      `<span class="badge ${badge[0]}">${badge[1]}</span>`,
      d.changed ? `${esc(date(d.changed))}<small>${when}</small>` : '—',
      d.busy || off ? '' : d.managed ? `<button type="button" data-own="rotate" data-id="${esc(d.id)}">Change now</button>` : `<button type="button" data-own="create" data-id="${esc(d.id)}">${d.problem ? 'Try again' : 'Create'}</button>`];
  }

  function draw(box, data, rows, again) {
    const able = rows.filter(d => !d.why), rest = rows.filter(d => d.why), todo = able.filter(d => !d.managed && !d.busy && (!d.wanted || d.problem));
    const choices = data.choices.map(n => `<option value="${n}" ${n === data.every ? 'selected' : ''}>every ${n} days</option>`).join('');
    box.innerHTML = `<div class="panel-title"><h2>Stratum’s own accounts</h2>
        <label class="own-every">New passwords <select ${data.can_choose ? '' : 'disabled'} aria-label="How often Stratum changes its passwords">${choices}<option value="0" ${data.every ? '' : 'selected'}>never</option></select></label></div>
      <p class="own-say">Stratum signs in with an account it made itself and changes the password on its own. Your accounts stay as they are. Passwords are kept encrypted on this server only.</p>
      ${data.enabled ? '' : '<p class="rotation-note">Turned off in Settings › Device writes. Nothing is changed.</p>'}
      ${todo.length && data.enabled ? `<footer><button type="button" class="primary" data-all>${todo.length === able.length ? 'Create on all' : 'Create on the other'} ${count(todo.length)}</button></footer>` : ''}
      ${able.length ? `<div class="own-rows">${table(['Device','Account','Last changed',''], able.map(d => row(d, !data.enabled)))}</div>` : '<p class="own-say">No device here takes an account from Stratum.</p>'}
      ${rest.length ? `<details class="own-rest"><summary>${count(rest.length)} without one</summary><ul>${rest.map(d => `<li><b>${esc(d.name)}</b>${esc(d.why)}</li>`).join('')}</ul></details>` : ''}`;
    const pick = box.querySelector('select');
    pick.onchange = async () => {
      pick.disabled = true;
      try { await api('service-accounts/interval', {every:Number(pick.value)}) }
      catch (err) { toast(box, err.message) }
      pick.blur();
      await again();
    };
    const create = list => panel('Create Stratum’s own account', `<p>On ${count(list.length)}: ${names(list)}.</p>
      <p>Stratum signs in with the login it has, adds an administrator account for itself and tries it. Then it uses that one, saves the configuration, and no longer keeps the login you typed. That account stays on the device.</p>
      <footer>${action(data.approval ? 'Send for approval' : 'Create', true)}</footer>`, async () => { await post(list, 'create'); await again() });
    const all = box.querySelector('[data-all]');
    if (all) all.onclick = () => create(todo);
    box.querySelectorAll('[data-own]').forEach(b => b.onclick = async () => {
      const d = able.find(x => x.id === b.dataset.id);
      if (b.dataset.own === 'create') return create([d]);
      b.disabled = true;
      try { await post([d], 'rotate') } catch (err) { toast(box, err.message) }
      await again();
    });
  }
  function toast(box, text) {
    const line = document.createElement('p');
    line.className = 'rotation-error';
    line.setAttribute('role', 'alert');
    line.textContent = text;
    box.append(line);
  }
  return {draw};
})();
