'use strict';

// What a change would disconnect (impact.py), shown inside the dialog that is about to make
// it: restarts and updates, port changes, wizards and approvals. Nothing is sent to a device.
//
//   impact.slot([{device, port}], 'restart')  HTML for a box that fills itself in
//
// Dialogs that redraw every few seconds can call slot() each time: the answer is kept for a
// minute, and an open list stays open.
const impact = (() => {
  const esc = escapeText;
  const FRESH = 60000, MOST = 2000;
  const GROUPS = [['devices','Devices'],['access_points','Access points'],['phones','Phones'],['machines','Virtual machines'],['clients','Clients']];
  const known = new Map(); // question -> {id, at, result, error, busy, open}
  let last = 0;

  function row(i) {
    // A device says its name and kind, a client its address and port.
    const sub = [i.role, i.ip !== i.name && i.ip, i.where].filter(Boolean).join(' · ');
    return `<li><b>${esc(i.name)}</b>${sub ? `<small>${esc(sub)}</small>` : ''}</li>`;
  }
  function inside(x) {
    if (x.error) return `<div class="impact-head">${icon('warning')}<div><b>What loses its connection</b><p>Stratum could not work this out. ${esc(x.error)}</p></div></div>`;
    const r = x.result;
    if (!r) return '<div class="impact-head"><i class="pc-spinner" aria-hidden="true"></i><div><b>What loses its connection</b><p>Checking…</p></div></div>';
    const groups = GROUPS.filter(([k]) => r[k].total);
    return `<div class="impact-head">${icon(r.level === 'none' ? 'check' : 'warning')}<div><b>What loses its connection</b><p>${esc(r.summary)}</p></div></div>
      ${r.alerts.length ? `<ul class="impact-alerts">${r.alerts.map(a => `<li>${esc(a)}</li>`).join('')}</ul>` : ''}
      ${groups.map(([k,label]) => `<details data-impact-open="${k}"${x.open.has(k) ? ' open' : ''}><summary>${label}<span>${formatCount(r[k].total)}</span></summary>
        <ul>${r[k].items.map(row).join('')}</ul>${r[k].total > r[k].items.length ? `<p>and ${formatCount(r[k].total-r[k].items.length)} more</p>` : ''}</details>`).join('')}
      ${r.kept.length ? `<p class="impact-kept">${icon('check')}<span>${r.kept.length === 1 ? 'Keeps its' : 'Keep their'} connection over another path: ${esc(r.kept.slice(0,8).join(', '))}${r.kept.length > 8 ? ` and ${r.kept.length-8} more` : ''}.</span></p>` : ''}
      ${r.notes.length ? `<ul class="impact-notes">${r.notes.map(n => `<li>${esc(n)}</li>`).join('')}</ul>` : ''}`;
  }
  const level = x => x.error ? 'unknown' : x.result?.level || 'busy';

  async function ask(x, targets, effect) {
    x.busy = true;
    try { x.result = await api('impact', {targets, effect}); x.error = '' }
    catch (err) { if (!x.result) x.error = err.message }
    x.busy = false;
    x.at = Date.now();
    for (const el of document.querySelectorAll(`[data-impact="${x.id}"]`)) {
      el.className = 'impact '+level(x);
      el.setAttribute('aria-busy', 'false');
      el.lastElementChild.innerHTML = inside(x);
    }
  }
  function slot(list, effect = 'restart', title = '') {
    if (!admin || preview() || !list.length) return '';
    if (list.length > MOST) return `<section class="impact unknown"><div>${inside({error:'Choose fewer ports at once.'})}</div></section>`;
    const targets = list.map(({device, port}) => port ? {device, port} : {device});
    const key = JSON.stringify([tenant, effect, targets]);
    let x = known.get(key);
    if (!x) {
      if (known.size > 40) known.delete(known.keys().next().value);
      known.set(key, x = {id:String(++last), at:0, result:null, error:'', busy:false, open:new Set()});
    }
    if (!x.busy && Date.now()-x.at > FRESH) ask(x, targets, effect);
    return `<section class="impact ${level(x)}" data-impact="${x.id}" aria-live="polite" aria-busy="${!x.result && !x.error}">${title ? `<h4>${esc(title)}</h4>` : ''}<div>${inside(x)}</div></section>`;
  }
  document.addEventListener('toggle', e => {
    const name = e.target.dataset?.impactOpen, box = name && e.target.closest('[data-impact]');
    if (!box) return;
    for (const x of known.values()) if (x.id === box.dataset.impact) x.open[e.target.open ? 'add' : 'delete'](name);
  }, true);

  return {slot};
})();
