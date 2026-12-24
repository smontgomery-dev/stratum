'use strict';

// What a change would disconnect and affect (impact.py, impact_scope.py), next to the form
// or review that is about to make it. Nothing is sent to a device.
//
//   impact.tabs(html, [{device, port}], 'restart')   html with the tabs "Review" and
//       "Change impact" on top. Its buttons and confirmations stay visible in both.
//   impact.tabs(html, [{device}], 'change', {topic, before, after})   one item of a switch
//   impact.tabs(html, [{title, targets, effect, change}])   several questions in one tab
//   impact.live(form, …)   the same tabs on a form that is already on the page and changes
//   impact.slot([{device, port}], 'restart')   only the answer, as a box
//
// Dialogs that redraw every few seconds can call these each time: an answer is kept for a
// minute, and the open tab and lists stay open.
const impact = (() => {
  const esc = escapeText;
  const FRESH = 60000, MOST = 2000, PAUSE = 400;
  const GROUPS = [['services','Services','Stops working'],['networks','Networks','Cut off'],['ports','Ports','Goes down'],['devices','Downstream devices','Loses connection'],
    ['access_points','Access points','Loses connection'],['phones','Phones','Loses connection'],['machines','Virtual machines','Loses connection'],['clients','Clients','Loses connection']];
  const FIRST = ['services','networks','ports','devices','clients'];
  const LEVELS = ['none','busy','unknown','some','high'];
  const known = new Map(); // question -> {id, at, result, error, busy, open, shut}
  const views = new Map(); // id of tabs -> {id, open, list}
  let last = 0;

  // ---------------------------------------------------------------- the questions
  function find(list, effect, change) {
    const targets = list.map(({device, port}) => port ? {device, port} : {device});
    const body = {targets, effect, ...(change ? {change} : {})}, key = JSON.stringify([tenant, body]);
    let x = known.get(key);
    if (!x) {
      if (known.size > 60) known.delete(known.keys().next().value);
      known.set(key, x = {id:String(++last), body, at:0, result:null, error:'', busy:false, open:new Set(), shut:new Set()});
      if (targets.length > MOST) Object.assign(x, {at:Infinity, error:'Choose fewer ports at once.'});
    }
    return x;
  }
  async function ask(x) {
    if (x.busy || Date.now()-x.at <= FRESH) return;
    x.busy = true;
    try { x.result = await api('impact', x.body); x.error = '' }
    catch (err) { if (!x.result) x.error = err.message }
    x.busy = false;
    x.at = Date.now();
    for (const el of document.querySelectorAll(`[data-impact="${x.id}"]`)) {
      el.className = 'impact '+level(x);
      el.setAttribute('aria-busy', 'false');
      el.lastElementChild.innerHTML = inside(x);
    }
    for (const v of views.values()) if (v.list.some(q => q.x === x)) for (const el of document.querySelectorAll(`[data-ci="${v.id}"]`)) paint(el, v);
  }
  const level = x => x.error ? 'unknown' : x.result?.level || 'busy';
  const worst = list => list.map(q => level(q.x)).sort((a, b) => LEVELS.indexOf(b)-LEVELS.indexOf(a))[0] || 'none';
  const mark = l => l === 'busy' ? '<i class="pc-spinner" aria-hidden="true"></i>' : icon(l === 'none' ? 'check' : 'warning');

  // ---------------------------------------------------------------- the answer
  function row(i, lost) {
    // A device says its name and kind, a client its address and port.
    const sub = [i.role, i.ip !== i.name && i.ip, i.where].filter(Boolean).join(' · ');
    return `<li><b>${esc(i.name)}</b>${sub ? `<small>${esc(sub)}</small>` : ''}<em class="${i.state === 'lost' ? 'lost' : 'may'}">${i.state === 'lost' ? lost : 'Can be affected'}</em></li>`;
  }
  // The most important lists are open while they are short.
  const opened = (x, k, n) => x.open.has(k) || n <= 8 && k !== 'ports' && !x.shut.has(k);
  function inside(x) {
    const l = level(x), r = x.result;
    const head = text => `<div class="impact-head">${mark(l)}<div><b>${x.body.effect === 'depends' ? 'What relies on it' : 'What this change affects'}</b><p>${esc(text)}</p></div></div>`;
    if (x.error) return head('Stratum could not work this out. '+x.error);
    if (!r) return head('Checking…');
    return `${head(r.summary)}
      ${r.alerts.length ? `<ul class="impact-alerts">${r.alerts.map(a => `<li>${esc(a)}</li>`).join('')}</ul>` : ''}
      <ul class="impact-counts">${GROUPS.filter(([k]) => FIRST.includes(k) || r[k].total).map(([k,label]) => `<li class="${r[k].total ? '' : 'zero'}"><b>${formatCount(r[k].total)}</b>${label}</li>`).join('')}</ul>
      ${GROUPS.filter(([k]) => r[k].total).map(([k,label,lost]) => `<details data-impact-open="${k}"${opened(x, k, r[k].total) ? ' open' : ''}><summary>${label}<span>${formatCount(r[k].total)}</span></summary>
        <ul>${r[k].items.map(i => row(i, lost)).join('')}</ul>${r[k].total > r[k].items.length ? `<p>and ${formatCount(r[k].total-r[k].items.length)} more</p>` : ''}</details>`).join('')}
      ${r.kept.length ? `<p class="impact-kept">${icon('check')}<span>${r.kept.length === 1 ? 'Keeps its' : 'Keep their'} connection over another path: ${esc(r.kept.slice(0,8).join(', '))}${r.kept.length > 8 ? ` and ${r.kept.length-8} more` : ''}.</span></p>` : ''}
      ${r.notes.length ? `<div class="impact-notes"><b>What Stratum cannot see</b><ul>${r.notes.map(n => `<li>${esc(n)}</li>`).join('')}</ul></div>` : ''}`;
  }
  const box = (x, title = '') => `<section class="impact ${level(x)}" data-impact="${x.id}" aria-live="polite" aria-busy="${!x.result && !x.error}">${title ? `<h4>${esc(title)}</h4>` : ''}<div>${inside(x)}</div></section>`;
  const allowed = () => admin && !preview();

  function slot(list, effect = 'restart', title = '', change = null) {
    if (!allowed() || !list.length) return '';
    const x = find(list, effect, change);
    ask(x);
    return box(x, title);
  }

  // ---------------------------------------------------------------- the tabs
  // In "Review" one line says the worst of it, so nobody has to open the tab to be warned.
  function line(v) {
    const l = worst(v.list), done = v.list.filter(q => q.x.result);
    const alerts = [...new Set(done.flatMap(q => q.x.result.alerts))];
    const many = v.list.length > 1;
    const text = !v.list.length ? 'Nothing you changed so far affects anything else.'
      : l === 'busy' ? 'Checking what this affects…'
      : l === 'unknown' ? 'Stratum could not work out what this affects.'
      : many ? done.filter(q => q.x.result.level === l).map(q => (q.title ? q.title+': ' : '')+q.x.result.summary).slice(0, 2).join(' ') : done[0].x.result.summary;
    return `${mark(l)}<span>${esc(text)}${alerts.slice(0, 3).map(a => `<b>${esc(a)}</b>`).join('')}</span>${v.list.length ? '<u>See details</u>' : ''}`;
  }
  const strip = v => `<div class="ci-tabs" role="tablist"><button type="button" role="tab" data-ci-tab="" aria-selected="${!v.open}">${esc(v.label)}</button><button type="button" role="tab" data-ci-tab="1" aria-selected="${v.open}">Change impact<i class="ci-dot ${worst(v.list)}" aria-hidden="true"></i></button></div>`;
  const panel = v => v.list.length ? v.list.map(q => box(q.x, q.title)).join('')
    : '<section class="impact none"><div><div class="impact-head">'+icon('check')+'<div><b>What this change affects</b><p>Nothing yet. Change a setting that can interrupt something, such as the VLAN or On and Off, to see what it affects.</p></div></div></div></section>';
  const head = v => `${strip(v)}<button type="button" class="ci-line ${worst(v.list)}" data-ci-tab="1" aria-live="polite">${line(v)}</button><div class="ci-panel" role="tabpanel" aria-label="Change impact">${panel(v)}</div>`;
  // Only what differs is drawn again, so the keyboard stays where it is.
  function paint(el, v) {
    el.classList.toggle('ci-open', v.open);
    const part = c => [...el.children].find(x => x.classList.contains(c));
    for (const b of part('ci-tabs').children) b.setAttribute('aria-selected', String(!!b.dataset.ciTab === v.open));
    part('ci-tabs').querySelector('.ci-dot').className = 'ci-dot '+worst(v.list);
    part('ci-line').className = 'ci-line '+worst(v.list);
    part('ci-line').innerHTML = line(v);
    const ids = v.list.map(q => q.x.id).join();
    if (v.shown !== ids) { v.shown = ids; part('ci-panel').innerHTML = panel(v) }
  }
  const questions = (list, effect, change) => list[0]?.targets
    ? list.filter(q => q.targets.length).map(q => ({title:q.title || '', x:find(q.targets, q.effect || 'restart', q.change || null)}))
    : list.length ? [{title:'', x:find(list, effect, change)}] : [];

  function tabs(html, list, effect = 'restart', change = null, label = 'Review') {
    if (!allowed() || !list.length) return html;
    const found = questions(list, effect, change), key = found.map(q => q.x.id).join();
    let v = [...views.values()].find(v => v.key === key);
    if (!v) {
      if (views.size > 60) views.delete(views.keys().next().value);
      views.set(String(++last), v = {id:String(last), key, open:false});
    }
    Object.assign(v, {list:found, label, shown:key});
    for (const q of found) ask(q.x);
    return `<div class="ci${v.open ? ' ci-open' : ''}" data-ci="${v.id}">${head(v)}${html}</div>`;
  }
  // A form that is on the page. Typing asks once it pauses.
  function live(host, list, effect = '', change = null, label = 'Settings') {
    if (!host || !allowed()) return;
    let v = views.get(host.dataset.ci);
    if (!v) {
      views.set(String(++last), v = {id:String(last), key:'', open:false, label, list:[]});
      host.dataset.ci = v.id;
      host.classList.add('ci');
      v.shown = '';
      host.insertAdjacentHTML('afterbegin', head(v));
    }
    const found = effect ? questions(list, effect, change) : [];
    if (v.list.length === found.length && found.every((q, i) => q.x === v.list[i].x)) return;
    v.list = found;
    clearTimeout(v.timer);
    v.timer = setTimeout(() => { for (const q of v.list) ask(q.x) }, PAUSE);
    paint(host, v);
  }

  document.addEventListener('click', e => {
    const b = e.target.closest?.('[data-ci-tab]'), el = b?.closest('[data-ci]'), v = el && views.get(el.dataset.ci);
    if (!v) return;
    v.open = !!b.dataset.ciTab;
    paint(el, v);
    // The line it was opened from is gone now.
    el.querySelector('.ci-tabs [aria-selected=true]').focus({preventScroll:true});
  });
  document.addEventListener('keydown', e => {
    if (!['ArrowLeft','ArrowRight'].includes(e.key) || !e.target.matches?.('.ci-tabs [role=tab]')) return;
    [...e.target.parentElement.children].find(b => b !== e.target).click();
  });
  document.addEventListener('toggle', e => {
    const name = e.target.dataset?.impactOpen, el = name && e.target.closest('[data-impact]');
    if (!el) return;
    for (const x of known.values()) if (x.id === el.dataset.impact) {
      x[e.target.open ? 'open' : 'shut'].add(name);
      x[e.target.open ? 'shut' : 'open'].delete(name);
    }
  }, true);

  return {slot, tabs, live};
})();
