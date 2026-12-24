'use strict';

// Overview › Timeline (timeline.py): what changed, restarted, went down and raised an
// alert at a site, newest first, and what changed shortly before each problem. Nothing
// here changes a device. See docs/timeline.md.
const timelineView = (() => {
  const {esc, options} = opUI;
  const kinds = {change:'Changes', restart:'Restarts', outage:'Outages', fault:'Faults', alert:'Alerts'};
  const periods = [['24','24 hours'],['168','7 days'],['720','30 days'],['2160','90 days'],['8760','1 year']];
  const clean = () => ({kinds:new Set(), hours:'24', device:'', until:0});
  let state = clean(), scope = '', epoch = 0;
  const clock = at => new Date(at * 1000).toLocaleTimeString([], {hour:'numeric', minute:'2-digit'});
  const dayName = at => new Date(at * 1000).toLocaleDateString([], {weekday:'long', month:'long', day:'numeric', year:'numeric'});
  const span = s => s < 60 ? 'under a minute' : s < 5400 ? `${Math.round(s / 60)} min` : s < 172800 ? `${Math.round(s / 3600)} h` : `${Math.round(s / 86400)} days`;
  // What a datetime-local field holds, in the time zone of the browser.
  const local = at => new Date((at - new Date(at * 1000).getTimezoneOffset() * 60) * 1000).toISOString().slice(0, 16);

  function where(e) {
    const known = e.device && devices.some(d => d.id === e.device);
    const name = `${esc(e.device_name)}${e.port ? ` <span class="mono">${esc(e.port)}</span>` : ''}`;
    if (!e.device_name) return '';
    return known ? `<button type="button" class="link" data-device-id="${esc(e.device)}" data-port-id="${esc(e.port)}">${name}</button>` : `<span>${name}</span>`;
  }
  const compare = e => e.version && e.device && admin ? `<button type="button" class="link" data-config="${esc(e.device)}">Open config versions</button>` : '';

  function before(e) {
    if (!e.before) return '';
    const more = e.before.count - e.before.changes.length;
    return `<div class="tl-before"><b>Changed in the hour before</b><ul>${e.before.changes.map(x => `<li><span>${x.at === e.at ? 'At the same time' : `${span(e.at - x.at)} before`}</span>
      <span>${esc(x.title)}${x.count > 1 ? ` · ${formatCount(x.count)} times` : ''}${x.device_name ? ` · ${where(x)}` : ''}${x.actor ? ` · ${esc(x.actor)}` : ''}${x.same_device ? ' <em>Same device</em>' : ''}</span></li>`).join('')}</ul>
      ${more > 0 ? `<small>And ${formatCount(more)} more ${more === 1 ? 'change' : 'changes'} at this site.</small>` : ''}</div>`;
  }
  function lasted(e) {
    if (e.ongoing) return `<span class="badge error">Still going on</span> for ${span(now() - e.at)}`;
    if (e.end) return `${e.kind === 'alert' ? 'Recovered' : 'Over'} after ${span(e.end - e.at)}, at ${new Date(e.end * 1000).toDateString() === new Date(e.at * 1000).toDateString() ? clock(e.end) : date(e.end)}`;
    if (e.ran) return `Had been running for ${span(e.ran)}`;
    return '';
  }
  function row(e, every) {
    const facts = [where(e), e.actor ? `by ${esc(e.actor)}` : '', every ? esc(e.site) : '', esc(e.source)].filter(Boolean).join(' · ');
    const long = lasted(e);
    return `<li class="tl-${e.kind} ${e.tone}"><time datetime="${new Date(e.at * 1000).toISOString()}" title="${esc(date(e.at))}">${clock(e.at)}</time>
      <div><b>${esc(e.title)}${e.items.length ? ` <small>${formatCount(e.items.length)} times</small>` : ''}</b><small class="tl-facts">${facts}</small>
        ${long ? `<p>${long}</p>` : ''}${e.text ? `<p>${esc(e.text)}</p>` : ''}${compare(e)}
        ${e.items.length ? `<details><summary>Show all ${formatCount(e.items.length)}</summary><ul class="tl-items">${e.items.map(x =>
          `<li><span>${clock(x.at)}</span><span>${where(x) || esc(x.text)}${x.device_name && x.text ? ` · ${esc(x.text)}` : ''}${lasted({...x, kind:e.kind}) ? ` · ${lasted({...x, kind:e.kind})}` : ''} ${compare(x)}</span></li>`).join('')}</ul></details>` : ''}
        ${before(e)}</div></li>`;
  }
  // One heading per day. What began before the period and still went on comes last.
  function list(entries, since, every) {
    const days = [];
    for (const e of entries) {
      const name = e.at < since ? 'Began earlier' : dayName(e.at);
      if (days.at(-1)?.name !== name) days.push({name, rows:[]});
      days.at(-1).rows.push(row(e, every).replace('</time>', e.at < since ? `<small>${esc(new Date(e.at * 1000).toLocaleDateString([], {month:'short', day:'numeric'}))}</small></time>` : '</time>'));
    }
    return days.map(d => `<h2 class="tl-day">${esc(d.name)}</h2><ol class="tl-list">${d.rows.join('')}</ol>`).join('');
  }

  function query(more) {
    const p = new URLSearchParams({hours:state.hours});
    if ($('site').value) p.set('site', $('site').value);
    if (state.kinds.size) p.set('kinds', [...state.kinds].join(','));
    if (state.device) p.set('device', state.device);
    if (more) p.set('before', more);
    return p;
  }

  async function load(root, more='') {
    const box = root.querySelector('.tl-body'), problem = root.querySelector('.tl-error');
    const id = ++epoch;
    // Older pages belong to the period the first one was asked for.
    if (!more) root.end = state.until || Math.floor(now());
    try {
      let entries = [], next = more, data;
      do {
        const p = query(next);
        p.set('until', root.end);
        data = await api('timeline?' + p);
        if (!data || id !== epoch || !box.isConnected) return;
        entries = entries.concat(data.entries); next = data.next;
      } while (!entries.length && next); // a page can hold only rows that do not belong here
      root.held = more ? root.held.concat(entries) : entries;
      root.paged = !!more;
      problem.textContent = '';
      const every = !$('site').value;
      const html = (root.held.length ? `<section class="panel tl-panel">${list(root.held, data.since, every)}</section>` : `<section class="panel">${empty('history', 'Nothing happened here in this period', state.kinds.size || state.device ? 'Choose a longer period or fewer filters.' : 'Changes, restarts, outages and alerts appear here as they happen.')}</section>`)
        + (next ? '<button type="button" class="tl-more">Show older entries</button>' : '')
        + `<p class="view-note">${icon('shield')}<span>${data.complete ? '' : 'Changes made in Stratum, config versions and alerts are shown to administrators only. '}A change shown with a problem happened shortly before it. That does not prove it was the cause. Outages and faults go back ${formatCount(data.kept.issues)} days.</span></p>`;
      // The page refreshes itself: leave it alone when nothing is new.
      const key = JSON.stringify([root.held, next, every, Math.floor(now() / 60)]);
      if (key === root.timelineKey) return;
      root.timelineKey = key;
      box.innerHTML = html;
      const older = box.querySelector('.tl-more');
      if (older) older.onclick = async () => { older.disabled = true; await load(root, next); if (older.isConnected) older.disabled = false };
      for (const b of box.querySelectorAll('[data-device-id]')) b.onclick = () => inspect(b.dataset.deviceId, b.dataset.portId || undefined);
      for (const b of box.querySelectorAll('[data-config]')) b.onclick = () => backupsView.open(b.dataset.config);
    } catch (error) { if (id === epoch) problem.textContent = error.message }
  }

  function draw(root) {
    const here = devices.filter(d => !$('site').value || d.site === $('site').value).sort((a, b) => collator.compare(a.name, b.name));
    if (state.device && !here.some(d => d.id === state.device)) state.device = '';
    root.innerHTML = `<div class="timeline"><p>Every configuration change, restart, outage and alert in one list, so you can see what changed just before something broke.</p>
      <form class="tl-filter"><div class="segmented" role="group" aria-label="Show"><button type="button" data-kind="" aria-pressed="${!state.kinds.size}">All</button>${Object.entries(kinds).map(([k, name]) => `<button type="button" data-kind="${k}" aria-pressed="${state.kinds.has(k)}">${name}</button>`).join('')}</div>
        <select name="hours" aria-label="Period">${options(periods, state.hours)}</select>
        <select name="device" aria-label="Device">${options([['', 'All devices'], ...here.map(d => [d.id, d.name])], state.device)}</select>
        <label>Up to <input type="datetime-local" name="until" value="${state.until ? local(state.until) : ''}"></label>
        <button type="button" class="link" data-now ${state.until ? '' : 'hidden'}>Back to now</button></form>
      <p class="tl-error" role="alert"></p><div class="tl-body"><p class="wclient-meta">Loading…</p></div></div>`;
    root.timelineKey = null; root.held = []; root.paged = false;
    const form = root.querySelector('form');
    form.onsubmit = e => e.preventDefault();
    form.onchange = () => {
      const typed = form.elements.until.value;
      Object.assign(state, {hours:form.elements.hours.value, device:form.elements.device.value, until:typed ? Math.floor(new Date(typed) / 1000) : 0});
      form.querySelector('[data-now]').hidden = !state.until;
      load(root);
    };
    form.querySelector('[data-now]').onclick = () => { form.elements.until.value = ''; form.onchange() };
    for (const b of form.querySelectorAll('[data-kind]')) b.onclick = () => {
      const k = b.dataset.kind;
      if (!k) state.kinds.clear(); else if (!state.kinds.delete(k)) state.kinds.add(k);
      for (const x of form.querySelectorAll('[data-kind]')) x.setAttribute('aria-pressed', String(x.dataset.kind ? state.kinds.has(x.dataset.kind) : !state.kinds.size));
      load(root);
    };
  }

  async function page(root, current) {
    const key = [tenant, $('site').value, admin].join('|');
    if (scope !== key || !root.querySelector('.timeline')) {
      if (scope && scope.split('|')[0] !== tenant) state = clean();
      scope = key;
      if (!current()) return;
      draw(root);
    } else if (root.paged || root.querySelector('.timeline details[open]') || root.querySelector('.timeline')?.contains(document.activeElement)) return; // someone is reading
    await load(root);
  }
  // From an issue: the hours that led up to it.
  function open({at=0, device='', site=''} = {}) {
    state = {...clean(), device, until:at ? Math.min(at + 300, Math.floor(now())) : 0};
    scope = '';
    if (site && $('site').value !== site && [...$('site').options].some(o => o.value === site)) $('site').value = site;
    $('operations-view').querySelector('.timeline')?.remove();
    navigate('timeline');
  }
  return {page, open};
})();
operationsPages.timeline = timelineView.page;
