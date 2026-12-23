'use strict';

// Notes on a site, device, port, access point, VLAN or client (notes.py). mount() fills a
// container wherever one of those is shown; Operations › Notes lists and searches them
// all. Panels are drawn again after every poll, so what is being typed lives in `drafts`
// and moves into the new form. Lookups use POST: MAC addresses stay out of URLs.
const notesView = (() => {
  const {esc} = opUI;
  const kinds = {site:'Site', device:'Device', port:'Port', ap:'Access point', vlan:'VLAN', client:'Client'};
  const held = new Map();    // subject -> its notes as last read
  const drafts = new Map();  // subject -> {id, version, text, at, focus, error, busy}
  const open = new Set();    // subjects whose older notes are unfolded
  const shortList = 3;
  const mayRead = () => !currentUser.monitor_only;
  const mayWrite = () => admin || preview();
  const sign = '<svg viewBox="0 0 16 16" aria-hidden="true"><path d="M2 2h12v8l-4 4H2z" fill="currentColor"/><path d="M5 5.500h6M5 8.500h4" stroke="var(--panel)" stroke-width="1.300"/></svg>';
  const keyOf = a => JSON.stringify([tenant, a.kind, a.site || '', a.device || '', a.ref || '']);
  const when = at => `<time title="${esc(date(at))}">${now() - at < 60 ? 'just now' : ago(at) + ' ago'}</time>`;

  // ------------------------------------------------------------ markers in the lists

  // Every list shows a small sign beside what has notes. mark() writes it, hidden or
  // not, and paint() brings the signs already on the page up to date.
  let counts = new Map(), readAt = 0, readFor = '';
  const flat = ref => String(ref ?? '').toLowerCase().replace(/[^0-9a-f]/g, '');
  const spot = (kind, place, ref) => [kind, place, kind === 'client' ? flat(ref) : ref ?? ''].join('|');
  const words = n => `${formatCount(n)} ${n === 1 ? 'note' : 'notes'}`;
  function mark(kind, place, ref) {
    const key = spot(kind, place, ref), n = counts.get(key) || 0;
    return `<span class="note-mark" data-mark="${esc(key)}" ${n ? `title="${words(n)}"` : 'hidden'}>${sign}</span>`;
  }
  function paint() {
    for (const el of document.querySelectorAll('[data-mark]')) {
      const n = counts.get(el.dataset.mark) || 0;
      el.hidden = !n;
      el.title = n ? words(n) : '';
    }
  }
  // Called with every draw of the console; asks the server at most twice a minute.
  async function refresh() {
    if (preview() || !tenant || !mayRead()) return;
    if (readFor !== tenant) { counts = new Map(); readFor = tenant; readAt = 0 }
    if (Date.now() - readAt < 30000) return;
    readAt = Date.now();
    const owner = tenant;
    try {
      const rows = await api('notes/marks');
      if (!rows || owner !== tenant) return;
      counts = new Map(rows.map(([kind, place, ref, n]) => [spot(kind, place, ref), n]));
      paint();
    } catch { /* the lists work without the signs */ }
  }
  function keep(key, about, list) {
    held.set(key, list);
    const at = spot(about.kind, about.device || about.site, about.ref);
    if (list.length) counts.set(at, list.length); else counts.delete(at);
    paint();
  }

  // The offline demo keeps its notes in the page.
  const demo = [];
  function pretend(path, data) {
    const same = n => ['kind', 'site', 'device', 'ref'].every(k => (n[k] || '') === (data[k] || ''));
    if (path === 'notes/search') {
      const rows = demo.map(n => ({...n, site:n.site || devices.find(d => d.id === n.device)?.site || '', device_name:devices.find(d => d.id === n.device)?.name}));
      const found = rows.filter(n => (!data.site || n.site === data.site) && (!data.kind || n.kind === data.kind) && [n.text, n.device_name, n.ref, n.site].join(' ').toLowerCase().includes(data.q.trim().toLowerCase()));
      return {notes:found, total:found.length, all:rows.length};
    }
    if (path === 'notes/about') return {notes:demo.filter(same)};
    if (path === 'notes') {
      const made = {kind:data.kind, site:data.site, device:data.device, ref:data.ref, text:data.text, id:String(Math.random()), author:'You', created:now(), updated:now(), version:1, pinned:0};
      demo.unshift(made);
      return {notes:demo.filter(same)};
    }
    const [, id, gone] = path.split('/'), i = demo.findIndex(n => n.id === id), note = demo[i];
    if (gone) demo.splice(i, 1); else Object.assign(note, {version:note.version + 1, pinned:Number(data.pinned)}, data.text !== note.text && {text:data.text, editor:'You', updated:now()});
    demo.sort((a, b) => b.pinned - a.pinned);
    data = note;
    return {notes:demo.filter(same)};
  }
  const ask = async (path, data) => preview() ? pretend(path, data) : api(path, data);

  // ------------------------------------------------------------ one subject

  const byline = n => `${esc(n.author)} · ${when(n.created)}${n.editor ? ` · edited ${n.editor === n.author ? '' : `by ${esc(n.editor)} `}${when(n.updated)}` : ''}`;
  function form(d) {
    return `<form class="note-form"><textarea name="text" rows="3" maxlength="4000" required aria-label="Note" placeholder="What should the next person know? Leave passwords out.">${esc(d.text)}</textarea>
      <div><button type="submit" class="primary" ${d.busy ? 'disabled' : ''}>${d.id ? 'Save' : 'Add note'}</button><button type="button" data-note-cancel>Cancel</button><span role="alert">${esc(d.error || '')}</span></div></form>`;
  }
  function draw(el) {
    const {key} = el.notes, list = held.get(key), d = drafts.get(key);
    const shown = !list ? [] : open.has(key) ? list : list.slice(0, shortList);
    const item = n => d?.id === n.id ? `<li>${form(d)}</li>` : `<li class="${n.pinned ? 'pinned' : ''}"><p>${esc(n.text)}</p><div class="note-foot"><small>${n.pinned ? '<b>Pinned</b> · ' : ''}${byline(n)}</small>${mayWrite() ? `<span class="note-acts"><button type="button" class="link" data-note-edit="${esc(n.id)}">Edit</button><button type="button" class="link" data-note-pin="${esc(n.id)}">${n.pinned ? 'Unpin' : 'Pin'}</button><button type="button" class="link" data-note-remove="${esc(n.id)}">Remove</button></span>` : ''}</div></li>`;
    const markup = `<div class="note-head">${icon('list')}<strong role="heading" aria-level="3">Notes${list?.length ? ` <span>${formatCount(list.length)}</span>` : ''}</strong>
        ${mayWrite() && list && !d ? `<button type="button" data-note-new>${icon('plus')}Add note</button>` : ''}</div>
      ${d && !d.id ? form(d) : ''}
      ${el.notes.error ? `<p class="note-problem" role="alert">${esc(el.notes.error)}</p>` : ''}
      ${shown.length ? `<ul>${shown.map(item).join('')}</ul>` : ''}
      ${list && list.length > shortList ? `<button type="button" class="link" data-note-all>${open.has(key) ? 'Show fewer' : `Show all ${formatCount(list.length)} notes`}</button>` : ''}`;
    // Someone who may only read sees nothing until there is a note.
    el.hidden = !mayWrite() && !list?.length;
    if (el.markup === markup) return;
    el.markup = markup;
    el.innerHTML = markup;
    const box = el.querySelector('textarea');
    if (box && d.focus) { box.focus({preventScroll:true}); box.setSelectionRange(d.at, d.at) }
  }
  function wire(el) {
    const redraw = () => { el.markup = ''; draw(el) };
    const draft = () => drafts.get(el.notes.key);
    const mark = e => { const d = draft(); if (d && e.target.name === 'text') Object.assign(d, {text:e.target.value, at:e.target.selectionStart, focus:true}) };
    el.addEventListener('input', mark);
    el.addEventListener('keyup', mark);
    el.addEventListener('pointerup', mark);
    // A form that is replaced loses focus too. Only a move to something else counts.
    el.addEventListener('focusout', e => { const d = draft(); if (d && e.relatedTarget) d.focus = false });
    el.addEventListener('submit', async e => {
      e.preventDefault();
      e.stopPropagation();
      const {key, about} = el.notes, d = draft();
      if (!d || d.busy) return;
      Object.assign(d, {busy:true, error:'', focus:false});
      redraw();
      try {
        const answer = d.id ? await ask('notes/' + encodeURIComponent(d.id), {text:d.text, version:d.version, pinned:d.pinned}) : await ask('notes', {...about, text:d.text});
        if (answer) { drafts.delete(key); keep(key, about, answer.notes) }
      } catch (error) { d.error = error.message }
      d.busy = false;
      everywhere(key);
    });
    el.addEventListener('click', async e => {
      const b = e.target.closest('button');
      if (!b) return;
      const {key, about} = el.notes, list = held.get(key) || [];
      const write = (note, text) => { drafts.set(key, {id:note?.id, version:note?.version, pinned:!!note?.pinned, text, at:text.length, focus:true}); redraw() };
      if (b.dataset.noteNew !== undefined) return write(null, '');
      if (b.dataset.noteCancel !== undefined) { drafts.delete(key); return redraw() }
      if (b.dataset.noteAll !== undefined) { if (!open.delete(key)) open.add(key); return redraw() }
      const note = list.find(n => n.id === (b.dataset.noteEdit || b.dataset.noteRemove || b.dataset.notePin));
      if (!note) return;
      if (b.dataset.noteEdit) {
        if (draft()?.text.trim() && !confirm('Discard the note you are writing?')) return;
        return write(note, note.text);
      }
      if (b.dataset.noteRemove && !confirm('Remove this note?')) return;
      el.notes.error = '';
      b.disabled = true;
      try {
        const path = 'notes/' + encodeURIComponent(note.id);
        const answer = b.dataset.notePin ? await ask(path, {text:note.text, version:note.version, pinned:!note.pinned}) : await ask(path + '/remove', {});
        if (answer) {
          if (b.dataset.noteRemove && drafts.get(key)?.id === note.id) drafts.delete(key);
          keep(key, about, answer.notes);
        }
      } catch (error) { el.notes.error = error.message }
      everywhere(key);
    });
  }
  // The panel may have been drawn again while the server answered.
  function everywhere(key) {
    for (const el of document.querySelectorAll('.notes')) if (el.notes?.key === key) { el.markup = ''; draw(el) }
  }

  // about: {kind, site} for a site, {kind, device, ref} for a device, port or access
  // point, {kind, site, ref} for a VLAN or a client (its MAC). Safe to call after every poll.
  async function mount(el, about) {
    if (!el) return;
    if (!about || !mayRead()) { el.hidden = true; el.notes = null; return }
    const key = keyOf(about);
    if (!el.notes) el.classList.add('notes');
    if (!el.wired) { el.wired = true; wire(el) }
    if (el.notes?.key !== key) { el.notes = {key, about, error:''}; el.markup = '' }
    draw(el);
    let answer = null, error = '';
    try { answer = await ask('notes/about', about) } catch (e) { error = e.message }
    if (el.notes?.key !== key || !el.isConnected) return;
    if (answer) keep(key, about, answer.notes);
    el.notes.error = error && 'Notes are unavailable: ' + error;
    draw(el);
  }

  // ------------------------------------------------------------ Operations › Notes

  const state = {q:'', site:'', kind:'', scope:''};
  let timer = 0, asked = 0;
  function title(n) {
    if (n.kind === 'site') return n.site;
    if (n.kind === 'device') return n.device_name;
    if (n.kind === 'port') return `${n.device_name} · ${n.ref}`;
    return n.name || n.ref;
  }
  async function go(n) {
    if (n.kind === 'site') { chooseSite(n.site); return navigate('site') }
    if (n.kind === 'device' || n.kind === 'port') return inspect(n.device, n.ref || undefined);
    if (n.kind === 'vlan') { chooseSite(n.site); return navigate('vlans') }
    // Its place comes from Network › Search, as when it is opened there.
    if (n.kind === 'client') return netSearch.client(n.site, n.ref, n.name);
  }
  const row = (n, i) => `<li><div><span class="tag">${kinds[n.kind]}</span>${n.pinned ? '<span class="tag">Pinned</span>' : ''}
      <button type="button" class="ap-link" ${n.kind === 'ap' ? `data-ap="${esc(n.ref)}" data-controller="${esc(n.device)}"` : `data-note-go="${i}"`}><span>${esc(title(n))}</span>${icon('right')}</button>
      <small>${esc(n.kind === 'site' ? '' : n.site)}</small></div><p>${esc(n.text)}</p><small>${byline(n)}</small></li>`;
  function list(root, data) {
    const filtered = state.q.trim() || state.site || state.kind;
    root.querySelector('#notes-found').textContent = !data.all ? '' : data.total > data.notes.length ? `The last ${formatCount(data.notes.length)} of ${formatCount(data.total)} notes. Search to narrow the list.` : `${formatCount(data.total)} ${data.total === 1 ? 'note' : 'notes'}`;
    const area = root.querySelector('#notes-list');
    area.innerHTML = data.notes.length ? `<ul>${data.notes.map(row).join('')}</ul>` : data.all && filtered ? empty('search', 'No note matches', 'Try another word or filter.')
      : empty('list', 'No notes yet', mayWrite() ? 'Open a device, port, access point, VLAN, client or Site settings and choose Add note.' : 'Notes that administrators write show here.');
    links(area, data.notes);
  }
  const links = (area, notes) => { for (const b of area.querySelectorAll('[data-note-go]')) b.onclick = () => go(notes[b.dataset.noteGo]) };
  // Network › Search shows the notes that hold what was typed.
  const section = notes => notes?.length ? `<section class="panel notes-page"><div class="panel-title"><h2>Notes</h2><span class="ns-count">${words(notes.length)}</span></div><ul>${notes.map(row).join('')}</ul></section>` : '';
  async function matching(q) {
    if (q.length < 2 || !mayRead()) return [];
    try { return (await ask('notes/search', {q, site:'', kind:''}))?.notes.slice(0, 20) || [] } catch { return [] }
  }
  async function find(root) {
    const id = ++asked, owner = tenant;
    try {
      const data = await ask('notes/search', {q:state.q, site:state.site, kind:state.kind});
      if (id === asked && owner === tenant && page === 'notes' && data) list(root, data);
    } catch (error) {
      if (id === asked && page === 'notes') root.querySelector('#notes-found').textContent = error.message;
    }
  }
  async function show(root) {
    if (state.scope !== tenant) Object.assign(state, {q:'', site:'', kind:'', scope:tenant});
    if (!root.querySelector('#notes-list')) {
      const sites = locations.map(s => s.name);
      root.innerHTML = `<section class="panel notes-page"><div class="wclient-tools"><div class="field filter">${icon('search')}<input id="notes-query" type="search" maxlength="120" autocomplete="off" aria-label="Search notes" placeholder="Words, device, port, client or person"></div>
          <select id="notes-kind" aria-label="About">${opUI.options([['', 'Everything'], ...Object.entries(kinds).filter(([k]) => k !== 'client' || mayWrite())], state.kind)}</select>
          ${sites.length > 1 ? `<select id="notes-site" aria-label="Site">${opUI.options([['', 'All sites'], ...sites], state.site)}</select>` : ''}</div>
        <p id="notes-found" class="wclient-meta" role="status">Reading notes…</p><div id="notes-list"></div></section>`;
      const query = root.querySelector('#notes-query');
      query.value = state.q;
      query.oninput = () => { state.q = query.value; clearTimeout(timer); timer = setTimeout(() => find(root), 250) };
      for (const key of ['kind', 'site']) {
        const pick = root.querySelector('#notes-' + key);
        if (pick) pick.onchange = () => { state[key] = pick.value; find(root) };
      }
    }
    return find(root);
  }
  return {mount, mark, refresh, section, matching, links, page:show};
})();
operationsPages.notes = notesView.page;
