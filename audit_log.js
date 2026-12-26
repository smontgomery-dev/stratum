'use strict';

// Administration › Audit log: search who did what, from where and when, see what a
// setting was before and after, and download the matching rows (audit_log.py).
// See docs/audit-log.md.
operationsPages.audit = (() => {
  const {esc, options} = opUI;
  const clean = () => ({q:'', actor:'', kind:'', site:'', window:'30', from:'', to:''});
  const windows = [['1','Last 24 hours'],['7','Last 7 days'],['30','Last 30 days'],['90','Last 90 days'],['365','Last year'],['0','All time'],['custom','Choose dates']];
  let filter = clean(), shown = '', epoch = 0;
  const known = {};

  // Local midnight of a chosen day, so "to" includes that whole day.
  const day = (text, add=0) => { const [y, m, d] = text.split('-').map(Number); return Math.floor(new Date(y, m - 1, d + add) / 1000) };
  function query() {
    const p = new URLSearchParams();
    for (const key of ['q','actor','kind','site']) if (filter[key]) p.set(key, filter[key]);
    if (filter.window === 'custom') {
      if (filter.from) p.set('since', day(filter.from));
      if (filter.to) p.set('until', day(filter.to, 1));
    } else if (filter.window !== '0') p.set('since', Math.floor(Date.now() / 1000) - Number(filter.window) * 86400);
    return p;
  }

  const words = v => v === null || v === undefined || v === '' ? '' : v === true ? 'Yes' : v === false ? 'No'
    : Array.isArray(v) ? v.map(words).join(', ')
    : typeof v === 'object' ? Object.entries(v).filter(([, x]) => x !== null && x !== '' && !(typeof x === 'object' && !Object.keys(x).length)).map(([k, x]) => `${k}: ${words(x)}`).join(' · ') : String(v);
  const label = key => { const text = key.replace(/_/g,' '); return text[0].toUpperCase() + text.slice(1) };
  const side = (v, tag) => { const text = words(v); return text ? `<${tag}>${esc(text)}</${tag}>` : '<span class="muted">—</span>' };
  function change(name, was, is) {
    // A list reads best as what left it and what joined it.
    if (Array.isArray(was) && Array.isArray(is)) {
      const has = (list, v) => list.some(x => JSON.stringify(x) === JSON.stringify(v));
      [was, is] = [was.filter(v => !has(is, v)), is.filter(v => !has(was, v))];
    }
    return `<tr><th scope="row">${esc(name)}</th><td>${side(was,'del')}</td><td>${side(is,'ins')}</td></tr>`;
  }
  const isFields = v => v && typeof v === 'object' && !Array.isArray(v);
  function detail(e) {
    const d = e.detail, facts = [];
    let table = '';
    if (d && ('before' in d || 'after' in d)) {
      const fields = isFields(d.before) || isFields(d.after);
      const was = fields ? d.before || {} : {Value:d.before}, is = fields ? d.after || {} : {Value:d.after};
      const rows = [...new Set([...Object.keys(was), ...Object.keys(is)])].map(k => change(label(k), was[k], is[k])).join('');
      table = rows && `<div class="scroll"><table class="audit-change"><thead><tr><th>What changed</th><th>Before</th><th>After</th></tr></thead><tbody>${rows}</tbody></table></div>`;
    } else if (d?.too_long) facts.push(['Changed', words(d.too_long)]);
    else if (d) for (const [k, v] of Object.entries(d)) facts.push([label(k), words(v)]);
    if (e.device && e.subject !== e.device) facts.push(['Device', e.device]);
    if (e.subject) facts.push(['Recorded as', e.subject]);
    if (e.ip) facts.push(['Address', e.ip]);
    if (e.request_id) facts.push(['Reference', e.request_id]);
    return `${table}<dl class="audit-facts">${facts.map(([k, v]) => `<dt>${esc(k)}</dt><dd>${esc(v)}</dd>`).join('')}</dl>`;
  }
  // Rows about a device start with its id: show its name instead.
  const about = e => e.device ? (e.device + ' ' + e.subject.split(' ').slice(1).join(' ')).trim() : e.subject === e.ip ? '' : e.subject;
  const sentence = text => text ? (text[0].toUpperCase() + text.slice(1)).replace(/^Sso\b/,'SSO') : '';
  const row = e => `<details class="audit-row"><summary><time datetime="${new Date(e.stamp * 1000).toISOString()}">${esc(date(e.stamp))}</time>
    <b>${esc(e.actor)}</b><span class="audit-what">${esc(sentence(shownName(e.action)))}${e.refused ? ' <span class="badge error">Refused or failed</span>' : ''}${about(e) ? `<small>${esc(about(e))}</small>` : ''}</span>
    <span class="audit-where">${esc(e.site === e.subject ? '' : e.site || '')}<small>${esc(e.ip || (e.actor === 'local' ? 'Server console' : ''))}</small></span></summary><div>${detail(e)}</div></details>`;

  async function load(root, more='') {
    const list = root.querySelector('#audit-list'), count = root.querySelector('#audit-count'), next = root.querySelector('#audit-more');
    const id = ++epoch, asked = more ? root.query : query();
    try {
      const params = new URLSearchParams(asked);
      if (more) params.set('before', more);
      const data = await api('audit/search?' + params);
      if (!data || id !== epoch || !list.isConnected) return;
      root.query = asked;
      const html = data.entries.map(row).join('');
      if (more) { list.insertAdjacentHTML('beforeend', html); root.paged = true }
      // The page refreshes itself: leave it alone when nothing is new.
      else if (html !== root.first || root.paged) {
        root.first = html; root.paged = false;
        list.innerHTML = html || empty('history','Nothing matches','Try other words, a longer time or fewer filters.');
      }
      count.textContent = `${formatCount(data.total)} ${data.total === 1 ? 'entry' : 'entries'}`;
      root.querySelector('#audit-export').disabled = !data.total;
      next.hidden = !data.next;
      next.onclick = async () => { next.disabled = true; await load(root, data.next); next.disabled = false };
      root.querySelector('#audit-error').textContent = '';
    } catch (error) { if (id === epoch) root.querySelector('#audit-error').textContent = error.message }
  }

  async function download(root) {
    const button = root.querySelector('#audit-export'), problem = root.querySelector('#audit-error');
    button.disabled = true; problem.textContent = '';
    try {
      const headers = {'X-Stratum':'1'};
      if (tenant) headers['X-Stratum-Organization'] = tenant;
      if (siteChoice) headers['X-Stratum-Site'] = encodeURIComponent(siteChoice);
      const r = await fetch('./audit/export?' + query(), {method:'POST', headers, signal:AbortSignal.timeout(120000)});
      if (!r.ok) throw Error((await r.json().catch(() => null))?.detail || 'The download failed. Try again.');
      const link = document.createElement('a');
      link.href = URL.createObjectURL(await r.blob());
      link.download = `stratum-audit-${new Date().toISOString().slice(0,10)}.csv`;
      link.click();
      setTimeout(() => URL.revokeObjectURL(link.href), 1000);
    } catch (error) { problem.textContent = error.message }
    finally { button.disabled = false }
  }

  function draw(root) {
    const o = known.data;
    const pick = (name, all, list) => `<select name="${name}" aria-label="${all}">${options([['',all], ...list], filter[name])}</select>`;
    root.innerHTML = `<p>Who signed in, who changed what, and from where. Open an entry to see the values before and after. Entries cannot be edited or removed here.</p>
      <form id="audit-filter" class="op-row" role="search">
        <input type="search" name="q" maxlength="120" value="${esc(filter.q)}" placeholder="Search people, actions, devices, addresses" aria-label="Search the audit log">
        ${pick('actor','Everyone',o.actors.map(a => [a,a]))}
        ${pick('kind','All activity',[...o.categories.map(c => [c.id,c.label]), ['refused','Refused or failed']])}
        ${o.sites.length ? pick('site','All sites',o.sites.map(s => [s,s])) : ''}
        <select name="window" aria-label="Time">${options(windows, filter.window)}</select>
        <span id="audit-dates" ${filter.window === 'custom' ? '' : 'hidden'}><input type="date" name="from" value="${esc(filter.from)}" aria-label="From"> to <input type="date" name="to" value="${esc(filter.to)}" aria-label="To"></span>
        <button type="button" class="link" id="audit-clear">Clear</button>
      </form>
      <div class="op-row audit-head"><span id="audit-count" role="status"></span><button type="button" id="audit-export">Download CSV</button></div>
      <p id="audit-error" role="alert"></p><div id="audit-list"></div><button type="button" id="audit-more" hidden>Show older entries</button>`;
    root.first = root.query = null; root.paged = false;
    const form = root.querySelector('#audit-filter');
    let timer;
    const apply = () => {
      clearTimeout(timer);
      Object.assign(filter, Object.fromEntries(new FormData(form)));
      root.querySelector('#audit-dates').hidden = filter.window !== 'custom';
      load(root);
    };
    form.onsubmit = e => { e.preventDefault(); apply() };
    form.onchange = apply;
    form.elements.q.oninput = () => { clearTimeout(timer); timer = setTimeout(apply, 300) };
    root.querySelector('#audit-clear').onclick = () => { filter = clean(); draw(root); load(root) };
    root.querySelector('#audit-export').onclick = () => download(root);
  }

  return async (root, current) => {
    const key = tenant + '|' + siteChoice;
    if (shown !== key || !root.querySelector('#audit-filter')) {
      if (shown !== key) filter = clean();
      const data = await api('audit/options');
      if (!data || !current()) return;
      known.data = data; shown = key;
      draw(root);
    } else if (root.paged || root.querySelector('.audit-row[open]')) return; // someone is reading
    await load(root);
  };
})();
