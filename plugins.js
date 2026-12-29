'use strict';

// Relays › Plugins (plugins.py): features an organization adds to its connectors.
// Shows what each one gives, at which sites it is on, and how it does on every connector.
const pluginsView = (() => {
  const {esc, panel, action} = opUI;
  const BADGES = {running:['online','Working'], partial:['partial','Partly working'], starting:['stale','Starting'], command:['partial','One step left'], failed:['error','Not working'], waiting:['pending','Waiting'], offline:['error','Offline'], unsupported:['pending','Not possible here'], off:['stale','Turned off']};
  const UPDATES = {updating:'Updating', requested:'Update requested', queued:'Update queued', available:'Update available', rolled_back:'Update rolled back', incompatible:'Needs reinstall', blocked:'Cannot update', unknown:'Version unknown'};
  const plural = (n, one, many = one + 's') => `${formatCount(n)} ${n === 1 ? one : many}`;
  const badge = ([tone, word]) => `<span class="badge ${tone}">${word}</span>`;
  const state = {note:'', open:new Set()};
  const again = () => { $('operations-view').pluginKey = null; return showOperation() };

  // The menu follows at once, and other administrators see it with their next refresh.
  async function send(body) {
    setPlugins(await api('plugins', body));
    state.note = '';
  }

  function rows(p, d) {
    const out = [];
    for (const s of p.sites.filter(s => s.on)) {
      const drop = `<button type="button" data-drop="${esc(s.site)}" data-plugin="${p.key}" aria-label="Remove ${esc(p.name)} from ${esc(s.site)}">Remove</button>`;
      if (!s.boxes.length) out.push([esc(s.site), '–', badge(['pending','No Stratum Relay yet']) + '<small class="muted">It starts when this site gets one.</small>', '–', drop]);
      s.boxes.forEach((b, i) => out.push([i ? '' : esc(s.site), esc(b.name), badge(BADGES[b.state] || BADGES.failed) + (b.text ? `<small class="muted">${esc(b.text)}</small>` : ''),
        `${esc(b.version || '–')}<small class="muted" title="${esc(b.update_note)}">${b.update === 'current' ? 'Up to date' : esc(UPDATES[b.update] || '')}</small>`, i ? '' : drop]));
    }
    return out;
  }

  function card(p, d) {
    const on = p.sites.filter(s => s.on), boxes = on.flatMap(s => s.boxes);
    const live = boxes.filter(b => ['running','partial'].includes(b.state)).length;
    const wrong = boxes.filter(b => ['partial','command','failed','offline'].includes(b.state)).length;
    const where = p.everywhere ? (on.length === p.sites.length ? 'On at every site, also new ones' : `On at every site except ${formatCount(p.sites.length - on.length)}, also new ones`) : `On at ${on.length} of ${plural(p.sites.length, 'site')}`;
    const summary = `${where}. ${boxes.length ? `Working on ${live} of ${plural(boxes.length, 'Stratum Relay')}.` : ''}`;
    const buttons = !on.length ? `<button type="button" class="primary" data-add="${p.key}">${icon('plus')}Add</button>`
      : `${accessible(p.pages[0]) ? `<button type="button" class="primary" data-go="${p.pages[0]}">Open</button>` : ''}${d.organization ? `<button type="button" data-add="${p.key}">Choose sites</button><button type="button" data-remove="${p.key}">Remove</button>` : ''}`;
    const key = p.key;
    return `<section class="panel" data-card="${key}"><div class="plugin-head">${objectIcon(p.pages[0])}<div><h2>${esc(p.name)}</h2><p>${esc(p.line)}</p></div><div class="op-row">${buttons}</div></div>
      <ul class="plugin-points">${p.about.map(x => `<li>${icon('check')}${esc(x)}</li>`).join('')}</ul>
      <p class="wclient-meta plugin-needs"><b>Needs:</b> ${esc(p.needs)}</p>
      ${on.length ? `<details class="ip-group" data-keep="${key}" ${state.open.has(key) || wrong && !state.open.has('-' + key) ? 'open' : ''}><summary>${esc(summary)}${wrong ? `<small>${plural(wrong, 'needs', 'need')} a look</small>` : ''}</summary>
        <div class="ip-table">${table(['Site','Stratum Relay','State','Version',''], rows(p, d))}</div></details>` : ''}</section>`;
  }

  function draw(root, d) {
    root.innerHTML = `<div class="ipam plugins">${state.note ? `<p class="alert" role="alert">${esc(state.note)}</p>` : ''}
      <p class="plugins-about">A plugin adds a feature to your Stratum Relays. Nothing has to be downloaded: it arrives and stays up to date with the Stratum Relay's own signed updates, and runs only at the sites you choose.</p>
      ${d.plugins.map(p => card(p, d)).join('')}</div>`;
    const bind = (query, run) => root.querySelectorAll(query).forEach(b => b.onclick = () => run(b));
    const plugin = key => d.plugins.find(p => p.key === key);
    bind('[data-go]', b => navigate(b.dataset.go));
    bind('[data-add]', b => choose(plugin(b.dataset.add), d));
    bind('[data-remove]', b => remove(plugin(b.dataset.remove)));
    bind('[data-drop]', b => remove(plugin(b.dataset.plugin), b.dataset.drop));
    root.querySelectorAll('[data-keep]').forEach(x => x.ontoggle = () => {
      const key = x.dataset.keep;
      state.open[x.open ? 'add' : 'delete'](key); state.open[x.open ? 'delete' : 'add']('-' + key);
    });
  }

  function choose(p, d) {
    const added = p.sites.some(s => s.on);
    if (!d.organization) {
      // An administrator of one site decides for that site.
      return add(p, p.sites[0].site);
    }
    // Nothing is chosen beforehand: a plugin never goes further than somebody meant.
    const every = p.everywhere;
    const count = s => d.connectors[s] ? plural(d.connectors[s], 'Stratum Relay') : 'no Stratum Relay yet';
    const form = panel(`${added ? 'Choose sites for' : 'Add'} ${p.name}`, `<p><b>Needs:</b> ${esc(p.needs)}</p>
      ${p.single ? '<p>Each site is on its own. New sites do not get it by themselves.</p>' : `<label class="inline plugin-where"><input type="radio" name="where" value="every" ${every ? 'checked' : ''}><span>Every site <small>Sites you add later get it too</small></span></label>
      <label class="inline plugin-where"><input type="radio" name="where" value="some" ${every ? '' : 'checked'}><span>Only the sites I choose</span></label>`}
      <div class="plugin-sites" ${every ? 'hidden' : ''}>${p.sites.map((s, i) => `<label class="inline"><input type="checkbox" name="s${i}" ${s.on ? 'checked' : ''}><span>${esc(s.site)} <small>${count(s.site)}</small></span></label>`).join('')}</div>
      ${p.trial ? trialChoice(p, added) : ''}
      <footer>${action(added ? 'Save' : 'Add', true)}</footer>`, async v => {
      const some = p.single || v.where === 'some', picked = p.sites.filter((s, i) => v['s' + i] === 'on');
      if (some && !picked.length) throw new Error(added ? 'Choose at least one site. To take it off all of them, use Remove.' : 'Choose at least one site.');
      await send({plugin:p.key, everywhere:!some, sites:some ? Object.fromEntries(picked.map(s => [s.site, true])) : {}, ...(v.trial === 'on' ? {trial:p.trial} : {})});
      $('guide').close(); again();
    });
    form.querySelectorAll('[name=where]').forEach(x => x.onchange = () => form.querySelector('.plugin-sites').hidden = x.value === 'every');
  }

  const trialChoice = (p, added) => `<label class="inline plugin-where"><input type="checkbox" name="trial"><span>Begin with a trial of ${plural(p.trial, 'day')} <small>${added ? 'For the sites you add now. ' : ''}Nothing is blocked yet. You see what would have been, and blocking begins by itself after that</small></span></label>`;
  function add(p, site) {
    panel(`Add ${p.name}`, `<p>${esc(p.line)}</p><p>${esc(p.needs)}</p>${p.trial ? trialChoice(p, false) : ''}<footer>${action('Add', true)}</footer>`,
      async v => { await send({plugin:p.key, sites:{[site]:true}, ...(v.trial === 'on' ? {trial:p.trial} : {})}); $('guide').close(); again() });
  }

  // A plugin on the Features tab of a connector (connector_features.js), for its site: Add
  // where it is off, and the plugin's own actions and Remove where it is on.
  async function feature(key, site, actions = []) {
    const p = (await api('plugins')).plugins.find(p => p.key === key), s = p?.sites.find(x => x.site === site);
    if (!s) return null;
    if (!s.on) return {badge:['pending','Off'], text:p.needs, actions:[['Add', () => add(p, site), true]]};
    const box = s.boxes.find(b => b.state === 'running') || s.boxes.find(b => b.state !== 'off') || s.boxes[0];
    return {badge:box ? BADGES[box.state] || BADGES.failed : BADGES.waiting, text:box?.text || '', actions:[...actions, ['Remove', () => remove(p, site)]]};
  }

  function remove(p, site) {
    panel(`Remove ${p.name}${site ? ` from ${site}` : ''}`, `<p>${site ? `It stops at ${esc(site)}` : 'It stops at every site'} within a minute. What it found and its settings stay, so you can add it again later.</p><footer>${action('Remove', true)}</footer>`,
      async () => { await send(site ? {plugin:p.key, sites:{[site]:false}} : {plugin:p.key, everywhere:false}); $('guide').close(); again() });
  }

  async function page(root, current) {
    let data;
    try { data = await api('plugins') }
    catch (error) {
      if (!current()) return;
      root.innerHTML = `<section class="panel">${empty('warning', 'This page is unavailable', error.message)}</section>`; root.pluginKey = null;
      return;
    }
    if (!current()) return;
    const key = JSON.stringify([state.note, data]);
    if (key === root.pluginKey && root.children.length) return;
    root.pluginKey = key;
    draw(root, data);
  }
  return {page, feature};
})();
operationsPages.plugins = pluginsView.page;
