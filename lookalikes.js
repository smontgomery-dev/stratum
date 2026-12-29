'use strict';

// "Lookalike domains" on Security › Threat intelligence (lookalikes.py): the clients' own
// domains Stratum watches, the names that imitate them in the public certificate records, and
// what an administrator said about each. threat_feeds.js shows this panel to administrators.
const lookalikeDomains = (() => {
  const {esc, panel, action, options} = opUI;
  const TONES = {high:['error', 'High'], medium:['partial', 'Medium'], low:['muted', 'Background']};
  const STATES = {handled:'Handled', harmless:'Harmless', ours:'Ours'};
  const mono = value => `<span class="mono">${esc(value)}</span>`;
  const plural = (n, one, many = one + 's') => `${formatCount(n)} ${n === 1 ? one : many}`;
  const when = at => at ? `<span title="${esc(date(at))}">${ago(at)} ago</span>` : 'Never';
  const again = () => { $('operations-view').threatKey = null; return showOperation() };
  const size = n => n >= 1e9 ? `${(n / 1e9).toFixed(1)} GB` : `${Math.max(1, Math.round(n / 1e6))} MB`;
  const state = {note:'', open:{}};

  function reading(d) {
    const r = d.reading, live = r.logs.filter(x => !x.error), bad = r.logs.filter(x => x.error);
    const missed = Math.max(0, ...r.logs.map(x => x.missed)), late = Math.max(0, ...r.logs.map(x => x.behind));
    if (!r.enabled) return ['stale', 'Off', 'Reading the certificate records is turned off on this server.'];
    if (r.error) return ['error', 'Not reading', `The list of certificate logs could not be read. ${r.error} Stratum tries again every 15 minutes.`];
    if (!r.logs.length && r.unreached) return ['error', 'Not reading', 'No certificate log could be reached from this server. If a firewall limits what it may open, see the guide on lookalike domains for the addresses.'];
    if (!r.logs.length) return ['pending', 'Starting', 'The first look at the certificate records starts within a minute.'];
    if (!live.length) return ['error', 'Not reading', `No certificate log could be read. ${bad[0].error}`];
    const text = [`${formatCount(r.certificates)} new certificates compared today (UTC), ${size(r.bytes)} downloaded${r.bytes_day ? `, ${size(r.bytes_day)} the day before` : ''}.`,
      bad.length ? `${bad.map(x => `${x.name}: ${x.error}`).join(' ')} Stratum tries again every minute.` : '',
      late > 1e6 ? 'Stratum is catching up after a pause.' : '',
      missed ? `After a long pause ${formatCount(missed)} certificates of one log were left out.` : ''].filter(Boolean).join(' ');
    return bad.length || late > 1e6 ? ['partial', 'Partly reading', text] : ['online', 'Reading', text];
  }

  const buttons = f => f.state === 'open'
    ? `<button type="button" data-fake="handled">Handled</button><button type="button" data-fake="harmless">Harmless</button><button type="button" data-fake="ours">Ours</button>`
    : `<span class="badge muted" title="${esc(`${f.actor}, ${date(f.decided)}`)}">${STATES[f.state]}</span><button type="button" data-fake="open">Undo</button>`;
  const cells = f => [`${mono(f.telling)}${f.readable ? `<small class="port-sub">browsers may show ${esc(f.readable)}</small>` : ''}`,
    `<span class="badge ${TONES[f.severity][0]}">${TONES[f.severity][1]}</span>`,
    `${esc(f.why)}<small class="port-sub">imitates ${esc(f.domain)}</small>`,
    `${when(f.last)}${f.last - f.first > 86400 ? `<small class="port-sub">first ${ago(f.first)} ago</small>` : ''}`,
    `<span class="row-actions" data-watch="${esc(f.watch)}" data-name="${esc(f.name)}">${buttons(f)}</span>`];
  const rows = list => `<div class="ip-table">${table(['Name', 'Weight', 'Why', 'Last certificate', ''], list.map(cells))}</div>`;
  const more = (s, id, title, list) => !list.length ? '' : `<details class="ip-group" data-fakes="${esc(s.site)}|${id}" ${state.open[`${s.site}|${id}`] ? 'open' : ''}><summary>${title} <b>${formatCount(list.length)}</b></summary>${rows(list)}</details>`;

  function block(s) {
    const found = s.found.filter(f => f.state === 'open' && f.severity !== 'low');
    const weak = s.found.filter(f => f.state === 'open' && f.severity === 'low'), done = s.found.filter(f => f.state !== 'open');
    const domains = s.domains.map(x => `<span class="fake-domain">${mono(x.domain)}<button type="button" class="link" data-unwatch="${esc(x.id)}" aria-label="Stop watching ${esc(x.domain)}">Remove</button></span>`).join('');
    return `<article class="flow-site"><div class="op-row"><b>${esc(s.site)}</b>${found.length ? `<span class="badge ${found.some(f => f.severity === 'high') ? 'error' : 'partial'}">${plural(found.length, 'lookalike')}</span>` : s.domains.length ? '<span class="badge online">None open</span>' : ''}${domains}<button type="button" data-watch-add="${esc(s.site)}">Add a domain</button></div>
      ${found.length ? rows(found) : ''}
      ${s.domains.length && !s.alerts.on.length ? '<p>No alert is sent for this site. Choose <b>lookalike</b> alerts under Alerts.</p>' : ''}
      ${more(s, 'weak', 'Only hold the name', weak)}${more(s, 'done', 'Already filed', done)}</article>`;
  }

  function html(d) {
    if (!d) return '';
    const watched = d.sites.filter(s => s.domains.length), any = watched.length;
    const [tone, word, text] = reading(d);
    // One line for the sites without a domain, not a block each.
    const rest = d.sites.length - any;
    return `<section class="panel" id="lookalikes"><div class="panel-title"><h2>Lookalike domains</h2>${any ? `<span class="badge ${tone}">${word}</span>` : ''}${d.sites.length && (!any || rest) ? '<button type="button" class="primary" data-watch-add="">Add a domain</button>' : ''}</div>
      <p class="wclient-meta">Stratum warns you when somebody gets a certificate for a name that imitates a client's domain, often the first step of phishing. It downloads the names of all new certificates and compares them here, so no outside service learns which client you watch.</p>
      ${any ? `<p class="wclient-meta">${esc(text)}</p>` : '<p class="wclient-meta">No domain is watched yet. Reading starts with the first one and downloads the names of every new certificate, day and night.</p>'}
      ${state.note ? `<p class="wclient-meta" role="alert">${esc(state.note)}</p>` : ''}
      ${watched.map(block).join('')}
      ${any && d.sites.some(s => s.found.length) ? '<p class="wclient-meta">A lookalike is not always hostile. If it is: block the name in your mail filter and firewall, warn the client, and report it to the registrar.</p>' : ''}</section>`;
  }

  function add(d, name) {
    const site = name || $('site').value || d.sites[0].site;
    // The console shows one site at a time. The choice is for a view of several.
    const one = d.sites.length === 1;
    panel(`Watch a client's domain${one ? ` · ${site}` : ''}`, `<label ${one ? 'hidden' : ''}>Site<select name="site">${options(d.sites.map(s => [s.site, s.site]), site)}</select><small>Its administrators see the lookalikes and get the alerts.</small></label>
      <label>Domains<textarea name="domains" rows="4" maxlength="4000" required spellcheck="false" autocapitalize="none" placeholder="example.com"></textarea><small>One per line. Enter every domain this client owns, so that none counts as an imitation of another.</small></label>
      <label class="inline" data-alert><input type="checkbox" name="alert" checked><span>Also send alerts for serious lookalikes, the way this site sends its other alerts</span></label>
      <p><small>Stratum sees certificates from now on. A lookalike that already has one shows when it is renewed, usually within three months.</small></p>
      <footer>${action('Watch', true)}</footer>`,
      async v => {
        const domains = v.domains.split(/[\s,;]+/).filter(Boolean);
        if (!domains.length) throw new Error('Enter at least one domain.');
        await api('lookalikes/watch', {site:v.site, domains, alert:v.alert === 'on'});
        $('guide').close(); state.note = ''; again();
      });
    const form = $('guide'), select = form.querySelector('[name=site]');
    const fit = () => {
      const ways = d.sites.find(s => s.site === select.value).alerts;
      form.querySelector('[data-alert]').hidden = !ways.ready.length || !!ways.on.length;
    };
    select.onchange = fit; fit();
  }

  function remove(x) {
    panel(`Stop watching ${x.domain}`, '<p>What was found for it, and what you filed, is deleted.</p><footer>' + action('Stop watching', true) + '</footer>',
      async () => { await api('lookalikes/remove', {watch:x.id}); $('guide').close(); again() });
  }

  function bind(root, d) {
    if (!d) return;
    root.querySelectorAll('[data-watch-add]').forEach(b => b.onclick = () => add(d, b.dataset.watchAdd));
    root.querySelectorAll('[data-unwatch]').forEach(b => b.onclick = () => remove(d.sites.flatMap(s => s.domains).find(x => x.id === b.dataset.unwatch)));
    root.querySelectorAll('[data-fakes]').forEach(g => g.ontoggle = () => { state.open[g.dataset.fakes] = g.open });
    root.querySelectorAll('[data-fake]').forEach(b => b.onclick = async () => {
      const {watch, name} = b.parentElement.dataset;
      b.disabled = true;
      try { await api('lookalikes/decide', {watch, name, state:b.dataset.fake}); state.note = '' } catch (error) { state.note = error.message }
      securityOverview.stale();
      again();
    });
  }

  const load = () => currentUser?.role === 'admin' ? api('lookalikes?site=' + encodeURIComponent($('site').value)).catch(() => null) : null;
  // What makes the page draw again: not the counters, which move every minute.
  const key = d => d && [state.note, d.sites, reading(d).slice(0, 2)];
  return {load, html, bind, key};
})();
