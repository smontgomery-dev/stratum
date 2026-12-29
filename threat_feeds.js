'use strict';

// Security › Threat intelligence (threat_feeds.py): every list of bad addresses, domains,
// web addresses, files and TLS fingerprints Stratum downloads, a box to look one thing up,
// and what on this network touched a list in the last 7 days. Lists are shared by every
// organization, so only a platform administrator switches them, saves keys or refreshes.
const threatIntelView = (() => {
  const {esc} = opUI;
  const state = {q:'', answer:null, asking:false, note:'', limit:50, weak:false, open:{}, dir:null, dirQ:'', dirState:''};
  const tones = {high:'error', medium:'partial', low:'muted'};
  const levels = {high:'High', medium:'Medium', low:'Context'};
  const plural = (n, one, many = one + 's') => `${formatCount(n)} ${n === 1 ? one : many}`;
  const mono = value => `<span class="mono">${esc(value)}</span>`;
  const when = at => at ? `<span title="${esc(date(at))}">${ago(at)} ago</span>` : 'Never';
  const again = () => { $('operations-view').threatKey = null; return showOperation() };
  const safe = url => /^https:\/\//.test(url || '') ? esc(url) : '#';
  const kinds = {outbound:'Connected to', inbound:'Reached from', lookup:'Looked up', vpn:'VPN sign-in from', own:'This site\'s own address', console:'Used Stratum from'};
  const via = {netflow:'flow records', dns:'DNS server agent', firewall:'firewall log'};
  const states = {
    ready:['', 'Up to date'], stale:['partial', 'Last copy in use'], error:['error', 'Not read'], pending:['muted', 'Waiting for the first download'],
    needs_key:['muted', 'Needs a key'], consent:['muted', 'Off'], disabled:['muted', 'Off'], off:['muted', 'Off on this server'],
  };

  // ------------------------------------------------------------ pieces

  const lists = items => items.map(l => `<span class="badge ${tones[l.severity]}" title="${esc(l.category)}${l.label ? ': ' + esc(l.label) : ''}">${esc(l.name)}</span>`).join(' ');

  function answer() {
    const a = state.answer;
    if (state.asking) return '<p class="wclient-meta">Looking…</p>';
    if (!a) return '';
    if (a.error) return `<p class="wclient-meta" role="alert">${esc(a.error)}</p>`;
    if (!a.listed) return `<div class="ti-answer"><b>${icon('check')}${mono(a.query)} is not on any list.</b><p>${a.note ? esc(a.note) : `Checked as ${esc(a.kind === 'address' ? 'an address' : 'a ' + a.kind)} against ${formatCount(a.indicators)} entries. Not listed does not prove it is safe: new threats take time to reach the lists.`}</p></div>`;
    const top = a.lists[0];
    return `<div class="ti-answer bad"><b>${icon('warning')}${mono(a.query)} is on ${plural(a.lists.length, 'list')}.</b>
      <p>Strongest: ${esc(top.category)} (${levels[top.severity].toLowerCase()}).${a.note ? ' ' + esc(a.note) : ''}</p>
      <div class="ip-table">${table(['List', 'What it means', 'Detail', 'Weight'], a.lists.map(l => [esc(l.name), esc(l.category), esc(l.label || '—'), `<span class="badge ${tones[l.severity]}">${levels[l.severity]}</span>`]))}</div></div>`;
  }

  function finder() {
    return `<section class="panel"><div class="panel-title"><h2>Look something up</h2></div>
      <form class="fwr-find ti-find" role="search"><input type="search" name="q" maxlength="600" aria-label="Address, domain, web address or file hash" placeholder="An IP address, a domain, a web address or a file hash" value="${esc(state.q)}" autocomplete="off" spellcheck="false"><button type="submit" class="primary">${icon('search')}Check</button></form>
      ${answer()}</section>`;
  }

  function seenPanel(seen) {
    if (!seen || !seen.enabled) return '';
    const all = seen.matches, rows = all.filter(m => state.weak || m.severity !== 'low'), shown = rows.slice(0, state.limit), weak = all.length - all.filter(m => m.severity !== 'low').length;
    const every = !$('site').value;
    const body = shown.length ? `<div class="ip-table">${table(['Who', ...(every ? ['Site'] : []), 'What happened', 'Listed as', 'Lists', 'Times', 'Last seen'], shown.map(m => [
      m.kind === 'vpn' || m.kind === 'console' || m.kind === 'own' ? esc(m.who) : `<button type="button" class="link mono" data-find="${esc(m.who)}">${esc(m.who || 'Unknown client')}</button>`,
      ...(every ? [esc(m.site || '—')] : []),
      `${kinds[m.kind] || esc(m.kind)} ${mono(m.indicator)}${m.port ? ` <small class="muted">${esc(m.port)}</small>` : ''}${m.via && m.via !== 'firewall' ? `<small class="port-sub">from ${via[m.via] || esc(m.via)}</small>` : ''}`,
      `<span class="badge ${tones[m.severity]}">${esc(m.category)}</span>`, lists(m.lists),
      `${formatCount(m.hits)}${m.blocked ? `<small class="port-sub">${m.blocked >= m.hits ? 'all blocked' : formatCount(m.blocked) + ' blocked'}</small>` : ''}`, when(m.last)]))}</div>`
      : `<p class="wclient-meta">${all.length ? 'Only matches on low-weight lists (scanners, Tor exits, brute force sources). They are context, not findings.' : 'Nothing on this network touched a listed address or domain in the last 7 days.'}</p>`;
    const c = seen.compared;
    const from = !c ? '' : `<p class="wclient-meta">Compared: addresses in firewall logs (${c.traffic ? 'newest ' + ago(c.traffic) + ' ago' : 'none arrived'}), names in firewall logs (${c.dns ? 'newest ' + ago(c.dns) + ' ago' : 'none arrived'}), and names from a DHCP/DNS agent (${c.agent ? 'newest ' + ago(c.agent) + ' ago' : 'none arrived'}).${c.dns || c.agent ? '' : ' Without names, a lookup of a bad domain cannot be found.'}</p>`;
    return `<section class="panel"><div class="panel-title"><h2>Seen on your network</h2><span class="muted">last 7 days</span></div>
      <p class="wclient-meta">Firewall logs, flow records, DNS lookups, VPN sign-ins and each site's own Internet address are compared with the lists. Strong matches also appear under Suspicious clients, where you can act on them.</p>
      ${from}${body}
      ${rows.length > shown.length ? `<p class="wclient-meta"><button type="button" class="link" data-more>Show more</button> ${formatCount(shown.length)} of ${formatCount(rows.length)} are shown.</p>` : ''}
      ${weak ? `<p class="wclient-meta"><label class="inline"><input type="checkbox" data-weak ${state.weak ? 'checked' : ''}> Also show ${plural(weak, 'match', 'matches')} on low-weight lists</label></p>` : ''}</section>`;
  }

  function holds(f, words) {
    const parts = Object.entries(f.kinds || {}).sort((a, b) => b[1] - a[1]).map(([k, n]) => `${formatCount(n)} ${words[k] || k}`);
    return parts.length ? parts.join(', ') : f.count === 0 ? 'Empty right now' : '—';
  }
  function sourceRows(d, feeds, sw) {
    return table(['List', 'Finds', 'Holds', 'State', 'Updated', 'Terms', ...(sw ? [''] : [])], feeds.map(f => {
      const [tone, label] = states[f.state] || ['muted', f.state];
      const on = !['consent', 'disabled'].includes(f.state);
      return [`<a href="${safe(f.info)}" target="_blank" rel="noopener noreferrer">${esc(f.name)}</a>`,
        `<span class="badge ${tones[f.severity]}" title="${f.guard ? 'Not a threat list. A site on it is never flagged as a whole.' : f.severity === 'low' ? 'Adds context to other findings. Never a finding alone.' : 'Raises a finding under Suspicious clients.'}">${esc(f.category)}</span>`,
        holds(f, d.kind_words), `<span class="badge ${tone}">${label}</span>${f.error ? `<small class="port-sub">${esc(f.error)}</small>` : ''}`,
        f.fetched ? `${when(f.fetched)}<small class="port-sub">every ${f.hours} hours</small>` : '—', esc(f.licence),
        ...(sw ? [f.state === 'off' ? '' : `<label class="inline"><input type="checkbox" data-feed="${esc(f.id)}" data-terms="${esc(f.terms)}" data-name="${esc(f.name)}" data-licence="${esc(f.licence)}" ${on ? 'checked' : ''}> Use</label>`] : [])];
    }));
  }
  function group(d, id, title, lead, feeds, sw, open) {
    if (!feeds.length) return '';
    const live = feeds.filter(f => ['ready', 'stale'].includes(f.state)).length;
    return `<details class="ip-group" data-group="${id}" ${(state.open[id] ?? open) ? 'open' : ''}><summary>${title} <b>${live} of ${feeds.length} in use</b></summary>
      <p class="wclient-meta">${lead}</p><div class="ip-table ti-sources">${sourceRows(d, feeds, sw)}</div></details>`;
  }

  function keyForm(d, id) {
    const k = d.keys[id];
    return `<form class="op-row" data-key="${id}_key"><label>${esc(k.name)} <input name="key" type="password" autocomplete="off" maxlength="100" ${k.env ? 'disabled' : ''}
      placeholder="${k.env ? `Set on the server (${esc(k.env_name)})` : k.saved ? 'Saved. Enter a new key to replace it.' : 'Paste the key'}"></label>
      ${k.env ? '' : `<button class="primary">Save key</button>${k.saved ? `<button type="button" data-remove-key="${id}_key">Remove key</button>` : ''}`}
      <a href="${safe(k.where)}" target="_blank" rel="noopener noreferrer">Get a free key</a></form>`;
  }
  function settings(d) {
    if (!platformAdmin || !d.enabled) return '';
    const vt = d.vt_key ? (d.vt ? `On: the most-reached public destinations are checked each refresh, ${formatCount(d.vt_checked)} answers kept. ${d.vt_minimum} or more engines must call one malicious.` : 'Key saved, lookups off.') : 'Not set up.';
    return `<details class="ip-group" data-group="settings" ${state.open.settings ? 'open' : ''}><summary>Keys and allowlist</summary>
      <div class="ti-settings">
      ${keyForm(d, 'abuse')}<p class="wclient-meta">Adds URLhaus, ThreatFox and MalwareBazaar. abuse.ch allows free use for non-profit purposes within fair limits. A business may need a paid plan from Spamhaus.</p>
      ${keyForm(d, 'abuseipdb')}<p class="wclient-meta">Adds the 10,000 addresses most reported for abuse. The free plan allows 5 downloads a day, and Stratum makes one.</p>
      ${keyForm(d, 'otx')}<p class="wclient-meta">Adds the indicators in the AlienVault OTX pulses your account follows. Anyone can publish a pulse, so these only add context to other findings.</p>
      <form class="op-row" data-key="vt_key"><label>VirusTotal API key <input name="key" type="password" autocomplete="off" maxlength="100" ${d.vt_key_env ? 'disabled' : ''}
        placeholder="${d.vt_key_env ? 'Set on the server (STRATUM_VIRUSTOTAL_KEY)' : d.vt_key ? 'Saved. Enter a new key to replace it.' : 'Optional'}"></label>
        ${d.vt_key_env ? '' : `<button class="primary">Save key</button>${d.vt_key ? '<button type="button" data-remove-key="vt_key">Remove key</button>' : ''}`}
        ${d.vt_key ? `<label class="inline"><input type="checkbox" data-vt ${d.vt ? 'checked' : ''}> Look up top destinations</label>` : ''}</form>
      <p class="wclient-meta">VirusTotal: ${esc(vt)}${d.vt_error ? ' ' + esc(d.vt_error) : ''} Unlike the lists, this sends the public addresses and domains your clients reach most to VirusTotal (never a client or a site). VirusTotal's free key is not allowed in commercial products.</p>
      <form class="ti-allow" data-allow><label>Never match these domains (one per line, subdomains included)<textarea name="domains" rows="4" spellcheck="false" placeholder="partner.example.com">${esc(d.allow.domains.join('\n'))}</textarea></label>
        <label>Never match these addresses or networks<textarea name="ips" rows="4" spellcheck="false" placeholder="203.0.113.0/24">${esc(d.allow.ips.join('\n'))}</textarea></label>
        <div><button class="primary">Save allowlist</button></div></form>
      </div></details>`;
  }

  function sources(d) {
    const sw = platformAdmin && d.enabled;
    const free = d.feeds.filter(f => f.terms === 'free' && !f.needs), keyed = d.feeds.filter(f => f.needs), limited = d.feeds.filter(f => f.terms !== 'free' && !f.needs);
    const failing = d.feeds.filter(f => ['error', 'stale'].includes(f.state)).length;
    return `<section class="panel"><div class="panel-title"><h2>Sources</h2>${sw ? `<button type="button" data-refresh ${d.running || d.pending ? 'disabled' : ''}>${d.running ? 'Refreshing…' : d.pending ? 'Refresh queued' : 'Refresh now'}</button>` : ''}</div>
      ${state.note ? `<p class="wclient-meta" role="alert">${esc(state.note)}</p>` : ''}
      ${d.failed ? `<p class="wclient-meta" role="alert">${esc(d.failed)}</p>` : ''}
      ${failing ? `<p class="wclient-meta">${icon('warning')} ${plural(failing, 'list')} could not be read at the last try. Stratum tries again every hour and keeps the last good copy for 30 days.</p>` : ''}
      ${group(d, 'free', 'Free for anyone', 'Used unless you switch one off. Stratum downloads each list by itself and never sends anything about your network.', free, sw, true)}
      ${group(d, 'keyed', 'Free with an account key', 'These start once their key is saved under Keys and allowlist.', keyed, sw, true)}
      ${group(d, 'limited', 'Not for commercial use', 'Their publishers allow private or non-profit use only, or want to be asked first. They stay off until a platform administrator decides the terms fit this installation.', limited, sw, false)}
      ${settings(d)}
      <p class="fwr-foot">${esc(d.credit)}</p></section>`;
  }

  // Every source anyone named: the ones Stratum reads, and the reason for each one it does not.
  const dirTones = {in_use:'', builtin:'', vt:'muted', cves:'', rules:'', covered:'muted', off:'muted', needs_key:'partial', consent:'partial'};
  function directory(dir) {
    if (!dir) return '';
    const find = state.dirQ.trim().toLowerCase();
    const fits = e => (!state.dirState || e.state === state.dirState) && (!find || [e.name, e.id, e.what, e.note, e.link, dir.groups[e.group]].some(v => v && v.toLowerCase().includes(find)));
    const row = e => [`<a href="${safe(e.link)}" target="_blank" rel="noopener noreferrer">${esc(e.name || e.link.replace(/^https:\/\//, ''))}</a>${e.what ? `<small class="port-sub">${esc(e.what)}</small>` : ''}`,
      esc(e.group ? dir.groups[e.group] || e.group : e.format || ''), `<span class="badge ${dirTones[e.state] ?? 'muted'}">${esc(e.state_name)}</span>`, esc(e.note)];
    const main = dir.sources.filter(fits), misp = dir.misp.filter(fits);
    const used = dir.counts.in_use || 0;
    const order = Object.keys(dir.states).filter(k => dir.sources.some(e => e.state === k) || dir.misp.some(e => e.state === k));
    return `<section class="panel"><details class="ip-group ti-dir" data-group="directory" ${state.open.directory ? 'open' : ''}><summary>Every known source <b>${formatCount(dir.sources.length)} sources, ${formatCount(used)} read as lists</b></summary>
      <p class="wclient-meta">The full catalog of threat intelligence sources, checked against each publisher on ${esc(dir.reviewed)}. Stratum reads the ones whose terms allow it. Each of the others shows why not: it costs money, needs an account, sends your data to another company, or has nothing Stratum could compare.</p>
      <form class="fwr-find ti-dirfind" role="search"><label>State <select name="state">${opUI.options([['', 'All'], ...order.map(k => [k, dir.states[k]])], state.dirState)}</select></label><input type="search" name="q" maxlength="80" aria-label="Search sources" placeholder="Name, kind or reason" value="${esc(state.dirQ)}"><button type="submit">${icon('search')}Search</button></form>
      ${main.length ? `<div class="ip-table">${table(['Source', 'Kind', 'State', 'Why'], main.map(row))}</div>` : '<p class="wclient-meta">No source matches.</p>'}
      ${misp.length ? `<h3 class="ti-sub">MISP default feeds <small>${formatCount(misp.length)} of ${formatCount(dir.misp.length)}</small></h3><div class="ip-table">${table(['Feed', 'Format', 'State', 'Why'], misp.map(row))}</div>
      <p class="fwr-foot">${esc(dir.misp_attribution)}</p>` : ''}</details></section>`;
  }

  function draw(root, d, seen, feeds, fakes = state.fakes) {
    state.fakes = fakes;
    const using = d.feeds.filter(f => ['ready', 'stale'].includes(f.state)).length, k = d.kinds || {};
    const tile = (label, value, bad) => `<div class="metric ${bad ? 'weak' : ''}"><span>${label}</span><strong>${formatCount(value)}</strong></div>`;
    root.innerHTML = `<div class="ipam lan-threats ti">${!d.enabled ? `<section class="panel">${empty('shield', 'Threat intelligence is turned off on this server', 'STRATUM_THREAT_INTEL=0 or STRATUM_THREAT_FEEDS=0 is set, so Stratum downloads no lists and matches nothing.')}</section>` : `
      <section class="panel"><div class="wclient-stats">${tile('Lists in use', using)}${tile('Addresses and networks', (k.ip || 0) + (k.cidr || 0))}${tile('Domains', k.domain || 0)}${tile('Web addresses', k.url || 0)}${tile('Files and TLS fingerprints', (k.sha256 || 0) + (k.sha1 || 0) + (k.md5 || 0) + (k.cert || 0) + (k.ja3 || 0))}${seen && seen.enabled ? tile('Strong matches, 7 days', seen.strong, seen.strong) : ''}</div>
        <p class="wclient-meta">${d.finished ? `Last checked for updates ${ago(d.finished)} ago.` : 'The first download starts within a minute.'} Each list is read again on its own schedule, at most every ${d.hours} hours.</p></section>
      ${finder()}${seenPanel(seen)}${firewallFeeds.html(feeds)}${lookalikeDomains.html(fakes)}`}${sources(d)}${directory(state.dir)}</div>`;
    firewallFeeds.bind(root, feeds);
    lookalikeDomains.bind(root, fakes);
    const on = (query, run) => root.querySelectorAll(query).forEach(b => b.onclick = () => run(b));
    const save = async body => { try { await api('threat-intel/settings', body); state.note = '' } catch (error) { state.note = error.message } again() };
    root.querySelectorAll('[data-group]').forEach(g => g.ontoggle = () => { state.open[g.dataset.group] = g.open });
    root.querySelectorAll('.ti-find').forEach(f => f.onsubmit = async e => {
      e.preventDefault();
      state.q = f.elements.q.value.trim();
      if (!state.q) { state.answer = null; return draw(root, d, seen, feeds) }
      state.asking = true; draw(root, d, seen, feeds);
      try { state.answer = await api('threat-intel/lookup?q=' + encodeURIComponent(state.q)) } catch (error) { state.answer = {error:error.message} }
      state.asking = false; draw(root, d, seen, feeds);
    });
    on('[data-find]', b => { if (typeof netSearch !== 'undefined') netSearch.open(b.dataset.find) });
    on('[data-more]', () => { state.limit += 100; draw(root, d, seen, feeds) });
    root.querySelectorAll('.ti-dirfind').forEach(f => {
      f.onsubmit = e => { e.preventDefault(); state.dirQ = f.elements.q.value; state.dirState = f.elements.state.value; draw(root, d, seen, feeds) };
      f.elements.state.onchange = () => f.requestSubmit();
    });
    root.querySelectorAll('[data-weak]').forEach(b => b.onchange = () => { state.weak = b.checked; state.limit = 50; draw(root, d, seen, feeds) });
    on('[data-refresh]', async b => {
      b.disabled = true;
      try { await api('threat-intel/refresh', {}); b.textContent = 'Refresh queued' } catch (error) { state.note = error.message; again() }
    });
    root.querySelectorAll('[data-feed]').forEach(box => box.onchange = () => {
      if (box.checked && box.dataset.terms !== 'free'
        && !confirm(`${box.dataset.name} is not free for commercial use.\n\nIts terms: ${box.dataset.licence}.\n\nTurn it on only if this installation is private or non-profit, or the publisher agreed. Your decision is written to the audit log.`)) { box.checked = false; return }
      save({use:{[box.dataset.feed]:box.checked}});
    });
    root.querySelectorAll('form[data-key]').forEach(f => f.onsubmit = e => { e.preventDefault(); const key = f.elements.key.value.trim(); if (key) save({[f.dataset.key]:key}) });
    on('[data-remove-key]', b => save({[b.dataset.removeKey]:''}));
    root.querySelectorAll('[data-vt]').forEach(b => b.onchange = () => save({vt:b.checked}));
    root.querySelectorAll('form[data-allow]').forEach(f => f.onsubmit = e => {
      e.preventDefault();
      const lines = text => text.split(/[\s,]+/).map(v => v.trim()).filter(Boolean);
      save({allow_domains:lines(f.elements.domains.value), allow_ips:lines(f.elements.ips.value)});
    });
  }

  async function show(root, current) {
    let d, seen, feeds, fakes;
    try {
      [d, seen, state.dir, feeds, fakes] = await Promise.all([api('threat-intel'), api('threat-intel/seen?site=' + encodeURIComponent($('site').value)).catch(() => null), api('threat-intel/directory').catch(() => state.dir), firewallFeeds.load(), lookalikeDomains.load()]);
    } catch (error) {
      if (!current()) return;
      root.innerHTML = `<section class="panel">${empty('warning', 'This page is unavailable', error.message)}</section>`; root.threatKey = null;
      return;
    }
    if (!current()) return;
    const key = JSON.stringify([platformAdmin, state.note, $('site').value, d, seen, feeds, lookalikeDomains.key(fakes), state.dir?.counts]);
    if (key === root.threatKey && root.children.length) return;
    // Do not redraw under somebody who is typing a key or the allowlist.
    if (root.threatKey && root.contains(document.activeElement) && ['INPUT', 'TEXTAREA'].includes(document.activeElement.tagName) && !state.note) return;
    root.threatKey = key;
    draw(root, d, seen, feeds, fakes);
  }
  const focus = () => { state.limit = 1000; $('operations-view').threatKey = null };
  return {page:show, focus};
})();
operationsPages.threatintel = threatIntelView.page;
