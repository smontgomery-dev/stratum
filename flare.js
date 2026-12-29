'use strict';

// Stratum Flare (flare.py), a plugin: internet addresses that scan or attack one firewall,
// known to every firewall. Shows the list, what the own firewalls added, and for each site
// whether its firewall reports and whether it reads the list. Whose firewall reported an
// address reaches only platform administrators.
const flareView = (() => {
  const {esc} = opUI;
  const state = {note:''};
  const KINDS = {attack:['error', 'Attacker'], scan:['partial', 'Scanner']};
  const plural = (n, one, many = one + 's') => `${formatCount(n)} ${n === 1 ? one : many}`;
  const mono = value => `<span class="mono">${esc(value)}</span>`;
  const when = at => at ? `<span title="${esc(date(at))}">${ago(at)} ago</span>` : 'Never';
  const badge = ([tone, word]) => `<span class="badge ${tone}">${word}</span>`;
  const again = () => { $('operations-view').flareKey = null; return showOperation() };
  const DAY = 86400, now = () => Date.now() / 1000;

  const reports = l => !l.last || l.last < now() - DAY ? [['pending', 'No logs'], l.last ? `The last firewall log arrived ${ago(l.last)} ago.` : 'No firewall sends its logs to Stratum from this site.']
    : !l.blocked ? [['partial', 'No scans'], 'Logs arrive, but no blocked connection from the internet in 7 days. Let the firewall log what it denies.']
    : [['online', 'Reports'], `Last blocked connection from the internet ${ago(l.blocked)} ago.`];
  const reading = s => s.boxes.flatMap(b => b.readers.filter(r => r.lists.flare).map(r => ({address:r.address, at:r.lists.flare})));
  function blocks(s) {
    if (!s.connector) return [['pending', 'No Stratum Relay'], 'A firewall reads the list from a Stratum Relay at its site.'];
    const all = reading(s), fresh = all.filter(r => r.at > now() - DAY);
    if (fresh.length) return [['online', 'Reads the list'], fresh.map(r => `${r.address}, ${ago(r.at)} ago`).join('; ')];
    if (all.length) return [['partial', 'Stopped reading'], `Last read ${ago(Math.max(...all.map(r => r.at)))} ago.`];
    if (s.boxes.some(b => b.held.flare)) return [['partial', 'One step left'], 'The list is ready. Enter it on the firewall.'];
    return [['pending', 'Getting ready'], s.boxes.map(b => b.text).filter(Boolean)[0] || ''];
  }

  const cell = ([b, text]) => `${badge(b)}<small class="port-sub">${esc(text)}</small>`;
  function sitesPanel(d) {
    return `<section class="panel"><div class="panel-title"><h2>Your sites</h2><button type="button" data-plugins>Choose sites</button></div>
      <p class="wclient-meta">A site helps the others when its firewall sends logs with blocked connections, and is protected when its firewall reads the list and uses it in a rule.</p>
      <div class="ip-table">${table(['Site', 'Sees attackers', 'Blocks them', ''], d.sites.map(s => [esc(s.site), cell(reports(s.logs)), cell(blocks(s)),
        s.connector ? `<span class="op-row"><button type="button" class="link" data-steps="${esc(s.site)}">Set up the firewall</button></span>` : '']))}</div></section>`;
  }

  function minePanel(d) {
    const m = d.mine;
    return `<section class="panel"><div class="panel-title"><h2>Reported by your firewalls</h2></div>
      ${m.rows.length ? `<div class="ip-table">${table(['Address', 'Kind', 'Why', 'Site', 'Attempts', 'Last seen'], m.rows.map(x => [mono(x.address), badge(KINDS[x.kind]), x.why.map(esc).join(', '), x.sites.map(esc).join(', '), formatCount(x.tries), when(x.last)]))}</div>
        ${m.total > m.rows.length ? `<p class="wclient-meta">The latest ${formatCount(m.rows.length)} of ${formatCount(m.total)}.</p>` : ''}`
        : '<p class="wclient-meta">Nothing yet. Your firewalls still get what others report.</p>'}</section>`;
  }

  function listPanel(d) {
    const rows = d.listed.map(x => [mono(x.address), badge(KINDS[x.kind]), x.why.map(esc).join(', '), when(x.last),
      ...(d.platform ? [x.by.map(b => `${esc(b.organization)} › ${b.sites.map(esc).join(', ')}`).join('<br>'), `<span class="op-row"><button type="button" class="link" data-spare="${esc(x.address)}">Never list</button></span>`] : [])]);
    return `<section class="panel"><div class="panel-title"><h2>On the list now</h2><span class="muted">${d.platform ? 'only platform administrators see who reported' : 'from every site with Flare'}</span></div>
      ${rows.length ? `<div class="ip-table">${table(['Address', 'Kind', 'Why', 'Last seen', ...(d.platform ? ['Reported by', ''] : [])], rows)}</div>
        ${d.total > rows.length ? `<p class="wclient-meta">${formatCount(rows.length)} of ${formatCount(d.total)}, attackers first, then the latest scanners.${d.total > d.room ? ` The firewalls get the first ${formatCount(d.room)}.` : ''}</p>` : ''}`
        : `<p class="wclient-meta">${d.made ? 'No firewall reported a scan or an attack that counts.' : 'The first list is ready within a few minutes.'}</p>`}
      <p class="wclient-meta">An attacker leaves the list after 7 quiet days, a scanner after 2. Never listed: your sites' own addresses, addresses your people sign in from, services your devices use, big delivery networks and the allowlist of Threat intelligence.</p></section>`;
  }

  function draw(root, d) {
    const tile = (label, value) => `<div class="metric"><span>${label}</span><strong>${value}</strong></div>`;
    const guarded = d.sites.filter(s => reading(s).some(r => r.at > now() - DAY)).length;
    root.innerHTML = `<div class="ipam lan-threats flare">${d.enabled ? '' : `<section class="panel"><p class="alert" role="alert">Threat intelligence is turned off on this server, so Flare makes no list.</p></section>`}
      <section class="panel"><div class="wclient-stats">${tile('Attackers', formatCount(d.attackers))}${tile('Scanners', formatCount(d.scanners))}${tile('Reported by you', formatCount(d.mine.total))}${tile('Firewalls that read it', `${formatCount(guarded)} <small>of ${plural(d.sites.length, 'site')}</small>`)}</div>
        ${state.note ? `<p class="wclient-meta" role="alert">${esc(state.note)}</p>` : ''}
        <p class="wclient-meta">When one firewall sees a scan or an attack, every firewall with Flare gets the address. Nobody sees whose firewall it was.${d.failed ? ' The last update failed; Stratum tries again every few minutes.' : d.made ? ` Updated ${ago(d.made)} ago, every ${Math.round(d.every / 60)} minutes.` : ''}</p></section>
      ${sitesPanel(d)}${minePanel(d)}${listPanel(d)}</div>`;
    const bind = (query, run) => root.querySelectorAll(query).forEach(b => b.onclick = () => run(b));
    bind('[data-plugins]', () => navigate('plugins'));
    bind('[data-steps]', b => firewallFeeds.flare(d.sites.find(s => s.site === b.dataset.steps), d.labels));
    bind('[data-spare]', async b => {
      const address = b.dataset.spare;
      if (!confirm(`Never list ${address}?\n\nIt goes on the allowlist of Threat intelligence, so no list flags or blocks it at any client.`)) return;
      b.disabled = true;
      try {
        const {allow} = await api('threat-intel');
        await api('threat-intel/settings', {allow_ips:[...allow.ips, address]});
        state.note = '';
      } catch (error) { state.note = error.message }
      again();
    });
  }

  async function show(root, current) {
    let d;
    try { d = await api('flare') } catch (error) {
      if (!current()) return;
      root.innerHTML = `<section class="panel">${empty('warning', 'This page is unavailable', error.message)}</section>`; root.flareKey = null;
      return;
    }
    if (!current()) return;
    const key = JSON.stringify([state.note, d]);
    if (key === root.flareKey && root.children.length) return;
    root.flareKey = key;
    draw(root, d);
  }
  // One line on the Features tab of a connector (connector_features.js).
  connectorFeatures.add({key:'flare', page:'flare', name:'Stratum Flare', line:'What one firewall sees, every firewall knows.',
    async state(name) {
      if (!hasPlugin('flare', name)) return pluginsView.feature('flare', name);
      const d = await api('flare?site=' + encodeURIComponent(name)), s = d.sites.find(x => x.site === name);
      if (!s) return null;
      const [tone, text] = blocks(s);
      return {badge:tone, text, actions:s.connector ? [['Set up the firewall', () => firewallFeeds.flare(s, d.labels), !reading(s).length]] : []};
    }});
  return {page:show};
})();
operationsPages.flare = flareView.page;
