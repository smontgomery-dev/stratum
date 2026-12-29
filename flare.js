'use strict';

// Stratum Flare (flare.py), a plugin: internet addresses that scan or attack one firewall,
// known to every firewall. Shows the list, what the own firewalls added, and for each site
// whether its firewall reports and whether it reads the list. Whose firewall reported an
// address reaches only platform administrators.
const flareView = (() => {
  const {esc, panel, action} = opUI;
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
  const reading = s => [...s.boxes.flatMap(b => b.readers.filter(r => r.lists.flare).map(r => ({address:r.address, at:r.lists.flare}))),
    ...(s.link?.read ? [{address:s.link.reader, at:s.link.read}] : [])];
  function blocks(s) {
    const all = reading(s), fresh = all.filter(r => r.at > now() - DAY);
    if (fresh.length) return [['online', 'Reads the list'], fresh.map(r => `${r.address}, ${ago(r.at)} ago`).join('; ')];
    if (all.length) return [['partial', 'Stopped reading'], `Last read ${ago(Math.max(...all.map(r => r.at)))} ago.`];
    if (!s.connector && !s.link) return [['pending', 'Not set up'], state.direct ? 'The firewall can read the list straight from Stratum.' : 'A firewall reads the list from a Stratum Relay at its site.'];
    if (s.link || s.boxes.some(b => b.held.flare)) return [['partial', 'One step left'], 'The list is ready. Enter it on the firewall.'];
    return [['pending', 'Getting ready'], s.boxes.map(b => b.text).filter(Boolean)[0] || ''];
  }

  const cell = ([b, text]) => `${badge(b)}<small class="port-sub">${esc(text)}</small>`;
  function sitesPanel(d) {
    return `<section class="panel"><div class="panel-title"><h2>Your sites</h2><button type="button" data-plugins>Choose sites</button></div>
      <p class="wclient-meta">A site helps the others when its firewall sends logs with blocked connections, and is protected when its firewall reads the list and uses it in a rule.</p>
      <div class="ip-table">${table(['Site', 'Sees attackers', 'Blocks them', ''], d.sites.map(s => [esc(s.site), cell(reports(s.logs)), cell(blocks(s)),
        s.connector || s.link || d.direct ? `<span class="op-row"><button type="button" class="link" data-steps="${esc(s.site)}">Set up the firewall</button></span>` : '']))}</div></section>`;
  }

  // A site without a Stratum Relay: its firewall reads the list from this server, at an
  // address that is the secret itself (flare_link.py).
  function direct(s, labels) {
    const change = async enabled => {
      const {base} = await api('flare/link', {site:s.site, enabled});
      $('guide').close(); again();
      if (base) firewallFeeds.flare({...s, direct:true, boxes:[{name:'Stratum', address:'', url:base, held:{flare:true}}]}, labels);
    };
    panel(`Set up the firewall · ${s.site}`, `<p>This site has no Stratum Relay, so its firewall reads the list from Stratum over the internet, at a secret address made for this site only.</p>
      ${s.link ? `<p>It has had an address since ${esc(date(s.link.created))}, made by ${esc(s.link.actor)}. ${s.link.read ? `Last read ${ago(s.link.read)} ago from ${mono(s.link.reader)}.` : 'Nobody has read it yet.'} Stratum showed it once and cannot show it again. <b>A new one ends the old one</b>, so the firewall then needs the new one.</p>` : ''}
      <p><small>Whoever has the address can read the list: internet addresses that scan or attack, without any client or site. Keep it to the firewall's settings.</small></p>
      <footer>${s.link ? '<button type="button" data-end>Remove the address</button>' : ''}${action(s.link ? 'Make a new address' : 'Make the address', true)}</footer>`, () => change(true));
    const end = $('guide').querySelector('[data-end]');
    if (end) end.onclick = async () => {
      if (!confirm(`Remove the address of ${s.site}?\n\nIts firewall keeps blocking with its last copy until you remove the list from its rules.`)) return;
      end.disabled = true;
      try { await change(false) } catch (error) { end.disabled = false; end.textContent = error.message }
    };
  }
  const byHand = (s, d) => s.connector ? firewallFeeds.flare(s, d.labels) : direct(s, d.labels);
  const setup = (s, d) => s.fortigates.length ? choose(s, d) : byHand(s, d);

  // A FortiGate that Stratum manages: Stratum makes the list and the rules over its API,
  // after a review of every change (flare_fortigate.py).
  const PARTS = {list:'The list', inbound:'Inbound', outbound:'Outbound', local:'The FortiGate itself'};
  const MARKS = {ready:['ok', 'check', 'Ready'], change:['change', 'edit', 'Will change'], done:['ok', 'check', 'Done'], skip:['skip', 'dots', 'Left as it is'], fail:['fail', 'warning', 'Problem']};
  const parts = lines => `<ul class="test-steps">${lines.map(x => { const [tone, image, said] = MARKS[x.state];
    return `<li data-state="${tone}">${icon(image)}<div><b>${PARTS[x.part]}</b><span class="guide-sr">${said}</span><p>${esc(x.detail)}</p></div></li>` }).join('')}</ul>`;
  const bindHand = (s, d) => $('guide').querySelectorAll('[data-hand]').forEach(b => b.onclick = () => { $('guide').close(); byHand(s, d) });
  function choose(s, d) {
    panel(`Set up the firewall · ${s.site}`, `<p>Stratum can set this up on ${s.fortigates.length > 1 ? 'a' : 'the'} FortiGate itself: it adds the list, and rules that block these addresses inbound, outbound and at the FortiGate's own VPN and sign-in pages. You see every change before it is made.</p>
      <label>FortiGate<select name="device">${s.fortigates.map(f => `<option value="${esc(f.id)}">${esc(f.name)}</option>`).join('')}</select></label>
      <footer><button type="button" data-hand>Steps by hand</button><button type="button" data-remove>Remove Flare from it</button>${action('Check the FortiGate', true)}</footer>`,
      v => review(s, d, v.device, false));
    bindHand(s, d);
    const remove = $('guide').querySelector('[data-remove]');
    remove.onclick = async () => { remove.disabled = true; remove.textContent = 'Reading the FortiGate…'; await review(s, d, $('guide').querySelector('[name=device]').value, true) };
  }
  async function review(s, d, device, remove) {
    const name = s.fortigates.find(f => f.id === device).name, title = `${remove ? 'Remove Stratum Flare' : 'Block with Stratum Flare'} · ${name}`;
    let found;
    try { found = await api('flare/fortigate', {device, remove}) } catch (error) { found = {error:error.message} }
    if (found.error) return trouble(s, d, title, found);
    const work = found.lines.some(x => x.state === 'change');
    panel(title, `<p>${!work ? 'There is nothing to change.' : 'Nothing has been changed yet. Stratum makes these changes on the FortiGate:'}</p>${parts(found.lines)}
      ${work ? `<p><small>${remove ? 'The firewall then lets these addresses through again.' : 'Every change is read back, and all are taken back if one fails. Your own rules stay as they are. Rules for any interface end the view <b>Interface Pair</b> of the policy list; the view <b>By Sequence</b> shows them all.'}</small></p>` : ''}
      <footer>${work ? action(remove ? 'Remove it' : 'Make these changes', true) : ''}</footer>`,
      async () => {
        const made = await api('flare/fortigate', {device, remove, approve:found.approve});
        again();
        if (made.error) return trouble(s, d, title, made);
        panel(title, `<p>${remove ? 'Removed.' : 'Done. The FortiGate reads the list within about 5 minutes and blocks from then on.'}</p>${parts(made.lines)}`, null);
      });
  }
  function trouble(s, d, title, found) {
    panel(title, `<p class="alert" role="alert">${esc(found.error)}</p>${found.rights ? `<details><summary>The API key may not change policies</summary><p>A key that Stratum's own setup made can read policies and not change them. To let Stratum make these rules, paste this in the FortiGate's CLI as a super administrator:</p><div class="cap-command"><pre>${esc(found.rights)}</pre></div></details>` : ''}
      <footer><button type="button" data-hand>Steps by hand</button></footer>`, null);
    bindHand(s, d);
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
    state.direct = d.direct;
    const tile = (label, value) => `<div class="metric"><span>${label}</span><strong>${value}</strong></div>`;
    const guarded = d.sites.filter(s => reading(s).some(r => r.at > now() - DAY)).length;
    root.innerHTML = `<div class="ipam lan-threats flare">${d.enabled ? '' : `<section class="panel"><p class="alert" role="alert">Threat intelligence is turned off on this server, so Flare makes no list.</p></section>`}
      <section class="panel"><div class="wclient-stats">${tile('Attackers', formatCount(d.attackers))}${tile('Scanners', formatCount(d.scanners))}${tile('Reported by you', formatCount(d.mine.total))}${tile('Firewalls that read it', `${formatCount(guarded)} <small>of ${plural(d.sites.length, 'site')}</small>`)}</div>
        ${state.note ? `<p class="wclient-meta" role="alert">${esc(state.note)}</p>` : ''}
        <p class="wclient-meta">When one firewall sees a scan or an attack, every firewall with Flare gets the address. Nobody sees whose firewall it was.${d.failed ? ' The last update failed; Stratum tries again every few minutes.' : d.made ? ` Updated ${ago(d.made)} ago, every ${Math.round(d.every / 60)} minutes.` : ''}</p></section>
      ${sitesPanel(d)}${minePanel(d)}${listPanel(d)}</div>`;
    const bind = (query, run) => root.querySelectorAll(query).forEach(b => b.onclick = () => run(b));
    bind('[data-plugins]', () => navigate('plugins'));
    bind('[data-steps]', b => setup(d.sites.find(s => s.site === b.dataset.steps), d));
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
      state.direct = d.direct;
      const [tone, text] = blocks(s);
      return {badge:tone, text, actions:s.connector ? [['Set up the firewall', () => setup(s, d), !reading(s).length]] : []};
    }});
  return {page:show};
})();
operationsPages.flare = flareView.page;
