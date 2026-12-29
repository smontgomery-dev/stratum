'use strict';

// Stratum Flare (flare.py), a plugin: internet addresses that scan or attack one firewall,
// known to every firewall. Shows the list, what the own firewalls added, and for each site
// whether its firewall reports and whether it reads the list. Counts what listed addresses
// tried since (flare_hits.py), and takes one off as a false positive. Whose firewall reported an
// address reaches only platform administrators.
const flareView = (() => {
  const {esc, panel, action} = opUI;
  const state = {note:'', days:7, q:'', level:'', show:'listed', page:0};
  const KINDS = {attack:['error', 'Attacker'], scan:['partial', 'Scanner']};
  const plural = (n, one, many = one + 's') => `${formatCount(n)} ${n === 1 ? one : many}`;
  const address = value => `<button type="button" class="link mono" data-address="${esc(value)}">${esc(value)}</button>`;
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
  const kept = s => [...s.unifi, ...s.meraki].filter(m => m.written && !m.error);
  function blocks(s) {
    const written = [...s.unifi, ...s.meraki];
    if (written.length) {
      const bad = written.find(m => m.error);
      if (bad) return [['error', 'Not renewed'], `${bad.name}: ${bad.error}`];
      return [['online', s.unifi.length ? 'In and out' : 'Outbound only'], written.map(m => `${m.name}: ${formatCount(m.items)} addresses`).join('; ')];
    }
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
      <p class="wclient-meta">Each site is on its own: it takes part only where you turned Flare on, and its settings change nothing at another site. A site helps the others when its firewall sends logs with blocked connections, and is protected when its firewall reads the list and uses it in a rule.</p>
      <div class="ip-table">${table(['Site', 'Sees attackers', 'Blocks them', 'Its settings', ''], d.sites.map(s => [esc(s.site), cell(reports(s.logs)), cell(blocks(s)),
        `${s.trial?.on ? `${badge(['partial', 'Trial'])} Blocks nothing until ${esc(date(s.trial.until))}<small class="port-sub">Then ${FROM[s.level]}` : `Blocks ${FROM[s.level]}<small class="port-sub">${plural(s.blocks, 'address', 'addresses')} now`}, off after ${plural(s.days, 'day')} not seen</small>`,
        `<span class="op-row"><button type="button" class="link" data-settings="${esc(s.site)}">Settings</button>${s.connector || s.link || d.direct || s.firewalls.length ? `<button type="button" class="link" data-steps="${esc(s.site)}">Set up the firewall</button>` : ''}</span>`]))}</div></section>`;
  }
  // Sites that got Flare with "every site", before each one was chosen by itself.
  function unchosenPanel(d) {
    const found = d.sites.filter(s => s.unchosen);
    if (!found.length) return '';
    return `<section class="panel flare-unchosen"><div class="panel-title"><h2>Is Flare meant to be on here?</h2></div>
      <p class="wclient-meta">Flare was added with <b>Every site</b>, so nobody chose ${found.length === 1 ? 'this site' : 'these sites'} separately. It is still on. New sites no longer get it by themselves.</p>
      <div class="ip-table">${table(['Site', 'Blocks them', ''], found.map(s => [esc(s.site), cell(blocks(s)), `<span class="op-row"><button type="button" class="link" data-keep="${esc(s.site)}">Keep it on</button><button type="button" class="link" data-off-here="${esc(s.site)}">Turn it off here</button></span>`]))}</div></section>`;
  }
  // The trial of a site (flare_known.py): its firewall blocks nothing yet, and here stands
  // what it let through that the list would have stopped.
  function trialPanel(d) {
    return d.sites.filter(s => s.trial).map(s => {
      const t = s.trial, all = t.in + t.out;
      return `<section class="panel flare-trial"><div class="panel-title"><h2>Trial at ${esc(s.site)}</h2><span class="op-row">${t.on ? `<button type="button" data-longer="${esc(s.site)}">7 more days</button><button type="button" class="primary" data-begin="${esc(s.site)}">Block from now on</button>` : `<button type="button" data-longer="${esc(s.site)}">Back to a trial</button>`}</span></div>
        <p class="wclient-meta">${t.on ? `Nothing is blocked here until ${esc(date(t.until))}. Then blocking begins by itself.` : `The trial ended on ${esc(date(t.until))}, and the site's firewall blocks now.`} ${all ? `In the trial ${t.on ? 'the firewall has let' : 'the firewall let'} ${plural(all, 'connection')} through that Flare would have blocked: ${formatCount(t.in)} inbound and ${formatCount(t.out)} outbound, with ${plural(t.addresses, 'address', 'addresses')}. What the firewall blocked anyway does not count.` : 'So far Flare would have blocked nothing that the firewall let through.'}</p>
        ${t.rows.length ? `<div class="ip-table">${table(['Address', 'Direction', 'Would have been blocked', 'Your devices', 'Last'], t.rows.map(r => [address(r.address), r.way === 'in' ? 'Inbound' : 'Outbound', count(r.hits), count(r.devices), when(r.last)]))}</div><p class="wclient-meta">Is one of them a service you use? Click it, and take it off as a false positive.</p>` : ''}</section>`;
    }).join('');
  }
  function turnOff(s) {
    panel(`Turn Flare off at ${s.site}`, `<p>${esc(s.site)} then neither reports addresses nor blocks them. Other sites do not change.</p>
      <p><small>${s.meraki.length || s.unifi.length ? `Stratum takes its rules out of this site's ${s.unifi.length ? 'UniFi gateway' : 'Meraki MX'} within a few minutes.` : 'A firewall that reads the list gets an empty one from then on. Its rules stay, without any effect. To delete them, choose Set up the firewall and Remove Flare from it before you turn it off.'}</small></p>
      <footer>${action('Turn it off here', true)}</footer>`, async () => { setPlugins(await api('plugins', {plugin:'flare', sites:{[s.site]:false}})); $('guide').close(); again() });
  }
  function settings(s, d) {
    const days = [...new Set([2, 7, 14, 30, 60, 90, s.days])].sort((a, b) => a - b);
    panel(`Flare at ${s.site}`, `<p>These settings are for ${esc(s.site)} only.</p>
      <label>Its firewall blocks<select name="level">${Object.entries(FROM).map(([v, t]) => `<option value="${v}" ${s.level === v ? 'selected' : ''}>${t}</option>`).join('')}</select></label>
      <p><small>Points in 30 days: 1 for each site that saw the address, 1 more for an attack or password guessing, 1 more when another threat list names it. High is 3 or more, medium 2, low 1. Addresses below the level still cause warnings.</small></p>
      <label>An address leaves its list after<select name="days">${days.map(n => `<option value="${n}" ${s.days === n ? 'selected' : ''}>${plural(n, 'day')} not seen</option>`).join('')}</select></label>
      <p><small>Seen by any firewall with Flare. A blocked try counts as seen.${d.room ? ` At most ${formatCount(d.room)} addresses, the highest level first; a Meraki MX takes fewer, by its model.` : ''}</small></p>
      <footer><button type="button" data-turn-off>Turn Flare off here</button>${action('Save', true)}</footer>`,
      async v => { await api('flare/site', {site:s.site, level:v.level, days:+v.days}); $('guide').close(); again() });
    $('guide').querySelector('[data-turn-off]').onclick = () => turnOff(s);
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
  const setup = (s, d) => s.firewalls.length ? choose(s, d) : byHand(s, d);

  // A firewall that Stratum manages: Stratum makes the list and the rules over its API,
  // after a review of every change (flare_setup.py). A Palo Alto also needs a commit, which
  // takes minutes, so the page asks how it goes until it is done.
  const PARTS = {list:'The list', inbound:'Inbound', outbound:'Outbound', local:'The FortiGate itself', commit:'Commit'};
  const MARKS = {ready:['ok', 'check', 'Ready'], change:['change', 'edit', 'Will change'], done:['ok', 'check', 'Done'], skip:['skip', 'dots', 'Left as it is'], fail:['fail', 'warning', 'Problem']};
  const MAKES = {
    fortigate:{name:'FortiGate', covers:"inbound, outbound and at the firewall's own VPN and sign-in pages",
      safe:'Every change is read back, and all are taken back if one fails. Your own rules stay as they are. Rules for any interface end the view <b>Interface Pair</b> of the policy list; the view <b>By Sequence</b> shows them all.',
      rights:"A key that Stratum's own setup made can read policies and not change them. To let Stratum make these rules, paste this in the FortiGate's CLI as a super administrator:"},
    panos:{name:'Palo Alto firewall', covers:"inbound, outbound and at the firewall's own outside address with GlobalProtect",
      safe:'Stratum locks the configuration for these changes and commits only them. If something fails, it takes its changes back. Your own rules stay as they are.',
      rights:'The API key works with the rights of its administrator. To let Stratum make these rules, a superuser changes that administrator\'s role:'},
    unifi:{name:'UniFi gateway', covers:'inbound, outbound and at the gateway itself',
      done:'Done. The gateway blocks these addresses as soon as it has its new policies, usually within a minute or two.',
      safe:'Every change is read back, and all are taken back if one fails. Your own policies stay as they are. Confirming lets Stratum renew the addresses in its own list at this UniFi site by itself from now on. Whoever is blocked by mistake is let in again with <b>False positive</b> on this page.'},
    'meraki-mx':{name:'Meraki MX', covers:'outbound only, because it is unproven that a Meraki MX can stop single addresses inbound',
      done:'Done. The MX blocks these addresses outbound as soon as it has fetched its new rules, usually within a minute or two.',
      safe:'Your own rules are written back exactly as they are, and Stratum reads all of them again afterwards. Confirming lets Stratum renew its own rules by itself from now on.'},
  };
  const parts = lines => `<ul class="test-steps">${lines.map(x => { const [tone, image, said] = MARKS[x.state];
    return `<li data-state="${tone}">${icon(image)}<div><b>${PARTS[x.part]}</b><span class="guide-sr">${said}</span><p>${esc(x.detail)}</p></div></li>` }).join('')}</ul>`;
  const bindHand = (s, d) => $('guide').querySelectorAll('[data-hand]').forEach(b => b.onclick = () => { $('guide').close(); byHand(s, d) });
  function choose(s, d) {
    const covers = [...new Set(s.firewalls.map(f => MAKES[f.platform].covers))];
    panel(`Set up the firewall · ${s.site}`, `<p>Stratum can set this up on ${s.firewalls.length > 1 ? 'a firewall' : `the ${MAKES[s.firewalls[0].platform].name}`} itself: it adds the list, and rules that block these addresses ${covers.length > 1 ? `inbound and outbound${s.firewalls.some(f => f.platform === 'meraki-mx') ? ' (a Meraki MX only outbound)' : ''}` : covers[0]}. You see every change before it is made.</p>
      <label>Firewall<select name="device">${s.firewalls.map(f => `<option value="${esc(f.id)}">${esc(f.name)} (${MAKES[f.platform].name})</option>`).join('')}</select></label>
      <footer><button type="button" data-hand>Steps by hand</button><button type="button" data-remove>Remove Flare from it</button>${action('Check the firewall', true)}</footer>`,
      v => review(s, d, v.device, false));
    bindHand(s, d);
    const remove = $('guide').querySelector('[data-remove]');
    remove.onclick = async () => { remove.disabled = true; remove.textContent = 'Reading the firewall…'; await review(s, d, $('guide').querySelector('[name=device]').value, true) };
  }
  async function review(s, d, device, remove, password = '', place = '') {
    const gate = s.firewalls.find(f => f.id === device), make = MAKES[gate.platform], title = `${remove ? 'Remove Stratum Flare' : 'Block with Stratum Flare'} · ${gate.name}`;
    const at = gate.platform === 'unifi' ? {site:s.site, place} : {};
    let found;
    try { found = await api('flare/firewall', {device, remove, password, ...at}) } catch (error) { found = {error:error.message} }
    if (found.key) return ask(s, d, device, remove, title, found);
    if (found.error) return trouble(s, d, title, make, found);
    if (found.places) return pick(s, d, device, remove, title, found.places);
    const work = found.lines.some(x => x.state === 'change');
    panel(title, `<p>${!work ? 'There is nothing to change.' : `Nothing has been changed yet. Stratum makes these changes on the ${make.name}:`}</p>${parts(found.lines)}
      ${work ? `<p><small>${remove ? 'The firewall then lets these addresses through again.' : make.safe}</small></p>` : ''}
      <footer>${work ? action(remove ? 'Remove it' : 'Make these changes', true) : ''}</footer>`,
      async () => {
        const made = await api('flare/firewall', {device, remove, password, ...at, ...(at.site ? {place:found.place} : {}), approve:found.approve});
        again();
        if (made.key) return ask(s, d, device, remove, title, made);
        if (made.error) return trouble(s, d, title, make, made);
        const end = () => { panel(title, `<p>${remove ? 'Removed.' : make.done ? make.done : `Done. The ${make.name} reads the list within about 5 minutes and blocks from then on.`}</p>${parts(made.lines.map(x => x.state === 'change' ? {...x, state:'done'} : x))}`, null) };
        return made.job ? follow(s, d, device, remove, title, make, made, end) : end();
      });
  }
  // One controller can hold several UniFi sites. Only the chosen one is touched.
  function pick(s, d, device, remove, title, places) {
    if (places.length === 1) return review(s, d, device, remove, '', places[0].id);
    panel(title, `<p>This controller has several UniFi sites that can belong to ${esc(s.site)}. Which one is it? Stratum ${remove ? 'removes Flare from' : 'changes'} only that one, and does the others when you come back for them.</p>
      <label>UniFi site<select name="place">${places.map(p => `<option value="${esc(p.id)}">${esc(p.name)}</option>`).join('')}</select></label>
      <footer>${action('Check this UniFi site', true)}</footer>`, v => review(s, d, device, remove, '', v.place));
  }
  // A key that may write. It is kept for these rules only.
  function ask(s, d, device, remove, title, found) {
    panel(title, `<p class="alert" role="alert">${esc(found.error)}</p>
      <label>Dashboard API key<input name="password" type="password" required maxlength="512" autocomplete="off"></label>
      <p><small>In the Meraki dashboard, give an administrator <b>Full</b> access to this network only, sign in as them and create a key under <b>My profile</b>, <b>API access</b>. Stratum needs it for as long as it renews the rules, and deletes it when you remove Flare from this MX.</small></p>
      <footer>${action('Check again with this key', true)}</footer>`, v => review(s, d, device, remove, v.password));
  }
  async function follow(s, d, device, remove, title, make, made, end) {
    panel(title, `<p role="status">The changes are on the firewall and it is committing them. That can take some minutes.</p>${parts(made.lines)}
      <p><small>If you close this, the commit goes on. Whether it worked is then under Tasks on the firewall, job ${esc(made.job)}. If it fails, check the firewall here again and Stratum clears what is left.</small></p>`, null);
    const mark = $('guide').querySelector('.test-steps'), until = now() + 1800;
    let missed = 0;
    while (now() < until) {
      let seen;
      try { seen = await api('flare/firewall', {device, remove, job:made.job}); missed = 0 }
      catch (error) { if (++missed > 5) seen = {error:error.message} }
      if (!mark.isConnected || !$('guide').open) return again();
      if (seen?.error) return trouble(s, d, title, make, seen);
      if (seen && !seen.job) { again(); return end() }
      await new Promise(done => setTimeout(done, 5000));
    }
    trouble(s, d, title, make, {error:`The commit still runs after 30 minutes. Look at job ${made.job} under Tasks on the firewall.`});
  }
  function trouble(s, d, title, make, found) {
    panel(title, `<p class="alert" role="alert">${esc(found.error)}</p>${found.rights ? `<details><summary>What the API key needs</summary><p>${make.rights}</p><div class="cap-command"><pre>${esc(found.rights)}</pre></div></details>` : ''}
      <footer><button type="button" data-hand>Steps by hand</button></footer>`, null);
    bindHand(s, d);
  }

  // ---- Hits, and false positives
  const off = value => `<span class="op-row"><button type="button" class="link" data-off="${esc(value)}">False positive</button></span>`;
  const PERIODS = {1:'Today', 7:'7 days', 30:'30 days'};
  const day = at => new Date(at * 1000).toLocaleDateString(undefined, {timeZone:'UTC', month:'short', day:'numeric'});
  const count = n => n ? formatCount(n) : '0';
  function hitsPanel(d) {
    const h = d.hits, all = h.blocked_in + h.blocked_out;
    const first = h.daily.findIndex(x => x.in + x.out + x.passed), lasted = first < 0 ? h.days : h.days - first;
    const rate = d.total ? Math.round(100 * h.of_list / d.total) : 0;
    return `<section class="panel"><div class="panel-title"><h2>Hits on the list</h2>
        <form class="flare-find" data-find><input name="address" required maxlength="45" placeholder="Look up an address" aria-label="Look up an address" autocomplete="off" spellcheck="false"><button>Look up</button></form>
        <div class="segmented" role="group" aria-label="Period">${Object.entries(PERIODS).map(([n, t]) => `<button type="button" data-days="${n}" aria-pressed="${h.days === +n}">${t}</button>`).join('')}</div></div>
      <p class="wclient-meta">Connections from or to a listed address, since it is on the list, from your firewalls' logs. ${h.addresses ? `<b>${formatCount(h.of_list)} of the ${plural(d.total, 'address', 'addresses')}</b> on the list now had a hit (${h.of_list && !rate ? 'under 1' : rate}%). ${plural(all, 'connection')} blocked, about ${count(Math.round(all / lasted))} a day.` : ''}</p>
      ${h.passed ? `<p class="wclient-meta"><b>${plural(h.passed, 'connection')} got through.</b> That happens in the first minutes after an address is listed, and at a site whose firewall does not use the list in its rules.</p>` : ''}
      ${h.rows.length ? `<div class="ip-table">${table(['Address', 'Kind', 'Inbound blocked', 'Outbound blocked', 'Got through', 'Sites', 'Last hit'], h.rows.map(x => [address(x.address),
          `${x.kind ? badge(KINDS[x.kind]) : '<span class="muted">No longer listed</span>'}${x.doubt ? `<small class="port-sub">${plural(x.devices, 'device')} inside tried to reach it. Is it a service you use?</small>` : ''}`,
          count(x.in), count(x.out), x.passed ? `<b>${count(x.passed)}</b>` : '0', x.sites.map(esc).join('<br>'), when(x.last)]))}</div>
        ${h.addresses > h.rows.length ? `<p class="wclient-meta">The ${formatCount(h.rows.length)} with the most hits of ${formatCount(h.addresses)}.</p>` : ''}
        ${h.days > 1 ? `<details class="flare-days"><summary>Hits by day</summary><div class="ip-table">${table(['Day (UTC)', 'Inbound blocked', 'Outbound blocked', 'Got through'], [...h.daily].reverse().map(x => [day(x.day), count(x.in), count(x.out), count(x.passed)]))}</div></details>` : ''}`
        : '<p class="wclient-meta">No hits in this period. A firewall must log what it denies for them to be counted.</p>'}</section>`;
  }

  // What stopped protecting (flare_guard.py).
  function missingPanel(d) {
    if (!d.missing.length) return '';
    return `<section class="panel"><div class="panel-title"><h2>No longer protected</h2></div>
      <p class="wclient-meta">This worked before. Each one is also an incident, which ends by itself when it works again.</p>
      <div class="ip-table">${table(['Site', 'What happened', 'Worked until', ''], d.missing.map((m, i) => [esc(m.site), `<b title="${esc(m.text)}">${esc(m.title)}</b><small class="port-sub flare-wrap">${esc(m.text)}</small>`, when(m.since),
        `<span class="op-row"><button type="button" class="link" data-steps="${esc(m.site)}">Set up the firewall</button><button type="button" class="link" data-intended="${i}">This is intended</button></span>`]))}</div></section>`;
  }

  // Devices inside that tried to reach a listed address (flare_watch.py).
  function insidePanel(d) {
    if (!d.inside.length) return '';
    return `<section class="panel"><div class="panel-title"><h2>Devices inside that tried to reach a listed address</h2><button type="button" data-incidents>Open incidents</button></div>
      <p class="wclient-meta">In the last 2 days. A device that does this may be infected, so each one is also an incident. A late answer to somebody who knocked first does not count.</p>
      <div class="ip-table">${table(['Device', 'Site', 'Tried to reach', 'Blocked', 'Got through', 'Last'], d.inside.map(x => [x.name ? `${esc(x.name)}<small class="port-sub">${mono(x.ip)}</small>` : mono(x.ip), esc(x.site),
        `${x.to.map(t => `${address(t.address)} ${badge(KINDS[t.kind])}`).join('<br>')}${x.addresses > x.to.length ? `<small class="port-sub">and ${formatCount(x.addresses - x.to.length)} more</small>` : ''}`,
        count(x.blocked), x.passed ? `<b>${count(x.passed)}</b>` : '0', when(x.last)]))}</div></section>`;
  }

  function removedPanel(d) {
    if (!d.removed.length) return '';
    return `<section class="panel"><div class="panel-title"><h2>Taken off as false positives</h2></div>
      <div class="ip-table">${table(['Address', 'Note', 'Counts for', 'Since', ''], d.removed.map(x => [address(x.address), esc(x.note) || '<span class="muted">None</span>', x.everybody ? 'Every firewall' : 'What your firewalls report', `${when(x.at)}${x.by ? `<small class="port-sub">by ${esc(x.by)}</small>` : ''}`,
        x.undo ? `<span class="op-row"><button type="button" class="link" data-undo="${esc(x.address)}">May be listed again</button></span>` : '']))}</div></section>`;
  }

  const bindDetails = root => {
    root.querySelectorAll('[data-off]').forEach(b => b.onclick = () => takeOff(b.dataset.off, state.platform));
    root.querySelectorAll('[data-undo]').forEach(b => b.onclick = async () => {
      b.disabled = true;
      try { await api('flare/false', {address:b.dataset.undo, undo:true}); if ($('guide').open) $('guide').close(); again() }
      catch (error) { b.disabled = false; b.textContent = error.message }
    });
  };
  function takeOff(value, platform) {
    panel(`False positive · ${value}`, `<p>${platform ? 'It leaves the list of every firewall and does not come back by itself, whoever reports it. The firewalls let it through after their next update, usually within 10 minutes.'
        : 'What your own firewalls report about it no longer counts. If a firewall of somebody else reports it too, it stays on the list; then ask the administrator of this Stratum.'}</p>
      <label>Why, for later<input name="note" maxlength="200" placeholder="For example: our web shop's payment provider"></label>
      <footer>${action('Take it off', true)}</footer>`, async v => {
      const done = await api('flare/false', {address:value, note:v.note || ''});
      again();
      panel(`False positive · ${value}`, done.listed ? '<p>Your reports about it are gone and new ones do not count. It is still on the list, because a firewall of another client reported it.</p>' : '<p>It is off the list and stays off.</p>', null);
    });
  }
  // What it tried (flare_tries.py), from the firewalls' logs.
  const clock = at => new Date(at * 1000).toLocaleString(undefined, {month:'short', day:'numeric', hour:'numeric', minute:'2-digit'});
  function triedPart(x) {
    const t = x.tried;
    if (!t.ports.length && !t.events.length) return `<h3>What it tried</h3><p>${x.listed || x.why.length ? `The logs behind this entry are not here${x.platform ? ' any more' : '. Another client\'s firewall reported it, or your logs are gone'}.` : 'Nothing in your firewalls\' logs.'} Firewall logs are kept for ${plural(t.days, 'day')}.</p>`;
    const at = p => p.targets.map(a => `${mono(a.address)}${t.sites.length > 1 ? ` <small class="muted">${esc(a.site)}</small>` : ''}`).join('<br>') + (p.more ? `<small class="port-sub">and ${formatCount(p.more)} more</small>` : '');
    return `<h3>What it tried</h3>
      ${t.ports.length ? `<p>${plural(t.count, 'different port')} at ${plural(t.targets, 'address', 'addresses')} of ${t.sites.length === 1 ? esc(t.sites[0]) : plural(t.sites.length, 'site')}, ${t.last > t.first ? `from ${esc(clock(t.first))} to ${esc(clock(t.last))}` : `on ${esc(clock(t.first))}`}. ${t.passed ? `<b>${plural(t.passed, 'connection')} got through</b>, ${count(t.blocked)} blocked.` : `All ${plural(t.blocked, 'connection')} blocked, nothing got through.`}</p>
      <div class="ip-table flare-tried">${table(['Port', 'Usual service', 'Your address', 'Result', 'Last'], t.ports.map(p => [mono(p.port ? `${p.proto}/${p.port}` : p.proto), esc(p.service) || '<span class="muted">Unknown</span>', at(p), [p.passed ? `<b>${count(p.passed)} got through</b>` : '', p.blocked ? `${count(p.blocked)} blocked` : ''].filter(Boolean).join('<br>'), `<span title="${esc(clock(p.first))} to ${esc(clock(p.last))}">${esc(new Date(p.last * 1000).toLocaleDateString(undefined, {month:'short', day:'numeric'}))}<small class="port-sub">${esc(new Date(p.last * 1000).toLocaleTimeString(undefined, {hour:'numeric', minute:'2-digit'}))}</small></span>`]))}</div>
      ${t.count > t.ports.length ? `<p><small>The ${formatCount(t.ports.length)} it tried most.</small></p>` : ''}` : ''}
      ${t.events.length ? `<div class="ip-table">${table(['Caught at', 'Account', 'Your address', 'Site', 'Times', 'Last'], t.events.map(e => [`${esc(e.what)}${e.action ? `<small class="port-sub">${esc(e.action)}</small>` : ''}`, e.account ? mono(e.account) : '', e.target ? mono(e.target + (e.port ? `:${e.port}` : '')) : '', esc(e.site), count(e.tries), esc(clock(e.last))]))}</div>${t.more_events ? '<p><small>The latest ones.</small></p>' : ''}` : ''}`;
  }
  async function look(value) {
    let x;
    try { x = await api(`flare/address?address=${encodeURIComponent(value)}&site=${encodeURIComponent($('site').value)}`) } catch (error) {
      return panel('Look up an address', `<p class="alert" role="alert">${esc(error.message)}</p>`, null);
    }
    const out = x.peers.filter(p => p.way === 'out');
    const mine = x.removed.find(r => r.undo), total = way => x.hits.filter(h => h.way === way).reduce((n, h) => n + h.blocked, 0), passed = x.hits.reduce((n, h) => n + h.passed, 0);
    const said = x.listed ? `${badge(KINDS[x.kind])} ${badge(LEVELS[x.level])} On the list${x.blocked.length === x.of ? '' : x.blocked.length ? `, blocked at ${esc(x.blocked.join(', '))} only, by the settings of your sites` : ', but not blocked by the settings of your sites'}: ${x.why.map(esc).join(', ')}. Since ${esc(date(x.since))}.${x.lists.length ? ` Also on: ${esc(x.lists.join(', '))}.` : ''}`
      : x.removed.length ? `Taken off as a false positive.${x.removed[0].note ? ` Note: ${esc(x.removed[0].note)}` : ''}`
      : x.spared ? 'Never listed: it is on an allowlist, or belongs to a site, a delivery network or a large service.' : 'Not on the list.';
    panel(x.address, `<p>${said}</p>
      ${x.people.length ? `<p class="alert" role="alert">Signed in to a VPN from this address: ${x.people.map(esc).join(', ')}. If these people really were there, it is a false positive. If not, somebody has their password.</p>` : ''}
      ${triedPart(x)}
      ${x.hits.length ? '<h3>Hits since it is on the list</h3>' : ''}<p>${x.hits.length ? `In 30 days ${plural(total('in'), 'inbound connection')} and ${plural(total('out'), 'outbound connection')} blocked, ${count(passed)} got through.` : 'No hits while it was on the list.'}</p>
      ${x.hits.length ? `<div class="ip-table">${table(['Day (UTC)', 'Site', 'Direction', 'Blocked', 'Got through'], x.hits.map(h => [day(h.day), esc(h.site), h.way === 'in' ? 'Inbound' : 'Outbound', count(h.blocked), count(h.passed)]))}</div>` : ''}
      ${out.length ? `<h3>Devices inside that tried to reach it</h3><p><small>In the last 7 days.</small></p><div class="ip-table">${table(['Site', 'Device', 'Port', 'Connections', 'Last'], out.map(p => [esc(p.site), mono(p.other), esc(p.port), `${count(p.hits)} ${p.blocked ? 'blocked' : 'let through'}`, when(p.last)]))}</div>` : ''}
      ${!x.may ? '' : mine ? `<footer><button type="button" data-undo="${esc(x.address)}">May be listed again</button></footer>` : x.platform || x.own ? `<footer><button type="button" data-off="${esc(x.address)}">False positive</button></footer>` : ''}`, null);
    state.platform = x.platform;
    bindDetails($('guide'));
  }

  function minePanel(d) {
    const m = d.mine;
    return `<section class="panel"><div class="panel-title"><h2>Reported by your firewalls</h2></div>
      ${m.rows.length ? `<div class="ip-table">${table(['Address', 'Kind', 'Why', 'Site', 'Attempts', 'Last seen', ...(d.may_remove && !d.platform ? [''] : [])], m.rows.map(x => [address(x.address), badge(KINDS[x.kind]), x.why.map(esc).join(', '), x.sites.map(esc).join(', '), formatCount(x.tries), when(x.last), ...(d.may_remove && !d.platform ? [off(x.address)] : [])]))}</div>
        ${m.total > m.rows.length ? `<p class="wclient-meta">The latest ${formatCount(m.rows.length)} of ${formatCount(m.total)}.</p>` : ''}`
        : '<p class="wclient-meta">Nothing yet. Your firewalls still get what others report.</p>'}</section>`;
  }

  // ---- The address database (flare_known.py): what the firewalls of all clients reported,
  // with a threat level by the number of sites that saw it.
  const LEVELS = {high:['error', 'High'], medium:['partial', 'Medium'], low:['pending', 'Low']};
  const SHOW = {listed:'On the list now', all:'Last 90 days', mine:'Seen at your sites'};
  const STATES = {blocked:'Blocked', below:'Not blocked by the settings', quiet:'Quiet, no longer on the list', spared:'Never blocked: allowlist, own address or large service'};
  const FROM = {low:'every level', medium:'medium and high', high:'only high'};
  function databasePanel(d, k) {
    const pages = Math.max(1, Math.ceil(k.total / k.size)), n = {low:d.levels.low + d.levels.medium + d.levels.high, medium:d.levels.medium + d.levels.high, high:d.levels.high};
    const rows = k.rows.map(x => [address(x.address), badge(LEVELS[x.level]),
      `${x.why.map(esc).join(', ')}<small class="port-sub">${x.kind === 'attack' ? 'Attacker' : 'Scanner'}${x.lists.length ? `, also on ${esc(x.lists.join(', '))}` : ''}</small>`,
      d.platform ? `${plural(x.seen, 'site')}<small class="port-sub">${x.by.map(esc).join('<br>')}</small>` : x.mine.length ? x.mine.map(esc).join(', ') : '<span class="muted">Not at yours</span>',
      when(x.first), when(x.last), x.state === 'some' ? `Blocked at ${formatCount(x.blocks)} of ${plural(d.sites.length, 'site')}` : esc(STATES[x.state]), ...(d.platform ? [off(x.address)] : [])]);
    return `<section class="panel flare-known"><div class="panel-title"><h2>Address database</h2>
        <form class="flare-find" data-search><input name="q" maxlength="45" value="${esc(state.q)}" placeholder="Search addresses" aria-label="Search addresses" autocomplete="off" spellcheck="false"><button>Search</button></form></div>
      <p class="wclient-meta">Every address that the firewalls of all clients reported, in one place. Its threat level counts points of the last 30 days: 1 for each site that saw it, 1 more when it attacked or guessed passwords, 1 more when another threat list names it. <b>High</b> is 3 or more, <b>medium</b> 2, <b>low</b> 1. ${d.platform ? 'Only platform administrators see which clients.' : 'You see which of your own sites saw it, and not who else.'}</p>
      <div class="flare-filters"><div class="segmented" role="group" aria-label="Which addresses">${Object.entries(SHOW).map(([v, t]) => `<button type="button" data-show="${v}" aria-pressed="${state.show === v}">${t}</button>`).join('')}</div>
        <div class="segmented" role="group" aria-label="Threat level">${[['', 'All levels'], ...Object.entries(LEVELS).map(([v, [, t]]) => [v, t])].map(([v, t]) => `<button type="button" data-level="${v}" aria-pressed="${state.level === v}">${t}</button>`).join('')}</div></div>
      ${rows.length ? `<div class="ip-table">${table(['Address', 'Threat', 'Why', d.platform ? 'Seen at' : 'Your sites', 'First seen', 'Last seen', 'Now', ...(d.platform ? [''] : [])], rows)}</div>
        ${pages > 1 ? `<div class="flare-filters"><span class="muted">${plural(k.total, 'address', 'addresses')}, page ${k.page + 1} of ${formatCount(pages)}</span><span class="op-row"><button type="button" data-page="${k.page - 1}" ${k.page ? '' : 'disabled'}>Earlier page</button><button type="button" data-page="${k.page + 1}" ${k.page + 1 < pages ? '' : 'disabled'}>Next page</button></span></div>` : ''}`
        : `<p class="wclient-meta">${state.q || state.level || state.show === 'mine' ? 'No address matches.' : d.made ? 'No firewall reported a scan or an attack that counts.' : 'The first list is ready within a few minutes.'}</p>`}
      <p class="wclient-meta">One database for all clients. It remembers an address for 90 days; how long a site blocks it is a setting of that site.${d.total > d.room ? ` The firewalls get the first ${formatCount(d.room)}, the highest level first.` : ''} Never listed: your sites' own addresses, addresses your people sign in from, services your devices use, big delivery networks, Microsoft 365 and Google, what was taken off as a false positive, and the allowlist of Threat intelligence.</p></section>`;
  }

  function draw(root, d, k) {
    state.direct = d.direct; state.platform = d.platform;
    const tile = (label, value) => `<div class="metric"><span>${label}</span><strong>${value}</strong></div>`;
    const guarded = d.sites.filter(s => kept(s).length || reading(s).some(r => r.at > now() - DAY)).length;
    root.innerHTML = `<div class="ipam lan-threats flare">${d.enabled ? '' : `<section class="panel"><p class="alert" role="alert">Threat intelligence is turned off on this server, so Flare makes no list.</p></section>`}
      <section class="panel"><div class="wclient-stats">${tile('Known now', `${formatCount(d.attackers + d.scanners)} <small>${formatCount(d.levels.high)} high, ${formatCount(d.levels.medium)} medium</small>`)}${tile('Blocked now', formatCount(d.total))}${tile('Reported by you', formatCount(d.mine.total))}${tile('Blocked connections', `${formatCount(d.hits.blocked_in + d.hits.blocked_out)} <small>${d.hits.days === 1 ? 'today' : `in ${d.hits.days} days`}</small>`)}${tile('Firewalls that read it', `${formatCount(guarded)} <small>of ${plural(d.sites.length, 'site')}</small>`)}</div>
        ${state.note ? `<p class="wclient-meta" role="alert">${esc(state.note)}</p>` : ''}
        <p class="wclient-meta">When one firewall sees a scan or an attack, every firewall with Flare gets the address. Nobody sees whose firewall it was.${d.failed ? ' The last update failed; Stratum tries again every few minutes.' : d.made ? ` Updated ${ago(d.made)} ago, every ${Math.round(d.every / 60)} minutes.` : ''}</p></section>
      ${missingPanel(d)}${unchosenPanel(d)}${trialPanel(d)}${sitesPanel(d)}${insidePanel(d)}${hitsPanel(d)}${minePanel(d)}${databasePanel(d, k)}${removedPanel(d)}</div>`;
    const bind = (query, run) => root.querySelectorAll(query).forEach(b => b.onclick = () => run(b));
    bind('[data-plugins]', () => navigate('plugins'));
    bind('[data-incidents]', () => navigate('incidents'));
    const at = name => d.sites.find(s => s.site === name);
    bind('[data-intended]', async b => { const m = d.missing[+b.dataset.intended]; b.disabled = true; try { await api('flare/intended', {site:m.site, thing:m.thing}); again() } catch (error) { b.disabled = false; b.textContent = error.message } });
    const trial = days => async b => { b.disabled = true; try { await api('flare/site', {site:b.dataset.begin || b.dataset.longer, trial:days}); again() } catch (error) { b.disabled = false; b.textContent = error.message } };
    bind('[data-begin]', trial(0));
    bind('[data-longer]', b => { const t = at(b.dataset.longer).trial, left = t.on ? Math.ceil((t.until - now()) / DAY) : 0; return trial(Math.min(30, left + 7))(b) });
    bind('[data-settings]', b => settings(at(b.dataset.settings), d));
    bind('[data-off-here]', b => turnOff(at(b.dataset.offHere)));
    bind('[data-keep]', async b => { b.disabled = true; try { await api('flare/site', {site:b.dataset.keep, keep:true}); again() } catch (error) { b.disabled = false; b.textContent = error.message } });
    bind('[data-steps]', b => setup(d.sites.find(s => s.site === b.dataset.steps), d));
    bind('[data-address]', b => look(b.dataset.address));
    bind('[data-days]', b => { state.days = +b.dataset.days; again() });
    const pick = change => { Object.assign(state, {page:0}, change); again() };
    bind('[data-show]', b => pick({show:b.dataset.show}));
    bind('[data-level]', b => pick({level:b.dataset.level}));
    bind('[data-page]', b => pick({page:+b.dataset.page}));
    root.querySelector('[data-search]').onsubmit = e => { e.preventDefault(); pick({q:e.target.q.value.trim(), ...(e.target.q.value.trim() && state.show === 'listed' ? {show:'all'} : {})}) };
    root.querySelector('[data-find]').onsubmit = e => { e.preventDefault(); look(e.target.address.value) };
    bindDetails(root);
  }

  async function show(root, current) {
    let d, k;
    const site = encodeURIComponent($('site').value);
    try {
      [d, k] = await Promise.all([api(`flare?site=${site}&days=${state.days}`),
        api(`flare/known?site=${site}&show=${state.show}&level=${state.level}&page=${state.page}&q=${encodeURIComponent(state.q)}`)]);
    } catch (error) {
      if (!current()) return;
      root.innerHTML = `<section class="panel">${empty('warning', 'This page is unavailable', error.message)}</section>`; root.flareKey = null;
      return;
    }
    if (!current()) return;
    const key = JSON.stringify([state.note, d, k]);
    if (key === root.flareKey && root.children.length) return;
    root.flareKey = key;
    // Do not redraw under somebody who is typing.
    if (root.children.length && root.contains(document.activeElement) && document.activeElement.matches('.flare-find input') && document.activeElement.value !== document.activeElement.defaultValue) { root.flareKey = null; return }
    draw(root, d, k);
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
