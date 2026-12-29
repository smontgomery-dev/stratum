'use strict';

// "Lists for your firewalls" on Security › Threat intelligence (firewall_feeds.py): which
// sites serve the threat lists from their connector, which firewalls read them, and what
// to enter on a firewall. threat_feeds.js shows this panel to administrators.
const firewallFeeds = (() => {
  const {esc, panel, action, options} = opUI;
  const BADGES = {ready:['online', 'Serving'], updating:['stale', 'Updating'], waiting:['pending', 'Waiting'], offline:['error', 'Offline'], failed:['error', 'Not working']};
  const BRANDS = {fortigate:'FortiGate', 'fortigate-large':'FortiGate with FortiOS 7.4.4 or later (longer lists)', paloalto:'Palo Alto Networks', other:'Another firewall'};
  const ABOUT = {
    ips:'Botnet servers, malware hosts and criminal networks. Block traffic to and from them.',
    domains:'Names used for malware and phishing. Block them in DNS.',
    urls:'Single pages on sites that are otherwise fine. Useful where the firewall decrypts HTTPS.',
    hashes:'Checksums of known malware files. FortiGate checks downloads against them.',
    scanners:'Addresses that scan the internet or guess passwords, and Tor exits. Block them only for traffic from the internet.',
  };
  const TYPES = {ips:'address', scanners:'address', flare:'address', domains:'domain', urls:'category', hashes:'malware'};
  const NAMES = {ips:'stratum-ips', domains:'stratum-domains', urls:'stratum-urls', hashes:'stratum-hashes', scanners:'stratum-scanners', flare:'stratum-flare'};
  const mono = value => `<span class="mono">${esc(value)}</span>`;
  const plural = (n, one, many = one + 's') => `${formatCount(n)} ${n === 1 ? one : many}`;
  const when = at => at ? `<span title="${esc(date(at))}">${ago(at)} ago</span>` : 'Never';
  const again = () => { $('operations-view').threatKey = null; return showOperation() };

  function readers(s) {
    const all = s.boxes.flatMap(b => b.readers.map(r => ({...r, box:b.name})));
    if (!all.length) return s.boxes.some(b => ['ready', 'updating'].includes(b.state)) ? '<p class="ids-note">No firewall has read a list yet. Choose <b>Set up the firewall</b> for the steps.</p>' : '';
    const said = r => r.code === 403 ? `<span class="badge error">Refused</span><small class="port-sub">Its address is not in this site's networks. Add it under Sites.</small>`
      : r.code === 503 ? '<span class="badge pending">Told to wait</span>' : r.code === 404 ? '<span class="badge partial">Asked for a list that is not offered</span>'
      : [200, 304].includes(r.code) ? '<span class="badge online">Reads the lists</span>' : '<span class="badge partial">Broke off</span>';
    return `<div class="ip-table">${table(['Read by', 'Lists', 'State', 'Last'], all.map(r => [mono(r.address), esc(Object.keys(state.labels).filter(n => n in r.lists).map(n => state.labels[n]).join(', ') || '–'), said(r), when(r.at)]))}</div>`;
  }

  function lists(s) {
    return `<div class="ip-table">${table(['List', 'Entries', 'Last change'], s.lists.map(l => [esc(state.labels[l.name]),
      l.items === null ? `<span class="muted">${esc(l.hold || 'Being made, ready within a few minutes.')}</span>` : `${formatCount(l.items)}${l.total > l.items ? `<small class="port-sub">the strongest of ${formatCount(l.total)}: this firewall takes no more</small>` : ''}${l.hold ? `<small class="port-sub">${esc(l.hold)} The copy from before stays in use.</small>` : ''}`,
      when(l.changed)]))}</div>`;
  }

  const shown = s => ['ready', 'updating', 'waiting', 'failed', 'offline'].find(x => s.boxes.some(b => b.state === x)) || 'waiting';
  function block(s) {
    const [css, word] = s.lists.length ? BADGES[shown(s)] : ['stale', 'Off'];
    const buttons = !s.connector ? '' : !s.enabled && s.flare ? `<button type="button" class="primary" data-lists="${esc(s.site)}">Turn on more lists</button><button type="button" data-steps="${esc(s.site)}">Set up the firewall</button>` : s.enabled
      ? `<button type="button" class="primary" data-steps="${esc(s.site)}">Set up the firewall</button><button type="button" data-lists="${esc(s.site)}">Change</button><button type="button" data-stop="${esc(s.site)}">Turn off</button>`
      : `<button type="button" class="primary" data-lists="${esc(s.site)}">Turn on</button>`;
    return `<article class="flow-site"><div class="op-row"><b>${esc(s.site)}</b><span class="badge ${css}">${word}</span>${buttons}</div>
      ${!s.connector ? '<p>Firewalls read the lists from a Stratum Relay. This site has none.</p>' : !s.lists.length ? '' : `
      ${s.boxes.map(b => `<p><b>${esc(b.name)}</b> ${b.address ? mono(b.address) + ' ' : ''}${esc(b.text)}</p>`).join('')}${lists(s)}${readers(s)}`}</article>`;
  }

  const state = {labels:{}, sizes:{}, note:''};
  function html(d) {
    if (!d || !d.enabled) return '';
    Object.assign(state, {labels:d.labels, sizes:d.sizes});
    return `<section class="panel" id="firewall-feeds"><div class="panel-title"><h2>Lists for your firewalls</h2></div>
      <p class="wclient-meta">A Stratum Relay can offer these lists on the site's own network, and your firewall reads them from there and blocks what is on them. FortiGate calls this an external threat feed, Palo Alto an external dynamic list. Stratum keeps every Stratum Relay's copy current.</p>
      ${state.note ? `<p class="wclient-meta" role="alert">${esc(state.note)}</p>` : ''}
      ${d.sites.map(block).join('') || '<p class="wclient-meta">No site yet.</p>'}</section>`;
  }

  function setup(s) {
    const chosen = new Set(s.chosen);
    panel(`${s.enabled ? 'Lists for the firewall' : 'Offer lists to the firewall'} · ${s.site}`, `<label>Firewall at this site<select name="firewall">${options(Object.entries(BRANDS), s.firewall)}</select><small data-size></small></label>
      ${Object.keys(ABOUT).map(n => `<label class="inline" data-list="${n}"><input type="checkbox" name="${n}" ${chosen.has(n) ? 'checked' : ''}><span>${esc(state.labels[n])} <small>${ABOUT[n]}</small></span></label>`).join('')}
      <p><small>Turning this on blocks nothing yet. The firewall blocks once you add the lists there and use them in a rule. The names and addresses on Stratum's allowlist, big providers and your sites' own addresses are left out.</small></p>
      <footer>${action(s.enabled ? 'Save' : 'Turn on', true)}</footer>`,
      async v => {
        const sizes = state.sizes[v.firewall], picked = Object.keys(ABOUT).filter(n => v[n] === 'on' && sizes[n]);
        if (!picked.length) throw new Error('Choose at least one list, or turn this off.');
        await api('firewall-feeds/settings', {site:s.site, enabled:true, firewall:v.firewall, lists:picked});
        $('guide').close(); state.note = ''; again();
      });
    const form = $('guide'), select = form.querySelector('[name=firewall]');
    const fit = () => {
      const sizes = state.sizes[select.value];
      form.querySelectorAll('[data-list]').forEach(x => { x.hidden = !sizes[x.dataset.list] });
      form.querySelector('[data-size]').textContent = `Up to ${formatCount(sizes.ips)} addresses and ${formatCount(sizes.domains)} domains, the strongest first. A firewall skips what it has no room for.`;
    };
    select.onchange = fit; fit();
  }

  function stop(s) {
    panel(`Turn off the lists · ${s.site}`, `<p>The Stratum Relay stops offering the lists${s.flare ? ', except Stratum Flare, which you remove under Plugins' : ''}. <b>A firewall that already read them keeps blocking with its last copy</b> until you remove the lists from its rules.</p><footer>${action('Turn off', true)}</footer>`,
      async () => { await api('firewall-feeds/settings', {site:s.site, enabled:false}); $('guide').close(); again() });
  }

  // ------------------------------------------------------------ what to enter on the firewall

  function fortigate(names, base) {
    let category = 192;
    const cli = ['config system external-resource', ...names.flatMap(n => [`    edit "${NAMES[n]}"`, `        set type ${TYPES[n]}`,
      ...(['domain', 'category'].includes(TYPES[n]) ? [`        set category ${category++}`] : []), `        set resource "${base}${n}.txt"`, `        set refresh-rate ${n === 'flare' ? 5 : 60}`, '    next']), 'end'].join('\n');
    const use = {
      ips:`<b>${esc(state.labels.ips)}:</b> in <b>Policy & Objects › Firewall Policy</b>, add a policy from the inside to the internet with destination ${mono(NAMES.ips)} and action <b>Deny</b>, above the policies that allow. Turn on logging.`,
      scanners:`<b>${esc(state.labels.scanners)}:</b> add a policy from the internet to your published servers with source ${mono(NAMES.scanners)} and action <b>Deny</b>, and turn on <b>match-vip</b> in it.`,
      flare:`<b>${esc(state.labels.flare)}:</b> add three rules above the ones that allow, each with action <b>Deny</b> and logging on.<br><b>Inbound:</b> a policy from the internet to your published servers with source ${mono(NAMES.flare)}. Turn on <b>match-vip</b> in it.<br><b>Outbound:</b> a policy from the inside to the internet with destination ${mono(NAMES.flare)}.<br><b>The FortiGate itself</b>, for its VPN and sign-in pages: a local-in policy with source ${mono(NAMES.flare)}, from FortiOS 7.2.4.<br>So that this firewall reports scans too, turn on <code>fwpolicy-implicit-log</code> and <code>local-in-deny-unicast</code> under <code>config log setting</code>.`,
      domains:`<b>${esc(state.labels.domains)}:</b> in <b>Security Profiles › DNS Filter</b>, find ${mono(NAMES.domains)} under <b>Remote Categories</b>, choose <b>Redirect to Block Portal</b>, and use the profile in your internet policy.`,
      urls:`<b>${esc(state.labels.urls)}:</b> in <b>Security Profiles › Web Filter</b>, set ${mono(NAMES.urls)} under <b>Remote Categories</b> to <b>Block</b>, and use the profile in your internet policy.`,
      hashes:`<b>${esc(state.labels.hashes)}:</b> in <b>Security Profiles › AntiVirus</b>, turn on <b>Use external malware block list</b>.`,
    };
    return `<ol class="feed-steps"><li><p>Open the FortiGate's CLI and paste this. It adds the lists and changes no rule.${names.some(n => ['domain', 'category'].includes(TYPES[n])) ? ' If you already use remote categories, change the numbers after <code>set category</code> to free ones from 192 to 221.' : ''}</p>${code(cli)}</li>
      <li><p>Wait a minute and open <b>Security Fabric › External Connectors</b>. Each list shows a green arrow, and <b>View Entries</b> shows what is on it.</p></li>
      <li><p>Use the lists:</p><ul>${names.map(n => `<li>${use[n]}</li>`).join('')}</ul></li></ol>`;
  }
  function paloalto(names, base) {
    const kind = {ips:'IP List', scanners:'IP List', flare:'IP List', domains:'Domain List', urls:'URL List'};
    const use = {
      ips:`<b>${esc(state.labels.ips)}:</b> in <b>Policies › Security</b>, add a rule from the inside to the internet with destination ${mono(NAMES.ips)} and action <b>Deny</b>, above the rules that allow.`,
      scanners:`<b>${esc(state.labels.scanners)}:</b> add a rule from the internet with source ${mono(NAMES.scanners)} and action <b>Deny</b>.`,
      flare:`<b>${esc(state.labels.flare)}:</b> add two rules above the ones that allow, each with action <b>Deny</b>.<br><b>Inbound:</b> from the internet to any zone, also the one of the firewall's own outside address, with source ${mono(NAMES.flare)}.<br><b>Outbound:</b> from the inside to the internet with destination ${mono(NAMES.flare)}.`,
      domains:`<b>${esc(state.labels.domains)}:</b> in <b>Objects › Security Profiles › Anti-Spyware › DNS Policies</b>, set ${mono(NAMES.domains)} to <b>sinkhole</b>, and use the profile in your internet rule.`,
      urls:`<b>${esc(state.labels.urls)}:</b> in <b>Objects › Security Profiles › URL Filtering</b>, set ${mono(NAMES.urls)} to <b>block</b>, and use the profile in your internet rule.`,
    };
    return `<ol class="feed-steps"><li><p>In <b>Objects › External Dynamic Lists</b>, add each of these. Leave <b>Certificate Profile</b> at None and check for updates <b>${names.includes('flare') ? names.length > 1 ? 'Hourly, and Stratum Flare Every Five Minutes' : 'Every Five Minutes' : 'Hourly'}</b>.${names.includes('domains') ? ' For the domain list, also turn on <b>Automatically expand to include subdomains</b> if the firewall has room: it doubles the entries.' : ''}</p>
      <div class="ip-table">${table(['Name', 'Type', 'Source'], names.map(n => [mono(NAMES[n]), kind[n], mono(base + n + '.txt')]))}</div></li>
      <li><p>Choose <b>Test Source URL</b>. The firewall asks from its management port. If that port cannot reach the address, set another one in <b>Device › Setup › Services › Service Route Configuration</b> for External Dynamic Lists.</p></li>
      <li><p>Use the lists, then commit:</p><ul>${names.map(n => `<li>${use[n]}</li>`).join('')}</ul></li></ol>`;
  }
  // Fireware has no API for these settings, so a Firebox is always set up by hand.
  function watchguard(names, base) {
    const own = !base.includes('/stratum/flare/');
    return `<p>This needs Fireware <b>2026.4</b> on a Firebox T115-W, T125, T145, T175, T185, M295, M395, M495, M595, M695, M4850, M5850 or M6850, and <b>2026.5</b> on the models NV5, T25, T45, T85-PoE, M290 to M690, M4800, M5800, FireboxV and Firebox Cloud. A Firebox that stays on Fireware 12 cannot read a list from a web address.</p>
      <ol class="feed-steps"><li><p>In Fireware Web UI, open <b>Firewall › Aliases</b> and choose <b>Add</b>. Enter the name ${mono(NAMES.flare)}. The name and the type cannot be changed later.</p></li>
      <li><p>Set the member type to <b>IP Address/Domain Feed</b>, the refresh interval to <b>20</b> minutes (the shortest) and authentication to <b>None</b>, and enter this as the address. Choose <b>OK</b>, then <b>Save</b>.</p>${code(base + 'flare.txt')}</li>
      <li><p>Open <b>Firewall › Blocked Sites</b> and choose <b>Add</b>. Choose the type <b>Custom dynamic alias</b>, pick ${mono(NAMES.flare)}, then <b>OK</b> and <b>Save</b>. The Firebox then denies everything <b>from and to</b> these addresses, so one entry covers inbound, outbound and the Firebox itself. No policy is needed.</p></li>
      <li><p>So that this Firebox reports scans too, turn on logging for blocked sites on the <b>Settings</b> tab there, keep logging on for unhandled packets in <b>Firewall › Default Packet Handling</b>, and send the logs to Stratum: <b>System › Logging › Syslog Server</b>.</p></li></ol>
      <p><small>In Policy Manager the same places are <b>Setup › Aliases</b> and <b>Setup › Default Threat Protection › Blocked Sites</b>.${own ? ' WatchGuard does not say whether a Firebox accepts the certificate that the Stratum Relay made for itself. If the alias stays empty, give the Stratum Relay a certificate the Firebox trusts.' : ''} To undo it, delete the entry under Blocked Sites first, then the alias.</small></p>`;
  }
  function unifi(names, base) {
    const own = !base.includes('/stratum/flare/');
    return `<p><b>Better:</b> let Stratum write the list. A UniFi controller that Stratum reads with an API key shows up under <b>Set up the firewall</b>, and its list is then renewed every 30 minutes at most. The steps here are for other gateways. They need UniFi Network <b>11</b>, UniFi OS 6 and the zone-based firewall, and UniFi reads the list <b>once a day at best</b>.</p>
      <ol class="feed-steps"><li><p>In UniFi Network, open <b>Settings › Networks › Network Lists</b> and choose <b>Create New</b>. Name it ${mono(NAMES.flare)}, type <b>IP</b> (IPv4), source <b>Dynamic</b>, refresh every <b>24 hours</b>, and this address:</p>${code(base + 'flare.txt')}</li>
      <li><p><b>Inbound:</b> in the firewall's policy table, add a policy with action <b>Block</b>, source zone <b>External</b> with the list as its IP addresses, and destination zone <b>Internal</b>. Add the same with destination zone <b>Gateway</b>, for UniFi's own VPN and sign-in pages, and for every other zone you publish something from.</p></li>
      <li><p><b>Outbound:</b> add a policy with action <b>Block</b>, source zone <b>Internal</b>, and destination zone <b>External</b> with the list as its IP addresses. Add the same for your other zones.</p></li>
      <li><p>Drag these policies above the ones that allow, and turn on logging in them.</p></li></ol>
      <p><small>${own ? 'Ubiquiti does not say whether a gateway accepts the certificate that the Stratum Relay made for itself. If the list stays empty, give the Stratum Relay a certificate the gateway trusts. ' : ''}To undo it, delete the policies first, then the list.</small></p>`;
  }
  // Which other makes take the list of Stratum Flare. docs/flare.md has the sources.
  const MAKES = [['Check Point', 'Network feed, R81.20 or later'], ['Cisco Secure Firewall (with Management Center)', 'Custom Security Intelligence feed. The Management Center must reach the Stratum Relay'],
    ['OPNsense, pfSense', 'Alias of the type URL Table (IPs). pfSense reads it once a day only'], ['SonicWall', 'Dynamic external address group, SonicOS 7'], ['Sophos Firewall', 'Third-party threat feed, version 21 or later, needs the Xstream Protection license'],
    ['Cisco ASA, Meraki MX', 'Cannot read a list from a web address. For an MX that Stratum reads from the Meraki dashboard, Security › Flare can write outbound rules']];
  function other(names, base) {
    return `<p>Add these addresses where your firewall reads a block list from a web address. They are plain text with one entry per line. Read them once an hour${names.includes('flare') ? ', and Stratum Flare as often as the firewall allows, every 5 minutes at best' : ''}.</p>
      <div class="ip-table">${table(['List', 'Address'], names.map(n => [esc(state.labels[n]), mono(base + n + '.txt')]))}</div>
      ${base.includes('/stratum/flare/') ? '' : '<p>The Stratum Relay uses a certificate of its own. If the firewall checks certificates, turn that check off for these addresses, or give the Stratum Relay a certificate your firewall trusts.</p>'}
      ${names.includes('flare') ? `<p>Then deny traffic in both directions: from the internet when its source is on the Stratum Flare list, and to the internet when its destination is. Where other makes have it:</p><ul>${MAKES.map(([make, text]) => `<li><b>${esc(make)}:</b> ${esc(text)}.</li>`).join('')}</ul>` : ''}`;
  }
  const code = text => `<div class="cap-command"><pre>${esc(text)}</pre><button type="button" data-copy>Copy</button></div>`;

  // The list of Stratum Flare alone, from its own page.
  function flare(s, labels) {
    Object.assign(state, {labels});
    return steps(s, ['flare']);
  }
  function steps(s, names = s.lists.map(l => l.name)) {
    const boxes = s.boxes.filter(b => b.url);
    if (!boxes.length) return panel(`Set up the firewall · ${s.site}`, '<p>The Stratum Relay\'s address on this network is not known yet. It reports it when it connects.</p>', null);
    const write = brand => brand.startsWith('fortigate') ? fortigate : ({paloalto, watchguard, unifi})[brand] || other;
    // Only Flare has the same list for every make, so only there the make can still change.
    const choose = names.every(n => n === 'flare');
    const empty = s.boxes.every(b => !names.some(n => b.held[n]));
    panel(`Set up the firewall · ${s.site}`, `${empty ? '<p class="ids-note">The lists have not reached the Stratum Relay yet. You can prepare the firewall now: it gets them as soon as they are there.</p>' : ''}
      ${boxes.length > 1 ? `<label>Read from<select data-box>${boxes.map((b, i) => `<option value="${i}">${esc(b.name)} (${esc(b.address)})</option>`).join('')}</select><small>Every Stratum Relay here offers the same lists. One is enough: while it is away, the firewall keeps its last copy.</small></label>` : ''}
      ${choose ? `<label>Firewall at this site<select data-brand>${options([['fortigate', 'FortiGate'], ['paloalto', BRANDS.paloalto], ['unifi', 'UniFi gateway'], ['watchguard', 'WatchGuard Firebox'], ['other', BRANDS.other]], s.firewall.startsWith('fortigate') ? 'fortigate' : s.firewall)}</select></label>` : ''}
      <div data-text></div>
      <p><small>${s.direct ? '<b>Copy the address now.</b> It is this site\'s secret, and Stratum does not show it again. The firewall must reach it over HTTPS.' : `The firewall must reach TCP 6516 on the Stratum Relay from an address in this site's networks${s.networks ? ` (${esc(s.networks)})` : ''}.`} If something harmless is blocked, a platform administrator adds it to the allowlist under Keys and allowlist, and the firewall lets it through after its next update.</small></p>`, null);
    const form = $('guide'), text = form.querySelector('[data-text]'), select = form.querySelector('[data-box]'), brand = form.querySelector('[data-brand]');
    const fill = () => {
      text.innerHTML = write(brand ? brand.value : s.firewall)(names, boxes[select ? Number(select.value) : 0].url);
      text.querySelectorAll('[data-copy]').forEach(b => b.onclick = async () => { await navigator.clipboard.writeText(b.previousElementSibling.textContent); b.textContent = 'Copied' });
    };
    if (select) select.onchange = fill;
    if (brand) brand.onchange = fill;
    fill();
  }

  function bind(root, d) {
    if (!d) return;
    const site = name => d.sites.find(s => s.site === name);
    root.querySelectorAll('[data-lists]').forEach(b => b.onclick = () => setup(site(b.dataset.lists)));
    root.querySelectorAll('[data-stop]').forEach(b => b.onclick = () => stop(site(b.dataset.stop)));
    root.querySelectorAll('[data-steps]').forEach(b => b.onclick = () => steps(site(b.dataset.steps)));
  }
  // One line on the Features tab of a connector (connector_features.js).
  connectorFeatures.add({key:'feeds', page:'threatintel', name:'Threat lists for the firewall', line:'Offers lists of bad addresses and names that the site\'s firewall reads and blocks.',
    async state(name) {
      const d = await api('firewall-feeds?site=' + encodeURIComponent(name)), s = d.enabled && d.sites.find(x => x.site === name);
      if (!s) return null;
      Object.assign(state, {labels:d.labels, sizes:d.sizes});
      const reads = new Set(s.boxes.flatMap(b => b.readers.map(r => r.address))).size;
      return {badge:s.lists.length ? BADGES[shown(s)] : ['stale', 'Off'], text:!s.lists.length ? '' : reads ? `${plural(reads, 'firewall')} read it.` : 'No firewall has read a list yet.',
        actions:!s.connector ? [] : !s.enabled ? [['Turn on', () => setup(s), true]]
          : [['Set up the firewall', () => steps(s), !reads], ['Change', () => setup(s)], ['Turn off', () => stop(s)]]};
    }});
  const load = () => currentUser?.role === 'admin' ? api('firewall-feeds?site=' + encodeURIComponent($('site').value)).catch(() => null) : null;
  return {load, html, bind, flare};
})();
