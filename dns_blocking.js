'use strict';

// "DNS blocking" on Security › DNS lookups (dns_blocking.py): which sites answer DNS from
// their Stratum Sensor without the names on the threat lists, how to send clients there,
// and what was blocked. dns_lookups.js shows this panel to administrators.
const dnsBlocking = (() => {
  const {esc, panel, action, options} = opUI;
  const BADGES = {off:['stale', 'Off'], running:['online', 'Blocking'], partial:['partial', 'Check a DNS server'], unarmed:['pending', 'Answers, blocks nothing yet'], starting:['pending', 'Starting'],
    command:['pending', 'One command to run'], failed:['error', 'Not working'], waiting:['pending', 'Waiting'], offline:['error', 'Offline'], unsupported:['error', 'Needs a Linux sensor']};
  const PROVIDERS = {quad9:'Quad9 (also blocks malware itself)', cloudflare:'Cloudflare for Families (also blocks malware itself)', google:'Google (blocks nothing itself)', own:'Other DNS servers'};
  const TONES = {high:['error', 'Serious'], medium:['partial', 'Medium'], low:['stale', 'Low']};
  const mono = value => `<span class="mono">${esc(value)}</span>`;
  const plural = (n, one, many = one + 's') => `${formatCount(n)} ${n === 1 ? one : many}`;
  const when = at => `<span title="${esc(date(at))}">${ago(at)} ago</span>`;
  const code = text => `<div class="cap-command"><code>${esc(text)}</code><button type="button" data-copy>Copy</button></div>`;
  const again = () => { $('operations-view').key = null; return showOperation() };
  const copies = root => root.querySelectorAll('[data-copy]').forEach(b => b.onclick = async () => { await navigator.clipboard.writeText(b.previousElementSibling.textContent); b.textContent = 'Copied' });
  const addresses = s => [...new Set(s.boxes.flatMap(b => b.addresses))];

  const state = {note:''};

  function block(s) {
    const [css, word] = BADGES[s.state];
    const buttons = !s.connector ? '' : s.enabled
      ? `${addresses(s).length ? `<button type="button" class="primary" data-block-steps="${esc(s.site)}">Send clients here</button>` : ''}<button type="button" data-block-set="${esc(s.site)}">Change</button><button type="button" data-block-stop="${esc(s.site)}">Turn off</button>`
      : `<button type="button" class="primary" data-block-set="${esc(s.site)}">Turn on</button>`;
    const counts = s.queries ? `<p>${plural(s.queries, 'question')} in the last 24 hours, ${formatCount(s.blocked)} blocked${s.failed ? `, ${formatCount(s.failed)} without an answer` : ''}.</p>`
      : s.state === 'running' ? '<p class="ids-note">No device asks it yet. Choose <b>Send clients here</b> for the steps.</p>' : '';
    return `<article class="flow-site"><div class="op-row"><b>${esc(s.site)}</b><span class="badge ${css}">${word}</span>${buttons}</div>
      ${!s.connector ? '<p>A Stratum Sensor answers DNS. This site has none.</p>' : !s.enabled ? '' : `
      ${s.boxes.map(b => `<p><b>${esc(b.name)}</b> ${b.text.map(esc).join(' ')}</p>`).join('')}${s.command ? code(s.command) : ''}${counts}
      ${s.boxes.filter(b => b.addresses.length).length === 1 ? '<p><small>One Stratum Sensor answers here. A second one at this site keeps names working while the first is away.</small></p>' : ''}`}</article>`;
  }

  function rows(d) {
    if (!d.rows.length) return '';
    const line = (x, i) => {
      const [css, word] = x.test ? ['stale', 'Test'] : TONES[x.severity], lists = [...new Set(x.lists.map(l => l.name))].join(', ');
      const why = x.test ? 'The test name. Blocking works.' : [x.via ? `It leads to ${x.via}, which is listed` : x.listed !== x.name ? `${x.listed} is listed` : '', lists].filter(Boolean).join(' · ');
      const target = {site:x.site, mac:x.mac, ip:x.client, name:x.called};
      return [`<span class="badge ${css}">${word}</span>`, `${mono(x.name)}<small class="port-sub">${esc(why)}</small>`,
        `<button type="button" class="link" data-block-client="${i}">${esc(x.called || x.client)}</button><small class="port-sub">${x.relay ? 'A DNS server: one of its own clients asked' : esc([x.called ? x.client : '', $('site').value ? '' : x.site].filter(Boolean).join(' · '))}</small>`,
        formatCount(x.hits), when(x.last_seen),
        x.test ? '' : `<div class="drill-row-actions">${!x.relay && quarantineView.can(target) ? `<button type="button" data-block-hold="${i}">Quarantine</button>` : ''}${platformAdmin ? `<button type="button" data-block-allow="${i}">Allow</button>` : ''}</div>`];
    };
    return `<h3>Blocked names</h3><div class="ip-table">${table(['', 'Name', 'Client', 'Times', 'Last', ''], d.rows.map(line))}</div>
      <p class="wclient-meta">${d.total > d.rows.length ? `The latest ${formatCount(d.rows.length)} of ${formatCount(d.total)}, from` : 'From'} the last ${plural(d.days, 'day')}. A client here got no address. Something on it still asked, so check it for malware. Names that are not blocked are not kept.</p>`;
  }

  function html(d) {
    if (!d || !d.enabled) return '';
    return `<section class="panel" id="dns-blocking"><div class="panel-title"><h2>DNS blocking</h2></div>
      <p class="wclient-meta">A Stratum Sensor can answer DNS for its site and leave out the names on the threat lists, so a device that asks for one gets no address.${d.list ? ` The list has ${plural(d.list.items, 'name')}.` : ''} It keeps answering while Stratum is away.</p>
      ${d.hold ? `<p class="wclient-meta">${esc(d.hold)}${d.list ? ' The list from before stays in use.' : ''}</p>` : ''}
      ${state.note ? `<p class="wclient-meta" role="alert">${esc(state.note)}</p>` : ''}
      ${d.sites.map(block).join('') || '<p class="wclient-meta">No site yet.</p>'}${rows(d)}</section>`;
  }

  // ------------------------------------------------------------ settings

  const written = zones => Object.entries(zones).map(([zone, servers]) => `${zone} ${servers.join(', ')}`).join('\n');
  function read(text) {
    const zones = {};
    for (const line of text.split('\n').map(l => l.trim()).filter(Boolean)) {
      const [zone, ...servers] = line.split(/[\s,;]+/).filter(Boolean);
      if (!servers.length) throw new Error(`Write the address of the DNS server after ${zone}, for example: ${zone} 10.0.0.10`);
      zones[zone] = servers;
    }
    return zones;
  }

  function setup(s, d) {
    const provider = Object.keys(d.presets).find(k => d.presets[k].join() === s.forward.join()) || 'own';
    const fresh = !s.enabled && !Object.keys(s.zones).length, more = Object.keys(s.suggested);
    panel(`${s.enabled ? 'DNS blocking' : 'Turn on DNS blocking'} · ${s.site}`, `<label>Who answers names that are not blocked<select name="provider">${options(Object.keys(PROVIDERS).filter(k => k === 'own' || d.presets[k]).map(k => [k, PROVIDERS[k]]), provider)}</select></label>
      <label data-own>Their IPv4 addresses<input name="forward" maxlength="100" autocomplete="off" value="${esc(s.forward.join(', '))}" placeholder="For example 192.0.2.1, 192.0.2.2"></label>
      <label>Your own domains and their DNS servers<textarea name="zones" rows="4" spellcheck="false" placeholder="corp.example.com 10.0.0.10, 10.0.0.11">${esc(written(fresh ? s.suggested : s.zones))}</textarea>
        <small>One per line. <b>With Active Directory this is needed</b> if clients ask the Stratum Sensor directly: write the domain and the addresses of your domain controllers, or sign-in stops working.${fresh && more.length ? ' Filled in from your DHCP/DNS agents. Please check it.' : more.length ? ` Your DHCP/DNS agents also know ${esc(more.join(', '))}.` : ''}</small></label>
      <p><small>Turning this on changes nothing for your clients yet. They use it once your DNS or DHCP server sends them there. The steps come next.</small></p>
      <footer>${action(s.enabled ? 'Save' : 'Turn on', true)}</footer>`,
      async v => {
        const forward = v.provider === 'own' ? v.forward.split(/[\s,;]+/).filter(Boolean) : d.presets[v.provider];
        await api('dns-blocking/settings', {site:s.site, enabled:true, forward, zones:read(v.zones)});
        $('guide').close(); state.note = ''; again();
      });
    const form = $('guide'), select = form.querySelector('[name=provider]');
    const fit = () => { form.querySelector('[data-own]').hidden = select.value !== 'own' };
    select.onchange = fit; fit();
  }

  function stop(s) {
    panel(`Turn off DNS blocking · ${s.site}`, `<p><b>First point your clients somewhere else.</b> Take ${addresses(s).map(mono).join(' and ') || 'the Stratum Sensor'} out of the forwarders of your DNS servers, or out of the DNS servers that DHCP hands out, and wait until the leases are renewed.</p>
      <p>Stratum then closes the port at once. A device that still asks there cannot open websites or sign in.</p><footer>${action('Turn off', true)}</footer>`,
      async () => { await api('dns-blocking/settings', {site:s.site, enabled:false}); $('guide').close(); again() });
  }

  // ------------------------------------------------------------ steps

  function windows(s, at) {
    const spare = s.forward.find(f => !at.includes(f));
    return `<ol class="feed-steps"><li><p>On each Windows DNS server, open PowerShell as administrator and write down what is there now:</p>${code('Get-DnsServerForwarder')}</li>
      <li><p>Send its questions to the Stratum Sensor first${spare ? `, and to ${mono(spare)} only while the Stratum Sensor does not answer` : ''}:</p>${code(`Set-DnsServerForwarder -IPAddress ${[...at, spare].filter(Boolean).join(',')} -EnableReordering $false -UseRootHint $false -Timeout 3`)}</li></ol>
      <p>Your clients keep their DNS servers and your own domain is not touched. ${spare ? 'If the Stratum Sensor is away, names still work and are not blocked by Stratum until it is back. ' : ''}Blocked names show with your DNS server as the client. With a DHCP/DNS agent on it, the lookups on this page say which device asked.</p>`;
  }
  function dhcp(s, at) {
    const zones = Object.keys(s.zones);
    return `${zones.length ? '' : '<p class="ids-note"><b>No domain of your own is set.</b> If you have Active Directory, add it under <b>Change</b> first, or use the Windows DNS way. Otherwise sign-in stops working.</p>'}
      <ol class="feed-steps"><li><p>In your DHCP server's settings for the clients, set the DNS server to ${at.map(mono).join(' and ')}, and take the others out. A client may use any server on its list, so a public one there lets bad names through.</p></li>
      <li><p>Try it with one network first. Clients change over when they renew their lease, or at once after they reconnect.</p></li></ol>
      <p>${at.length > 1 ? 'Each Stratum Sensor answers for the other.' : '<b>While this one Stratum Sensor is off, these clients cannot open anything by name.</b> Add a second Stratum Sensor to this site for that.'} Servers and domain controllers keep their own DNS settings.</p>`;
  }

  function steps(s, d) {
    const at = addresses(s);
    panel(`Send clients to the Stratum Sensor · ${s.site}`, `<label>Your clients get their DNS from<select data-way>${options([['windows', 'Windows DNS servers, such as Active Directory'], ['dhcp', 'The router, the firewall or a DHCP server']], s.agents || Object.keys(s.zones).length ? 'windows' : 'dhcp')}</select></label>
      <div data-text></div>
      <p><b>See whether it works.</b> On a client, look up the test name. It does not exist, and within a minute or two it shows under Blocked names here.</p>${code('nslookup ' + d.test)}
      <p><small><b>So that nothing goes around it:</b> on your firewall, block TCP and UDP 53 and 853 from clients to the internet, except from ${at.map(mono).join(', ')} and your DNS servers. A browser with its own encrypted DNS over HTTPS, and a client that gets a DNS server over IPv6, can still go around it.</small></p>`, null);
    const form = $('guide'), select = form.querySelector('[data-way]');
    const fill = () => { form.querySelector('[data-text]').innerHTML = (select.value === 'windows' ? windows : dhcp)(s, at); copies(form) };
    select.onchange = fill;
    fill();
  }

  function allow(x) {
    const name = x.via || x.name;
    panel('Allow ' + name, `<p>${esc(name)} is never blocked again, at any site and on every list that Stratum hands out. It takes a few minutes to reach the Stratum Sensors.</p><p>Only do this if you know the name is harmless.</p><footer>${action('Allow', true)}</footer>`,
      async () => { await api('dns-blocking/allow', {name}); $('guide').close(); state.note = `${name} is allowed. The Stratum Sensors get the new list within a few minutes.`; again() });
  }

  function bind(root, d) {
    if (!d) return;
    const site = name => d.sites.find(s => s.site === name);
    const on = (what, act) => root.querySelectorAll(`[data-block-${what}]`).forEach(b => b.onclick = () => act(b.getAttribute('data-block-' + what)));
    on('set', v => setup(site(v), d));
    on('stop', v => stop(site(v)));
    on('steps', v => steps(site(v), d));
    on('client', v => { const x = d.rows[v]; clientDetail.openFor({site:x.site, ip:x.client, mac:x.mac, name:x.called}) });
    on('hold', v => { const x = d.rows[v]; quarantineView.open({site:x.site, mac:x.mac, ip:x.client, name:x.called}) });
    on('allow', v => allow(d.rows[v]));
    const box = root.querySelector('#dns-blocking');
    if (box) copies(box);
  }
  // One line on the Features tab of a connector (connector_features.js).
  connectorFeatures.add({key:'dns', page:'dnslookups', name:'DNS blocking', line:'Answers DNS for the site and leaves out malware and phishing names.',
    async state(name) {
      const d = await api('dns-blocking?site=' + encodeURIComponent(name)), s = d.enabled && d.sites.find(x => x.site === name);
      if (!s) return null;
      return {badge:BADGES[s.state], text:!s.enabled ? '' : s.queries ? `${plural(s.queries, 'question')} in the last 24 hours, ${formatCount(s.blocked)} blocked.` : 'No device asks it yet.',
        actions:!s.connector ? [] : !s.enabled ? [['Turn on', () => setup(s, d), true]]
          : [...(addresses(s).length ? [['Send clients here', () => steps(s, d), !s.queries]] : []), ['Change', () => setup(s, d)], ['Turn off', () => stop(s)]]};
    }});
  const load = () => currentUser?.role === 'admin' ? api('dns-blocking?site=' + encodeURIComponent($('site').value)).catch(() => null) : null;
  return {load, html, bind};
})();
