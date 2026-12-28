'use strict';

// Security › Overview: every Security page of the selected site in one list, in three groups:
// what needs a look, what works and found nothing, and what cannot see anything yet. An empty
// page says nothing by itself, so each line also says whether its page receives anything.
// Nothing is stored and nothing is read from a device: it asks the pages' own addresses, and
// a page that fails or is not allowed says so in its own line.
const securityOverview = (() => {
  const esc = escapeText;
  const plural = (n, one, many = one + 's') => `${formatCount(n)} ${n === 1 ? one : many}`;
  const FRESH = 900;  // a firewall that sent a message this recently is sending
  const EVERY = 300;  // the sidebar counts are read again this often
  const span = s => s < 5400 ? `${Math.max(1, Math.round(s / 60))} min` : s < 172800 ? `${Math.round(s / 3600)} h` : `${Math.round(s / 86400)} days`;

  const has = name => Object.hasOwn(operationsPages, name) || name in titles;
  // What each page is asked. `need` keeps people from a request they are not allowed to make.
  const sources = {
    suspicious: {path:site => 'suspicious?site=' + site, need:() => !currentUser.monitor_only},
    lan: {path:site => 'lan-threats?site=' + site, need:() => !currentUser.monitor_only},
    intrusion: {path:site => 'intrusion?site=' + site, need:() => admin},
    matches: {path:site => 'intrusion/matches?hours=24&site=' + site, need:() => admin},
    advice: {path:site => 'quarantine/advice?site=' + site, need:() => admin},
    held: {path:site => 'quarantine?site=' + site, need:() => admin},
    cves: {path:site => 'cves?site=' + site},
    rules: {path:site => 'firewall-rules?site=' + site, need:() => admin},
    firewalls: {path:site => 'firewalls?site=' + site},
    decrypted: {path:site => 'decrypted?site=' + site, need:() => admin},
    feeds: {path:() => 'suspicious/feeds'},
    // Pages that not every release has. They are asked only when this console has the page.
    intel: {path:() => 'threat-intel/summary', optional:true, need:() => has('threatintel')},
    dns: {path:site => 'dns-lookups/summary?site=' + site, optional:true, need:() => has('dnslookups') && !currentUser.monitor_only},
    scans: {path:site => 'site-scans/summary?site=' + site, optional:true, need:() => has('exposure') && !currentUser.monitor_only},
    incidents: {path:site => 'incidents/summary?site=' + site, optional:true, need:() => has('incidents') && admin},
    decoys: {path:site => 'decoys/summary?site=' + site, optional:true, need:() => has('decoys') && accessible('decoys')},
  };

  async function read(names) {
    const site = encodeURIComponent($('site').value);
    const out = {};
    await Promise.all(names.map(async name => {
      const s = sources[name];
      if (s.need && !s.need()) return void (out[name] = {denied:true});
      try { out[name] = {data:await api(s.path(site))} }
      catch (error) { out[name] = s.optional ? {missing:true} : {error:error.message} }
    }));
    return out;
  }

  // ------------------------------------------------------------ one line for each page
  // Each returns {state, head, text, count}: state is look (needs a look), clear (works and
  // found nothing), blind (cannot see anything yet) or tool (a page to work with, nothing to judge).

  const judges = {
    suspicious(r) {
      const d = r.suspicious.data, c = d.counts, n = c.high + c.medium;
      const watched = d.watched.access_ports;
      const watching = watched ? `${plural(watched, 'access port')} on ${plural(d.watched.switches, 'switch', 'switches')} watched` : 'No access port is read yet';
      if (n) return {state:'look', count:c.high, head:[c.high ? `${formatCount(c.high)} high` : '', c.medium ? `${formatCount(c.medium)} medium` : ''].filter(Boolean).join(', '), text:`${watching}.${c.low ? ` ${plural(c.low, 'low finding')} too.` : ''}`};
      if (!watched) return {state:'blind', head:'No access port is read yet', text:'Add a switch, or wait for its first poll. Clients on threat lists also need firewall logs.'};
      return {state:'clear', head:'Nothing suspicious', text:`${watching}.${c.low ? ` ${plural(c.low, 'low finding')} worth knowing.` : ''}${d.expected ? ` ${plural(d.expected, 'finding')} marked as expected.` : ''}`};
    },
    'lan-threats'(r) {
      const d = r.lan.data, c = d.coverage, n = d.counts.servers + d.counts.arp;
      const dhcp = c.logs || c.requests || c.firewalls || c.flows, arp = c.arp;
      const gap = !arp && !dhcp ? 'Nothing can be detected yet' : !arp ? 'ARP spoofing cannot be detected yet' : !dhcp ? 'A rogue DHCP server cannot be detected yet' : '';
      if (n) return {state:'look', count:n, head:[d.counts.servers ? plural(d.counts.servers, 'unknown DHCP server') : '', d.counts.arp ? plural(d.counts.arp, 'ARP spoofing finding') : ''].filter(Boolean).join(', '), text:gap ? gap + '.' : 'Open the page to see where each one is.'};
      if (!arp && !dhcp) return {state:'blind', head:gap, text:'No switch reports client addresses or sends syslog, and no DHCP requests or traffic records arrive.'};
      return {state:'clear', head:'No unknown DHCP server, no ARP spoofing', text:gap ? gap + '. The page says what is missing.' : `${plural(d.protected_total, 'protected address', 'protected addresses')}, ${plural(d.servers.filter(s => s.active).length, 'DHCP server')} seen.`, partial:!!gap};
    },
    intrusion(r) {
      const sites = r.intrusion.data.sites, on = sites.filter(s => s.enabled);
      const c = r.matches.data?.counts || {high:0, medium:0, low:0};
      const n = c.high + c.medium;
      // running: compared now. partial: overloaded. Anything else of a site that is on does not compare.
      const works = on.filter(s => ['running', 'partial'].includes(s.state));
      const stuck = on.filter(s => !works.includes(s) && !['setup', 'starting', 'quiet'].includes(s.state));
      const first = (stuck[0] || on.find(s => !works.includes(s)) || {}).text || '';
      if (n) return {state:'look', count:c.high, head:[c.high ? `${formatCount(c.high)} serious` : '', c.medium ? `${formatCount(c.medium)} medium` : ''].filter(Boolean).join(', ') + ' in 24 hours', text:works.length === on.length ? 'Traffic is being compared with the rules.' : first};
      if (stuck.length) return {state:'look', head:'Not working', text:first};
      if (!works.length) return {state:'blind', head:on.length ? 'Nothing arrives yet' : 'Off', text:on.length ? first : 'Turn it on for a site, and send firewall logs or a copy of the traffic to the Stratum Sensor there.'};
      return {state:'clear', head:'Nothing found in 24 hours', text:`Traffic is being compared with the rules${sites.length > 1 ? ` at ${works.length} of ${plural(sites.length, 'site')}` : ''}.${c.low ? ` ${plural(c.low, 'low finding')}.` : ''}`, partial:works.length < on.length};
    },
    quarantine(r) {
      const waiting = r.advice.data.waiting, held = r.held.data.open.length;
      const auto = r.advice.data.sites.filter(s => (s.kinds || []).length).length;
      const rest = `${held ? plural(held, 'client') + ' in quarantine now' : 'No client is in quarantine'}. Acting without a person is ${auto ? 'on' : 'off'}.`;
      if (waiting) return {state:'look', count:waiting, head:`${plural(waiting, 'client')} recommended for quarantine`, text:rest};
      return {state:held ? 'clear' : 'tool', head:held ? plural(held, 'client') + ' in quarantine' : 'Nobody recommended, nobody held', text:`Acting without a person is ${auto ? 'on' : 'off'}.`};
    },
    cves(r) {
      const d = r.cves.data, kev = d.findings.filter(f => f.kev).length, now1 = d.findings.filter(f => f.priority === 1).length;
      const scanned = d.devices.filter(x => x.state === 'scanned').length, all = d.devices.length;
      const checked = `${formatCount(scanned)} of ${plural(all, 'device')} checked`;
      if (kev || now1) return {state:'look', count:kev, head:[kev ? `${formatCount(kev)} known exploited` : '', now1 ? `${formatCount(now1)} to patch now` : ''].filter(Boolean).join(', '), text:`${checked}. ${plural(d.findings.length, 'vulnerability', 'vulnerabilities')} in all.`};
      if (!d.state.finished || !scanned) return {state:'blind', head:all ? 'Not checked yet' : 'No device to check', text:!d.enabled ? 'Vulnerability lookups are turned off on this server.' : d.state.errors?.length ? 'The last download failed. Open the page for the reason.' : all ? 'The first download of vulnerability data has not finished.' : 'Add a switch or firewall first.'};
      return {state:'clear', head:d.findings.length ? `${plural(d.findings.length, 'vulnerability', 'vulnerabilities')}, none urgent` : 'No known vulnerability', text:`${checked}, ${span(now() - d.state.finished)} ago.`, partial:scanned < all};
    },
    security() {
      const mine = ports(scoped()).filter(({d}) => ['online', 'partial'].includes(status(d)));
      const locked = mine.filter(({p}) => p.security_locked).length, secured = mine.filter(({p}) => p.secure_count).length;
      if (locked) return {state:'look', count:locked, head:`${plural(locked, 'port')} locked`, text:'The switch shut them after an unknown device connected.'};
      if (!secured) return {state:'tool', head:'No port is locked', text:'No switch here reports secure addresses, so port security is probably not in use.'};
      return {state:'clear', head:'No port is locked', text:`${plural(secured, 'port')} with secure addresses.`};
    },
    'firewall-rules'(r) {
      const d = r.rules.data, c = d.counts;
      if (!d.firewalls.length) return {state:'blind', head:'No FortiGate here', text:'Rules are read from a FortiGate with a REST API token.'};
      if (c.urgent) return {state:'look', count:c.urgent, head:`${plural(c.urgent, 'rule')} to look at first`, text:`${formatCount(c.open)} too open, ${formatCount(c.hidden)} hidden behind others, ${formatCount(c.unused)} unused.`};
      return {state:'clear', head:'No urgent rule', text:`${plural(c.all, 'rule')} read. ${formatCount(c.unused)} unused, ${formatCount(c.hidden)} hidden behind others.`};
    },
    firewall(r) {
      const list = r.firewalls.data.firewalls;
      const live = list.filter(f => f.last_seen && now() - f.last_seen < FRESH), silent = list.filter(f => !live.includes(f));
      if (!list.length) return {state:'blind', head:'No firewall sends logs', text:'Clients on threat lists, DNS lookups and intrusion detection all need them. Add a firewall and point its syslog at the Stratum Sensor.'};
      if (silent.length) return {state:live.length ? 'look' : 'blind', head:live.length ? `${formatCount(silent.length)} of ${plural(list.length, 'firewall')} silent` : list.length === 1 ? 'The firewall sends no logs now' : 'No firewall sends logs now',
        text:silent.slice(0, 3).map(f => `${f.name}: ${f.last_seen ? 'last message ' + span(now() - f.last_seen) + ' ago' : 'no message yet'}`).join('. ') + '.'};
      return {state:'clear', head:`${plural(live.length, 'firewall')} ${live.length === 1 ? 'sends' : 'send'} logs`, text:'Their traffic is checked against the threat lists.'};
    },
    decrypted(r) {
      const sites = r.decrypted.data.sites, on = sites.filter(s => s.enabled);
      const works = on.filter(s => s.state === 'running'), bad = on.filter(s => !works.includes(s));
      if (!on.length) return {state:'tool', head:'Off', text:'Optional. A firewall that decrypts HTTPS can send a readable copy for deeper checks.'};
      if (bad.length) return {state:'look', head:'Not arriving', text:bad[0].text || 'Open the page for the reason.'};
      return {state:'clear', head:'Decrypted traffic arrives', text:`At ${plural(works.length, 'site')}.`};
    },
    threatintel(r) {
      if (r.intel.data) {
        const d = r.intel.data;
        if (!d.enabled) return {state:'blind', head:'Turned off', text:'Threat lists are turned off on this server.'};
        if (!d.sources_ready) return {state:'blind', head:'No list downloaded yet', text:d.sources_failing ? `${plural(d.sources_failing, 'source')} could not be downloaded.` : 'The first download has not finished.'};
        const text = `${formatCount(d.indicators)} known bad addresses and names from ${formatCount(d.sources_ready)} of ${plural(d.sources_total, 'source')}${d.finished ? `, ${span(now() - d.finished)} ago` : ''}.`;
        if (d.matches_24h) return {state:'look', count:d.matches_24h, head:`${plural(d.matches_24h, 'match', 'matches')} in 24 hours`, text};
        return {state:'clear', head:'No match in 24 hours', text, partial:!!d.sources_failing};
      }
      const d = r.feeds.data, ready = d.feeds.filter(f => f.state === 'ok' || f.count).length;
      if (!d.enabled) return {state:'blind', head:'Turned off', text:'Threat lists are turned off on this server.'};
      if (!ready) return {state:'blind', head:'No list downloaded yet', text:'The first download has not finished.'};
      return {state:'clear', head:`${formatCount(d.indicators)} known bad addresses and names`, text:`From ${formatCount(ready)} of ${plural(d.feeds.length, 'list')}${d.finished ? `, ${span(now() - d.finished)} ago` : ''}. Matches show under Suspicious clients.`};
    },
    incidents(r) {
      const d = r.incidents.data, n = (d.high || 0) + (d.medium || 0);
      if (d.open || n) return {state:'look', count:d.open || n, head:d.open ? `${plural(d.open, 'incident')} nobody has looked at` : `${plural(n, 'incident')} not resolved`, text:d.high ? `${plural(d.high, 'serious incident')} not resolved.` : 'Open the page to see what happened, in order.'};
      return {state:'clear', head:'No open incident', text:'Related alarms at a site are shown together as one incident.'};
    },
    decoys(r) {
      const d = r.decoys.data, n = d.high || d.hits || 0;
      if (n) return {state:'look', count:n, head:`${plural(d.hits || n, 'source')} touched a decoy in 24 hours`, text:d.high ? `${plural(d.high, 'of them is', 'of them are')} serious.` : 'Open the page to see who it was.'};
      if (!d.listening) return {state:'blind', head:d.sites ? 'No decoy listens now' : 'Off', text:d.sites ? 'Decoys are turned on, but the Stratum Sensor does not offer them now.' : 'Turn decoys on for a site to see who probes the network from inside.'};
      return {state:'clear', head:'Nobody touched a decoy in 24 hours', text:`Decoys listen at ${plural(d.listening, 'site')}.`};
    },
    exposure(r) {
      const d = r.scans.data, n = (d.open_public || 0) + (d.high || 0);
      if (!d.scanned) return {state:'blind', head:'Nothing scanned yet', text:'Open the page to scan this site from the internet side and from its Stratum Sensor.'};
      if (n) return {state:'look', count:n, head:[d.open_public ? plural(d.open_public, 'service') + ' open to the internet' : '', d.high ? plural(d.high, 'serious weakness', 'serious weaknesses') : ''].filter(Boolean).join(', '), text:'Open the page to see where each one is.'};
      return {state:'clear', head:'Nothing serious found', text:d.medium || d.low ? `${plural((d.medium || 0) + (d.low || 0), 'smaller finding')}.` : 'The last scan found nothing open that should not be.'};
    },
    dnslookups(r) {
      const d = r.dns.data;
      if (!d.reporting) return {state:'blind', head:d.servers ? 'No DNS server reports lookups' : 'No DNS server with an agent', text:'The DHCP/DNS agent on a DNS server reports which client looked up which name.'};
      if (d.malicious) return {state:'look', count:d.malicious_clients, head:`${plural(d.malicious_clients, 'client')} looked up known bad names`, text:`${plural(d.malicious, 'lookup')} of ${formatCount(d.lookups)} in 24 hours.`};
      return {state:'clear', head:'No known bad name looked up', text:`${plural(d.lookups, 'lookup')} by ${plural(d.clients, 'client')} in 24 hours, from ${plural(d.reporting, 'DNS server')}.`};
    },
  };

  // The pages in the order of the sidebar, with what each one needs. A page that is not in
  // this console (another release) is left out.
  const lines = [
    ['suspicious', 'Suspicious clients', ['suspicious']],
    ['lan-threats', 'DHCP and ARP', ['lan']],
    ['quarantine', 'Quarantine', ['advice', 'held']],
    ['cves', 'CVEs', ['cves']],
    ['security', 'Port security', []],
    ['firewall-rules', 'Firewall rules', ['rules']],
    ['firewall', 'Firewall logs', ['firewalls']],
    ['decrypted', 'Decrypted traffic', ['decrypted']],
    ['intrusion', 'Intrusion detection', ['intrusion', 'matches']],
    ['threatintel', 'Threat intelligence', ['intel', 'feeds']],
    ['dnslookups', 'DNS lookups', ['dns']],
    ['exposure', 'Exposure scan', ['scans']],
    ['decoys', 'Deception', ['decoys']],
    ['incidents', 'Incidents', ['incidents']],
  ];

  function judge(r) {
    const out = [];
    for (const [page, name, needs] of lines) {
      const got = needs.map(n => r[n]);
      // Threat lists have a page only in a release that has the summary. Older ones keep the line, without a link.
      const link = page === 'threatintel' ? !!r.intel?.data && !!titles[page] : !!titles[page];
      if (page === 'dnslookups' && !r.dns?.data) continue;
      if (page === 'exposure' && !r.scans?.data) continue;
      if (page === 'incidents' && !r.incidents?.data) continue;
      if (page === 'decoys' && !r.decoys?.data) continue;
      if (page === 'threatintel' && !r.intel?.data && !r.feeds?.data) continue;
      if (page !== 'threatintel' && got.some(g => g?.denied)) continue;
      if (page === 'threatintel' && r.feeds?.denied) continue;
      if (link && !accessible(page)) continue;
      const failed = page === 'threatintel' ? null : got.find(g => g?.error);
      let item;
      if (failed) item = {state:'look', head:'Could not be read', text:failed.error};
      else {
        try { item = judges[page](r) }
        catch { item = {state:'look', head:'Could not be read', text:'This page answered in a way the overview does not understand. Open it to see its state.'} }
      }
      out.push({page, name, link, ...item});
    }
    return out;
  }

  // ------------------------------------------------------------ the sidebar

  // The counts beside the Security pages, without opening each page first.
  function counts(items) {
    const set = (id, page, title) => {
      const el = $(id), item = items.find(x => x.page === page);
      if (!el || !item) return;
      const n = item.state === 'look' ? item.count || 0 : 0;
      el.hidden = !n; el.textContent = String(n); el.title = n ? title(n) : '';
    };
    set('suspect-count', 'suspicious', n => n + ' high-severity suspicious clients');
    set('lan-count', 'lan-threats', n => plural(n, 'finding'));
    set('cve-count', 'cves', n => n + ' known-exploited CVEs');
    set('rule-count', 'firewall-rules', n => plural(n, 'rule') + ' to look at first');
    const all = $('security-all-count'), n = items.filter(x => x.state === 'look').length;
    if (all) { all.hidden = !n; all.textContent = String(n); all.title = n ? `${plural(n, 'page')} to look at` : '' }
  }

  const everything = () => [...new Set(lines.flatMap(l => l[2]))];
  let last = {key:'', at:0, busy:false};
  // Called with every refresh of the inventory. It asks at most every five minutes, and at once for another site.
  async function refresh() {
    if (preview() || !currentUser || page === 'sec-overview') return;
    const key = `${currentUser.tenant}/${$('site').value}`;
    if (last.busy || (key === last.key && now() - last.at < EVERY)) return;
    last = {key, at:now(), busy:true};
    try {
      const items = judge(await read(everything()));
      if (key === `${currentUser.tenant}/${$('site').value}`) counts(items);
    } catch { /* The counts stay as they were. */ }
    last.busy = false;
  }

  // ------------------------------------------------------------ the page

  const groups = [
    ['look', 'Needs a look', 'weak'],
    ['clear', 'Working, nothing found', ''],
    ['blind', 'Cannot see anything yet', ''],
  ];
  const marks = {look:['error', 'Look'], clear:['online', 'Clear'], blind:['stale', 'No data'], tool:['', '']};

  function row(x) {
    const [tone, word] = x.partial ? ['partial', 'Partly'] : marks[x.state];
    const name = `${objectIcon(navigationIcons[x.page] || illustratedIcons.has(x.page) ? x.page : 'security')}<b>${esc(x.name)}</b>`;
    return `<li class="sec-line ${x.state}">
      <span class="sec-name">${x.link ? `<button type="button" class="link" data-go="${esc(x.page)}">${name}</button>` : name}</span>
      <span class="sec-state">${word ? `<span class="badge ${tone}">${word}</span>` : ''}<strong>${esc(x.head)}</strong><small>${esc(x.text)}</small></span>
      ${x.link ? `<button type="button" data-go="${esc(x.page)}" aria-label="Open ${esc(x.name)}">Open</button>` : '<span></span>'}</li>`;
  }

  function draw(root, items) {
    const of = state => items.filter(x => x.state === state);
    const tile = ([state, label, bad]) => `<div class="metric ${bad && of(state).length ? bad : ''}"><span>${label}</span><strong>${formatCount(of(state).length)}</strong></div>`;
    const blind = of('blind'), look = of('look');
    const lead = look.length ? `${plural(look.length, 'page')} ${look.length === 1 ? 'needs' : 'need'} a look.`
      : blind.length ? 'Nothing was found, but not everything can see yet.' : 'Nothing was found, and every page receives what it needs.';
    const section = ([state, label]) => of(state).length ? `<section class="panel"><div class="panel-title"><h2>${label}</h2></div>
      ${state === 'blind' ? '<p class="wclient-meta">An empty page here does not mean the network is clean. Each of these waits for something to be set up or to arrive.</p>' : ''}
      <ul class="sec-lines">${of(state).map(row).join('')}</ul></section>` : '';
    const tools = of('tool');
    root.innerHTML = `<div class="ipam sec-overview">
      <section class="panel"><div class="wclient-stats">${groups.map(tile).join('')}</div>
        <p class="wclient-meta" role="status">${icon(look.length ? 'warning' : 'check')} ${esc(lead)}${$('site').value ? '' : ' All sites together.'}</p></section>
      ${groups.map(section).join('')}
      ${tools.length ? `<section class="panel"><div class="panel-title"><h2>Nothing to report</h2></div><ul class="sec-lines">${tools.map(row).join('')}</ul></section>` : ''}
      ${accessible('acls') ? `<p class="wclient-meta">Access control lists are written under <button type="button" class="link" data-go="acls">ACLs</button>. Alerts for these pages are chosen under <button type="button" class="link" data-go="alerts">Alerts</button>.</p>` : ''}</div>`;
    root.querySelectorAll('[data-go]').forEach(b => b.onclick = () => navigate(b.dataset.go));
  }

  async function show(root, current) {
    if (preview()) return void (root.innerHTML = demoOnly('The Security overview', 'It puts the Security pages of a real server together.'));
    if (!root.querySelector('.sec-overview')) root.innerHTML = '<section class="panel"><p class="wclient-meta" role="status">Asking every Security page…</p></section>';
    const key = `${currentUser.tenant}/${$('site').value}`;
    const items = judge(await read(everything()));
    if (!current()) return;
    last = {key, at:now(), busy:false};
    counts(items);
    draw(root, items);
  }
  return {page:show, refresh, judge};
})();
operationsPages['sec-overview'] = securityOverview.page;
