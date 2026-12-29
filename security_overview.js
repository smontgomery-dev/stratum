'use strict';

// Security › Overview: every Security page of the selected site in one list, in three groups:
// what needs a look, what works and found nothing, and what cannot see anything yet. An empty
// page says nothing by itself, so each line also says whether its page receives anything.
// Nothing is read from a device: it asks the pages' own addresses, and a page that fails or
// is not allowed says so in its own line.
//
// The same answers are the one source of every Security alert: the mark on the closed Security
// section, the mark on each entry in it, and the list above the page that says which finding
// it is. So the numbers always add up. An alert that is dismissed (security_alerts.py) leaves
// all three, and its finding stays on the page.
const securityOverview = (() => {
  const esc = escapeText;
  const plural = (n, one, many = one + 's') => `${formatCount(n)} ${n === 1 ? one : many}`;
  const FRESH = 900;  // a firewall that sent a message this recently is sending
  const EVERY = 300;  // the sidebar counts are read again this often
  const HERE = 60;    // and those of the page on the screen this often
  const SHORT = 5;    // alerts listed above a page before "Show all"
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
    decrypted: {path:site => 'decrypted?site=' + site, need:() => accessible('decrypted')},
    feeds: {path:() => 'suspicious/feeds'},
    // Pages that not every release has. They are asked only when this console has the page.
    fakes: {path:site => 'lookalikes/summary?site=' + site, optional:true, need:() => admin && has('threatintel')},
    intel: {path:() => 'threat-intel/summary', optional:true, need:() => has('threatintel')},
    dns: {path:site => 'dns-lookups/summary?site=' + site, optional:true, need:() => has('dnslookups') && !currentUser.monitor_only},
    scans: {path:site => 'site-scans/summary?site=' + site, optional:true, need:() => has('exposure') && !currentUser.monitor_only},
    segments: {path:site => 'segmentation/summary?site=' + site, optional:true, need:() => has('segmentation') && admin},
    incidents: {path:site => 'incidents/summary?site=' + site, optional:true, need:() => has('incidents') && admin},
    decoys: {path:site => 'decoys/summary?site=' + site, optional:true, need:() => has('decoys') && accessible('decoys')},
    dismissed: {path:site => 'security-alerts/dismissed?site=' + site, optional:true},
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

  // ------------------------------------------------------------ the alerts of each page
  // What a page wants somebody to look at, one entry per finding: {item, sites, severity,
  // title, where, find}. item is the page's own id of it, find the words or the selector
  // that lead to it on the page. own: the page has a "handled" of its own, used instead.

  const inSite = x => !$('site').value || x.site === $('site').value;
  const place = (...parts) => parts.filter(Boolean).join(' · ');
  const found = {
    suspicious: r => r.suspicious.data.findings.filter(f => !f.expected && f.severity !== 'low').map(f => ({
      item:f.id, sites:[f.site], severity:f.severity, title:f.title,
      where:place([f.device_name, f.port].filter(Boolean).join(' '), f.macs[0] || f.ips[0]), at:`[data-finding="${CSS.escape(f.id)}"]`})),
    'lan-threats': r => {
      const d = r.lan.data, spot = p => p ? [p.name, p.port].filter(Boolean).join(' ') : '';
      return [
        ...d.servers.filter(s => s.status === 'unknown' && s.active).map(s => ({item:s.id, sites:[s.site], severity:s.blocked && !s.heard.length ? 'medium' : 'high',
          title:'Unknown DHCP server', where:place(s.ip || s.mac, spot(s.place)), find:['Unknown DHCP server', s.ip || s.mac || '']})),
        ...d.threats.filter(x => !x.ignored && x.severity !== 'low').map(x => ({item:x.id, sites:[x.site], severity:x.severity,
          title:x.title, where:place(x.ip || x.mac, spot(x.place)), find:[x.mac || x.ip || '']})),
        ...(d.switches || []).filter(s => s.status === 'unknown' && s.active).map(s => ({item:s.id, sites:[s.site], severity:'medium',
          title:s.how === 'crowd' ? 'Possible unknown switch' : 'Unknown switch', where:place(s.name || s.ip || s.mac, spot(s.place)),
          find:[s.how === 'crowd' ? 'Possible unknown switch' : 'Unknown switch', s.how === 'crowd' ? s.place?.port || '' : s.name || s.ip || s.mac || '']})),
      ];
    },
    quarantine: r => r.advice.data.items.filter(x => ['open', 'acting'].includes(x.state)).map(x => ({
      item:x.id, sites:[x.site], severity:x.severity === 'high' ? 'high' : 'medium', title:x.title, where:place(x.name || x.mac, x.ip), find:[x.mac]})),
    cves: r => {
      const d = r.cves.data, site = Object.fromEntries(d.devices.map(x => [x.id, x.site]));
      return d.findings.filter(f => f.kev || f.priority === 1).map(f => ({item:f.id, sites:[...new Set(f.devices.map(id => site[id]).filter(Boolean))], severity:'high',
        title:f.id, where:place(f.kev ? 'Known exploited' : 'Patch now', plural(f.devices.length, 'device')), at:`[data-open="${CSS.escape(f.id)}"]`}));
    },
    security: () => locked().map(({d, p}) => ({item:`${d.id}|${p.port}`, sites:[d.site], severity:'high', title:'Port locked', where:place(`${d.name} ${p.port}`, p.description),
      open:() => inspect(d.id, p.port)})),
    'firewall-rules': r => r.rules.data.rules.flatMap(x => x.findings.filter(f => f.severity === 'high').map(f => ({
      item:`${x.device}|${x.key}|${f.kind}`, sites:[x.site], severity:'high', title:{hidden:'Hidden rule', open:'Rule too open', unused:'Unused rule', disabled:'Rule switched off'}[f.kind] || 'Rule to look at',
      where:place(x.name ? `${x.name} (ID ${x.id})` : `Rule ID ${x.id}`, x.firewall), find:[x.name ? `${x.name} (ID ${x.id})` : `Rule ID ${x.id}`]}))),
    firewall: r => {
      const list = r.firewalls.data.firewalls, silent = list.filter(f => !(f.last_seen && now() - f.last_seen < FRESH));
      // All of them silent is "cannot see anything", which the overview says.
      return silent.length === list.length ? [] : silent.map(f => ({item:`silent|${f.id}|${f.last_seen || 0}`, sites:[f.site], severity:'medium', title:'Firewall sends no logs',
        where:place(f.name, f.last_seen ? `last message ${span(now() - f.last_seen)} ago` : 'no message yet'), find:[f.name]}));
    },
    decrypted: r => r.decrypted.data.sites.filter(s => s.enabled && s.state !== 'running').map(s => ({
      item:`stuck|${s.state}`, sites:[s.site], severity:'medium', title:'Decrypted traffic does not arrive', where:s.site, find:[s.site]})),
    intrusion: r => [
      ...(r.matches.data?.findings || []).filter(f => f.severity !== 'low').map(f => ({item:`${f.client}|${f.topic}`, sites:[f.site], severity:f.severity,
        title:f.head, where:place(f.client_name, f.client), find:[f.head], own:handled => ['intrusion/handled', {site:f.site, client:f.client, topic:f.topic, handled}]})),
      ...stuckSites(r).map(s => ({item:`stuck|${s.state}`, sites:[s.site], severity:'medium', title:'Intrusion detection is not working', where:s.site, find:[s.site]})),
    ],
    threatintel: r => [...(r.fakes?.data?.alerts || []).map(x => ({item:`${x.watch}|${x.name}`, sites:[x.site], severity:x.severity, title:'Lookalike of a client\'s domain',
      where:place(x.name, `imitates ${x.domain}`), find:[x.name, x.domain], own:handled => ['lookalikes/decide', {watch:x.watch, name:x.name, state:handled ? 'handled' : 'open'}]})),
    ...(r.intel.data?.alerts || []).filter(inSite).map(x => ({item:`${x.client}|${x.indicator}`, sites:[x.site], severity:x.severity === 'high' ? 'high' : 'medium',
      title:'Met a listed address or name', where:place(x.client, x.indicator), find:[x.client || '', x.indicator]}))],
    dnslookups: r => (r.dns.data.alerts || []).map(x => ({item:x.id, sites:[x.site], severity:x.severity === 'high' ? 'high' : 'medium',
      title:'Looked up a known bad name', where:place(x.client, x.name), find:[x.client, x.name]})),
    exposure: r => (r.scans.data.alerts || []).map(x => ({item:x.item, sites:[x.site], severity:x.severity, title:x.title, where:`${x.address}, port ${x.port}`, find:[x.title]})),
    segmentation: r => (r.segments.data.alerts || []).map(x => ({item:x.item, sites:[x.site], severity:x.severity, title:'Networks not separated', where:`${x.source} to ${x.target}`,
      at:`[data-check="${CSS.escape(`${x.site}|${x.item}`)}"]`})),
    decoys: r => (r.decoys.data.alerts || []).map(x => ({item:x.source, sites:[x.site], severity:x.severity, title:x.title, where:x.source, find:[x.source],
      own:handled => ['decoys/handled', {site:x.site, source:x.source, handled}]})),
  };
  const locked = () => ports(scoped()).filter(({d, p}) => p.security_locked && ['online', 'partial'].includes(status(d)));
  const comparing = s => ['running', 'partial'].includes(s.state);
  const stuckSites = r => r.intrusion.data.sites.filter(s => s.enabled && !comparing(s) && !['setup', 'starting', 'quiet'].includes(s.state));

  // An alert is gone when every site it is about dismissed it, at this severity or a higher one.
  const weight = {medium:1, high:2};
  function sort(page, alerts, dismissed) {
    const rows = dismissed.filter(x => x.page === page);
    const open = [], gone = [];
    for (const a of alerts) {
      const marks = a.sites.map(site => rows.find(x => x.site === site && x.item === a.item && weight[x.severity] >= weight[a.severity]));
      const away = marks.length && marks.every(Boolean);
      (away ? gone : open).push({...a, page, mark:away ? marks[0] : null});
    }
    open.sort((a, b) => weight[b.severity] - weight[a.severity]);
    return {open, gone};
  }

  // ------------------------------------------------------------ one line for each page
  // Each returns {state, head, text}: state is look (needs a look), clear (works and
  // found nothing), blind (cannot see anything yet) or tool (a page to work with, nothing to judge).

  const judges = {
    suspicious(r) {
      const d = r.suspicious.data, c = d.counts, n = c.high + c.medium;
      const watched = d.watched.access_ports;
      const watching = watched ? `${plural(watched, 'access port')} on ${plural(d.watched.switches, 'switch', 'switches')} watched` : 'No access port is read yet';
      if (n) return {state:'look', head:[c.high ? `${formatCount(c.high)} high` : '', c.medium ? `${formatCount(c.medium)} medium` : ''].filter(Boolean).join(', '), text:`${watching}.${c.low ? ` ${plural(c.low, 'low finding')} too.` : ''}`};
      if (!watched) return {state:'blind', head:'No access port is read yet', text:'Add a switch, or wait for its first poll. Clients on threat lists also need firewall logs.'};
      return {state:'clear', head:'Nothing suspicious', text:`${watching}.${c.low ? ` ${plural(c.low, 'low finding')} worth knowing.` : ''}${d.expected ? ` ${plural(d.expected, 'finding')} marked as expected.` : ''}`};
    },
    'lan-threats'(r) {
      const d = r.lan.data, c = d.coverage, n = d.counts.servers + d.counts.arp + (d.counts.switches || 0);
      const dhcp = c.logs || c.requests || c.firewalls || c.flows, arp = c.arp;
      const gap = !arp && !dhcp ? 'Nothing can be detected yet' : !arp ? 'ARP spoofing cannot be detected yet' : !dhcp ? 'A rogue DHCP server cannot be detected yet' : '';
      if (n) return {state:'look', head:[d.counts.servers ? plural(d.counts.servers, 'unknown DHCP server') : '', d.counts.arp ? plural(d.counts.arp, 'ARP spoofing finding') : '', d.counts.switches ? plural(d.counts.switches, 'unknown switch', 'unknown switches') : ''].filter(Boolean).join(', '), text:gap ? gap + '.' : 'Open the page to see where each one is.'};
      if (!arp && !dhcp) return {state:'blind', head:gap, text:'No switch reports client addresses or sends syslog, and no DHCP requests or traffic records arrive.'};
      return {state:'clear', head:'No unknown DHCP server, no ARP spoofing', text:gap ? gap + '. The page says what is missing.' : `${plural(d.protected_total, 'protected address', 'protected addresses')}, ${plural(d.servers.filter(s => s.active).length, 'DHCP server')} seen.`, partial:!!gap};
    },
    intrusion(r) {
      const sites = r.intrusion.data.sites, on = sites.filter(s => s.enabled);
      const c = r.matches.data?.counts || {high:0, medium:0, low:0};
      const n = c.high + c.medium;
      // running: compared now. partial: overloaded. Anything else of a site that is on does not compare.
      const works = on.filter(comparing);
      const stuck = stuckSites(r);
      const first = (stuck[0] || on.find(s => !works.includes(s)) || {}).text || '';
      if (n) return {state:'look', head:[c.high ? `${formatCount(c.high)} serious` : '', c.medium ? `${formatCount(c.medium)} medium` : ''].filter(Boolean).join(', ') + ' in 24 hours', text:works.length === on.length ? 'Traffic is being compared with the rules.' : first};
      if (stuck.length) return {state:'look', head:'Not working', text:first};
      if (!works.length) return {state:'blind', head:on.length ? 'Nothing arrives yet' : 'Off', text:on.length ? first : 'Turn it on for a site, and send firewall logs to the Stratum Relay there.'};
      return {state:'clear', head:'Nothing found in 24 hours', text:`Traffic is being compared with the rules${sites.length > 1 ? ` at ${works.length} of ${plural(sites.length, 'site')}` : ''}.${c.low ? ` ${plural(c.low, 'low finding')}.` : ''}`, partial:works.length < on.length};
    },
    quarantine(r) {
      const waiting = r.advice.data.waiting, held = r.held.data.open.length;
      const auto = r.advice.data.sites.filter(s => (s.kinds || []).length).length;
      const rest = `${held ? plural(held, 'client') + ' in quarantine now' : 'No client is in quarantine'}. Acting without a person is ${auto ? 'on' : 'off'}.`;
      if (waiting) return {state:'look', head:`${plural(waiting, 'client')} recommended for quarantine`, text:rest};
      return {state:held ? 'clear' : 'tool', head:held ? plural(held, 'client') + ' in quarantine' : 'Nobody recommended, nobody held', text:`Acting without a person is ${auto ? 'on' : 'off'}.`};
    },
    cves(r) {
      const d = r.cves.data, kev = d.findings.filter(f => f.kev).length, now1 = d.findings.filter(f => f.priority === 1).length;
      const scanned = d.devices.filter(x => x.state === 'scanned').length, all = d.devices.length;
      const checked = `${formatCount(scanned)} of ${plural(all, 'device')} checked`;
      if (kev || now1) return {state:'look', head:[kev ? `${formatCount(kev)} known exploited` : '', now1 ? `${formatCount(now1)} to patch now` : ''].filter(Boolean).join(', '), text:`${checked}. ${plural(d.findings.length, 'vulnerability', 'vulnerabilities')} in all.`};
      if (!d.state.finished || !scanned) return {state:'blind', head:all ? 'Not checked yet' : 'No device to check', text:!d.enabled ? 'Vulnerability lookups are turned off on this server.' : d.state.errors?.length ? 'The last download failed. Open the page for the reason.' : all ? 'The first download of vulnerability data has not finished.' : 'Add a switch or firewall first.'};
      return {state:'clear', head:d.findings.length ? `${plural(d.findings.length, 'vulnerability', 'vulnerabilities')}, none urgent` : 'No known vulnerability', text:`${checked}, ${span(now() - d.state.finished)} ago.`, partial:scanned < all};
    },
    security() {
      const mine = ports(scoped()).filter(({d}) => ['online', 'partial'].includes(status(d)));
      const shut = locked().length, secured = mine.filter(({p}) => p.secure_count).length;
      if (shut) return {state:'look', head:`${plural(shut, 'port')} locked`, text:'The switch shut them after an unknown device connected.'};
      if (!secured) return {state:'tool', head:'No port is locked', text:'No switch here reports secure addresses, so port security is probably not in use.'};
      return {state:'clear', head:'No port is locked', text:`${plural(secured, 'port')} with secure addresses.`};
    },
    'firewall-rules'(r) {
      const d = r.rules.data, c = d.counts;
      if (!d.firewalls.length) return {state:'blind', head:'No FortiGate here', text:'Rules are read from a FortiGate with a REST API token.'};
      if (c.urgent) return {state:'look', head:`${plural(c.urgent, 'rule')} to look at first`, text:`${formatCount(c.open)} too open, ${formatCount(c.hidden)} hidden behind others, ${formatCount(c.unused)} unused.`};
      return {state:'clear', head:'No urgent rule', text:`${plural(c.all, 'rule')} read. ${formatCount(c.unused)} unused, ${formatCount(c.hidden)} hidden behind others.`};
    },
    firewall(r) {
      const list = r.firewalls.data.firewalls;
      const live = list.filter(f => f.last_seen && now() - f.last_seen < FRESH), silent = list.filter(f => !live.includes(f));
      if (!list.length) return {state:'blind', head:'No firewall sends logs', text:'Clients on threat lists, DNS lookups and intrusion detection all need them. Add a firewall and point its syslog at the Stratum Relay.'};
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
        // Lookalike domains come from certificate records and need no list.
        const fakes = r.fakes?.data?.alerts.length || 0, names = plural(fakes, 'lookalike domain');
        if (fakes && !d.sources_ready) return {state:'look', head:names, text:'No threat list is downloaded yet.'};
        if (!d.enabled) return {state:'blind', head:'Turned off', text:'Threat lists are turned off on this server.'};
        if (!d.sources_ready) return {state:'blind', head:'No list downloaded yet', text:d.sources_failing ? `${plural(d.sources_failing, 'source')} could not be downloaded.` : 'The first download has not finished.'};
        const text = `${formatCount(d.indicators)} known bad addresses and names from ${formatCount(d.sources_ready)} of ${plural(d.sources_total, 'source')}${d.finished ? `, ${span(now() - d.finished)} ago` : ''}.`;
        // The server counts every site this person sees. The list says which.
        const here = $('site').value && d.alerts ? d.alerts.filter(inSite).length : d.matches_24h;
        if (here || fakes) return {state:'look', head:[here ? `${plural(here, 'match', 'matches')} in 24 hours` : '', fakes ? names : ''].filter(Boolean).join(', '), text};
        return {state:'clear', head:'No match in 24 hours', text, partial:!!d.sources_failing};
      }
      const d = r.feeds.data, ready = d.feeds.filter(f => f.state === 'ok' || f.count).length;
      if (!d.enabled) return {state:'blind', head:'Turned off', text:'Threat lists are turned off on this server.'};
      if (!ready) return {state:'blind', head:'No list downloaded yet', text:'The first download has not finished.'};
      return {state:'clear', head:`${formatCount(d.indicators)} known bad addresses and names`, text:`From ${formatCount(ready)} of ${plural(d.feeds.length, 'list')}${d.finished ? `, ${span(now() - d.finished)} ago` : ''}. Matches show under Suspicious clients.`};
    },
    incidents(r) {
      const d = r.incidents.data, n = (d.high || 0) + (d.medium || 0);
      if (d.open || n) return {state:'look', head:d.open ? `${plural(d.open, 'incident')} nobody has looked at` : `${plural(n, 'incident')} not resolved`, text:d.high ? `${plural(d.high, 'serious incident')} not resolved.` : 'Open the page to see what happened, in order.'};
      return {state:'clear', head:'No open incident', text:'Related alarms at a site are shown together as one incident.'};
    },
    decoys(r) {
      const d = r.decoys.data, n = d.high || d.hits || 0;
      if (n) return {state:'look', head:`${plural(d.hits || n, 'source')} touched a decoy in 24 hours`, text:d.high ? `${plural(d.high, 'of them is', 'of them are')} serious.` : 'Open the page to see who it was.'};
      if (!d.listening) return {state:'blind', head:d.sites ? 'No decoy listens now' : 'Off', text:d.sites ? 'Decoys are turned on, but the Stratum Relay does not offer them now.' : 'Turn decoys on for a site to see who probes the network from inside.'};
      return {state:'clear', head:'Nobody touched a decoy in 24 hours', text:`Decoys listen at ${plural(d.listening, 'site')}.`};
    },
    exposure(r) {
      const d = r.scans.data, n = (d.open_public || 0) + (d.high || 0);
      if (!d.scanned) return {state:'blind', head:'Nothing scanned yet', text:'Open the page to scan this site from the internet side and from its Stratum Relay.'};
      if (n) return {state:'look', head:[d.open_public ? plural(d.open_public, 'service') + ' open to the internet' : '', d.high ? plural(d.high, 'serious weakness', 'serious weaknesses') : ''].filter(Boolean).join(', '), text:'Open the page to see where each one is.'};
      return {state:'clear', head:'Nothing serious found', text:d.medium || d.low ? `${plural((d.medium || 0) + (d.low || 0), 'smaller finding')}.` : 'The last scan found nothing open that should not be.'};
    },
    segmentation(r) {
      const d = r.segments.data, n = d.alerts.length;
      if (!d.checked) return {state:'blind', head:d.networks ? 'Nothing to compare yet' : 'No networks known', text:'Open the page and say which networks are for guests, cameras, phones and servers.'};
      const left = d.unknown ? ` ${plural(d.unknown, 'pair')} of networks could not be checked.` : '';
      if (n) return {state:'look', head:`${plural(n, 'connection')} between networks should not be open`, text:`${plural(d.checked, 'pair')} of networks compared.${left}`};
      if (d.unknown === d.checked) return {state:'blind', head:'Rules not read', text:'Open the page to see what Stratum needs to check these networks.'};
      return {state:'clear', partial:!!d.unknown, head:'Guests, cameras and phones are kept from servers', text:`${plural(d.checked, 'pair')} of networks compared.${left}`};
    },
    dnslookups(r) {
      const d = r.dns.data;
      if (!d.reporting) return {state:'blind', head:d.servers ? 'No DNS server reports lookups' : 'No DNS server with an agent', text:'The DHCP/DNS agent on a DNS server reports which client looked up which name.'};
      if (d.malicious) return {state:'look', head:`${plural(d.malicious_clients, 'client')} looked up known bad names`, text:`${plural(d.malicious, 'lookup')} of ${formatCount(d.lookups)} in 24 hours.`};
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
    ['threatintel', 'Threat intelligence', ['intel', 'feeds', 'fakes']],
    ['dnslookups', 'DNS lookups', ['dns']],
    ['exposure', 'Exposure scan', ['scans']],
    ['segmentation', 'Segmentation', ['segments']],
    ['decoys', 'Deception', ['decoys']],
    ['incidents', 'Incidents', ['incidents']],
  ];

  // What was dismissed no longer asks for a look, and the line says that it is there.
  function settle(item, alerts) {
    const {open, gone} = alerts;
    if (item.state !== 'look' || !gone.length) return {...item, open, gone};
    if (open.length) return {...item, open, gone, head:`${plural(open.length, 'alert')} left`, text:`${item.head} in all, ${formatCount(gone.length)} dismissed. ${item.text}`};
    return {...item, open, gone, state:'clear', away:true, head:gone.length === 1 ? 'The only alert is dismissed' : `All ${formatCount(gone.length)} alerts are dismissed`, text:`${item.head}. ${item.text}`};
  }

  function judge(r) {
    const out = [], dismissed = r.dismissed?.data?.dismissed || [];
    for (const [page, name, needs] of lines) {
      const got = needs.map(n => r[n]);
      if (got.some(g => g === undefined)) continue;  // not asked yet
      // Threat lists have a page only in a release that has the summary. Older ones keep the line, without a link.
      const link = page === 'threatintel' ? !!r.intel?.data && !!titles[page] : !!titles[page];
      if (page === 'dnslookups' && !r.dns?.data) continue;
      if (page === 'exposure' && !r.scans?.data) continue;
      if (page === 'segmentation' && !r.segments?.data) continue;
      if (page === 'incidents' && !r.incidents?.data) continue;
      if (page === 'decoys' && !r.decoys?.data) continue;
      if (page === 'threatintel' && !r.intel?.data && !r.feeds?.data) continue;
      if (page !== 'threatintel' && got.some(g => g?.denied)) continue;
      if (page === 'threatintel' && r.feeds?.denied) continue;
      if (link && !accessible(page)) continue;
      const failed = page === 'threatintel' ? null : got.find(g => g?.error);
      let item, alerts = {open:[], gone:[]};
      if (failed) item = {state:'look', head:'Could not be read', text:failed.error};
      else {
        try { item = judges[page](r); if (found[page] && item.state === 'look') alerts = sort(page, found[page](r), dismissed) }
        catch { item = {state:'look', head:'Could not be read', text:'This page answered in a way the overview does not understand. Open it to see its state.'} }
      }
      out.push({page, name, link, ...settle(item, alerts)});
    }
    return out;
  }

  // ------------------------------------------------------------ the marks

  const scopeKey = () => `${currentUser.tenant}/${currentUser.name}/${$('site').value}`;
  const everything = () => ['dismissed', ...new Set(lines.flatMap(l => l[2]))];
  // answers: what each address said last. at: when each was asked. turn: rises with every
  // dismissal, so that an answer from before it does not bring an alert back for a moment.
  let state = {key:'', answers:{}, at:{}, items:[], turn:0, busy:false, stale:false};
  const fresh = key => ({key, answers:{}, at:{}, items:[], turn:state.turn + 1, busy:false, stale:false});

  const serious = alerts => alerts.some(a => a.severity === 'high');
  function mark(el, alerts, title) {
    const n = alerts.length;
    el.classList.toggle('alert-count', !!n);
    el.classList.toggle('medium', !!n && !serious(alerts));
    el.classList.remove('calm');
    const text = n ? String(n) : '';
    if (el.textContent !== text) el.textContent = text;
    el.title = n ? title : '';
    el.hidden = !n;
  }
  const menuPages = () => state.items.filter(x => securityPages.includes(x.page));
  function marks() {
    for (const name of securityPages) {
      const el = document.querySelector(`#sidebar [data-page="${name}"] small`);
      if (!el || name === 'sec-overview') continue;
      const open = state.items.find(x => x.page === name)?.open || [];
      mark(el, open, plural(open.length, 'alert') + ' to look at');
      // Clients held in quarantine are not a problem to solve, so that number has no color.
      const held = name === 'quarantine' && !open.length ? state.answers.held?.data?.open.length : 0;
      if (held) { el.textContent = String(held); el.title = plural(held, 'client') + ' in quarantine'; el.classList.add('calm'); el.hidden = false }
    }
    const all = menuPages().flatMap(x => x.open);
    if ($('security-all-count')) mark($('security-all-count'), all, `${plural(all.length, 'alert')} on ${plural(menuPages().filter(x => x.open.length).length, 'page')}`);
    // A tab inside a page that leads to the alerts.
    document.querySelectorAll('[data-tab-alert]').forEach(el => {
      const open = state.items.find(x => x.page === el.dataset.tabAlert)?.open || [];
      mark(el, open, plural(open.length, 'alert') + ' to look at');
    });
  }

  function settleAll() {
    state.items = judge(state.answers);
    marks();
    strip();
  }
  async function ask(names) {
    const mine = state, turn = state.turn;
    const answers = await read(names);
    if (state !== mine || mine.key !== scopeKey()) return false;
    if (turn !== mine.turn) delete answers.dismissed;
    Object.assign(mine.answers, answers);
    for (const n of names) mine.at[n] = now();
    return true;
  }
  const old = (names, seconds) => names.some(n => !(now() - (state.at[n] ?? 0) < seconds));

  // Called with every refresh of the inventory. It asks at most every five minutes, and at once for another site.
  async function refresh() {
    if (!currentUser) return;
    if (state.key !== scopeKey()) state = fresh(scopeKey());
    settleAll();
    if (preview() || page === 'sec-overview' || state.busy || !old(everything(), EVERY)) return;
    const mine = state;
    mine.busy = true;
    try { if (await ask(everything())) settleAll() }
    catch { /* The marks stay as they were. */ }
    finally { mine.busy = false }
  }

  // Called when a page of the console was drawn. Something may have been changed on it.
  async function visit(name) {
    if (name === 'sec-overview' || !securityPages.includes(name)) return;
    if (state.key !== scopeKey()) state = fresh(scopeKey());
    marks();
    strip();
    const names = ['dismissed', ...(lines.find(l => l[0] === name)?.[2] || [])];
    if (preview() || !(state.stale || old(names, HERE))) return;
    state.stale = false;
    for (const n of names) state.at[n] = now();
    try { if (await ask(names)) settleAll() } catch { /* The next visit asks again. */ }
  }
  const stale = () => { state.stale = true };

  // ------------------------------------------------------------ the list above a page

  let view = {page:'', all:false, gone:false, note:'', busy:false};
  const until = a => new Date(a.mark.until * 1000).toLocaleDateString(undefined, {month:'short', day:'numeric'});
  function strip() {
    const root = $('security-alerts');
    if (view.page !== page) view = {page, all:false, gone:false, note:'', busy:false};
    const item = securityPages.includes(page) && page !== 'sec-overview' && state.items.find(x => x.page === page);
    const open = item?.open || [], gone = item?.gone || [];
    root.hidden = !open.length && !gone.length && !view.note;
    if (root.hidden) { root.replaceChildren(); root.drawn = ''; return }
    const can = admin && !preview();
    const shown = view.all ? open : open.slice(0, SHORT);
    const line = (a, i, away) => `<li><span class="badge ${away ? 'stale' : a.severity === 'high' ? 'error' : 'partial'}">${a.severity === 'high' ? 'High' : 'Medium'}</span>
      <span class="sec-alert"><b>${esc(a.title)}</b> <small>${esc([a.where, !$('site').value && !a.where.includes(a.sites[0]) ? a.sites.join(', ') : ''].filter(Boolean).join(' · '))}${away ? `<br>Dismissed by ${esc(a.mark.actor)} until ${esc(until(a))}` : ''}</small></span>
      <span class="sec-alert-do">${`<button type="button" data-show="${i}" ${away ? 'data-away' : ''}>Show</button>`}${!can || !a.sites.length ? '' : away ? `<button type="button" data-back="${i}">Bring back</button>` : `<button type="button" data-dismiss="${i}">Dismiss</button>`}</span></li>`;
    const html = `<div class="sec-alerts ${serious(open) ? 'high' : open.length ? 'medium' : ''}">
      <div class="op-row"><h2>${icon(open.length ? 'warning' : 'check')}${open.length ? `${plural(open.length, 'alert')} on this page` : 'No open alert on this page'}</h2>${can && open.length > 1 ? '<button type="button" data-dismiss-all>Dismiss all</button>' : ''}</div>
      ${view.note ? `<p role="alert">${esc(view.note)}</p>` : ''}
      ${open.length ? `<ul>${shown.map((a, i) => line(a, i, false)).join('')}</ul>` : ''}
      ${open.length > SHORT ? `<p><button type="button" class="link" data-more>${view.all ? 'Show fewer' : `Show all ${formatCount(open.length)}`}</button></p>` : ''}
      ${gone.length ? `<p><small>${plural(gone.length, 'alert is', 'alerts are')} dismissed. The findings are still on this page.</small> <button type="button" class="link" data-gone>${view.gone ? 'Hide' : 'Show'}</button></p>${view.gone ? `<ul class="gone">${gone.map((a, i) => line(a, i, true)).join('')}</ul>` : ''}` : ''}</div>`;
    if (root.drawn !== html) { root.innerHTML = html; root.drawn = html }
    const on = (query, run) => root.querySelectorAll(query).forEach(b => { b.disabled = view.busy; b.onclick = () => run(b) });
    on('[data-show]', b => lead(('away' in b.dataset ? gone : open)[b.dataset.show]));
    on('[data-dismiss]', b => change([open[b.dataset.dismiss]], true));
    on('[data-back]', b => change([gone[b.dataset.back]], false));
    on('[data-dismiss-all]', () => dismissAll(open));
    on('[data-more]', () => { view.all = !view.all; strip() });
    on('[data-gone]', () => { view.gone = !view.gone; strip() });
  }

  // Dismisses alerts, or brings them back. The page's own "handled" is used where there is one.
  async function change(alerts, away) {
    const mine = view;
    mine.busy = true; mine.note = '';
    strip();
    try {
      const rows = alerts.filter(a => !a.own).flatMap(a => a.sites.map(site => ({page:a.page, site, item:a.item, severity:a.severity})));
      for (let i = 0; i < rows.length; i += 1000) await api(away ? 'security-alerts/dismiss' : 'security-alerts/restore', {alerts:rows.slice(i, i + 1000)});
      for (const a of alerts.filter(a => a.own)) await api(...a.own(away));
    } catch (error) { mine.note = error.message }
    state.turn++;
    // At once, and also after a part failed: ask what holds now.
    const names = ['dismissed', ...new Set(alerts.flatMap(a => lines.find(l => l[0] === a.page)[2]))];
    try { if (await ask(names)) settleAll() } catch { /* The next refresh asks again. */ }
    mine.busy = false;
    if (alerts.some(a => a.own)) prepare[page]?.({});
    if (page === 'sec-overview' || alerts.some(a => a.own)) showOperation(); else strip();
  }
  function dismissAll(alerts) {
    const pages = [...new Set(alerts.map(a => lines.find(l => l[0] === a.page)[1]))];
    opUI.panel(`Dismiss ${plural(alerts.length, 'alert')}`, `<p>${esc(pages.join(', '))}${$('site').value ? ` at ${esc($('site').value)}` : ', at every site'}.</p>
      <p>The marks go away for everybody. The findings stay on their pages, nothing is fixed, and Stratum keeps watching. A new alert, or one that gets worse, shows again.</p><footer>${opUI.action('Dismiss all', true)}</footer>`,
      async () => { $('guide').close(); await change(alerts, true) });
  }

  // Leads to the finding on its page: opens the tab it is in, and marks it for a moment.
  const prepare = {
    cves: a => cveView.focus(a.item),
    suspicious: a => suspiciousView.focus(a.item, !!a.mark),
    'firewall-rules': () => firewallRulesView.focus(),
    intrusion: () => intrusionView.focus(),
    dnslookups: () => dnsLookups.focus(),
    threatintel: () => threatIntelView.focus(),
    firewall: () => firewallView.focus(),
    segmentation: () => segmentationView.focus(),
  };
  async function lead(a) {
    if (a.open) return a.open();
    prepare[a.page]?.(a);
    await showOperation();
    const root = $('operations-view');
    let hit = a.at ? root.querySelector(a.at) : null;
    if (!hit && a.find) {
      const fits = [...root.querySelectorAll('article,li,tr')].filter(el => a.find.every(word => el.textContent.includes(word)));
      hit = fits.sort((x, y) => x.textContent.length - y.textContent.length)[0];
    }
    if (!hit) { view.note = 'This finding is no longer on the page. The list above updates within a minute.'; stale(); return strip() }
    for (let el = hit; el && el !== root; el = el.parentElement) if (el.matches('details')) el.open = true;
    hit.scrollIntoView({block:'center'});
    hit.classList.add('alert-found');
    setTimeout(() => hit.classList.remove('alert-found'), 4000);
  }

  // ------------------------------------------------------------ the page

  const groups = [
    ['look', 'Needs a look', 'weak'],
    ['clear', 'Working, nothing found', ''],
    ['blind', 'Cannot see anything yet', ''],
  ];
  const badges = {look:['error', 'Look'], clear:['online', 'Clear'], blind:['stale', 'No data'], tool:['', '']};

  function row(x) {
    const [tone, word] = x.away ? ['stale', 'Dismissed'] : x.partial ? ['partial', 'Partly'] : badges[x.state];
    const name = `${objectIcon(navigationIcons[x.page] || illustratedIcons.has(x.page) ? x.page : 'security')}<b>${esc(x.name)}</b>`;
    return `<li class="sec-line ${x.state}">
      <span class="sec-name">${x.link ? `<button type="button" class="link" data-go="${esc(x.page)}">${name}</button>` : name}</span>
      <span class="sec-state">${word ? `<span class="badge ${tone}">${word}</span>` : ''}<strong>${esc(x.head)}</strong><small>${esc(x.text)}</small></span>
      <span class="sec-alert-do">${admin && x.open.length && x.open.some(a => a.sites.length) ? `<button type="button" data-clear="${esc(x.page)}" aria-label="Dismiss the alerts of ${esc(x.name)}">Dismiss</button>` : ''}${x.link ? `<button type="button" data-go="${esc(x.page)}" aria-label="Open ${esc(x.name)}">Open</button>` : ''}</span></li>`;
  }

  function draw(root, items) {
    const of = state => items.filter(x => x.state === state);
    const tile = ([state, label, bad]) => `<div class="metric ${bad && of(state).length ? bad : ''}"><span>${label}</span><strong>${formatCount(of(state).length)}</strong></div>`;
    const blind = of('blind'), look = of('look');
    const lead = look.length ? `${plural(look.length, 'page')} ${look.length === 1 ? 'needs' : 'need'} a look.`
      : blind.length ? 'Nothing was found, but not everything can see yet.' : 'Nothing was found, and every page receives what it needs.';
    const alerts = items.filter(x => securityPages.includes(x.page)).flatMap(x => x.open);
    const section = ([state, label]) => of(state).length ? `<section class="panel"><div class="panel-title"><h2>${label}</h2>${state === 'look' && admin && alerts.length > 1 ? '<button type="button" data-clear-all>Dismiss all alerts</button>' : ''}</div>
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
    root.querySelectorAll('[data-clear]').forEach(b => b.onclick = () => dismissAll(items.find(x => x.page === b.dataset.clear).open));
    root.querySelectorAll('[data-clear-all]').forEach(b => b.onclick = () => dismissAll(alerts));
  }

  async function show(root, current) {
    if (preview()) return void (root.innerHTML = demoOnly('The Security overview', 'It puts the Security pages of a real server together.'));
    if (!root.querySelector('.sec-overview')) root.innerHTML = '<section class="panel"><p class="wclient-meta" role="status">Asking every Security page…</p></section>';
    if (state.key !== scopeKey()) state = fresh(scopeKey());
    if (!await ask(everything()) || !current()) return;
    settleAll();
    draw(root, state.items);
  }
  // Every alert of the selected site that nobody dismissed, for other pages.
  const alerts = () => menuPages().flatMap(x => x.open.map(({item, sites, severity, title, where}) => ({page:x.page, name:x.name, item, sites, severity, title, where})));
  return {page:show, refresh, visit, stale, marks, alerts, judge};
})();
operationsPages['sec-overview'] = securityOverview.page;
