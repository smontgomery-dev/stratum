'use strict';

// Client profile (Network → Clients, click a client): one device with its vendor, every
// IP address and user it had, where it has been, its sign-ins, traffic and findings
// (client_profile.py, POST /clients/profile), and the DHCP and DNS servers that fill in
// IP addresses, host names and device types (client_identity.py, dhcp_role.py). Site administrators name a client here
// (POST /clients/nickname); the Clients page shows and searches the nickname.
// The drill-down asks the server with POST so MAC and IP addresses stay out of URLs.
const clientDetail = (() => {
  const esc = escapeText;
  const panel = $('client-drill');
  const body = $('client-drill-body');
  let current = null, generation = 0, shown = null;
  const flat = mac => String(mac || '').toLowerCase().replace(/[^0-9a-f]/g,'');
  const bytes = n => { if (!n) return '—'; const u=['B','KB','MB','GB','TB','PB']; const i=Math.min(u.length-1,Math.floor(Math.log(n)/Math.log(1024))); return (n/1024**i).toFixed(i?1:0)+' '+u[i] };
  const ago = stamp => {
    if (!stamp) return '—';
    const s = Math.max(0,Date.now()/1000-stamp);
    const text = s<90 ? 'just now' : s<5400 ? Math.round(s/60)+' min ago' : s<172800 ? Math.round(s/3600)+' h ago' : Math.round(s/86400)+' days ago';
    return `<time title="${esc(date(stamp))}">${text}</time>`;
  };
  const categories = {computer:'Computer',phone:'Phone',tablet:'Tablet','phone-voip':'IP phone',printer:'Printer',network:'Network device',media:'Media device',iot:'IoT device',virtual:'Virtual machine'};
  // Small line glyphs per device type, drawn like the rest of the console's icons.
  const glyphs = {
    computer:'M3 5h18v11H3zM8 20h8M12 16v4',
    phone:'M8 2h8v20H8zM11 18h2',
    tablet:'M5 3h14v18H5zM11 18h2',
    'phone-voip':'M5 4h4l2 5-2.5 1.5a11 11 0 0 0 5 5L15 13l5 2v4a2 2 0 0 1-2 2A16 16 0 0 1 3 6a2 2 0 0 1 2-2',
    printer:'M6 9V3h12v6M6 18H4v-7h16v7h-2M7 14h10v7H7z',
    network:'M3 14h18v5H3zM7 16.5h.01M11 16.5h.01M12 14V9m-4-2a6 6 0 0 1 8 0M5 4a10 10 0 0 1 14 0',
    media:'M3 5h18v12H3zM8 21h8M10 9l5 2-5 2z',
    iot:'M9 9h6v6H9zM9 2v3m6-3v3M9 19v3m6-3v3M2 9h3m-3 6h3m14-6h3m-3 6h3M5 5h14v14H5z',
    virtual:'M3 4h18v13H3zM8 21h8M12 17v4M12 6.500l3.500 1.900v3.900L12 14.200l-3.500-1.900V8.400zM8.500 8.400l3.500 1.900 3.500-1.900M12 10.300v3.900',
    unknown:'M12 17h.01M9.1 9a3 3 0 0 1 5.8 1c0 2-3 3-3 3M3 3h18v18H3z'
  };
  const glyph = kind => `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="${glyphs[kind] || glyphs.unknown}"/></svg>`;
  const fact = (label,value,mono=false) => value==null || value==='' ? '' :
    `<div><dt>${esc(label)}</dt><dd${mono?' class="mono"':''}>${value}</dd></div>`;
  const section = (title,html,note='') => `<section class="drill-section"><h3>${esc(title)}</h3>${note?`<p class="drill-note">${esc(note)}</p>`:''}${html}</section>`;

  // One tab at a time keeps a long profile readable. The tab survives a reload of
  // the same client and resets for the next one.
  let tab = 'overview';
  const TABS = [['overview','Overview'],['network','Addresses and places'],['users','Users and sign-ins'],['traffic','Traffic'],['security','Security'],['history','History']];

  function open(row) {
    current = row;
    tab = 'overview';
    generation++;
    if (!panel.open) panel.showModal();
    panel.scrollTop = 0;
    draw(null,'Loading what Stratum knows about this client…');
    load(generation);
  }
  // From Search, Authentication or a related device: the row of the Clients list when
  // the client is in it (it knows the live connection), else what the caller knows.
  function openFor(known) {
    const live = siteClients.find?.(known.site,known.mac,known.ip);
    open(live || {kind:'other',...known});
  }

  async function load(request) {
    const row = current;
    const site = row.site || $('site').value;
    if (!site) { draw(null,'This client has no site. Choose a site and try again.'); return }
    const ask = {site};
    if (row.mac && !String(row.mac).startsWith('••') && (admin || preview())) ask.mac = row.mac;
    if (row.ip) ask.ip = row.ip;
    if (!ask.mac && !ask.ip) { draw({},''); return }
    try {
      // The offline demo has no server to POST to.
      const data = preview() ? window.previewData('clients/profile?q='+encodeURIComponent(JSON.stringify(ask)),tenant) : await api('clients/profile',ask);
      if (request===generation && panel.open && data) draw(data,'');
    } catch(e) {
      if (request===generation && panel.open) draw({},'Could not read this client’s profile: '+e.message);
    }
  }

  // Who made the network adapter. A private (randomized) address has no maker, and
  // the profile says so instead of naming one.
  const levels = {sure:'Sure',likely:'Likely',possible:'Possibly'};
  const makerHow = {mac:'from its MAC address',dhcp:'from what it tells the DHCP server',system:'from how it behaves',hostname:'from its host name',advertised:'from what it tells the switch',host:'from its virtual host'};
  function vendorText(data,row) {
    const v = data?.vendor, m = data?.maker;
    // The maker of the device when something names it, with how sure and from what.
    if (m?.name) return `${esc(m.name)}<small>${esc(levels[m.level] || '')}${makerHow[m.source] ? ' · '+esc(makerHow[m.source]) : ''}</small>`;
    if (m?.adapter) return `${esc(m.adapter.short)} adapter<small>Nothing says who made the device around it</small>`;
    if (v?.short) return `${esc(v.short)}${v.name && v.name!==v.short ? `<small>${esc(v.name)}</small>` : ''}`;
    if (v?.private || data?.randomized) return `<span class="drill-quiet">None: private address</span><small>The device made this address up for this network, so it does not name a manufacturer.</small>`;
    if (v?.unknown) return `<span class="drill-quiet">Not in the IEEE registry</span>`;
    return row.vendor ? esc(row.vendor) : null;
  }

  function heading(row,data) {
    const id = data?.identity || {};
    const reported = row.name || id.hostname || data?.dns?.[0];
    const name = row.nickname || reported || row.ip || row.mac || 'Client';
    const kind = (row.kind==='virtual' ? 'virtual' : null) || id.category || row.category || (row.kind==='wireless' ? 'phone' : null);
    $('client-drill-title').textContent = name;
    $('client-drill-art').innerHTML = glyph(kind);
    const bits = [];
    if (row.nickname && reported) bits.push(`Reported as <span class="drill-os">${esc(reported)}</span>`);
    // The host knows the guest system. A fingerprint is only a guess.
    if (row.guest) bits.push(`<span class="drill-os">${esc(row.guest)}</span>`);
    else if (id.os) bits.push(`<span class="drill-os">${esc(id.os)}</span>`);
    if (kind && categories[kind]) bits.push(esc(categories[kind]));
    if (id.confidence && !row.guest) bits.push(`<span class="drill-confidence" title="How sure the fingerprint is. Several matching signals raise it.">${esc(id.confidence)}% sure</span>`);
    const made = data?.maker?.name || (data?.maker ? null : data?.vendor?.short);
    if (made) bits.push((data?.maker?.level==='possible' ? 'Possibly made by ' : 'Made by ')+esc(made));
    return bits.join(' · ');
  }

  // Only administrators with the client's full MAC can name it (viewers see shortened MACs).
  const fullMac = row => [row.mac,shown?.identity?.mac,shown?.mac].find(m=>m && !String(m).startsWith('••')) || null;
  const mayName = row => (admin || preview()) && !!fullMac(row);
  function nicknameSection(row) {
    if (!mayName(row)) return row.nickname ? section('Nickname',`<dl class="drill-facts">${fact('Nickname',esc(row.nickname))}</dl>`) : '';
    return section('Nickname',`<form class="drill-nickname" data-drill-nickname>
        <input name="nickname" maxlength="64" autocomplete="off" value="${esc(row.nickname || '')}"
          aria-label="Client nickname" placeholder="For example Front desk printer">
        <button type="submit" class="primary">Save</button>
        ${row.nickname ? '<button type="button" data-drill-unname>Clear</button>' : ''}
        <span class="drill-nickname-status" role="status"></span>
      </form>`,'Your own name for this client at this site. It shows in the client list and its search, and never changes what the network reports.');
  }
  async function saveNickname(name) {
    const row = current, form = body.querySelector('[data-drill-nickname]');
    const status = form?.querySelector('.drill-nickname-status');
    const site = row?.site || $('site').value;
    const mac = row && fullMac(row);
    if (!row || !mac || !site) return;
    form.querySelectorAll('button,input').forEach(el=>el.disabled = true);
    if (status) status.textContent = 'Saving…';
    try {
      const answer = preview() ? {name:name || null} : await api('clients/nickname',{site,mac,name});
      if (current!==row) return;
      row.nickname = answer.name || null;
      if (shown) shown.nickname = row.nickname;
      siteClients.setNickname(site,mac,row.nickname);
      draw(shown,'');
      const after = body.querySelector('.drill-nickname-status');
      if (after) after.textContent = row.nickname ? 'Saved.' : 'Nickname cleared.';
    } catch(e) {
      if (current!==row) return;
      form.querySelectorAll('button,input').forEach(el=>el.disabled = false);
      if (status) status.textContent = 'Could not save: '+e.message;
    }
  }

  const lasted = s => { s = Math.max(0,Math.round(s || 0)); return s<90 ? s+' s' : s<5400 ? Math.round(s/60)+' min' : s<172800 ? Math.round(s/3600)+' h' : Math.round(s/86400)+' days' };
  const moment = at => at ? `<time title="${esc(date(at))}">${esc(new Date(at*1000).toLocaleString([],{month:'short',day:'numeric',hour:'numeric',minute:'2-digit'}))}</time>` : '—';
  const empty_ = text => `<p class="drill-empty">${text}</p>`;
  const badge_ = (tone,text) => `<span class="badge ${tone}">${esc(text)}</span>`;
  const placeText = p => [p.device_name,p.port ? (p.kind==='wired' ? shortPort(p.port) : p.port) : null].filter(Boolean).join(' · ') || 'The network';

  // The card at the top: the few facts that say which device this is.
  function card(row,data) {
    const s = data.summary || {}, place = data.places?.[0];
    const ip = data.ip || row.ip, mac = data.mac || row.mac || data.identity?.mac;
    const live = ['wired','wireless','virtual'].includes(row.kind) || s.online;
    const users = data.users || [];
    const user = s.user ? `${esc(s.user)}<small>${s.user_active ? 'Signed in now' : 'Last to sign in'}${users.length>1 ? ` · ${users.length} users have used it` : ''}</small>`
      : `<span class="drill-quiet">No user known</span><small>${data.sources?.find(x=>x.key==='radius')?.state==='off' ? 'Authentication is off for this site' : 'No sign-in seen on this device'}</small>`;
    const where = ['wired','wireless','virtual'].includes(row.kind) ? esc(row.where) : place ? esc(placeText(place))+(place.current ? '' : '<small>Last place seen</small>') : '<span class="drill-quiet">Not on a managed switch or AP</span>';
    const cell = (label,value) => `<div><dt>${esc(label)}</dt><dd>${value}</dd></div>`;
    const count = (data.addresses || []).length;
    return `<dl class="drill-card">
      ${cell('Status',live ? badge_('online','On the network') : badge_('pending','Not seen now')+(s.last_seen ? `<small>Last seen ${ago(s.last_seen)}</small>` : ''))}
      ${cell('Vendor',vendorText(data,row) || '<span class="drill-quiet">Unknown</span>')}
      ${cell('User',user)}
      ${cell('IP address',ip ? `<span class="mono">${esc(ip)}</span>${count>1 ? `<small>${count} addresses seen</small>` : ''}` : '<span class="drill-quiet">None reported</span>')}
      ${cell('MAC address',mac ? `<span class="mono">${esc(mac)}</span>${data.randomized ? '<small>Private (randomized) address</small>' : ''}` : '<span class="drill-quiet">Not known</span>')}
      ${cell('Connected to',where)}
    </dl>`;
  }

  function connection(row,data) {
    const conn = [], place = data?.places?.[0];
    if (row.kind==='wired') {
      conn.push(fact('Connected to',`<button class="ap-link" data-drill-port>${esc(row.where)}${icon('right')}</button>`));
      conn.push(fact('Details',esc(row.detail || null)));
      if (row.why) conn.push(fact('How it was found',esc(row.why.label+(row.why.reason ? '. '+row.why.reason : ''))));
    } else if (row.kind==='virtual') {
      conn.push(fact('Runs on',esc(row.hostName)));
      conn.push(fact('Virtual switch',esc(row.where.slice(row.hostName.length+3) || null)));
      conn.push(fact('Network',esc(row.detail || null)));
    } else if (row.kind==='wireless') {
      conn.push(fact('Access point',row.ap ? `<button class="ap-link" data-ap="${esc(row.ap)}" data-controller="${esc(row.controller)}">${esc(row.where)}${icon('right')}</button>` : esc(row.where)));
      conn.push(fact('Wireless',esc(row.detail || null)));
    } else if (place) {
      // Opened from Search, Authentication or a related device: the newest place stands in.
      conn.push(fact(place.current ? 'Connected to' : 'Last connected to',place.kind==='wired' && place.device
        ? `<button class="ap-link" data-drill-place="0">${esc(placeText(place))}${icon('right')}</button>` : esc(placeText(place))));
      conn.push(fact('Details',esc([place.vlan!=null ? 'VLAN '+place.vlan : null,place.detail].filter(Boolean).join(' · ') || null)));
      conn.push(fact('Seen there',`${moment(place.since)} to ${place.current ? 'now' : moment(place.last_seen)}`));
    } else {
      conn.push(fact('Connected to','Not seen on a managed switch or access point.'+(row.kind==='dhcp' ? ' Only the DHCP server reports this client.' : '')));
    }
    if (Number.isFinite(row.down) || Number.isFinite(row.up)) conn.push(fact(row.shared>1 ? 'Port traffic' : 'Traffic',
      `↓ ${esc(topoRate(row.down))} · ↑ ${esc(topoRate(row.up))}${row.shared>1 ? `<br><small>Shared by ${esc(formatCount(row.shared))} clients on this port</small>` : ''}`));
    conn.push(fact('Site',esc(row.site || $('site').value || null)));
    conn.push(fact('Last poll',row.stamp ? ago(row.stamp) : null));
    const actions = [];
    if (row.kind==='wireless' && row.station) actions.push(`<button data-drill-signal>Signal and roaming history</button>`);
    if (row.kind==='virtual' && row.vm) actions.push(`<button data-goto-vm="${esc(row.vm)}" data-vm-host="${esc(row.host)}">Traffic history of every vNIC</button>`);
    if (row.kind==='wired' && row.device) actions.push(`<button data-drill-port>Open switch port</button>`);
    return section('Connection',`<dl class="drill-facts">${conn.join('')}</dl>${actions.length?`<div class="drill-actions">${actions.join('')}</div>`:''}`);
  }

  function identitySection(row,data) {
    const id = data?.identity || null, v = data?.vendor, m = data?.maker;
    const ip = data?.ip || row.ip;
    const mac = data?.mac || row.mac || id?.mac;
    const ident = [
      fact('IP address',ip ? esc(ip) : null,true),
      fact('MAC address',mac ? esc(mac)+(data?.randomized || id?.randomized ? ' <span class="tag">Private address</span>' : '') : null,true),
      fact('Vendor',m?.name ? `${esc(m.name)} <span class="tag">${esc(m.confidence)}% sure</span>` : m?.adapter ? 'Not known. Only the network adapter’s maker is.' : v?.private ? 'Not known. A private address is made up by the device.' : null),
      fact('Network adapter',m?.adapter ? `${esc(m.adapter.name)} <span class="mono">(${esc(m.adapter.block)})</span>` : v?.name && !m ? esc(v.name) : null),
      fact('Host name (DHCP)',id?.hostname ? esc(id.hostname) : null),
      fact('DNS names',data?.dns?.length ? data.dns.map(esc).join('<br>') : null),
      fact('Vendor class',id?.vendor_class ? esc(id.vendor_class) : null,true),
      fact('User class',id?.user_class ? esc(id.user_class) : null,true),
      fact('DHCP options requested',id?.prl ? esc(id.prl) : null,true),
      fact('Lease',id?.state ? esc(id.state)+(id.expires ? ' · expires '+esc(date(id.expires)) : '') : null),
      fact('DHCP scope',id?.scope ? esc(id.scope) : null,true),
      fact('Reported by',id?.server ? esc(id.server) : null),
      fact('First seen',data?.summary?.first_seen || id?.first_seen ? ago(data?.summary?.first_seen || id.first_seen) : null),
      fact('Last reported',id?.last_seen ? ago(id.last_seen) : null)
    ].join('');
    return section('Identity',`<dl class="drill-facts">${ident}</dl>`,
      '');
  }

  const tabsParts = {
    overview(row,data) {
      const id = data.identity, parts = [card(row,data)];
      parts.push(nicknameSection(row));
      parts.push('<section data-notes aria-label="Notes on this client" hidden></section>');
      if (row.kind==='wireless' && row.station) parts.push('<section data-wifi-health aria-label="Why the Wi-Fi of this client is good or bad" hidden></section>');
      parts.push(connection(row,data),identitySection(row,data));
      const m = data.maker;
      if (m?.evidence?.length) parts.push(section('How the vendor was worked out',
        `<ul class="drill-evidence">${m.evidence.map(e=>`<li>${esc(e)}</li>`).join('')}</ul>`,
        m.name ? `${m.name}, ${m.confidence}% sure. Stratum weighs the MAC address with what the device says about itself. Clues that agree raise the figure, and clues that disagree lower it.`
          : 'Stratum weighs the MAC address with what the device says about itself: its DHCP requests, its host name, and what it tells the switch. None of them names a maker yet.'));
      const related = data.related || [];
      if (related.length) parts.push(section('Related devices',table(['Device','MAC address','Why','Last seen'],related.map((r,i)=>[
        `<button class="ap-link" data-drill-related="${i}"><span>${esc(r.name || r.ip || 'No name reported')}</span>${icon('right')}</button>${r.vendor ? `<small>${esc(r.vendor)}</small>` : r.private ? '<small>Private address</small>' : ''}`,
        `<span class="mono">${esc(r.mac)}</span>`,esc(r.why),ago(r.last)])),
        'Devices Stratum can tie to this one. A phone or laptop with private addresses shows up as a new MAC address on each network, so the same host name is the best link between them.'));
      if (id?.evidence?.length) parts.push(section('Why Stratum thinks this is '+(id.os || 'this device'),
        `<ul class="drill-evidence">${id.evidence.map(e=>`<li>${esc(e)}</li>`).join('')}</ul>`,
        'A fingerprint is a best guess from what the client sends. It can be wrong, for example when a device copies another’s DHCP behavior.'));
      const sources = data.sources || [];
      if (sources.length) parts.push(section('Where this profile comes from',`<ul class="drill-sources">${sources.map(s=>`<li class="${esc(s.state)}">
        <b>${esc(s.label)}</b><span>${s.state==='on' ? 'Reporting this client' : esc(s.hint)}</span></li>`).join('')}</ul>`,
        'Each source adds a part of the profile. The ones that are off say what to turn on.'));
      return parts;
    },
    network(row,data) {
      const parts = [];
      const held = data.addresses || [];
      parts.push(section('IP addresses',held.length ? table(['IP address','Reported by','First seen','Last seen'],held.map(a=>[
        `<span class="mono">${esc(a.ip)}</span>${a.current ? ' '+badge_('online','Now') : ''}`,esc(a.sources.join(', ')),a.first ? moment(a.first) : '—',a.current ? 'Now' : moment(a.last)])) :
        empty_('No IP address is known for this client.'),'Every address this device had, and which part of Stratum reported it.'));
      const places = data.places || [];
      parts.push(section('Where it has been',places.length ? table(['Place','Network','IP address','From','Until'],places.map((p,i)=>[
        (p.kind==='wired' && p.device ? `<button class="ap-link" data-drill-place="${i}"><span>${esc(placeText(p))}</span></button>` : esc(placeText(p)))+`<small>${esc({wired:'Wired',wireless:'Wireless',virtual:'Virtual'}[p.kind] || p.kind)}</small>`,
        esc([p.vlan!=null ? 'VLAN '+p.vlan : null,p.detail].filter(Boolean).join(' · ') || '—'),`<span class="mono">${esc(p.ip || '—')}</span>`,moment(p.since),p.current ? badge_('online','Now') : moment(p.last_seen)]))+
        (data.places_more ? '<p class="drill-note">Only the newest places are listed. Network › Search has the full history.</p>' : '') :
        empty_('No managed switch, controller or virtual host has reported this client yet. Places are recorded from the next poll on.')));
      const names = data.names || [];
      if (names.length) parts.push(section('Names it goes by',table(['Name','From'],names.map(n=>[esc(n.name),esc(n.source)]))));
      const leases = data.firewall_leases || [];
      if (leases.length) parts.push(section('Leases seen by the firewall',table(['IP address','Host name','Firewall','Last seen'],leases.map(l=>[
        `<span class="mono">${esc(l.ip)}</span>`,esc(l.hostname || null),esc(l.firewall || null),ago(l.last_seen)]))));
      return parts;
    },
    users(row,data) {
      const parts = [], users = data.users || [], auth = data.auth || {};
      const off = data.sources?.find(x=>x.key==='radius')?.state==='off';
      parts.push(section('Users of this device',users.length ? table(['User','Status','Sessions','Last place','Last seen','Failed sign-ins'],users.map(u=>[
        `<button class="ap-link" data-drill-user="${esc(u.user)}" title="Open this user in Authentication"><span>${esc(u.user)}</span>${icon('right')}</button>${u.method ? `<small>${esc(u.method)}</small>` : ''}`,
        u.active ? badge_('online','Signed in') : '<small>Not signed in</small>',formatCount(u.sessions),esc(u.where || '—'),u.active ? 'Now' : ago(u.last),u.failed ? formatCount(u.failed) : '—'])) :
        empty_(off ? 'Authentication is off for this site. Turn it on under Authentication › RADIUS servers and certificates to see which user signs in on which device.' :
          'No user has signed in on this device. A device that signs in with its MAC address, or not at all, has no user.'),
        'Who signed in to the network on this device, from 802.1X and RADIUS accounting.'));
      if (auth.known) {
        parts.push(section('Sign-ins, last 7 days',`<div class="drill-metrics">
          <div><span>Signed in now</span><strong>${formatCount(auth.active)}</strong></div>
          <div><span>Passed</span><strong>${formatCount(auth.passed)}</strong></div>
          <div><span>Failed</span><strong>${formatCount(auth.failed)}</strong></div></div>
          ${auth.failures?.length ? table(['Failure','User','Where','Last time'],auth.failures.map(f=>[
            `<b>${esc(f.title)}</b>${f.hits>1 ? `<small>${formatCount(f.hits)} times</small>` : ''}`,esc(f.user || 'MAC sign-in'),esc(f.where),moment(f.at)])) : empty_('No failed sign-in from this device.')}
          <div class="drill-actions"><button data-drill-auth>Open this device in Authentication</button></div>`));
        if (auth.sessions?.length) parts.push(section('Recent sessions',table(['Started','User','Where','IP address','Lasted','Data'],auth.sessions.map(s=>[
          moment(s.started),esc(s.user || 'MAC sign-in')+(s.method ? `<small>${esc(s.method)}</small>` : ''),esc(s.where)+(s.vlan ? `<small>VLAN ${esc(s.vlan)}</small>` : ''),
          `<span class="mono">${esc(s.ip || '—')}</span>`,s.ended ? esc(lasted(s.seconds)) : badge_('online','Still signed in'),esc(bytes(s.bytes))]))));
        if (auth.certificates?.length) parts.push(section('Certificates it signs in with',table(['Subject','Issued by','Expires'],auth.certificates.map(c=>[
          esc(c.subject),esc(c.issuer || '—'),`${esc(new Date(c.expires*1000).toLocaleDateString())}${c.days<30 ? ` <span class="tag warn">${c.days<0 ? 'Expired' : c.days+' days left'}</span>` : ''}`]))));
      }
      const vpn = data.vpn || [];
      if (vpn.length) parts.push(section('Client VPN',table(['User','Firewall','VPN address','From','Connected'],vpn.map(v=>[
        esc(v.username || '—')+(v.computer ? `<small>${esc(v.computer)}</small>` : ''),esc(v.firewall || '—'),`<span class="mono">${esc(v.ip || '—')}</span>`,
        `<span class="mono">${esc(v.public_ip || '—')}</span>`,v.ended ? moment(v.started) : badge_('online','Connected')])),
        'VPN sessions of this device’s users, addresses or computer name.'));
      return parts;
    },
    traffic(row,data) {
      const parts = [], ip = data.ip || row.ip;
      const totals = data.traffic?.totals || [];
      const sum = k => totals.reduce((n,t)=>n+(Number(t[k])||0),0);
      const blocked = totals.filter(t=>t.action==='block').reduce((n,t)=>n+(Number(t.hits)||0),0);
      const dest = data.traffic?.destinations || [];
      const traffic = totals.length ? `<div class="drill-metrics">
          <div><span>Connections</span><strong>${formatCount(sum('hits'))}</strong></div>
          <div><span>Data</span><strong>${esc(bytes(sum('bytes')))}</strong></div>
          <div><span>Blocked</span><strong>${formatCount(blocked)}</strong></div></div>
        ${dest.length ? table(['Destination','Port','Action','Connections','Data'],dest.map(d=>[
          `<span>${esc(d.name || d.address)}</span>${d.name?`<small class="mono">${esc(d.address)}</small>`:''}`,
          esc((d.port || '—')+(d.proto ? '/'+d.proto : '')),
          `<span class="badge ${d.action==='block'?'error':'online'}">${d.action==='block'?'Blocked':'Allowed'}</span>`,
          formatCount(Number(d.hits)),esc(bytes(Number(d.bytes)))])) : ''}` :
        empty_(ip ? 'No firewall traffic logged for '+esc(ip)+' in the last 24 hours. Traffic appears when the site’s firewall sends its logs (Monitor › Firewall).' : 'No IP address known, so firewall traffic cannot be matched.');
      parts.push(section('Through the firewall, last 24 hours',traffic));
      const flows = data.flows || {};
      if (flows.applications?.length || flows.peers?.length) {
        parts.push(section('Applications, last 24 hours',`<div class="drill-metrics">
          <div><span>Sent</span><strong>${esc(bytes(flows.sent))}</strong></div>
          <div><span>Received</span><strong>${esc(bytes(flows.received))}</strong></div>
          <div><span>Total</span><strong>${esc(bytes(flows.sent+flows.received))}</strong></div></div>
          ${table(['Application','Data'],flows.applications.map(a=>[esc(a.name),esc(bytes(a.bytes))]))}`,'From NetFlow, IPFIX and sFlow of this site’s devices.'));
        parts.push(section('Talks to most',table(['Host','Sent','Received'],flows.peers.map(p=>[
          `<span>${esc(p.name || p.address)}</span>${p.name ? `<small class="mono">${esc(p.address)}</small>` : ''}`,esc(bytes(p.sent)),esc(bytes(p.received))]))));
      } else parts.push(section('Applications, last 24 hours',empty_(flows.collecting
        ? (ip ? 'No flows of '+esc(ip)+' in the last 24 hours.' : 'No IP address known, so flows cannot be matched.')
        : 'Flow analysis is off for this site. Turn it on under Monitor › Flow analysis to see applications and conversations per client.')));
      // From a DNS server with an agent (dns_lookups.py). The firewall's own log follows below.
      const asked = data.dns_lookups || {names:[],threats:[]};
      if (asked.names.length || asked.threats.length) parts.push(section('DNS lookups, last 24 hours',`${asked.threats.length ? `<ul class="drill-flags">${asked.threats.map(t=>`<li class="sev-${esc(t.severity)}"><b class="mono">${esc(t.name)}</b>
        <small>${esc(`On a threat list${t.address ? ` (its address ${t.address})` : ''}: ${[...new Set(t.lists.map(l=>l.name))].join(', ')} · ${formatCount(t.hits)} ${t.hits===1 ? 'time' : 'times'}`)} · ${ago(t.last)}</small></li>`).join('')}</ul>` : ''}
        ${asked.names.length ? table(['Name','Lookups'],asked.names.map(n=>[`<span class="mono">${esc(n.name)}</span>${n.failed>=n.hits ? ' <span class="tag">No answer</span>' : ''}`,formatCount(Number(n.hits))])) : ''}
        <div class="drill-actions"><button data-drill-dns>Show all lookups</button></div>`,'From the DNS server.'));
      const lookups = data.lookups || [];
      if (lookups.length) parts.push(section('DNS lookups in the firewall log, last 24 hours',table(['Name','Type','Lookups'],lookups.map(l=>[
        `<span class="mono">${esc(l.name)}</span>${l.blocked?' <span class="tag warn">Blocked</span>':''}`,esc(l.qtype),formatCount(Number(l.hits))]))));
      return parts;
    },
    security(row,data) {
      const flags = data.suspicious || [], found = data.findings || [];
      const pages = {ipam:'IP addresses','lan-threats':'DHCP and ARP'};
      const parts = [section('Suspicious-client findings',flags.length ? `<ul class="drill-flags">${flags.map(f=>`<li class="sev-${esc(f.severity)}"><b>${esc(f.title)}</b>
        <small>${esc([f.severity ? f.severity[0].toUpperCase()+f.severity.slice(1)+' severity' : null,f.where,f.expected ? 'marked as expected' : null].filter(Boolean).join(' · '))}</small></li>`).join('')}</ul>
        <div class="drill-actions"><button data-page="suspicious" data-drill-nav>Open Suspicious clients</button></div>` :
        empty_('No suspicious-client findings name this client.'))];
      parts.push(section('Address and DHCP findings',found.length ? `<ul class="drill-flags">${found.map(f=>`<li class="sev-${esc(f.severity)}"><b>${esc(f.title)}</b>
        <small>${esc([f.detail,f.at ? 'last seen '+new Date(f.at*1000).toLocaleString() : null].filter(Boolean).join(' · '))}</small>
        <button class="ap-link" data-page="${esc(f.page)}" data-drill-nav>Open ${esc(pages[f.page] || 'the page')}</button></li>`).join('')}</ul>` :
        empty_('No address conflict, ARP spoofing or rogue DHCP finding names this client.')));
      return parts;
    },
    history(row,data) {
      const events = data.events || [];
      const tone = {place:'tl-place',signin:'tl-signin',failed:'tl-failed',finding:'tl-failed',held:'tl-failed',released:'tl-signin'};
      return [section('What happened, newest first',events.length ? `<ol class="drill-timeline">${events.map(e=>`<li class="${tone[e.kind] || ''}">
        <time title="${esc(date(e.at))}">${esc(new Date(e.at*1000).toLocaleString([],{month:'short',day:'numeric',hour:'numeric',minute:'2-digit'}))}</time>
        <div><b>${esc(e.title)}</b>${e.detail ? `<small>${esc(e.detail)}</small>` : ''}</div></li>`).join('')}</ol>` :
        empty_('Nothing recorded yet. Places, sign-ins and findings appear here as they happen.'),
        'Where this device connected, who signed in on it and what was flagged, in one line of time.')];
    }
  };
  function counts(data) {
    return {network:(data.addresses || []).length || null,users:(data.users || []).length || null,
      security:((data.suspicious || []).length+(data.findings || []).filter(f=>f.severity!=='info').length) || null};
  }

  function draw(data,message) {
    const row = current;
    if (!row) return;
    shown = data;
    // The server's answer wins over the list's copy, for example after a save elsewhere.
    if (data && 'nickname' in data && fullMac(row)) row.nickname = data.nickname || null;
    const sub = heading(row,data);
    const parts = [];
    parts.push(`<p class="drill-sub">${sub || (data ? 'Device type not known yet' : '')}</p>`);
    if (message) parts.push(`<p class="drill-message" role="status">${esc(message)}</p>`);
    // Held clients say so first. The button opens the same dialog either way (quarantine.js).
    if (data?.quarantine?.length) parts.push(quarantineView.banner(data.quarantine));
    if (data?.site && quarantineView.can(target(row,data)) && !data.quarantine?.length) parts.push('<div class="drill-actions drill-hold"><button type="button" data-drill-quarantine>'+icon('lock')+'Quarantine</button></div>');
    if (data?.site) {
      const n = counts(data);
      parts.push(`<div class="segmented drill-tabs" role="tablist" aria-label="Parts of this client’s profile">${TABS.map(([k,label])=>
        `<button type="button" role="tab" data-drill-tab="${k}" aria-selected="${k===tab}" aria-pressed="${k===tab}">${esc(label)}${n[k] ? ` <span class="drill-count${k==='security' ? ' warn' : ''}">${n[k]}</span>` : ''}</button>`).join('')}</div>`);
      parts.push(...tabsParts[tab](row,data));
    } else {
      // Before the answer, or without one: what the Clients list already knows.
      parts.push(nicknameSection(row));
      parts.push('<section data-notes aria-label="Notes on this client" hidden></section>');
      parts.push(connection(row,data),identitySection(row,data));
    }
    body.innerHTML = parts.join('');
    wifiHealth.mount(body.querySelector('[data-wifi-health]'),{controller:row.controller,station:row.station});
    const known = mayName(row) && fullMac(row), at = row.site || $('site').value;
    notesView.mount(body.querySelector('[data-notes]'),known && at ? {kind:'client',site:at,ref:flat(known)} : null);
    if (data?.quarantine?.length) quarantineView.wire(body,data.quarantine,reloadHeld);
  }

  // Who the quarantine dialog is about: the row can lack the MAC address the server knows.
  function target(row,data) {
    return {site:data?.site || row.site,mac:fullMac(row),name:row.nickname || row.name || data?.identity?.hostname || data?.dns?.[0]};
  }
  // After a change, and again while it is on its way.
  async function reloadHeld() {
    if (!current || !panel.open) return;
    const request = ++generation;
    await load(request);
    if (request===generation && shown?.quarantine?.some(quarantineView.moving)) setTimeout(()=>{ if (request===generation) reloadHeld() },1500);
    else siteClients.refreshFacts?.();
  }

  panel.addEventListener('submit',e=>{
    const form = e.target.closest('[data-drill-nickname]');
    if (!form) return;
    e.preventDefault();
    saveNickname(form.elements.nickname.value.trim().replace(/\s+/g,' '));
  });
  panel.addEventListener('click',e=>{
    const row = current;
    if (!row) return;
    if (e.target.closest('[data-goto-vm]')) { panel.close(); return }  // virtual.js opens the machine
    if (e.target.closest('[data-drill-unname]')) { saveNickname(''); return }
    if (e.target.closest('[data-drill-quarantine]')) { quarantineView.open(target(row,shown),reloadHeld); return }
    const next = e.target.closest('[data-drill-tab]')?.dataset.drillTab;
    if (next) { tab = next; draw(shown,''); body.querySelector(`[data-drill-tab="${next}"]`)?.focus(); return }
    const related = e.target.closest('[data-drill-related]')?.dataset.drillRelated;
    if (related!==undefined) {
      const r = shown?.related?.[Number(related)];
      // A shortened MAC (viewers) cannot be asked for: the IP address stands in.
      if (r) openFor({site:shown.site,mac:r.mac,ip:r.ip,name:r.name,vendor:r.vendor});
      return;
    }
    const place = e.target.closest('[data-drill-place]')?.dataset.drillPlace;
    if (place!==undefined) {
      const p = shown?.places?.[Number(place)];
      if (p?.device) { panel.close(); inspect(p.device,p.port || undefined) }
      return;
    }
    // The Authentication pages show every site and the full timeline of a user or device.
    const user = e.target.closest('[data-drill-user]')?.dataset.drillUser;
    if (user || e.target.closest('[data-drill-auth]')) {
      const q = user || fullMac(row) || shown?.ip || '';
      panel.close();
      if (typeof radiusView!=='undefined' && radiusView.lookup) radiusView.lookup(q);
      else navigate('auth-identities');
      return;
    }
    if (e.target.closest('[data-drill-dns]')) {
      const who = {site:shown?.site || row.site,ip:shown?.ip || row.ip,mac:fullMac(row) || '',name:row.nickname || row.name || shown?.identity?.hostname};
      panel.close();
      dnsLookups.of(who);
      return;
    }
    if (e.target.closest('[data-drill-port]') && row.device) {
      panel.close();
      inspect(row.device,row.port ?? undefined);
    } else if (e.target.closest('[data-drill-signal]') && row.station) {
      // ap.js opens the wireless client panel from a station button on the Clients page.
      const b = document.createElement('button');
      b.hidden = true;
      b.dataset.station = row.station;
      b.dataset.controller = row.controller;
      $('site-clients-view').append(b);
      b.click();
      b.remove();
    } else if (e.target.closest('[data-drill-nav]')) {
      panel.close();
      navigate(e.target.closest('[data-drill-nav]').dataset.page);
    }
  });
  panel.addEventListener('close',()=>{ generation++; current = null; shown = null });

  // ---------------------------------------------------------- DHCP/DNS agents
  // The DHCP/DNS role of the Windows connector MSI. The connectors screen opens this
  // with clientDetail.manage(): add an agent, copy its one-time setup code, and see
  // which agents report through which site connector.

  const dialog = $('dhcp-servers');
  const area = $('dhcp-servers-body');
  let servers = null, issued = null, chosen = '', downloads = null, joinedName = '', timer = 0, reading = 0, busy = false;
  const FOLLOW = 5000; // an agent that pairs or reports shows within this time
  const AGENT_MSI = 'Stratum-DHCP-DNS-Agent-x64.msi', CONNECTOR_MSI = 'Stratum-Site-Connector-x64.msi';
  const sites = () => locations.map(s=>s.name).filter(Boolean).sort(collator.compare);
  const appStates = {queued:'Windows app update queued',available:'Windows app update available',requested:'Windows app update requested',rolled_back:'Windows app update rolled back',blocked:'Windows app cannot update'};
  const states = {reporting:['online','Reporting'],starting:['pending','Paired, waiting for its first report'],quiet:['pending','Quiet'],waiting:['pending','Waiting for setup'],expired:['error','Setup code expired']};

  // site: the site whose connectors screen opened this (else the selected site).
  async function manage(site) {
    issued = null;
    joinedName = '';
    busy = false;
    chosen = site || $('site').value || '';
    dialog.showModal();
    area.innerHTML = '<p role="status">Reading DHCP/DNS agents…</p>';
    if (!downloads && location.protocol !== 'file:') downloads = api('connectors/downloads').catch(()=>({}));
    await reload();
  }
  // The DHCP/DNS Agent installer when this server has it, else the connector MSI
  // (the same program: its setup offers the agent role).
  async function installer() {
    const packages = await (downloads || {});
    return packages?.agent ? AGENT_MSI : CONNECTOR_MSI;
  }
  async function copyCode(button) {
    try {
      await navigator.clipboard.writeText(issued.setup);
      issued.copied = true;
      if (button) button.textContent = 'Copied';
      return true;
    } catch { return false }
  }
  const path = () => 'dhcp-servers'+(chosen ? '?site='+encodeURIComponent(chosen) : '');
  async function reload() {
    const ticket = ++reading;
    try {
      const next = await api(path());
      if (ticket===reading) servers = next;
    } catch(e) {
      if (ticket===reading) area.innerHTML = `<p class="drill-message" role="alert">${esc(e.message)}</p>`;
      return;
    } finally {
      if (ticket===reading) follow();
    }
    if (ticket===reading) await drawServers();
  }
  // While the window is open the list follows what the agents do. Only the list is
  // drawn again: a name being typed and the open setup code stay as they are.
  function follow() {
    clearTimeout(timer);
    if (dialog.open) timer = setTimeout(again,FOLLOW);
  }
  async function again() {
    if (!dialog.open) return;
    if (busy || document.hidden) return follow();
    const ticket = ++reading;
    try {
      const next = await api(path());
      if (ticket!==reading || !dialog.open) return;
      const first = !$('dhcp-list');
      servers = next;
      const joined = issued?.setup && next.servers.find(s=>s.id===issued.id && ['starting','reporting'].includes(s.state));
      if (joined) { joinedName = joined.name; issued = null }
      if (first || joined) await drawServers();
      else drawList();
    } catch { /* the list stays; the next read tries again */ }
    finally { if (ticket===reading) follow() }
  }
  function drawList() {
    const box = $('dhcp-list');
    const held = box.contains(document.activeElement) ? document.activeElement.closest('[data-dhcp-code],[data-dhcp-remove]') : null;
    const {dhcpCode,dhcpRemove} = held?.dataset || {};
    box.innerHTML = listing();
    if (held) [...box.querySelectorAll('button')].find(b=>dhcpCode ? b.dataset.dhcpCode===dhcpCode : b.dataset.dhcpRemove===dhcpRemove)?.focus();
  }
  function listing() {
    const rows = (servers?.servers || []).map(s=>{
      const [tone,label] = states[s.state] || states.waiting;
      const where = [s.hostname,s.address,s.connector ? 'through '+s.connector : null].filter(Boolean).join(' · ');
      return [
        `<b>${esc(s.name)}</b><small>${esc(where || 'Not paired yet')}</small>`,
        esc(s.site),
        `<span class="badge ${tone}">${esc(label)}</span>${s.last_seen ? ` <small>${ago(s.last_seen)}${s.version ? ' · version '+esc(s.version) : s.agent ? ' · agent '+esc(s.agent) : ''}${s.update==='updating' ? ` <span title="This agent updates itself through its Stratum Sensor, usually within minutes of the Stratum Sensor's own update. Nothing to do on the server.">(updating to ${esc(servers.release || 'the new version')})</span>` : s.update==='current' ? ' (up to date)' : appStates[s.update] ? ` (${appStates[s.update]})` : ''}</small>` : ''}${s.update_note ? `<small>${esc(s.update_note)}</small>` : ''}`,
        `${formatCount(s.leases)} ${s.leases===1?'lease':'leases'} · ${formatCount(s.names)} ${s.names===1?'name':'names'}${s.problem ? `<small class="warn-text">${esc(s.problem)}</small>` : ''}`,
        `<div class="drill-row-actions"><button data-dhcp-code="${esc(s.id)}">New setup code</button><button class="danger" data-dhcp-remove="${esc(s.id)}">Remove</button></div>`
      ];
    });
    return rows.length ? table(['Agent','Site','Status','Reported',''],rows) : '<p class="drill-empty">No DHCP/DNS agents yet.</p>';
  }
  async function drawServers() {
    const choices = chosen ? [chosen] : sites();
    const msi = await installer();
    const joined = joinedName ? `<div class="dhcp-issued" role="status"><b>${esc(joinedName)} is paired</b><p>The setup code is used. Its figures appear in the list below after its first report.</p></div>` : '';
    const tokenBox = issued ? (issued.setup ? `<div class="dhcp-issued" role="status"><b>Set up ${esc(issued.name)} on the DHCP or DNS server</b>
        <ol class="dhcp-steps">
          <li><b>${issued.copied ? 'The setup code is copied.' : 'Copy the setup code.'}</b> <button type="button" data-dhcp-copy>${issued.copied ? 'Copy again' : 'Copy setup code'}</button>
            <small>It works once, for 24 hours.</small></li>
          <li><b>Run the installer on the server.</b> <a class="button primary" href="./connectors/download/${msi}" download>${icon('download')}Download ${msi===AGENT_MSI ? 'DHCP/DNS Agent' : 'installer'}</a>
            <small>${msi===AGENT_MSI ? 'Setup opens on the agent' : 'On a DHCP or DNS server, setup opens on the agent'} and fills in the code from the clipboard (on the server or through Remote Desktop). Otherwise paste it. A Stratum Sensor already on this computer keeps running.</small></li>
          <li><b>Done.</b> <small>This list shows ${esc(issued.name)} as Reporting within a few minutes.</small></li>
        </ol>
        <details><summary>Show the setup code</summary><input readonly class="mono" value="${esc(issued.setup)}" data-select aria-label="Setup code"></details>
        <small>The agent sends to ${esc(issued.connectors.map(c=>c.name+' ('+c.address+')').join(', '))} on TCP ${esc(servers?.port || 6516)}. Nothing goes from the server to Stratum directly.</small></div>` :
      `<div class="dhcp-issued" role="alert"><b>No Stratum Sensor to pair through</b>
        <p>${esc(issued.name)} was added, but this site has no connected Stratum Sensor with a known LAN address. Install and pair a Stratum Sensor first, then choose New setup code.</p></div>`) : '';
    area.innerHTML = `${tokenBox || joined}
      ${issued ? '' : `<form id="dhcp-add" class="dhcp-add">
        <p>Put a DHCP/DNS agent on each Windows DHCP or DNS server. It sends leases, client vendor classes, DNS names and what clients look up to this site's Stratum Sensor, so Clients shows every client's IP address, host name and likely device type, and IP addresses shows how full each DHCP scope is. It only reads, and updates with the Stratum Sensor. The server can be the same computer as the Stratum Sensor.</p>
        <div class="dhcp-add-row">
          <label>Server name<input name="name" required maxlength="64" placeholder="dc01" autofocus></label>
          ${choices.length>1 ? `<label>Site<select name="site">${choices.map(s=>`<option>${esc(s)}</option>`).join('')}</select></label>` : `<input type="hidden" name="site" value="${esc(choices[0] || '')}">`}
          <button class="primary" type="submit">Add agent</button>
        </div>
        <p class="drill-message" id="dhcp-add-error" role="alert" hidden></p>
      </form>`}
      <div id="dhcp-list">${listing()}</div>
      ${issued ? '<div class="actions"><button type="button" data-dhcp-another>Add another agent</button></div>' : ''}`;
  }
  dialog.addEventListener('submit',async e=>{
    if (e.target.id!=='dhcp-add') return;
    e.preventDefault();
    const form = new FormData(e.target);
    const data = {name:String(form.get('name')).trim(),site:String(form.get('site') || '')};
    const error = $('dhcp-add-error');
    const button = e.target.querySelector('button[type=submit]');
    button.disabled = busy = true;
    try {
      if (!data.site) throw Error('Choose a site first.');
      const answer = await api('dhcp-servers',data);
      issued = {...data,...answer};
      joinedName = '';
      // Copy at once (still the same click): setup on the server fills it in.
      if (issued.setup) await copyCode();
      await reload();
    } catch(err) {
      error.hidden = false;
      error.textContent = err.message;
    } finally {
      busy = false;
      button.disabled = false;
    }
  });
  dialog.addEventListener('click',async e=>{
    const field = e.target.closest('[data-select]');
    if (field) field.select();
    if (e.target.closest('[data-dhcp-copy]') && issued?.setup) {
      if (!await copyCode(e.target.closest('button'))) dialog.querySelector('details')?.setAttribute('open','');
      return;
    }
    if (e.target.closest('[data-dhcp-another]')) { issued = null; drawServers(); return }
    const renew = e.target.closest('[data-dhcp-code]')?.dataset.dhcpCode;
    const drop = e.target.closest('[data-dhcp-remove]')?.dataset.dhcpRemove;
    const server = (servers?.servers || []).find(s=>s.id===(renew || drop));
    if (!server) return;
    const button = e.target.closest('button');
    button.disabled = busy = true;
    try {
      if (renew) {
        const answer = await api('dhcp-servers/'+encodeURIComponent(renew)+'/code',{});
        issued = {...server,...answer};
        joinedName = '';
        if (issued.setup) await copyCode();
      } else {
        await api('dhcp-servers/'+encodeURIComponent(drop)+'/remove',{});
        if (issued?.id===drop) issued = null;
      }
      await reload();
      siteClients.refresh?.();
    } catch(err) {
      button.disabled = false;
      area.insertAdjacentHTML('afterbegin',`<p class="drill-message" role="alert">${esc(err.message)}</p>`);
    } finally {
      busy = false;
    }
  });

  dialog.addEventListener('close',()=>{ clearTimeout(timer); reading++ });

  return {open,openFor,manage,flat};
})();
