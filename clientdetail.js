'use strict';

// Client drill-down (Network → Clients, click a client) and the DHCP and DNS
// servers that fill in IP addresses, host names and device types
// (client_identity.py, dhcp_role.py). Site administrators name a client here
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

  function open(row) {
    current = row;
    generation++;
    panel.showModal();
    panel.scrollTop = 0;
    draw(null,'Loading what Stratum knows about this client…');
    load(generation);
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
      const data = preview() ? window.previewData('clients/detail?q='+encodeURIComponent(JSON.stringify(ask)),tenant) : await api('clients/detail',ask);
      if (request===generation && panel.open && data) draw(data,'');
    } catch(e) {
      if (request===generation && panel.open) draw({},'Could not read DHCP, DNS and firewall details: '+e.message);
    }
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
    return bits.join(' · ');
  }

  // Only administrators with the client's full MAC can name it (viewers see shortened MACs).
  const fullMac = row => [row.mac,shown?.identity?.mac].find(m=>m && !String(m).startsWith('••')) || null;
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

  function draw(data,message) {
    const row = current;
    if (!row) return;
    shown = data;
    // The server's answer wins over the list's copy, for example after a save elsewhere.
    if (data && 'nickname' in data && fullMac(row)) row.nickname = data.nickname || null;
    const sub = heading(row,data);
    const id = data?.identity || null;
    const parts = [];
    parts.push(`<p class="drill-sub">${sub || (data ? 'Device type not known yet' : '')}</p>`);
    if (message) parts.push(`<p class="drill-message" role="status">${esc(message)}</p>`);
    parts.push(nicknameSection(row));
    parts.push('<section data-notes aria-label="Notes on this client" hidden></section>');

    // Connection: from the switch or controller report the Clients page already holds.
    const conn = [];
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
    } else {
      conn.push(fact('Connected to','Not seen on a managed switch or access point. Only the DHCP server reports this client.'));
    }
    if (Number.isFinite(row.down) || Number.isFinite(row.up)) conn.push(fact(row.shared>1 ? 'Port traffic' : 'Traffic',
      `↓ ${esc(topoRate(row.down))} · ↑ ${esc(topoRate(row.up))}${row.shared>1 ? `<br><small>Shared by ${esc(formatCount(row.shared))} clients on this port</small>` : ''}`));
    conn.push(fact('Site',esc(row.site || $('site').value || null)));
    conn.push(fact('Last poll',row.stamp ? ago(row.stamp) : null));
    const actions = [];
    if (row.kind==='wireless' && row.station) actions.push(`<button data-drill-signal>Signal and roaming history</button>`);
    if (row.kind==='virtual' && row.vm) actions.push(`<button data-goto-vm="${esc(row.vm)}" data-vm-host="${esc(row.host)}">Traffic history of every vNIC</button>`);
    if (row.kind==='wired' && row.device) actions.push(`<button data-drill-port>Open switch port</button>`);
    parts.push(section('Connection',`<dl class="drill-facts">${conn.join('')}</dl>${actions.length?`<div class="drill-actions">${actions.join('')}</div>`:''}`));

    // Identity: addresses, names and what the DHCP server saw.
    const ip = data?.ip || row.ip;
    const mac = row.mac || id?.mac;
    const ident = [
      fact('IP address',ip ? esc(ip) : null,true),
      fact('MAC address',mac ? esc(mac)+(data?.randomized || id?.randomized ? ' <span class="tag">Private address</span>' : '') : null,true),
      fact('Host name (DHCP)',id?.hostname ? esc(id.hostname) : null),
      fact('DNS names',data?.dns?.length ? data.dns.map(esc).join('<br>') : null),
      fact('Vendor class',id?.vendor_class ? esc(id.vendor_class) : null,true),
      fact('User class',id?.user_class ? esc(id.user_class) : null,true),
      fact('DHCP options requested',id?.prl ? esc(id.prl) : null,true),
      fact('Lease',id?.state ? esc(id.state)+(id.expires ? ' · expires '+esc(date(id.expires)) : '') : null),
      fact('DHCP scope',id?.scope ? esc(id.scope) : null,true),
      fact('Reported by',id?.server ? esc(id.server) : null),
      fact('First seen',id?.first_seen ? ago(id.first_seen) : null),
      fact('Last reported',id?.last_seen ? ago(id.last_seen) : null)
    ].join('');
    parts.push(section('Identity',`<dl class="drill-facts">${ident}</dl>`,
      data && !id?.hostname && !id?.state ? 'The DHCP server has not reported this client. Add a DHCP/DNS agent (Sites › DHCP/DNS agents) on the site’s DHCP or DNS server to fill in names, leases and device types.' : ''));

    if (id?.evidence?.length) {
      parts.push(section('Why Stratum thinks this is '+(id.os || 'this device'),
        `<ul class="drill-evidence">${id.evidence.map(e=>`<li>${esc(e)}</li>`).join('')}</ul>`,
        'A fingerprint is a best guess from what the client sends. It can be wrong, for example when a device copies another’s DHCP behavior.'));
    }

    if (data) {
      // Security: Security › Suspicious clients findings that name this client.
      const flags = data.suspicious || [];
      parts.push(section('Security',flags.length ? `<ul class="drill-flags">${flags.map(f=>`<li class="sev-${esc(f.severity)}"><b>${esc(f.title)}</b>
        <small>${esc([f.severity ? f.severity[0].toUpperCase()+f.severity.slice(1)+' severity' : null,f.where,f.expected ? 'marked as expected' : null].filter(Boolean).join(' · '))}</small></li>`).join('')}</ul>
        <div class="drill-actions"><button data-page="suspicious" data-drill-nav>Open Suspicious clients</button></div>` :
        '<p class="drill-empty">No suspicious-client findings name this client.</p>'));

      // Traffic and DNS lookups from the site's firewall logs (Monitor › Firewall).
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
        `<p class="drill-empty">${ip ? 'No firewall traffic logged for '+esc(ip)+' in the last 24 hours. Traffic appears when the site’s firewall sends its logs (Monitor › Firewall).' : 'No IP address known, so firewall traffic cannot be matched.'}</p>`;
      parts.push(section('Traffic, last 24 hours',traffic));
      const lookups = data.lookups || [];
      if (lookups.length) parts.push(section('DNS lookups, last 24 hours',table(['Name','Type','Lookups'],lookups.map(l=>[
        `<span class="mono">${esc(l.name)}</span>${l.blocked?' <span class="tag warn">Blocked</span>':''}`,esc(l.qtype),formatCount(Number(l.hits))]))));
      const leases = data.firewall_leases || [];
      if (leases.length) parts.push(section('Leases seen by the firewall',table(['IP address','Host name','Firewall','Last seen'],leases.map(l=>[
        `<span class="mono">${esc(l.ip)}</span>`,esc(l.hostname || null),esc(l.firewall || null),ago(l.last_seen)]))));
    }
    body.innerHTML = parts.join('');
    const known = mayName(row) && fullMac(row), at = row.site || $('site').value;
    notesView.mount(body.querySelector('[data-notes]'),known && at ? {kind:'client',site:at,ref:flat(known)} : null);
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
  let servers = null, issued = null, chosen = '', downloads = null;
  const AGENT_MSI = 'Stratum-DHCP-DNS-Agent-x64.msi', CONNECTOR_MSI = 'Stratum-Site-Connector-x64.msi';
  const sites = () => locations.map(s=>s.name).filter(Boolean).sort(collator.compare);
  const states = {reporting:['online','Reporting'],quiet:['pending','Quiet'],waiting:['pending','Waiting for setup'],expired:['error','Setup code expired']};

  // site: the site whose connectors screen opened this (else the selected site).
  async function manage(site) {
    issued = null;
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
  async function reload() {
    try {
      servers = await api('dhcp-servers'+(chosen ? '?site='+encodeURIComponent(chosen) : ''));
    } catch(e) {
      area.innerHTML = `<p class="drill-message" role="alert">${esc(e.message)}</p>`;
      return;
    }
    drawServers();
  }
  async function drawServers() {
    const list = servers?.servers || [];
    const choices = chosen ? [chosen] : sites();
    const msi = await installer();
    const rows = list.map(s=>{
      const [tone,label] = states[s.state] || states.waiting;
      const where = [s.hostname,s.address,s.connector ? 'through '+s.connector : null].filter(Boolean).join(' · ');
      return [
        `<b>${esc(s.name)}</b><small>${esc(where || 'Not paired yet')}</small>`,
        esc(s.site),
        `<span class="badge ${tone}">${esc(label)}</span>${s.last_seen ? ` <small>${ago(s.last_seen)}${s.agent ? ' · agent '+esc(s.agent) : ''}</small>` : ''}`,
        `${formatCount(s.leases)} ${s.leases===1?'lease':'leases'} · ${formatCount(s.names)} ${s.names===1?'name':'names'}${s.problem ? `<small class="warn-text">${esc(s.problem)}</small>` : ''}`,
        `<div class="drill-row-actions"><button data-dhcp-code="${esc(s.id)}">New setup code</button><button class="danger" data-dhcp-remove="${esc(s.id)}">Remove</button></div>`
      ];
    });
    const tokenBox = issued ? (issued.setup ? `<div class="dhcp-issued" role="status"><b>Set up ${esc(issued.name)} on the DHCP or DNS server</b>
        <ol class="dhcp-steps">
          <li><b>${issued.copied ? 'The setup code is copied.' : 'Copy the setup code.'}</b> <button type="button" data-dhcp-copy>${issued.copied ? 'Copy again' : 'Copy setup code'}</button>
            <small>It works once, for 24 hours.</small></li>
          <li><b>Run the installer on the server.</b> <a class="button primary" href="./connectors/download/${msi}" download>${icon('download')}Download ${msi===AGENT_MSI ? 'DHCP/DNS Agent' : 'installer'}</a>
            <small>${msi===AGENT_MSI ? 'Setup opens on the agent' : 'On a DHCP or DNS server, setup opens on the agent'} and fills in the code from the clipboard (on the server or through Remote Desktop). Otherwise paste it. A site connector already on this computer keeps running.</small></li>
          <li><b>Done.</b> <small>This list shows ${esc(issued.name)} as Reporting within a few minutes.</small></li>
        </ol>
        <details><summary>Show the setup code</summary><input readonly class="mono" value="${esc(issued.setup)}" data-select aria-label="Setup code"></details>
        <small>The agent sends to ${esc(issued.connectors.map(c=>c.name+' ('+c.address+')').join(', '))} on TCP ${esc(servers?.port || 6516)}. Nothing goes from the server to Stratum directly.</small></div>` :
      `<div class="dhcp-issued" role="alert"><b>No site connector to pair through</b>
        <p>${esc(issued.name)} was added, but this site has no connected site connector with a known LAN address. Install and pair a site connector first, then choose New setup code.</p></div>`) : '';
    area.innerHTML = `${tokenBox}
      ${issued ? '' : `<form id="dhcp-add" class="dhcp-add">
        <p>Put a DHCP/DNS agent on each Windows DHCP or DNS server. It sends leases, client vendor classes and DNS names to this site's connector, so Clients shows every client's IP address, host name and likely device type, and IP addresses shows how full each DHCP scope is. It only reads, and updates with the connector. The server can be the same computer as the site connector.</p>
        <div class="dhcp-add-row">
          <label>Server name<input name="name" required maxlength="64" placeholder="dc01" autofocus></label>
          ${choices.length>1 ? `<label>Site<select name="site">${choices.map(s=>`<option>${esc(s)}</option>`).join('')}</select></label>` : `<input type="hidden" name="site" value="${esc(choices[0] || '')}">`}
          <button class="primary" type="submit">Add agent</button>
        </div>
        <p class="drill-message" id="dhcp-add-error" role="alert" hidden></p>
      </form>`}
      ${rows.length ? table(['Agent','Site','Status','Reported',''],rows) : '<p class="drill-empty">No DHCP/DNS agents yet.</p>'}
      ${issued ? '<div class="actions"><button type="button" data-dhcp-another>Add another agent</button></div>' : ''}`;
  }
  dialog.addEventListener('submit',async e=>{
    if (e.target.id!=='dhcp-add') return;
    e.preventDefault();
    const form = new FormData(e.target);
    const data = {name:String(form.get('name')).trim(),site:String(form.get('site') || '')};
    const error = $('dhcp-add-error');
    const button = e.target.querySelector('button[type=submit]');
    button.disabled = true;
    try {
      if (!data.site) throw Error('Choose a site first.');
      const answer = await api('dhcp-servers',data);
      issued = {...data,...answer};
      // Copy at once (still the same click): setup on the server fills it in.
      if (issued.setup) await copyCode();
      await reload();
    } catch(err) {
      error.hidden = false;
      error.textContent = err.message;
    } finally {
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
    e.target.closest('button').disabled = true;
    try {
      if (renew) {
        const answer = await api('dhcp-servers/'+encodeURIComponent(renew)+'/code',{});
        issued = {...server,...answer};
        if (issued.setup) await copyCode();
      } else {
        await api('dhcp-servers/'+encodeURIComponent(drop)+'/remove',{});
        if (issued?.id===drop) issued = null;
      }
      await reload();
      siteClients.refresh?.();
    } catch(err) {
      area.insertAdjacentHTML('afterbegin',`<p class="drill-message" role="alert">${esc(err.message)}</p>`);
    }
  });

  return {open,manage,flat};
})();
