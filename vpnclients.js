'use strict';

// Network › Client VPN: who is connected to the firewalls' remote access VPN, and who was
// (vpn_clients.py on the hub). One list for Palo Alto, FortiGate, Cisco, Check Point and
// WatchGuard: from the firewall's own list at each poll, from its log, or from both.
// Nothing here contacts a firewall: setup steps are for an administrator.
const vpnClientsView = (() => {
  const esc = escapeText;
  const state = {show:'active',q:'',firewall:'',hours:24,limit:100};
  const periods = [[24,'24 hours'],[168,'7 days'],[720,'30 days'],[2160,'90 days']];

  // ------------------------------------------------------------ words
  const count = n => formatCount(Number(n) || 0);
  const plural = (n,one,many=one+'s') => `${count(n)} ${n===1 ? one : many}`;
  const ago = at => { const s = Math.max(0,now()-at); return s < 120 ? 'just now' : s < 5400 ? Math.round(s/60)+' min ago' : s < 172800 ? Math.round(s/3600)+' h ago' : Math.round(s/86400)+' days ago' };
  const moment = at => new Date(at*1000).toLocaleString([],{month:'short',day:'numeric',hour:'numeric',minute:'2-digit'});
  const lasted = s => s < 90 ? s+' s' : s < 5400 ? Math.round(s/60)+' min' : s < 172800 ? `${Math.floor(s/3600)} h ${Math.floor(s%3600/60)} min` : `${Math.floor(s/86400)} days ${Math.floor(s%86400/3600)} h`;
  const bytes = n => { n = Number(n); if (!n) return '0 B'; const u = ['B','KB','MB','GB','TB','PB']; let i = 0; while (n >= 1000 && i < u.length-1) { n /= 1000; i++ } return (i ? n.toFixed(n < 10 ? 1 : 0) : n)+' '+u[i] };
  const badge = (tone,text) => `<span class="badge ${tone}">${esc(text)}</span>`;
  const segmented = (list,chosen,name,label) => `<div class="segmented" role="group" aria-label="${label}">${list.map(([k,t]) => `<button type="button" data-${name}="${k}" aria-pressed="${k===chosen}">${t}</button>`).join('')}</div>`;

  // ------------------------------------------------------------ setting up each vendor
  // Menu names follow each vendor's documentation; docs/client-vpn.md lists the sources.
  const logTo = 'On the Firewall page in Stratum, choose this firewall for the exact address and port of the site connector.';
  const guides = {
    panos:['Palo Alto GlobalProtect',[
      'On the firewall, open Device > Admin Roles and add a role of type Device. On the XML API tab enable only Operational Requests. Disable everything on the Web UI and REST API tabs and set Command Line to None.',
      'Open Device > Administrators, add an administrator with that role for Stratum only, and commit.',
      'Get the API key of that administrator: send type=keygen with its user and password to https://<firewall>/api/ with POST. The key is the text between <key> and </key>.',
      'In Stratum, open the firewall, choose Edit and paste the key under PAN-OS API key. After the next poll, compare and trust the firewall\'s certificate.'],
      'SNMP on PAN-OS only gives the number of users, so the names need this key. A firewall that already sends its GlobalProtect log as syslog also shows users without a key, from the next time each one connects.'],
    fortigate:['Fortinet FortiGate',[
      'FortiGates polled over SNMP show SSL VPN users with nothing more to set up.',
      'For IPsec (FortiClient) users too, add a FortiOS REST API token: System > Administrators > Create New > REST API Admin, with the site connector as a trusted host. Its profile needs Read on VPN.',
      'In Stratum, open the firewall, choose Edit and paste the token. If it already has a token, only add Read on VPN to its profile.'],
      'A FortiGate that sends its VPN event log as syslog also shows connects and disconnects between polls.'],
    asa:['Cisco ASA and Firepower',[
      'Firewalls polled over SNMP show Secure Client (AnyConnect) and IPsec users with nothing more to set up.',
      'If the firewall only gives the number of users, send its log to the site connector at level informational or with messages 722051, 713228 and 113019. '+logTo],
      'Firepower Threat Defense needs SNMP turned on under Platform Settings.'],
    checkpoint:['Check Point',[
      'Gateways polled over SNMP show each connected address and since when. Check Point does not give user names over SNMP.',
      'For the names, send the log with Log Exporter in syslog format from the management server: cp_log_export add name stratum target-server <connector> target-port <port> protocol udp format syslog. '+logTo],
      'A name appears the next time that user connects.'],
    watchguard:['WatchGuard Firebox',[
      'A Firebox does not give its connected users over SNMP, so Stratum reads them from its log. In Fireware Web UI open System > Logging > Syslog Server and send the log to the site connector. '+logTo,
      'Leave the event log type enabled, so sign-ins and sign-outs of Mobile VPN are sent.'],
      'Users who were connected before the log arrived appear the next time they connect.']
  };
  guides.ftd = guides.asa;

  // How reading one firewall goes: [tone, word, explanation].
  function reading(f) {
    const listens = f.logged ? ` Its log last reported a user ${esc(ago(f.logged))}.` : '';
    const counted = f.counted ? ` It counts ${plural(f.counted,'user')} now.` : '';
    if (f.platform==='watchguard' || !f.device) return f.logged ? ['online','From its log',`Last sign-in or sign-out ${esc(ago(f.logged))}.`]
      : ['stale','No sign-in seen','No client VPN sign-in in its log yet.'];
    if (f.answering===false) return ['error','Not answering','The firewall did not answer the last poll.'+listens];
    if (f.platform==='panos') {
      const why = {no_key:['partial','Needs an API key','Without a key only the number of users is known.'],denied:['error','Key refused','The firewall refused the API key. Check the key and that its admin role allows Operational Requests in the XML API.'],
        untrusted:['partial','Certificate not trusted','Compare and trust the certificate first. The API key was not sent.'],changed:['error','Certificate changed','The certificate is not the one that was trusted, so the API key was not sent.'],
        unreachable:['error','API not reached','The site connector could not reach the HTTPS management interface.'],unavailable:['error','No list','The firewall answered without a list of users. Check that its admin role allows Operational Requests in the XML API.']}[f.state];
      if (why) return [why[0],why[1],why[2]+counted+listens];
    }
    if (!f.state) return ['stale','Waiting','Not read yet. If this stays after the next poll, update the site connector.'+counted+listens];
    if (!f.fresh) return ['stale','Not read lately',(f.read ? `Last read ${esc(ago(f.read))}.` : 'The firewall gave no list of users.')+counted+listens];
    if (f.platform==='fortigate' && f.method==='snmp') return ['partial','SSL VPN only',({no_key:'IPsec users need a REST API token.',denied:'The REST API token cannot read VPN. Give its profile Read on VPN to add IPsec users.',
      untrusted:'Trust the REST API certificate to add IPsec users.',changed:'The REST API certificate changed. Trust it to add IPsec users.'}[f.state] || 'The REST API did not answer, so IPsec users are missing.')+listens];
    if (f.platform==='checkpoint' && !f.logged) return ['partial','Addresses only','Names need the gateway\'s log.'];
    return ['online','Read at each poll',`Last read ${esc(ago(f.read))}.`+listens];
  }

  // ------------------------------------------------------------ parts of the page
  const userCell = r => (r.username ? `<button type="button" class="link" data-find="${esc(r.who || r.username)}" title="Every session of ${esc(r.username)}">${esc(r.username)}</button>` : '<span class="auth-none">No name yet</span>')+
    (r.elsewhere?.length ? `<small class="vpnc-twice">Also connected from ${esc(r.elsewhere.join(', '))}</small>` : '');
  const lines = (first,second) => `${first || '—'}${second ? `<small>${second}</small>` : ''}`;
  const address = ip => ip ? `<button type="button" class="link mono" data-find="${esc(ip)}" title="Every session with ${esc(ip)}">${esc(ip)}</button>` : '—';
  function time(r) {
    const length = (r.started_exact ? '' : 'at least ')+lasted(r.seconds);
    if (!r.ended) return lines(esc(length),`since ${r.started_exact ? '' : 'before '}${esc(moment(r.started))}`);
    return lines(`${esc(moment(r.started))} to ${esc(moment(r.ended))}`,esc(length)+(r.reason ? ' · '+esc(r.reason) : ''));
  }
  const traffic = r => r.in_bytes==null && r.out_bytes==null ? '—' : `${bytes(r.in_bytes)} in<small>${bytes(r.out_bytes)} out</small>`;
  const firewallCell = r => lines(r.device ? `<button type="button" class="link" data-device="${esc(r.device)}">${esc(r.firewall)}</button>` : esc(r.firewall),[$('site').value ? '' : r.site,r.group].filter(Boolean).map(esc).join(' · '));

  function sessions(list,overview) {
    const ended = state.show!=='active', filtered = state.q || state.firewall;
    const head = ['User','VPN address','From','Computer','VPN client','Firewall',ended ? 'Connected' : 'Time','Traffic'];
    const rows = list.sessions.map(r => [userCell(r)+(ended && !r.ended ? ' '+badge('online','Connected') : ''),address(r.ip),address(r.public_ip),lines(esc(r.computer || ''),esc(r.os || '')),
      lines(esc(r.kind || ''),esc(r.client || '')),firewallCell(r),time(r),traffic(r)]);
    const empty = filtered ? 'Nothing matches.' : ended ? 'No session has ended yet.' : 'Nobody is connected right now.';
    const firewalls = overview.firewalls.length > 1 ? `<select name="firewall" aria-label="Firewall">${opUI.options([['','All firewalls'],...overview.firewalls.map(f => [f.id,f.name])],state.firewall)}</select>` : '';
    return `<section class="panel hist auth-panel"><div class="hist-head"><div class="hist-title"><h2>${ended ? 'History' : 'Connected now'}</h2><span>${count(list.total)}</span></div>
      ${segmented([['active','Connected now'],['all','History']],state.show,'show','Sessions')}</div>
      <div class="hist-tools"><form class="auth-seek" data-seek role="search"><input name="q" type="search" maxlength="128" aria-label="Search" placeholder="User, address or computer" value="${esc(state.q)}">${firewalls}<button type="submit">${icon('search')}Search</button></form></div>
      ${rows.length ? `<div class="table-scroll"><table class="hist-table auth-table vpnc-table"><thead><tr>${head.map(h => `<th>${h}</th>`).join('')}</tr></thead><tbody>${rows.map(r => `<tr>${r.map((c,i) => `<td data-label="${head[i]}">${c}</td>`).join('')}</tr>`).join('')}</tbody></table></div>` : `<p class="net-quiet net-note">${empty}</p>`}
      ${list.total > rows.length && state.limit < 1000 ? `<p class="auth-more"><button type="button" data-more>Show more</button> <small>The newest ${count(rows.length)} are shown.</small></p>` : ''}
      <p class="net-note">Traffic is as the firewall counts it: in is from the user. Ended sessions are kept for ${count(overview.days)} days.</p></section>`;
  }
  function firewallList(d) {
    const many = !$('site').value;
    return `<section class="panel hist auth-panel"><div class="hist-head"><div class="hist-title"><h2>Firewalls</h2><span>${count(d.firewalls.length)}</span></div></div>
      <ul class="vpnc-firewalls">${d.firewalls.map(f => {
        const [tone,word,why] = reading(f), name = devices.some(x => x.id===f.device) ? `<button type="button" class="link" data-device="${esc(f.device)}">${esc(f.name)}</button>` : `<b>${esc(f.name)}</b>`;
        const setup = tone !== 'online' && f.answering !== false && guides[f.platform] ? ` <button type="button" class="link" data-setup="${f.platform}">How to set it up</button>` : '';
        return `<li>${firewallVendors.badge(f.platform)}<span class="vpnc-name">${name}<small>${esc(platformRegistry[f.platform]?.label || 'Firewall')}${many ? ' · '+esc(f.site) : ''}</small></span>
          <span class="vpnc-count"><b>${count(f.connected)}</b> connected</span><span class="vpnc-state">${badge(tone,word)}<small>${why}${setup}</small></span></li>`;
      }).join('')}</ul></section>`;
  }
  const setup = open => `<section class="panel hist auth-panel vpnc-setup"><div class="hist-head"><div class="hist-title"><h2>Set up each firewall</h2></div></div>
    ${['panos','fortigate','asa','checkpoint','watchguard'].map(k => { const [title,steps,note] = guides[k];
      return `<details data-keep="${k}"${open===k ? ' open' : ''}><summary>${firewallVendors.badge(k)}<span>${esc(title)}</span></summary><ol class="vpnc-steps">${steps.map(s => `<li>${esc(s)}</li>`).join('')}</ol><p>${esc(note)}</p></details>` }).join('')}
    <p class="net-note">Stratum only reads. It never disconnects a user or changes a firewall: carry these steps out yourself.</p></section>`;

  function draw(d,list) {
    const range = {start:d.since,end:d.until,step:d.step};
    const read = d.firewalls.filter(f => f.fresh || f.logged).length;
    const twice = list && state.show==='active' ? new Set(list.sessions.filter(r => r.elsewhere.length).map(r => r.who)).size : 0;
    const any = d.firewalls.length, ever = d.connected || d.peak || list?.total;
    if (!any) return `<section class="op-box"><h2>See who is connected to your VPN</h2><p>No supported firewall is known here yet. Add a Palo Alto, FortiGate, Cisco ASA or Firepower, Check Point or WatchGuard firewall on Devices, or let it send its log to the site connector.</p>
      ${admin ? '<button type="button" class="primary" data-goto="devices">Open Devices</button>' : ''}</section>${setup('')}`;
    const facts = historyView.facts([['Connected now',count(d.connected),d.users && d.users !== d.connected ? plural(d.users,'user') : ''],
      ['Most at once',count(d.peak),d.peak_at ? esc(moment(d.peak_at)) : ''],['Firewalls read',`${count(read)} of ${count(any)}`],
      twice ? ['From two places',count(twice),twice===1 ? 'user' : 'users'] : null]);
    const chart = `<section class="panel hist auth-panel"><div class="hist-head"><div class="hist-title"><h2>Connected users</h2></div>${segmented(periods,state.hours,'hours','Period')}</div>${facts}
      ${d.peak ? historyView.chart(d.timeline,range,{title:'Connected users',format:count,lines:[{key:'connected',name:'Connected',tone:'in'}],height:150}) : '<p class="net-quiet net-note">Nobody was connected in this period.</p>'}</section>`;
    const table = d.clients_hidden ? '<section class="op-box"><p>Monitor-only access does not include who is connected.</p></section>' : ever || state.q || state.firewall ? sessions(list,d) : '';
    return (ever ? chart+table+firewallList(d) : firewallList(d)+chart+table)+setup('');
  }

  // ------------------------------------------------------------ the page
  // Drawn again every few seconds; an answer is used for a quarter minute.
  const held = new Map();
  let forced = false;
  async function get(path,params) {
    const query = new URLSearchParams(Object.entries({site:$('site').value,...params}).filter(([,v]) => v !== '')), key = `${tenant}|${path}?${query}`, old = held.get(key);
    if (old && Date.now()-old.at < 15000) return old.data;
    const data = await api(`${path}?${query}`);
    held.set(key,{at:Date.now(),data});
    if (held.size > 20) held.delete(held.keys().next().value);
    return data;
  }
  async function page(root,current) {
    if (preview()) { root.innerHTML = '<section class="op-box"><p role="status">Not in the offline demo. Client VPN users are read from firewalls through a site connector.</p></section>'; return }
    const active = document.activeElement, typing = root.contains(active) && active.matches('input,select');
    if (typing && !forced && root.children.length) return;
    const d = await get('vpn/clients/overview',{hours:state.hours});
    if (state.firewall && !d.firewalls.some(f => f.id===state.firewall)) state.firewall = '';
    const list = d.clients_hidden ? null : await get('vpn/clients',{state:state.show,q:state.q,firewall:state.firewall,limit:state.limit});
    if (!current()) return;
    const key = JSON.stringify([d,list,state]);
    if (root.key===key && root.children.length && !forced) return;
    const focus = typing ? active.name : '', kept = new Set([...root.querySelectorAll('details[data-keep][open]')].map(e => e.dataset.keep));
    root.key = key;
    forced = false;
    root.innerHTML = `<div class="vpnc">${draw(d,list)}</div>`;
    for (const e of root.querySelectorAll('details[data-keep]')) if (kept.has(e.dataset.keep)) e.open = true;
    const on = (selector,event,act) => root.querySelectorAll(selector).forEach(e => { e[event] = ev => act(e,ev) });
    const show = change => { Object.assign(state,change); forced = true; showOperation() };
    on('[data-hours]','onclick',e => show({hours:Number(e.dataset.hours)}));
    on('[data-show]','onclick',e => show({show:e.dataset.show,limit:100}));
    on('[data-more]','onclick',() => show({limit:Math.min(1000,state.limit*5)}));
    on('[data-find]','onclick',e => show({q:e.dataset.find,show:'all',limit:100}));
    on('[data-seek]','onsubmit',(e,ev) => { ev.preventDefault(); show({q:e.q.value.trim(),limit:100}) });
    on('[name=firewall]','onchange',e => show({firewall:e.value,limit:100}));
    on('[data-device]','onclick',e => inspect(e.dataset.device,true));
    on('[data-goto]','onclick',e => navigate(e.dataset.goto));
    on('[data-setup]','onclick',e => {
      const box = root.querySelector(`details[data-keep="${e.dataset.setup==='ftd' ? 'asa' : e.dataset.setup}"]`);
      box.open = true;
      box.scrollIntoView({block:'center'});
      box.querySelector('summary').focus({preventScroll:true});
    });
    historyView.hover(root.querySelector('.hist-chart'),d.timeline,{start:d.since,end:d.until,step:d.step},p => [['Connected',count(p.connected)]]);
    if (focus) root.querySelector(`[name="${focus}"]`)?.focus();
  }
  return {page};
})();
operationsPages['vpn-clients'] = vpnClientsView.page;
