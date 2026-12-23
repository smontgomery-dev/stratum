'use strict';

// Authentication: who is on the network, as whom, on which device, port and address,
// and why sign-ins fail. Six pages share this file, and radius_auth.py and
// radius_journal.py on the hub: Overview, RADIUS log, Sessions, Sign-ins and failures, Users and devices, and RADIUS servers and
// certificates. Everything arrives through the site connector: RADIUS accounting, the
// sign-in log of the site's RADIUS servers, and what switches log about 802.1X.
// Nothing here contacts a device or a server: setup steps are for an administrator.
const radiusView = (() => {
  const esc = escapeText;
  const windows = [[1,'1 hour'],[6,'6 hours'],[24,'24 hours'],[72,'3 days'],[168,'7 days'],[720,'30 days']];
  const state = {
    overview:{hours:24},
    log:{hours:24,kind:'',q:'',limit:200},
    sessions:{state:'active',q:'',limit:100},
    signins:{hours:24,outcome:'',reason:'',q:'',limit:100},
    identities:{q:'',at:''},
    servers:{guide:''}
  };
  const methods = {dot1x:'802.1X',mab:'MAC address',web:'Web sign-in'};
  const media = {wired:'Wired',wireless:'Wireless',vpn:'VPN'};

  // ------------------------------------------------------------ words
  const count = n => formatCount(Number(n) || 0);
  const plural = (n,one,many=one+'s') => `${count(n)} ${n===1 ? one : many}`;
  const ago = at => { if (!at) return 'never'; const s = Math.max(0,now()-at); return s < 120 ? 'just now' : s < 5400 ? Math.round(s/60)+' min ago' : s < 172800 ? Math.round(s/3600)+' h ago' : Math.round(s/86400)+' days ago' };
  const when = at => at ? `<time title="${esc(date(at))}">${esc(ago(at))}</time>` : '—';
  const moment = at => at ? new Date(at*1000).toLocaleString([],{month:'short',day:'numeric',hour:'numeric',minute:'2-digit'}) : '—';
  const day = at => at ? new Date(at*1000).toLocaleDateString([],{year:'numeric',month:'short',day:'numeric'}) : '—';
  const lasted = s => { s = Math.max(0,Math.round(s || 0)); return s < 90 ? s+' s' : s < 5400 ? Math.round(s/60)+' min' : s < 172800 ? `${Math.floor(s/3600)} h ${Math.round(s%3600/60)} min` : `${Math.floor(s/86400)} days ${Math.round(s%86400/3600)} h` };
  const bytes = n => { n = Number(n || 0); if (!n) return '—'; const u = ['B','KB','MB','GB','TB','PB']; let i = 0; while (n >= 1000 && i < u.length-1) { n /= 1000; i++ } return (i ? n.toFixed(n < 10 ? 1 : 0) : Math.round(n))+' '+u[i] };
  const percent = (n,all) => { const p = all ? 100*n/all : 0; return p && p < 1 ? '<1%' : Math.round(p)+'%' };
  const table = (head,rows,empty='') => rows.length ? `<div class="table-scroll"><table class="hist-table auth-table"><thead><tr>${head.map(h => `<th>${h}</th>`).join('')}</tr></thead><tbody>${rows.map(r => `<tr>${r.map(c => `<td>${c}</td>`).join('')}</tr>`).join('')}</tbody></table></div>` : empty;
  const badge = (tone,text) => `<span class="badge ${tone}">${esc(text)}</span>`;
  const spans = (list,chosen,name) => `<div class="segmented" role="group">${list.map(([k,t]) => `<button type="button" data-${name}="${esc(k)}" aria-pressed="${String(k)===String(chosen)}">${esc(t)}</button>`).join('')}</div>`;
  const seek = (q,placeholder,more='') => `<form class="auth-seek" data-seek role="search"><input name="q" type="search" maxlength="128" aria-label="Search" placeholder="${esc(placeholder)}" value="${esc(q)}">${more}<button type="submit">${icon('search')}Search</button></form>`;

  const more = (shown,total,limit) => total > shown && limit < 1000 ? `<p class="auth-more"><button type="button" data-more="${Math.min(1000,limit*5)}">Show more</button> <small>The newest ${count(shown)} are shown.</small></p>` : '';

  const lookup = (value,text,mono=false) => `<button type="button" class="link${mono ? ' mono' : ''}" data-lookup="${esc(value)}" title="Everything known about ${esc(value)}">${text}</button>`;
  // name, realm and account come from the hub: CORP\dana is dana, of CORP.
  const nameless = {mac:['MAC sign-in','The device signed in with its MAC address, not with a user'],hidden:['Hidden name','The device keeps its user name private until the secure part of the sign-in'],none:['No user name','RADIUS sent no user name']};
  const userName = r => r.name ? lookup(r.user,esc(r.name))
    : `<span class="auth-none" title="${esc((nameless[r.account] || nameless.none)[1])}">${esc((nameless[r.account] || nameless.none)[0])}</span>`;
  const userCell = r => userName(r)+(r.account==='computer' ? '<small>Computer</small>' : r.realm ? `<small>${esc(r.realm)}</small>` : '');
  const seenBy = {session:'From the device\'s RADIUS session',network:'RADIUS did not send an address. Stratum saw the device with this one on the network'};
  const address = r => r.ip ? `<span${seenBy[r.ip_from] ? ` title="${esc(seenBy[r.ip_from])}"` : ''}>${lookup(r.ip,esc(r.ip),true)}</span>${r.ip_from==='network' ? '<small>seen on the network</small>' : ''}` : '—';
  const deviceCell = r => r.mac ? `${lookup(r.mac,esc(r.client || r.mac),!r.client)}${r.client ? `<small class="mono">${esc(r.mac)}</small>` : ''}${r.vendor ? `<small>${esc(r.vendor)}</small>` : ''}` : '—';
  // The whole client profile (clientdetail.js) beside these pages. It needs an administrator.
  const profile = r => admin && r.mac && typeof clientDetail !== 'undefined' && clientDetail.openFor ? `<button type="button" data-profile="${esc(JSON.stringify({site:r.site,mac:r.mac,ip:r.ip || '',name:r.client || ''}))}">Client profile</button>` : '';
  const place = r => r.ssid ? `${r.ssid} · ${r.ap || r.nas_name}` : r.port ? `${r.nas_name} · ${shortPort(r.port)}` : r.nas_name || r.nas || '—';
  // Opens the switch at the port when Stratum knows both.
  function where(r) {
    const d = r.device && devices.find(x => x.id===r.device), text = esc(place(r));
    if (!d) return text;
    const port = !r.ssid && r.port ? d.latest?.ports?.find(p => shortPort(p.port).toLowerCase()===shortPort(r.port).toLowerCase())?.port : '';
    return `<button type="button" class="link" data-device="${esc(d.id)}" ${port ? `data-interface="${esc(port)}"` : ''}>${text}</button>`;
  }
  const method = r => r.method || r.protocol ? `${esc(methods[r.method] || r.method || '')}${r.protocol ? `<small>${esc(r.protocol)}</small>` : ''}` : '—';

  // ------------------------------------------------------------ reading
  // Pages are drawn again every few seconds; an answer is used for a quarter minute.
  const held = new Map();
  let forced = false;
  async function read(path,params={}) {
    const query = new URLSearchParams(Object.entries({site:$('site').value,...params}).filter(([,v]) => v !== '' && v != null));
    const key = tenant+'|'+path+'?'+query, old = held.get(key);
    if (old && Date.now()-old.at < 15000) return old.data;
    const data = await api('authentication/'+path+(String(query) ? '?'+query : ''));
    held.set(key,{at:Date.now(),data});
    if (held.size > 30) held.delete(held.keys().next().value);
    return data;
  }
  function again(fresh) {
    forced = true;
    if (fresh) held.clear();
    showOperation();
  }
  const open = (page,change) => { Object.assign(state[page],change); forced = true; navigate('auth-'+page) };

  const intro = text => `<section class="op-box auth-intro"><h2>See who is on your network</h2>
    <p>${text} Stratum then shows who is signed in, on which device, port and address, every sign-in that failed with the reason in plain words, and the health of your RADIUS servers.</p>
    <p>It reads RADIUS accounting and the sign-in log of Cisco ISE, Aruba ClearPass, Microsoft NPS, FreeRADIUS and others through the site connector.</p>
    <button type="button" class="primary" data-go="servers">Set up RADIUS servers</button></section>`;

  // One page: read, then draw, unless nothing changed or someone is typing in it.
  function paged(name,load,draw,wire) {
    return async (root,current) => {
      if (preview()) { root.innerHTML = '<section class="op-box"><p role="status">Not in the offline demo. Authentication needs a Stratum server and a site connector that receives RADIUS accounting.</p></section>'; return }
      const active = document.activeElement, typing = root.contains(active) && active.matches('input,select');
      if (typing && !forced && root.children.length) return;
      const data = await load();
      if (!current()) return;
      const key = JSON.stringify([name,data,state[name]],(k,v) => ['generated','until','since','seconds'].includes(k) ? undefined : v);
      if (root.key===key && root.children.length && !forced) return;
      const focus = typing ? active.name : '';
      const kept = new Map([...root.querySelectorAll('details[data-keep]')].map(e => [e.dataset.keep,e.open]));
      root.key = key;
      forced = false;
      root.innerHTML = `<div class="auth auth-${name}">${draw(data)}</div>`;
      for (const e of root.querySelectorAll('details[data-keep]')) if (kept.has(e.dataset.keep)) e.open = kept.get(e.dataset.keep);
      const on = (selector,event,act) => root.querySelectorAll(selector).forEach(e => { e[event] = ev => act(e,ev) });
      const show = change => { Object.assign(state[name],change); again() };
      on('[data-go]','onclick',e => open(e.dataset.go,{}));
      on('[data-lookup]','onclick',e => open('identities',{q:e.dataset.lookup,at:''}));
      on('[data-device]','onclick',e => inspect(e.dataset.device,e.dataset.interface || undefined));
      on('[data-profile]','onclick',e => clientDetail.openFor(JSON.parse(e.dataset.profile)));
      on('[data-log]','onclick',e => open('log',{q:e.dataset.log,kind:'',hours:720,limit:200}));
      on('[data-hours]','onclick',e => show({hours:Number(e.dataset.hours)}));
      on('[data-more]','onclick',e => show({limit:Number(e.dataset.more)}));
      on('[data-seek]','onsubmit',(e,ev) => { ev.preventDefault(); show(Object.fromEntries(new FormData(e))) });
      wire?.(root,data,{on,show});
      if (focus) { const field = root.querySelector(`[name="${focus}"]`); field?.focus() }
    };
  }

  // ------------------------------------------------------------ overview
  const tones = {spike:'partial',guessing:'error',two_sites:'partial',server:'error',certificate:'partial'};
  const kinds = {spike:'Failures',guessing:'Guessing',two_sites:'Two sites',server:'Server',certificate:'Certificate'};
  function attention(d) {
    if (!d.attention.length) return '';
    const many = d.sites.length > 1;
    const act = f => f.who ? lookup(f.who,'Show this user') : f.mac ? lookup(f.mac,'Show this device')
      : f.kind==='spike' ? '<button type="button" class="link" data-failed>Show the failures</button>' : '<button type="button" class="link" data-go="servers">Show RADIUS servers</button>';
    return `<section class="panel auth-attention"><h3>Needs attention</h3><ul>${d.attention.map(f => `<li>${badge(tones[f.kind] || 'partial',kinds[f.kind] || 'Notice')}
      <span><b>${esc(f.label)}</b> ${esc(f.text)}${many ? ` <small>${esc(f.site)}</small>` : ''}</span>${act(f)}</li>`).join('')}</ul></section>`;
  }
  function ranking(rows,{label,sub,value,pick}) {
    const most = Math.max(1,...rows.map(value));
    return rows.length ? `<ol class="top-list auth-top">${rows.map(r => `<li><span class="top-name">${pick ? pick(r,label(r)) : label(r)}</span><small>${sub(r)}</small>
      <b>${count(value(r))}</b><i style="width:${Math.max(1,Math.round(100*value(r)/most))}%"></i></li>`).join('')}</ol>` : '<p><small>Nothing in this period.</small></p>';
  }
  const reasonList = (reasons,all) => ranking(reasons,{value:r => r.hits,label:r => esc(r.title),
    pick:(r,text) => `<button type="button" class="link" data-reason="${esc(r.reason)}" title="${esc(r.text)}">${text}</button>`,
    sub:r => `${percent(r.hits,all)} of failures${r.users != null ? ` · ${plural(r.users,'user')} · ${plural(r.devices,'device')}` : ''}`});
  const failing = (d,kind) => d.clients_hidden ? '<p><small>Monitor-only access does not include client details.</small></p>'
    : ranking(kind==='users' ? d.failing_users : d.failing_devices,{value:r => r.hits,
      label:r => esc(kind==='users' ? r.name || r.user : r.client || r.mac),pick:(r,text) => lookup(kind==='users' ? r.user : r.mac,text),
      sub:r => `${esc(r.title)} · last ${esc(ago(r.last))}${r.others > 1 ? ` · ${kind==='users' ? plural(r.others,'device') : plural(r.others,'user name')}` : ''}`});

  function overview(d) {
    const all = d.signins.passed+d.signins.failed, a = d.active;
    if (!d.enabled && !all && !a.sessions) return intro(d.sites.length > 1 || !$('site').value ? 'Authentication is not turned on for any site yet.' : 'Authentication is not turned on for this site yet.');
    const points = d.timeline.map(t => ({at:t.bucket,passed:t.passed,failed:t.failed}));
    const range = {start:d.since-d.since%d.step,end:Math.max(d.until,d.since+d.step),step:d.step};
    overview.chart = {points,range};
    const facts = historyView.facts([
      ['Signed in now',count(a.sessions),`${plural(a.users,'user')} · ${plural(a.devices,'device')}`],
      ['Wired',count(a.wired)],['Wireless',count(a.wireless)],a.vpn ? ['VPN',count(a.vpn)] : null,
      ['Sign-ins passed',count(d.signins.passed)],
      ['Sign-ins failed',count(d.signins.failed),all ? percent(d.signins.failed,all)+' of all sign-ins' : ''],
      d.servers.total ? ['RADIUS servers',d.servers.down ? `${d.servers.total-d.servers.down} of ${d.servers.total}` : count(d.servers.total),d.servers.down ? 'answer' : 'none reported down'] : null
    ]);
    const chart = points.length ? historyView.chart(points,range,{title:'Sign-ins',format:n => count(Math.round(n)),
      lines:[{key:'passed',name:'Passed',tone:'in'},{key:'failed',name:'Failed',tone:'bad'}]}) : '<p class="net-quiet net-note">No sign-ins were recorded in this period.</p>';
    const counted = (rows,name) => ranking(rows,{value:r => r.sessions,label:r => esc(name(r)),sub:r => percent(r.sessions,a.sessions)+' of sessions'});
    const busiest = ranking(d.nas,{value:r => r.sessions,label:r => esc(r.name),sub:r => esc(r.nas)+(d.sites.length > 1 ? ' · '+esc(r.site) : ''),
      pick:(r,text) => r.device ? `<button type="button" class="link" data-device="${esc(r.device)}">${text}</button>` : text});
    return `${attention(d)}<section class="panel hist auth-panel"><div class="hist-head"><div class="hist-title"><h2>Sign-ins</h2></div>${spans(windows.filter(([h]) => h <= Math.max(72,24*d.days)),d.hours,'hours')}</div>
      ${facts}${chart}
      <div class="top-grid flow-top"><div><h3>Why sign-ins fail</h3>${reasonList(d.reasons,d.signins.failed)}</div>
        <div><h3>Users who fail most</h3>${failing(d,'users')}</div><div><h3>Devices that fail most</h3>${failing(d,'devices')}</div></div></section>
      <section class="panel hist auth-panel"><div class="hist-head"><div class="hist-title"><h2>Signed in now</h2></div>${d.clients_hidden ? '' : '<button type="button" data-go="sessions">Show sessions</button>'}</div>
      <div class="top-grid"><div><h3>How they signed in</h3>${counted(d.methods,r => methods[r.name] || r.name)}</div>
        <div><h3>VLANs</h3>${counted(d.vlans,r => 'VLAN '+r.name)}</div>
        ${d.ssids.length ? `<div><h3>Wireless networks</h3>${counted(d.ssids,r => r.name)}</div>` : ''}
        <div><h3>Busiest switches and controllers</h3>${busiest}</div></div></section>
      ${d.enabled ? '' : '<p class="net-note">Authentication is turned off here. What was stored before is still shown.</p>'}`;
  }
  const overviewPage = paged('overview',() => read('overview',{hours:state.overview.hours}),overview,(root,d,{on}) => {
    const box = root.querySelector('.hist-chart');
    if (box) historyView.hover(box,overview.chart.points,overview.chart.range,p => [['Passed',count(p.passed)],['Failed',count(p.failed)]]);
    on('[data-reason]','onclick',e => open('signins',{hours:state.overview.hours,outcome:'failed',reason:e.dataset.reason,q:''}));
    on('[data-failed]','onclick',() => open('signins',{hours:1,outcome:'failed',reason:'',q:''}));
  });

  // ------------------------------------------------------------ the RADIUS log
  const lineKinds = {failed:['error','Failed'],passed:['online','Passed'],started:['online','Connected'],ended:['muted','Disconnected'],server:['error','Server']};
  const dayName = at => { const d = new Date(at*1000), today = new Date(), back = new Date(today.getFullYear(),today.getMonth(),today.getDate()-1);
    const long = d.toLocaleDateString([],{weekday:'long',month:'long',day:'numeric'}); return d.toDateString()===today.toDateString() ? 'Today, '+long : d.toDateString()===back.toDateString() ? 'Yesterday, '+long : long };
  const clock = at => new Date(at*1000).toLocaleTimeString([],{hour:'2-digit',minute:'2-digit',second:'2-digit'});

  function logLine(r,many) {
    let [tone,word] = lineKinds[r.kind] || lineKinds.server;
    if (r.kind==='server') { tone = r.bad ? 'error' : 'online'; word = r.bad ? 'Server' : 'Server back' }
    const known = [r.mac ? (r.client ? `${r.client} (${r.mac})` : r.mac) : '',r.vendor,r.ip,r.vlan ? 'VLAN '+r.vlan : '',r.realm,many ? r.site : ''].filter(Boolean).map(esc).join(' · ');
    const rows = [
      ['When',r.hits > 1 ? `${esc(date(r.first))} to ${esc(date(r.at))}, ${plural(r.hits,'time')}` : esc(date(r.at))],
      r.kind==='server' ? null : ['User',userName(r)+(r.user && r.name && r.user !== r.name ? ` <small>as ${esc(r.user)}</small>` : '')],
      r.mac ? ['Device',(r.client ? esc(r.client)+' · ' : '')+lookup(r.mac,esc(r.mac),true)] : null,r.vendor ? ['Made by',esc(r.vendor)] : null,
      r.ip ? ['IP address',address(r)] : null,
      r.nas_name || r.nas ? [r.ssid ? 'Controller' : 'Switch',(r.ssid ? esc(r.nas_name || r.nas) : where(r))+(r.nas && r.nas !== r.nas_name ? ` <small class="mono">${esc(r.nas)}</small>` : '')] : null,
      r.ssid ? ['Wi-Fi',esc(r.ssid)+(r.ap ? ' · '+esc(r.ap) : '')] : null,r.vlan ? ['VLAN',esc(r.vlan)] : null,r.role ? ['Role',esc(r.role)] : null,
      r.method || r.protocol ? ['Signed in with',esc([methods[r.method] || r.method,r.protocol].filter(Boolean).join(' · '))] : null,
      r.kind==='ended' || r.kind==='started' ? ['Session',`${esc(moment(r.started))}${r.ended ? ' to '+esc(moment(r.ended)) : ', still signed in'} · ${lasted(r.seconds)}`] : null,
      r.rx || r.tx ? ['Data',`${bytes(r.tx)} down, ${bytes(r.rx)} up`] : null,
      r.policy ? ['Policy',esc(r.policy)] : null,r.server ? ['RADIUS server',esc(r.server)] : null,
      r.detail ? ['Server\'s own words',esc(r.detail)] : null,r.source ? ['Known from',esc(r.source)] : null,many ? ['Site',esc(r.site)] : null
    ].filter(Boolean);
    return `<li><details class="auth-line auth-${esc(r.kind)}" data-keep="line-${esc(r.id)}"><summary><time title="${esc(date(r.at))}">${esc(clock(r.at))}</time>${badge(tone,word)}<span><b>${esc(r.text)}</b>${known ? `<small>${known}</small>` : ''}</span>${icon('down')}</summary>
      <div>${r.about ? `<p>${esc(r.about)}</p><p><b>What to look at.</b> ${esc(r.fix)}</p>` : ''}<dl>${rows.map(([k,v]) => `<dt>${k}</dt><dd>${v}</dd>`).join('')}</dl>
      ${r.mac ? `<p class="op-row"><button type="button" data-log="${esc(r.mac)}">Only this device</button>${r.name ? `<button type="button" data-log="${esc(r.name)}">Only this user</button>` : ''}${profile(r)}</p>` : ''}</div></details></li>`;
  }
  function log(d) {
    const s = state.log, all = Object.values(d.counts).reduce((a,b) => a+b,0);
    if (!d.enabled && !all && !s.q) return intro('Authentication is not turned on here yet.');
    const many = new Set(d.lines.map(r => r.site)).size > 1;
    const kinds = [['','All',all],['failed','Failed',d.counts.failed],['passed','Passed',d.counts.passed],['session','Connected and disconnected',d.counts.session],['server','RADIUS servers',d.counts.server]];
    const days = [];
    for (const r of d.lines) { const name = dayName(r.at); if (days.at(-1)?.name !== name) days.push({name,lines:[]}); days.at(-1).lines.push(r) }
    return `<section class="panel hist auth-panel"><div class="hist-head"><div class="hist-title"><h2>RADIUS log</h2><span>${plural(d.total,'line')}</span></div>${spans(windows,d.hours,'hours')}</div>
      <div class="hist-tools">${seek(s.q,'User, device, MAC or IP address, switch, port or reason')}<button type="button" data-csv ${d.total ? '' : 'disabled'}>${icon('download')}Download CSV</button></div>
      <div class="auth-kinds" role="group" aria-label="What to show">${kinds.map(([k,t,n]) => `<button type="button" data-kind="${k}" aria-pressed="${k===s.kind}">${t} <small>${count(n)}</small></button>`).join('')}</div>
      <p class="auth-problem" role="alert"></p>
      ${s.q ? `<div class="op-row flow-filters"><span>Showing only</span><button type="button" data-clear="q">${esc(s.q)} ${icon('close')}</button></div>` : ''}
      ${days.map(g => `<h3 class="auth-day">${esc(g.name)}</h3><ol class="auth-log-list">${g.lines.map(r => logLine(r,many)).join('')}</ol>`).join('') || '<p class="net-quiet net-note">Nothing in this period fits.</p>'}
      ${more(d.lines.length,d.total,s.limit)}
      <p class="net-note">Newest first. Open a line for everything known about it. The same sign-in repeated within ten minutes is one line with a count. An IP address comes from RADIUS or, when RADIUS did not send one, from what Stratum saw on the network at that time.</p></section>`;
  }
  async function download(button,problem) {
    button.disabled = true; problem.textContent = '';
    try {
      const {hours,kind,q} = state.log, headers = {'X-Stratum':'1'};
      if (tenant) headers['X-Stratum-Organization'] = tenant;
      if (siteChoice) headers['X-Stratum-Site'] = encodeURIComponent(siteChoice);
      const r = await fetch('./authentication/log/export?'+new URLSearchParams({site:$('site').value,hours,kind,q}),{method:'POST',headers,signal:AbortSignal.timeout(120000)});
      if (!r.ok) throw Error((await r.json().catch(() => null))?.detail || 'The download failed. Try again.');
      const link = document.createElement('a');
      link.href = URL.createObjectURL(await r.blob());
      link.download = `radius-log-${new Date().toISOString().slice(0,10)}.csv`;
      link.click();
      setTimeout(() => URL.revokeObjectURL(link.href),1000);
    } catch (error) { problem.textContent = error.message }
    finally { button.disabled = false }
  }
  const logPage = paged('log',() => read('log',state.log),log,(root,d,{on,show}) => {
    on('[data-kind]','onclick',e => show({kind:e.dataset.kind,limit:200}));
    on('[data-clear]','onclick',e => show({[e.dataset.clear]:''}));
    on('[data-csv]','onclick',e => download(e,root.querySelector('.auth-problem')));
  });

  // ------------------------------------------------------------ sessions
  function sessions(d) {
    const s = state.sessions, live = s.state==='active';
    if (!d.enabled && !d.total && !s.q && live) return intro('Authentication is not turned on here yet.');
    const rows = d.sessions.map(r => [
      userCell(r)+(r.role ? `<small>${esc(r.role)}</small>` : ''),deviceCell(r),address(r),
      where(r)+(r.medium ? `<small>${esc(media[r.medium] || r.medium)}</small>` : ''),r.vlan ? esc(r.vlan) : '—',esc(methods[r.method] || r.method || '—'),
      `${esc(moment(r.started))}<small>${r.ended ? 'ended '+esc(moment(r.ended)) : 'still signed in'}</small>`,
      lasted(r.seconds)+(r.ended && r.cause ? `<small>${esc(r.cause)}</small>` : ''),
      r.rx || r.tx ? `${bytes(r.rx+r.tx)}<small title="As the switch or access point counts it">${bytes(r.tx)} down, ${bytes(r.rx)} up</small>` : '—'
    ]);
    return `<section class="panel hist auth-panel"><div class="hist-head"><div class="hist-title"><h2>${live ? 'Signed in now' : s.state==='ended' ? 'Ended sessions' : 'All sessions'}</h2><span>${count(d.total)}</span></div>
      ${spans([['active','Signed in now'],['ended','Ended'],['all','All']],s.state,'state')}</div>
      <div class="hist-tools">${seek(s.q,'User, MAC or IP address, switch, port, VLAN or wireless network')}</div>
      ${table(['User','Device','IP address','Where','VLAN','Signed in with','Started','Duration','Data'],rows,
        `<p class="net-quiet net-note">${s.q ? 'No session fits this search.' : live ? 'Nobody is signed in right now, as far as RADIUS accounting says.' : 'No sessions are stored.'}</p>`)}
      ${more(d.sessions.length,d.total,s.limit)}
      <p class="net-note">Sessions come from RADIUS accounting. Data is what the switch or access point last reported, usually every few minutes.</p></section>`;
  }
  const sessionsPage = paged('sessions',() => read('sessions',state.sessions),sessions,
    (root,d,{on,show}) => on('[data-state]','onclick',e => show({state:e.dataset.state,limit:100})));

  // ------------------------------------------------------------ sign-ins and failures
  const origins = {ise:'Cisco ISE',clearpass:'ClearPass',nps:'NPS',freeradius:'FreeRADIUS',packetfence:'PacketFence',switch:'Switch log',accounting:'Accounting',other:'RADIUS server'};
  function signins(d) {
    const s = state.signins, all = d.passed+d.failed;
    if (!d.enabled && !all && !s.q && !s.outcome && !s.reason) return intro('Authentication is not turned on here yet.');
    const why = d.reasons.map(r => `<details class="auth-reason" data-keep="why-${esc(r.reason)}"><summary><b>${esc(r.title)}</b><span>${count(r.hits)} · ${percent(r.hits,d.failed)}</span></summary>
      <p>${esc(r.text)}</p><p><b>What to look at.</b> ${esc(r.fix)}</p><button type="button" class="link" data-reason="${esc(r.reason)}">Show these sign-ins</button></details>`).join('');
    const rows = d.signins.map(r => [
      `${esc(moment(r.at))}${r.hits > 1 ? `<small>${count(r.hits)} times since ${esc(moment(r.first))}</small>` : ''}`,
      r.outcome==='failed' ? badge('error','Failed') : badge('online','Passed'),userCell(r),deviceCell(r),address(r),where(r),method(r),
      r.outcome==='failed' ? `<b>${esc(r.title)}</b>${r.detail ? `<small>${esc(r.detail)}</small>` : ''}` : r.policy ? `<small>${esc(r.policy)}</small>` : '—',
      `${esc(r.server || '—')}<small>${esc(origins[r.origin] || r.origin || '')}</small>`
    ]);
    const filters = [s.outcome && ['outcome',s.outcome==='failed' ? 'Failed only' : 'Passed only'],s.reason && ['reason',d.reasons.find(r => r.reason===s.reason)?.title || s.reason],s.q && ['q',s.q]].filter(Boolean);
    return `<section class="panel hist auth-panel"><div class="hist-head"><div class="hist-title"><h2>Sign-ins and failures</h2></div>${spans(windows,d.hours,'hours')}</div>
      ${historyView.facts([['Passed',count(d.passed)],['Failed',count(d.failed),all ? percent(d.failed,all)+' of all sign-ins' : ''],['Reasons',count(d.reasons.length),'different causes of failure']])}
      <div class="top-grid flow-top"><div><h3>Why sign-ins fail</h3>${why || '<p><small>No failed sign-ins in this period.</small></p>'}</div>
        <div><h3>Users who fail most</h3>${failing(d,'users')}</div><div><h3>Devices that fail most</h3>${failing(d,'devices')}</div></div></section>
      <section class="panel hist auth-panel"><div class="hist-head"><div class="hist-title"><h2>Every sign-in</h2></div>${spans([['','All'],['failed','Failed'],['passed','Passed']],s.outcome,'outcome')}</div>
      <div class="hist-tools">${seek(s.q,'User, MAC address, switch, port or policy')}</div>
      ${filters.length ? `<div class="op-row flow-filters"><span>Showing only</span>${filters.map(([k,t]) => `<button type="button" data-clear="${k}">${esc(t)} ${icon('close')}</button>`).join('')}</div>` : ''}
      ${table(['When','Result','User','Device','IP address','Where','Signed in with','Reason or policy','Answered by'],rows,'<p class="net-quiet net-note">No sign-in fits.</p>')}
      ${more(d.signins.length,d.signins.length===s.limit ? s.limit+1 : d.signins.length,s.limit)}
      <p class="net-note">The same sign-in repeated within ten minutes is one line with a count. The reason is Stratum's reading of what the RADIUS server or switch wrote, shown under it.</p></section>`;
  }
  const signinsPage = paged('signins',() => read('signins',state.signins),signins,(root,d,{on,show}) => {
    on('[data-outcome]','onclick',e => show({outcome:e.dataset.outcome,reason:e.dataset.outcome==='passed' ? '' : state.signins.reason}));
    on('[data-reason]','onclick',e => show({reason:e.dataset.reason,outcome:'failed'}));
    on('[data-clear]','onclick',e => show({[e.dataset.clear]:''}));
  });

  // ------------------------------------------------------------ users and devices
  const certificates = (list,owner=true) => table(['Certificate',...(owner ? ['Used by'] : []),'Issued by','Expires','Last used'],list.map(c => [
    `<b>${esc(c.subject)}</b>`,...(owner ? [(c.name ? lookup(c.user,esc(c.name)) : '')+(c.mac ? `<small>${lookup(c.mac,esc(c.mac),true)}</small>` : '') || '—'] : []),esc(c.issuer || '—'),
    `${esc(day(c.expires))} ${c.state==='expired' ? badge('error','Expired') : c.state==='soon' ? badge('partial',c.days < 1 ? 'Today' : `${c.days} days left`) : `<small>in ${count(c.days)} days</small>`}`,when(c.seen)]));

  // kind: whose timeline it is, so that each line leaves that name out.
  function timeline(items,kind) {
    return `<ol class="ns-stays auth-timeline">${items.map(e => {
      if (e.type==='session') return `<li class="${e.ended ? '' : 'now'}"><div class="ns-when"><b>${esc(moment(e.started))}</b><small>${e.ended ? 'until '+esc(moment(e.ended))+' · '+lasted(e.seconds) : 'still signed in · '+lasted(e.seconds)+' so far'}</small></div>
        <div class="ns-where"><b>Signed in</b> ${where(e)}<small>${[kind !== 'user' && e.name ? esc(e.name) : '',kind !== 'device' && e.mac ? esc(e.client ? `${e.client} (${e.mac})` : e.mac) : '',e.ip ? esc(e.ip) : '',e.vlan ? 'VLAN '+esc(e.vlan) : '',esc(methods[e.method] || e.method || ''),
          e.rx || e.tx ? bytes(e.rx+e.tx) : '',e.ended && e.cause ? esc(e.cause) : ''].filter(Boolean).join(' · ')}</small></div></li>`;
      const failed = e.outcome==='failed';
      return `<li class="${failed ? 'auth-bad' : ''}"><div class="ns-when"><b>${esc(moment(e.at))}</b>${e.hits > 1 ? `<small>${count(e.hits)} times since ${esc(moment(e.first))}</small>` : ''}</div>
        <div class="ns-where"><b>${failed ? 'Sign-in failed: '+esc(e.title) : 'Sign-in passed'}</b> ${where(e)}<small>${[kind !== 'user' && e.name ? esc(e.name) : '',kind !== 'device' && e.mac ? esc(e.client ? `${e.client} (${e.mac})` : e.mac) : '',
          e.ip ? esc(e.ip) : '',esc(e.detail || ''),esc(e.policy || ''),e.server ? 'answered by '+esc(e.server) : ''].filter(Boolean).join(' · ')}</small></div></li>`;
    }).join('')}</ol>`;
  }
  const back = '<button type="button" data-all>'+icon('left')+'All users and devices</button>';
  const finder = (extra='') => `<div class="hist-tools">${seek(state.identities.q,'User name, MAC address or IP address',extra)}</div>`;

  function directory(d) {
    if (!d.enabled && !d.users.length && !d.devices.length) return intro('Authentication is not turned on here yet.');
    const users = d.users.map(u => [userCell(u),u.active ? badge('online','Signed in') : '<small>Not signed in</small>',count(u.devices),count(u.sessions),
      u.failed ? `<b class="auth-warn">${count(u.failed)}</b>` : '0',u.last ? when(u.last) : '<small>never signed in</small>']);
    const clients = d.devices.map(r => [deviceCell(r),userCell(r)+(r.users > 1 ? `<small>${count(r.users)} users have used it</small>` : ''),address(r),
      where(r),r.ended ? when(r.ended || r.updated) : badge('online','Signed in')]);
    return `<section class="panel hist auth-panel"><div class="hist-head"><div class="hist-title"><h2>Look up a user, a device or an address</h2></div></div>${finder()}
      <p class="net-note">A user name shows every device that person signed in from, where and when. A MAC address shows who used the device. An IP address shows who has it, and who had it at a time you choose.</p></section>
      <section class="panel hist auth-panel"><div class="hist-head"><div class="hist-title"><h2>Users</h2><span>${count(d.users.length)}</span></div></div>
      ${table(['User','Now','Devices','Sessions','Failed in 7 days','Last seen'],users,'<p class="net-quiet net-note">No user has signed in yet.</p>')}</section>
      <section class="panel hist auth-panel"><div class="hist-head"><div class="hist-title"><h2>Devices</h2><span>${count(d.devices.length)}</span></div></div>
      ${table(['Device','Last user','IP address','Last seen at','Last seen'],clients,'<p class="net-quiet net-note">No device has signed in yet.</p>')}
      <p class="net-note">Sessions and sign-ins are kept for ${count(d.days)} days.</p></section>`;
  }
  function identity(d) {
    if (d.kind==='directory') return directory(d);
    if (d.kind==='matches') return `<section class="panel hist auth-panel"><div class="hist-head"><div class="hist-title">${back}<h2>Names like “${esc(d.query)}”</h2></div></div>${finder()}
      ${table(['User','Devices','Last seen'],d.matches.map(m => [userCell(m),count(m.devices),when(m.last)]),
        '<p class="net-quiet net-note">Nobody by that name has signed in. Search for a full user name, a MAC address or an IP address.</p>')}</section>`;
    const s = d.summary, live = s.active > 0;
    const title = d.kind==='user' ? d.subject.name : d.kind==='device' ? d.subject.name : d.subject.ip;
    const sub = d.kind==='device' && d.subject.name !== d.subject.mac ? `<span class="mono">${esc(d.subject.mac)}</span>` : '';
    const address = d.kind==='address';
    const facts = historyView.facts([
      address ? null : [d.kind==='user' ? 'Devices' : 'Users',count(s.items.length)],['Sessions',count(s.sessions),live ? `${count(s.active)} now` : 'none now'],
      address ? null : ['Failed sign-ins',count(s.failed),'in 7 days'],address ? null : ['Passed sign-ins',count(s.passed),'in 7 days'],
      ['First seen',esc(day(s.first))],['Last seen',live ? 'Now' : esc(ago(s.last))],s.data ? ['Data',bytes(s.data)] : null,
      s.sites.length > 1 ? ['Sites',count(s.sites.length),esc(s.sites.join(', '))] : null
    ]);
    const heads = {user:'Devices this user signed in from',device:'Users of this device',address:state.identities.at ? 'Who had this address then' : 'Who has had this address'};
    const items = s.items.map(i => [d.kind==='user' ? deviceCell(i) : userCell(i),...(address ? [deviceCell(i)] : []),i.active ? badge('online','Signed in') : '<small>Not signed in</small>',
      esc(i.where || '—')+(s.sites.length > 1 ? `<small>${esc(i.site)}</small>` : ''),...(address ? [] : [i.ip ? lookup(i.ip,esc(i.ip),true) : '—']),count(i.sessions),esc(moment(i.first)),i.active ? 'Now' : esc(moment(i.last))]);
    const at = address ? `<label class="auth-at">At <input type="datetime-local" name="at" value="${esc(state.identities.at)}" aria-label="At this time"></label>` : '';
    return `<section class="panel hist auth-panel"><div class="hist-head"><div class="hist-title">${back}<h2>${esc(title)}</h2>${sub}${live ? badge('online','Signed in now') : ''}</div>${d.kind==='device' && s.items.length ? profile({...s.items[0],mac:d.subject.mac}) : ''}</div>${finder(at)}
      ${facts}<div class="flow-tables"><h3>${heads[d.kind]}</h3>
      ${table([d.kind==='user' ? 'Device' : 'User',...(address ? ['Device'] : []),'Now','Last seen at',...(address ? [] : ['IP address']),'Sessions','First seen','Last seen'],items,
        `<p class="net-quiet net-note">${address && state.identities.at ? 'No session had this address at that time.' : 'No session is stored. Only failed sign-ins are known.'}</p>`)}
      ${d.certificates.length ? `<h3>Certificates</h3>${certificates(d.certificates,false)}` : ''}
      <div class="auth-line-head"><h3>Timeline</h3><button type="button" class="link" data-log="${esc(d.kind==='user' ? d.subject.name : d.subject.mac || d.subject.ip)}">Show in the RADIUS log</button></div>${d.timeline.length ? timeline(d.timeline,d.kind) : '<p class="net-quiet net-note">Nothing in this period.</p>'}</div></section>`;
  }
  const stamp = text => { const t = text ? Math.round(new Date(text).getTime()/1000) : 0; return Number.isFinite(t) && t > 0 ? t : '' };
  const identitiesPage = paged('identities',() => read('identities',{site:state.identities.q ? '' : $('site').value,q:state.identities.q,at:stamp(state.identities.at)}),identity,
    (root,d,{on,show}) => {
      on('[data-all]','onclick',() => show({q:'',at:''}));
      on('[name=at]','onchange',e => show({at:e.value}));
    });

  // ------------------------------------------------------------ RADIUS servers and certificates
  // to: the connector's address and accounting port. Menu names follow each product's
  // own documentation; docs/authentication.md lists the sources.
  const syslogAt = 'its syslog port (UDP 514 unless you changed it in Syslog, under Receivers)';
  const guides = {
    ise:['Cisco ISE',to => ({steps:[
      `Administration > System > Logging > Remote Logging Targets: add a target of type UDP SysLog for ${to.address} and ${syslogAt}. Set its maximum length to 8192 so that long messages are not cut into parts.`,
      'Administration > System > Logging > Logging Categories: add that target to Passed Authentications, Failed Attempts and RADIUS Accounting.',
      `For the health check and the certificate check: Administration > Network Resources > Network Devices, add ${to.address} with RADIUS and this site's shared secret.`],
      note:'ISE writes sign-ins and accounting to its log, so nothing has to send to the accounting port. Use the check “Test sign-in” for ISE.'})],
    clearpass:['Aruba ClearPass',to => ({steps:[
      `Administration > External Servers > Syslog Targets: add ${to.address} with ${syslogAt} over UDP.`,
      'Administration > External Servers > Syslog Export Filters: add a filter with the export template Session Logs for that target. Under Filter and Columns choose the field groups Logged in users, Failed authentications and RADIUS accounting, and keep the event format Standard.',
      `For the health check and the certificate check: Configuration > Network > Devices, add ${to.address} with this site's shared secret.`],
      note:'ClearPass writes sign-ins and accounting to its log, so nothing has to send to the accounting port.'})],
    nps:['Microsoft NPS',to => ({steps:[
      `NPS writes sign-ins to the Windows Security log (events 6272, 6273, 6274 and 6278) and has no syslog of its own. Forward those events as syslog to ${to.address} on ${syslogAt} with an event forwarder such as NXLog. Stratum reads them as text and as JSON.`,
      `For sessions: in the NPS console, under RADIUS Clients and Servers > Remote RADIUS Server Groups, add a group with ${to.address}, accounting port ${to.port} and this site's shared secret. Then under Policies > Connection Request Policies, open the policy in use and on Settings > Accounting forward accounting requests to that group.`,
      `For the health check and the certificate check: under RADIUS Clients and Servers > RADIUS Clients, add ${to.address} with the shared secret.`],
      note:'Use the check “Test sign-in” for NPS.'})],
    freeradius:['FreeRADIUS',to => ({code:`# radiusd.conf\nlog {\n    destination = syslog\n    syslog_facility = local1\n    auth = yes\n    auth_badpass = no\n    auth_goodpass = no\n}\n\n# /etc/rsyslog.d/stratum.conf\nlocal1.*  @${to.address}:<syslog-port>\n\n# clients.conf, for the health check and the certificate check\nclient stratum-connector {\n    ipaddr = ${to.address}\n    secret = <this site's shared secret>\n}`,
      note:`Restart FreeRADIUS and rsyslog afterwards. Passwords stay out of the log with auth_badpass and auth_goodpass set to no, and Stratum cuts them if they are logged anyway. For sessions, add the connector as a second accounting server on switches and controllers (see “Cisco switch”), or copy accounting from FreeRADIUS to ${to.address} UDP ${to.port}. FreeRADIUS answers the check “Status request”.`})],
    cisco:['Cisco switch (IOS XE)',to => ({code:`radius server STRATUM\n address ipv4 ${to.address} auth-port 1812 acct-port ${to.port}\n key <this site's shared secret>\n!\naaa group server radius STRATUM\n server name STRATUM\n!\naaa accounting dot1x default start-stop broadcast group <your-radius-group> group STRATUM\naaa accounting update newinfo periodic 60`,
      note:'With broadcast the switch sends every accounting record to both groups, so your RADIUS server keeps getting its own. Sign-ins still go to your servers only. This replaces an existing “aaa accounting dot1x default” line. The last line sends the IP address once the switch has learned it. What the switch logs about 802.1X and MAC sign-ins is read from its normal syslog with nothing more to set up.'})],
    other:['Another server or controller',to => ({steps:[
      `Sessions: send RADIUS accounting (start, interim update and stop) to ${to.address}, UDP ${to.port}, with this site's shared secret. Interim updates every 5 to 15 minutes keep data and addresses current.`,
      `Sign-ins and failures: send the server's sign-in log as syslog to ${to.address} on ${syslogAt}, and add the server below so that Stratum reads its lines.`,
      `Health: let the server accept RADIUS requests from ${to.address} with the shared secret.`],note:''})]
  };
  function guide(site) {
    const k = site.connectors.find(c => c.online && c.address) || site.connectors.find(c => c.address) || site.connectors[0];
    const to = {address:k?.address || '<connector-address>',port:k?.port || site.port};
    const kind = guides[state.servers.guide] ? state.servers.guide : site.servers.find(s => guides[s.kind])?.kind || 'ise';
    const {steps,code,note} = guides[kind][1](to);
    return `<div class="op-row flow-guide"><label>Send from <select data-guide>${opUI.options(Object.entries(guides).map(([key,v]) => [key,v[0]]),kind)}</select></label></div>
      ${steps ? `<ol class="auth-steps">${steps.map(s => `<li>${esc(s)}</li>`).join('')}</ol>` : `<pre><code>${esc(code)}</code></pre>`}${note ? `<p>${esc(note)}</p>` : ''}
      <p><small>Stratum does not change your RADIUS servers or switches: review these steps and carry them out yourself. Menu names differ a little between versions.${admin ? ' The shared secret is behind “Show shared secret” above.' : ''}</small></p>`;
  }

  const listening = {ready:['online','Listening'],pending:['stale','Starting'],offline:['error','Offline'],failed:['error','Port not open'],
    host:['partial','Port not published'],blocked:['partial','Firewall'],unsupported:['partial','Update needed'],off:['stale','Off']};
  const health = {up:['online','Answers'],down:['error','No answer'],secret:['error','Wrong shared secret'],silent:['stale','Not checked lately'],unchecked:['stale','Not checked'],'':['stale','Waiting']};
  const certs = {ok:['online','Valid'],soon:['partial','Expires soon'],expired:['error','Expired'],problem:['partial','Could not be read'],pending:['stale','Waiting'],off:['stale','Not looked at']};
  const logs = {ready:['online','Arriving'],unread:['partial','Arrives, not understood'],none:['stale','None']};
  const ms = n => n==null ? '—' : count(Math.round(n))+' ms';

  function serverBlock(s,site,data,charts) {
    const [tone,word] = health[s.state] || health[''], cert = s.cert, [ctone,cword] = certs[cert.state] || certs.off, [ltone,lword] = logs[s.log.state];
    const all = site.servers.reduce((n,x) => n+x.hour,0);
    const points = s.series.filter(b => b.ms != null).map(b => ({at:b.bucket,ms:b.ms,max:b.max}));
    let chart = '';
    if (points.length > 1) {
      const range = {start:data.generated-86400,end:data.generated,step:300};
      charts.push({id:s.id,points,range});
      chart = `<details data-keep="chart-${esc(s.id)}" open><summary>Answer time, last 24 hours</summary><div data-chart="${esc(s.id)}">${historyView.chart(points,range,{title:'Answer time of '+s.name,format:ms,lines:[{key:'ms',name:'Answer time',tone:'out'}],height:110})}</div>
        <p><small>A gap in the line is a check without an answer.</small></p></details>`;
    }
    const facts = [
      ['Health',s.probe==='off' ? 'Not checked' : s.state==='up' ? ms(s.ms) : word,s.probe==='off' ? '' : esc(s.text)],
      s.answered==null ? null : ['Checks answered',s.answered+'%',`in 24 hours · ${plural(s.timeouts,'timeout')}${s.average ? ` · ${ms(s.average)} on average, ${ms(s.slowest)} at most` : ''}`],
      data.clients_hidden ? null : ['Sign-ins, 24 hours',count(s.passed+s.failed),`${count(s.failed)} failed${all ? ` · ${percent(s.hour,all)} of the last hour's sign-ins` : ''}`],
      ['Sign-in log',badge(ltone,lword),s.log.state==='none' ? 'No syslog line from this address yet' : s.log.state==='unread' ? `Lines arrive (${esc(ago(s.log.line))}) but none was a sign-in Stratum can read` : `last sign-in read ${esc(ago(s.log.read))}`],
      s.log.accounting ? ['Accounting','Arriving',`last record ${esc(ago(s.log.accounting))}`] : null,
      ['Certificate',badge(ctone,cword),esc(cert.text)+(cert.subject ? ` ${esc(cert.subject)}, issued by ${esc(cert.issuer || 'an unnamed authority')}.` : '')],
      s.outages ? ['Switches',`<b class="auth-warn">${plural(s.outages,'switch','switches')}</b>`,s.outages===1 ? 'gets no answer from it right now' : 'get no answer from it right now'] : null
    ].filter(Boolean);
    return `<div class="auth-server"><div class="op-row"><b>${esc(s.name)}</b><small>${esc(s.address)} · ${esc(s.kind_name)}</small>${s.probe==='off' ? '' : badge(tone,word)}
      ${admin ? `<span class="auth-actions"><button type="button" data-edit="${esc(s.id)}">Change</button><button type="button" data-remove="${esc(s.id)}">Remove</button></span>` : ''}</div>
      <dl class="net-facts slim">${facts.map(([k,v,more]) => `<div><dt>${k}</dt><dd>${v}${more ? `<small>${more}</small>` : ''}</dd></div>`).join('')}</dl>${chart}</div>`;
  }
  function siteBlock(site,data,charts) {
    const name = esc(site.site);
    const buttons = admin ? `<span class="auth-actions"><button type="button" data-settings="${name}">${site.enabled ? 'Settings' : 'Turn on authentication'}</button>
      ${site.configured ? `<button type="button" data-secret="${name}">Show shared secret</button>` : ''}${site.enabled ? `<button type="button" class="primary" data-add="${name}">Add RADIUS server</button>` : ''}</span>` : '';
    if (!site.enabled) return `<article class="auth-site"><div class="op-row"><b>${name}</b>${badge('stale','Off')}${buttons}</div>
      <p>${site.connectors.length ? `See who is signed in and why sign-ins fail. The site's connector then listens for RADIUS accounting on UDP ${site.port}, and Stratum reads the sign-in log of the RADIUS servers you add.`
        : 'Authentication needs a site connector, and this site has none yet.'}${admin ? '' : ' An administrator can turn it on.'}</p></article>`;
    const lines = site.connectors.map(k => {
      const [tone,word] = listening[k.state] || listening.pending;
      const dropped = Object.entries(k.refused).filter(([,n]) => n).map(([why,n]) => `${count(n)} ${esc(why)}`).join(', ');
      const senders = k.senders.map(s => `${esc(s.address)} (${plural(s.packets,'record')}${s.bad ? `, ${count(s.bad)} refused` : ''})`).join(', ');
      return `<p>${badge(tone,word)} <b>${esc(k.name)}</b>${k.address ? ` <small>${esc(k.address)}</small>` : ''} ${esc(k.text)}
        ${senders ? `<br><small>Accounting from ${senders}.</small>` : k.state==='ready' ? '<br><small>No accounting has arrived yet.</small>' : ''}${dropped ? `<br><small>Packets not used: ${dropped}.</small>` : ''}</p>`;
    }).join('') || '<p>This site has no connector to receive RADIUS accounting.</p>';
    return `<article class="auth-site"><div class="op-row"><b>${name}</b>${badge('online','On')}${buttons}</div>${lines}
      ${site.servers.map(s => serverBlock(s,site,data,charts)).join('') || `<p>No RADIUS server is listed for this site yet.${admin ? ' Add each one so that Stratum reads its sign-in log, checks that it answers and watches its certificate.' : ''}</p>`}
      <details data-keep="guide-${name}" ${site.servers.length ? '' : 'open'}><summary>Send sign-ins and accounting here</summary>${guide(site)}</details></article>`;
  }
  function servers(d) {
    const charts = servers.charts = [], many = d.sites.length > 1;
    const sites = d.sites.filter(s => s.enabled || s.connectors.length || d.sites.length===1);
    const outages = table(['RADIUS server','Switch',...(many ? ['Site'] : []),'No answer since','Until','Lasted'],d.outages.map(o => [`<b>${esc(o.server_name)}</b>${o.server && o.server_name !== o.server ? `<small>${esc(o.server)}</small>` : ''}`,
      esc(o.device_name || '—'),...(many ? [esc(o.site)] : []),esc(moment(o.started)),o.ended ? esc(moment(o.ended)) : badge('error','Still no answer'),lasted((o.ended || d.generated)-o.started)]),
      '<p class="net-quiet net-note">No switch has reported a RADIUS server that stopped answering in the last 7 days.</p>');
    const own = d.sites.flatMap(s => s.servers.filter(x => x.cert.expires).map(x => [`<b>${esc(x.name)}</b><small>${esc(x.address)}${many ? ' · '+esc(s.site) : ''}</small>`,esc(x.cert.subject || '—'),esc(x.cert.issuer || '—'),
      `${esc(day(x.cert.expires))} ${badge(...(certs[x.cert.state] || certs.off))}`,when(x.cert.checked)]));
    return `<p class="auth-lead">Where sign-ins are decided: whether each RADIUS server answers and how fast, when switches had to move to another server, and which certificates are about to expire.</p>
      ${sites.map(s => siteBlock(s,d,charts)).join('') || '<p>Add a site with a connector first.</p>'}
      <h2>Failover and outages</h2><p>When a RADIUS server stops answering, a switch marks it dead and moves to the next one in its list. Each time a switch reported that is listed here, with how long it lasted.</p>
      <section class="panel hist auth-panel">${outages}</section>
      <h2>Certificates</h2><p>A sign-in with a certificate fails the day the certificate expires. Stratum warns ${count(30)} days before a RADIUS server's certificate ends and 14 days before those of devices.</p>
      <section class="panel hist auth-panel"><div class="flow-tables"><h3>RADIUS servers</h3>
      ${table(['Server','Certificate','Issued by','Expires','Last looked at'],own,'<p class="net-quiet net-note">No server certificate has been read. Turn on “Watch its certificate” for a server with a health check.</p>')}
      <h3>Devices and users</h3>${d.clients_hidden ? '<p class="net-note">Monitor-only access does not include client details.</p>'
        : certificates(d.certificates) || '<p class="net-quiet net-note">No certificate has been seen yet. They appear when a RADIUS server names the certificate in its sign-in log, as Cisco ISE and ClearPass do for EAP-TLS.</p>'}</div></section>`;
  }

  function settings(site) {
    const {panel,action} = opUI;
    panel('Authentication · '+site.site,
      `<label class="inline"><input type="checkbox" name="enabled" checked> Receive RADIUS accounting and read sign-in logs at this site</label>
       <label>RADIUS accounting port (UDP)<input name="port" type="number" min="1" max="65535" required value="${site.port}"></label>
       <label>New shared secret<input name="secret" type="password" autocomplete="new-password" minlength="16" maxlength="128" placeholder="${site.configured ? 'Leave empty to keep the current one' : 'Leave empty and Stratum makes one'}"></label>
       <p>A secret you type needs at least 16 characters. The one Stratum makes is long and random, which is the safest choice: a short secret can be guessed by someone who captures a single sign-in.</p>
       <p>The connector takes accounting only from addresses inside the site's management networks, and only when it is signed with the shared secret. A connector in Docker always uses the port its host publishes. Turning this off keeps what was stored.</p>
       <footer>${action('Save',true)}</footer>`,
      async values => {
        await api('authentication/settings',{site:site.site,enabled:values.enabled==='on',port:Number(values.port),...(values.secret ? {secret:values.secret} : {})});
        $('guide').close();
        again(true);
      });
  }
  function reveal(site) {
    const {panel,action} = opUI;
    const form = panel('Shared secret · '+site.site,
      `<p>Enter this secret on each RADIUS server and switch that sends accounting to the connector or answers its checks. Showing it is written to the audit log.</p>
       <div data-shown></div><footer>${action('Show the secret',true)}</footer>`,
      async () => {
        const {secret} = await api('authentication/secret',{site:site.site});
        form.querySelector('[data-shown]').innerHTML = `<pre><code>${esc(secret)}</code></pre>`;
        form.querySelector('footer').hidden = true;
      });
  }
  function edit(site,data,server) {
    const {panel,action,options} = opUI;
    const s = server || {name:'',address:'',kind:'ise',port:1812,probe:'login',certificate:true};
    panel(server ? 'Change '+server.name : 'Add RADIUS server · '+site.site,
      `<label>Name<input name="name" maxlength="80" required value="${esc(s.name)}"></label>
       <label>IP address<input name="address" maxlength="15" required placeholder="10.0.0.10" value="${esc(s.address)}"></label>
       <label>Product<select name="kind">${options(Object.entries(data.kinds),s.kind)}</select></label>
       <label>Health check<select name="probe">${options([['off','Off'],['login','Test sign-in, once a minute'],['status','Status request, once a minute']],s.probe)}</select></label>
       <label>Sign-in port (UDP)<input name="port" type="number" min="1" max="65535" required value="${s.port}"></label>
       <label class="inline"><input type="checkbox" name="certificate" ${s.certificate ? 'checked' : ''}> Watch its certificate and warn before it expires</label>
       <p>The address is the one the server sends syslog from. Its sign-in log is then read here instead of being shown as switch syslog.</p>
       <p>The connector asks the server once a minute. A test sign-in works with every server: it uses a made-up user that the server rejects, which Stratum leaves out of its own lists. A status request leaves no trace, but only some servers answer it, such as FreeRADIUS. Both need the connector as a RADIUS client on the server, with this site's shared secret.</p>
       <footer>${action(server ? 'Save' : 'Add',true)}</footer>`,
      async values => {
        await api('authentication/servers',{...(server ? {id:server.id} : {}),site:site.site,name:values.name,address:values.address.trim(),kind:values.kind,port:Number(values.port),probe:values.probe,certificate:values.certificate==='on'});
        $('guide').close();
        again(true);
      });
  }
  const serversPage = paged('servers',() => read('servers'),servers,(root,d,{on,show}) => {
    for (const c of servers.charts) historyView.hover(root.querySelector(`[data-chart="${CSS.escape(c.id)}"] .hist-chart`),c.points,c.range,p => [['Answer time',ms(p.ms)],['Slowest',ms(p.max)]]);
    const site = name => d.sites.find(s => s.site===name), server = id => d.sites.flatMap(s => s.servers.map(x => [s,x])).find(([,x]) => x.id===id);
    on('[data-guide]','onchange',e => show({guide:e.value}));
    on('[data-settings]','onclick',e => settings(site(e.dataset.settings)));
    on('[data-secret]','onclick',e => reveal(site(e.dataset.secret)));
    on('[data-add]','onclick',e => edit(site(e.dataset.add),d));
    on('[data-edit]','onclick',e => { const [s,x] = server(e.dataset.edit); edit(s,d,x) });
    on('[data-remove]','onclick',e => {
      const [,x] = server(e.dataset.remove);
      opUI.panel('Remove '+x.name,`<p>Stratum stops reading the sign-in log of ${esc(x.name)} (${esc(x.address)}) and stops checking it. Sign-ins already stored stay until they age out.</p><footer>${opUI.action('Remove',true)}</footer>`,
        async () => { await api(`authentication/servers/${encodeURIComponent(x.id)}/remove`,{}); $('guide').close(); again(true) });
    });
  });

  // For other pages: everything known about a user, a MAC address or an IP address.
  const lookUp = q => open('identities',{q:String(q || ''),at:''});
  return {lookup:lookUp,overview:overviewPage,log:logPage,sessions:sessionsPage,signins:signinsPage,identities:identitiesPage,servers:serversPage};
})();
operationsPages['auth-overview'] = radiusView.overview;
operationsPages['auth-log'] = radiusView.log;
operationsPages['auth-sessions'] = radiusView.sessions;
operationsPages['auth-signins'] = radiusView.signins;
operationsPages['auth-identities'] = radiusView.identities;
operationsPages['auth-servers'] = radiusView.servers;
