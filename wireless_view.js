'use strict';
// Wireless › Overview, RF and channels, Nearby networks, Events and sign-ins.
// Everything here is read from GET /wireless/insight: what each controller last
// reported about its access points, radios, channel scans, nearby networks and
// sign-in counters, with a day of trend points and a week of events that Stratum
// derived from the difference between polls (wireless.py). Nothing here changes
// a controller.
const wirelessInsight = (() => {
  const esc = escapeText;
  const state = {band:'', airBand:'', airQ:'', strong:false, kind:'', data:null, ssids:{}, log:null};
  const query = () => $('site').value ? '?site='+encodeURIComponent($('site').value) : '';
  const bands = ['2.4 GHz','5 GHz','6 GHz'];
  const tones = {good:'online', warn:'partial', bad:'error', info:'muted'};
  const kinds = [['','All'],['ap','Access points'],['rf','Radio'],['auth','Sign-ins'],['rogue','Nearby networks']];
  const pct = n => n==null ? '—' : n+'%';
  const dbm = n => n==null ? '—' : n+' dBm';
  const sum = list => list.reduce((a,b)=>a+(b||0),0);
  const span = s => { if (!s) return '—'; const m = Math.max(0,Math.round((now()-s)/60)); return m<60 ? m+' min' : m<2880 ? Math.round(m/60)+' h' : Math.round(m/1440)+' days' };
  const bytes = n => { if (!n) return '—'; const u=['B','KB','MB','GB','TB','PB']; const i=Math.min(u.length-1,Math.floor(Math.log(n)/Math.log(1024))); return (n/1024**i).toFixed(i?1:0)+' '+u[i] };
  const busyTone = n => n==null ? '' : n>=70 ? 'error' : n>=40 ? 'partial' : 'online';

  const art = name => name ? objectIcon(name).replace('class="object-icon','class="object-icon wl-art') : '';
  function tile(label, value, hint, tone='', picture='') {
    return `<article class="op-box wl-tile"><div><small>${esc(label)}</small><b class="wl-big ${tone}">${esc(value)}</b><small>${esc(hint)}</small></div>${art(picture)}</article>`;
  }
  const heading = (picture, text) => `<h2 class="wl-h">${objectIcon(picture)}${esc(text)}</h2>`;
  function meter(n, tone=busyTone(n)) {
    return n==null ? '—' : `<span class="wl-meter ${tone}" title="${n}%"><i style="width:${Math.min(100,n)}%"></i></span><span class="wl-num">${n}%</span>`;
  }
  function signal(n) {
    if (n==null) return '—';
    const level = Math.max(0,Math.min(100,Math.round((n+95)*100/55)));
    return `<span class="wl-meter ${n>=-65?'error':n>=-78?'partial':'muted'}" title="Stronger signals interfere more"><i style="width:${level}%"></i></span><span class="wl-num">${n} dBm</span>`;
  }
  function spark(values, tone='') {
    const v = values.filter(x=>x!=null);
    if (v.length<2) return '<p><small>Trend appears after ten minutes of reports.</small></p>';
    const top = Math.max(1,...v), w = 300, h = 44;
    const pts = v.map((x,i)=>`${(i*w/(v.length-1)).toFixed(1)},${(h-2-(x/top)*(h-6)).toFixed(1)}`).join(' ');
    return `<svg class="wl-spark ${tone}" viewBox="0 0 ${w} ${h}" preserveAspectRatio="none" role="img" aria-label="Trend, highest ${top}"><polygon points="0,${h} ${pts} ${w},${h}"/><polyline points="${pts}"/></svg>`;
  }
  const grid = (head, rows, empty) => rows.length
    ? `<div class="table-scroll"><table><thead><tr>${head.map(h=>`<th>${esc(h)}</th>`).join('')}</tr></thead><tbody>${rows.map(r=>`<tr>${r.map(c=>`<td>${c}</td>`).join('')}</tr>`).join('')}</tbody></table></div>`
    : `<p>${esc(empty)}</p>`;
  const segmented = (name, items, value) => `<div class="segmented" role="group">${items.map(([k,l])=>
    `<button data-${name}="${esc(k)}" aria-pressed="${String(k===value)}">${esc(l)}</button>`).join('')}</div>`;

  // One picture of the site from every controller that reported.
  function merged(d) {
    const live = d.controllers.filter(c=>c.report);
    const aps = live.flatMap(c=>(c.report.aps||[]).map(a=>({...a,controller:c.name,controller_id:c.id})));
    const names = new Map(aps.map(a=>[a.id,a.name]));
    const radios = live.flatMap(c=>(c.report.radios||[]).map(r=>({...r,ap_name:names.get(r.ap)||'Access point'})));
    const rogues = live.flatMap(c=>c.report.rogues||[]).sort((a,b)=>(b.rssi??-200)-(a.rssi??-200));
    const add = key => { const out={}; for (const c of live) for (const [k,v] of Object.entries(c.report[key]||{})) if (typeof v==='number') out[k]=(out[k]||0)+v; return out };
    const events = d.controllers.flatMap(c=>c.events.map(e=>({...e,controller:c.name}))).sort((a,b)=>b.t-a.t);
    const slots = new Map();
    for (const c of d.controllers) for (const p of c.history) {
      const key = Math.round(p.t/300), s = slots.get(key) || {t:p.t,clients:[0,0,0],peak:null,util:[],rogues:0,totals:{}};
      p.clients.forEach((n,i)=>s.clients[i]+=n||0);
      if (p.peak!=null) s.peak = Math.max(s.peak??0,p.peak);
      if (p.util!=null) s.util.push(p.util);
      s.rogues += p.rogues||0;
      for (const [k,v] of Object.entries(p.totals||{})) s.totals[k]=(s.totals[k]||0)+v;
      slots.set(key,s);
    }
    const history = [...slots.values()].sort((a,b)=>a.t-b.t);
    return {live, aps, radios, rogues, heard:live.filter(c=>c.report.rogues), unifi:live.filter(c=>c.platform==='unifi'), counters:add('counters'), failures:add('failures'), rogueCounts:add('rogue_counts'), events, history,
      wlans: live.flatMap(c=>(c.report.wlans||[]).map(w=>({...w,controller:c.id})))};
  }
  // How much a running total grew over the kept day. A total that went backwards
  // means the controller restarted, so that step counts as nothing.
  const steps = (history, key) => history.slice(1).map((p,i)=>Math.max(0,(p.totals[key]??0)-(history[i].totals[key]??0)));
  const grown = (history, key) => sum(steps(history,key));

  function waiting(d) {
    if (!d.controllers.length) return `<section class="op-box"><h2>No wireless controller yet</h2><p>Add your wireless controller on Devices. Stratum then reads its access points, radios, channel scans, nearby networks and sign-in counters on every poll.</p><p><button class="primary" data-go="devices">Go to Devices</button></p></section>`;
    const silent = d.controllers.find(c=>c.platform==='unifi' && c.classic && c.classic!=='full');
    if (silent) return `<section class="op-box"><h2>${silent.classic==='refused'?'UniFi did not share its radio data':'UniFi did not answer in time'}</h2><p>${silent.classic==='refused'
      ? `${esc(silent.name)} answers with devices and clients, but refuses this API key for radios and neighboring networks. Update UniFi OS and UniFi Network on the console. A hosted controller can also be added with a local user name and password instead of a key.`
      : `${esc(silent.name)} was too slow to send its radios and neighboring networks. Stratum asks again with every poll.`}</p></section>`;
    const other = d.controllers.every(c=>!['c9800','unifi','fortiap'].includes(c.platform));
    return `<section class="op-box"><h2>${other?'Not available for this controller yet':'Waiting for the first RF report'}</h2><p>${other
      ? 'RF health is read from Cisco Catalyst 9800, UniFi and FortiGate controllers. Aruba and Meraki show on Controllers, Access points and SSIDs.'
      : 'The controller is enrolled. Its first RF report arrives with the next poll, usually within two to four minutes.'}</p></section>`;
  }
  const stale = d => { const old = d.controllers.filter(c=>c.report && !c.current);
    return old.length ? `<p class="wl-note"><span class="badge partial">Not current</span> ${esc(old.map(c=>c.name).join(', '))} last reported ${esc(span(Math.min(...old.map(c=>c.stamp))))} ago. The numbers below are from that report.</p>` : '' };

  function ssidName(w) {
    const list = state.ssids[w.controller]?.networks || [];
    const hit = list.find(n=>n.profile && n.profile===w.profile);
    return hit ? hit.ssid : w.profile || 'WLAN '+w.id;
  }

  function overview(m) {
    const down = m.radios.filter(r=>r.up===false && r.enabled!==false).length, up = m.radios.filter(r=>r.up).length;
    const signs = m.counters.auth_ok!=null || m.counters.auth_failed!=null;
    const loads = m.radios.map(r=>r.utilization).filter(n=>n!=null);
    const busiest = m.radios.filter(r=>r.utilization!=null).sort((a,b)=>b.utilization-a.utilization)[0];
    const c = m.counters, clients = (c.clients_24||0)+(c.clients_5||0)+(c.clients_6||0);
    const failed = grown(m.history,'auth_failed'), day = m.history.length>1 ? span(m.history[0].t) : '';
    const strong = m.rogues.filter(r=>r.rssi!=null && r.rssi>=-70).length;
    const tried = (c.auth_ok||0)+(c.auth_failed||0);
    const apRows = m.aps.map(a=>{
      const mine = m.radios.filter(r=>r.ap===a.id), worst = mine.filter(r=>r.utilization!=null).sort((x,y)=>y.utilization-x.utilization)[0];
      return [`<span class="wl-name">${objectIcon('aps')}<span><b>${esc(a.name)}</b><small>${esc(a.controller)}</small></span></span>`, esc(a.model||'—'), esc(a.software||'—'), esc(span(a.booted)),
        a.uplink_mbps==null ? '—' : `<span class="${a.uplink_mbps<1000?'partial':''}">${a.uplink_mbps>=1000?a.uplink_mbps/1000+' Gbps':a.uplink_mbps+' Mbps'}</span>${a.uplink_errors?`<br><small>${formatCount(a.uplink_errors)} errors</small>`:''}`,
        formatCount(sum(mine.map(r=>r.stations))), mine.map(r=>`${esc(r.band||'')} ch ${r.channel??'—'}`).join('<br>')||'—', worst ? meter(worst.utilization) : '—',
        esc([a.site_tag,a.rf_tag].filter((x,i,l)=>x&&l.indexOf(x)===i).join(' · ')||'—')];
    });
    const wlanRows = m.wlans.map(w=>[`<span class="wl-name">${objectIcon('ssids')}<b>${esc(ssidName(w))}</b></span>`, formatCount(w.connected), formatCount(w.signing_in), esc(bytes(w.bytes))]);
    return `<div class="op-grid wl-tiles">
      ${tile('Access points', formatCount(m.aps.length), m.radios.some(r=>r.up==null)?`${m.radios.length} radios${down?`, ${down} down`:''}`:`${up} of ${m.radios.length} radios up`, down?'partial':'', 'aps')}
      ${tile('Clients', formatCount(clients), `2.4 GHz ${c.clients_24||0} · 5 GHz ${c.clients_5||0} · 6 GHz ${c.clients_6||0}`, '', 'clients')}
      ${tile('Channel busy', loads.length?Math.round(sum(loads)/loads.length)+'%':'—', busiest?`Busiest: ${busiest.ap_name} ${busiest.band||''} at ${busiest.utilization}%`:'No radio reported load', busyTone(busiest?.utilization), 'wl-gauge')}
      ${tile('Nearby networks', m.heard.length?formatCount(m.rogueCounts.total??m.rogues.length):'—', !m.heard.length?'The controller did not report them':`${strong} strong enough to interfere`, strong>10?'partial':'', 'wl-air')}
      ${tile('Sign-in failures', signs&&m.history.length>1?formatCount(failed):'—', !signs?'This controller does not count them':m.history.length>1?`in the last ${day}`:'Counted from the second report on', failed?'partial':'', 'wl-fail')}
      ${tile('Sign-in success', tried?Math.round(100*(c.auth_ok||0)/tried)+'%':'—', signs?`${formatCount(c.roams??null)} roams · ${formatCount(c.excluded??null)} excluded now`:'This controller does not count them', '', 'compliance')}
    </div>
    <div class="op-grid wl-trends">
      <article class="op-box"><div class="op-row"><b>Clients</b><small>last ${esc(day||'day')}</small>${objectIcon('wl-trend')}</div>${spark(m.history.map(p=>sum(p.clients)))}</article>
      <article class="op-box"><div class="op-row"><b>Busiest channel</b><small>percent of airtime in use</small>${objectIcon('wl-gauge')}</div>${spark(m.history.map(p=>p.peak),'warn')}</article>
      <article class="op-box"><div class="op-row"><b>Sign-in failures</b><small>per five minutes</small>${objectIcon('wl-fail')}</div>${signs?spark(steps(m.history,'auth_failed'),'bad'):'<p><small>This controller does not count them.</small></p>'}</article>
    </div>
    ${heading('aps','Access points')}${grid(['Access point','Model','Software','Up for','Uplink','Clients','Channels','Busiest radio','Tags'],apRows,'No access point has joined.')}
    ${heading('ssids','SSIDs in use')}${grid(['SSID','Connected','Signing in','Data since controller start'],wlanRows,'The controller did not report per-SSID use.')}
    ${heading('wl-events','Latest events')}${eventList(m.events.slice(0,6))}
    ${m.events.length>6?'<p><button data-go="wl-events">All events and sign-ins</button></p>':''}`;
  }

  function channelMap(m, band) {
    const mine = m.radios.filter(r=>r.band===band);
    const map = new Map();
    for (const r of mine) for (const s of r.scan||[]) {
      const x = map.get(s.channel) || {channel:s.channel,networks:0,busy:null,noise:null,strongest:null,ours:[]};
      x.networks = Math.max(x.networks,s.networks||0);
      for (const k of ['busy','noise','strongest']) if (s[k]!=null) x[k] = Math.max(x[k]??-999,s[k]);
      map.set(s.channel,x);
    }
    for (const r of mine) if (r.channel!=null) {
      const x = map.get(r.channel) || {channel:r.channel,networks:0,busy:null,noise:null,strongest:null,ours:[]};
      x.ours.push(r.ap_name); map.set(r.channel,x);
    }
    const list = [...map.values()].sort((a,b)=>a.channel-b.channel);
    if (!list.length) return '<p>No channel scan was reported for this band.</p>';
    const top = Math.max(1,...list.map(x=>x.networks));
    // UniFi tells how busy the channel in use is, not the others: no advice from that.
    const measured = list.some(x=>!x.ours.length && x.busy!=null);
    const quiet = !measured ? [] : list.filter(x=>band!=='2.4 GHz' || [1,6,11].includes(x.channel)).sort((a,b)=>(a.networks*3+(a.busy||0))-(b.networks*3+(b.busy||0))).slice(0,3);
    return `<div class="wl-channels" role="img" aria-label="Networks heard on each ${esc(band)} channel">${list.map(x=>
      `<div class="wl-ch ${x.ours.length?'ours':''}" title="Channel ${x.channel}: ${x.networks} networks heard, ${x.busy??'—'}% busy, noise ${x.noise??'—'} dBm, strongest ${x.strongest??'—'} dBm${x.ours.length?'. Used by '+esc(x.ours.join(', ')):''}">
        <span class="wl-ch-n">${x.networks||''}</span><i class="${busyTone(x.busy)||'muted'}" style="height:${Math.round(4+x.networks*70/top)}px"></i>
        <b>${x.channel}</b><span class="wl-ch-ap">${x.ours.length?esc(x.ours.length>1?x.ours.length+' APs':x.ours[0]):''}</span></div>`).join('')}</div>
      <p class="wl-legend"><small>Bar height: other networks heard on the channel. Colour: how busy the air is (<span class="online">under 40%</span>, <span class="partial">40 to 69%</span>, <span class="error">70% or more</span>${measured?'':', grey where the controller gives no reading'}). Channels your access points use are outlined.
      ${quiet.length?` Quietest now: ${quiet.map(x=>'channel '+x.channel).join(', ')}.`:''}</small></p>`;
  }

  function rf(m) {
    const present = bands.filter(b=>m.radios.some(r=>r.band===b));
    if (!present.includes(state.band)) state.band = present.includes('5 GHz') ? '5 GHz' : present[0] || '';
    const flags = {load:'High load',noise:'Noise',interference:'Interference',coverage:'Coverage hole'};
    // UniFi gives the total and its own share. The rest of the airtime belongs to others.
    const others = r => r.interference ?? (r.utilization!=null && r.rx_util!=null && r.tx_util!=null ? Math.max(0,r.utilization-r.rx_util-r.tx_util) : null);
    const rows = m.radios.filter(r=>!state.band || r.band===state.band).sort((a,b)=>(b.utilization??-1)-(a.utilization??-1)).map(r=>{
      const sent = (r.tx_frames||0), retry = sent ? Math.round(100*(r.retries||0)/(sent+(r.retries||0))) : null;
      return [`<b>${esc(r.ap_name)}</b><br><small>${esc(r.band||'Slot '+r.slot)}</small>`,
        r.up ? '<span class="badge online">Up</span>' : r.up==null && r.enabled!==false ? '—' : `<span class="badge ${r.enabled===false?'muted':'error'}">${r.enabled===false?'Disabled':'Down'}</span>`,
        r.channel==null?'—':`${r.channel}${r.width?` <small>${r.width} MHz</small>`:''}`, r.power_dbm==null?'—':`${r.power_dbm} dBm${r.power_level?` <small>level ${r.power_level}</small>`:''}`,
        meter(r.utilization), meter(others(r), others(r)>=30?'error':others(r)>=15?'partial':'online'), esc(dbm(r.noise)), formatCount(r.stations),
        retry==null?'—':`<span class="${retry>=30?'partial':''}">${retry}%</span>`, `${formatCount(r.changes)}${r.changed?`<br><small>${esc(span(r.changed))} ago</small>`:''}`,
        (r.flags||[]).map(f=>`<span class="badge partial">${esc(flags[f]||f)}</span>`).join(' ')||'<small>None</small>'];
    });
    return `<div class="op-row wl-tools">${segmented('band',present.map(b=>[b,b]),state.band)}<small>Scans come from each access point listening on other channels between serving clients.</small></div>
      <section class="op-box"><h2>Channel map, ${esc(state.band)}</h2>${channelMap(m,state.band)}</section>
      <h2>Radios</h2>${grid(['Radio','State','Channel','Power','Channel busy','Interference','Noise floor','Clients','Retries','Channel changes','Warnings'],rows,'No radio reported.')}
      <p><small>Channel busy is the share of airtime in use from any source. Interference is the share used by things that are not Wi-Fi or belong to other networks. Retries above about 30% mean clients struggle to hear the access point.</small></p>`;
  }

  function air(m) {
    if (!m.heard.length) return `<section class="op-box"><h2>No list of nearby networks</h2><p>${m.unifi.length
      ? 'UniFi sent its radios but not its list of neighboring access points in the last poll. Stratum asks again with every poll.'
      : 'This controller does not report the networks around its access points.'}</p></section>`;
    // Only a Catalyst 9800 knows these. "0" for a controller that cannot tell would be wrong.
    const all = m.heard.every(c=>c.platform==='unifi'), some = !all && m.heard.some(c=>c.platform==='unifi');
    const reach = some ? ' UniFi does not report this.' : '';
    // The configured SSIDs, and on UniFi also the ones clients are on now.
    const own = new Set([...Object.values(state.ssids).flatMap(c=>(c.networks||[]).map(n=>n.ssid)), ...m.unifi.flatMap(c=>(c.report.wlans||[]).map(w=>w.profile))]);
    const q = state.airQ.toLowerCase();
    const list = m.rogues.filter(r=>(!state.airBand || r.band===state.airBand) && (!state.strong || (r.rssi??-200)>=-70) &&
      (!q || [r.ssid,r.mac,r.heard_by,r.security].join(' ').toLowerCase().includes(q)));
    const rc = m.rogueCounts, copies = m.rogues.filter(r=>r.ssid && own.has(r.ssid)).length;
    // A column that no controller here fills in is left out.
    const known = [true,true,true,true,true,true,m.rogues.some(r=>r.clients!=null),m.rogues.some(r=>r.first),true,true];
    const rows = list.map(r=>[
      `${r.ssid?`<b>${esc(r.ssid)}</b>`:'<small>Hidden network</small>'}${r.ssid&&own.has(r.ssid)?' <span class="badge error" title="A radio that is not one of your access points announces one of your SSID names">Uses your SSID name</span>':''}${r.wired?' <span class="badge error">On your wired network</span>':''}${r.contained?' <span class="badge partial">Contained</span>':''}`,
      `<code>${esc(r.mac)}</code>`, esc(r.security||'—'), r.channel==null?'—':`${r.channel} <small>${esc(r.band||'')}</small>`, signal(r.rssi), esc(r.heard_by||'—'),
      r.clients==null?'—':formatCount(r.clients), esc(r.first?date(r.first):'—'), esc(r.last?span(r.last)+' ago':'—'), `<span class="badge ${r.kind==='malicious'?'error':r.kind==='rogue'?'partial':r.kind==='friendly'?'online':'muted'}">${esc(r.kind||'unclassified')}</span>`].filter((_,i)=>known[i]));
    return `<div class="op-grid wl-tiles">
      ${tile('Networks heard', formatCount(rc.total??m.rogues.length), 'Radios that are not your access points')}
      ${tile('Strong', formatCount(m.rogues.filter(r=>(r.rssi??-200)>=-70).length), '-70 dBm or better: these compete for airtime', '')}
      ${tile('Using your SSID names', own.size?formatCount(copies):'—', !own.size?'Your own SSIDs are not known here':copies?'Check these first: a copy can capture sign-ins':'None found', !own.size?'':copies?'error':'online')}
      ${rc.flagged!=null?tile('Marked rogue by UniFi', formatCount(rc.flagged), rc.flagged?'Look them up in UniFi Network':'None marked', rc.flagged?'partial':''):''}
      ${all?'':tile('On your wired network', formatCount(rc.wired??0), 'Rogue access points plugged into your switches.'+reach, rc.wired?'error':'online')}
      ${all?'':tile('Marked malicious', formatCount(rc.malicious??0), `${formatCount(rc.contained??0)} contained · ${formatCount(rc.clients??null)} clients on nearby networks.${reach}`, rc.malicious?'error':'')}
    </div>
    <div class="op-row wl-tools">${segmented('air',[['','All bands'],...bands.filter(b=>m.rogues.some(r=>r.band===b)).map(b=>[b,b])],state.airBand)}
      <label class="inline"><input type="checkbox" id="wl-strong" ${state.strong?'checked':''}> Strong only</label>
      <input id="wl-air-q" type="search" placeholder="Find an SSID, MAC or access point" aria-label="Find a nearby network" value="${esc(state.airQ)}" style="max-width:300px">
      <small>${formatCount(list.length)} shown${(rc.total||0)>m.rogues.length?` · strongest ${m.rogues.length} of ${formatCount(rc.total)} kept`:''}</small></div>
    ${grid(['Network','Radio MAC','Security','Channel','Signal','Heard best by','Clients','First heard','Last heard','Class'].filter((_,i)=>known[i]),rows,'No nearby network matches.')}
    <p><small>The controller hears these while scanning. Most are neighbours and are harmless except for the airtime they use. ${all?'UniFi does not report whether one is plugged into your own switches.':'Classification and containment are set on the controller.'}</small></p>`;
  }

  function eventList(list) {
    if (!list.length) return '<p>Nothing has changed since Stratum started watching. Events appear when an access point joins, leaves or restarts, a radio changes channel or goes down, sign-in failures rise, or a new strong network appears.</p>';
    return `<ul class="wl-events">${list.map(e=>`<li><time title="${esc(date(e.t))}">${esc(span(e.t))} ago</time><span class="badge ${tones[e.level]||'muted'}">${esc(({ap:'Access point',rf:'Radio',auth:'Sign-in',rogue:'Nearby'})[e.kind]||e.kind)}</span><span>${esc(e.text)}</span></li>`).join('')}</ul>`;
  }

  function events(m, names) {
    const c = m.counters, tried = (c.auth_ok||0)+(c.auth_failed||0);
    const reasons = Object.entries(m.failures).filter(([,n])=>n>0).sort((a,b)=>b[1]-a[1]);
    const top = Math.max(1,...reasons.map(r=>r[1]));
    const list = m.events.filter(e=>!state.kind || e.kind===state.kind);
    const log = state.log===null ? '<p><small>Reading the controller log…</small></p>' : state.log.length
      ? grid(['Received','Controller','Severity','Message'],state.log.map(x=>[esc(date(x.stamp)),esc(x.device_name||x.source||''),esc(['Emergency','Alert','Critical','Error','Warning','Notice','Info','Debug'][x.severity]??''),`<code>${esc(x.message)}</code>`]),'')
      : '<p>No log lines from the controller in the last day. To see them here, point the controller’s syslog at the Stratum Sensor: on the 9800, Administration → Management → Logging → add the Stratum Sensor’s address, or <code>logging host &lt;Stratum Sensor address&gt;</code>. On UniFi, use the remote syslog server setting. The full log is under Operations → Syslog and traps.</p>';
    const signs = c.auth_ok!=null || c.auth_failed!=null || reasons.length>0;
    return `${signs?'':`<section class="op-box"><h2>Sign-ins are not counted here</h2><p>${m.unifi.length===m.live.length?'UniFi':'This controller'} does not report sign-in counters to Stratum. Changes of access points, radios and nearby networks are listed below.</p></section>`}${!signs?'':`<div class="op-grid wl-tiles">
      ${tile('Sign-ins that worked', formatCount(c.auth_ok??null), tried?Math.round(100*(c.auth_ok||0)/tried)+'% of attempts':'Since the controller started', 'online')}
      ${tile('Sign-ins that failed', formatCount(c.auth_failed??null), m.history.length>1?`${formatCount(grown(m.history,'auth_failed'))} in the last ${span(m.history[0].t)}`:'Since the controller started', c.auth_failed?'partial':'')}
      ${tile('Roams', formatCount(c.roams??null), `${formatCount(c.roam_failed??null)} failed · ${formatCount(c.fast_roams??null)} fast (802.11r)`, c.roam_failed?'partial':'')}
      ${tile('Excluded now', formatCount(c.excluded??null), 'Clients blocked after repeated failures', c.excluded?'error':'')}
      ${tile('Joining now', formatCount((c.signing_in||0)+(c.getting_address||0)+(c.web_pending||0)), `${c.signing_in||0} signing in · ${c.getting_address||0} waiting for an address`)}
    </div>
    <section class="op-box"><h2>Why clients failed to connect</h2>
      ${reasons.length ? `<ul class="wl-reasons">${reasons.map(([k,n])=>`<li><span><b>${esc(names[k]||k)}</b><small>${esc(k)}</small></span><span class="wl-meter partial wide"><i style="width:${Math.max(2,Math.round(100*n/top))}%"></i></span><b>${formatCount(n)}</b></li>`).join('')}</ul>
        <p><small>Counted by the controller since it last started. A wrong password shows as a key exchange timeout; an 802.1X timeout usually means the RADIUS server did not answer or the client rejected its certificate.</small></p>`
        : '<p>The controller has not counted any failed connection.</p>'}</section>`}
    <div class="op-row wl-tools"><h2>Events</h2>${segmented('kind',kinds,state.kind)}<small>Kept for seven days</small></div>
    ${eventList(list.slice(0,200))}
    <h2>Controller log</h2>${log}`;
  }

  const pages = {'wl-overview':overview, 'wl-rf':rf, 'wl-air':air, 'wl-events':events};
  function draw(root, key) {
    const d = state.data, body = root.querySelector('#wl-body');
    if (!body || !d) return;
    const m = merged(d);
    body.innerHTML = m.live.length ? stale(d)+pages[key](m, d.failure_names||{}) : waiting(d);
    body.querySelectorAll('[data-go]').forEach(b=>b.onclick=()=>navigate(b.dataset.go));
    const again = () => draw(root,key);
    body.querySelectorAll('[data-band]').forEach(b=>b.onclick=()=>{ state.band=b.dataset.band; again() });
    body.querySelectorAll('[data-air]').forEach(b=>b.onclick=()=>{ state.airBand=b.dataset.air; again() });
    body.querySelectorAll('[data-kind]').forEach(b=>b.onclick=()=>{ state.kind=b.dataset.kind; again() });
    const strong = body.querySelector('#wl-strong'); if (strong) strong.onchange = () => { state.strong=strong.checked; again() };
    const q = body.querySelector('#wl-air-q');
    if (q) q.oninput = () => { state.airQ=q.value; again(); const n=root.querySelector('#wl-air-q'); n.focus(); n.setSelectionRange(n.value.length,n.value.length) };
  }

  let timer = 0;
  const page = key => async (root, current) => {
    root.classList.add('ops');
    if (root.querySelector('#wl-body')?.dataset.page!==key) root.innerHTML = `<section id="wl-body" data-page="${key}"><p role="status">Reading the wireless report…</p></section>`;
    clearTimeout(timer);
    const [d, ssids] = await Promise.all([api('wireless/insight'+query()), currentUser.monitor_only ? {} : api('wireless/ssids'+query()).catch(()=>({}))]);
    if (!current()) return;
    state.data = d; state.ssids = ssids || {};
    draw(root, key);
    if (key==='wl-events' && d.controllers.length) {
      const extra = $('site').value ? '&site='+encodeURIComponent($('site').value) : '';
      Promise.all(d.controllers.map(c=>api('syslog/messages?hours=24&limit=40&device='+encodeURIComponent(c.id)+extra).then(r=>r.messages).catch(()=>[])))
        .then(lists=>{ if (!current()) return; state.log = lists.flat().sort((a,b)=>b.stamp-a.stamp).slice(0,60); draw(root,key) });
    }
    timer = setTimeout(()=>{ if (current() && !root.querySelector('#wl-air-q:focus')) showOperation() },60000);
  };
  return {page};
})();
for (const key of ['wl-overview','wl-rf','wl-air','wl-events']) operationsPages[key] = wirelessInsight.page(key);
