'use strict';

// Relays › All relays › one of them, on five tabs: how its computer is doing right now and
// whether each of its jobs runs, what happened to it, which devices send it what, the
// features of its site (connector_features.js), and its own log (connector_self.js)
// (GET /connectors/{id}/health, connector_health.py). connectors.js opens it with the
// "box" and "tab" keys of the address, so a reload, a shared link and Back work. The page is read
// again with every refresh of the console; the sensor itself reports every 15 seconds.
const sensorView = (() => {
  const esc = escapeText;
  const states = {connected:['online','Connected'], offline:['error','Offline']};
  const jobStates = {running:['online','Running'], quiet:['stale','Nothing lately'], waiting:['pending','Waiting'], problem:['error','Problem'], offline:['stale','Offline'], standby:['pending','Standby']};
  const runtimes = {docker:'Docker', windows:'Windows', native:'Linux service'};
  const figures = [['cpu','Processor'],['memory','Memory'],['disk','Disk']];
  const tabs = {'':'Status', activity:'Activity', devices:'Devices', features:'Features', logs:'Logs'};
  let opened = '', shown = ''; // a sensor's id, and its tab
  let every = false; // every: all devices it hears, not only the first ones
  const FIRST = 10;

  const ago = at => { const s = Math.max(0,now()-at); return s < 120 ? 'just now' : s < 5400 ? Math.round(s/60)+' min ago' : s < 172800 ? Math.round(s/3600)+' h ago' : date(at) };
  const percent = n => n == null ? '—' : Math.round(n)+'%';
  const size = n => {
    const units = ['B','KB','MB','GB','TB'];
    let i = 0;
    while (n >= 1024 && i < units.length-1) { n /= 1024; i++ }
    return (i && n < 10 ? n.toFixed(1) : Math.round(n))+' '+units[i];
  };
  const lasted = s => {
    const d = Math.floor(s/86400), h = Math.floor(s%86400/3600), m = Math.floor(s%3600/60);
    return d ? `${d} day${d===1 ? '' : 's'} ${h} h` : h ? `${h} h ${m} min` : `${m} min`;
  };
  const tone = (n,warn,bad) => n == null ? 'var(--muted)' : n >= bad ? 'var(--red)' : n >= warn ? 'var(--yellow)' : 'var(--green)';

  function gauge(label,value,note,warn,bad) {
    return `<div class="sensor-gauge" style="--tone:${tone(value,warn,bad)}"><span>${label}</span><strong>${percent(value)}</strong>
      <span class="ups-bar" aria-hidden="true"><i style="width:${value == null ? 0 : Math.max(1,value)}%"></i></span><small>${note}</small></div>`;
  }
  const room = part => part ? `${size(part.free)} free of ${size(part.total)}` : 'Not reported';

  function system(data) {
    const s = data.system;
    if (!s) return `<p class="sensor-note">${data.state==='connected' ? 'No system figures have arrived yet. A relay on an older version starts to send them after its next update.' : 'It has not reported any system figures yet.'}</p>`;
    const cpu = s.cpu.now ?? s.cpu.busy;
    const late = data.fresh ? '' : `<p class="sensor-note">These are the last figures it sent, ${esc(ago(data.reported))}.</p>`;
    return `${late}<div class="sensor-gauges${data.fresh ? '' : ' old'}">
      ${gauge('Processor',cpu,s.cpu.busy == null ? 'Measuring' : `${percent(s.cpu.busy)} on average over ${Math.max(1,Math.round(s.cpu.over/60))} min${s.cpu.cores ? ` · ${s.cpu.cores} core${s.cpu.cores===1 ? '' : 's'}` : ''}`,75,90)}
      ${gauge('Memory',s.memory?.used,room(s.memory),85,92)}${gauge('Disk',s.disk?.used,room(s.disk),85,95)}
      <div class="sensor-gauge"><span>Running for</span><strong>${s.uptime == null ? '—' : esc(lasted(s.uptime))}</strong><small>${s.uptime == null ? 'Not reported' : 'Since '+esc(date(data.reported-s.uptime))}</small></div></div>`;
  }

  function charts(data) {
    const points = data.history.points;
    if (points.length < 2) return '<p class="sensor-note">The chart starts after the first ten minutes.</p>';
    return `<div class="hist-grid sensor-charts">${figures.map(([key,name]) => {
      const drawn = points.filter(p => p[key] != null);
      return drawn.length ? `<div data-chart="${key}"><h3>${name}</h3>${historyView.chart(drawn,data.history,{title:name,format:percent,top:100,lines:[{key,name,tone:'out'}],height:96})}</div>` : '';
    }).join('')}</div>`;
  }

  function kept(data) {
    const spool = data.system?.spool, done = data.delivered, rows = [];
    if (!spool) rows.push(data.system ? 'This relay does not receive logs, or its version does not keep them during an outage yet.' : 'Not reported yet.');
    else if (spool.messages) rows.push(`<b>${formatCount(spool.messages)}</b> log messages wait on the relay, from ${esc(date(spool.oldest))} to ${esc(date(spool.newest))}. They use ${size(spool.bytes || 0)}${spool.limit ? ' of '+size(spool.limit) : ''} and are sent, oldest first, while it is connected.`);
    else rows.push(`Nothing is waiting. When the internet drops, logs are kept on the relay, encrypted so that only this server can read them${spool.limit ? `, up to ${size(spool.limit)} or 14 days` : ''}.`);
    if (done) rows.push(`Delivered after an outage in the last 7 days: <b>${formatCount(done.messages)}</b> messages, from ${esc(date(done.began))} to ${esc(date(done.ended))}.`);
    return rows.map(text => `<p class="sensor-note">${text}</p>`).join('');
  }

  function jobs(data) {
    return table(['Status','Job','What it says','Last heard',''],data.jobs.map(j => {
      const [badge,label] = jobStates[j.state] || ['stale',j.state];
      return [`<span class="badge ${badge}">${label}</span>`,`<b>${esc(j.name)}</b>`,esc(j.text),j.at ? esc(ago(j.at)) : '—',
        j.page && accessible(j.page) ? `<span class="row-actions"><button type="button" data-go="${esc(j.page)}" aria-label="Open ${esc(titles[j.page])} for ${esc(j.name)}">Open</button></span>` : ''];
    }));
  }

  // Everything that happened to a sensor: on its page, and for all of them in the list.
  function log(entries, named) {
    return `<ol class="sensor-log">${entries.map(e => {
      const lasts = e.kind==='away' && e.until ? ` for ${esc(lasted(Math.max(60,e.until-e.at)))}` : '';
      const who = named ? `<button type="button" class="cell-link" data-box="${esc(e.connector)}">${esc(e.name)}</button> <small>${esc(e.site)}</small>` : '';
      const more = [e.detail,e.actor && 'by '+e.actor].filter(Boolean).join(' · ');
      // What the relay itself wrote until that moment.
      const own = !named && e.kind==='away' ? ` <button type="button" class="cell-link" data-log-before="${e.at}">Its log before that</button>` : '';
      return `<li class="${e.tone}"><time>${esc(date(e.at))}</time><span>${who}<span>${esc(e.text)}${lasts}${more ? ` <small>${esc(more)}</small>` : ''}${own}</span></span></li>`;
    }).join('')}</ol>`;
  }

  function online(data) {
    const r = data.reachable;
    if (!r) return '<p class="sensor-note">The time it is online is counted from its next connection.</p>';
    const span = Math.max(1,r.end-r.start), share = r.share===1 ? '100' : Math.min(99.99,r.share*100).toFixed(r.share > .99 ? 2 : 1);
    const gaps = r.gaps.map(([a,b]) => `<i style="left:${((a-r.start)/span*100).toFixed(2)}%;width:${((b-a)/span*100).toFixed(2)}%" title="${esc('Not connected from '+date(a)+' for '+lasted(Math.max(60,b-a)))}"></i>`).join('');
    return `<div class="sensor-online"><p><strong>${share}%</strong> online${r.gaps.length ? `, away ${r.gaps.length===1 ? 'once' : r.gaps.length+' times'}` : ', never away'} since ${esc(date(r.start))}</p>
      <div class="sensor-span" role="img" aria-label="${share}% online">${gaps}</div></div>`;
  }

  function carried(data) {
    const points = data.traffic.points;
    if (points.length < 2) return '';
    return `<div class="hist-grid sensor-charts two">${[['lines','Log messages and traps, per 10 minutes'],['polls','Device readings, per 10 minutes']].map(([key,name]) =>
      `<div data-chart="${key}"><h3>${name}</h3>${historyView.chart(points,data.traffic,{title:name,format:n => formatCount(Math.round(n)),lines:[{key,name,tone:'out'}],height:96})}</div>`).join('')}</div>`;
  }

  // The devices that send something to it, and those of the site that Stratum reads.
  function hears(data) {
    const own = devices.filter(d => d.site===data.site && !d.parent && inUse(d)), silent = own.filter(d => ['error','stale'].includes(status(d)));
    const read = !own.length ? '' : `<p class="sensor-note">Stratum reads ${formatCount(own.length)} device${own.length===1 ? '' : 's'} at this site. ${silent.length
      ? `Not answering: ${silent.slice(0,5).map(d => `<button type="button" class="cell-link" data-device="${esc(d.id)}">${esc(d.name)}</button>`).join(', ')}${silent.length > 5 ? ` and ${silent.length-5} more` : ''}.` : 'All of them answer.'}</p>`;
    const {devices:found,more} = data.heard, shown = every ? found : found.slice(0,FIRST);
    if (!found.length) return read+'<p class="sensor-note">No device sends anything to it yet. Point syslog and SNMP traps of your devices at its address.</p>';
    const list = table(['Device','Sends','Last heard','Problem'],shown.map(d => [
      `${d.device ? `<button type="button" class="cell-link" data-device="${esc(d.device)}">${esc(d.name)}</button>` : `<b>${esc(d.name || 'Unknown device')}</b>`}<br><small class="muted mono">${esc(d.address)}</small>`,
      d.sends.map(s => `${esc(s.label)} <small class="muted">${formatCount(s.received)}</small>`).join('<br>'),
      d.last ? esc(ago(d.last)) : 'Never',
      d.sends.filter(s => s.problem).map(s => `<span class="badge error">${esc(s.label)} refused</span><br><small>${esc(s.help || s.problem)}</small>`).join('<br>')
        || (d.unknown ? '<small>This address is no device in Stratum, so its messages are not kept. Add the device.</small>' : '—')]));
    return read+list+(found.length > FIRST ? `<p class="sensor-note"><button type="button" data-every>${every ? 'Show fewer' : `Show all ${formatCount(found.length)} devices`}</button></p>` : '')
      +(more ? `<p class="sensor-note">${formatCount(more)} more sender${more===1 ? ' is' : 's are'} not listed by address.</p>` : '');
  }

  function render(data,features,lines) {
    const [badge,label] = states[data.state] || ['stale',data.state];
    const problems = data.problems.length ? `<section class="panel sensor-problems"><div class="panel-title"><h2>Needs attention</h2></div><ul>${data.problems.map(p =>
      `<li><span class="badge ${p.severity==='high' ? 'error' : 'partial'}">${p.severity==='high' ? 'High' : 'Medium'}</span><span>${esc(p.text)}.</span></li>`).join('')}</ul></section>` : '';
    const updated = data.update && !['current','unknown'].includes(data.update) ? esc(data.update_note || 'Update pending') : data.update==='current' ? 'Up to date' : '';
    const refused = data.heard.devices.filter(d => d.sends.some(x => x.problem)).length;
    const views = {
      '':() => `${problems}
      <section class="panel"><div class="panel-title"><h2>System status</h2>${data.fresh ? '<span class="sensor-live">Live, reported '+esc(ago(data.reported))+'</span>' : ''}</div>${system(data)}${online(data)}</section>
      <section class="panel"><div class="panel-title"><h2>Jobs</h2></div>${jobs(data)}</section>
      <section class="panel"><div class="panel-title"><h2>Last 24 hours</h2></div>${charts(data)}</section>
      <section class="panel"><div class="panel-title"><h2>Software</h2></div>${historyView.facts([['Version',esc(data.version || '—'),updated],['Runs on',esc(runtimes[data.runtime] || data.runtime || '—')],
        data.certificate_expires && ['Certificate valid until',esc(day(data.certificate_expires)),'renews by itself']])}</section>${connectorWeb.html(data)}`,
      activity:() => `<section class="panel"><div class="panel-title"><h2>What happened</h2><small class="muted">Last 30 days</small></div>${data.log.length ? log(data.log)
        : '<p class="sensor-note">Nothing yet. Outages, restarts, updates and problems show up here.</p>'}</section>
      <section class="panel"><div class="panel-title"><h2>Logs kept during an outage</h2></div>${kept(data)}</section>`,
      devices:() => `<section class="panel sensor-heard"><div class="panel-title"><h2>What it receives</h2></div>${carried(data)}${hears(data)}</section>`,
      features:() => connectorFeatures.html(features,data.site),
      logs:() => connectorSelf.html(lines)};
    return `<div class="sensor-head"><button type="button" class="cell-link" data-back>${icon('left')}All Stratum Relays</button>
        <div class="sensor-name">${sensorLogo()}<h2>${esc(data.name)}</h2><span class="badge ${badge}">${label}</span>${preview() ? '' : `<span class="row-actions">${data.restart?.software && !data.leaving ? `<button type="button" data-restart${data.restart.order?.open ? ' disabled' : ''}>Restart</button>` : ''}<button type="button" data-manage>Manage</button>${data.leaving ? '' : '<button type="button" data-remove>Remove</button>'}</span>`}</div>
        <p>${esc(data.site)}${data.address ? ' · <span class="mono">'+esc(data.address)+'</span>' : ''} · ${data.state==='connected' ? data.connected_since ? 'connected since '+esc(date(data.connected_since)) : 'connected' : data.last_seen ? 'last seen '+esc(ago(data.last_seen)) : 'never connected'}</p></div>${data.leaving ? '<p class="alert info" role="status">It is being removed: it finishes its work and stops, at the latest after 10 minutes.</p>' : connectorSelf.told(data)}
      <div class="segmented sensor-tabs" role="group" aria-label="What to show">${Object.entries(tabs).map(([key,name]) =>
        `<button type="button" data-tab="${key}" aria-pressed="${key===shown}">${name}${key==='' && data.problems.length ? `<small title="Problems">${data.problems.length}</small>` : key==='devices' && refused ? `<small title="Devices with a problem">${refused}</small>` : ''}</button>`).join('')}</div>
      ${views[shown]()}`;
  }

  // Draws the open sensor, or answers false so that connectors.js draws the list.
  async function page(root,current) {
    if (!opened) return false;
    const id = opened, tab = shown;
    let data, features = [], lines = null;
    try { data = await api('connectors/'+encodeURIComponent(id)+'/health') }
    catch (error) {
      if (!current()) return true;
      if (!/unavailable/.test(error.message)) throw error;
      opened = shown = ''; // removed, or a link from another organization
      writeRoute();
      return false;
    }
    if (tab==='features' && data) features = await connectorFeatures.load(data.site);
    if (tab==='logs' && data) lines = await connectorSelf.load(id);
    // Another sensor or tab may have been opened meanwhile: that one draws the page.
    if (!current() || !data || id!==opened || tab!==shown) return true;
    $('create').hidden = true;
    const html = render(data,features,lines);
    if (root.key !== html || !root.children.length) {
      const focus = root.contains(document.activeElement) && ['data-back','data-manage','data-every','data-go','data-tab','data-restart','data-older'].map(a => document.activeElement.hasAttribute(a) && `[${a}="${document.activeElement.getAttribute(a)}"]`).find(Boolean);
      const typed = document.activeElement?.id==='line-find' && document.activeElement, typing = typed && [typed.selectionStart,typed.selectionEnd];
      root.key = html;
      root.innerHTML = `<div class="connectors-page sensor-page">${html}</div>`;
      for (const [key,name] of figures) {
        const points = data.history.points.filter(p => p[key] != null);
        const chart = root.querySelector(`[data-chart="${key}"] .hist-chart`);
        if (chart) historyView.hover(chart,points,data.history,p => [[name,percent(p[key])]]);
      }
      for (const [key,name] of [['lines','Messages'],['polls','Readings']]) {
        const chart = root.querySelector(`[data-chart="${key}"] .hist-chart`);
        if (chart) historyView.hover(chart,data.traffic.points,data.traffic,p => [[name,formatCount(p[key])]]);
      }
      if (focus) root.querySelector(focus)?.focus();
      if (typing) { const box = root.querySelector('#line-find'); box?.focus(); box?.setSelectionRange(...typing) }
    }
    // The pages of a site open on the site this sensor is at.
    const go = page => { chooseSite(data.site); navigate(page) };
    const again = () => page(root,current).catch(() => {});
    root.onchange = e => { if (e.target.id==='line-level') connectorSelf.changed(e.target,again) };
    root.oninput = e => { if (e.target.id==='line-find') connectorSelf.changed(e.target,again) };
    root.onclick = e => {
      if (e.target.closest('[data-back]')) return open('');
      const tab = e.target.closest('[data-tab]');
      if (tab) return open(opened,tab.dataset.tab);
      if (connectorFeatures.clicked(e.target,features,go)) return;
      if (lines && connectorSelf.clicked(e.target,lines,again)) return;
      const earlier = e.target.closest('[data-log-before]');
      if (earlier) { connectorSelf.before(id,Number(earlier.dataset.logBefore)); return open(id,'logs') }
      if (e.target.closest('[data-restart]')) return connectorSelf.restart(data,again);
      if (connectorWeb.clicked(e.target,data,again)) return;
      if (e.target.closest('[data-remove]')) return connectorSelf.remove(id,again).catch(error => { e.target.closest('button').title = error.message });
      if (e.target.closest('[data-every]')) { every = !every; return page(root,current) }
      const device = e.target.closest('[data-device]');
      if (device && devices.some(d => d.id===device.dataset.device)) return inspect(device.dataset.device);
      const job = e.target.closest('[data-go]');
      if (job) return go(job.dataset.go);
      if (e.target.closest('[data-manage]')) manageConnectors(locations.find(s => s.name===data.site));
    };
    return true;
  }
  function open(id,tab='') {
    const same = id===opened;
    choose(id,tab);
    writeRoute(true);
    window.render();
    if (!same) window.scrollTo(0,0);
  }
  // From the address. 'all' is in links from before this list had every site.
  function choose(id,tab='') {
    if (id!==opened) every = false;
    opened = id==='all' ? '' : id;
    shown = opened && Object.hasOwn(tabs,tab) ? tab : '';
  }
  return {page, open, log, choose, current:() => opened, tab:() => shown};
})();
