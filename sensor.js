'use strict';

// Overview › Connectors › one of them: how its computer is doing right now, what is
// wrong, and whether each of its jobs runs and receives anything
// (GET /connectors/{id}/health, connector_health.py). connectors.js opens it with the
// "box" key of the address, so a reload, a shared link and Back work. The page is read
// again with every refresh of the console; the sensor itself reports every 15 seconds.
const sensorView = (() => {
  const esc = escapeText;
  const states = {connected:['online','Connected'], offline:['error','Offline']};
  const jobStates = {running:['online','Running'], quiet:['stale','Nothing lately'], waiting:['pending','Waiting'], problem:['error','Problem'], offline:['stale','Offline'], standby:['pending','Standby']};
  const runtimes = {docker:'Docker', windows:'Windows', native:'Linux service'};
  const figures = [['cpu','Processor'],['memory','Memory'],['disk','Disk']];
  let opened = ''; // a sensor's id, or 'all' for the list of every site (connectors.js)
  let from = '';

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
    if (!s) return `<p class="sensor-note">${data.state==='connected' ? 'No system figures have arrived yet. A sensor on an older version starts to send them after its next update.' : 'It has not reported any system figures yet.'}</p>`;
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
    if (!spool) rows.push(data.system ? 'This sensor does not receive logs, or its version does not keep them during an outage yet.' : 'Not reported yet.');
    else if (spool.messages) rows.push(`<b>${formatCount(spool.messages)}</b> log messages wait on the sensor, from ${esc(date(spool.oldest))} to ${esc(date(spool.newest))}. They use ${size(spool.bytes || 0)}${spool.limit ? ' of '+size(spool.limit) : ''} and are sent, oldest first, while it is connected.`);
    else rows.push(`Nothing is waiting. When the internet drops, logs are kept on the sensor, encrypted so that only this server can read them${spool.limit ? `, up to ${size(spool.limit)} or 14 days` : ''}.`);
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

  function render(data) {
    const [badge,label] = states[data.state] || ['stale',data.state];
    const problems = data.problems.length ? `<section class="panel sensor-problems"><div class="panel-title"><h2>Needs attention</h2></div><ul>${data.problems.map(p =>
      `<li><span class="badge ${p.severity==='high' ? 'error' : 'partial'}">${p.severity==='high' ? 'High' : 'Medium'}</span><span>${esc(p.text)}.</span></li>`).join('')}</ul></section>` : '';
    const updated = data.update && !['current','unknown'].includes(data.update) ? esc(data.update_note || 'Update pending') : data.update==='current' ? 'Up to date' : '';
    return `<div class="sensor-head"><button type="button" class="cell-link" data-back>${icon('left')}${from ? 'All sites' : 'All at this site'}</button>
        <div class="sensor-name">${sensorLogo()}<h2>${esc(data.name)}</h2><span class="badge ${badge}">${label}</span>${preview() ? '' : '<button type="button" data-manage>Manage</button>'}</div>
        <p>${esc(data.site)}${data.address ? ' · <span class="mono">'+esc(data.address)+'</span>' : ''} · ${data.state==='connected' ? data.connected_since ? 'connected since '+esc(date(data.connected_since)) : 'connected' : data.last_seen ? 'last seen '+esc(ago(data.last_seen)) : 'never connected'}</p></div>
      ${problems}
      <section class="panel"><div class="panel-title"><h2>System status</h2>${data.fresh ? '<span class="sensor-live">Live, reported '+esc(ago(data.reported))+'</span>' : ''}</div>${system(data)}</section>
      <section class="panel"><div class="panel-title"><h2>Jobs</h2></div>${jobs(data)}</section>
      <section class="panel"><div class="panel-title"><h2>Last 24 hours</h2></div>${charts(data)}</section>
      <section class="panel"><div class="panel-title"><h2>Logs kept during an outage</h2></div>${kept(data)}</section>
      <section class="panel"><div class="panel-title"><h2>Software</h2></div>${historyView.facts([['Version',esc(data.version || '—'),updated],['Runs on',esc(runtimes[data.runtime] || data.runtime || '—')],
        data.certificate_expires && ['Certificate valid until',esc(day(data.certificate_expires)),'renews by itself']])}</section>`;
  }

  // Draws the open sensor, or answers false so that connectors.js draws the list.
  async function page(root,current) {
    if (!opened || opened==='all') return false;
    let data;
    try { data = await api('connectors/'+encodeURIComponent(opened)+'/health') }
    catch (error) {
      if (!current()) return true;
      if (!/unavailable/.test(error.message)) throw error;
      opened = ''; // removed, or a link from another organization
      writeRoute();
      return false;
    }
    if (!current() || !data) return true;
    $('create').hidden = true;
    const html = render(data);
    if (root.key !== html || !root.children.length) {
      const focus = root.contains(document.activeElement) && ['data-back','data-manage','data-go'].map(a => document.activeElement.hasAttribute(a) && `[${a}${a==='data-go' ? `="${document.activeElement.dataset.go}"` : ''}]`).find(Boolean);
      root.key = html;
      root.innerHTML = `<div class="connectors-page sensor-page">${html}</div>`;
      for (const [key,name] of figures) {
        const points = data.history.points.filter(p => p[key] != null);
        historyView.hover(root.querySelector(`[data-chart="${key}"] .hist-chart`),points,data.history,p => [[name,percent(p[key])]]);
      }
      if (focus) root.querySelector(focus)?.focus();
    }
    root.onclick = e => {
      if (e.target.closest('[data-back]')) return open(from);
      const go = e.target.closest('[data-go]');
      if (go) return navigate(go.dataset.go);
      if (e.target.closest('[data-manage]')) manageConnectors(locations.find(s => s.name===data.site));
    };
    return true;
  }
  function open(id) {
    from = opened==='all' ? 'all' : '';
    opened = id;
    writeRoute(true);
    window.render();
    window.scrollTo(0,0);
  }
  return {page, open, current:() => opened, choose:id => { opened = id }};
})();
