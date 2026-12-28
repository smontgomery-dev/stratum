'use strict';

// Monitor › History: the site's ports, devices and clients over days, months and
// years (history.py). Also the traffic chart of one port in the device panel, and
// Settings › History, where a platform administrator chooses how long all of it is kept.
const historyView = (() => {
  const esc = escapeText, W = 1000, DAY = 86400;
  const periods = [[24,'24 hours'],[168,'7 days'],[720,'30 days'],[2160,'90 days'],[8760,'1 year'],[17520,'2 years'],[43920,'5 years']];
  const tabs = {interfaces:'Interfaces',devices:'Devices',clients:'Clients'};
  const sorts = {traffic:'Traffic',average:'Average use',peak:'Highest use'};
  const state = {replay:false,tab:'interfaces',hours:168,end:0,sort:'traffic',query:'',open:null,level:'avg'};
  const portState = {hours:168};
  let shown = null, drawn = '';

  // ------------------------------------------------------------ words
  const scaled = (n,units,step) => {
    let i = 0;
    while (n >= step && i < units.length-1) { n /= step; i++ }
    return (i ? n.toFixed(n < 10 ? 1 : 0) : Math.round(n))+' '+units[i];
  };
  const rate = n => n==null ? '—' : scaled(n,['bps','Kbps','Mbps','Gbps','Tbps'],1000);
  const bytes = n => n==null ? '—' : scaled(n,['B','KB','MB','GB','TB','PB'],1000);
  const share = n => n==null ? '—' : (n===100 ? '100' : Number(n.toFixed(2)))+'%';
  const plain = (unit,by=1) => n => n==null ? '—' : Number(n*by).toLocaleString([],{maximumFractionDigits:1})+unit;
  // name: title, unit, the top of the chart where there is a fixed one, and a factor.
  const figures = {
    cpu:['Processor','%',100],memory:['Memory','%',100],disk:['Disk','%',100],sessions:['Sessions',''],tunnels:['VPN tunnels',''],
    remote_users:['Remote users',''],clients:['Clients',''],aps:['Access points',''],learned:['Learned addresses',''],
    machines:['Running virtual machines',''],ports_up:['Ports up',''],load:['UPS load','%',100],charge:['Battery charge','%',100],
    watts:['Power',' W'],runtime:['Battery runtime',' min',0,1/60],battery_temp:['Battery temperature',' °C'],in_volts:['Input voltage',' V'],poe:['Power over Ethernet',' W']
  };
  const reading = name => plain(figures[name][1],figures[name][3]);
  // A daily row is a UTC day, so its date must not shift with the reader's time zone.
  const moment = (at,options,step) => new Date(at*1000).toLocaleString([],step >= DAY ? {...options,timeZone:'UTC'} : options);
  function tick(at,range) {
    const span = range.end-range.start;
    return moment(at,span <= 90000 ? {hour:'numeric',minute:'2-digit'} : span <= 4*DAY ? {weekday:'short',hour:'numeric'}
      : span <= 200*DAY ? {month:'short',day:'numeric'} : {month:'short',year:'numeric'},range.step);
  }
  function during(at,step) {
    const dated = {year:'numeric',month:'short',day:'numeric'};
    if (step < DAY) return moment(at,{month:'short',day:'numeric',hour:'numeric',minute:'2-digit'},step);
    return moment(at,dated,step)+(step > DAY ? ' to '+moment(at+step-DAY,dated,step) : '');
  }
  const each = step => step < 3600 ? `${step/60} minutes` : step < DAY ? step===3600 ? 'hour' : `${step/3600} hours` : step===DAY ? 'day (UTC)' : `${step/DAY} days`;

  // ------------------------------------------------------------ reading
  // Long periods are heavy to add up and change slowly: an answer is used for some
  // minutes, while the page itself is drawn again every few seconds.
  const held = new Map();
  async function read(path) {
    const key = tenant+'|'+path, old = held.get(key);
    if (old && Date.now()-old.at < 300000) return old.answer;
    const answer = api(path);
    held.set(key,{at:Date.now(),answer});
    if (held.size > 40) held.delete(held.keys().next().value);
    try { return await answer }
    catch (error) { held.delete(key); throw error }
  }
  const query = (path,values) => path+'?'+new URLSearchParams(Object.entries(values).filter(([,v]) => v));

  // ------------------------------------------------------------ charts
  function ceiling(top,least) {
    const unit = 10**Math.floor(Math.log10(Math.max(least,top)));
    return [1,1.5,2,3,4,5,7.5,10].map(n => n*unit).find(n => n >= top) || top;
  }
  // lines: [{key,name,tone}], one unit and one axis. band: [lowest key, highest key].
  function chart(points,range,{title,lines,format,top,band,height=150}) {
    const {start,end,step} = range, x = at => Math.min(W,Math.max(0,(at+step/2-start)/(end-start)*W)).toFixed(1);
    const keys = [...lines.map(l => l.key),...(band ? [band[1]] : [])];
    const high = top || ceiling(points.reduce((n,p) => Math.max(n,...keys.map(k => p[k] || 0)),0),format===rate ? 1000 : 1);
    const y = v => (100-Math.min(1,v/high)*97).toFixed(2);
    // A gap in polling stays a gap in the line.
    const runs = points.reduce((list,p,i) => {
      if (i && p.at-points[i-1].at <= step*1.5) list.at(-1).push(p); else list.push([p]);
      return list;
    },[]);
    const line = key => runs.map(r => 'M'+r.map(p => x(p.at)+' '+y(p[key] || 0)).join('L')+(r.length===1 ? 'h1' : '')).join('');
    const area = band ? runs.filter(r => r.length > 1).map(r => 'M'+r.map(p => x(p.at)+' '+y(p[band[1]] || 0)).join('L')+'L'+[...r].reverse().map(p => x(p.at)+' '+y(p[band[0]] || 0)).join('L')+'Z').join('') : '';
    const legend = lines.length > 1 ? `<div class="vm-legend">${lines.map(l => `<span><i class="${l.tone}"></i>${l.name}</span>`).join('')}</div>` : '';
    return `<div class="net-charts hist-chart" tabindex="0" role="group" aria-label="${esc(title)} over time. Use the arrow keys to read values.">${legend}
      <div class="net-area" style="height:${height}px"><span class="net-top">${format(high)}</span>
        <svg viewBox="0 0 ${W} 100" preserveAspectRatio="none" aria-hidden="true"><path class="net-grid" d="M0 .5H${W}M0 50H${W}M0 99.5H${W}"/>
        ${area ? `<path class="net-band" d="${area}"/>` : ''}${lines.map(l => `<path class="net-line ${l.tone==='in' ? 'vm-in' : ''}" d="${line(l.key)}"/>`).join('')}</svg></div>
      <div class="net-axis">${[0,.25,.5,.75,1].map(f => `<span>${esc(tick(start+f*(end-start),range))}</span>`).join('')}</div>
      <div class="net-cursor" hidden></div><div class="net-tip" role="status" hidden></div></div>`;
  }
  // Pointer and arrow keys read one step of a chart. told(point) gives [name, value] pairs.
  function hover(box,points,range,told) {
    if (!box || !points.length) return;
    const tip = box.querySelector('.net-tip'), cursor = box.querySelector('.net-cursor'), area = box.querySelector('.net-area');
    const {start,end,step} = range;
    let at = null;
    const show = i => {
      at = Math.max(0,Math.min(points.length-1,i));
      const p = points[at], left = area.offsetLeft+area.offsetWidth*Math.max(0,Math.min(1,(p.at+step/2-start)/(end-start)));
      cursor.hidden = tip.hidden = false;
      cursor.style.left = left+'px';
      tip.innerHTML = `<b>${esc(during(p.at,step))}</b>${told(p).map(([k,v]) => `<span>${k} <b>${v}</b></span>`).join('')}`;
      tip.style.left = Math.max(8,Math.min(box.offsetWidth-tip.offsetWidth-8,left > box.offsetWidth/2 ? left-tip.offsetWidth-12 : left+12))+'px';
    };
    const hide = () => { cursor.hidden = tip.hidden = true; at = null };
    box.onpointermove = e => {
      const r = area.getBoundingClientRect(), t = start+(e.clientX-r.left)/r.width*(end-start)-step/2;
      show(points.reduce((best,p,i) => Math.abs(p.at-t) < Math.abs(points[best].at-t) ? i : best,0));
    };
    box.onpointerleave = box.onblur = hide;
    box.onkeydown = e => {
      if (e.key==='Escape') return hide();
      const by = {ArrowLeft:-1,ArrowRight:1}[e.key];
      if (by) { e.preventDefault(); show((at ?? points.length)+by) }
    };
  }
  // Answered and failed polls, in at most 96 cells. Nothing recorded is not "up".
  function pollBar(data) {
    const cells = Math.min(96,Math.max(1,Math.round((data.end-data.start)/data.step))), width = (data.end-data.start)/cells;
    const sums = Array.from({length:cells},() => ({online:0,partial:0,error:0}));
    for (const p of data.polls) {
      const cell = sums[Math.min(cells-1,Math.max(0,Math.floor((p.at-data.start)/width)))];
      for (const k in cell) cell[k] += p[k];
    }
    return `<div class="wan-bar" role="img" aria-label="${share(data.availability)} of polls answered">${sums.map((c,i) => {
      const all = c.online+c.partial+c.error;
      const tone = !all ? 'none' : c.error ? 'down' : c.partial ? 'slow' : '';
      const text = !all ? 'No polls recorded' : c.error ? `${formatCount(c.error)} of ${formatCount(all)} polls failed` : c.partial ? `${formatCount(c.partial)} of ${formatCount(all)} polls partly answered` : 'Every poll answered';
      return `<i${tone ? ` class="${tone}"` : ''} title="${esc(tick(data.start+i*width,data)+' · '+text)}"></i>`;
    }).join('')}</div><div class="wan-axis"><span>${esc(tick(data.start,data))}</span><span class="wan-key"><span style="--key:var(--green)">Answered</span><span style="--key:var(--yellow)">Partly</span><span style="--key:var(--red)">Failed</span><span class="none">No data</span></span><span>${esc(tick(data.end,data))}</span></div>`;
  }
  const spans = (list,hours) => `<div class="segmented" role="group" aria-label="Period">${list.map(([h,t]) => `<button type="button" data-hours="${h}" aria-pressed="${h===hours}">${t}</button>`).join('')}</div>`;
  const facts = rows => `<dl class="net-facts">${rows.filter(Boolean).map(([k,v,more]) => `<div><dt>${k}</dt><dd>${v}${more ? ` <small>${more}</small>` : ''}</dd></div>`).join('')}</dl>`;

  // ------------------------------------------------------------ traffic of one port
  const levels = {avg:'Average',max:'Highest'};
  function portTraffic(data,level) {
    const s = data.summary, peak = level==='max' ? '_max' : '';
    if (!s) return '';
    const use = v => s.speed ? `${(100*v/s.speed).toFixed(v/s.speed < .1 ? 1 : 0)}%` : '';
    return facts([
      ['Received',bytes(s.rx_bytes),`average ${rate(s.rx)}`],['Sent',bytes(s.tx_bytes),`average ${rate(s.tx)}`],
      ['Highest in / out',`${rate(s.rx_max)} / ${rate(s.tx_max)}`,s.speed ? `${use(Math.max(s.rx_max,s.tx_max))} of ${rate(s.speed)}` : ''],
      ['95th percentile in / out',`${rate(s.rx_p95)} / ${rate(s.tx_p95)}`],
      s.up!=null && ['Link up',share(s.up)]
    ])+chart(data.points,data,{title:data.port+' traffic',format:rate,lines:[{key:'tx'+peak,name:'Out',tone:'out'},{key:'rx'+peak,name:'In',tone:'in'}]})
      +`<p class="net-note">${level==='max' ? 'The highest poll' : 'The average'} per ${each(data.step)}. Totals are worked out from the rate at each poll.</p>`;
  }
  const portHover = (root,data) => hover(root.querySelector('.hist-chart'),data.points,data,p => [['Out',rate(p.tx)],['Highest out',rate(p.tx_max)],['In',rate(p.rx)],['Highest in',rate(p.rx_max)]]);
  const portPath = (device,port,hours,end=0) => query(`devices/${encodeURIComponent(device)}/long-history/port`,{port,hours,end});

  // In the device panel, under the link history of the selected port.
  async function port(box,d,name,live) {
    if (!box || preview()) return;
    const hours = portState.hours, wanted = [d.id,name,hours].join('|');
    box.dataset.wanted = wanted;
    try {
      const data = await read(portPath(d.id,name,hours));
      if (!box.isConnected || box.dataset.wanted!==wanted) return;
      // Most switches do not report how much a port carries: then there is no chart.
      if (!data.summary && !live) { box.replaceChildren(); return }
      box.innerHTML = `<div class="port-caption"><b>Traffic</b>${spans(periods.slice(0,5),hours)}</div>${portTraffic(data,'avg') || '<p class="net-quiet">No traffic recorded in this period.</p>'}`;
      portHover(box,data);
      box.querySelectorAll('[data-hours]').forEach(b => { b.onclick = () => { portState.hours = Number(b.dataset.hours); port(box,d,name,live) } });
    } catch (error) {
      if (box.isConnected && box.dataset.wanted===wanted) box.innerHTML = `<p class="net-quiet">Traffic history could not be read: ${esc(error.message)}</p>`;
    }
  }

  // ------------------------------------------------------------ the page
  const table = (head,rows) => `<div class="table-scroll"><table class="hist-table"><thead><tr>${head.map(h => `<th>${h}</th>`).join('')}</tr></thead><tbody>${rows.map(r => `<tr>${r.map(c => `<td>${c}</td>`).join('')}</tr>`).join('')}</tbody></table></div>`;
  const meter = (n,top,text) => `<span class="vm-rate"><b>${text}</b><span class="ups-bar"><i style="width:${top ? Math.max(n ? 2 : 0,Math.min(100,100*n/top)) : 0}%"></i></span></span>`;
  const matches = words => !state.query || words.filter(Boolean).join(' ').toLowerCase().includes(state.query.toLowerCase());
  const change = n => n==null ? '<span class="net-quiet">—</span>' : n===0 ? 'Same' : `${n > 0 ? '+' : '−'}${formatCount(Math.abs(n))}%`;
  const openButton = (kind,id,port,title,sub) => `<button type="button" class="link hist-open" data-open="${kind}" data-id="${esc(id)}" data-port="${esc(port)}">${esc(title)}</button>${sub ? `<small>${esc(sub)}</small>` : ''}`;

  function interfacesTab(data) {
    const rows = data.interfaces.filter(p => matches([p.port,p.device_name,p.description,p.neighbor]));
    if (!data.count) return empty('activity','No port traffic in this period','Traffic is recorded for devices that report port rates: Catalyst switches over RESTCONF, FortiSwitch, firewalls read over SNMP and virtual hosts. It is recorded from the first poll after this version was installed, plus the polls that were still stored.');
    const top = Math.max(1,...rows.map(p => p.rx_bytes+p.tx_bytes));
    return table(['Port','Device','Traffic','In','Out','Average use','Highest use','Change'],rows.map(p => [
      openButton('port',p.device,p.port,p.port,p.description || (p.neighbor ? 'to '+p.neighbor : '')),esc(p.device_name),
      meter(p.rx_bytes+p.tx_bytes,top,bytes(p.rx_bytes+p.tx_bytes)),
      `${rate(p.rx)}<small>highest ${rate(p.rx_max)}</small>`,`${rate(p.tx)}<small>highest ${rate(p.tx_max)}</small>`,
      p.use==null ? '—' : p.use+'%',p.use_max==null ? '—' : p.use_max+'%',change(p.change)]))
      +`<p class="net-note">${data.count > data.interfaces.length ? `The first ${formatCount(data.interfaces.length)} of ${formatCount(data.count)} ports with traffic. ` : ''}${state.hours <= 2208 ? 'Change compares the average rate with the period of the same length before it.' : ''}</p>`;
  }
  function devicesTab(data) {
    const rows = data.devices.filter(d => matches([d.name,platforms[d.platform]]));
    if (!data.devices.length) return empty('activity','No polls in this period','Choose a later period, or wait for the next polls to be added up. That happens every 15 minutes.');
    const cell = (d,k) => { const f = d.figures[k]; return f ? `${reading(k)(f.avg)}<small>highest ${reading(k)(f.max)}</small>` : '—' };
    return table(['Device','Polls answered','Failed','Processor','Memory','Clients'],rows.map(d => [
      openButton('device',d.id,'',d.name,platforms[d.platform]),share(d.availability),formatCount(d.failed),cell(d,'cpu'),cell(d,'memory'),cell(d,'clients')]))
      +'<p class="net-note">Polls answered is the share of polls the device replied to. A failed poll can also mean that the path to the device was down.</p>';
  }
  const who = c => c.name || (c.kind==='shared' ? `${c.clients || 'Several'} clients` : c.ip || c.mac || 'Unknown client');
  function clientsTab(data) {
    const rows = data.clients.filter(c => matches([who(c),c.ip,c.mac,c.device_name]));
    if (!data.client_count) return empty('activity','No client traffic in this period','Client traffic is measured on switches that report traffic per port and on Catalyst 9800 controllers.');
    const top = Math.max(1,...rows.map(c => c.rx+c.tx));
    return facts([['Clients',formatCount(data.client_count)],['Downloaded',bytes(data.total.tx)],['Uploaded',bytes(data.total.rx)]])
      +chart(data.timeline,data,{title:'Client traffic',format:bytes,lines:[{key:'tx',name:'Download',tone:'out'},{key:'rx',name:'Upload',tone:'in'}]})
      +`<p class="net-note">Bytes per ${each(data.step)}, all clients together.</p>`
      +table(['Client','Last seen on','Traffic','Download','Upload'],rows.map(c => [
        openButton('client',c.id,'',who(c),[c.ip,c.mac].filter(v => v && v!==who(c)).join(' · ')),c.device_name ? `${esc(c.device_name)}<small>${esc(c.port || c.ap || '')}</small>` : '—',
        meter(c.rx+c.tx,top,bytes(c.rx+c.tx)),bytes(c.tx),bytes(c.rx)]))
      +(data.client_count > data.clients.length ? `<p class="net-note">The ${formatCount(data.clients.length)} clients with the most traffic of ${formatCount(data.client_count)}.</p>` : '');
  }

  function deviceBody(data) {
    const total = data.polls.reduce((n,p) => n+p.online+p.partial+p.error,0);
    if (!total) return empty('activity','No polls in this period','Choose another period.');
    const names = Object.keys(data.series).filter(n => figures[n]);
    const flow = data.series.device_rx && data.series.device_tx;
    return `<div class="hist-block">${facts([['Polls answered',share(data.availability)],['Polls',formatCount(total)],['Failed',formatCount(data.polls.reduce((n,p) => n+p.error,0))]])}<div class="hist-bar">${pollBar(data)}</div></div>
      <div class="hist-grid">${names.map(n => `<div data-figure="${n}"><h3>${figures[n][0]}</h3>${chart(data.series[n],data,{title:figures[n][0],format:reading(n),top:figures[n][2],band:['min','max'],lines:[{key:'avg',name:'Average',tone:'out'}],height:96})}</div>`).join('')}
      ${flow ? `<div data-figure="flow"><h3>Traffic</h3>${chart(flowPoints(data),data,{title:'Traffic',format:rate,lines:[{key:'tx',name:'Out',tone:'out'},{key:'rx',name:'In',tone:'in'}],height:96})}</div>` : ''}</div>
      <p class="net-note">Lines are the average per ${each(data.step)}. The shaded band runs from the lowest to the highest reading.</p>
      ${data.ports.length ? `<h3 class="net-sub">Ports with traffic</h3>${table(['Port','Traffic','In','Out','Speed'],data.ports.slice(0,100).map(p => [openButton('port',data.id,p.port,p.port),
        meter(p.rx_bytes+p.tx_bytes,data.ports[0].rx_bytes+data.ports[0].tx_bytes,bytes(p.rx_bytes+p.tx_bytes)),`${rate(p.rx)}<small>highest ${rate(p.rx_max)}</small>`,`${rate(p.tx)}<small>highest ${rate(p.tx_max)}</small>`,p.speed ? rate(p.speed) : '—']))}` : ''}`;
  }
  function flowPoints(data) {
    const out = new Map(data.series.device_tx.map(p => [p.at,p.avg]));
    return data.series.device_rx.map(p => ({at:p.at,rx:p.avg,tx:out.get(p.at) || 0}));
  }

  // ------------------------------------------------------------ CSV
  // A cell that starts like a formula would run in a spreadsheet: names come from devices.
  const cell = v => { const s = String(v ?? ''); return `"${(typeof v!=='number' && /^[=+\-@\t\r]/.test(s) ? "'"+s : s).replaceAll('"','""')}"` };
  const iso = at => new Date(at*1000).toISOString();
  function csv() {
    const {data,kind} = shown;
    const rows = kind==='port' ? [['time','in_bps','out_bps','highest_in_bps','highest_out_bps'],...data.points.map(p => [iso(p.at),p.rx,p.tx,p.rx_max,p.tx_max])]
      : kind==='client' ? [['time','upload_bytes','download_bytes'],...data.points.map(p => [iso(p.at),p.rx,p.tx])]
      : kind==='device' ? [['time','figure','average','lowest','highest'],...data.polls.flatMap(p => ['online','partial','error'].map(k => [iso(p.at),'polls '+k,p[k],'',''])),
        ...Object.entries(data.series).flatMap(([n,list]) => list.map(p => [iso(p.at),n,p.avg,p.min,p.max]))]
      : kind==='interfaces' ? [['device','port','description','in_bytes','out_bytes','average_in_bps','average_out_bps','highest_in_bps','highest_out_bps','speed_bps','change_pct'],
        ...data.interfaces.map(p => [p.device_name,p.port,p.description,p.rx_bytes,p.tx_bytes,p.rx,p.tx,p.rx_max,p.tx_max,p.speed,p.change])]
      : kind==='devices' ? [['device','platform','polls','failed','answered_pct','average_cpu','highest_cpu','average_memory','highest_memory'],
        ...data.devices.map(d => [d.name,d.platform,d.polls,d.failed,d.availability,d.figures.cpu?.avg,d.figures.cpu?.max,d.figures.memory?.avg,d.figures.memory?.max])]
      : [['client','ip','mac','device','upload_bytes','download_bytes'],...data.clients.map(c => [who(c),c.ip,c.mac,c.device_name,c.rx,c.tx])];
    const link = document.createElement('a');
    link.href = URL.createObjectURL(new Blob(['\ufeff'+rows.map(r => r.map(cell).join(',')).join('\r\n')],{type:'text/csv'}));
    link.download = `history-${kind}-${iso(data.start).slice(0,10)}-to-${iso(data.end).slice(0,10)}.csv`;
    link.click();
    setTimeout(() => URL.revokeObjectURL(link.href),1000);
  }

  // ------------------------------------------------------------ drawing
  function path() {
    const {tab,hours,end,sort,open} = state, site = $('site').value;
    if (open?.kind==='port') return portPath(open.id,open.port,hours,end);
    if (open?.kind==='device') return query(`devices/${encodeURIComponent(open.id)}/long-history`,{hours,end});
    if (open?.kind==='client') return query('history/client',{client:open.id,site,hours,end});
    return query('history/'+tab,{site,hours,end,...(tab==='interfaces' ? {sort,limit:100} : tab==='clients' ? {limit:50} : {})});
  }
  function title(data) {
    const o = state.open;
    return o.kind==='port' ? `${data.port} on ${data.name}` : o.kind==='device' ? data.name : o.title;
  }
  function content(data) {
    const o = state.open;
    if (o?.kind==='port') return portTraffic(data,state.level) || empty('activity','No traffic in this period','Choose another period. A port only has a chart if its device reports how much it carries.');
    if (o?.kind==='device') return deviceBody(data);
    if (!o && state.tab==='interfaces' && state.replay && data.count) return '<div data-race></div>';
    if (o?.kind==='client') return data.points.length ? facts([['Downloaded',bytes(data.points.reduce((n,p) => n+p.tx,0))],['Uploaded',bytes(data.points.reduce((n,p) => n+p.rx,0))]])
      +chart(data.points,data,{title:'Traffic',format:bytes,lines:[{key:'tx',name:'Download',tone:'out'},{key:'rx',name:'Upload',tone:'in'}]})+`<p class="net-note">Bytes per ${each(data.step)}.</p>`
      : empty('activity','No traffic in this period','Choose another period.');
    return {interfaces:interfacesTab,devices:devicesTab,clients:clientsTab}[state.tab](data);
  }
  function wire(root,data) {
    const again = () => { drawn = ''; showOperation() };
    const set = values => { Object.assign(state,values); again() };
    const on = (selector,run) => root.querySelectorAll(selector).forEach(b => { b.onclick = () => run(b) });
    on('[data-hours]',b => set({hours:Number(b.dataset.hours)}));
    on('[data-tab]',b => set({tab:b.dataset.tab,open:null,query:''}));
    on('[data-level]',b => set({level:b.dataset.level}));
    on('[data-back]',() => set({open:state.open.from || null}));
    on('[data-step]',b => {
      const end = (state.end || now())+Number(b.dataset.step)*state.hours*3600;
      set({end:end >= now()-60 ? 0 : Math.floor(end)});
    });
    on('[data-now]',() => set({end:0}));
    on('[data-csv]',csv);
    on('[data-replay]',() => set({replay:!state.replay}));
    const race = root.querySelector('[data-race]');
    if (race) portRace.show(race,data,{read,rate,bytes,during,path:(device,port) => portPath(device,port,state.hours,state.end)});
    on('[data-open]',b => { set({open:{kind:b.dataset.open,id:b.dataset.id,port:b.dataset.port,title:b.textContent,from:state.open}}); root.scrollIntoView({block:'nearest'}) });
    const sort = root.querySelector('#hist-sort'), search = root.querySelector('#hist-search');
    if (sort) sort.onchange = () => set({sort:sort.value});
    if (search) search.oninput = () => {
      state.query = search.value;
      const body = root.querySelector('#hist-body');
      body.innerHTML = content(data);
      wire(root,data);
    };
    if (state.open?.kind==='port') portHover(root,data);
    else if (state.open?.kind==='device') for (const box of root.querySelectorAll('[data-figure]')) {
      const n = box.dataset.figure, flow = n==='flow', value = flow ? rate : reading(n);
      hover(box.querySelector('.hist-chart'),flow ? flowPoints(data) : data.series[n],data,flow ? p => [['Out',value(p.tx)],['In',value(p.rx)]]
        : p => [['Average',value(p.avg)],['Highest',value(p.max)],['Lowest',value(p.min)]]);
    } else if (state.open?.kind==='client' || state.tab==='clients')
      hover(root.querySelector('.hist-chart'),data.points || data.timeline,data,p => [['Download',bytes(p.tx)],['Upload',bytes(p.rx)],...(p.clients ? [['Clients',formatCount(p.clients)]] : [])]);
  }
  async function page(root,current) {
    if (preview()) { root.innerHTML = demoOnly('History','It needs the Stratum server, which adds up every poll over months and years.'); return }
    const wanted = path(), scope = tenant+'|'+$('site').value;
    // Another organization or site has other devices.
    if (root.histScope!==scope && root.histScope) { state.open = null; state.query = ''; root.histScope = scope; drawn = ''; return page(root,current) }
    root.histScope = scope;
    if (!root.children.length) root.innerHTML = `<section class="panel">${empty('activity','Reading history','Adding up the period.')}</section>`;
    root.firstElementChild.setAttribute('aria-busy','true');
    let data = null, failed = '';
    try { data = await read(wanted) } catch (error) { failed = error.message }
    if (!current() || path()!==wanted) return;
    root.firstElementChild?.removeAttribute('aria-busy');
    const key = JSON.stringify([wanted,state.level,state.replay,failed,data?.stamp,data?.end]);
    if (key===drawn && root.children.length) return;
    drawn = key;
    shown = data && {data,kind:state.open?.kind || state.tab};
    const o = state.open;
    const range = data ? `${during(data.start,data.step || 3600)} to ${state.end ? during(data.end,3600) : 'now'}` : '';
    const head = o ? `<div class="hist-title"><button type="button" data-back>${icon('left')}Back</button><h2>${esc(data ? title(data) : o.title)}</h2></div>`
      : `<div class="segmented" role="group" aria-label="What to look at">${Object.entries(tabs).map(([k,v]) => `<button type="button" data-tab="${k}" aria-pressed="${k===state.tab}">${v}</button>`).join('')}</div>`;
    const tools = o?.kind==='port' ? `<div class="segmented" role="group" aria-label="Value">${Object.entries(levels).map(([k,v]) => `<button type="button" data-level="${k}" aria-pressed="${k===state.level}">${v}</button>`).join('')}</div>`
      : o ? '' : `${state.tab==='interfaces' ? `<label class="inline">Rank by <select id="hist-sort">${Object.entries(sorts).map(([k,v]) => `<option value="${k}" ${k===state.sort ? 'selected' : ''}>${v}</option>`).join('')}</select></label>` : ''}
        <input id="hist-search" type="search" aria-label="Search" placeholder="Search" value="${esc(state.query)}">`;
    root.innerHTML = `<section class="panel hist"><div class="hist-head">${head}${spans(periods,state.hours)}</div>
      <div class="hist-tools"><div class="hist-when"><button type="button" class="icon" data-step="-1" aria-label="Earlier period">${icon('left')}</button><span>${esc(range)}</span>
        <button type="button" class="icon" data-step="1" aria-label="Later period" ${state.end ? '' : 'disabled'}>${icon('right')}</button>${state.end ? '<button type="button" class="link" data-now>Back to now</button>' : ''}</div>
        <div class="hist-side">${!o && state.tab==='interfaces' && data?.count ? `<button type="button" data-replay aria-pressed="${state.replay}">${icon(state.replay ? 'close' : 'play')}${state.replay ? 'Close replay' : 'Replay'}</button>` : ''}${state.replay && !o && state.tab==='interfaces' ? '' : tools}${data ? `<button type="button" data-csv>${icon('download')}CSV</button>` : ''}</div></div>
      <div id="hist-body">${data ? content(data) : empty('warning','History is unavailable',failed)}</div></section>`;
    wire(root,data);
  }
  function open(kind,id,portName='') {
    Object.assign(state,{open:{kind,id,port:portName,title:portName},end:0});
    drawn = '';
    if ($('detail').open) $('detail').close();
    navigate('history');
  }
  document.addEventListener('click',e => {
    const b = e.target.closest('[data-device-history]');
    if (b) open('device',b.dataset.deviceHistory);
  });

  // ------------------------------------------------------------ Settings › History
  const span = days => days >= 730 ? `${Number((days/365).toFixed(1))} years` : days >= 365 ? 'a year' : days >= 60 ? `${Math.round(days/30.4)} months` : days===1 ? 'a day' : `${formatCount(Math.round(days))} days`;
  async function settings(root) {
    const draw = (data,note='') => {
      root.innerHTML = `<form class="panel hist-settings"><div class="panel-title"><h2>How long history is kept</h2></div>
        <p class="net-note">Database: ${data.external ? 'your own PostgreSQL server' : data.engine==='postgresql' ? 'the PostgreSQL that came with Stratum' : 'SQLite'}${data.database_bytes ? `, ${bytes(data.database_bytes)} in use` : ''}. ${data.external ? 'With your own server the default times are longer.' : ''}
          Changes apply to every organization, within minutes.${data.filling ? ' Stratum is still adding up the polls stored before this version. Recent days fill in shortly.' : ''}</p>
        <div class="table-scroll"><table class="hist-table"><thead><tr><th>History</th><th>Days to keep</th><th>Oldest now</th><th>Size</th></tr></thead><tbody>${data.kinds.map(k => `<tr><td><b>${esc(k.title)}</b><small>${esc(k.text)}</small></td>
          <td><input type="number" name="${k.name}" min="${k.low}" max="${k.high}" step="1" value="${k.chosen ? Math.round(k.days) : ''}" placeholder="${Math.round(k.default)}" aria-label="${esc(k.title)}: days to keep"><small>${k.chosen ? `${span(k.days)} · default ${formatCount(Math.round(k.default))}` : `default, ${span(k.default)}`} · ${formatCount(k.low)} to ${formatCount(k.high)}</small></td>
          <td>${k.oldest ? esc(day(k.oldest)) : '—'}</td><td>${k.bytes==null ? k.name==='hourly' || k.name==='daily' ? '<small>with the 5-minute rows</small>' : '—' : bytes(k.bytes)}</td></tr>`).join('')}</tbody></table></div>
        <div class="hist-save"><p role="status">${esc(note)}</p><button class="primary">Save</button></div>
        <p class="net-note">Leave a field empty for the default. A longer time cannot bring back what is already deleted. Longer times for full poll results, syslog and firewall logs need the most room.</p></form>`;
      const form = root.querySelector('form'), save = form.querySelector('.hist-save button'), status = form.querySelector('[role=status]');
      const changed = () => Object.fromEntries(data.kinds.map(k => {
        const v = form.elements[k.name].value.trim();
        return [k,v==='' ? null : Number(v)];
      }).filter(([k,v]) => v===null ? k.chosen : !k.chosen || v!==Math.round(k.days)).map(([k,v]) => [k.name,v]));
      const shorter = days => data.kinds.filter(k => k.name in days && (days[k.name] ?? k.default) < k.days);
      let sure = false;
      form.oninput = () => { sure = false; save.textContent = 'Save'; status.textContent = '' };
      form.onsubmit = async e => {
        e.preventDefault();
        const days = changed(), less = shorter(days);
        if (!Object.keys(days).length) { status.textContent = 'Nothing changed.'; return }
        if (less.length && !sure) {
          sure = true;
          status.textContent = `This deletes older history for good: ${less.map(k => `${k.title.toLowerCase()} beyond ${formatCount(Math.round(days[k.name] ?? k.default))} days`).join(', ')}.`;
          save.textContent = 'Delete older history and save';
          return;
        }
        save.disabled = true;
        try { draw(await api('settings/history',{days}),'Saved.') }
        catch (error) { status.textContent = error.message; save.disabled = false }
      };
    };
    if (preview() || !platformAdmin) { root.innerHTML = `<div class="panel">${empty('activity','History settings',preview() ? 'These settings need the Stratum server.' : 'Only a platform administrator can see and change how long history is kept.')}</div>`; return }
    root.innerHTML = `<div class="panel">${empty('sync','Loading settings','')}</div>`;
    try { draw(await api('settings/history')) }
    catch (error) { root.innerHTML = `<div class="panel">${empty('warning','Settings unavailable',error.message)}</div>` }
  }
  return {page,port,settings,chart,hover,facts};
})();
operationsPages.history = historyView.page;
