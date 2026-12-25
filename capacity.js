'use strict';

// Overview › Capacity: when uplinks, PoE budgets and DHCP ranges run out (capacity.py).
const capacityView = (() => {
  const esc = escapeText, W = 1000, DAY = 86400;
  const kinds = {'':'All',uplink:'Uplinks',poe:'PoE',dhcp:'DHCP ranges'};
  const names = {uplink:'Uplink',poe:'Power over Ethernet',dhcp:'DHCP range'};
  const state = {kind:'',query:'',open:null};
  let drawn = '';

  // ------------------------------------------------------------ words
  const number = (n,digits=0) => n.toLocaleString([],{maximumFractionDigits:digits});
  const amount = (kind,n) => {
    if (kind==='poe') return `${number(n)} W`;
    if (kind==='dhcp') return `${number(n)} addresses`;
    for (const [unit,by] of [['Tbps',1e12],['Gbps',1e9],['Mbps',1e6]]) if (n >= by) return `${number(n/by,n < 10*by ? 1 : 0)} ${unit}`;
    return `${number(n/1e3)} Kbps`;
  };
  const used = f => `${f.kind==='dhcp' ? number(f.used) : amount(f.kind,f.used)} of ${amount(f.kind,f.size)}`;
  const date = at => new Date(at*1000).toLocaleDateString([],{year:'numeric',month:'short',day:'numeric',timeZone:'UTC'});
  // The same steps as about() in capacity.py, which writes the alerts.
  const about = days => days < 1.5 ? '1 day' : days < 14 ? `${Math.round(days)} days` : days < 75 ? `${Math.round(days/7)} weeks` : `${Math.round(days/30.4)} months`;
  const left = f => f.state==='full' ? 0 : f.full_at==null ? null : Math.max(0,(f.full_at-now())/DAY);
  const share = f => Math.round(100*f.used/f.size);
  const tone = f => { const d = left(f); return d==null ? 'gray' : d <= 30 ? 'red' : d <= 90 ? 'yellow' : 'blue' };
  const weekly = f => {
    const n = 7*f.per_day/f.size*100;
    return f.state==='learning' ? '—' : Math.abs(n) < .05 ? 'Steady' : `${n > 0 ? '+' : '−'}${number(Math.abs(n),1)}% a week`;
  };
  function verdict(f) {
    const d = left(f);
    if (f.state==='full') return ['Full now',''];
    if (d!=null) return [`In about ${about(d)}`,date(f.full_at)];
    if (f.state==='learning') return ['Too early to tell',f.changed ? `Changed on ${date(f.changed)}` : !f.days ? 'Busiest hour so far' : `${f.days} of 21 days measured`];
    if (f.state==='growing') return ['Not soon','Growing slowly'];
    return ['Not expected',f.per_day < 0 ? 'Going down' : ''];
  }
  const where = f => f.kind==='uplink' ? (f.detail ? `to ${f.detail}` : '') : f.kind==='poe' ? names.poe : [f.subject,f.name].filter(v => v!==f.label).join(' · ');

  // ------------------------------------------------------------ the list
  function rows(data) {
    const query = state.query.toLowerCase();
    return data.forecasts.filter(f => (!state.kind || f.kind===state.kind)
      && (!query || [f.label,f.detail,f.subject,f.name,f.site].filter(Boolean).join(' ').toLowerCase().includes(query)));
  }
  function list(data) {
    if (!data.forecasts.length) return empty('activity','Nothing to forecast yet',
      'Stratum measures uplinks that report traffic, switches that report PoE power, and the DHCP ranges of a UniFi gateway or a DHCP/DNS agent. The first figures show within an hour of the first poll.');
    const found = rows(data);
    if (!found.length) return empty('search','Nothing matches','Try another word or kind.');
    return `<div class="table-scroll"><table class="hist-table cap-table"><thead><tr><th>What</th><th>Site</th><th>In use on a busy day</th><th>Trend</th><th>Runs out</th></tr></thead><tbody>${found.map(f => {
      const [text,more] = verdict(f), i = data.forecasts.indexOf(f);
      return `<tr><td><button type="button" class="link hist-open" data-open="${i}">${esc(f.label)}</button><small>${esc(where(f))}</small></td><td>${esc(f.site)}</td>
        <td><span class="vm-rate" style="--tone:var(--${tone(f)==='gray' ? 'blue' : tone(f)})"><b>${share(f)}%</b><span class="ups-bar"><i style="width:${Math.min(100,share(f))}%"></i></span></span><small>${used(f)}</small></td>
        <td>${weekly(f)}</td><td><span class="cap-when ${tone(f)}">${text}</span>${more ? `<small>${esc(more)}</small>` : ''}</td></tr>`;
    }).join('')}</tbody></table></div>`;
  }
  // UniFi consoles that keep the detailed read to themselves (docs/unifi.md).
  const note = data => data.limited?.length ? `<p class="net-note">UniFi refused the detailed read for ${esc(data.limited.join(', '))} with the sign-in Stratum has. PoE power and DHCP ranges are missing there, and so are uplinks whose speed is not certain.</p>` : '';
  function headline(data) {
    const soon = data.forecasts.filter(f => { const d = left(f); return d!=null && d <= 30 }).length;
    const later = data.forecasts.filter(f => { const d = left(f); return d!=null && d > 30 && d <= 90 }).length;
    if (!data.forecasts.length) return '';
    const text = data.forecasts.every(f => f.state==='learning') ? 'Too early to tell what runs out' : soon ? `${soon} ${soon===1 ? 'is full or runs' : 'are full or run'} out within 30 days` : 'Nothing runs out within 30 days';
    return `<p class="cap-head"><b>${text}</b>${later ? `<span>${later} more within 90 days</span>` : ''}</p>`;
  }

  // ------------------------------------------------------------ one forecast
  function chart(f,points) {
    const first = points[0].at, last = points.at(-1).at, today = last+DAY;
    const reach = f.full_at ? Math.max(f.late || 0,f.full_at)-today : 0;
    // The chart looks ahead as far as it looks back, or to the date when that is later.
    const end = today+Math.max((today-first)/3,Math.min(reach*1.08,Math.max(today-first,(f.full_at || today)-today)*1.25));
    const top = Math.max(f.size,...points.map(p => p.used)), x = at => ((at-first)/(end-first)*W).toFixed(1), y = v => (100-Math.min(1,Math.max(0,v)/top)*96).toFixed(2);
    const runs = points.reduce((all,p,i) => { if (i && p.at-points[i-1].at <= DAY*1.5) all.at(-1).push(p); else all.push([p]); return all },[]);
    const line = runs.map(r => 'M'+r.map(p => `${x(p.at+DAY/2)} ${y(p.used)}`).join('L')+(r.length===1 ? 'h1' : '')).join('');
    // Where the trend is at a moment, for a growth per day. It stops at full.
    const ahead = per => {
      const stop = per > 0 ? Math.min(end,today+(f.full_level-f.used)/per*DAY) : end;
      return [stop,f.used+per*(stop-today)/DAY];
    };
    const told = f.state!=='learning' && f.state!=='full';
    const [stop,value] = ahead(f.per_day);
    const rate = at => at ? (f.full_level-f.used)/((at-today)/DAY) : 0;
    let band = '';
    if (f.full_at && f.early) {
      const [a,av] = ahead(rate(f.early)), [b,bv] = ahead(rate(f.late));
      band = `<path class="net-band" d="M${x(today)} ${y(f.used)}L${x(a)} ${y(av)}L${x(b)} ${y(bv)}Z"/>`;
    }
    const pct = v => `${Math.round(100*v/f.size)}%`, limit = y(f.full_level);
    return `<div class="net-charts hist-chart cap-chart" tabindex="0" role="group" aria-label="Use of ${esc(f.label)} per day, and where it is going. Use the arrow keys to read values.">
      <div class="net-area" style="height:220px"><svg viewBox="0 0 ${W} 100" preserveAspectRatio="none" aria-hidden="true"><path class="net-grid" d="M0 99.5H${W}M0 ${y(top/2)}H${W}"/>
        <path class="cap-limit" d="M0 ${limit}H${W}"/><path class="cap-now" d="M${x(today)} 0V100"/>${band}
        <path class="net-line" d="${line}"/>${told ? `<path class="net-line cap-ahead" d="M${x(today)} ${y(f.used)}L${x(stop)} ${y(value)}"/>` : ''}</svg>
        <span class="cap-label" style="top:${limit}%">Full at ${pct(f.full_level)}</span></div>
      <div class="net-axis">${[0,.25,.5,.75,1].map(n => `<span>${esc(new Date((first+n*(end-first))*1000).toLocaleDateString([],{month:'short',day:'numeric',timeZone:'UTC'}))}</span>`).join('')}</div>
      <div class="net-cursor" hidden></div><div class="net-tip" role="status" hidden></div></div>
      <div class="vm-legend cap-legend"><span><i></i>Busiest hour of each day</span>${told ? '<span><i class="ahead"></i>If it goes on like this</span>' : ''}${band ? '<span><i class="range"></i>Likely range</span>' : ''}</div>`;
  }
  const measures = {uplink:'the average of the busiest hour, in the busier direction. At 80% short bursts already fill the line',
    poe:'the most power the switch reported in a day. A switch can refuse a new device before the last watt is used, so 90% counts as full',
    dhcp:'the most addresses in use at once in a day'};
  function detail(f,points) {
    const [text,more] = verdict(f), d = left(f);
    const range = f.early && f.full_at ? f.late ? `${date(f.early)} to ${date(f.late)}` : `${date(f.early)} or later` : '';
    const start = f.changed ? ` It jumped on ${date(f.changed)}, so only the days since then count.` : '';
    const why = f.state==='learning' ? `A forecast needs three weeks of days.${f.days ? '' : ' The first day is not over yet, so this is the busiest hour so far.'}${start}` : `The trend compares the same weekdays over ${f.days} days.${start}`;
    return historyView.facts([['Runs out',text,more],range && ['Likely between',`<span class="cap-range">${range}</span>`],
      ['In use on a busy day',`${share(f)}%`,used(f)],['Trend',weekly(f)]])
      +(points.length > 1 ? chart(f,points) : '')
      +`<p class="net-note">Each day is ${measures[f.kind]}. ${why}${d ? ' New equipment or a move changes the date.' : ''}</p>`;
  }
  function hover(root,f,points) {
    const box = root.querySelector('.cap-chart');
    if (!box) return;
    // The axis goes beyond the last day, so the shared reader gets the whole of it.
    const area = box.querySelector('svg .cap-now').getAttribute('d').match(/^M([\d.]+)/)[1]/W;
    const first = points[0].at, today = points.at(-1).at+DAY, end = first+(today-first)/area;
    historyView.hover(box,points,{start:first,end,step:DAY},p => [['In use',amount(f.kind,p.used)],['Share',`${Math.round(100*p.used/f.size)}%`]]);
  }

  // ------------------------------------------------------------ the page
  const same = (a,b) => a && b && a.source===b.source && a.kind===b.kind && a.subject===b.subject;
  async function page(root,current) {
    if (preview()) { root.innerHTML = '<h2>Capacity</h2><p>Forecasts need the Stratum server, which measures every day.</p>'; return }
    if (root.capTenant!==tenant) { Object.assign(state,{open:null,query:''}); root.capTenant = tenant }
    if (!root.children.length) root.innerHTML = `<section class="panel">${empty('activity','Reading forecasts','')}</section>`;
    const data = await api('capacity');
    const f = state.open && data.forecasts.find(x => same(x,state.open));
    let points = [];
    if (f) points = (await api('capacity/days?'+new URLSearchParams({source:f.source,kind:f.kind,subject:f.subject}))).points;
    if (!current() || (f && !same(f,state.open))) return;
    if (!f) state.open = null;
    const key = JSON.stringify([data.forecasts,data.limited,state.kind,points.length,state.open,Math.floor(now()/DAY)]);
    if (key===drawn && root.querySelector('.cap')) return;
    drawn = key;
    const again = () => showOperation();
    if (f) {
      root.innerHTML = `<section class="panel hist cap"><div class="hist-head"><div class="hist-title"><button type="button" data-back>${icon('left')}Back</button><h2>${esc(f.label)}</h2><span class="net-quiet">${esc([where(f),f.site].filter(Boolean).join(' · '))}</span></div>
        ${f.kind==='dhcp' ? '' : `<button type="button" data-device="${esc(f.source)}"${f.kind==='uplink' && f.subject!=='Uplink' && f.platform!=='unifi' ? ` data-interface="${esc(f.subject)}"` : ''}>Open device</button>`}</div>${detail(f,points)}</section>`;
      root.querySelector('[data-back]').onclick = () => { state.open = null; again() };
      hover(root,f,points);
      return;
    }
    root.innerHTML = `<section class="panel hist cap">${headline(data)}<div class="hist-head hist-tools"><div class="segmented" role="group" aria-label="Kind">${Object.entries(kinds).map(([k,v]) => `<button type="button" data-kind="${k}" aria-pressed="${k===state.kind}">${v}</button>`).join('')}</div>
      <div class="hist-side"><input type="search" id="cap-search" aria-label="Search" placeholder="Search" value="${esc(state.query)}"></div></div><div id="cap-body">${list(data)}</div>${note(data)}</section>`;
    const wire = () => root.querySelectorAll('[data-open]').forEach(b => { b.onclick = () => {
      const {source,kind,subject} = data.forecasts[Number(b.dataset.open)];
      state.open = {source,kind,subject};
      again();
    } });
    wire();
    root.querySelectorAll('[data-kind]').forEach(b => { b.onclick = () => { state.kind = b.dataset.kind; again() } });
    root.querySelector('#cap-search').oninput = e => { state.query = e.target.value; root.querySelector('#cap-body').innerHTML = list(data); wire() };
  }
  return {page};
})();
operationsPages.capacity = capacityView.page;
