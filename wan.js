'use strict';

// Network-wide › Internet connection: the chosen site's WAN links as its firewall or
// gateway reports them (wan.py), with the primary address and how stable each link
// has been. Time when the firewall could not be asked is shown as a gap, not as up.
const wanView = (() => {
  const esc = escapeText;
  const words = {up:['online','Up'],degraded:['partial','Losing packets'],down:['error','Down'],unknown:['pending','Unknown']};
  const periods = [[24,'Last 24 hours'],[168,'Last 7 days'],[720,'Last 30 days'],[2160,'Last 90 days'],[8760,'Last year']];
  let hours = 24, key = '', at = 0, data = null, asking = false, box = null, shown = '';

  const lasting = seconds => {
    const m = Math.max(0,Math.round(seconds/60));
    return m < 60 ? `${m} min` : m < 2880 ? `${Math.floor(m/60)} h${m%60 && m < 600 ? ` ${m%60} min` : ''}` : `${Math.floor(m/1440)} days`;
  };
  const rate = n => n==null ? '—' : n >= 1e9 ? Number((n/1e9).toFixed(1))+' Gbps' : n >= 1e6 ? Number((n/1e6).toFixed(1))+' Mbps' : Math.round(n/1e3)+' Kbps';
  // 99.99 must never be rounded up to 100 while there was an outage.
  const percent = n => n==null ? '—' : (n===100 ? '100' : Math.min(99.99,n).toFixed(2))+'%';
  const address = l => l.public_ip || l.ip;
  const quiet = l => now()-l.last_seen > 900;

  function when(seconds) {
    return new Date(seconds*1000).toLocaleString([],hours > 2160 ? {month:'short',day:'numeric',year:'numeric'} : hours > 24 ? {month:'short',day:'numeric',hour:'numeric',minute:'2-digit'} : {hour:'numeric',minute:'2-digit'});
  }
  function bar(l) {
    const steps = l.timeline || [];
    return `<div class="wan-bar" role="img" aria-label="${percent(l.availability)} up, ${l.drops} ${l.drops===1 ? 'drop' : 'drops'}">${steps.map(s => {
      const lossy = s.loss_pct >= 5, tone = !s.polls ? 'none' : s.up < s.polls ? 'down' : lossy ? 'slow' : '';
      const text = !s.polls ? (s.at < l.first_seen ? 'Not recorded yet' : 'No answer from the firewall') :
        s.up < s.polls ? (s.up ? `Down for ${s.polls-s.up} of ${s.polls} checks` : 'Down') :
        ['Up',s.latency_ms!=null && s.latency_ms+' ms',s.loss_pct!=null && s.loss_pct+'% loss'].filter(Boolean).join(' · ');
      return `<i${tone ? ` class="${tone}"` : ''} title="${esc(when(s.at)+' · '+text)}"></i>`;
    }).join('')}</div>
    <div class="wan-axis"><span>${steps.length ? esc(when(steps[0].at)) : ''}</span><span class="wan-key"><span style="--key:var(--green)">Up</span><span style="--key:var(--yellow)">Packet loss</span><span style="--key:var(--red)">Down</span><span class="none">No data</span></span><span>Now</span></div>`;
  }
  function hint(l) {
    if (l.now.latency_ms!=null || l.latency_ms!=null || l.status==='down') return '';
    return l.platform==='fortigate' ? 'For latency, jitter and packet loss, add a performance SLA (SD-WAN) or a link monitor for this interface on the FortiGate. Stratum picks it up at the next poll.'
      : l.source==='link' ? 'This firewall reports link state over SNMP, but not latency or packet loss.' : '';
  }
  function link(l) {
    const [tone,word] = quiet(l) ? ['stale','No recent answer'] : words[l.status] || words.unknown;
    const ip = address(l), n = l.now;
    const about = [esc(l.firewall),l.isp && esc(l.isp),l.gateway && 'gateway '+esc(l.gateway),!l.public_ip && l.ip && 'private address, behind another router'].filter(Boolean).join(' · ');
    const spread = n.jitter_ms!=null ? ` <small>± ${n.jitter_ms}</small>` : '';
    const facts = [
      ['Availability',percent(l.availability)],
      ['Drops',formatCount(l.drops)],
      [l.status==='down' ? 'Down for' : 'Up for',(l.since===l.first_seen ? 'at least ' : '')+lasting((quiet(l) ? l.last_seen : now())-l.since)],
      ...(l.latency_ms!=null || n.latency_ms!=null ? [['Latency now',n.latency_ms==null ? '—' : `${n.latency_ms} ms${spread}`],['Average / worst',`${l.latency_ms ?? '—'} / ${l.latency_max_ms ?? '—'} ms`]] : []),
      ...(l.loss_pct!=null ? [['Packet loss',`${l.loss_pct}%`]] : []),
      ['Traffic in / out',`<span>${rate(l.rx_bps)}</span> / <span>${rate(l.tx_bps)}</span>`],
      ...(l.gap_seconds ? [['No data',lasting(l.gap_seconds)]] : [])
    ];
    const note = hint(l);
    return `<article class="wan-link"><div class="wan-head"><strong>${ip ? esc(ip) : currentUser.monitor_only ? esc(l.name) : 'No address'}</strong><span class="tag">${l.main ? 'Primary' : 'Backup'}</span><small>${esc(l.name)} · ${about}</small><span class="badge ${tone}">${word}</span></div>
      <dl class="wan-stats">${facts.map(([k,v]) => `<div><dt>${k}</dt><dd>${v}</dd></div>`).join('')}</dl>${bar(l)}${note ? `<p class="wan-note">${note}</p>` : ''}</article>`;
  }
  function render() {
    const site = $('site').value, links = (data?.links || []).filter(l => l.site===site);
    const firewall = devices.some(d => d.site===site && (isFirewall(d) || ['unifi','meraki-mx'].includes(d.platform)));
    // Without a firewall to ask there is nothing to show, except to whoever can add one.
    box.hidden = !data || !links.length && !firewall && !(admin && enrollmentEnabled);
    if (box.hidden) return;
    const body = links.length ? links.map(link).join('') : `<p class="wan-none">${firewall
      ? 'The firewall at this site has not reported an internet link yet. It appears after the next poll, once the Stratum Sensor has updated itself to this version.'
      : 'Add this site\'s firewall under Devices to see its WAN address and how stable the connection is.'}</p>`;
    const html = `<div class="panel-title"><h2>Internet connection</h2><button type="button" class="link">Second by second</button><select aria-label="Period" ${links.length ? '' : 'hidden'}>${periods.map(([h,t]) => `<option value="${h}" ${h===hours ? 'selected' : ''}>${t}</option>`).join('')}</select></div>${body}`;
    if (shown===html) return;
    const held = document.activeElement===box.querySelector('select');
    box.innerHTML = html; shown = html;
    box.querySelector('.panel-title .link').onclick = () => navigate('internet');
    const select = box.querySelector('select');
    select.onchange = () => { hours = Number(select.value); draw(box) };
    if (held) select.focus();
  }
  async function draw(target) {
    box = target;
    const wanted = [tenant,$('site').value,hours].join('|');
    if (wanted===key && Date.now()-at < 30000 || asking===wanted) return render();
    if (wanted.split('|')[0]!==key.split('|')[0]) data = null;
    asking = wanted;
    try {
      const answer = await api(`wan?site=${encodeURIComponent($('site').value)}&hours=${hours}`);
      if (asking!==wanted) return;
      data = answer; key = wanted; at = Date.now();
    } catch { /* The last figures stay; the console reports connection problems itself. */ }
    if (asking===wanted) asking = false;
    if (page==='dashboard') { render(); siteMap.refresh() }
  }
  // One line for the site map card: the main link of a site.
  function summary(site) {
    const l = (data?.links || []).find(x => x.site===site && x.main);
    if (!l) return '';
    const ip = address(l), state = quiet(l) ? 'no recent answer' : l.status==='down' ? '<b class="sm-bad">down</b>' : `${percent(l.availability)} up`;
    return `<p>Internet ${ip ? `<b>${esc(ip)}</b> · ` : ''}${state}${l.drops ? ` · ${formatCount(l.drops)} ${l.drops===1 ? 'drop' : 'drops'}` : ''}</p>`;
  }
  return {draw,summary};
})();
