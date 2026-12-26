'use strict';

// Network › Internet: how the chosen site's connection does, second by second, and who
// provides it. The site's connector pings once a second (site_probe.py) and reports in
// blocks of 10 seconds (wan_quality.py). Time nobody measured is drawn as a gap.
const internetView = (() => {
  const esc = escapeText;
  const spans = [[15,'15 min'],[60,'1 hour'],[360,'6 hours'],[1440,'24 hours'],[10080,'7 days'],[43200,'30 days'],[129600,'90 days'],[525600,'1 year'],[1051200,'2 years']];
  const every = {1:'Every second',2:'Every 2 seconds',5:'Every 5 seconds',10:'Every 10 seconds'};
  let minutes = 60, data = null, key = '', asked = 0, timer = 0, editing = false, failed = '';

  const view = () => $('internet-view');
  const ms = (n,unit=true) => n==null ? '—' : `${n >= 100 ? Math.round(n) : n}${unit ? ' ms' : ''}`;
  const percent = n => n==null ? '—' : (n===100 ? '100' : n >= 99 ? String(Math.floor(n*1000)/1000) : n.toFixed(2))+'%';
  const loss = n => n==null ? '—' : `${n < 10 ? Number(n.toFixed(2)) : Math.round(n)}%`;
  const plural = (n,one,many=one+'s') => `${formatCount(n)} ${n===1 ? one : many}`;
  function lasting(seconds) {
    const s = Math.max(0,Math.round(seconds));
    if (s < 60) return `${s} s`;
    if (s < 3600) return `${Math.floor(s/60)} min${s%60 && s < 600 ? ` ${s%60} s` : ''}`;
    if (s < 172800) return `${Math.floor(s/3600)} h${Math.floor(s%3600/60) ? ` ${Math.floor(s%3600/60)} min` : ''}`;
    return `${Math.floor(s/86400)} days`;
  }
  const clock = (at,exact=false) => new Date(at*1000).toLocaleString([],minutes > 129600 ? {year:'numeric',month:'short',day:'numeric'} : minutes > 1440
    ? {month:'short',day:'numeric',hour:'numeric',minute:'2-digit'} : {hour:'numeric',minute:'2-digit',...(exact ? {second:'2-digit'} : {})});
  const moment = at => new Date(at*1000).toLocaleString([],{month:'short',day:'numeric',hour:'numeric',minute:'2-digit',second:'2-digit'});
  const voice = q => q==null ? '' : q >= 4 ? 'Good for calls' : q >= 3.6 ? 'Fair for calls' : q >= 3.1 ? 'Poor for calls' : 'Bad for calls';

  // ------------------------------------------------------------ charts
  const W = 1000;
  const x = at => (at-data.start)/(data.stamp-data.start)*W;
  function ceiling(values) {
    const top = Math.max(1,...values.filter(v => v!=null));
    const unit = 10**Math.floor(Math.log10(top));
    return [1,1.5,2,3,4,5,7.5,10].map(n => n*unit).find(n => n >= top) || top;
  }
  // Points that follow each other, so that a gap in the data stays a gap in the line.
  function stretches(points,pick) {
    const out = [];
    let last = null;
    for (const p of points) {
      if (pick(p)==null) { last = null; continue }
      if (last===null || p.at-last > data.step*1.5) out.push([]);
      out.at(-1).push(p); last = p.at;
    }
    return out;
  }
  const middle = p => x(p.at+data.step/2);
  function plot(name,label,height,top,unit,body) {
    return `<div class="net-plot" data-plot="${name}"><div class="net-label"><b>${label}</b></div>
      <div class="net-area" style="height:${height}px"><span class="net-top">${top} ${unit}</span>
      <svg viewBox="0 0 ${W} 100" preserveAspectRatio="none" aria-hidden="true"><path class="net-grid" d="M0 .5H${W}M0 50H${W}M0 99.500H${W}"/>${body}</svg></div></div>`;
  }
  function charts() {
    const points = data.points;
    if (!points.length) return '';
    // One slow answer must not flatten the rest: the scale follows the averages and
    // most of the peaks. A peak beyond it runs to the top, and the tooltip has it.
    const peaks = points.map(p => p.high_ms).filter(v => v!=null).sort((a,b) => a-b);
    const top = ceiling([...points.map(p => p.latency_ms),(peaks[Math.floor(peaks.length*.97)] || 0)]);
    const y = v => (100-Math.min(1,v/top)*98).toFixed(2);
    const down = points.filter(p => p.down).map(p => `<rect class="net-down" x="${x(p.at).toFixed(2)}" width="${Math.max(2,x(p.at+data.step)-x(p.at)).toFixed(2)}" y="0" height="100"/>`).join('');
    const line = (pick,scale) => stretches(points,pick).map(s => s.length===1
      ? `M${(middle(s[0])-1).toFixed(2)} ${scale(pick(s[0]))}h2` : 'M'+s.map(p => `${middle(p).toFixed(2)} ${scale(pick(p))}`).join('L')).join('');
    const band = stretches(points,p => p.low_ms).map(s => 'M'+s.map(p => `${middle(p).toFixed(2)} ${y(p.high_ms)}`).join('L')
      +'L'+[...s].reverse().map(p => `${middle(p).toFixed(2)} ${y(p.low_ms)}`).join('L')+'Z').join('');
    const jt = ceiling(points.map(p => p.jitter_ms)), jy = v => (100-Math.min(1,v/jt)*98).toFixed(2);
    const lt = ceiling([1,...points.map(p => p.loss_pct)]);
    const width = Math.max(1.2,x(data.start+data.step)-1);
    const bars = points.filter(p => p.loss_pct > 0).map(p => {
      const h = Math.max(4,p.loss_pct/lt*98);
      return `<rect class="net-loss" x="${x(p.at).toFixed(2)}" width="${width.toFixed(2)}" y="${(100-h).toFixed(2)}" height="${h.toFixed(2)}"/>`;
    }).join('');
    const ticks = [0,.25,.5,.75,1].map(f => `<span>${esc(f===1 ? 'Now' : clock(data.start+f*(data.stamp-data.start)))}</span>`).join('');
    return `<div class="net-charts" tabindex="0" role="group" aria-label="Latency, jitter and packet loss over time. Use the arrow keys to read values.">
      ${plot('latency',`Latency <small>average${band ? ', shaded from lowest to highest' : ''}</small>`,170,top,'ms',`${down}${band ? `<path class="net-band" d="${band}"/>` : ''}<path class="net-line" d="${line(p => p.latency_ms,y)}"/>`)}
      ${plot('jitter','Jitter',72,jt,'ms',`${down}<path class="net-line" d="${line(p => p.jitter_ms,jy)}"/>`)}
      ${plot('loss','Packet loss',72,lt,'%',bars)}
      <div class="net-axis">${ticks}</div>
      <div class="net-cursor" hidden></div><div class="net-tip" role="status" hidden></div></div>`;
  }
  let spot = null;
  function hover(box) {
    const tip = box.querySelector('.net-tip'), cursor = box.querySelector('.net-cursor');
    const show = at => {
      const step = data.step, start = Math.floor(at/step)*step;
      const p = data.points.find(q => q.at===start);
      spot = start;
      const area = box.querySelector('.net-area'), left = area.offsetLeft+area.offsetWidth*Math.max(0,Math.min(1,x(start+step/2)/W));
      cursor.hidden = tip.hidden = false;
      cursor.style.left = left+'px';
      tip.innerHTML = `<b>${esc(clock(start,step < 60))}</b>`+(p ? `${p.down ? `<span class="error">Down ${lasting(p.down)}</span>` : ''}
        <span>Latency <b>${ms(p.latency_ms)}</b></span>${p.high_ms!=null ? `<span>Highest <b>${ms(p.high_ms)}</b></span>` : ''}
        <span>Jitter <b>${ms(p.jitter_ms)}</b></span><span>Loss <b>${loss(p.loss_pct)}</b></span>` : '<span>Not measured</span>');
      const room = box.offsetWidth-tip.offsetWidth-8;
      tip.style.left = Math.max(8,Math.min(room,left > box.offsetWidth/2 ? left-tip.offsetWidth-12 : left+12))+'px';
    };
    const hide = () => { cursor.hidden = tip.hidden = true; spot = null };
    box.onpointermove = e => {
      const r = box.querySelector('.net-area').getBoundingClientRect(), f = (e.clientX-r.left)/r.width;
      if (f < 0 || f > 1) return hide();
      show(data.start+f*(data.stamp-data.start)-.001);
    };
    box.onpointerleave = () => { if (document.activeElement!==box) hide() };
    box.onblur = hide;
    box.onkeydown = e => {
      if (e.key==='Escape') return hide();
      const by = {ArrowLeft:-1,ArrowRight:1}[e.key];
      if (!by) return;
      e.preventDefault();
      const last = Math.floor((data.stamp-1)/data.step)*data.step;
      show(Math.max(data.start,Math.min(last,(spot ?? last+data.step)+by*data.step)));
    };
    if (spot!==null && (box.matches(':hover') || document.activeElement===box)) show(spot);
  }

  // ------------------------------------------------------------ parts of the page
  function state() {
    const l = data.live;
    if (!data.enabled) return ['stale','Not measured'];
    if (!l) return ['pending','Waiting for the first answer'];
    if (data.stamp-l.at > 60) return ['stale',`No data for ${lasting(data.stamp-l.at)}`];
    return l.down ? ['error','Down'] : l.loss_pct >= 5 ? ['partial','Losing packets'] : ['online','Up'];
  }
  function measured() {
    const by = {connector:'Measured inside the site by its Stratum Sensor',server:'Measured by the Stratum server at this site',
      outside:'Measured from the Stratum server to the site\'s public address'}[data.live?.source || data.source];
    return by ? `${by}, ${every[data.settings.every].toLowerCase()}` : '';
  }
  function reason() {
    if (!data.enabled) return admin ? 'Measuring is turned off for this site. Turn it on under Measurement below.' : 'Measuring is turned off for this site.';
    if (data.source==='none') return 'Nothing can be measured yet: this site has no Stratum Sensor, and no firewall has reported a public address. Add either one, or tell Stratum under Measurement that its server stands at this site.';
    if (data.source==='outside') return 'The site\'s public address has not answered a ping from the Stratum server. Many firewalls ignore pings on their internet port. Allow ping from the server there, or add a Stratum Sensor.';
    if (data.source==='connector') return 'The Stratum Sensor has not reported any measurements yet. It starts by itself about a minute after it has updated to this version.';
    return 'The first figures appear within half a minute.';
  }
  function now_() {
    const s = data.summary, l = data.live, [tone,word] = state();
    const facts = s ? [
      ['Uptime',percent(s.availability),s.down_seconds ? `${lasting(s.down_seconds)} down` : 'No outage'],
      ['Outages',formatCount(s.outages),spans.find(([m]) => m===minutes)[1]],
      ['Latency',ms(s.latency_ms),s.p95_ms!=null ? `95% of the time under ${ms(s.p95_ms)}` : `Highest ${ms(s.high_ms)}`],
      ['Jitter',ms(s.jitter_ms),'Change between answers'],
      ['Packet loss',loss(s.loss_pct),'Of all pings'],
      ['Call quality',s.quality==null ? '—' : s.quality.toFixed(1)+' <small>of 4.5</small>',voice(s.quality)]] : [];
    return `<section class="panel net-now"><div class="panel-title"><h2>Connection quality</h2><span class="badge ${tone}">${esc(word)}</span>
      ${l && data.stamp-l.at <= 60 ? `<span class="net-live">Now <b>${ms(l.latency_ms)}</b> · jitter <b>${ms(l.jitter_ms)}</b> · loss <b>${loss(l.loss_pct)}</b></span>` : ''}
      <div class="segmented" role="group" aria-label="Period">${spans.map(([m,t]) => `<button type="button" data-span="${m}" aria-pressed="${m===minutes}">${t}</button>`).join('')}</div></div>
      ${s ? `<dl class="net-facts">${facts.map(([k,v,n]) => `<div><dt>${k}</dt><dd>${v}</dd><small>${esc(n)}</small></div>`).join('')}</dl>${charts()}
        <p class="net-note">${esc(measured())}.${s.measured_seconds < minutes*60*.95 ? ` Measured for ${lasting(s.measured_seconds)} of this period; the rest is a gap and counts as neither up nor down.` : ''}</p>`
        : `<div class="empty">${icon('activity')}<p>${esc(l ? 'Nothing was measured in this period.' : reason())}</p></div>`}</section>`;
  }
  function blame(o) {
    return o.gateway==='answered' ? 'The provider\'s gateway still answered: the fault was beyond it, in the provider\'s network.'
      : o.gateway==='silent' ? 'The provider\'s gateway was silent too: the line, the modem or the provider\'s nearest equipment.' : '';
  }
  function outages() {
    if (!data.live && !data.outages.length) return '';
    const rows = data.outages.slice(0,50);
    return `<section class="panel"><div class="panel-title"><h2>Outages measured here</h2></div>${rows.length
      ? `<div class="table-scroll"><table><thead><tr><th>Started</th><th>Lasted</th><th>What it looked like</th></tr></thead><tbody>${rows.map(o =>
        `<tr><td>${esc(moment(o.started))}</td><td><b>${lasting(o.ended-o.started)}</b>${o.ongoing ? ' <span class="badge error">Still down</span>' : ''}</td><td>${esc(blame(o)) || '<span class="net-quiet">No answer from any internet target</span>'}</td></tr>`).join('')}</tbody></table></div>`
      : '<p class="net-none">No outage in this period. Three pings in a row without any answer count as one.</p>'}</section>`;
  }
  function spark(t) {
    const top = Math.max(1,...t.points.map(p => p.latency_ms || 0));
    const d = stretches(t.points,p => p.latency_ms).map(s => 'M'+s.map(p => `${(middle(p)/W*160).toFixed(1)} ${(23-(p.latency_ms/top)*21).toFixed(1)}`).join('L')+(s.length===1 ? 'h1' : '')).join('');
    return `<svg class="net-spark" viewBox="0 0 160 24" preserveAspectRatio="none" aria-hidden="true"><path d="${d}"/></svg>`;
  }
  function targets() {
    if (!data.targets.length) return '';
    return `<section class="panel"><div class="panel-title"><h2>What was pinged</h2></div><div class="table-scroll"><table><thead><tr><th>Target</th><th>Latency</th><th>Highest</th><th>Jitter</th><th>Loss</th><th>Over time</th></tr></thead><tbody>${data.targets.map(t =>
      `<tr><td><b>${esc(t.name || t.address || 'Site address')}</b>${t.name && t.address ? ` <small>${esc(t.address)}</small>` : ''}${t.method==='tcp' ? ' <span class="tag" title="This network drops pings, so the time to open a TCP connection to port 443 is measured">TCP</span>' : ''}</td>${t.answers
        ? `<td>${ms(t.latency_ms)}</td><td>${ms(t.high_ms)}</td><td>${ms(t.jitter_ms)}</td><td>${loss(t.loss_pct)}</td><td>${spark(t)}</td>`
        : `<td colspan="5"><span class="net-quiet">${t.kind==='gateway' ? 'Does not answer pings, which is common for a provider\'s gateway' : 'No answer in this period'}</span></td>`}</tr>`).join('')}</tbody></table></div>
      <p class="net-note">The site's figures follow the target that answered best, so one busy server is not taken for a bad line.</p></section>`;
  }
  const site_ = (url,text) => `<a href="${esc(url)}" target="_blank" rel="noopener noreferrer">${text}</a>`;
  // The provider's own logo, or the first letters of its name until there is one.
  const letters = name => String(name).replace(/[^\p{L}\p{N} ]/gu,' ').trim().split(/\s+/).slice(0,2).map(w => w[0] || '').join('').toUpperCase();
  const logo = (p,title,small='') => !title ? '' : p.logo && !broken.has(`${p.asn}.${p.logo}`) ? `<span class="net-logo ${small} ${p.logo_small ? 'tiny' : ''}"><img src="./providers/${Number(p.asn)}/logo?v=${Number(p.logo)}" alt="" data-logo="${Number(p.asn)}.${Number(p.logo)}" data-letters="${esc(letters(title))}"></span>`
    : `<span class="net-logo none ${small}" aria-hidden="true">${esc(letters(title))}</span>`;
  const broken = new Set();
  function provider() {
    const isp = data.isp, rows = isp.connections;
    const card = p => {
      const n = p.network || {}, title = p.name || p.reported;
      const facts = [
        ['Network',p.asn ? `AS${p.asn}` : null],
        ['Type',n.type && esc(n.type)],
        ['Public address',p.address && esc(p.address)],
        ['Address block',p.range && esc(p.range)],
        ['Gateway',p.gateway && esc(p.gateway)],
        ['Registered as',p.registered && p.registered!==p.name && esc(p.registered)],
        ['Name on the firewall',p.reported && p.reported!==title && esc(p.reported)],
        ['Address since',p.since && esc(new Date(p.since*1000).toLocaleDateString([],{year:'numeric',month:'short',day:'numeric'}))]
      ].filter(([,v]) => v);
      const links = [n.status_page && site_(n.status_page,'Status page'),n.website && site_(n.website,'Website'),n.looking_glass && site_(n.looking_glass,'Looking glass')].filter(Boolean);
      return `<article class="net-isp"><div class="net-isp-head">${logo(p,title)}<strong>${esc(title || (p.private ? 'Behind another router' : 'Provider not known yet'))}</strong>
        <span class="tag">${p.link ? `${esc(p.link)} · ${p.main ? 'Primary' : 'Backup'}` : 'Seen by the Stratum Sensor'}</span><span class="net-links">${links.join('')}</span></div>
        ${facts.length ? `<dl class="net-facts slim">${facts.map(([k,v]) => `<div><dt>${k}</dt><dd>${v}</dd></div>`).join('')}</dl>` : ''}
        ${title ? '' : `<p class="net-note">${p.private ? 'The firewall has a private address on this link, so it cannot tell the public one.' : isp.lookup ? 'The provider is looked up from the public address within about 15 minutes.' : 'Provider lookup is turned off on this server.'}</p>`}</article>`;
    };
    const several = new Set(isp.same_provider.map(s => s.asn)).size > 1;
    const provider = asn => { const p = rows.find(r => r.asn===asn); const name = p?.network?.name || p?.name || 'AS'+asn; return `<span class="net-by">${p ? logo(p,name,'small') : ''}${esc(name)}</span>`; };
    const peers = isp.same_provider.length ? `<h3 class="net-sub">Your sites on ${several ? 'these providers' : 'this provider'}, last 24 hours</h3><div class="table-scroll"><table><thead><tr><th>Site</th>${several ? '<th>Provider</th>' : ''}<th>Uptime</th><th>Latency</th><th>Jitter</th><th>Loss</th></tr></thead><tbody>${isp.same_provider.map(s =>
      `<tr><td>${s.site===data.site ? `<b>${esc(s.site)}</b>` : `<button type="button" class="link" data-site="${esc(s.site)}">${esc(s.site)}</button>`}</td>${several ? `<td>${provider(s.asn)}</td>` : ''}<td>${percent(s.availability)}</td><td>${ms(s.latency_ms)}</td><td>${ms(s.jitter_ms)}</td><td>${loss(s.loss_pct)}</td></tr>`).join('')}</tbody></table></div>` : '';
    const before = isp.earlier.length ? `<p class="net-note">Earlier: ${isp.earlier.map(e => `${esc(e.address || e.name || 'another address')} until ${esc(new Date(e.last_seen*1000).toLocaleDateString())}`).join(', ')}.</p>` : '';
    return `<section class="panel"><div class="panel-title"><h2>Internet provider</h2><button type="button" data-page="outages">${icon('warning')}Outages in the area</button></div>
      ${rows.length ? rows.map(card).join('') : '<p class="net-none">The provider appears once the Stratum Sensor or a firewall has reported the site\'s public address.</p>'}${peers}${before}</section>`;
  }
  function settings() {
    if (!admin || preview()) return '';
    const s = data.settings;
    return `<details class="panel net-settings" ${editing ? 'open' : ''}><summary>${icon('gear')}Measurement</summary><form>
      <label class="inline"><input type="checkbox" name="enabled" ${s.enabled ? 'checked' : ''}> Measure this site's internet connection</label>
      <label>How often<select name="every">${Object.entries(every).map(([n,t]) => `<option value="${n}" ${Number(n)===s.every ? 'selected' : ''}>${t}</option>`).join('')}</select>
        <small>Every second uses about 0.5 GB a month with two targets. Choose a longer interval on a metered or cellular line.</small></label>
      <label>Ping these addresses<input name="targets" value="${esc(s.targets.join(', '))}" maxlength="60" autocomplete="off" spellcheck="false"><small>One to three IPv4 addresses that always answer. The site counts as down only when all of them are silent.</small></label>
      ${data.source==='connector' ? '' : `<label class="inline"><input type="checkbox" name="here" ${s.here ? 'checked' : ''}> The Stratum server is at this site <small>Measures the server's own internet connection. Otherwise the server pings the site's public address from outside.</small></label>`}
      <p id="net-error" class="error" role="alert" hidden></p><button class="primary">Save</button></form></details>`;
  }

  // ------------------------------------------------------------ drawing
  function draw() {
    const root = view();
    if (!data) {
      root.innerHTML = `<div class="panel empty">${icon(failed ? 'warning' : 'activity')}<p>${esc(failed || 'Reading the measurements…')}</p></div>`;
      return;
    }
    // A form in use is not redrawn under the person's hands.
    if (root.querySelector('.net-settings form')?.contains(document.activeElement)) return;
    const held = document.activeElement?.matches?.('.net-charts') ? '.net-charts' : document.activeElement?.dataset?.span && root.contains(document.activeElement) ? `[data-span="${document.activeElement.dataset.span}"]` : '';
    root.innerHTML = now_()+outages()+provider()+targets()+settings();
    if (held) root.querySelector(held)?.focus({preventScroll:true});
    // A picture that does not load gives way to the letters.
    root.querySelectorAll('.net-logo img').forEach(img => { img.onerror = () => {
      const mark = img.parentElement;
      broken.add(img.dataset.logo);
      mark.classList.remove('tiny');
      mark.classList.add('none');
      mark.setAttribute('aria-hidden','true');
      mark.textContent = img.dataset.letters;
    } });
    const box = root.querySelector('.net-charts');
    if (box) hover(box);
    root.querySelectorAll('[data-span]').forEach(b => { b.onclick = () => { minutes = Number(b.dataset.span); spot = null; load(true) } });
    root.querySelectorAll('[data-page]').forEach(b => { b.onclick = () => navigate(b.dataset.page) });
    root.querySelectorAll('[data-site]').forEach(b => { b.onclick = () => { $('site').value = b.dataset.site; $('site').onchange() } });
    const details = root.querySelector('.net-settings');
    if (!details) return;
    details.ontoggle = () => { editing = details.open };
    details.querySelector('form').onsubmit = async e => {
      e.preventDefault();
      const f = e.target, button = f.querySelector('button');
      message('net-error');
      button.disabled = true;
      try {
        await api(`sites/${encodeURIComponent(data.site)}/internet`,{enabled:f.enabled.checked,every:Number(f.every.value),
          targets:f.targets.value.split(/[\s,;]+/).filter(Boolean),here:!!f.here?.checked});
        document.activeElement?.blur();
        editing = false;
        await load(true);
      } catch(err) {
        const detail = err.body?.detail;
        message('net-error',Array.isArray(detail) ? detail.map(d => String(d.msg).replace(/^Value error, /,'')).join(' ') : err.message);
        button.disabled = false;
      }
    };
  }
  async function load(force=false) {
    const site = $('site').value, wanted = [tenant,site,minutes].join('|');
    if (!site) return;
    if (!force && wanted===key && Date.now()-asked < 4000) return;
    if (!wanted.startsWith(key.split('|').slice(0,2).join('|')+'|')) { data = null; spot = null; draw() }
    key = wanted; asked = Date.now();
    try {
      const answer = await api(`internet?site=${encodeURIComponent(site)}&minutes=${minutes}`);
      if (key!==wanted || page!=='internet') return;
      data = answer; failed = '';
    } catch(err) {
      if (key!==wanted) return;
      failed = err.message;
    }
    if (page==='internet') draw();
  }
  function show() {
    if (data && data.site!==$('site').value) data = null;
    if (!data) draw();
    load();
    // Short periods move every 10 seconds; the long ones follow the console's refresh.
    clearInterval(timer);
    timer = setInterval(() => {
      if (page!=='internet') return clearInterval(timer);
      if (!document.hidden && minutes <= 360) load();
    },5000);
  }
  return {page:show};
})();
