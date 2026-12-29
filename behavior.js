'use strict';
// Unusual behavior on Security › Suspicious clients (behavior.py): the panel with what each
// site has learned and how sensitive it is, and the chart in a finding that shows what the
// device usually does next to what it did. suspicious.js places both.
const behaviorView = (() => {
  const esc = escapeText;
  const W = 1000, HOUR = 3600;
  const LEVELS = [['off','Off'],['low','Low: only very large changes'],['normal','Normal'],['high','High: small changes too']];
  const day = at => new Date(at*1000).toLocaleDateString([],{month:'short',day:'numeric'});
  const hour = at => new Date(at*1000).toLocaleString([],{weekday:'short',month:'short',day:'numeric',hour:'2-digit',minute:'2-digit'});
  const size = n => { for (const [unit,step] of [['TB',1e12],['GB',1e9],['MB',1e6],['KB',1e3]]) if (n >= step) return `${+(n/step).toFixed(1)} ${unit}`; return `${n} bytes` };
  const amount = (n,unit) => unit==='bytes' ? size(n) : `${formatCount(n)} ${n===1 ? 'address' : 'addresses'}`;

  function state(s, data) {
    if (!s.enabled) return ['stale','Off',''];
    if (!s.devices) return ['stale','No traffic yet','Send firewall logs (Security › Firewall logs) or flow records (Network › Flow analysis) of this site to Stratum.'];
    const more = s.measured ? '' : ' These firewall logs do not say in which direction data went, so unusual uploads are not found. Flow records do.';
    if (s.ready > data.generated) return ['partial','Learning',`Stratum learns what is normal here until ${day(s.ready)}. Nothing is flagged before.${more}`];
    return ['online','Watching',`${formatCount(s.known)} of ${formatCount(s.devices)} devices are known well enough to compare.${more}`];
  }

  function card(data) {
    if (!data?.sites.length) return '';
    const rows = data.sites.map(s => {
      const [tone,name,text] = state(s, data);
      const level = s.enabled ? s.sensitivity : 'off';
      return [esc(s.site), `<span class="badge ${tone}">${name}</span>`, esc(text),
        admin ? `<select data-behavior="${esc(s.site)}" data-was="${level}" aria-label="Sensitivity at ${esc(s.site)}">${LEVELS.map(([k,v]) => `<option value="${k}" ${k===level ? 'selected' : ''}>${v}</option>`).join('')}</select>` : esc(LEVELS.find(l => l[0]===level)[1])];
    });
    const n = data.levels.normal;
    return `<article class="suspect-behavior"><h2>${icon('pulse')}Unusual behavior</h2>
      <p>Stratum learns for ${data.learn_days} days what each device usually does, then flags what it never did before: a much larger upload, many more addresses contacted, or a new service on a device that always does the same.</p>
      ${table(['Site','State','','Sensitivity'],rows)}
      <p><small>Normal sensitivity needs at least ${size(n.upload.floor)} sent in an hour and ${n.upload.times} times the most before, ${n.spread.floor} addresses inside the network and ${n.spread.times} times the most before, or ${n.contacts.floor} on the internet and ${n.contacts.times} times.
        Only traffic that passes the firewall or a switch that sends flow records is seen. ${admin ? 'To be told about it, turn on Unusual behavior of a device under Alerts.' : ''}</small></p></article>`;
  }

  function bind(root, again) {
    root.querySelectorAll('[data-behavior]').forEach(box => box.onchange = async () => {
      box.disabled = true;
      const off = box.value==='off', was = box.dataset.was;
      try {
        await api('behavior/settings',{site:box.dataset.behavior, enabled:!off, sensitivity:off ? (was==='off' ? 'normal' : was) : box.value});
        again();
      } catch (error) { box.value = was; box.disabled = false; alert(error.message) }
    });
  }

  // One bar per hour, the hours of the finding in red, and a line at what was the most before.
  function draw(box, d) {
    if (!d.points.length) { box.innerHTML = '<p><small>The hours before are no longer kept.</small></p>'; return }
    const high = Math.max(d.normal,...d.points.map(p => p[1]),1), wide = d.until-d.from;
    const odd = at => at >= d.found[0] && at <= d.found[1];
    const x = at => (at-d.from)/wide*W, y = v => 100-v/high*96;
    // The unusual hours are never thinner than a line, also on a phone.
    const thin = HOUR/wide*W*.8, bars = red => d.points.filter(p => p[1] && odd(p[0])===red).map(p => { const w = Math.max(red ? 7 : 2,thin); return `M${Math.min(W-w,x(p[0])).toFixed(1)} 100V${Math.min(99,y(p[1])).toFixed(2)}h${w.toFixed(1)}V100Z` }).join('');
    const line = y(d.normal), before = d.same_time ? 'Most at this time of the day before' : 'Most before';
    box.innerHTML = `<div class="net-charts hist-chart behavior-chart" tabindex="0" role="group" aria-label="${d.unit==='bytes' ? 'Sent to the internet' : 'Addresses contacted'} per hour. ${before}: ${amount(d.normal,d.unit)}. Use the arrow keys to read values.">
      <div class="vm-legend"><span><i></i>${d.unit==='bytes' ? 'Sent to the internet' : 'Addresses contacted'} per hour</span><span><i class="odd"></i>Unusual</span><span><i class="ahead"></i>${before}: ${amount(d.normal,d.unit)}</span></div>
      <div class="net-area" style="height:130px"><span class="net-top">${amount(high,d.unit)}</span>
        <svg viewBox="0 0 ${W} 100" preserveAspectRatio="none" aria-hidden="true"><path class="net-grid" d="M0 52H${W}M0 99.5H${W}"/>
        <path class="behavior-bar" d="${bars(false)}"/><path class="behavior-bar odd" d="${bars(true)}"/><path class="behavior-line" d="M0 ${line.toFixed(2)}H${W}"/></svg></div>
      <div class="net-axis">${[0,.25,.5,.75,1].map(f => `<span>${esc(day(d.from+f*wide))}</span>`).join('')}</div>
      <div class="net-cursor" hidden></div><div class="net-tip" role="status" hidden></div></div>`;
    const chart = box.firstElementChild, tip = chart.querySelector('.net-tip'), cursor = chart.querySelector('.net-cursor'), area = chart.querySelector('.net-area');
    let at = null;
    const show = i => {
      at = Math.max(0,Math.min(d.points.length-1,i));
      const [when,value] = d.points[at], left = area.offsetLeft+area.offsetWidth*(when+HOUR/2-d.from)/wide;
      cursor.hidden = tip.hidden = false;
      cursor.style.left = left+'px';
      tip.innerHTML = `<b>${esc(hour(when))}</b><span>${odd(when) ? 'Unusual' : 'In this hour'} <b>${amount(value,d.unit)}</b></span>`;
      tip.style.left = Math.max(8,Math.min(chart.offsetWidth-tip.offsetWidth-8,left > chart.offsetWidth/2 ? left-tip.offsetWidth-12 : left+12))+'px';
    };
    const hide = () => { cursor.hidden = tip.hidden = true; at = null };
    chart.onpointermove = e => {
      const r = area.getBoundingClientRect(), t = d.from+(e.clientX-r.left)/r.width*wide-HOUR/2;
      show(d.points.reduce((best,p,i) => Math.abs(p[0]-t) < Math.abs(d.points[best][0]-t) ? i : best,0));
    };
    chart.onpointerleave = chart.onblur = hide;
    chart.onkeydown = e => {
      if (e.key==='Escape') return hide();
      const by = {ArrowLeft:-1,ArrowRight:1}[e.key];
      if (by) { e.preventDefault(); show((at ?? d.points.length)+by) }
    };
  }

  async function chart(box) {
    if (!box || box.dataset.read) return;
    box.dataset.read = '1';
    try { draw(box, await api('behavior/chart?finding='+encodeURIComponent(box.dataset.chart))) }
    catch (error) { box.innerHTML = `<p><small>${esc(error.message)}</small></p>` }
  }

  return {card, bind, chart};
})();
