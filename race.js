'use strict';

// History › Interfaces › Replay: the busiest ports as bars that grow and overtake each other
// over the period, with play, pause and a time slider. It reads the same history as the
// table beside it (GET /devices/{id}/long-history/port) and nothing is stored.
const portRace = (() => {
  const esc = escapeText, ROW = 46, SHOWN = 8, LENGTH = 24, still = matchMedia('(prefers-reduced-motion:reduce)');
  const ways = {total:'Traffic so far',rate:'Rate at that time'};
  let kept = {key:'',at:0,playing:true,way:'total',speed:1}, frame = 0, run = 0;

  // Rates between two readings are joined by a line. A gap in the readings counts as no traffic.
  function track(port,points,start,end,step) {
    const slots = Math.max(2,Math.round((end-start)/step)), rate = new Float64Array(slots), total = new Float64Array(slots+1);
    for (const p of points) { const i = Math.floor((p.at-start)/step+.001); if (i>=0 && i<slots) rate[i] = p.rx+p.tx }
    for (let i=0;i<slots;i++) total[i+1] = total[i]+rate[i]*step/8;
    return {...port,rate,total};
  }
  function value(t,way,f) {
    const list = t[way], x = f*(list.length-1), i = Math.min(list.length-2,Math.floor(x));
    return list[i]+(list[i+1]-list[i])*(x-i);
  }

  // box: where to draw. data: the ranking on the page. read: history.js, which keeps answers for some minutes.
  async function show(box,data,{read,path,rate,bytes,during}) {
    const mine = ++run, ports = data.interfaces.slice(0,14), key = JSON.stringify([ports.map(p => [p.device,p.port]),Math.round((data.end-data.start)/3600)]);
    cancelAnimationFrame(frame);
    if (kept.key!==key) Object.assign(kept,{key,at:0,playing:!still.matches});
    box.innerHTML = empty('activity','Reading the replay','Getting the history of the busiest ports.');
    const answers = await Promise.all(ports.map(p => read(path(p.device,p.port)).catch(() => null)));
    if (mine!==run || !box.isConnected) return;
    const good = answers.filter(a => a?.points?.length);
    if (!good.length) { box.innerHTML = empty('activity','Nothing to replay','No port has recorded traffic over time in this period.'); return }
    const {start,end,step} = good[0], tracks = ports.flatMap((p,i) => answers[i]?.points?.length ? [track(p,answers[i].points,start,end,step)] : []);
    const rows = Math.min(SHOWN,tracks.length);

    box.innerHTML = `<div class="race"><div class="race-head"><div class="segmented" role="group" aria-label="What the bars show">${Object.entries(ways).map(([k,v]) => `<button type="button" data-way="${k}" aria-pressed="${k===kept.way}">${v}</button>`).join('')}</div>
        <b class="race-when"></b></div>
      <ol class="race-rows" style="height:${rows*ROW}px" aria-label="Busiest ports">${tracks.map(t => `<li><span class="race-name"><b>${esc(t.port)}</b><small>${esc(t.device_name)}${t.description ? ' · '+esc(t.description) : ''}</small></span><span class="race-bar"><i></i></span><b class="race-value"></b></li>`).join('')}</ol>
      <div class="race-tools"><button type="button" class="primary" data-play></button>
        <input type="range" min="0" max="1000" step="1" aria-label="Time in the period">
        <label class="inline">Speed <select data-speed>${[[.5,'½×'],[1,'1×'],[2,'2×'],[4,'4×']].map(([n,v]) => `<option value="${n}" ${n===kept.speed ? 'selected' : ''}>${v}</option>`).join('')}</select></label></div>
      <p class="net-note">In and out together. The ${formatCount(tracks.length)} busiest ports of the period take part, and the ${rows} in front are shown. Close the replay to see all of them in the table.</p></div>`;
    const find = s => box.querySelector(s), play = find('[data-play]'), slider = find('input[type=range]'), when = find('.race-when');
    tracks.forEach((t,i) => { const li = box.querySelectorAll('.race-rows li')[i]; Object.assign(t,{li,bar:li.querySelector('i'),text:li.querySelector('.race-value'),y:null}) });
    let last = 0, said = 0, spoken = '';

    // Only transforms and opacity move, so a row never makes the page lay out again.
    function draw(dt,jump) {
      const now = tracks.map(t => [t,value(t,kept.way,kept.at)]).sort((a,b) => b[1]-a[1]), top = Math.max(1,now[0][1]), words = jump || (said += dt)>.1;
      if (words) said = 0;
      now.forEach(([t,v],place) => {
        const to = Math.min(place,rows)*ROW;
        t.y = t.y===null || jump ? to : t.y+(to-t.y)*(1-Math.exp(-dt*9));
        t.li.style.transform = `translate3d(0,${t.y.toFixed(2)}px,0)`;
        t.li.style.opacity = Math.max(0,Math.min(1,(rows*ROW-t.y)/ROW*1.6)).toFixed(2);
        t.li.inert = place>=rows;
        t.bar.style.transform = `translate3d(${(Math.max(.004,v/top)*100-100).toFixed(2)}%,0,0)`;
        if (words) { const text = kept.way==='total' ? bytes(v) : rate(v); if (t.text.textContent!==text) t.text.textContent = text }
      });
      if (!words) return;
      const text = during(Math.min(end-step,start+Math.floor(kept.at*(end-start)/step)*step),step);
      if (text!==spoken) when.textContent = spoken = text;
      slider.value = Math.round(kept.at*1000);
      slider.setAttribute('aria-valuetext',text);
    }
    function label() { play.innerHTML = icon(kept.playing ? 'pause' : 'play')+(kept.playing ? 'Pause' : kept.at>=1 ? 'Play again' : 'Play') }
    function tick(time) {
      if (mine!==run || !box.isConnected) return;
      const dt = Math.min(.05,(time-last)/1000);
      last = time;
      if (kept.playing) { kept.at = Math.min(1,kept.at+dt*kept.speed/LENGTH); if (kept.at>=1) { kept.playing = false; label() } }
      draw(dt);
      // After the end or a pause the rows still slide to their places, then drawing stops.
      const settled = tracks.every(t => Math.abs(t.y-Math.round(t.y/ROW)*ROW)<.3);
      if (kept.playing || !settled) frame = requestAnimationFrame(tick); else { frame = 0; draw(1,true) }
    }
    function go() { cancelAnimationFrame(frame); last = performance.now(); frame = requestAnimationFrame(tick) }
    play.onclick = () => { if (!kept.playing && kept.at>=1) kept.at = 0; kept.playing = !kept.playing; label(); go() };
    slider.oninput = () => { kept.at = slider.value/1000; kept.playing = false; label(); if (still.matches) draw(1,true); else go() };
    find('[data-speed]').onchange = e => { kept.speed = Number(e.target.value) };
    for (const b of box.querySelectorAll('[data-way]')) b.onclick = () => {
      kept.way = b.dataset.way;
      for (const o of box.querySelectorAll('[data-way]')) o.setAttribute('aria-pressed',String(o===b));
      if (still.matches) draw(1,true); else go();
    };
    label();
    draw(1,true);
    if (kept.playing) go();
  }
  return {show};
})();
