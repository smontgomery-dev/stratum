'use strict';

// The console also opens from disk, so these visuals require no external fonts,
// icon services, module loader or chart runtime.
function illustration(kind) {
  const base = `<g stroke-linejoin="round">
    <path d="M8 58 50 37 92 58 50 79Z" fill="currentColor" opacity=".08"/>
    <path d="M12 57 50 38 88 57 50 76Z" stroke="currentColor" opacity=".45"/>
    <path d="M17 53 50 37 83 53V59L50 75 17 59Z" fill="#1a2028" stroke="#434b59"/>
    <path d="M17 53 50 37 83 53 50 69Z" fill="#343c46" stroke="#555e6b"/>
    <path d="M25 53 50 41 75 53 50 65Z" fill="currentColor" fill-opacity=".16" stroke="currentColor"/>
    <path d="M50 69v6" stroke="#656d79"/>
    <path d="m26 60 9 4.5m30 0 9-4.5" stroke="currentColor" stroke-width="1.8"/>
  </g>`;
  const rack = `<path d="M15 37 44 23 85 43v11L56 68 15 48Z" fill="#0d1219" stroke="#6a7381"/>
    <path d="M15 37 44 23 85 43 56 57Z" fill="#3f4753" stroke="#707885"/>
    <path d="M56 57 85 43v11L56 68Z" fill="#222934" stroke="#565e6a"/>
    <path d="m15 47 41 20 29-14" stroke="currentColor" stroke-width="1.4"/>
    <path d="m19 42 31 15" stroke="currentColor" stroke-width="3.5" stroke-dasharray="2.5 2"/>
    <path d="m61 59 19-9" stroke="#020304" stroke-width="4" stroke-dasharray="1.5 1.5"/>`;
  const building = (x,y,height) => {
    let windows = '';
    for (let n=5;n<height-3;n+=6) {
      windows += `<path d="M-11 ${n}l9 4.5M3 ${n+4}l9-4.5" stroke="${n%12===5?'currentColor':'#596577'}" stroke-width="2" stroke-dasharray="2.4 1.5"/>`;
    }
    return `<g transform="translate(${x} ${y-height})">
      <path d="M-14 0 0 7 14 0v${height}L0 ${height+7}l-14-7Z" fill="#111722" stroke="#626a76"/>
      <path d="M-14 0 0 7v${height}l-14-7Z" fill="#29313e"/>
      <path d="M-14 0 0-7 14 0 0 7Z" fill="#495362" stroke="#7f8996"/>
      <path d="M-9 0 0-4 9 0 0 4Z" fill="#282f39" stroke="currentColor"/>
      ${windows}</g>`;
  };
  const shapes = {
    switch: `<g transform="translate(0 5)">${rack}</g>
      <g transform="translate(0 -11)">${rack}</g>
      <path d="m38 28 10-5 13 6.5-10 5zM38 33l13 6.5 10-5" stroke="currentColor" stroke-width="2"/>`,
    check: `${base}
      <path d="M50 10q9 6 19 7v13q0 16-19 26-19-10-19-26V17q10-1 19-7Z" fill="#0e2d27" stroke="currentColor" stroke-width="2"/>
      <path d="M50 13q6 5 16 6v11q0 13-16 22Z" fill="currentColor" opacity=".22"/>
      <path d="m40 31 7 7 13-14" stroke="currentColor" stroke-width="4" stroke-linecap="round" stroke-linejoin="round"/>`,
    warning: `${base}
      <path d="M47 13q3-5 6 0l21 34q2 5-4 5H30q-6 0-4-5Z" fill="#3c2c11" stroke="currentColor" stroke-width="2.5"/>
      <path d="M50 13 72 50H50Z" fill="currentColor" opacity=".18"/>
      <path d="M50 25v10m0 8v.1" stroke="currentColor" stroke-width="4.5" stroke-linecap="round"/>`,
    ports: `<path d="M20 28 44 16 80 33V59L56 71 20 54Z" fill="#181e29" stroke="#7c8698"/>
      <path d="m20 28 24-12 36 17-24 12Z" fill="#3a424e" stroke="#7c8698"/>
      <path d="M56 45 80 33v26L56 71Z" fill="#282e37" stroke="#626b7a"/>
      <path d="M20 54 56 71 80 59M31 28l23 11m-16-14 23 11m-16-14 23 11" stroke="currentColor" stroke-width="1.6"/>
      <path d="M25 35 51 47v13l-7-3v4l-12-6v-4l-7-3Z" fill="#0c0f14" stroke="currentColor" stroke-width="1.5"/>
      <path d="M29 40l19 9" stroke="#ffcd88" stroke-width="4" stroke-dasharray="1.3 2"/>
      <path d="M60 48l6-3m3-2 6-3" stroke="currentColor" stroke-width="2"/>`,
    location: `${base}${building(45,50,31)}${building(64,55,19)}${building(34,58,14)}`,
    building: `${base}${building(60,50,31)}${building(42,58,42)}`
  };
  return `<svg class="illustration" aria-hidden="true" viewBox="0 0 100 86" fill="none" stroke-linejoin="round">
    <path d="M-5 39 85 84M5 29 100 76M21 21 108 65M5 66 95 21M20 75 110 30M37 83 110 46"
      stroke="currentColor" stroke-opacity=".17" stroke-dasharray="2 2"/>
    ${shapes[kind]}</svg>`;
}

// Intervals use the same horizontal positions in both views. Only online counts
// are joined by a line. Partial and failed requests retain their separate counts.
function pollPlot(buckets, hours, stacked, peak) {
  const width = buckets.length;
  const top = 4 * Math.ceil(peak/4);
  const time = stamp => new Date(stamp * 1000).toLocaleString([],hours === '168'
    ? {weekday:'short',hour:'numeric'} : {hour:'2-digit',minute:'2-digit'});
  const ticks = [4,3,2,1,0].map(i=>`<span><small>${(top*i/4).toLocaleString('en',{notation:'compact'})}</small></span>`);
  const keys = ['online','partial','error'];
  const legend = keys.map(k=>`<span class="${k}">${labels[k]}</span>`).join('');
  const controls = buckets.map(b => {
    const tip = `${time(b.start)} · ${b.online} online · ${b.partial} partial · ${b.error} errors`;
    return `<button aria-label="${escapeText(tip)}"></button>`;
  });
  const points = buckets.map((b,i)=>`${i+.5},${top-b.online}`).join(' ');
  const area = `<defs><linearGradient id="online-fill" x2="0" y2="1">
    <stop stop-color="var(--green)" stop-opacity=".27"/>
    <stop offset="1" stop-color="var(--green)" stop-opacity=".015"/></linearGradient></defs>
    <polygon points="0,${top} 0,${top-buckets[0].online} ${points} ${width},${top-buckets.at(-1).online} ${width},${top}"
      fill="url(#online-fill)"/>
    <polyline points="0,${top-buckets[0].online} ${points} ${width},${top-buckets.at(-1).online}"
      fill="none" stroke="var(--green)" stroke-width="2" stroke-linejoin="round" vector-effect="non-scaling-stroke"/>`;
  const bars = buckets.map((b,i)=>{
    let y = top;
    return (stacked ? keys : ['partial','error']).map(k=>{
      y -= b[k];
      return `<rect x="${i+.19}" y="${y}" width=".62" height="${b[k]}" class="${k}" fill="var(--tone)"/>`;
    }).join('');
  });
  return `<div class="legend">${legend}</div><div id="readout" hidden></div>
    <div class="plot"><div class="grid">${ticks.join('')}</div>
    <svg class="chart" viewBox="0 0 ${width} ${top}" preserveAspectRatio="none" aria-hidden="true">
      ${stacked?'':area}${bars.join('')}</svg>
    <div class="bars">${controls.join('')}</div></div>
    <div class="axis">${[0,6,12,18].map(i=>`<span>${time(buckets[i].start)}</span>`).join('')}<span>Now</span></div>`;
}
