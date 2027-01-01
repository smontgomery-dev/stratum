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
  const time = stamp => new Date(stamp * 1000).toLocaleString([],Number(hours) > 4000
    ? {month:'short',day:'numeric',year:'numeric'} : Number(hours) > 168 ? {month:'short',day:'numeric'} : Number(hours) > 24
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

// Multi-colour line art for alerts and issues, in the style of the organization
// and site artwork: navy outlines, soft fills and small network nodes.
function alertArt(kind) {
  const N='#1d3557', L='#dceaf8', B='#3a7bd5', G='#43a85a', O='#f07e1b', Y='#f6c343', R='#e5484d';
  const node = (x,y,c) => `<circle cx="${x}" cy="${y}" r="1.5" fill="${c}" stroke="${N}" stroke-width=".8"/>`;
  const shapes = {
    lock: `<path d="M3 8.5h2.5M18.5 8.5H21" stroke="${B}"/>${node(2.2,8.5,G)}${node(21.8,8.5,B)}
      <path d="M12 2.5 18.5 5v6c0 5-3 8.2-6.5 10.3C8.5 19.2 5.5 16 5.5 11V5Z" fill="${L}" stroke="${N}"/>
      <path d="M12 2.5V21.3C8.5 19.2 5.5 16 5.5 11V5Z" fill="${G}" fill-opacity=".28"/>
      <path d="M10 11.5V9.8a2 2 0 0 1 4 0v1.7" fill="none" stroke="${N}"/>
      <rect x="8.5" y="11.5" width="7" height="5.5" rx="1" fill="${O}" stroke="${N}"/>
      <path d="M12 13.4v1.6" stroke="${N}" stroke-width="1.4"/>`,
    critical: `<path d="M8.2 2.5h7.6l5.7 5.7v7.6l-5.7 5.7H8.2l-5.7-5.7V8.2Z" fill="${R}" stroke="${N}"/>
      <path d="M12 7v6.2m0 3.3v.1" stroke="#fff" stroke-width="2.2"/>`,
    warning: `<path d="M12 2.8 22 20.5H2Z" fill="${Y}" stroke="${N}"/>
      <path d="M12 9v5.5m0 2.8v.1" stroke="${N}" stroke-width="2"/>`,
    port: `<rect x="5.5" y="3" width="13" height="10" rx="1.2" fill="${L}" stroke="${N}"/>
      <path d="M8 6.5v2.5m2-2.5v2.5m2-2.5v2.5m2-2.5v2.5m2-2.5v2.5" stroke="${O}"/>
      <path d="M12 13v3.5m0 3v1.5" stroke="${B}" stroke-width="1.8"/><path d="m9.5 18.8 5-3.4" stroke="${R}" stroke-width="1.6"/>
      ${node(4,21.5,G)}${node(20,21.5,B)}<path d="M5.5 21.5h13" stroke="${B}" stroke-dasharray="1.5 1.5"/>`,
    link: `${node(4.5,12,G)}${node(19.5,12,B)}<circle cx="4.5" cy="12" r="3" fill="${G}" stroke="${N}"/><circle cx="19.5" cy="12" r="3" fill="${B}" stroke="${N}"/>
      <path d="M7.5 12h3m3 0h3" stroke="${N}" stroke-dasharray="1.6 1.4"/><path d="m10.4 9.4 3.2 5.2m0-5.2-3.2 5.2" stroke="${R}" stroke-width="1.8"/>`,
    device: `<rect x="2.5" y="7" width="19" height="9" rx="1.5" fill="${L}" stroke="${N}"/>
      <path d="M5 11h2m1.5 0h2m1.5 0h2" stroke="${G}" stroke-width="2"/><path d="M5 13.5h9" stroke="${N}" stroke-opacity=".35"/>
      <circle cx="18.5" cy="6.5" r="4" fill="${R}" stroke="${N}"/><path d="m16.9 4.9 3.2 3.2m0-3.2-3.2 3.2" stroke="#fff" stroke-width="1.4"/>
      ${node(7,20.5,B)}${node(17,20.5,G)}<path d="M7 16v3m10-3v3" stroke="${B}"/>`,
    power: `<rect x="2.5" y="6.5" width="17" height="11" rx="1.5" fill="${L}" stroke="${N}"/><path d="M19.5 10h2v4h-2" fill="${L}" stroke="${N}"/>
      <path d="M12.5 8 8.5 12.5h3L10.5 16l4-4.5h-3Z" fill="${Y}" stroke="${N}" stroke-width=".9"/>`,
    hardware: `<path d="M8 3v3m4-3v3m4-3v3M8 18v3m4-3v3m4-3v3M3 8h3m-3 4h3m-3 4h3M18 8h3m-3 4h3m-3 4h3" stroke="${O}"/>
      <rect x="6" y="6" width="12" height="12" rx="1.5" fill="${L}" stroke="${N}"/><rect x="9" y="9" width="6" height="6" fill="${Y}" stroke="${N}"/>
      <path d="M12 10.3v2.2m0 1.4v.1" stroke="${R}" stroke-width="1.5"/>`,
    sync: `<path d="M4.5 10a7.6 7.6 0 0 1 13.4-3.6L19.5 8" fill="none" stroke="${B}" stroke-width="1.8"/><path d="M20 3.5V8h-4.5" fill="none" stroke="${B}" stroke-width="1.8"/>
      <path d="M19.5 14a7.6 7.6 0 0 1-13.4 3.6L4.5 16" fill="none" stroke="${O}" stroke-width="1.8"/><path d="M4 20.5V16h4.5" fill="none" stroke="${O}" stroke-width="1.8"/>
      ${node(12,12,G)}`
  };
  return `<svg class="alert-art" viewBox="0 0 24 24" fill="none" stroke-width="1.3" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">${shapes[kind]||shapes.warning}</svg>`;
}

// Wizard card artwork comes from a 5×3 sheet of the supplied illustrations.
const wizardCells = ['vpc','routing','vlan','wireless','profile','setup','lacp','firmware','restart','poe','vxlan','edge','static','management'];
function wizardArt(kind) {
  if (kind==='bootstrap') return '<i class="wizard-art illustrated art-locations" aria-hidden="true"></i>';
  const at = wizardCells.indexOf(kind);
  if (at<0) return '';
  return `<i class="wizard-art" style="background-position:${at%5*25}% ${Math.floor(at/5)*50}%" aria-hidden="true"></i>`;
}
// Switch face. The front panel is generated for every vendor from one model:
// each reported interface is parsed into chassis unit (stack member, FPC, line
// card or FEX), module (built-in ports, uplink module, PIC) and front-panel
// number. A hardware port map may then fill the built-in bank, including sockets
// the switch did not report. Everything else is drawn only as reported. The
// slot number, the position in a report and the interface name stay separate.
const switchFace = (() => {
  const T1 = '1000BASE-T', T10 = '10GBASE-T', MG = 'Multigigabit', FE = '10/100BASE-TX';
  // Built-in front-panel banks per model: [first, last, media]. Numbers are the
  // labels printed on the panel, so Junos banks start at 0. Uplink modules,
  // breakout lanes and modular line cards are never assumed.
  const catalog = [
    // FortiSwitch models with more than the copper ports and cages their name states
    [/^FortiSwitch 424E-FIBER$/i, [[1,24,'SFP'],[25,28,'SFP+']]],
    [/^FortiSwitch 548D/, [[1,48,T1],[49,52,'SFP+'],[53,54,'QSFP+']]],
    [/^FortiSwitch 1024E/, [[1,24,'SFP+'],[25,26,'QSFP28']]],
    [/^FortiSwitch T1024[EF]/, [[1,24,T10],[25,26,'QSFP28']]],
    [/^FortiSwitch 1048[EG]/, [[1,48,'SFP+'],[49,54,'QSFP28']]],
    [/^FortiSwitch 2048F/, [[1,48,'SFP28'],[49,56,'QSFP28'],[57,58,'SFP+']]],
    [/^FortiSwitch 3032E/, [[1,32,'QSFP28']]],
    [/^FortiSwitch 3032G/, [[1,32,'QSFP28'],[33,34,'SFP+']]],
    [/^DCS-7280CR-48\b/, [[1,48,'QSFP28'],[49,56,'QSFP+']]],
    // Juniper models whose library entry lists ge and xe for the same cage
    [/^EX4600-40F\b/, [[0,23,'SFP+'],[24,27,'QSFP+']]],
    [/^QFX5100-96S\b/, [[0,95,'SFP+'],[96,103,'QSFP+']]],
    // Cisco Nexus
    [/^N9K-C93108TC-(?:EX|FX3P|FX3|FX)\b/, [[1,48,T10],[49,54,'QSFP28']]],
    [/^N9K-C93180YC-(?:EX|FX3|FX)\b/, [[1,48,'SFP28'],[49,54,'QSFP28']]],
    [/^N9K-C93240YC-FX2\b/, [[1,48,'SFP28'],[49,60,'QSFP28']]],
    [/^N9K-C9336C-FX2\b/, [[1,36,'QSFP28']]],
    [/^N9K-C9348GC-FXP\b/, [[1,48,T1],[49,52,'SFP28'],[53,54,'QSFP28']]],
    [/^N3K-C3172PQ\b/, [[1,48,'SFP+'],[49,54,'QSFP+']]],
    [/^N3K-C3172TQ\b/, [[1,48,T10],[49,54,'QSFP+']]],
    [/^N3K-C3048TP\b/, [[1,48,T1],[49,52,'SFP+']]],
    // Cisco Catalyst, built-in ports of module 0 on each stack member
    [/^C9300L?-(24|48)[TPUH]\b/, m=>[[1,+m[1],T1]]],
    [/^C9300X?-(24|48)(?:UXM|UX|UN|HXN|HX|UB)\b/, m=>[[1,+m[1],MG]]],
    [/^C9300-(24|48)S\b/, m=>[[1,+m[1],'SFP']]],
    [/^C9300X-(12|24)Y\b/, m=>[[1,+m[1],'SFP28']]],
    [/^C9200L?-(24|48)[TP]\b/, m=>[[1,+m[1],T1]]],
    [/^C9500-48Y4C\b/, [[1,48,'SFP28'],[49,52,'QSFP28']]],
    [/^C9500-24Y4C\b/, [[1,24,'SFP28'],[25,28,'QSFP28']]],
    [/^C9500-32C\b/, [[1,32,'QSFP28']]],
    [/^C9500-16X\b/, [[1,16,'SFP+']]],
    [/^WS-C(?:2960XR?|2960X|3650|3850)-(24|48)[A-Z]/, m=>[[1,+m[1],T1]]],
    // Cisco Business models the library does not list. Multigigabit models are left out.
    [/^CBS[23]\d0-(8|16|24|48)(?:T|P|FP|PP)(?:-E)?-([24])G\b/, m=>[[1,+m[1],T1],[+m[1]+1,+m[1]+Number(m[2]),'SFP']]],
    [/^CBS[23]\d0-(24|48)(?:T|P|FP|PP)-4X\b/, m=>[[1,+m[1],T1]]],
    // Arista (Ethernet49/1 is the first lane of cage 49)
    [/^DCS-7(?:050SX3|280SR3)-48YC8\b/, [[1,48,'SFP28'],[49,56,'QSFP100']]],
    [/^DCS-7050SX3-48YC12\b/, [[1,48,'SFP28'],[49,60,'QSFP100']]],
    [/^DCS-7050TX3-48C8\b/, [[1,48,T10],[49,56,'QSFP100']]],
    [/^DCS-7050CX3-32S\b/, [[1,32,'QSFP100'],[33,34,'SFP+']]],
    [/^DCS-720XP-48ZC2\b/, [[1,48,MG],[49,52,'SFP25'],[53,54,'QSFP100']]],
    [/^DCS-720XP-24ZY4\b/, [[1,24,MG],[25,28,'SFP25']]],
    [/^DCS-70(?:10T|48T)-48\b/, [[1,48,T1],[49,52,'SFP+']]],
    // Juniper, PIC 0 of each FPC
    [/^EX(?:2300|3400|4300|4400)-(24|48)(?:T|P|MP)\b/, m=>[[0,+m[1]-1,T1]]],
    [/^EX4400-(24|48)F\b/, m=>[[0,+m[1]-1,'SFP']]],
    [/^QFX5120-48Y\b/, [[0,47,'SFP28'],[48,55,'QSFP28']]],
    [/^QFX5120-48T\b/, [[0,47,T10],[48,53,'QSFP28']]],
    [/^QFX5110-48S\b/, [[0,47,'SFP+'],[48,51,'QSFP28']]],
    [/^QFX5100-48S\b/, [[0,47,'SFP+'],[48,53,'QSFP+']]],
    // Dell OS10, slot 1 of each unit
    [/^S52(12|24|48|96)F-ON\b/, m=>[[1,+m[1],'SFP28']]],
    [/^S5232F-ON\b/, [[1,32,'QSFP28'],[33,34,'SFP+']]],
    [/^N3248TE-ON\b/, [[1,48,T1]]],
    // HPE Aruba fixed models whose names do not state the port mix
    [/^(?:[A-Z]{1,2}\d\w*\s+)?8325-48Y8C\b/, [[1,48,'SFP28'],[49,56,'QSFP28']]],
    [/^(?:[A-Z]{1,2}\d\w*\s+)?8325-32C\b/, [[1,32,'QSFP28']]]
  ];
  const labels = {
    live:'Connected', slow:'10 / 100 Mbps', down:'Disconnected', disabled:'Disabled',
    fault:'Error / security lock', warn:'Warning', blocked:'Blocked', unknown:'Unknown', missing:'Not reported'
  };
  const core = ['live','slow','down','disabled','fault'];

  function state(p) {
    if (!p) return 'missing';
    if (p.security_locked) return 'fault';
    if (connected(p)) {
      const speed = String(p.speed).trim().replace(/^a-/i,'');
      return /^(?:10|100)(?:m(?:b(?:ps|\/s)?)?)?$/i.test(speed) ? 'slow' : 'live';
    }
    const value = String(p.state).toLowerCase().replace(/[\s_-]/g,'');
    if (['errdisabled','errdisable','error','fault','failed','linkfault'].includes(value)) return 'fault';
    if (['warning','suspended','inactive','sfpinvalid'].includes(value)) return 'warn';
    if (['blocking','blocked','discarding'].includes(value)) return 'blocked';
    if (['admindown','administrativelydown','disabled','shutdown'].includes(value)) return 'disabled';
    if (['notconnect','notconnected','disconnected','down','linkdown','sfpabsent','xcvrabsent','nopresent','notpresent','lowerlayerdown'].includes(value)) return 'down';
    return 'unknown';
  }

  // An original stepped jack and transceiver silhouette for legends and lists.
  function symbol(tone,optic=false) {
    const shape = optic ? 'M1 3H11L13 5H19L21 3H31V21H1Z' :
      'M1 7H7V4H11V1H21V4H25V7H31V23H1Z';
    const statusIcon = tone==='blocked' ? '<circle cx="16" cy="14" r="6"/><path d="m12 10 8 8"/>' :
      ['warn','fault'].includes(tone) ? '<path d="M16 9v6m0 4v.1"/>' :
      tone==='unknown' ? '<path d="M13 11a3 3 0 1 1 4 3l-1 1v.5m0 3.5v.1"/>' : '';
    return `<svg class="socket tone-${tone}" viewBox="0 0 32 24" aria-hidden="true">
      <path class="opening" d="${shape}" fill="currentColor"/>
      ${statusIcon?`<g fill="none" stroke="#11151b" stroke-width="2.6" stroke-linecap="round">${statusIcon}</g>`:''}</svg>`;
  }

  // The drawn socket on the face: a dark well in the metal cage. A port in use
  // fills it with its tone; an empty one shows its contacts and latch.
  function socket(tone,kind) {
    const wide = kind==='qsfp', w = wide ? 40 : 32, mid = w/2;
    const mark = tone==='fault' || tone==='warn' ? `<path class="mark" d="M${mid} 7.5v7.5m0 4.6v.1"/>` :
      tone==='blocked' ? `<path class="mark" d="m${mid-4.5} 9.5 9 9"/>` :
      tone==='unknown' ? `<path class="mark" d="M${mid-2.8} 10.4a2.9 2.9 0 1 1 3.8 2.8l-1 .9v1.2m0 3.7v.1"/>` : '';
    let inner;
    if (['down','missing','deco'].includes(tone)) inner = kind==='rj45'
      ? `<path class="opening" d="M4.5 9.5H9.5V6.5H12.5V4H19.5V6.5H22.5V9.5H27.5V23.5H4.5Z"/>
         <path class="pins" d="M8.5 18.5v5m2.15-5v5m2.15-5v5m2.15-5v5m2.15-5v5m2.15-5v5m2.15-5v5m2.15-5v5"/>`
      : `<rect class="opening" x="4" y="4.5" width="${w-8}" height="19" rx="1.5"/>
         <path class="pins" d="M7.5 11.5H${w-7.5}"/><path class="latch" d="M${mid-5} 23.5v-3.5h10v3.5"/>`;
    else inner = `<rect class="opening" x="2.5" y="2.5" width="${w-5}" height="23" rx="2.5"/>
         <path class="shine" d="M5 3.6H${w-5}"/>${kind==='rj45'
      ? `<path class="lip" d="M${mid-4.5} 2.5h9v3.2h-9Z"/><path class="pins" d="M8.5 21v4.5m2.15-4.5v4.5m2.15-4.5v4.5m2.15-4.5v4.5m2.15-4.5v4.5m2.15-4.5v4.5m2.15-4.5v4.5m2.15-4.5v4.5"/>`
      : `<rect class="lip" x="5.5" y="19" width="${w-11}" height="3.8" rx="1"/>`}`;
    return `<svg class="socket tone-${tone} ${kind}" viewBox="0 0 ${w} 28" preserveAspectRatio="none" aria-hidden="true">
      <rect class="well" x=".6" y=".6" width="${w-1.2}" height="26.8" rx="4"/><g class="body">${inner}</g>${mark}</svg>`;
  }

  // The same socket at list size, used wherever a port state is shown.
  function glyph(tone,optic=false) {
    return socket(tone,optic?'sfp':'rj45').replace('class="socket ','class="socket port-glyph ');
  }

  const kindOf = media => /QSFP/i.test(media) ? 'qsfp' : /SFP|cage|optic|fib/i.test(media) ? 'sfp' : 'rj45';
  // Media named by the interface family when neither the switch nor the
  // hardware map says. Never inferred from negotiated speed.
  function familyMedia(family) {
    const f = String(family||'').toLowerCase();
    if (/^(?:hu|hundred|ce|fourhundred|twohundred|fo|forty)/.test(f)) return 'QSFP';
    if (f==='et') return 'QSFP';
    if (/^(?:te|xe|twe|tf)$|^(?:ten|twentyfive)/.test(f)) return 'SFP';
    if (/^(?:fa|fast|gi|gigabit|ge|fe|mge|tw|two|fi|five)/.test(f)) return 'RJ45';
    return '';
  }
  function reportedMedia(p) {
    const value = String(p.connector ?? p.media ?? p.transceiver ?? '').trim();
    if (!value) return '';
    if (/qsfp/i.test(value)) return value.toUpperCase().replace(/^.*?(QSFP[\w+-]*).*$/,'$1');
    if (/sfp/i.test(value)) return value.toUpperCase().replace(/^.*?(SFP[\w+-]*).*$/,'$1');
    if (/rj-?45|copper|base-?t/i.test(value)) return 'RJ45';
    return '';
  }

  function cleanModel(model) {
    // Nexus models are reported as N9K-C93108TC-EX or Nexus 3172PQ.
    return String(model||'').trim().replace(/^(?:cisco\s+)?W?(CBS\d{3}-)/i,'$1').replace(/^(?:cisco\s+)?nexus\s*(\d{4})/i,(_,n)=>(n[0]==='3'?'N3K-C':'N9K-C')+n)
      .replace(/^(?:Aruba|HPE Aruba(?: Networking)?)\s+/i,'');
  }
  // Aruba model names carry the port mix, for example "6300M 48G CL4 PoE 4SFP56"
  // or "2930F-48G-PoE+-4SFP+". Only that stated mix may add unreported sockets.
  function arubaBanks(model) {
    const m = /\b(8|12|16|24|48)(G|SR\d?)\b.*?\b([1-8])SFP(56|28|\+)?(?![\w])/i.exec(String(model||''));
    if (!m) return null;
    const copper = Number(m[1]), fiber = Number(m[3]);
    return [[1,copper,/^SR/i.test(m[2])?MG:T1],[copper+1,copper+fiber,'SFP'+(m[4]||'')]];
  }
  // Built-in ports of each model from switch_models.js (generated from the
  // NetBox device-type library): interface names and media per front socket.
  const norm = s => String(s||'').toUpperCase().replace(/[^A-Z0-9+]/g,'');
  const table = () => typeof switchModels==='object' ? switchModels : {};
  let modelIndex = null;
  function indexModels() {
    if (modelIndex) return modelIndex;
    modelIndex = new Map();
    const add = (key,id) => {
      if (key.length<4) return;
      const ids = modelIndex.get(key) || [];
      if (!ids.includes(id)) ids.push(id);
      modelIndex.set(key,ids);
    };
    for (const [id,[name]] of Object.entries(table())) {
      add(id,id);
      add(norm(name.replace(/^(?:Catalyst|Nexus|Aruba|HPE)\s+/i,'').replace(/\s+(?:Front-to-Back|Back-to-Front)$/i,'')),id);
      // Arista airflow (-F, -R, -DC-F) and Juniper airflow (-AFO2) suffixes do not change ports.
      add(id.replace(/(?:DC)?[FR]$|AF[IO]\d?$/,''),id);
    }
    return modelIndex;
  }
  const modelCache = new Map();
  // Returns {id, name, platform, ports:[[interface, media]]} or null.
  function modelData(model) {
    const raw = cleanModel(model);
    if (modelCache.has(raw)) return modelCache.get(raw);
    const all = table(), index = indexModels();
    // Several entries only match when they describe the same ports.
    const pick = ids => ids?.length && new Set(ids.map(id=>all[id][1])).size===1 ? ids[0] : null;
    const key = norm(raw.replace(/\s+(?:switch|swch)$/i,''));
    const part = /\b(JL\d{3}[A-Z]|R\d[A-Z]\d{2}A)\b/i.exec(raw)?.[1]?.toUpperCase();
    let id = part ? pick([...index.keys()].filter(k=>k.startsWith(part)).flatMap(k=>index.get(k))) : null;
    if (!id) id = pick(index.get(key));
    if (!id && key.length>=6) {
      // A shortened report (QFX5120-48Y-AFO for QFX5120-48Y-AFO2), or a licence suffix (C9300-48P-E).
      id = pick([...index.keys()].filter(k=>k.startsWith(key)).flatMap(k=>index.get(k)));
      const shorter = [...index.keys()].filter(k=>k.length>=6 && key.startsWith(k) && key.length-k.length<=2)
        .sort((a,b)=>b.length-a.length)[0];
      if (!id && shorter) id = pick(index.get(shorter));
    }
    let result = null;
    if (id) {
      const [name,runs,platform] = all[id];
      const ports = [];
      for (const run of runs.split(';')) {
        const [span,media] = run.split('=');
        const m = /^(.*)\{(\d+)-(\d+)\}(.*)$/.exec(span);
        if (!m) ports.push([span,media]);
        else for (let n=+m[2];n<=+m[3];n++) ports.push([m[1]+n+m[4],media]);
      }
      result = {id,name,platform,ports};
    }
    modelCache.set(raw,result);
    return result;
  }
  // Media of each built-in socket keyed "P|number" (main ports) or "module|number".
  const socketCache = new Map();
  function sockets(model) {
    const data = modelData(model);
    if (!data) return null;
    if (socketCache.has(data.id)) return socketCache.get(data.id);
    // Models whose main families reuse numbers (Fa0/1 and Gi0/1) cannot be keyed by
    // number. Module cages listed twice (Gi1/1/1, Te1/1/1) keep the later family.
    let map = new Map();
    for (const [name,media] of data.ports) {
      const at = parse(name,data.platform,model);
      if (!at || at.number==null) continue;
      const key = (at.primary?'P':at.module)+'|'+at.number;
      if (at.primary && map.has(key)) {map = null; break}
      map.set(key,media);
    }
    socketCache.set(data.id,map);
    return map;
  }
  // A FortiSwitch model number ends in its copper port count; the SFP cages follow.
  function fortiBanks(model) {
    const m = /^FortiSwitch [1-6](08|24|48)[A-Z](?:-F?POE)?$/.exec(String(model||''));
    return m && [[1,+m[1],T1],[+m[1]+1,+m[1]+(m[1]==='08'?2:4),'SFP']];
  }
  function hardware(model) {
    const forti = !/^FortiSwitch (?:548D|424E-F[Ii])/.test(String(model||'')) && fortiBanks(model);
    if (forti) return forti;
    const map = sockets(model);
    if (map) {
      const banks = [];
      const numbers = [...map.keys()].filter(k=>k.startsWith('P|')).map(k=>+k.slice(2)).sort((a,b)=>a-b);
      for (const n of numbers) {
        const media = map.get('P|'+n), last = banks.at(-1);
        if (last && last[1]===n-1 && last[2]===media) last[1] = n;
        else banks.push([n,n,media]);
      }
      if (banks.length) return banks;
    }
    const name = cleanModel(model);
    for (const [match,banks] of catalog) {
      const m = match.exec(name);
      if (m) return typeof banks==='function' ? banks(m) : banks;
    }
    return arubaBanks(name);
  }
  const modularArista = model => /^DCS-7[358]\d\d/i.test(cleanModel(model));
  const modularNexus = model => /^N[79]K-C9[45]\d\d\b|^N7K/i.test(cleanModel(model));

  // On these models the 10G uplinks are numbered from 1 again, beside gi1 and up.
  const businessUplinks = model => /^(?:CBS[23]\d0-.*-\dX|C1300-\d+(?:T|F?P|MGP)-\dX|C1000-\d+(?:T|F?P)-\dX|WS-C2960(?:S|XR?|RX)-\d+[A-Z]*D-)/i.test(cleanModel(model));
  // Fast Ethernet Catalysts with Gi0/1 and Gi0/2 beside Fa0/1 and up.
  const fastUplinks = model => /^WS-C2960(?:[-+]|C-|CPD-)/i.test(cleanModel(model));

  const family = /^(eth(?:ernet)?|gi(?:gabitethernet)?|fa(?:stethernet)?|te(?:ngigabitethernet)?|twe(?:ntyfivegig(?:abitethernet|e))?|tw(?:ogigabitethernet)?|fi(?:vegigabitethernet)?|fo(?:rtygigabitethernet)?|hu(?:ndredgig(?:abitethernet|e))?|twohundredgige|fourhundredgige)\s*(\d+(?:\/\d+){0,3})(?::(\d+))?$/i;

  // Returns {unit, title, module, primary, number, lane, family} or null for
  // interfaces with no front-panel socket (VLANs, aggregates, management).
  function parse(name,platform,model) {
    const port = String(name||'').trim();
    let m;
    if ((m = /^Port (\d+)$/i.exec(port))) return {unit:'',module:'',primary:true,number:+m[1],family:'port'};
    if (platform==='fortiswitch') return (m = /^port(\d+)$/.exec(port)) ? {unit:'',module:'',primary:true,number:+m[1],family:'port'} : null;
    if ((platform==='aoscx' || !platform) && (m = /^(\d+)\/(\d+)\/(\d+)$/.exec(port)))
      return {unit:m[1],title:'Member '+m[1],module:m[2],primary:m[2]==='1',number:+m[3]};
    if (platform==='aoss' && (m = /^(?:(\d+)\/)?([A-Z]?)(\d+)$/.exec(port)))
      return {unit:m[1]||'',title:m[1]?'Member '+m[1]:'',module:m[2],primary:!m[2],number:+m[3]};
    if ((m = /^(ge|xe|et|mge|fe|ce)-(\d+)\/(\d+)\/(\d+)(?::(\d+))?$/i.exec(port)))
      return {unit:m[2],title:'FPC '+m[2],module:m[3],primary:m[3]==='0',number:+m[4],lane:m[5],family:m[1]};
    if ((platform==='os10' || !platform && /^ethernet\d/.test(port)) && (m = /^ethernet(\d+)\/(\d+)\/(\d+)(?::(\d+))?$/i.exec(port)))
      return {unit:m[1],title:'Unit '+m[1],module:m[2],primary:m[2]==='1',number:+m[3],lane:m[4],family:'ethernet'};
    if (platform==='sonic' && (m = /^Ethernet(\d+)$/.exec(port))) return {unit:'',module:'',number:null,index:+m[1],family:'sonic',primary:true};
    if ((m = /^Eth(\d+)\/(\d+)(?:\/(\d+))?$/.exec(port)) && platform==='sonic')
      return {unit:'',module:'',primary:true,number:+m[2],lane:m[3],family:'eth'};
    if (!(m = family.exec(port))) return null;
    const fam = m[1], path = m[2].split('/').map(Number), colon = m[3];
    if (/^(?:gi(?:gabitethernet)?)$/i.test(fam) && m[2]==='0/0' && platform!=='ios') return null;
    if (/^te/i.test(fam) && businessUplinks(model)) {
      const unit = path.length===3 ? String(path[0]) : '';
      return {unit,title:unit && 'Member '+unit,module:'Te',primary:false,number:path.at(-1),family:fam};
    }
    if (/^gi/i.test(fam) && path.length===2 && fastUplinks(model)) return {unit:'',module:'Gi',primary:false,number:path[1],family:fam};
    const nexus = platform==='nxos' || (!platform && /^eth/i.test(fam) && path.length>=2);
    if (platform==='eos' || (!platform && /^eth/i.test(fam) && path.length===1)) {
      if (path.length===1) return {unit:'',module:'',primary:true,number:path[0],family:fam};
      if (path.length===2 && !modularArista(model)) return {unit:'',module:'',primary:true,number:path[0],lane:path[1],family:fam};
      return {unit:String(path[0]),title:'Slot '+path[0],module:'',primary:true,number:path[1],lane:path[2],family:fam};
    }
    if (nexus && /^eth/i.test(fam)) {
      if (path.length===3 && path[0]>=100)
        return {unit:'FEX'+path[0],title:'FEX '+path[0],foreign:true,module:String(path[1]),primary:path[1]===1,number:path[2],family:fam};
      const slot = String(path[0]);
      return {unit:slot,title:modularNexus(model)?'Slot '+slot:'',module:'',primary:true,number:path[1],lane:path[2] ?? colon,family:fam};
    }
    if (path.length===3) return {unit:String(path[0]),title:'Member '+path[0],module:String(path[1]),primary:path[1]===0,number:path[2],lane:colon,family:fam};
    if (path.length===2) return {unit:'',module:String(path[0]),primary:true,number:path[1],lane:colon,family:fam};
    if (path.length===1) return {unit:'',module:'',primary:true,number:path[0],family:fam};
    return {unit:String(path[0]),title:'Member '+path[0],module:path.slice(1,-1).join('/'),primary:false,number:path.at(-1),family:fam};
  }

  const range = (a,b) => a===b ? String(a) : a+'–'+b;

  // Splits reported sockets into banks wherever the media changes.
  function reportedBanks(items,hint=()=>'') {
    const banks = [];
    for (const item of items) {
      const media = reportedMedia(item.p) || (item.module==='Te' ? 'SFP+' : hint(item)) || familyMedia(item.family);
      const last = banks.at(-1);
      if (last && last.media===media) last.slots.push(item);
      else banks.push({media,slots:[item]});
    }
    return banks;
  }

  // Physical front panels, checked against vendor drawings and photos in the
  // NetBox device-type library. Tokens, left to right:
  //   a-b      built-in ports a..b in two rows (odd or first number on top)
  //   a-b:1    one row; a-b:3 three rows
  //   a,b,c-d  a list, filled column by column in the order printed
  //   af ac    the socket is a cage (f) or copper (c), whatever the library says
  //   ^a ^af   the copper (or cage) twin of a combo port, drawn for position only
  //   a/M@b    one cage with two interface names: a, or port b of module M when that is in use
  //   /        the next row of a 2U panel
  //   a-*      from a to the model's last built-in port
  //   M@a-b    ports of module or PIC M; M@* every socket of that module
  //   nm       a network-module slot holding every port of module 1
  //   [ ]      a recessed module plate; | a divider; ~N blank space N ports wide
  //   id mgmt con mc usb   model label, management, console, both stacked, USB
  //   rear     the tokens after it are on the rear panel
  const blocks = (first,last,size,rows='') => {
    const out = [];
    for (let n=first;n<=last;n+=size) out.push(`${n}-${Math.min(last,n+size-1)}${rows}`);
    return out.join(' ');
  };
  const pairs = (first,last,rows) => blocks(first,last,2,rows);
  // Three sockets to a column, the third from the upper number range (1, 2, 33 · 3, 4, 34).
  const triples = (first,third) => [0,1,2,3].map(k=>[0,1].map(i=>{
    const n = first+4*k+2*i;
    return `${n},${n+1},${third+2*k+i}`;
  }).join(',')+':3').join(' ');
  // Cages counted down two rows of a 2U panel: 1-2 over 3-4, 5-6 over 7-8.
  const folded = (first,last) => {
    const out = [];
    for (let n=first;n<=last;n+=4) out.push(`${n}-${n+1}`);
    return out.join(' ');
  };
  const arubaName = '(?:[A-Z]{1,2}\\d\\w*\\s+)?';
  const aruba = text => new RegExp('^'+arubaName+text,'i');
  const panels = [
    // Cisco Catalyst: ports on the right, uplink network module or fixed uplinks beside them
    [/^C9300X-12Y/, ()=>'id ~12 1-6:1 7-12:1 nm'],
    [/^C9[23]00X?-(24|48)/, m=>`id ${m[1]==='24'?'~12 ':''}${blocks(1,+m[1],12)} nm`],
    [/^C9[23]00LM?-(24|48)/, m=>`id ${m[1]==='24'?'~12 ':''}${blocks(1,+m[1],12)} | [ ${/-4[GXY]\b/.test(m.input) ? '1@1f-4f:1' : '1@*:1'} ]`],
    [/^C9200CX-(8|12)\w*-2X(?:2G|GH|H)\b/, m=>/UXG/.test(m[0]) ? 'id usb 1-8 ~5 | 1@1-2:1' : `id usb ${m[1]==='12'?'1-12':'1-8 ~3'} | 1@1-2:1 1@3-4:1`],
    [/^C9200CX-8/, ()=>'id usb 1-8 ~5 | 1@1-2:1'],
    [/^WS-C3850-24XS/, ()=>`id ${blocks(1,24,6,':1')} nm`],
    [/^WS-C3850-12X48U/, ()=>`id ${blocks(1,48,12)} nm`],
    [/^WS-C3[68]50-(24|48)/, m=>`id ${m[1]==='24'?'~12 ':''}${blocks(1,+m[1],12)} nm`],
    [/^WS-C2960(?:XR?|RX)-(24|48)([A-Z]+)-/, m=>{
      const n = +m[1];
      const up = m[2].endsWith('D') ? `${n+1}/Te@1,${n+2}/Te@2:1` : m[2]==='PSQ' ? '25f-26f:1 27c-28c:1' :
        /-LL$/.test(m.input) ? `${n+1}-${n+2}` : `${n+1}-${n+2} ${n+3}-${n+4}`;
      return `mc id ${n===24?'~12 ':''}${blocks(1,n,12)} | ${up}`;
    }],
    [/^WS-C2960S-(24|48)([A-Z]+)-/, m=>{
      const n = +m[1];
      return `id ${n===24?'~12 ':''}${blocks(1,n,12)} | ${m[2].endsWith('D') ? `Te@1/P@${n+1},2/P@${n+2}:1` : /TS-S$/.test(m.input) ? `${n+1}f-${n+2}f:1` : `${n+1}f-${n+4}f:1`} usb mc`;
    }],
    [/^WS-C2960[-+]48PST/, ()=>`id ${blocks(1,48,12)} | Gi@1f,3c,2f,4c`],
    [/^WS-C2960[-+](24|48)([TLP])C-/, m=>`id ${m[1]==='24'?'~12 ':''}${blocks(1,+m[1],12)} | Gi@1f,^1,2f,^2`],
    [/^WS-C2960[-+](24|48)[TL]T-/, m=>`id ${m[1]==='24'?'~12 ':''}${blocks(1,+m[1],12)} | Gi@1c-2c:1`],
    [/^WS-C2960C-(8|12)[TP]C/, m=>`id con ${m[1]==='8'?'~2 1-8':'1-12'} | Gi@1f,^1,2f,^2`],
    [/^WS-C2960CG-8TC/, ()=>'id usb con 1-4:1 5-8:1 | 9f,^9,10f,^10'],
    [/^WS-C2960CPD-8/, ()=>'id con 1-8:1 | Gi@1-2:1'],
    [/^WS-C2960CX-8/, ()=>'id usb con 1-4 5-8 ~4 | 9-10:1 11-12:1'],
    [/^WS-C2960L-8/, ()=>'id con 1-8 ~8 | 9-10'],
    [/^C9500-48Y4C/, ()=>'id mc 1-24 25-48 | 49-52'],
    [/^C9500-24Y4C/, ()=>'id mc 1-24 ~10 | 25-28'],
    [/^C9500-16X/, ()=>'id mc ~12 1-8 9-16 nm'],
    [/^C9500-32C/, ()=>`id mc ${pairs(1,32)}`],
    // Each odd 40G cage is also a 100G port: 1 or 33, 3 or 34 and so on
    [/^C9500-32QC/, ()=>'id mc '+Array.from({length:16},(_,i)=>`${2*i+1}/P@${33+i},${2*i+2}`).join(' ')],
    // Catalyst 1000, Catalyst 1300 and Cisco Business share a housing: four cages
    // in one row beside 24 ports, two by two beside 48
    [/^CBS250-8(?:PP|T)-D\b/, ()=>'id usb 1-4:1 5-8:1'],
    [/^C1300-12XS\b/, ()=>'id con 1-6:1 7-10:1 | ^11-12 11f-12f mgmt'],
    [/^C1300-12XT-2X\b/, ()=>'id con ~4 1-12 | 13-14:1 mgmt'],
    [/^C1300-16XTS\b/, ()=>'id con 1-8 | 9-12:1 13-16:1 mgmt'],
    [/^C1300-24XS\b/, ()=>'id con 1-6:1 7-12:1 13-18:1 19-20:1 | ^21-24 21f-24f mgmt'],
    [/^C1300-24XT\b/, ()=>'id con ~8 1-12 13-20,^21-24 | 21f-24f:1 mgmt'],
    [/^C1300-24XTS\b/, ()=>'id con ~4 1-12 | 13-16:1 17-20:1 21-24:1 mgmt'],
    [/^C1300-8MGP-2X\b/, ()=>'id con 1-4:1 5-8:1 | Te@1-2:1'],
    [/^(?:CBS[23]\d0|C1[03]00)-8\w*(?:-E)?-2G\b/, ()=>'id con 1-4:1 5-8:1 | ^9-10:1 9f-10f:1'],
    [/^(?:CBS[23]\d0|C1[03]00)-16\w*(?:-E)?-(?:2G|4X)\b/, m=>`id con ~4 1-8 ~2 9-16 | ${/4X/.test(m[0]) ? 'Te@1-4:1' : '17-18:1'}`],
    [/^(?:CBS[23]\d0|C1[03]00)-24(?:T|P|FP|PP|MGP)-4([GX])\b/, m=>`id con ~8 1-12 13-24 | ${m[1]==='X' ? 'Te@1-4:1' : '25-28:1'}`],
    [/^(?:CBS[23]\d0|C1[03]00)-48(?:T|P|FP|PP|MGP)-4([GX])\b/, m=>`id con ${blocks(1,48,12)} | ${m[1]==='X' ? 'Te@1-4' : '49-52'}`],
    // Cisco Nexus
    [/^N9K-C93(?:180YC|108TC)-(?:EX|FX3[HPS]?|FX)\b/, ()=>`id ${blocks(1,48,16)} | ${pairs(49,54)}`],
    [/^N9K-C9348GC-FX(?:P|3)/, ()=>`id ${blocks(1,48,12)} | 49-52 53-54`],
    [/^N9K-C9336C-FX2\b/, ()=>`id ${pairs(1,36)}`],
    [/^N9K-C93240YC-FX2\b/, ()=>`id ${blocks(1,48,24,':3')} | ${blocks(49,60,3,':3')} mc`],
    [/^N9K-C93(?:216TC|360YC)-FX2\b/, ()=>`id ${blocks(1,48,16)} | ${pairs(97,102)} / ${blocks(49,96,16)} | ${pairs(103,108)}`],
    [/^N9K-C93120TX\b/, ()=>`id ${blocks(1,48,16)} | ${pairs(97,102)} / ${blocks(49,96,16)} | mgmt con usb`],
    [/^N9K-C93128TX\b/, ()=>`id mc ${blocks(1,48,16)} / usb ~1 ${blocks(49,96,16)}`],
    [/^N9K-C9396[PT]X\b/, ()=>`id usb mc ${blocks(1,48,16)}`],
    [/^N9K-C9372PX(?:-E)?\b/, ()=>'id 1-24 25-48 | 49-54'],
    [/^N9K-C9372TX(?:-E)?\b/, ()=>`id ${blocks(1,48,16)} | 49-54`],
    [/^N9K-C9316D-GX\b/, ()=>`id ~5 ${pairs(1,16)} ~5`],
    [/^N9K-C93180LC-EX\b/, ()=>`id ${pairs(1,32)}`],
    [/^N9K-C9332C\b/, ()=>`id 33-34 | ${pairs(1,32)}`],
    [/^N9K-C9332D-GX2B\b/, ()=>`id 33-34 | 1-2 ${blocks(3,30,4)} 31-32`],
    [/^N9K-C9332PQ\b/, ()=>`id ${pairs(1,26)} | ${pairs(27,32)}`],
    [/^N9K-C9336PQ\b/, ()=>`id ${pairs(1,36)} / usb mc`],
    [/^N9K-C93600CD-GX\b/, ()=>`id ${pairs(1,28)} | ${pairs(29,36)}`],
    [/^N9K-C9364C-GX\b/, ()=>`id ${folded(1,62)} / ${folded(3,64)}`],
    [/^N9K-C9364C\b/, ()=>`id ~2 ${folded(1,62)} / 65-66 ${folded(3,64)}`],
    [/^N9K-C9364D-GX2A\b/, ()=>`id mc ${pairs(1,32)} / 65-66 ${pairs(33,64)}`],
    [/^N3K-C3172PQ\b/, ()=>'id 1-24 25-48 | 49-54'],
    [/^N3K-C3172T/, ()=>`id ${blocks(1,48,16)} | 49-54`],
    [/^N3K-C31108(?:PC-V|TC-V|TCV)/, ()=>`id ${blocks(1,48,16)} | ${pairs(49,54)}`],
    [/^N3K-C3132Q-40G/, ()=>`id mgmt con usb 33-36 | ${blocks(1,32,8)}`],
    [/^N3K-C3132Q-V\b/, ()=>`id ${pairs(1,32)}`],
    [/^N3K-C3232C\b/, ()=>`id 33f-34f | ${pairs(1,32)}`],
    // Arista: many leaf switches carry the 100G cages in the middle
    [/^DCS-7(?:050SX3|280SR3[AKM]?|050TX3|050S[DP]X4)-48(?:YC8|C8|D8)/, ()=>'id 1-12 13-24 | 49-56 | 25-36 37-48'],
    [/^DCS-7(?:050CX3M?-32[SC]|060CX2?-32S)/, ()=>`id 33-34 | ${blocks(1,32,4)} | mc`],
    [/^(?:CCS|DCS)-710P-16P\b/, ()=>'id con usb 1-12 | 13-16:1 | 17-18:1'],
    [/^(?:CCS|DCS)-720D[FPT]-48/, ()=>`id mc usb ${blocks(1,48,12)} | 49-52`],
    [/^(?:CCS|DCS)-720D[PT]-24/, m=>'id mc usb ~12 1-12 13-24 | 25f-28f'],
    [/^(?:CCS|DCS)-720XP-96ZC2/, ()=>'id 1-16 17-24 25-40 41-48 | 97 99-100 mc usb / 49-64 65-72 73-88 89-96 | 98 101-102'],
    [/^(?:CCS|DCS)-720XP-48TXH-2C/, ()=>`id ${blocks(1,48,16)} | 49-52 53-54`],
    [/^(?:CCS|DCS)-720XP-48(ZC2|Y6)\b/, m=>`id 1-16 17-24 25-40 41-48 | ${m[1]==='Y6' ? pairs(49,54) : '49-52 53-54'}`],
    [/^(?:CCS|DCS)-720XP-24(ZY4|Y6)\b/, m=>`id 1-16 ~12 17-24 | ${m[1]==='Y6' ? pairs(25,30) : '25-28'}`],
    [/^(?:CCS|DCS)-722XPM-48/, ()=>`id ${blocks(1,48,16)} | 49-52 53-56`],
    [/^DCS-7010TX-48/, ()=>`id ${blocks(1,48,12)} | 49-52 mc usb`],
    [/^DCS-7010T-48\b/, ()=>`id ${blocks(1,48,16)} | 49-52 mc`],
    [/^DCS-7020SRG?-24C2\b/, ()=>'id 1-24 ~10 | 25-26:1 mc'],
    [/^DCS-7020SR-32C2\b/, ()=>'id 1-16 | 33-34:1 | 17-32 mc'],
    [/^DCS-7020TRA?-48\b/, ()=>`id 1-12 13-24 | ${pairs(49,54)} | 25-36 37-48 usb`],
    [/^DCS-7050CX4-24D8\b/, ()=>`id ${pairs(1,24)} | ${pairs(25,32)} | 33f-34f`],
    [/^DCS-7050CX4M-48D8\b/, ()=>`id ${blocks(1,12,4)} | 49-52:1 | ${blocks(13,24,4)} mc / ${blocks(25,36,4)} | 53-56:1 | ${blocks(37,48,4)} 57f-58f`],
    [/^DCS-70(?:50DX4M?-32S|[56]0PX4-32S?|60PX5-64E)\b/, ()=>`id ${blocks(1,32,8)} | 33-34`],
    [/^DCS-7060DX4-32\b/, ()=>`id ${blocks(1,32,4)} | 33-34`],
    [/^DCS-7060DX5-32\b/, ()=>`id ${pairs(1,32)} | 33`],
    [/^DCS-7060DX5-64E?\b/, ()=>`id ${pairs(1,32)} | 33-34`],
    [/^DCS-7060DX5-64S\b/, ()=>`id ${pairs(1,32)} | mc / ${pairs(33,64)} | 65-66`],
    [/^DCS-7050QX-32S\b/, ()=>`id 1-4 | ${blocks(5,36,4)} | mc usb`],
    [/^DCS-7050SX2?-128\b/, ()=>`id ${blocks(1,48,16)} | 97-100 con usb / ${blocks(49,96,16)} | 101-104 mgmt`],
    [/^DCS-7050[ST]X-64\b/, ()=>`id ${blocks(1,48,16)} | 49-52 mc usb`],
    [/^DCS-7050TX-48\b/, ()=>'id 1c-16c ~8 17c-32c | 33-36 mc usb'],
    [/^DCS-7050TX-72Q\b/, ()=>`id ${blocks(1,48,16)} | ${pairs(49,54)} usb`],
    [/^DCS-70(?:50SX2?-72Q|60SX2-48YC6)\b/, ()=>`id 1-24 25-48 | ${pairs(49,54)} usb`],
    [/^DCS-7050SX3-24YC4C/, ()=>'id 1-12 ~6 | 25-28:1 | ~6 13-24'],
    [/^DCS-7050SX3-48YC12\b/, ()=>`id ${triples(1,33)} | ${blocks(49,60,4)} | ${triples(17,41)}`],
    [/^DCS-7130LBR-48S6QD\b/, ()=>`id ${triples(1,33)} | 49-54:1 | ${triples(17,41)}`],
    [/^DCS-7050SX3-96YC8\b/, ()=>'id 1-24 | 97-100 | 25-48 mc usb / 49-72 | 101-104 | 73-96 105-106'],
    [/^DCS-7132LB-48Y4C\b/, ()=>'id 1-12 13-24 | 49-52 | 25-36 37-48 mc usb'],
    [/^DCS-7(?:160|280SR2?[AK]?)-48Y?C6/, ()=>`id 1-24 | ${pairs(49,54)} | 25-48 usb`],
    [/^DCS-7280TR-48C6\b/, ()=>`id 1-12 13-24 | ${pairs(49,54)} | 25-36 37-48 usb`],
    [/^DCS-7280TR3-40C6\b/, ()=>`id ${blocks(1,40,8)} | ${pairs(41,46)} mc usb`],
    [/^DCS-7280SR3E?-40YC6\b/, ()=>`id ${blocks(1,40,4)} | ${pairs(41,46)}`],
    [/^DCS-7280SE-68\b/, ()=>`id ${blocks(1,48,16)} | 49-50:1 mc usb`],
    [/^DCS-7260CX3-64E?\b/, ()=>`id ${blocks(1,32,4)} 65-66 / ${blocks(33,64,4)} mc`],
    [/^DCS-7280CR-48\b/, ()=>`id 49-50 | ${pairs(1,24)} | 51-52 / 53-54 | ${pairs(25,48)} | 55-56 mc`],
    [/^DCS-7280CR2[AK]?-60\b/, ()=>`id ${pairs(1,30)} / ${pairs(31,60)} mc`],
    [/^DCS-7280CR2[AK]?-30\b/, ()=>`id ${pairs(1,30)} usb`],
    [/^DCS-7280CR3M?K?-32[DP]4/, ()=>`id 1-8 9-16 | ${pairs(33,36)} | 17-24 25-32`],
    [/^DCS-7280CR3K?-96\b/, ()=>`id ${blocks(81,96,2,':1')} con usb mgmt / ${blocks(1,40,4)} / ${blocks(41,80,4)}`],
    [/^DCS-7280CR3A-72\b/, ()=>`id ${blocks(1,36,4)} mc / ${blocks(37,72,4)}`],
    [/^DCS-7280CR3AM-24D12\b/, ()=>`id 1-12 | ${pairs(25,36)} | 13-24 mc`],
    [/^DCS-7280CR3K?-36[AS]\b/, ()=>`id ${blocks(1,36,4)} mc`],
    [/^DCS-7280[DP]R3K?-24\b/, ()=>`id ${pairs(1,24)}`],
    [/^DCS-7280DR3A-54\b/, ()=>`id ${blocks(1,54,3,':3')} | mc 55f-56f`],
    [/^DCS-7280QR-C36\b/, ()=>`id ${blocks(1,12,4)} | 25-30 31-36 | ${blocks(13,24,4)} mc`],
    [/^DCS-7280QR-C72M?\b/, ()=>`id ${blocks(1,12,4)} | ${blocks(13,24,4)} | ${blocks(25,36,4)} / ${blocks(37,48,4)} | ${blocks(49,60,4)} | ${blocks(61,72,4)} mc`],
    [/^DCS-7280QRA-C36SM?\b/, ()=>`id ${blocks(1,36,6)} usb`],
    // Juniper: Junos numbers from 0; uplink PICs on the right, EX4300/EX4400 QSFP PIC 1 on the rear
    [/^EX2300-C-12/, ()=>'id 0-11 ~2 | 1@0-1:1 usb mc'],
    [/^EX(?:2[23]|3[34])00-(24|48)(?:T|P)\b/, m=>`${m[1]==='24'?'~12 ':''}${blocks(0,+m[1]-1,12)} | 1@*:1 id`],
    [/^EX4000-12/, ()=>'id ~4 0-11 | 1@0-3:1 mgmt usb con'],
    [/^EX4000-8P/, ()=>'id ~4 0-7 | 1@0-1 1@2-3:1 mgmt usb con'],
    [/^EX4000-(24|48)/, m=>`id ${m[1]==='24'?'~12 ':''}${blocks(0,+m[1]-1,12)} | 1@0-3 usb`],
    [/^EX4100-F-12/, ()=>'id 0-11 ~2 | 1@0-3:1 rear 2@0-1:1'],
    [/^EX4100-(24|48)/, m=>`id ${m[1]==='24'?'~12 0-7 8-23':blocks(0,47,16)} | 1@0-3 2@0-3`],
    [/^EX4300-48MP\b/, ()=>`${blocks(0,47,12)} | [ 2@*:1 ] id rear 1@*:1`],
    [/^EX4[34]00-(24|48)(?:T|P|F)\b/, m=>`${blocks(0,+m[1]-1,12)} ${m[1]==='24'?'~12 ':''}| [ 2@*:1 ] id rear 1@*:1`],
    [/^EX4600-40F\b/, ()=>'id 0-11 12-23 24-27 | [ 1@* ] [ 2@* ]'],
    [/^EX4650-48Y\b/, ()=>`id ${blocks(0,47,16)} | 48-55`],
    [/^QFX5120-48[YT]M?\b/, ()=>`id ${blocks(0,47,16)} | 48-*`],
    [/^QFX5120-32C\b/, ()=>`id ${blocks(0,31,8)} | mc 32-33 usb`],
    [/^QFX5110-48S\b/, ()=>`mgmt ${blocks(0,47,12)} | 48-*`],
    [/^QFX5100-48[ST]\b/, ()=>`id ${blocks(0,47,12)} | 48-*`],
    [/^QFX5100-24Q\b/, ()=>`id ${blocks(0,23,6)} | [ 1@* ] [ 2@* ]`],
    [/^QFX5100-96S\b/, ()=>`id ${blocks(0,47,12)} | 96-99 / ${blocks(48,95,12)} | 100-103`],
    [/^QFX5210-64C\b/, ()=>`id ${blocks(0,31,4)} | mc 64f-65f / ${blocks(32,63,4)}`],
    [/^QFX5220-32CD\b/, ()=>`id ${blocks(0,31,4)} | 32-33 mc usb`],
    // Dell
    [/^S5248F-ON\b/, ()=>`id ${blocks(1,48,16)} | 49-52 53-56`],
    [/^S5232F-ON\b/, ()=>`id ${blocks(1,32,4)} | 33-34`],
    [/^S4128F-ON\b/, ()=>'id 1-12 13-24 ~2 | 25-26 ~2 | 27-30 ~8 usb'],
    [/^N3248TE-ON\b/, ()=>`id ${blocks(1,48,12)} | mc 49-52:1 usb rear 53-54:1`],
    [/^N3248(?:P|PXE)-ON\b/, ()=>`id ${blocks(1,48,12)} | 49-*`],
    // HPE Aruba: identity and console on the right; 2530 on the left; 2540, 2930F, 6000 and 6100 uplinks on the left
    [/^2530-8G?\b/, ()=>'con id ~4 1-8 ~2 | ^9-10:1 9-10:1'],
    [/^2530-24\b/, ()=>'con id ~8 1-12 13-24 | 25-26:1 27-28:1'],
    [/^2530-48\b/, ()=>`con id ${blocks(1,48,12)} | 49,51,50,52`],
    [/^2530-(24|48)G\b(?!.*2SFP)/, m=>m[1]==='48' ? `con id ${blocks(1,48,12)} | 49-52` : 'con id ~12 1-12 13-24 | 25-28'],
    [/^2930F-8G\b/, ()=>'9-10:1 | ~4 1-8 ~4 con id'],
    [aruba('(?:2930F|6[012]00F?)[ -]12G\\b'), ()=>'15-16:1 | 13-14:1 | 1-12 con id'],
    [/^2930M-(24|48)G\b/, m=>m[1]==='48' ? `${blocks(1,48,12)} | ^45f-48f mgmt usb con id` : '~12 1-12 13-24 | ^21f-24f mgmt usb con id'],
    [/^2930M-24SR\b/, ()=>`${blocks(1,24,4,':1')} | mgmt usb con id`],
    [/^3810M[ -](24|48)G\b/, m=>`${m[1]==='48' ? '' : '~12 '}${blocks(1,+m[1],12)} | usb con [ A@* ] id`],
    [aruba('6300M[ -]24(?:SFP\\+|SFPP|p SFP\\+)'), ()=>'~12 1-8 9-16 17-24 | 25-28 mc id'],
    [aruba('6[23]00[FM][ -](24|48)(?:G|SR\\d*)\\b'), m=>m[1]==='48' ? `${blocks(1,48,12)} | 49-52 mc id` : '~12 1-12 13-24 | 25-28 mc id'],
    [aruba('(?:6[01]00|2540|2930)F?[ -](24|48)[GP]\\b'), m=>m[1]==='48' ? `49-50 51-52 | ${blocks(1,48,12)} con id` : '25-26 27-28 | ~12 1-12 13-24 con id'],
    [aruba('8320-32Q\\b'), ()=>`${blocks(1,32,8)} | con mgmt usb id`],
    [aruba('8325-32C\\b'), ()=>`${blocks(1,32,8)} | mc id`],
    [aruba('8325-48Y8C\\b'), ()=>`${blocks(1,48,6)} | 49-52 53-56 id mc`],
    [aruba('8360-48Y6C\\b'), ()=>`${blocks(1,48,16)} | 49-54 id mc`],
    [aruba('8360-48XT4C\\b'), ()=>`${blocks(1,48,16)} | 49-52 id mc`],
    [aruba('8360-32Y4C\\b'), ()=>'~8 1-16 17-32 | 33-36 id mc'],
    [aruba('8360-24XF2C\\b'), ()=>'~12 1-8 9-24 | 25-26 id mc'],
    [aruba('8360-16Y2C\\b'), ()=>'~16 1-16 | 17-18 id mc'],
    [aruba('8360-12C\\b'), ()=>'~6 1-4:1 ~1 5-8:1 ~1 9-12:1 | id mc'],
    // FortiSwitch
    [/^FortiSwitch 108F/, ()=>'id con 1-4:1 5-8:1 | 9-10:1'],
    [/^FortiSwitch 148F/, ()=>`id con usb ${blocks(1,48,12)} | 49-52`],
    [/^FortiSwitch 348G/, ()=>`id ${blocks(1,48,12)} | 49-52 mgmt usb con`],
    [/^FortiSwitch 424E-F[Ii][Bb]/, ()=>'id mgmt usb ~10 1-8 9-16 17-24 | 25-28:1'],
    [/^FortiSwitch 424E/, ()=>'id mgmt usb ~10 1-12 13-24 | 25-28:1'],
    [/^FortiSwitch 548D/, ()=>`id mgmt ${blocks(1,48,12)} | 49-52 53-54`],
    [/^FortiSwitch T?1024[EF]/, ()=>'id ~12 1-12 13-24 | 25-26 mc usb'],
    [/^FortiSwitch 1048E/, ()=>`id ${blocks(1,48,12)} | 49-54 mc`],
    [/^FortiSwitch 1048G/, ()=>`id mc usb ${blocks(1,48,16)} | 49-54`],
    [/^FortiSwitch 2048F/, ()=>`id ${blocks(1,48,6,':3')} | 49-52 53-56 | 57-58 mc usb`],
    [/^FortiSwitch 3032E/, ()=>`id ${blocks(1,32,8)} | mc usb`],
    [/^FortiSwitch 3032G/, ()=>`id 33-34 | ${blocks(1,32,8)} | mc usb`],
    // UniFi
    [/^USW?[ -](?:Pro[ -]?Max|Enterprise)[ -]?48\b/i, ()=>`id ${blocks(1,48,16)} | 49f-52f`],
    [/^USW?[ -](?:Pro[ -]?Max|Enterprise)[ -]?24\b/i, ()=>`id ${blocks(1,24,8,':1')} | 25f-26f:1`],
    [/^USW?[ -]Pro[ -]?Max[ -]?16\b/i, ()=>'id 1-8:1 9-16:1 | 17f-18f:1'],
    [/^USW?[ -](?:Pro[ -]?)?48\b/i, ()=>`id ${blocks(1,48,12)} | 49f-52f`],
    [/^USW?[ -](?:Pro[ -]?)?24\b/i, ()=>'id ~12 1-12 13-24 | 25f-26f'],
    [/^US[ -]16(?:[ -]PoE)?[ -]150W\b/i, ()=>'id ~12 1-16 | 17f-18f'],
    [/^US[ -](?:16[ -]XG|XG[ -]16)\b/i, ()=>`id ~8 ${blocks(1,12,2,'').replace(/(\d+)-(\d+)/g,'$1f-$2f')} | 13-16:1`],
    [/^USW[ -]Aggregation\b/i, ()=>'id ~16 1f-2f 3f-4f 5f-6f 7f-8f'],
    [/^USW[ -]Pro[ -]Aggregation\b/i, ()=>'id ~8 1f-28f | 29f-32f'],
    [/^USW[ -]Lite[ -]8\b/i, ()=>'id 1-4:1 5-8:1'],
    [/^(?:ECS|Enterprise Campus)[ -]Aggregation\b/i, ()=>`id 1f-16f 17f-32f 33f-48f | 49f-54f`],
    [/^ECS[ -]24\b/i, ()=>`id ${blocks(1,24,8,':1')} | 25f-26f:1`],
    [/^(?:UDM[ -]?Pro|Dream Machine Pro)$/i, ()=>'id ~14 1-8 ~1 9:1 10f-11f'],
    [/^UXG[ -]?Pro$/i, ()=>'id ~16 1-2 3f-4f']
  ];
  function panelFor(model) {
    const name = cleanModel(model);
    for (const [match,dsl] of panels) {
      const m = match.exec(name);
      if (m) return dsl(m);
    }
    return null;
  }

  // Firewalls and Meraki print names as well as numbers (WAN1, HA, MGMT), so
  // their panels list sockets by name. Checked against the vendors' hardware
  // guides and photos; docs/switch-face.md lists the sources. Tokens, left to right:
  //   =a-b,c   sockets in two rows, filled column by column; =…:1 one row
  //   b-a      counts down, as on the rear of desktop models
  //   x@SFP+   the cage type of that entry (RJ45 when not given)
  //   x^y      an SFP cage that shares interface y; x~NAME another printed label
  //   con      inside a list: the console socket
  //   A+n      slot A, whose module numbers its ports on from n; A+nr counts along the row
  //   >        pushes what follows to the right edge; id con mgmt usb | ~N as above
  const namedPanels = {
    watchguard:[
      [/^M[23]70$/, 'id con usb ~1 =0-7:1'],
      [/^M[456]70$/, 'id con usb ~1 =0-7:1 > A+8'],
      [/^M[23]90$/, 'id con usb ~1 =0-7:1 > A+8r'],
      [/^M590$/, 'id con usb ~1 =0-7:1 =8-9@SFP+ > A+10r'],
      [/^M690$/, 'id con usb ~1 =0-7:1 =8-9@SFP+ =10-11 > A+12r'],
      [/^M295$/, 'id con usb ~1 =0-3:1 =4-5:1 =6-7:1 =8-9@SFP+:1'],
      [/^M395$/, 'id con usb ~1 =0-7 =8-11 =12-13@SFP =14-15@SFP+'],
      [/^M495$/, 'id con usb ~1 =0-7 =8-11 =12-13@SFP =14-15@SFP+ > =16-17'],
      [/^M595$/, 'id con usb ~1 =0-7 =8-11 =12-13@SFP =14-17@SFP+ > =18-19'],
      [/^M695$/, 'id con usb ~1 =0-7 =8-11 =12-15@SFP =16-19@SFP+ > =20-21'],
      [/^M4800$/, 'id con usb =24~MGMT ~1 =0-3:1 =4-7:1 A+8 B+16'],
      [/^M5800$/, 'id con usb =32~MGMT A+0 B+8 C+16 D+24'],
      [/^M4850$/, 'id =0-7 =8-11@SFP =12-17@SFP+ =18-19@SFP28'],
      [/^M5850$/, 'id =0-7 =8-13@SFP =14-21@SFP+ =22-25@SFP28'],
      [/^M6850$/, 'id =0-7 =8-13@SFP =14-23@SFP+ =24-27@SFP28 =28-29@QSFP28:1'],
      [/^NV5$/, 'id =0-2:1 con usb'],
      [/^T115(?:-W)?$/, 'id =0-2:1'],
      [/^T(?:[24][05]|125)(?:-.*)?$/, 'id con usb usb =0-4:1'],
      [/^T145(?:-.*)?$/, 'id con usb =0-4:1 =5@SFP+'],
      [/^T175(?:-.*)?$/, 'id usb con =0-1 =2-3 =4-5 =6-7@SFP+'],
      [/^T185(?:-.*)?$/, 'id con usb =0-3:1 =4-5:1 =6-7:1 =8@SFP+'],
      [/^T8[05](?:-.*)?$/, 'id A+8 con usb usb =0-7']
    ],
    fortigate:[
      // Desktop models carry their ports on the rear, counting down to 1
      [/^30E/, 'id con =wan,4-1:1'],
      [/^30G/, 'id con =wan,1,2,a:1'],
      [/^(?:40F|50G(?:-5G)?)(?:-3G4G.*|-II)?$/, 'id usb con ~1 =wan,a,3-1:1'],
      [/^50G-SFP$/, 'id usb con =sfp@SFP =wan,a,3-1:1'],
      [/^50G-SFP-POE$/, 'id usb con =sfp@SFP =wan1,wan2,a,2-1:1'],
      [/^5[01]E/, 'id con =wan2,wan1:1 =5-1:1'],
      [/^60D$/, 'id usb =wan2,wan1,dmz,7-6:1 =5-1:1'],
      [/^6[01]E$/, 'id usb con =wan2,wan1,dmz,7-6:1 =5-1:1'],
      [/^60E-DSL/, 'id usb con =wan,dmz,7-5:1 =4-1:1'],
      [/^60E-POE$/, 'id usb con =8-4:1 =3-1,wan2,wan1:1'],
      [/^[67][01]F(?:-3G4G.*)?$/, 'id usb con =wan2,wan1,dmz,b,a:1 =5-1:1'],
      [/^7[01]G$/, 'id con usb =wan2,wan1,b,a,6:1 =5-1:1'],
      [/^80D$/, 'id con usb =1-4:1'],
      [/^8[01]E(?:-POE)?$/, 'id usb =12-1 =dmz,ha,wan1,wan2 =sfp1^wan1@SFP,sfp2^wan2@SFP'],
      [/^8[01]F/, 'id con usb =sfp1^wan1@SFP,sfp2^wan2@SFP =wan1,wan2 =1-6,a,b'],
      [/^90D$/, 'id usb usb =14-1,wan1,wan2'],
      [/^9[01]G$/, 'id con usb =sfp1^x1@SFP+,sfp2^x2@SFP+ =x1,x2 =1-6,a,b'],
      // Rack models
      [/^100D$/, 'id con =wan1,wan2 =dmz,mgmt =ha1,ha2 =1-8 =9-16'],
      [/^10[01]E$/, 'id usb con =dmz,mgmt =wan1,wan2 =ha1,ha2 =1-8 =9-16 =sfp1^15@SFP,sfp2^16@SFP'],
      [/^100EF$/, 'id usb con =dmz,mgmt =wan1,wan2 =ha1,ha2 =1-8 =9-16@SFP'],
      [/^10[01]F$/, 'id usb con =dmz,mgmt =wan1,wan2,ha1,ha2,1-4 =5-12 =x1-x2@SFP+ =13-20@SFP'],
      [/^12[01]G$/, 'id usb con =ha,mgmt =1-8 =9-16 =x1-x4@SFP+ =17-24@SFP'],
      [/^140E-POE$/, 'id usb con =ha,mgmt =wan1,wan2,1-6 =7-14 =15-22 =23-30 =31-38 =dmz1-dmz2@SFP'],
      [/^200D$/, 'id =mgmt con =wan1,wan2 > =1-16 =dmz1-dmz2@SFP'],
      [/^240D$/, 'id =mgmt con =wan1,wan2 =1-8 =9-24 =25-40 =dmz1-dmz2@SFP'],
      [/^20[01]E$/, 'id con usb =ha,mgmt =wan1,wan2,1-10 =11-14 ~1 =15-18@SFP'],
      [/^20[01]F$/, 'id usb con =ha,mgmt =1-8 =9-16 =x1-x4@SFP+ =17-24@SFP'],
      [/^20[01]G$/, 'id usb con =ha,mgmt =1-8 =9-16 =x1-x8@SFP+ =17-20@SFP'],
      [/^3(?:00C|10B)$/, 'id =1-10 con usb'],
      [/^300D$/, 'id con usb =mgmt1,mgmt2 =1-4:1 =5-8@SFP:1'],
      [/^[34]0[01]E$/, 'id usb con =mgmt,ha:1 =1-8 =9-16 =17-24@SFP =25-28@SFP,s1-s2@SFP,vw1-vw2@SFP'],
      [/^40[01]F$/, 'id usb con =ha,mgmt =1-8 =9-16 =x1-x4@SFP+ =x5-x8@SFP+ =17-24@SFP'],
      [/^500D$/, 'id con usb =mgmt1,mgmt2 =1-2@SFP =3-4@SFP =5-6@SFP =7-8@SFP =9-16'],
      [/^600D$/, 'id con usb =mgmt1,mgmt2 =1-2@SFP =3-4@SFP =5-6@SFP =7-8@SFP =9-16 =17-18@SFP+:1'],
      [/^[56]0[01]E$/, 'id usb con =ha,mgmt =1-4 =5-8 =9-12@SFP =s1-s2@SFP,vw1-vw2@SFP =x1-x2@SFP+'],
      [/^60[01]F$/, 'id usb con =ha,mgmt =1-8 =9-16 =17-24@SFP =x1-x4@SFP+ =x5-x8@SFP28'],
      [/^70[01]G$/, 'id usb con =ha,mgmt =wan1,wan2,1-6 =7-14@SFP =15-22@SFP =x1-x4@SFP+ =x5-x8@SFP28'],
      [/^800D$/, 'id usb con =mgmt1,mgmt2 =wan1,1 =wan2,2 =3-10 =11-22 =23-30@SFP,31-32@SFP+'],
      [/^90[01]G$/, 'id usb con =ha,mgmt =1-8 =9-16 =17-24@SFP =x1-x4@SFP+ =x5-x8@SFP28'],
      [/^1000D$/, 'id usb con =mgmt1,mgmt2 =1-8@SFP =9-16 =b@SFP+,a@SFP+ =17-24@SFP =25-32'],
      [/^100[01]F$/, 'id usb con =ha,mgmt =1-8 =9-16@SFP+ =17-24@SFP+ =25-32@SFP28 =33-34@QSFP28:1'],
      [/^110[01]E/, 'id usb con =ha,mgmt =1-8 =9-16 =17-24@SFP =25-28@SFP+ =29-32@SFP28 =33-34@QSFP+'],
      [/^1200D$/, 'id con =mgmt1,mgmt2 =1-8@SFP =9-16@SFP =17-24 =25-32 =33-36@SFP+'],
      [/^1500DT$/, 'id con =mgmt1,mgmt2 =1-8@SFP =9-16@SFP =17-24 =25-32 =33-36 =37-40@SFP+'],
      [/^1500D$/, 'id con =mgmt1,mgmt2 =1-8@SFP =9-16@SFP =17-24 =25-32 =33-36@SFP+ =37-40@SFP+'],
      [/^180[01]F/, 'id con usb =mgmt1,mgmt2 =ha1-ha2@SFP+ =1-8 =9-16 =17-24@SFP =25-36@SFP28 =37-40@QSFP28'],
      [/^220[01]E/, 'id usb con =mgmt1,mgmt2 =1-8 =9-12 > =13-16@SFP28 =17-30@SFP28,ha1-ha2@SFP28 =31-34@QSFP+'],
      [/^260[01]F/, 'id con =mgmt1,mgmt2 =ha1-ha2@SFP+ =1-8 =9-16 =17-24@SFP28 =25-32@SFP28 =33-36@QSFP28'],
      [/^3000D$/, 'id con =mgmt1,mgmt2 > =1-16@SFP+'],
      [/^300[01]F/, 'id usb con =mgmt1,mgmt2 =1-8 =9-16 =17-24@SFP28 =25-30@SFP28,ha1-ha2@SFP28 =31-36@QSFP28'],
      [/^3200D$/, 'id con =mgmt1,mgmt2 =1-16@SFP+ =17-32@SFP+ =33-48@SFP+'],
      [/^330[01]E$/, 'id usb con =mgmt1,mgmt2 =1-8 =9-12 =13-16 > =17-30@SFP28,ha1-ha2@SFP28 =31-34@QSFP+'],
      [/^340[01]E/, 'id usb con =mgmt1,mgmt2 =ha1-ha2@SFP28,1-6@SFP28 =7-14@SFP28 ~1 =15-22@SFP28 > =23-26@QSFP28'],
      [/^360[01]E/, 'id usb con =mgmt1,mgmt2 =ha1-ha2@SFP28,1-6@SFP28 =7-14@SFP28 =15-22@SFP28 =23-30@SFP28 =31-36@QSFP28'],
      [/^3700D$/, 'id con =mgmt1,mgmt2 =1-4@QSFP+:1 > =5-8@SFP+ =9-16@SFP+ =17-24@SFP+ =25-32@SFP+'],
      [/^370[01]F/, 'id usb con =mgmt1,mgmt2 > =ha1-ha2@SFP56,1-6@SFP56 =7-14@SFP56 =15-22@SFP56 =23-26@QSFP-DD:1']
    ],
    panos:[
      [/^PA-200$/, 'id =1-4:1 =mgt usb con'],
      [/^PA-220$/, 'id =1-8 =mgt,con usb'],
      [/^PA-410$/, 'id con usb usb =1-7,mgt'],
      [/^PA-4[14]5(?:-5G)?$/, 'id usb con =mgt,1 =2-9'],
      [/^PA-4[456]0$/, 'id =1-8 =mgt con usb'],
      [/^PA-455(?:-5G)?$/, 'id usb con =mgt =1-2 =3-8'],
      [/^PA-500$/, 'id =1-4 =5-8 =mgt con usb'],
      [/^PA-8[25]0$/, 'id =1-4 =5-8@SFP =9-12@SFP =ha1,ha2 =mgt,con usb'],
      [/^PA-14[12]0$/, m=>`id =1-8 =9-12 ${m[0]==='PA-1410'?'=13-18@SFP,19-22@SFP+':'=13-14@SFP,15-22@SFP+'} > =hsci@SFP+ =ha1-a,ha1-b =mgt,con usb`],
      [/^PA-1510/, 'id =1-4 =5-8 =9-20 =21-24@SFP,25-28@SFP+ =29-32@SFP+ =hsci@SFP+ =ha1-a,ha1-b con =mgt usb'],
      [/^PA-15[23]0/, 'id =1-4 =5-8 =9-20 =21-28@SFP+ =29-32@SFP28 =hsci@SFP28 =ha1-a,ha1-b con =mgt usb'],
      [/^PA-30[25]0$/, 'id =1-12 =13-20@SFP =ha1:1 =ha2:1 =mgt con usb'],
      [/^PA-3060$/, 'id =1-8 =9-16@SFP =17-18@SFP+ =ha1,ha2 =mgt con usb'],
      [/^PA-3220$/, 'id =1-12 =13-16@SFP,17-20@SFP+ =hsci@SFP+ =ha1-a,ha1-b =mgt,con usb'],
      [/^PA-3250$/, 'id =1-12 =13-20@SFP+ =hsci@SFP+ =ha1-a,ha1-b =mgt,con usb'],
      [/^PA-3260$/, 'id =1-12 =13-20@SFP+ =21-24@QSFP+ =hsci@SFP+ =ha1-a,ha1-b =mgt,con usb'],
      [/^PA-34[12]0$/, 'id =1-8 =9-12 =13-22@SFP+ =23-26@SFP28 =hsci@SFP+ =ha1-a,ha1-b =mgt,con usb'],
      [/^PA-34[34]0$/, 'id =1-8 =9-12 =13-22@SFP+ =23-26@SFP28 =35-36@QSFP28 =hsci@SFP+ =ha1-a,ha1-b =mgt,con usb'],
      [/^PA-50[56]0$/, 'id =1-12 =13-20@SFP =21-24@SFP+ =ha2,ha1 =mgt usb con'],
      [/^PA-52[2568]0$/, m=>{const q=m[0]==='PA-5220'?'QSFP+':'QSFP28'; return `id =1-4 =5-12@SFP+ =13-20@SFP+ =21-24@${q} =hsci@${q} =aux-1@SFP+,aux-2@SFP+ =ha1-a,ha1-b con usb =mgt`}],
      [/^PA-54[1-4]0$/, 'id =1-8 =9-20@SFP+ =21-24@SFP28 =41-42@QSFP28 =43-44@QSFP28 =hsci@QSFP+ =ha1-a@SFP+,ha1-b@SFP+ =mgt@SFP+ con usb']
    ],
    mx:[
      [/^MX64/, 'id usb ~1 =2-5:1 =1'],
      [/^MX67/, 'id usb ~1 =1 =2-5:1'],
      [/^MX6[58]/, 'id ~1 =1-2:1 =3-10:1 =11-12:1'],
      [/^MX75/, 'id usb =1@SFP =2-3:1 =4-11:1 =12-13:1'],
      [/^MX84/, 'id usb mgmt =1-2 =3-4 =5-6 =7-8 =9-10 =11-12@SFP'],
      [/^MX85/, 'id usb mgmt =1-2@SFP =3-4 =5-12 =13-14@SFP'],
      [/^MX(?:95|105)/, 'id usb mgmt =1-2@SFP+ =3-4 =5-8 =9-10@SFP+'],
      [/^MX100/, 'id usb mgmt =1 =2-9 =10-11@SFP'],
      [/^MX[24]50/, 'id usb mgmt =1-2@SFP+ =3-10 =11-18@SFP =19-26@SFP+']
    ],
    ms:[
      [/^MS(?:120|130R?|220)-8/, m=>`id > =1-8:1 =9-10@${m.input.endsWith('X')?'SFP+':'SFP'}:1`],
      [/^MS130-12X/, 'id > =1-12 =13-14@SFP+'],
      [/^MS(120|125|130)-(24|48)/, m=>`id > ${rowsOf(+m[2],12)} =${+m[2]+1}-${+m[2]+4}@${m[1]==='125'||m.input.endsWith('X')?'SFP+':'SFP'}`],
      [/^MS150-24MP/, 'id > =1-8 =9-16 =17-24 =25-28@SFP+:1'],
      [/^MS150-48MP/, 'id > =1-16 =17-32 =33-48 =49-52@SFP+:1'],
      [/^MS220-24/, 'id > =1-12 =13-24 =sfp21~21^21@SFP,sfp22~22^22@SFP,sfp23~23^23@SFP,sfp24~24^24@SFP:1'],
      [/^MS(210|220|225|250|350)-(24|48)/, m=>`id > ${rowsOf(+m[2],12)} =${+m[2]+1}-${+m[2]+4}@${m[1]<'225'?'SFP':'SFP+'}:1`],
      [/^MS355-24X2/, 'id > =1-8 =9-24 =25-28@SFP+ =29-30@QSFP+'],
      [/^MS355-24X/, 'id > =1-16 =17-24 =25-28@SFP+ =29-30@QSFP+'],
      [/^MS355-48X/, 'id > =1-16 =17-24 =25-32 =33-48 =49-52@SFP+ =53-54@QSFP+'],
      [/^MS390-(24|48)/, m=>`id > ${rowsOf(+m[1],12)}`],
      [/^MS410-16/, 'id > =1-16@SFP =17-18@SFP+:1'],
      [/^MS410-32/, 'id > =1-16@SFP =17-32@SFP =33-36@SFP+:1'],
      [/^MS425-16/, 'id > =1-16@SFP+ =17-18@QSFP+:1'],
      [/^MS425-32/, 'id > =1-16@SFP+ =17-32@SFP+ =33-34@QSFP+:1']
    ]
  };
  const rowsOf = (last,size) => blocks(1,last,size).split(' ').map(b=>'='+b).join(' ');

  // {make, name, title} of a firewall or Meraki device, or null for other switches.
  function maker(model,platform) {
    const text = String(model||'').trim(), dashed = text.toUpperCase().replace(/[\s_]+/g,'-');
    const forti = /^(?:FORTINET-)?(FORTIGATE-RUGGED|FORTIGATE|FORTIWIFI|FGT|FGR|FWF|FG)-?(\d.*)$/.exec(dashed);
    if (platform==='fortigate' || !platform && forti) {
      const rugged = /RUGGED|FGR/.test(forti?.[1]||''), name = (rugged?'R-':'')+(forti?.[2] || dashed);
      return {make:'fortigate',name,title:forti ? (/WI?F/.test(forti[1])?'FortiWiFi ':rugged?'FortiGate Rugged ':'FortiGate ')+forti[2] : text};
    }
    if (platform==='watchguard') return {make:'watchguard',name:dashed.replace(/^WATCHGUARD-/,'').replace(/^FIREBOX-/,''),title:text};
    const palo = /^(?:PALO-ALTO(?:-NETWORKS)?-)?(PA-\d.*)$/.exec(dashed);
    if (palo && (!platform || platform==='panos')) return {make:'panos',name:palo[1],title:palo[1]};
    const meraki = /(?:^|[\s_-])(M[XS]\d+[\w-]*)/i.exec(text);
    if (meraki && (/^meraki/.test(platform||'') || /meraki/i.test(text) || (!platform || platform==='firewall') && /^MX\d+(?!\d*-?\d*\/)/i.test(text))) {
      const name = meraki[1].toUpperCase().replace(/_/g,'-');
      return {make:name.startsWith('MX')?'mx':'ms',name,title:name};
    }
    return null;
  }
  // The printed name of an interface's socket, or null for interfaces that
  // have none (VLANs, tunnels, hardware switches, aggregates).
  function socketKey(at,port) {
    const name = String(port||'').trim().toLowerCase();
    let m;
    if (at.make==='watchguard') return (m = /^eth(\d+)$/.exec(name)) ? m[1] : null;
    if (at.make==='panos') return (m = /^ethernet1\/(\d+)$/.exec(name)) ? m[1] :
      /^(?:mgmt|mgt|management)$/.test(name) ? 'mgt' : (m = /^(?:dedicated-)?(ha[12](?:-[ab])?|hsci|aux-[12])$/.exec(name)) ? m[1] : null;
    if (at.make==='ms') return (m = /^port ?(\d+)$/.exec(name)) ? m[1] : null;
    if (at.make==='mx') {
      if ((m = /^(?:port|wan|internet) ?(\d+)$/.exec(name))) return m[1];
      // The small models name LAN sockets from 1 again, after their WAN sockets.
      if ((m = /^lan ?(\d+)$/.exec(name))) return /^MX6[47]/.test(at.name) ? String(+m[1]+1) : /^MX6[58]/.test(at.name) ? String(+m[1]+2) : name;
      return null;
    }
    if ((m = /^(?:port|internal|lan)?(\d+(?:\/\d+)?)$/.exec(name))) return m[1];
    if ((m = /^port([ab])$/.exec(name))) return m[1];
    return /^(?:[ab]|wan[1-4]?|dmz[12]?|ha[12]?|mgmt[12]?|sfp[1-4]?|x\d{1,2}|s[12]|vw[12])$/.test(name) ? name : null;
  }
  function namedPanel(at) {
    for (const [match,dsl] of at ? namedPanels[at.make] : []) {
      const m = match.exec(at.name);
      if (m) return typeof dsl==='function' ? dsl(m) : dsl;
    }
    return null;
  }
  function expand(list,rows) {
    const out = [];
    for (const part of list.split(',')) {
      const m = /^([a-z]*)(\d+)-\1(\d+)(?:@(.+))?$/.exec(part);
      if (m) {
        const first = +m[2], last = +m[3], add = n=>out.push({key:m[1]+n,media:m[4]||'RJ45'});
        if (first<=last) for (let n=first;n<=last;n++) add(n);
        else if (rows===1) for (let n=first;n>=last;n--) add(n);
        else for (let n=first;n>last;n-=2) {add(n-1); add(n)}
        continue;
      }
      const [,key,label,sharedWith,media] = /^([^~^@]+)(?:~([^^@]+))?(?:\^([^@]+))?(?:@(.+))?$/.exec(part);
      out.push({key,label,shared:sharedWith,media:media||'RJ45'});
    }
    return out;
  }
  const listToken = token => {
    const m = /^=(.+?)(?::([12]))?$/.exec(token);
    return m && {list:m[1],rows:Number(m[2]||2)};
  };
  const panelSockets = at => (namedPanel(at)||'').split(' ').map(listToken).filter(Boolean).flatMap(t=>expand(t.list,t.rows));

  // The face of a firewall or Meraki device. A FortiGate or MX without a known
  // panel shows its named ports, then the numbered ones; others use the generic face.
  function namedFace(ports,model,platform) {
    const at = maker(model,platform), panel = namedPanel(at);
    if (!at || !panel && !['fortigate','mx'].includes(at.make)) return null;
    const title = key => /^\d/.test(key) ? key : key.toUpperCase();
    const found = new Map(), extra = [], placed = [], items = [];
    ports.forEach((p,index)=>{
      const key = socketKey(at,p.port);
      if (key==null) return;
      const item = {p,index,key,number:/^\d+$/.test(key)?+key:null,label:title(key)};
      if (found.has(key)) extra.push(item);
      else found.set(key,item);
    });
    if (!found.size) return null;
    const used = new Set();
    function place(sockets,rows,name,caption='') {
      const slots = sockets.map(s=>{
        const item = found.get(s.key), label = s.label || title(s.key);
        if (s.key==='con') return {label:'CON',kind:'rj45',fixed:'Console port'};
        if (s.shared) return {label,kind:'sfp',fixed:`SFP cage of ${title(s.shared)}, which has an RJ45 port as well`};
        const media = (item && reportedMedia(item.p)) || s.media;
        const slot = {...item,key:s.key,number:/^\d+$/.test(s.key) && !s.label?+s.key:null,label,media,kind:kindOf(media||'RJ45'),caption};
        used.add(s.key);
        placed.push(slot);
        return slot;
      });
      items.push({type:'bank',rows:slots.length===1?1:rows,name,slots});
    }
    for (const token of (panel||'').split(' ').filter(Boolean)) {
      const list = listToken(token), bay = /^([A-Z])\+(\d+)(r?)$/.exec(token);
      if (list) place(expand(list.list,list.rows),list.rows,'Ports');
      else if (bay) {
        const first = +bay[2], caption = 'Module '+bay[1];
        const offsets = [...found.values()].filter(a=>a.number!=null && a.number>=first && a.number<first+8).map(a=>a.number-first);
        const size = offsets.length ? [1,2,4,8].find(n=>Math.max(...offsets)<n) : 0;
        items.push({type:'open',label:size ? caption : `Slot ${bay[1]}, no module reported`});
        // Eight ports: 0 2 4 6 above 1 3 5 7, or 0 to 3 above 4 to 7. Fewer sit in one row.
        // The four-port module of the older Firebox M series is SFP+.
        const order = Array.from({length:size},(_,i)=>first+(size===8 && bay[3] ? (i%2)*4+(i>>1) : i));
        if (size) place(order.map(n=>({key:String(n),media:size===4 && !bay[3] ? 'SFP+' : ''})),size===8?2:1,caption,caption);
        else items.push({type:'gap',cols:4});
        items.push({type:'close'});
      }
      else if (token==='|') items.push({type:'divider'});
      else if (token==='>') items.push({type:'push'});
      else if (token[0]==='~') items.push({type:'gap',cols:+token.slice(1)});
      else items.push({type:'deco',what:token});
    }
    // Ports the panel does not show follow in the order of their names.
    for (const [key,item] of found) if (!used.has(key)) extra.push(item);
    extra.sort((a,b)=>Number(a.number!=null)-Number(b.number!=null) || collator.compare(a.key,b.key));
    const rest = [];
    for (const item of extra) {
      const media = reportedMedia(item.p), names = item.number==null, last = rest.at(-1);
      if (last && last.media===media && last.names===names) last.slots.push(item);
      else rest.push({media,caption:'',names,slots:[item]});
    }
    if (rest.length) items.push(...(items.length?[{type:'divider'}]:[]),...chunked(rest));
    return {unit:'',title:'',skin:skin(model,platform),vendor:{watchguard:'WatchGuard',fortigate:'FORTINET',panos:'PALO ALTO'}[at.make]||'MERAKI',
      model:at.title,banks:[...namedBanks(placed),...rest],items,rear:[]};
  }
  // Numbered sockets in order, split where the media or module changes, then the named ones.
  function namedBanks(placed) {
    const numbered = placed.filter(s=>s.number!=null).sort((a,b)=>a.number-b.number);
    const banks = [];
    for (const s of numbered) {
      const last = banks.at(-1);
      if (last && last.media===s.media && last.caption===s.caption && last.slots.at(-1).number===s.number-1) last.slots.push(s);
      else banks.push({media:s.media,caption:s.caption,slots:[s]});
    }
    for (const s of placed) if (s.number==null) {
      const bank = banks.find(b=>b.names && b.media===s.media);
      if (bank) bank.slots.push(s);
      else banks.push({media:s.media,caption:'',names:true,slots:[s]});
    }
    return banks;
  }

  // Chassis finish and printed name per vendor family.
  const vendors = {nxos:'CISCO',iosxe:'CISCO',ios:'CISCO',cbs:'CISCO',eos:'ARISTA',junos:'JUNIPER',os10:'DELL',aoscx:'ARUBA',aoss:'ARUBA',sonic:'SONiC',unifi:'UniFi','unifi-device':'UniFi','meraki-ms':'MERAKI','meraki-mx':'MERAKI',fortiswitch:'FORTINET',watchguard:'WatchGuard',fortigate:'FORTINET',panos:'PALO ALTO'};
  function skin(model,platform) {
    const name = cleanModel(model);
    const at = maker(model,platform);
    if (at) return at.make==='watchguard' ? 'red' : at.make==='fortigate' ? 'white' : at.make!=='panos' ? 'silver' :
      at.name==='PA-410' ? 'white' : /^PA-(?:200|220|500|8\d\d|3[02]\d\d|5[02]\d\d)$/.test(at.name) ? 'blue' : /^PA-\d{4}/.test(at.name) ? 'silver' : 'graphite';
    if (platform==='cbs' || platform==='fortiswitch' || /^(?:CBS\d|C1300)/.test(name)) return 'white';
    if (/^(?:C1000|WS-C2960[CL])/.test(name)) return 'silver';
    if (/^WS-C2960/.test(name)) return 'graphite';
    if (/^(?:C9|WS-C3[68]50|N[39]K)/.test(name) || ['iosxe','nxos'].includes(platform)) return 'silver';
    if (platform==='ios') return 'graphite';
    if (/^(?:CCS|DCS)-720/.test(name)) return 'slate';
    if (platform==='eos') return 'slate';
    if (['junos','aoscx','aoss'].includes(platform)) return 'graphite';
    if (/^unifi/.test(platform||'')) return 'silver';
    return 'black';
  }

  // Shared cages: a Catalyst uplink module lists Gi1/1/1, Te1/1/1 and more for
  // the same socket. Show the interface in use, or the fastest family.
  const familyRank = ['hu','fo','tw','te','gi','fa'];
  const toneRank = {live:0,slow:0,fault:1,warn:1,blocked:1,down:2,unknown:3,disabled:4};
  const shared = platform => platform==='iosxe' || platform==='ios';
  function cages(items) {
    const fam = a => String(a.family||'').toLowerCase().replace(/^twe.*/,'tw').slice(0,2);
    const active = new Set(items.filter(a=>['live','slow'].includes(state(a.p))).map(fam));
    const order = a => familyRank.includes(fam(a)) ? familyRank.indexOf(fam(a)) : familyRank.length;
    const rank = a => [toneRank[state(a.p)] ?? 3, active.has(fam(a)) ? 0 : 1, order(a)];
    const best = new Map();
    for (const a of items) {
      const held = best.get(a.number);
      if (!held) {best.set(a.number,a); continue}
      const x = rank(a), y = rank(held);
      const i = x.findIndex((v,k)=>v!==y[k]);
      if (i>=0 && x[i]<y[i]) best.set(a.number,a);
    }
    return [...best.values()].sort((a,b)=>a.number-b.number);
  }
  // Media of a module socket named only by its family (Gi1/1/1 is an SFP cage).
  function moduleMedia(a) {
    const f = String(a.family||'').toLowerCase();
    if (/^(?:hu|hundred)/.test(f)) return 'QSFP28';
    if (/^(?:fo|forty)/.test(f)) return 'QSFP+';
    if (/^twe|^twentyfive/.test(f)) return 'SFP28';
    if (/^(?:te|ten)/.test(f)) return 'SFP+';
    if (/^(?:gi|gigabit)/.test(f)) return 'SFP';
    return familyMedia(f);
  }
  function layout(d) {
    const ports = d.latest?.ports || [];
    const model = d.latest?.model, platform = d.platform;
    const named = namedFace(ports,model,platform);
    if (named) return [named];
    const parsed = [];
    ports.forEach((p,index)=>{
      const at = parse(p.port,platform,model);
      if (at) parsed.push({...at,p,index});
    });
    // SONiC names count serdes lanes (Ethernet0, Ethernet4, ...). The front
    // panel order is the order of those indices.
    const sonic = parsed.filter(a=>a.family==='sonic').sort((a,b)=>a.index-b.index);
    sonic.forEach((a,i)=>{a.number=i+1});
    // A lane is the port itself unless the cage is broken out.
    const lanes = new Map();
    for (const a of parsed) if (a.lane!=null) {
      const key = [a.unit,a.module,a.family,a.number].join('|');
      lanes.set(key,(lanes.get(key)||0)+1);
    }
    for (const a of parsed) if (a.lane!=null) {
      const key = [a.unit,a.module,a.family,a.number].join('|');
      a.breakout = lanes.get(key)>1 || String(a.lane)!=='1';
      if (!a.breakout) a.lane = null;
    }
    const units = new Map();
    for (const a of parsed) {
      // A fabric extender is other hardware: the parent model's port map never applies.
      if (!units.has(a.unit)) units.set(a.unit,{unit:a.unit,title:a.title||'',foreign:!!a.foreign,modules:new Map(),breakout:[]});
      const u = units.get(a.unit);
      if (a.breakout) {u.breakout.push(a); continue}
      // Families that reuse numbers in one module (Fa0/1 and Gi0/1) are separate rows.
      const key = a.module;
      if (!u.modules.has(key)) u.modules.set(key,{module:a.module,primary:!!a.primary,families:new Map()});
      const mod = u.modules.get(key);
      const fam = String(a.family||'').toLowerCase().slice(0,2);
      a.familyLabel = a.family ? a.family[0].toUpperCase()+a.family.slice(1,2).toLowerCase() : '';
      if (!mod.families.has(fam)) mod.families.set(fam,[]);
      mod.families.get(fam).push(a);
    }
    const map = hardware(model);
    const look = {skin:skin(model,platform),vendor:vendors[platform] || (/^CBS\d/.test(cleanModel(model)) ? 'CISCO' : ''),model:modelData(model)?.name || cleanModel(model) || ''};
    const ordered = [...units.values()].sort((a,b)=>collator.compare(a.unit,b.unit));
    return ordered.map(u=>{
      const title = units.size>1 || u.title.startsWith('Slot') || u.title.startsWith('FEX') ? u.title : '';
      const panel = !u.foreign && profiled(u,model,platform);
      if (panel) return {unit:u.unit,title,...look,...panel};
      const banks = generic(u,map,platform);
      return {unit:u.unit,title,...look,banks,items:chunked(banks),rear:[]};
    }).filter(u=>u.banks.length);
  }

  // Reported ports in number order, with the model's port map where it fits.
  function generic(u,map,platform) {
    const banks = [];
    const modules = [...u.modules.values()].sort((a,b)=>Number(b.primary)-Number(a.primary) || collator.compare(a.module,b.module));
    for (const mod of modules) {
      if (!mod.primary && shared(platform)) {
        const items = cages([...mod.families.values()].flat());
        for (const bank of reportedBanks(items,a=>reportedMedia(a.p) || moduleMedia(a))) banks.push({...bank,caption:moduleName(mod.module,platform)});
        continue;
      }
      // Merge families whose numbers do not collide; the largest group leads.
      const groups = [];
      for (const list of [...mod.families.values()].sort((a,b)=>b.length-a.length)) {
        const numbers = new Set(list.map(a=>a.number));
        const fit = groups.find(g=>!list.some(a=>g.numbers.has(a.number)) && !g.items.some(a=>numbers.has(a.number)));
        if (fit) {fit.items.push(...list); list.forEach(a=>fit.numbers.add(a.number))}
        else groups.push({items:[...list],numbers});
      }
      groups.forEach((g,gi)=>{
        const items = g.items.sort((a,b)=>a.number-b.number);
        const first = mod.primary && gi===0, lead = first && !u.foreign;
        const caption = first ? '' : gi>0 ? items[0].familyLabel : moduleName(mod.module,platform);
        const end = map ? map.at(-1)[1] : null;
        const inMap = a => map.find(([first,last])=>a.number>=first && a.number<=last);
        // Fill unreported sockets only when the reported ports reach the end of the
        // first built-in bank (a smaller stack member keeps its own count) and
        // nothing lands in a gap of the map.
        const fits = lead && map && items.some(a=>a.number>=map[0][1]) &&
          items.every(a=>inMap(a) || a.number>end);
        if (fits) {
          const byNumber = new Map(items.map(a=>[a.number,a]));
          for (const [first,last,media] of map) banks.push({media,caption,slots:Array.from({length:last-first+1},(_,i)=>
            byNumber.get(first+i) || {number:first+i,brokenOut:u.breakout.some(b=>b.number===first+i)})});
          // Cages after a data-centre port map are uplinks the map does not list.
          const optic = kindOf(map.at(-1)[2])!=='rj45';
          for (const bank of reportedBanks(items.filter(a=>a.number>end),()=>optic?'QSFP':'')) banks.push({...bank,caption});
        } else {
          for (const bank of reportedBanks(items,a=>lead && map ? inMap(a)?.[2] : '')) banks.push({...bank,caption});
        }
      });
    }
    if (u.breakout.length) banks.push(breakoutBank(u.breakout));
    return banks;
  }
  function breakoutBank(list) {
    const slots = list.sort((a,b)=>a.number-b.number || Number(a.lane)-Number(b.lane)).map(a=>({...a,label:a.number+'/'+a.lane}));
    return {media:'Breakout',caption:'',slots,breakout:true};
  }
  // Without a known panel: blocks of up to 12 pairs, a divider where media or module change.
  function chunked(banks) {
    const items = [];
    banks.forEach((bank,i)=>{
      const kind = bank.breakout ? 'sfp' : kindOf(bank.media);
      const previous = banks[i-1];
      if (previous && (kindOf(previous.media)!==kind || previous.caption!==bank.caption || bank.breakout)) items.push({type:'divider'});
      for (let n=0;n<bank.slots.length;n+=12)
        items.push({type:'bank',rows:2,name:(bank.caption?bank.caption+' ':'')+(bank.media||'Ports'),
          slots:bank.slots.slice(n,n+12).map(s=>({...s,kind:bank.breakout?'sfp':kindOf(slotMedia(s,bank.media))}))});
    });
    return items;
  }
  const slotMedia = (s,fallback) => (s.p && reportedMedia(s.p)) || s.media || fallback || '';

  // Places the unit's ports on the model's real panel. Returns null when the
  // model has no panel or the unit does not look like that model (a smaller
  // stack member), so the generic face is drawn instead.
  function profiled(u,model,platform) {
    const dsl = panelFor(model);
    if (!dsl) return null;
    const data = sockets(model), map = hardware(model);
    const main = new Map(), modules = new Map();
    for (const mod of u.modules.values()) {
      const list = [...mod.families.values()].flat();
      if (mod.primary) {
        for (const a of list) {
          if (main.has(a.number)) return null;
          main.set(a.number,a);
        }
      } else modules.set(mod.module,list);
    }
    if (!main.size) return null;
    const firstEnd = map ? map[0][1] : null;
    if (firstEnd!=null && Math.max(...main.keys())<firstEnd) return null;
    const known = (module) => {
      const out = new Set();
      if (data) for (const key of data.keys()) {
        const [m,n] = key.split('|');
        if (m===(module??'P')) out.add(+n);
      }
      if (module==null && !data && map) for (const [first,last] of map) for (let n=first;n<=last;n++) out.add(n);
      return out;
    };
    const mainKnown = known(null);
    const lastMain = Math.max(...mainKnown, ...main.keys());
    const used = new Set();
    const items = [], rear = [], placed = [];
    let target = items;
    const mediaFor = (module,number,item) => (item && reportedMedia(item.p)) ||
      data?.get((module??'P')+'|'+number) ||
      (module==null ? map?.find(([a,b])=>number>=a && number<=b)?.[2] : module==='Te' ? 'SFP+' : null) ||
      (item ? (module!=null && shared(platform) ? moduleMedia(item) : familyMedia(item.family)) : '');
    // The interface at a place, and every interface name of that cage as placed.
    const at = (module,n) => {
      if (module==null) return main.get(n);
      const list = (modules.get(module)||[]).filter(a=>a.number===n);
      list.forEach(a=>used.add(a));
      return shared(platform) ? cages(list)[0] : list.at(-1);
    };
    const inUse = item => item && ['live','slow'].includes(state(item.p));
    function bank(module,specs,rows,name) {
      const slots = specs.map(spec=>{
        const n = spec.number;
        if (spec.twin) return {number:n,label:n,kind:spec.force==='f'?'sfp':'rj45',fixed:`${n} · Shares port ${n}`};
        let s = at(module,n), from = module;
        if (s) used.add(s);
        if (spec.alias) {
          const other = at(spec.alias.module,spec.alias.number);
          if (other) used.add(other);
          if (other && (!s || !inUse(s) && inUse(other))) {s = {...other,number:n}; from = spec.alias.module}
        }
        s ||= {number:n,brokenOut:module==null && u.breakout.some(b=>b.number===n)};
        let media = mediaFor(from,from===module?n:spec.alias.number,s.p?s:null);
        if (spec.force && !(s.p && reportedMedia(s.p)) && (kindOf(media||'RJ45')==='rj45')!==(spec.force==='c')) media = spec.force==='c' ? 'RJ45' : 'SFP';
        const slot = {...s,media,kind:kindOf(media||'RJ45'),caption:module==null?'':moduleName(module,platform)};
        placed.push(slot);
        return slot;
      });
      if (slots.length) target.push({type:'bank',rows:slots.length===1?1:rows,name,slots});
    }
    for (const token of dsl.split(/\s+/)) {
      if (token==='rear') {target = rear; continue}
      if (token==='|') {target.push({type:'divider'}); continue}
      if (token==='/') {target.push({type:'line'}); continue}
      if (token==='[' || token===']') {target.push({type:token==='['?'open':'close'}); continue}
      if (/^~\d+$/.test(token)) {target.push({type:'gap',cols:+token.slice(1)}); continue}
      if (['id','mgmt','con','mc','usb'].includes(token)) {target.push({type:'deco',what:token}); continue}
      if (token==='nm') {
        const numbers = [...new Set([...known('1'),...cages(modules.get('1')||[]).map(a=>a.number)])].sort((a,b)=>a-b);
        target.push({type:'open',label:'Network module'});
        bank('1',numbers.map(number=>({number})),numbers.length>4?2:1,'Network module');
        if (!numbers.length) target.push({type:'gap',cols:4});
        target.push({type:'close'});
        continue;
      }
      const m = /^(?:(\w+)@)?([\d^*][\w^,*/@-]*)(?::([1-3]))?$/.exec(token);
      if (!m) continue;
      const module = m[1] ?? null, rows = Number(m[3]||2);
      let specs = [];
      if (m[2]==='*') {
        const reported = module==null ? [...main.keys()] : (modules.get(module)||[]).map(a=>a.number);
        specs = [...new Set([...known(module),...reported])].sort((a,b)=>a-b).map(number=>({number}));
        if (!specs.length && items.at(-1)?.type==='open') target.push({type:'gap',cols:4});
      } else for (const part of m[2].split(',')) {
        const [,twin,a,force,b,,to,toNumber] = /^(\^)?(\d+)([cf])?(?:-(\d+|\*)([cf])?)?(?:\/(\w+)@(\d+))?$/.exec(part);
        const last = b==='*' ? lastMain : b!=null ? +b : +a;
        for (let number=+a;number<=last;number++) specs.push({number,twin:!!twin,force,
          alias:to && {module:to==='P'?null:to,number:+toNumber}});
      }
      bank(module,specs,rows,module==null?'Ports':moduleName(module,platform));
    }
    // Reported ports the panel does not show (another module, breakouts) follow as reported.
    const rest = new Map();
    for (const a of main.values()) if (!used.has(a)) rest.set('',[...(rest.get('')||[]),a]);
    for (const [module,list] of modules) {
      const left = list.filter(a=>!used.has(a));
      if (left.length) rest.set(module,shared(platform) ? cages(left) : left);
    }
    const extra = [];
    for (const [module,list] of rest) for (const b of reportedBanks(list.sort((a,b)=>a.number-b.number),
      a=>mediaFor(module||null,a.number,a))) extra.push({...b,caption:module?moduleName(module,platform):''});
    if (u.breakout.length) extra.push(breakoutBank(u.breakout));
    if (extra.length) items.push({type:'divider'},...chunked(extra));
    return {banks:[...summaryBanks(placed),...extra],items,rear};
  }
  // Placed sockets in number order, split where module or media change, for the caption.
  const cageOrder = ['QSFP-DD','QSFP56','QSFP28','QSFP+','QSFP','SFP56','SFP28','SFP+','SFP'];
  function summaryBanks(slots) {
    const ordered = [...slots].sort((a,b)=>collator.compare(a.caption,b.caption) || a.number-b.number);
    const banks = [];
    for (const s of ordered) {
      const media = slotMedia(s,s.media), last = banks.at(-1);
      // Module cages are one bank: a Catalyst module lists 1G and 10G names for the same cage.
      const same = last && last.caption===s.caption && last.slots.at(-1).number===s.number-1 && (last.media===media || s.caption);
      if (same) {
        last.slots.push(s);
        if (cageOrder.indexOf(media)>=0 && (cageOrder.indexOf(last.media)<0 || cageOrder.indexOf(media)<cageOrder.indexOf(last.media))) last.media = media;
      } else banks.push({media,caption:s.caption,slots:[s]});
    }
    return banks;
  }

  function moduleName(module,platform) {
    if (module==='Te') return '10G uplinks';
    if (module==='Gi') return 'Gi';
    if (platform==='junos') return 'PIC '+module;
    if (platform==='aoss') return module ? 'Module '+module : '';
    return module==='' ? '' : 'Module '+module;
  }

  function summary(unit) {
    return unit.banks.map(b=>{
      const slots = b.slots;
      if (b.names) return (slots.map(s=>s.label).join(', ')+' '+b.media).trim();
      const span = b.breakout ? [...new Set(slots.map(s=>s.number))].join(', ')+' breakout' :
        (range(slots[0].number,slots.at(-1).number)+' '+b.media).trim();
      return (b.caption ? b.caption+' ' : '')+span;
    }).join('   ·   ');
  }

  // A socket with its number above (top row), below (bottom row) or only in
  // the tooltip (middle row of a three-row panel).
  function jack(slot,row) {
    const {p,index} = slot;
    const label = slot.label ?? slot.number;
    const kind = slot.kind || 'rj45', name = `<span${String(label).length>3?' class="long"':''}>${escapeText(label)}</span>`;
    if (slot.fixed) return `<span class="jack ${row} absent" title="${escapeText(slot.fixed)}">${name}${socket('deco',kind)}</span>`;
    const tone = state(p);
    const graphic = name+socket(tone,kind);
    if (!p) return `<span class="jack ${row} absent" title="${escapeText(label)} · ${slot.brokenOut?'Broken out into lanes':'Not reported'}">${graphic}</span>`;
    const hint = [p.port,p.security_locked?'Port security locked':linkName(p.state),p.speed,p.vlan!=null?'VLAN '+p.vlan:null,p.description].filter(Boolean).join(' · ');
    return `<button class="jack ${row}${p.security_locked?' security-lock':''}" data-port="${index}" aria-pressed="false"
      aria-label="${escapeText(hint)}" title="${escapeText(hint)}">${graphic}</button>`;
  }
  const rowOf = (i,rows) => rows===1 ? 'top' : i%rows===0 ? 'top' : i%rows===rows-1 ? 'bottom' : 'middle';

  // Management, console and USB ports are drawn for position only.
  function deco(what,unit) {
    const port = (text,title) => `<span class="deco-port" title="${title}">${socket('deco','rj45')}<small>${text}</small></span>`;
    if (what==='id') return `<div class="face-id"><b>${escapeText(unit.vendor)}</b><span>${escapeText(unit.model)}</span><i class="leds"></i></div>`;
    if (what==='mgmt') return `<div class="face-deco">${port('MGMT','Management port')}</div>`;
    if (what==='con') return `<div class="face-deco">${port('CON','Console port')}</div>`;
    if (what==='mc') return `<div class="face-deco stacked">${port('MGMT','Management port')}${port('CON','Console port')}</div>`;
    if (what==='usb') return '<div class="face-deco"><i class="usb" title="USB"></i></div>';
    return '';
  }

  function drawItems(items,unit) {
    // A 2U panel: its rows above each other, beside the label.
    if (items.some(i=>i.type==='line')) {
      const lines = [[]];
      for (const item of items) item.type==='line' ? lines.push([]) : lines.at(-1).push(item);
      const label = lines[0][0]?.what==='id' ? [lines[0].shift()] : [];
      return drawItems(label,unit)+`<div class="face-lines">${lines.map(l=>`<div class="face-line">${drawItems(l,unit)}</div>`).join('')}</div>`;
    }
    let html = '';
    for (const item of items) {
      if (item.type==='divider') html += '<i class="bank-divider" aria-hidden="true"></i>';
      else if (item.type==='gap') html += `<i class="face-gap" style="--cols:${item.cols}" aria-hidden="true"></i>`;
      else if (item.type==='push') html += '<i class="face-push" aria-hidden="true"></i>';
      else if (item.type==='open') html += `<div class="face-plate"${item.label?` title="${escapeText(item.label)}"`:''}>`;
      else if (item.type==='close') html += '</div>';
      else if (item.type==='deco') html += deco(item.what,unit);
      else if (item.type==='bank') {
        const wide = item.slots.some(s=>s.kind==='qsfp');
        const optic = item.slots.every(s=>s.kind!=='rj45');
        html += `<div class="socket-bank rows-${item.rows}${optic?' optic':''}${wide?' wide':''}" role="group" aria-label="${escapeText(item.name)}">
          ${item.slots.map((s,i)=>jack(s,rowOf(i,item.rows))).join('')}</div>`;
      }
    }
    return html;
  }

  function chassis(unit) {
    const title = unit.title ? `<b>${escapeText(unit.title)}</b>` : '';
    const hasId = unit.items.some(i=>i.type==='deco' && i.what==='id');
    const front = (hasId ? [] : [{type:'deco',what:'id'}]).concat(unit.items);
    const panel = (items,side) => `<div class="chassis skin-${unit.skin}${side?' '+side:''}">
        <div class="rack-ear" aria-hidden="true"></div>
        <div class="face-ports">${drawItems(items,unit)}</div>
        <div class="rack-ear" aria-hidden="true"></div>
      </div>`;
    const rear = unit.rear.length ? `<div class="face-label rear-label"><span>Rear panel</span></div>${panel(unit.rear,'rear')}` : '';
    return `<div class="face-unit"><div class="face-label">${title}<span>${escapeText(summary(unit))}</span></div>
      ${panel(front,'')}${rear}</div>`;
  }

  function legend(units) {
    const tones = new Set(units.flatMap(u=>u.banks.flatMap(b=>b.slots.map(s=>state(s.p)))));
    return [...core,...Object.keys(labels).filter(t=>!core.includes(t) && tones.has(t))]
      .map(t=>`<span>${glyph(t)}${labels[t]}</span>`).join('');
  }

  function render(d) {
    const units = layout(d);
    return `<div id="ports">${units.length?`<div id="face-window">${units.map(chassis).join('')}</div>
      <div class="face-key">${legend(units)}</div>`:''}</div>`;
  }

  // Whether a reported interface sits in a transceiver cage, for list badges.
  function optical(model,port,platform) {
    const named = maker(model,platform), key = named && socketKey(named,port);
    if (key!=null) {
      const media = panelSockets(named).find(s=>s.key===key && !s.shared)?.media;
      if (media) return kindOf(media)!=='rj45';
    }
    const at = parse(port,platform,model);
    if (!at) return false;
    const map = at.primary ? hardware(model) : null;
    const bank = map?.find(([first,last])=>at.number>=first && at.number<=last);
    const listed = sockets(model)?.get((at.primary?'P':at.module)+'|'+at.number);
    const media = listed || (bank ? bank[2] : !at.primary && shared(platform||'iosxe') && /^(?:gi|te|tw|fo|hu)/i.test(at.family||'') ? moduleMedia(at) : familyMedia(at.family));
    return kindOf(media||'RJ45')!=='rj45';
  }

  return {render,symbol,glyph,state,layout,optical,parse,hardware,modelData,panelFor,namedPanels,panelSockets};
})();
