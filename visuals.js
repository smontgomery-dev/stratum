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
    [/^(?:JL\w+\s+)?8325-48Y8C\b/, [[1,48,'SFP28'],[49,56,'QSFP28']]],
    [/^(?:JL\w+\s+)?8325-32C\b/, [[1,32,'QSFP28']]]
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

  // The drawn socket on the face: a metal frame, the tone-coloured opening,
  // RJ45 contacts or a cage latch, and a mark for faults.
  function socket(tone,kind) {
    const mark = tone==='fault' || tone==='warn' ? '<path class="mark" d="M16 7.5v6.5m0 3.4v.1"/>' :
      tone==='blocked' ? '<path class="mark" d="m12 8 8 9"/>' : tone==='unknown' ? '<path class="mark" d="M13.5 9.5a2.6 2.6 0 1 1 3.4 2.5l-.9.8v1m0 3v.1"/>' : '';
    const inner = kind==='rj45'
      ? `<path class="opening" d="M3 6.5H8V4H11V2H21V4H24V6.5H29V22H3Z"/>
         <path class="pins" d="M9.5 18.5v3m2-3v3m2-3v3m2-3v3m2-3v3m2-3v3m2-3v3m2-3v3"/>`
      : `<path class="opening" d="M2.5 5H29.5V20H2.5Z"/><path class="latch" d="M5 16.5H27"/>`;
    return `<svg class="socket tone-${tone} ${kind}" viewBox="0 0 32 24" preserveAspectRatio="none" aria-hidden="true">
      <rect class="frame" x=".5" y=".5" width="31" height="23" rx="2"/>${inner}${mark}</svg>`;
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
    return String(model||'').trim().replace(/^(?:cisco\s+)?nexus\s*(\d{4})/i,(_,n)=>(n[0]==='3'?'N3K-C':'N9K-C')+n)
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
  function hardware(model) {
    const name = cleanModel(model);
    for (const [match,banks] of catalog) {
      const m = match.exec(name);
      if (m) return typeof banks==='function' ? banks(m) : banks;
    }
    return arubaBanks(name);
  }
  const modularArista = model => /^DCS-7[358]\d\d/i.test(cleanModel(model));
  const modularNexus = model => /^N[79]K-C9[45]\d\d\b|^N7K/i.test(cleanModel(model));

  const family = /^(eth(?:ernet)?|gi(?:gabitethernet)?|fa(?:stethernet)?|te(?:ngigabitethernet)?|twe(?:ntyfivegige)?|tw(?:ogigabitethernet)?|fi(?:vegigabitethernet)?|fo(?:rtygigabitethernet)?|hu(?:ndredgig(?:abitethernet|e))?|twohundredgige|fourhundredgige)\s*(\d+(?:\/\d+){0,3})(?::(\d+))?$/i;

  // Returns {unit, title, module, primary, number, lane, family} or null for
  // interfaces with no front-panel socket (VLANs, aggregates, management).
  function parse(name,platform,model) {
    const port = String(name||'').trim();
    let m;
    if ((m = /^Port (\d+)$/i.exec(port))) return {unit:'',module:'',number:+m[1],family:'port'};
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
      const media = reportedMedia(item.p) || hint(item) || familyMedia(item.family);
      const last = banks.at(-1);
      if (last && last.media===media) last.slots.push(item);
      else banks.push({media,slots:[item]});
    }
    return banks;
  }

  function layout(d) {
    const ports = d.latest?.ports || [];
    const model = d.latest?.model, platform = d.platform;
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
    const ordered = [...units.values()].sort((a,b)=>collator.compare(a.unit,b.unit));
    return ordered.map(u=>{
      const banks = [];
      const modules = [...u.modules.values()].sort((a,b)=>Number(b.primary)-Number(a.primary) || collator.compare(a.module,b.module));
      for (const mod of modules) {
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
      if (u.breakout.length) {
        const slots = u.breakout.sort((a,b)=>a.number-b.number || Number(a.lane)-Number(b.lane))
          .map(a=>({...a,label:a.number+'/'+a.lane}));
        banks.push({media:'Breakout',caption:'',slots,breakout:true});
      }
      return {unit:u.unit,title:units.size>1 || u.title.startsWith('Slot') || u.title.startsWith('FEX') ? u.title : '',banks};
    }).filter(u=>u.banks.length);
  }

  function moduleName(module,platform) {
    if (platform==='junos') return 'PIC '+module;
    if (platform==='aoss') return module ? 'Module '+module : '';
    return module==='' ? '' : 'Module '+module;
  }

  function summary(unit) {
    return unit.banks.map(b=>{
      const slots = b.slots;
      const span = b.breakout ? [...new Set(slots.map(s=>s.number))].join(', ')+' breakout' :
        (range(slots[0].number,slots.at(-1).number)+' '+b.media).trim();
      return (b.caption ? b.caption+' ' : '')+span;
    }).join('   ·   ');
  }

  function jack(slot,kind) {
    const {p,index} = slot;
    const label = slot.label ?? slot.number;
    const tone = state(p);
    const graphic = `<span>${escapeText(label)}</span>${socket(tone,kind)}`;
    if (!p) return `<span class="jack absent" title="${escapeText(label)} · ${slot.brokenOut?'Broken out into lanes':'Not reported'}">${graphic}</span>`;
    const hint = [p.port,p.security_locked?'Port security locked':linkName(p.state),p.speed,p.vlan!=null?'VLAN '+p.vlan:null,p.description].filter(Boolean).join(' · ');
    return `<button class="jack${p.security_locked?' security-lock':''}" data-port="${index}" aria-pressed="false"
      aria-label="${escapeText(hint)}" title="${escapeText(hint)}">${graphic}</button>`;
  }

  function chassis(unit) {
    const body = unit.banks.map((bank,i)=>{
      const kind = bank.breakout ? 'sfp' : kindOf(bank.media);
      const name = (bank.caption?bank.caption+' ':'')+(bank.media||'Ports');
      const blocks = [];
      for (let n=0;n<bank.slots.length;n+=12) {
        const chunk = bank.slots.slice(n,n+12);
        blocks.push(`<div class="socket-bank ${kind}${kind==='qsfp'?' wide':''}" role="group" aria-label="${escapeText(name)}">
          ${chunk.map(s=>jack(s,kind)).join('')}</div>`);
      }
      const previous = unit.banks[i-1];
      const divider = previous && (kindOf(previous.media)!==kind || previous.caption!==bank.caption || bank.breakout) ?
        '<i class="bank-divider" aria-hidden="true"></i>' : '';
      return divider+blocks.join('');
    }).join('');
    const title = unit.title ? `<b>${escapeText(unit.title)}</b>` : '';
    return `<div class="face-unit"><div class="face-label">${title}<span>${escapeText(summary(unit))}</span></div>
      <div class="chassis">
        <div class="rack-ear" aria-hidden="true"></div>
        <div class="grille" aria-hidden="true"><img src="./stratum.png" alt=""><span>STRATUM</span></div>
        <div class="face-ports">${body}</div>
        <div class="rack-ear" aria-hidden="true"></div>
      </div></div>`;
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
    const at = parse(port,platform,model);
    if (!at) return false;
    const map = at.primary ? hardware(model) : null;
    const bank = map?.find(([first,last])=>at.number>=first && at.number<=last);
    const media = bank ? bank[2] : familyMedia(at.family);
    return kindOf(media||'RJ45')!=='rj45';
  }

  return {render,symbol,glyph,state,layout,optical,parse,hardware};
})();
