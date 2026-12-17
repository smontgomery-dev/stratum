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

// Switch face. A slot number, the position in a report, and the interface name
// are separate identities. Only hardware profiles may create unreported sockets.
const switchFace = (() => {
  const profiles = [
    {match:/\b93108TC-EX\b/i, ports:[[1,48,'10GBASE-T'],[49,54,'QSFP28']]},
    {match:/\b93180YC-(?:EX|FX3)\b/i, ports:[[1,48,'SFP28'],[49,54,'QSFP28']]},
    {match:/\b3172PQ\b/i, ports:[[1,48,'SFP+'],[49,54,'QSFP+']]},
    {match:/\b3172TQ(?:-XL)?(?:\s|$)/i, ports:[[1,48,'10GBASE-T'],[49,54,'QSFP+']]}
  ];
  const labels = {
    live:'Connected', slow:'10 / 100 Mbps', down:'Disconnected', disabled:'Disabled',
    warn:'Warning', fault:'Error', blocked:'Blocked', unknown:'Unknown', missing:'Not reported'
  };

  function state(p) {
    if (!p) return 'missing';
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

  // An original stepped jack and transceiver silhouette, shared by the face and lists.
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

  // Aruba model names carry the port mix, for example "6300M 48G CL4 PoE 4SFP56"
  // or "2930F-48G-PoE+-4SFP+". Only that stated mix may add unreported sockets.
  function arubaBanks(model) {
    const m = /\b(8|12|16|24|48)G\b.*?\b([1-8])SFP(56|28|\+)?(?![\w])/i.exec(String(model||''));
    if (!m) return null;
    const copper = Number(m[1]), fiber = Number(m[2]);
    return [[1,copper,'RJ45'],[copper+1,copper+fiber,'SFP'+(m[3]||'')]];
  }

  function readSlot(p,index,platform,model,profile) {
    // AOS-CX names member/slot/port, for example 1/1/1. AOS-S uses 1, A1 or 2/A1.
    const cx = platform==='aoscx' && /^(\d+)\/(\d+)\/(\d+)$/.exec(p.port);
    const os = platform==='aoss' && /^(?:(\d+)\/)?([A-Z]?)(\d+)$/.exec(p.port);
    if (cx || os) {
      const number = Number((cx||os)[3]);
      const prefix = cx ? `${cx[1]}/${cx[2]}/` : (os[1] ? os[1]+'/' : '')+os[2];
      const banks = (cx ? cx[2]==='1' : !os[2]) ? arubaBanks(model) : null;
      const fits = banks && number>=1 && number<=banks.at(-1)[1];
      return {slot:{number,index,p},prefix:fits ? prefix || 'Ports' : prefix,banks:fits ? banks : null};
    }
    // Junos names count from zero within FPC/PIC, for example ge-0/0/0 and xe-0/2/1.
    const junos = /^(ge|xe|et|mge|fe)-(\d+)\/(\d+)\/(\d+)$/i.exec(p.port);
    if (junos) return {slot:{number:Number(junos[4]),index,p},prefix:`${junos[1]}-${junos[2]}/${junos[3]}/`,banks:null};
    // UniFi numbers its ports from 1. Fibre cages sit in their own bank.
    const unifi = /^Port (\d+)$/.exec(p.port);
    if (unifi) {
      const cage = /sfp|qsfp/i.test(p.connector||'');
      return {slot:{number:Number(unifi[1]),index,p},prefix:cage ? 'SFP ' : '',banks:null};
    }
    const match = /^(eth(?:ernet)?|gi(?:gabitethernet)?|fa(?:stethernet)?|te(?:ngigabitethernet)?|twe(?:ntyfivegige)?|fo(?:rtygigabitethernet)?|hu(?:ndredgige)?|twohundredgige|fourhundredgige)\s*(\d+(?:\/\d+){0,3})$/i.exec(p.port);
    if (!match) return null;
    const path = match[2].split('/').map(Number);
    const number = path.pop();
    const prefix = match[1]+(path.length ? path.join('/')+'/' : '');
    const slot = {number,index,p};
    if (platform==='nxos' && profile && path.length===1 && path[0]===1) {
      const bank = profile.ports.find(([first,last])=>number>=first && number<=last);
      if (bank) return {slot,prefix:'',banks:profile.ports};
    }
    const ios = platform==='ios' || platform==='iosxe';
    const access = ios && path.length===2 && path[1]===0 && /^gi/i.test(match[1]);
    const fixed = access && /\bC9300-(24|48)[TP]\b/i.exec(model);
    if (fixed && number>=1 && number<=Number(fixed[1]))
      return {slot,prefix:'Member '+path[0],banks:[[1,Number(fixed[1]),'RJ45']]};
    // Reported layouts keep original suffixes, including sparse SONiC indices
    // and breakout lanes. Never infer a media type from negotiated speed.
    return {slot,prefix,banks:null};
  }

  function profileFor(model) {
    return profiles.find(p=>p.match.test(String(model).replace(/\b(?:N[39]K-)?C(?=\d)/i,'')));
  }

  function layout(d) {
    const {ports,model} = d.latest;
    const profile = profileFor(model);
    const groups = new Map();
    ports.forEach((p,index)=>{
      const mapped = readSlot(p,index,d.platform,model,profile);
      if (!mapped) return;
      const {slot,prefix,banks} = mapped;
      if (!groups.has(prefix)) groups.set(prefix,{prefix,banks,items:[]});
      groups.get(prefix).items.push(slot);
    });
    const faces = [...groups.values()].sort((a,b)=>Number(!!b.banks)-Number(!!a.banks) || collator.compare(a.prefix,b.prefix))
      .map(group=>{
        const items = group.items.sort((a,b)=>a.number-b.number);
        const byNumber = new Map(items.map(item=>[item.number,item]));
        if (!group.banks || byNumber.size!==items.length)
          return {prefix:group.prefix,banks:[{type:'',slots:items}]};
        return {prefix:group.prefix,banks:group.banks.map(([first,last,type])=>({
          type,slots:Array.from({length:last-first+1},(_,i)=>byNumber.get(i+first) || {number:i+first})
        }))};
      });
    // A Catalyst network module shares its member's face. Its slot count and
    // connector type can vary, so display only interfaces that were reported.
    return faces.filter(face=>{
      const match = /^(?:[a-z]+)(\d+)\/1\/$/i.exec(face.prefix);
      if (!match) return true;
      const member = faces.find(f=>f.prefix==='Member '+Number(match[1]));
      if (!member) return true;
      member.banks.push({type:face.prefix,slots:face.banks[0].slots});
      return false;
    });
  }

  function port(slot,type) {
    const {p,index,number} = slot;
    const tone = state(p);
    const graphic = `<span>${number}</span>${symbol(tone,type.includes('SFP'))}`;
    if (!p) return `<span class="jack absent" title="${number} · Not reported">${graphic}</span>`;
    const hint = [p.port,p.security_locked?"Port security locked":linkName(p.state),p.speed,p.vlan!=null?'VLAN '+p.vlan:null,p.description].filter(Boolean).join(' · ');
    return `<button class="jack${p.security_locked?' security-lock':''}" data-port="${index}" aria-pressed="false"
      aria-label="${escapeText(hint)}" title="${escapeText(hint)}">${graphic}</button>`;
  }

  function chassis({prefix,banks}) {
    const caption = [prefix,...banks.filter(b=>b.type).map(({type,slots})=>
      type.endsWith('/') ? type+'…' : slots[0].number+'–'+slots.at(-1).number+' '+type)].filter(Boolean).join('   ·   ');
    const body = banks.map(({type,slots})=>{
      const sections = [];
      for (let i=0;i<slots.length;i+=12) {
        const chunk = slots.slice(i,i+12);
        sections.push(`<div class="socket-bank${type.startsWith('Q')||type.endsWith('/')?' wide':''}" role="group" aria-label="${escapeText(type||prefix)}">
          ${chunk.map(item=>port(item,type)).join('')}</div>`);
      }
      return sections.join('');
    }).join('');
    return `<div class="face-unit"><div class="face-label">${escapeText(caption)}</div>
      <div class="chassis">
        <div class="rack-ear" aria-hidden="true"></div>
        <div class="grille" aria-hidden="true"><img src="./stratum.png" alt=""></div>
        ${body}
        <div class="rack-ear" aria-hidden="true"></div>
      </div></div>`;
  }

  function render(d) {
    const groups = layout(d);
    const slots = groups.flatMap(g=>g.banks.flatMap(b=>b.slots));
    const tones = new Set(slots.map(s=>state(s.p)));
    const faultLabel=slots.some(s=>s.p?.security_locked)?'Error / security lock':'Error';
    const legend = Object.keys(labels).filter(t=>tones.has(t)).map(t=>
      `<span>${symbol(t)}${t==='fault'?faultLabel:labels[t]}</span>`).join('');
    return `<div id="ports">${groups.length?`<div id="face-window">${groups.map(chassis).join('')}</div>
      <div class="face-key">${legend}</div>`:''}</div>`;
  }

  function optical(model,port) {
    const aruba = /^(?:\d+\/1\/)?(\d+)$/.exec(port);
    const banks = aruba && arubaBanks(model);
    if (banks) return Number(aruba[1])>banks[0][1] && Number(aruba[1])<=banks[1][1];
    const id = /^(?:Eth|Ethernet)1\/(\d+)$/i.exec(port);
    if (!id || !model) return false;
    const profile = profileFor(model);
    return !!profile?.ports.some(([first,last,type])=>Number(id[1])>=first &&
      Number(id[1])<=last && type.includes('SFP'));
  }

  return {render,symbol,state,layout,optical};
})();
