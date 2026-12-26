'use strict';

// Network-wide › Site map: every site in the organization where it is, coloured by
// health. The drawing (map_data.js) and the town lookup (places.py) ship with
// Stratum, so the page asks no map service and no site location leaves the server.
const siteMap = (() => {
  const esc = escapeText;
  const TILE = 256, MAX = 10, FIT = 6.2, NEAR = 30, TOP = 62;
  // Worst first: a group of sites takes the colour of its worst one.
  const order = ['offline','attention','pending','empty','unknown','online'];
  const words = {...statusWords,unknown:'Open to check'};
  const glyphs = {offline:'M7 7l10 10M7 17 17 7',attention:'M12 5.5v8M12 18v.1',online:'M6 12.5l4 4 8-9',
    pending:'M6.5 12h.1M12 12h.1M17.5 12h.1',empty:'M7 12h10',unknown:'M9 9q0-3 3-3t3 3q0 2-3 3.5M12 18v.1'};
  const glyph = key => `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="3" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="${glyphs[key]}"/></svg>`;
  let box, canvas, pen, layer, card, stage;
  let view = null, size = {w:0,h:0}, sites = [], groups = [], groupsFor = '', fitted = '', touched = false;
  let paths = null, loading = null, colours = null, frame = 0, open = '', placing = null, showAll = false;
  let hiddenStates = new Set();

  const clamp = (n,low,high) => Math.max(low,Math.min(high,n));
  // Web Mercator, with the whole world as a square from 0 to 1.
  const project = (lat,lon) => {
    const s = Math.sin(clamp(lat,-85.05,85.05)*Math.PI/180);
    return {x:lon/360+.5, y:.5-Math.log((1+s)/(1-s))/(4*Math.PI)};
  };
  const unproject = (x,y) => ({lat:Math.atan(Math.sinh(Math.PI*(1-2*y)))*180/Math.PI, lon:(x-.5)*360});
  const span = () => TILE*2**view.z;
  const screen = p => ({x:(p.x-view.x)*span()+size.w/2, y:(p.y-view.y)*span()+size.h/2});
  const world = (x,y) => ({x:view.x+(x-size.w/2)/span(), y:view.y+(y-size.h/2)/span()});
  const least = () => Math.log2(Math.max(size.w,size.h,TILE)/TILE);
  const canPlace = () => admin && !currentUser.scope && !preview();
  const collapsed = () => { try { return localStorage.getItem('stratum.sitemap')==='hidden' } catch { return false } };

  function health(row) {
    // An account with access to single sites receives the devices of the open one only.
    if (currentUser.scope && row.name !== currentUser.scope) return {state:'unknown',local:[],online:0,issues:0};
    return siteState(row);
  }

  // ------------------------------------------------------------ the drawing
  function load() {
    if (paths || loading) return loading;
    loading = new Promise((done,failed) => {
      const script = document.createElement('script');
      script.src = './map_data.js';
      script.onload = done;
      script.onerror = failed;
      document.head.append(script);
    }).then(() => {
      const data = window.mapData, scale = data.scale;
      const trace = (lines,close) => {
        const path = new Path2D();
        for (const line of lines) {
          let x = 0, y = 0;
          for (let i = 0; i < line.length; i += 2) {
            x += line[i]; y += line[i+1];
            const p = project(y/scale,x/scale);
            if (i) path.lineTo(p.x,p.y); else path.moveTo(p.x,p.y);
          }
          if (close) path.closePath();
        }
        return path;
      };
      // From far away only lakes over a degree both ways are drawn: the Great Lakes, not
      // every reservoir. Smaller ones appear when zoomed in.
      const large = line => {
        let x = 0, y = 0;
        const xs = [], ys = [];
        for (let i = 0; i < line.length; i += 2) { xs.push(x += line[i]); ys.push(y += line[i+1]) }
        return Math.min(Math.max(...xs)-Math.min(...xs),Math.max(...ys)-Math.min(...ys)) > scale;
      };
      const at = ([name,x,y,zoom]) => ({name,zoom:(zoom || 0)/10,...project(y/scale,x/scale)});
      paths = {land:trace(data.land,true),lakes:trace(data.lakes,true),wide:trace(data.lakes.filter(large),true),borders:trace(data.borders),disputed:trace(data.disputed),
        regions:trace(data.regions),countries:data.countries.map(at),states:data.states.map(at),towns:data.towns.map(at)};
      window.mapData = null;
      redraw();
    }).catch(() => {
      loading = null; // Try again on the next refresh. The pins work without the drawing.
    });
    return loading;
  }
  function palette() {
    const probe = document.createElement('i');
    stage.append(probe);
    colours = Object.fromEntries(['land','dot','shore','border','region','label','halo'].map(name => {
      probe.style.color = `var(--sm-${name})`;
      return [name,getComputedStyle(probe).color];
    }));
    probe.remove();
  }
  // Land is a field of fine dots on a fixed grid. Just before a zoom level
  // ends, the twice as dense grid of the next one fades in between, so nothing jumps.
  function dots(step,strength,s,ratio) {
    const side = Math.round(8*ratio), scale = step*s*ratio/side, tile = document.createElement('canvas');
    tile.width = tile.height = side;
    const ink = tile.getContext('2d');
    ink.fillStyle = colours.dot;
    for (const x of [0,side]) for (const y of [0,side]) { ink.beginPath(); ink.arc(x,y,1.05*ratio/scale,0,7); ink.fill() }
    const pattern = pen.createPattern(tile,'repeat');
    pattern.setTransform(new DOMMatrix().scale(step/side));
    pen.globalAlpha = strength;
    pen.fillStyle = pattern;
    pen.fill(paths.land,'evenodd');
    pen.globalAlpha = 1;
  }
  function paint() {
    const ratio = window.devicePixelRatio || 1;
    const w = Math.round(size.w*ratio), h = Math.round(size.h*ratio);
    if (canvas.width!==w || canvas.height!==h) { canvas.width = w; canvas.height = h }
    if (!colours) palette();
    pen.setTransform(1,0,0,1,0,0);
    pen.clearRect(0,0,w,h);
    if (!paths) return;
    const s = span(), k = s*ratio, z = view.z;
    pen.setTransform(k,0,0,k,(size.w/2-view.x*s)*ratio,(size.h/2-view.y*s)*ratio);
    pen.lineJoin = 'round';
    const stroke = (path,colour,width,dash=[]) => {
      pen.strokeStyle = colour; pen.lineWidth = width/s; pen.setLineDash(dash.map(d => d/s)); pen.stroke(path);
    };
    pen.fillStyle = colours.land;
    pen.fill(paths.land,'evenodd');
    const level = Math.log2(s/7), coarse = Math.floor(level), blend = (level-coarse-.8)/.2;
    dots(2**-coarse,1,s,ratio);
    if (blend > 0) dots(2**-(coarse+1),blend,s,ratio);
    const lakes = z > 6.4 ? paths.lakes : paths.wide;
    // Lakes are holes: the panel shows through, as it does for the sea.
    pen.globalCompositeOperation = 'destination-out';
    pen.fill(lakes,'evenodd');
    pen.globalCompositeOperation = 'source-over';
    stroke(paths.land,colours.shore,.8);
    if (z > 3) stroke(lakes,colours.shore,.6);
    if (z > 3) stroke(paths.regions,colours.region,.75);
    stroke(paths.borders,colours.border,.9);
    stroke(paths.disputed,colours.border,.9,[3,3]);
    pen.setLineDash([]);
    pen.setTransform(ratio,0,0,ratio,0,0);
    labels(z);
  }
  // A few quiet place names for orientation. Sites always come first.
  function labels(z) {
    const taken = [[0,0,size.w,TOP-6]];
    for (const g of groups) {
      const p = screen(g), n = g.named ? 22+g.sites[0].row.name.length*7 : 0;
      taken.push([p.x-(g.left ? n : 0)-24,p.y-22,p.x+(g.left ? 0 : n)+24,p.y+22]);
    }
    const free = b => b[0]>24 && b[1]>0 && b[2]<size.w-24 && b[3]<size.h-24 && !taken.some(t => b[0]<t[2] && b[2]>t[0] && b[1]<t[3] && b[3]>t[1]);
    pen.textAlign = 'center'; pen.textBaseline = 'middle';
    pen.font = `500 11px ${getComputedStyle(stage).fontFamily}`;
    pen.fillStyle = colours.label; pen.strokeStyle = colours.halo; pen.lineWidth = 4;
    const write = (row,room,town) => {
      const p = screen(row), half = pen.measureText(row.name).width/2;
      const y = town ? p.y-10 : p.y;
      if (!free([p.x-half,y-8,p.x+half,p.y+8])) return false;
      taken.push([p.x-half-room,y-8-room/2,p.x+half+room,p.y+8+room/2]);
      pen.strokeText(row.name,p.x,y);
      pen.fillText(row.name,p.x,y);
      if (town) { pen.beginPath(); pen.arc(p.x,p.y,1.5,0,7); pen.fill() }
      return true;
    };
    if (z < 4) for (const row of paths.countries) { if (row.zoom <= z) write(row,46,false) }
    let left = z < 6 ? 10 : 16;
    if (z >= 4.6) for (const row of paths.towns) {
      if (row.zoom > z || !left) break;
      if (write(row,46,true)) left--;
    }
  }

  // ------------------------------------------------------------ pins
  function group() {
    const key = view.z.toFixed(3)+'|'+size.w;
    if (key===groupsFor) return;
    groupsFor = key;
    const s = span(), out = [];
    const shown = sites.filter(p => !hiddenStates.has(p.health.state) && p.row.name!==placing?.name);
    for (const site of shown) {
      const near = out.find(g => Math.hypot((g.x-site.x)*s,(g.y-site.y)*s) < NEAR);
      if (!near) { out.push({x:site.x,y:site.y,sites:[site]}); continue }
      near.sites.push(site);
      const n = near.sites.length;
      near.x += (site.x-near.x)/n; near.y += (site.y-near.y)/n;
    }
    // Names sit to the right of single markers, or to the left when that is taken.
    const taken = out.map(g => [g.x*s-15,g.y*s-15,g.x*s+15,g.y*s+15]);
    out.forEach((g,i) => {
      g.state = order.find(k => g.sites.some(x => x.health.state===k));
      if (g.sites.length > 1) return;
      const wide = 22+g.sites[0].row.name.length*7;
      const spots = [[g.x*s+12,g.y*s-11,g.x*s+wide,g.y*s+11],[g.x*s-wide,g.y*s-11,g.x*s-12,g.y*s+11]];
      const at = spots.findIndex(b => !taken.some((t,j) => j!==i && b[0]<t[2] && b[2]>t[0] && b[1]<t[3] && b[3]>t[1]));
      g.named = at >= 0; g.left = at===1;
      if (g.named) taken.push(spots[at]);
    });
    groups = out;
    const held = document.activeElement?.closest?.('.sm-pin')?.dataset.key;
    layer.replaceChildren(...out.map(g => {
      const b = document.createElement('button');
      const n = g.sites.length, first = g.sites[0];
      b.type = 'button';
      b.dataset.key = g.key = g.sites.map(x => x.row.name).join('\n');
      if (n===1) {
        const here = first.row.name===$('site').value;
        b.className = `sm-pin is-${g.state}${here ? ' here' : ''}${g.named ? g.left ? ' left' : '' : ' quiet'}`;
        b.innerHTML = `<i>${['online','empty'].includes(g.state) ? '' : glyph(g.state)}</i><span>${esc(first.row.name)}</span>`;
        b.setAttribute('aria-label',`${first.row.name}: ${words[g.state]}${here ? ', the open site' : ''}`);
      } else {
        const counts = order.map(k => [k,g.sites.filter(x => x.health.state===k).length]).filter(c => c[1]);
        let turn = 0;
        const ring = counts.map(([k,c]) => { const from = turn; turn += 100*c/n; return `var(--sm-${k}) ${from}% ${turn}%` });
        b.className = 'sm-pin sm-group is-'+g.state;
        b.style.setProperty('--ring',`conic-gradient(${ring.join(',')})`);
        b.innerHTML = `<i>${n}</i>`;
        b.setAttribute('aria-label',`${n} sites: ${counts.map(([k,c]) => c+' '+words[k].toLowerCase()).join(', ')}`);
      }
      b.setAttribute('aria-expanded',String(open===g.key));
      g.button = b;
      return b;
    }));
    if (held) groups.find(g => g.key===held)?.button.focus({preventScroll:true});
    if (open && !groups.some(g => g.key===open)) shut();
  }
  function arrange() {
    for (const g of groups) {
      const p = screen(g), off = p.x < -15 || p.y < -15 || p.x > size.w+15 || p.y > size.h+15;
      g.button.style.transform = `translate(${p.x.toFixed(1)}px,${p.y.toFixed(1)}px)`;
      // Pins outside the frame stay reachable by keyboard; focus brings them in.
      g.button.classList.toggle('off',off);
    }
    const flag = stage.querySelector('.sm-flag');
    flag.hidden = placing?.lat==null;
    if (!flag.hidden) {
      const p = screen(project(placing.lat,placing.lon));
      flag.style.transform = `translate(${p.x.toFixed(1)}px,${p.y.toFixed(1)}px)`;
    }
    const g = open && groups.find(x => x.key===open);
    if (!g) return;
    const p = screen(g), w = card.offsetWidth, h = card.offsetHeight;
    const below = p.y-22-h < 8;
    card.style.left = clamp(p.x-w/2,12,Math.max(12,size.w-w-12))+'px';
    card.style.top = clamp(below ? p.y+22 : p.y-22-h,8,Math.max(8,size.h-h-8))+'px';
  }
  function redraw() {
    if (frame || !box || !view) return;
    frame = requestAnimationFrame(() => { frame = 0; if (!size.w) return; group(); arrange(); paint(); controls() });
  }
  function controls() {
    box.querySelector('[data-zoom=in]').disabled = view.z >= MAX;
    box.querySelector('[data-zoom=out]').disabled = view.z <= least()+.01;
  }

  // ------------------------------------------------------------ moving around
  function settle() {
    view.z = clamp(view.z,least(),MAX);
    const s = span(), halfW = Math.min(.5,size.w/2/s), halfH = Math.min(.5,size.h/2/s);
    view.x = clamp(view.x,halfW,1-halfW);
    view.y = clamp(view.y,halfH,1-halfH);
  }
  function zoomAt(z,x=size.w/2,y=size.h/2) {
    const fixed = world(x,y);
    view.z = clamp(z,least(),MAX);
    view.x = fixed.x-(x-size.w/2)/span();
    view.y = fixed.y-(y-size.h/2)/span();
    settle(); redraw();
  }
  let glide = 0;
  function fly(to) {
    cancelAnimationFrame(glide);
    const from = {...view}, started = performance.now();
    const quick = matchMedia('(prefers-reduced-motion:reduce)').matches;
    const step = t => {
      const p = quick ? 1 : clamp((t-started)/280,0,1), e = 1-(1-p)**3;
      view = {x:from.x+(to.x-from.x)*e,y:from.y+(to.y-from.y)*e,z:from.z+(to.z-from.z)*e};
      settle(); redraw();
      if (p < 1) glide = requestAnimationFrame(step);
    };
    if (quick) step(started); else glide = requestAnimationFrame(step);
  }
  function around(points,limit=FIT) {
    if (!points.length) return {x:.27,y:.38,z:3};
    const xs = points.map(p => p.x), ys = points.map(p => p.y);
    const x = [Math.min(...xs),Math.max(...xs)], y = [Math.min(...ys),Math.max(...ys)];
    // Room for names beside the markers and for the header over the map.
    const fit = Math.min((size.w-Math.min(340,size.w*.44))/((x[1]-x[0]) || 1e-9),(size.h-TOP-76)/((y[1]-y[0]) || 1e-9));
    const z = clamp(Math.log2(fit/TILE),least(),limit);
    return {x:(x[0]+x[1])/2,y:(y[0]+y[1])/2-(TOP-44)/2/(TILE*2**z),z};
  }
  const visible = () => sites.filter(p => !hiddenStates.has(p.health.state));
  function gestures() {
    const fingers = new Map();
    let moved = 0, pinch = 0;
    const local = e => { const r = stage.getBoundingClientRect(); return {x:e.clientX-r.left,y:e.clientY-r.top} };
    stage.addEventListener('pointerdown',e => {
      if (e.button || e.target.closest('button,.sm-card,.sm-missing')) return;
      cancelAnimationFrame(glide);
      fingers.set(e.pointerId,local(e));
      stage.setPointerCapture(e.pointerId);
      moved = 0; pinch = 0;
    });
    stage.addEventListener('pointermove',e => {
      const last = fingers.get(e.pointerId);
      if (!last) return;
      const now = local(e);
      moved += Math.hypot(now.x-last.x,now.y-last.y);
      fingers.set(e.pointerId,now);
      if (moved < 4) return;
      touched = true;
      stage.classList.add('moving');
      const all = [...fingers.values()];
      view.x -= (now.x-last.x)/span()/all.length;
      view.y -= (now.y-last.y)/span()/all.length;
      if (all.length===2) {
        const gap = Math.hypot(all[0].x-all[1].x,all[0].y-all[1].y);
        if (pinch) zoomAt(view.z+Math.log2(gap/pinch),(all[0].x+all[1].x)/2,(all[0].y+all[1].y)/2);
        pinch = gap;
      }
      settle(); redraw();
    });
    const lift = e => {
      if (!fingers.delete(e.pointerId)) return;
      pinch = 0;
      if (fingers.size) return;
      stage.classList.remove('moving');
      if (e.type!=='pointerup' || moved >= 4) return;
      if (!placing) { if (showAll) { showAll = false; missing() } return shut() }
      const p = local(e), at = world(p.x,p.y), spot = unproject(at.x,at.y);
      choose(spot.lat,spot.lon,'');
    };
    stage.addEventListener('pointerup',lift);
    stage.addEventListener('pointercancel',lift);
    stage.addEventListener('dblclick',e => {
      if (e.target.closest('button,.sm-card,.sm-missing') || placing) return;
      const p = local(e);
      touched = true;
      zoomAt(view.z+1,p.x,p.y);
    });
    // The page keeps scrolling over the map. Ctrl (or Cmd) and the wheel zoom it.
    let hint = 0;
    stage.addEventListener('wheel',e => {
      if (!e.ctrlKey && !e.metaKey) {
        stage.classList.add('hint');
        clearTimeout(hint);
        hint = setTimeout(() => stage.classList.remove('hint'),900);
        return;
      }
      e.preventDefault();
      const p = local(e);
      touched = true;
      zoomAt(view.z-clamp(e.deltaY,-120,120)/240,p.x,p.y);
    },{passive:false});
    layer.addEventListener('focusin',e => {
      const g = groups.find(x => x.button===e.target);
      if (!g?.button.classList.contains('off')) return;
      stage.scrollTop = stage.scrollLeft = 0;
      view.x = g.x; view.y = g.y;
      settle(); redraw();
    });
    stage.addEventListener('scroll',() => { stage.scrollTop = stage.scrollLeft = 0 });
  }

  // ------------------------------------------------------------ the site card
  function shut(focus=false) {
    if (!open) return;
    const g = groups.find(x => x.key===open);
    open = '';
    card.hidden = true;
    g?.button.setAttribute('aria-expanded','false');
    if (focus) g?.button.focus({preventScroll:true});
  }
  const plural = (n,one,many=one+'s') => `${formatCount(n)} ${n===1 ? one : many}`;
  function describe({row,health:h,place}) {
    const facts = h.state==='unknown' ? '' : h.used.length
      ? `<p><b>${formatCount(h.online)}</b> of ${plural(h.used.length,'device')} online${h.issues ? ` · <b class="sm-bad">${formatCount(h.issues)}</b> ${h.issues===1 ? 'needs' : 'need'} attention` : ''}</p>`
      : h.local.length ? '<p>All devices marked offline</p>' : '<p>No devices yet</p>';
    const connector = row.remote ? `<p>${row.connected ? plural(row.connected,'connector')+' connected' : '<b class="sm-bad">Site connector offline</b>'}</p>` : '';
    const wan = wanView.summary(row.name), where = row.location || place.source!=='pin' && place.label;
    return `<div class="sm-title"><strong>${esc(row.name)}</strong><span class="sm-state is-${h.state}">${words[h.state]}</span></div>
      ${where ? `<small>${esc(where)}</small>` : ''}<div class="sm-facts">${facts}${wan}${connector}</div>
      <div class="sm-actions">${row.name===$('site').value ? '<span>This site is open</span>' : `<button type="button" class="primary" data-open="${esc(row.name)}">Open site</button>`}
      ${canPlace() ? `<button type="button" class="icon" data-place="${esc(row.name)}" aria-label="Move pin" title="Move pin">${icon('pin')}</button>` : ''}</div>`;
  }
  function fillCard(g) {
    const html = g.sites.length===1 ? describe(g.sites[0]) :
      `<div class="sm-title"><strong>${g.sites.length} sites here</strong></div><ul>${[...g.sites]
        .sort((a,b) => order.indexOf(a.health.state)-order.indexOf(b.health.state) || a.row.name.localeCompare(b.row.name))
        .map(s => `<li><button type="button" data-open="${esc(s.row.name)}"><span>${esc(s.row.name)}</span><span class="sm-state is-${s.health.state}">${words[s.health.state]}</span></button>${
          canPlace() ? `<button type="button" class="icon" data-place="${esc(s.row.name)}" aria-label="Move the pin of ${esc(s.row.name)}" title="Move pin">${icon('pin')}</button>` : ''}</li>`).join('')}</ul>`;
    if (card.shown!==html) { card.innerHTML = html; card.shown = html }
  }
  function show(g) {
    if (open===g.key) return shut();
    // Zoom until a group comes apart. Sites that never do are listed instead.
    if (g.sites.length > 1 && view.z < MAX-.05) {
      const to = around(g.sites,MAX);
      const s = TILE*2**MAX;
      const apart = g.sites.some(a => Math.hypot((a.x-g.sites[0].x)*s,(a.y-g.sites[0].y)*s) >= NEAR);
      if (apart) { shut(); touched = true; return fly({...to,z:clamp(to.z,view.z+1,MAX)}) }
    }
    shut();
    open = g.key;
    fillCard(g);
    card.hidden = false;
    g.button.setAttribute('aria-expanded','true');
    arrange();
    card.querySelector('button')?.focus({preventScroll:true});
  }
  function openSite(name) {
    shut();
    $('site').value = name;
    $('site').onchange();
  }

  // ------------------------------------------------------------ placing a site by hand
  let asked = 0, wait = 0, found = [];
  function start(name) {
    const row = locations.find(s => s.name===name);
    if (!row || !canPlace()) return;
    shut();
    const p = row.position;
    placing = {name,source:p?.source || '',lat:p?.latitude ?? null,lon:p?.longitude ?? null,before:{...view}};
    groupsFor = '';
    bar();
    if (p) fly({...project(p.latitude,p.longitude),z:Math.max(view.z,6)});
    else redraw();
    box.querySelector('.sm-place input').focus({preventScroll:true});
    box.scrollIntoView({block:'nearest'});
  }
  function finish(back) {
    const before = placing?.before;
    placing = null; found = []; asked++;
    groupsFor = '';
    bar();
    if (back && before) fly(before); else redraw();
  }
  function choose(lat,lon,label) {
    placing.lat = Math.round(lat*1e5)/1e5;
    placing.lon = ((Math.round(lon*1e5)/1e5+540)%360)-180;
    placing.label = label;
    const form = box.querySelector('.sm-place');
    if (label) form.querySelector('input').value = label;
    form.querySelector('.sm-spot').textContent = `${placing.lat.toFixed(4)}, ${placing.lon.toFixed(4)}`;
    form.querySelector('[type=submit]').disabled = false;
    listed([]);
    redraw();
  }
  function listed(rows,none=false) {
    found = rows;
    const list = box.querySelector('.sm-found');
    list.hidden = !rows.length && !none;
    list.innerHTML = rows.length ? rows.map((r,i) => `<button type="button" data-found="${i}">${icon('pin')}<span>${esc(r.label)}</span></button>`).join('')
      : '<p>No town by that name. Try a nearby city, enter coordinates or click the map.</p>';
  }
  async function search(text) {
    const id = ++asked;
    if (text.trim().length < 2) return listed([]);
    try {
      const rows = await api('places?q='+encodeURIComponent(text.trim()));
      if (id===asked && placing) listed(rows || [],true);
    } catch(err) {
      if (id===asked && placing) message('sm-error',err.message);
    }
  }
  function bar() {
    const form = box.querySelector('.sm-place');
    form.hidden = !placing;
    box.classList.toggle('placing',!!placing);
    showAll = false; missing();
    stage.classList.toggle('placing',!!placing);
    if (!placing) return form.replaceChildren();
    form.innerHTML = `<p>Click the map where <b>${esc(placing.name)}</b> is, or search for its city.</p>
      <div class="sm-row"><div class="field">${icon('search')}<input type="search" maxlength="160" autocomplete="off" aria-label="City or coordinates" placeholder="City, state or 41.88, -87.63"></div>
      <span class="sm-spot" role="status">${placing.lat==null ? '' : `${placing.lat.toFixed(4)}, ${placing.lon.toFixed(4)}`}</span>
      <button type="submit" class="primary" ${placing.lat==null ? 'disabled' : ''}>Save pin</button>
      ${placing.source==='pin' ? '<button type="button" data-reset title="Remove this pin and follow the location in the site settings">Remove pin</button>' : ''}
      <button type="button" data-cancel>Cancel</button></div>
      <div class="sm-found" hidden></div><p id="sm-error" class="error" role="alert" hidden></p>`;
    form.querySelector('input').oninput = e => {
      clearTimeout(wait);
      wait = setTimeout(() => search(e.target.value),200);
    };
  }
  async function save(latitude,longitude) {
    const name = placing.name, buttons = box.querySelectorAll('.sm-place button');
    message('sm-error');
    buttons.forEach(b => { b.disabled = true });
    try {
      await api(`sites/${encodeURIComponent(name)}/position`,{latitude,longitude});
      finish(false);
      await sync();
    } catch(err) {
      if (placing?.name===name) {
        message('sm-error',err.message);
        buttons.forEach(b => { b.disabled = b.type==='submit' && placing.lat==null });
      }
    }
  }

  // ------------------------------------------------------------ the panel
  function build(target) {
    box = target;
    box.innerHTML = `<div class="sm-head"><h2>Site map</h2><div class="sm-states" role="group" aria-label="Show sites by health"></div>
        <button type="button" class="sm-toggle"></button></div>
      <div class="sm-body"><form class="sm-place" hidden></form>
      <div class="sm-stage"><canvas aria-hidden="true"></canvas><div class="sm-pins" role="group" aria-label="Sites"></div>
        <div class="sm-flag" hidden><i></i></div><div class="sm-card" role="group" aria-label="Site details" hidden></div>
        <div class="sm-zoom"><button type="button" class="icon" data-zoom="in" aria-label="Zoom in" title="Zoom in">${icon('plus')}</button><button type="button" class="icon" data-zoom="out" aria-label="Zoom out" title="Zoom out"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7" aria-hidden="true"><path d="M5 12h14"/></svg></button><button type="button" class="icon" data-zoom="fit" aria-label="Show all sites" title="Show all sites">${icon('expand')}</button></div>
        <div class="sm-hint" aria-hidden="true">Hold Ctrl and scroll to zoom</div><small class="sm-credit">Natural Earth · GeoNames</small>
        <div class="sm-missing" hidden></div></div></div>`;
    stage = box.querySelector('.sm-stage');
    canvas = box.querySelector('canvas');
    pen = canvas.getContext('2d');
    layer = box.querySelector('.sm-pins');
    card = box.querySelector('.sm-card');
    gestures();
    box.addEventListener('click',e => {
      const b = e.target.closest('button');
      if (!b) return;
      if (b.dataset.state) {
        if (hiddenStates.has(b.dataset.state)) hiddenStates.delete(b.dataset.state); else hiddenStates.add(b.dataset.state);
        groupsFor = '';
        return summary(), redraw();
      }
      if (b.classList.contains('sm-toggle')) {
        try { if (collapsed()) localStorage.removeItem('stratum.sitemap'); else localStorage.setItem('stratum.sitemap','hidden') } catch { /* Private browsing. */ }
        if (placing) finish(true);
        shut();
        return draw(box);
      }
      if (b.classList.contains('sm-pin')) return show(groups.find(g => g.button===b));
      if (b.dataset.open) return openSite(b.dataset.open);
      if (b.dataset.place) return start(b.dataset.place);
      if (b.dataset.found) {
        const r = found[b.dataset.found];
        choose(r.latitude,r.longitude,r.label);
        return fly({...project(r.latitude,r.longitude),z:Math.max(view.z,7)});
      }
      if ('all' in b.dataset) { showAll = !showAll; shut(); missing(); return box.querySelector('[data-all]').focus() }
      if ('cancel' in b.dataset) return finish(true);
      if ('reset' in b.dataset) return save(null,null);
      if (b.dataset.zoom==='fit') { touched = false; return fly(around(visible())) }
      if (b.dataset.zoom) { touched = true; fly({...view,z:clamp(Math.round(view.z*2)/2+(b.dataset.zoom==='in' ? 1 : -1),least(),MAX)}) }
    });
    box.querySelector('.sm-place').onsubmit = e => {
      e.preventDefault();
      // Enter in the search box takes the first match before it saves anything.
      if (document.activeElement?.type==='search' && found.length) return box.querySelector('[data-found]').click();
      if (placing.lat!=null) save(placing.lat,placing.lon);
    };
    box.addEventListener('keydown',e => {
      if (e.key!=='Escape' || !(open || placing || showAll)) return;
      e.preventDefault(); e.stopPropagation();
      if (placing) return finish(true);
      if (showAll) { showAll = false; missing(); return box.querySelector('[data-all]').focus() }
      shut(true);
    });
    new ResizeObserver(() => {
      const w = stage.clientWidth, h = stage.clientHeight;
      if (!w || (w===size.w && h===size.h)) return;
      size = {w,h};
      if (!view || !touched && !placing) view = around(visible());
      settle(); groupsFor = '';
      redraw();
    }).observe(stage);
    new MutationObserver(() => { colours = null; redraw() }).observe(document.documentElement,{attributes:true,attributeFilter:['data-theme']});
  }
  function summary() {
    const counts = order.map(k => [k,sites.filter(p => p.health.state===k).length]).filter(c => c[1]).reverse();
    const html = counts.map(([k,n]) => `<button type="button" data-state="${k}" class="is-${k}" aria-pressed="${!hiddenStates.has(k)}" title="${words[k]}: click to show or hide these sites"><b>${n}</b><span>${words[k]}</span></button>`).join('');
    const target = box.querySelector('.sm-states');
    if (target.shown===html) return;
    const held = target.contains(document.activeElement) && document.activeElement.dataset.state;
    target.innerHTML = html; target.shown = html;
    if (held) target.querySelector(`[data-state="${held}"]`)?.focus();
  }
  // Sites without a position: one quiet line in the corner that opens the list.
  function missing() {
    const rows = locations.filter(s => !s.position), target = box.querySelector('.sm-missing');
    target.hidden = !rows.length || !!placing;
    if (!rows.length) showAll = false;
    const can = canPlace();
    const html = rows.length ? `${showAll ? `<div class="sm-list"><p>${can ? 'Pick a site to place it, or give it an address in its settings.' : 'An administrator can place these sites.'}</p>${rows.map(s => can
      ? `<button type="button" data-place="${esc(s.name)}">${icon('pin')}<span>${esc(s.name)}</span></button>` : `<span>${esc(s.name)}</span>`).join('')}</div>` : ''}
      <button type="button" data-all aria-expanded="${showAll}">${plural(rows.length,'site')} not on the map</button>` : '';
    if (target.shown!==html) { target.innerHTML = html; target.shown = html }
  }
  function draw(target) {
    target.hidden = !locations.length;
    if (target.hidden) return;
    if (!box) build(target);
    const closed = collapsed();
    box.querySelector('.sm-body').hidden = closed;
    box.classList.toggle('closed',closed);
    box.querySelector('.sm-toggle').textContent = closed ? 'Show map' : 'Hide';
    if (placing && !locations.some(s => s.name===placing.name)) finish(false);
    sites = locations.filter(s => s.position).map(row => ({row,health:health(row),place:row.position,...project(row.position.latitude,row.position.longitude)}));
    hiddenStates = new Set([...hiddenStates].filter(k => sites.some(p => p.health.state===k)));
    summary(); missing();
    if (closed) return;
    load();
    // Refreshes keep the view. Another organization, or a site added or moved, fits it again.
    const key = tenant+'|'+sites.map(p => p.row.name+p.x.toFixed(5)+p.y.toFixed(5)).join();
    if (fitted.split('|')[0]!==tenant) { touched = false; showAll = false }
    if (key!==fitted && size.w && !touched && !placing) view = around(visible());
    fitted = key;
    groupsFor = '';
    if (view && size.w) {
      group(); arrange();
      const g = open && groups.find(x => x.key===open);
      if (g) { fillCard(g); g.button.setAttribute('aria-expanded','true') }
    }
    redraw();
  }

  // ------------------------------------------------------------ Create and edit site
  // Where the site is: a street or city address, or exact coordinates.
  function locationFields(row) {
    const pin = row?.position?.source==='pin' ? row.position : null, exact = !!pin;
    return `<fieldset class="site-where"><legend>Where is this site?</legend>
      <div class="segmented" role="group" aria-label="Location by"><button type="button" data-where="address" aria-pressed="${!exact}">Address</button><button type="button" data-where="exact" aria-pressed="${exact}">Latitude and longitude</button></div>
      <label><span data-where-label></span><input name="location" value="${esc(row?.location ?? '')}" maxlength="160" autocomplete="off" placeholder="1200 Main St, Dallas, TX"></label>
      <div class="where-exact"><label>Latitude<input name="latitude" value="${pin ? pin.latitude : ''}" inputmode="decimal" maxlength="60" autocomplete="off" placeholder="32.7767"></label>
        <label>Longitude<input name="longitude" value="${pin ? pin.longitude : ''}" inputmode="decimal" maxlength="60" autocomplete="off" placeholder="-96.7970"></label></div>
      <p class="where-result" role="status"></p></fieldset>`;
  }
  function wireLocation(root,isNew) {
    const part = root.querySelector('.site-where'), result = part.querySelector('.where-result');
    const [text,lat,lon] = ['location','latitude','longitude'].map(n => part.querySelector(`[name=${n}]`));
    let timer = 0, turn = 0;
    const exact = () => part.querySelector('[data-where=exact]').getAttribute('aria-pressed')==='true';
    async function check() {
      const id = ++turn, typed = text.value.trim();
      if (exact()) {
        const ok = lat.value && lon.value && lat.checkValidity() && lon.checkValidity();
        result.textContent = ok ? 'The pin goes exactly here.' : 'In decimal degrees. South and west are negative.';
        return;
      }
      if (typed.length < 2) { result.textContent = 'Stratum finds the city and puts the site on the Network-wide map.'; return }
      if (preview()) { result.textContent = ''; return }
      let rows = [];
      try {
        rows = await api('places?exact=true&q='+encodeURIComponent(typed));
        if (id!==turn) return;
        if (rows.length) { result.textContent = `On the map in ${rows[0].label}. For the exact building, use latitude and longitude.`; return }
        rows = await api('places?q='+encodeURIComponent(typed));
      } catch { rows = [] }
      if (id!==turn) return;
      result.innerHTML = rows.length ? 'Which one? '+rows.slice(0,4).map(r => `<button type="button" data-pick="${esc(r.label)}">${esc(r.label)}</button>`).join(' ')
        : 'City not recognised. Add the city and state, or use latitude and longitude.';
    }
    function mode(on) {
      part.querySelectorAll('[data-where]').forEach(b => b.setAttribute('aria-pressed',String((b.dataset.where==='exact')===on)));
      part.querySelector('.where-exact').hidden = !on;
      part.querySelector('[data-where-label]').textContent = on ? 'Address or description (optional)' : 'Address';
      lat.disabled = lon.disabled = !on;
      lat.required = lon.required = on;
      text.required = !on && isNew;
      check();
    }
    const limit = (input,most) => {
      const n = Number(input.value);
      input.setCustomValidity(!input.value.trim() || Number.isFinite(n) && Math.abs(n)<=most ? '' : `Enter a number from -${most} to ${most}.`);
    };
    part.addEventListener('click',e => {
      const b = e.target.closest('button');
      if (b?.dataset.where) mode(b.dataset.where==='exact');
      if (b?.dataset.pick) { text.value = b.dataset.pick; text.focus(); check() }
    });
    part.addEventListener('input',e => {
      // A pasted "32.7767, -96.7970" fills both boxes.
      const pair = e.target!==text && e.target.value.match(/^\s*(-?\d+(?:\.\d+)?)\s*[,; ]\s*(-?\d+(?:\.\d+)?)\s*$/);
      if (pair) { lat.value = pair[1]; lon.value = pair[2] }
      limit(lat,90); limit(lon,180);
      clearTimeout(timer);
      timer = setTimeout(check,250);
    });
    mode(exact());
  }
  // Form values as the server takes them. No coordinates means "use the address".
  const position = data => {
    const read = v => v==null || !String(v).trim() ? null : Number(v);
    return {...data,latitude:read(data.latitude),longitude:read(data.longitude)};
  };
  // New WAN figures arrived: refresh an open card.
  function refresh() {
    const g = open && groups.find(x => x.key===open);
    if (g) { fillCard(g); arrange() }
  }
  return {draw,refresh,locationFields,wireLocation,position};
})();
