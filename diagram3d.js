'use strict';

// The network diagram in three dimensions (Network diagram, the 3D button). It draws what
// diagram.js already worked out: the same devices, links, states and rates. Three.js is
// read from this server when the view is first opened, never from the internet.
const diagram3d = (() => {
  const FLOOR = 62, SPREAD = 66, still = matchMedia('(prefers-reduced-motion:reduce)');
  const tones = {online:'--green',up:'--green',partial:'--yellow',degraded:'--yellow',unjoined:'--yellow',error:'--red',down:'--red',joined:'--green'};
  let T = null, loading = null, host = null, gl = null, scene, camera, controls, world, ray;
  let nodes = [], cables = [], packets = null, moving = [], signature = '', frame = 0, last = 0, seen = false, turn = !still.matches, dirty = false;
  let ratio = 1, count = 0, radius = 100;
  // What gives way when frames come too slowly: sharpness, the number of moving points, and
  // the number of names. The motion itself stays smooth. Problems are always named.
  const EASE = [[1,1200,400],[.8,700,45],[.64,400,32],[.5,240,24],[.42,140,16],[.36,80,10]];
  let level = 0, frames = 0, time = 0, late = 0;

  function load() {
    return loading ||= new Promise((done,failed) => {
      const script = document.createElement('script');
      script.src = './vendor/three.js';
      script.onload = () => { T = THREE; done() };
      script.onerror = () => { loading = null; script.remove(); failed(Error('The 3D view could not be loaded. Check the connection and try again.')) };
      document.head.append(script);
    });
  }
  const css = name => getComputedStyle(document.documentElement).getPropertyValue(name).trim() || '#888';
  const colour = name => new T.Color(css(name));

  // ------------------------------------------------------------ where things stand
  // Every row of the flat diagram becomes a floor. A long row that was wrapped has no links
  // to the row under it, and is one floor again here. The devices of a floor stand in rings,
  // so links between floors stay apart when the drawing turns.
  function stand(scene2d) {
    const rows = [], floors = [], spots = new Map();
    for (const p of [...scene2d.place.values()].filter(p => p.d).sort((a,b) => a.y-b.y || a.x-b.x)) {
      const row = rows.at(-1);
      if (row && p.y-row.y<TOPO.h) row.list.push(p); else rows.push({y:p.y,list:[p]});
    }
    const joined = (a,b) => scene2d.links.some(l => a.has(l.a.id) && b.has(l.b.id) || a.has(l.b.id) && b.has(l.a.id)), ids = f => new Set(f.list.map(p => p.id));
    for (const row of rows) {
      const above = floors.at(-1);
      if (above && row.list.length>1 && above.list.length>4 && !joined(ids(above),ids(row))) above.list.push(...row.list); else floors.push(row);
    }
    // A full ring starts the next one around it.
    for (const f of floors) {
      f.rings = [];
      for (let left=f.list.length,r=f.list.length===1 ? 0 : Math.max(38,Math.min(f.list.length,10)*SPREAD/(Math.PI*2));left>0;r+=48) {
        const n = Math.min(left,Math.max(1,Math.floor(r*Math.PI*2/SPREAD+.01)));
        f.rings.push({r,n:Math.max(n,left<n+3 ? left : n)}); left -= f.rings.at(-1).n;
      }
    }
    const wide = Math.max(...floors.map(f => f.rings.at(-1)?.r || 0),0), step = FLOOR*Math.max(1,wide/130);
    floors.forEach(({list,rings},level) => {
      let i = 0;
      for (const {r,n} of rings) for (let k=0;k<n;k++) {
        const p = list[i++], a = Math.PI+k/n*Math.PI*2+level*.45+r*.01;
        spots.set(p.id,{p,a,x:Math.cos(a)*r,y:((floors.length-1)/2-level)*step,z:Math.sin(a)*r});
      }
    });
    return spots;
  }
  const shape = d => isController(d) ? 'controller' : isFirewall(d) ? 'firewall' : isUps(d) ? 'ups' : isHost(d) ? 'host' : 'switch';

  // ------------------------------------------------------------ building the scene
  function clear() {
    if (!world) return;
    world.traverse(o => { if (o.isInstancedMesh) o.dispose() });
    for (const x of world.userData.owned || []) x.dispose();
    scene.remove(world);
    nodes = []; cables = []; packets = null; moving = [];
    host.querySelector('.t3-labels').replaceChildren();
  }
  function build(from) {
    clear();
    world = new T.Group();
    const owned = world.userData.owned = [], own = x => { owned.push(x); return x };
    const shapes = {switch:own(new T.BoxGeometry(30,6,18)),firewall:own(new T.BoxGeometry(24,13,8)),controller:own(new T.CylinderGeometry(11,11,8,24)),
      ups:own(new T.BoxGeometry(12,14,12)),host:own(new T.BoxGeometry(13,22,18))};
    const edges = Object.fromEntries(Object.entries(shapes).map(([k,g]) => [k,own(new T.EdgesGeometry(g,30))]));
    const tint = new Map(), paint = (name,make) => tint.get(name) || tint.set(name,own(make())).get(name);
    const spots = stand(from), labels = host.querySelector('.t3-labels');
    // Everything of one shape is one draw call, so a site with hundreds of devices stays smooth.
    const many = (shape,list,material,pick) => {
      if (!list.length) return;
      const mesh = new T.InstancedMesh(shape,material,list.length);
      list.forEach((o,i) => { mesh.setMatrixAt(i,o.matrix); if (o.tone) mesh.setColorAt(i,colour(o.tone)) });
      mesh.userData.pick = pick && list.map(pick);
      world.add(mesh);
      return mesh;
    };
    const solid = extra => own(new T.MeshLambertMaterial(extra));
    const bodies = Object.fromEntries(Object.keys(shapes).map(k => [k,[]])), rims = [], rimTones = [], one = new T.Vector3(1,1,1), corner = new T.Vector3();

    for (const {p,x,y,z,a} of spots.values()) {
      const kind = shape(p.d), state = status(p.d), tone = colour(tones[state] || '--muted');
      const matrix = new T.Matrix4().compose(new T.Vector3(x,y,z),new T.Quaternion().setFromAxisAngle(new T.Vector3(0,1,0),-a+Math.PI/2),one);
      const edge = edges[kind].attributes.position;
      for (let i=0;i<edge.count;i++) { rims.push(...corner.fromBufferAttribute(edge,i).applyMatrix4(matrix).toArray()); rimTones.push(tone.r,tone.g,tone.b) }
      const box = document.createElement('div');
      // The same button as in the flat diagram, so a click opens the device in the same way.
      box.innerHTML = topoNode(p,{x:0,y:0});
      const button = box.firstElementChild;
      const extra = state==='online' ? '' : `<small>${escapeText(labels3[state] || state)}</small>`;
      button.className = 't3-label '+state;
      button.removeAttribute('style');
      button.removeAttribute('data-node');
      button.innerHTML = `<i class="tdot"></i><b>${escapeText(p.d.name)}</b>${extra}`;
      labels.append(button);
      const node = {id:p.id,button,urgent:state==='error',at:new T.Vector3(x,y+(kind==='host' ? 17 : 12),z)};
      nodes.push(node);
      bodies[kind].push({matrix,node});
    }
    const body = solid({color:colour('--raised'),polygonOffset:true,polygonOffsetFactor:1,polygonOffsetUnits:1});
    for (const [kind,list] of Object.entries(bodies)) many(shapes[kind],list,body,o => ({node:o.node}));
    const rim = own(new T.BufferGeometry());
    rim.setAttribute('position',new T.Float32BufferAttribute(rims,3));
    rim.setAttribute('color',new T.Float32BufferAttribute(rimTones,3));
    world.add(new T.LineSegments(rim,own(new T.LineBasicMaterial({vertexColors:true}))));
    // Access points hang below the device they are cabled to, or below their controller.
    const dot = own(new T.SphereGeometry(2.6,14,10)), wires = [], air = [], points = [];
    for (const g of from.groups.filter(g => g.aps)) {
      const at = spots.get(g.host.id);
      if (!at) continue;
      const rings = Math.ceil(g.aps.length/16);
      g.aps.slice(0,160).forEach(({ap,wired},i) => {
        const ring = Math.floor(i/16), n = Math.min(16,g.aps.length-ring*16), a = at.a+i%16/n*Math.PI*2, r = (n===1 ? 0 : 15)+ring*9;
        const spot = [at.x+Math.cos(a)*r,at.y-25-rings*2,at.z+Math.sin(a)*r];
        points.push({matrix:new T.Matrix4().makeTranslation(...spot),tone:tones[apState(ap)] || '--muted'});
        (wired ? wires : air).push(at.x,at.y-4,at.z,...spot);
      });
    }
    many(dot,points,solid({}));
    for (const [list,opacity] of [[wires,.55],[air,.22]]) if (list.length) {
      const g = own(new T.BufferGeometry());
      g.setAttribute('position',new T.Float32BufferAttribute(list,3));
      world.add(new T.LineSegments(g,own(new T.LineBasicMaterial({color:colour('--muted'),transparent:true,opacity}))));
    }
    // A link is a solid rod as wide as its speed. One that only one end reports is dashed, and so is one that is down, which is named too.
    const rod = own(new T.CylinderGeometry(1,1,1,8,1,true)), up = new T.Vector3(0,1,0), rods = [], faint = [];
    for (const l of from.links) {
      const a = spots.get(l.a.id), b = spots.get(l.b.id);
      if (!a || !b) continue;
      const p = new T.Vector3(a.x,a.y,a.z), q = new T.Vector3(b.x,b.y,b.z), way = q.clone().sub(p), long = way.length(), name = tones[l.state] || '--muted';
      const wide = topoWidth(l)*.22, matrix = new T.Matrix4().compose(p.clone().lerp(q,.5),new T.Quaternion().setFromUnitVectors(up,way.clone().normalize()),new T.Vector3(wide,long,wide));
      (l.state==='down' || !l.confirmed ? faint : rods).push({matrix,tone:name,link:l.key});
      if (l.state==='down' || !l.confirmed) {
        const g = own(new T.BufferGeometry().setFromPoints([p,q])), dash = new T.Line(g,paint(name+' dash',() => new T.LineDashedMaterial({color:colour(name),dashSize:5,gapSize:4})));
        dash.computeLineDistances();
        world.add(dash);
      }
      if (l.state==='down') {
        const tag = document.createElement('span');
        tag.className = 't3-label error'; tag.textContent = 'Link down';
        labels.append(tag);
        nodes.push({button:tag,urgent:true,at:p.clone().lerp(q,.5)});
      }
      const side = new T.Vector3().crossVectors(way,up).normalize().multiplyScalar(topoWidth(l)*.22+.9);
      cables.push({key:l.key,p,q,long,side});
    }
    many(rod,rods,solid({transparent:true,opacity:.5,depthWrite:false}),o => ({link:o.link}));
    many(rod,faint,solid({transparent:true,opacity:.06,depthWrite:false}),o => ({link:o.link}));
    packets = new T.InstancedMesh(own(new T.SphereGeometry(1.15,6,4)),own(new T.MeshBasicMaterial({color:0xffffff})),EASE[0][1]);
    packets.frustumCulled = false;
    packets.count = 0;
    world.add(packets);
    scene.add(world);
    radius = Math.max(70,...[...spots.values()].map(s => Math.hypot(s.x,s.y,s.z)+34));
    // Sizes are read once. Reading them while drawing would make the browser lay out every frame.
    for (const n of nodes) { n.w = n.button.offsetWidth; n.h = n.button.offsetHeight }
  }
  const labels3 = {stale:'No recent report',error:'Poll failed',partial:'Partial',ignored:'Marked offline',pending:'Waiting'};

  // Busier links run faster and denser, by the same scale as the flat diagram.
  function traffic(from) {
    moving = [];
    const MOST = EASE[level][1], calm = colour('--blue'), busy = colour('--yellow'), full = colour('--red');
    const streams = [];
    if (topoView.traffic && !still.matches) for (const l of from.links) {
      const cable = cables.find(c => c.key===l.key);
      for (const way of cable ? ['ab','ba'] : []) {
        const bps = l[way];
        if (!(bps>0)) continue;
        const level = Math.min(1,Math.max(0,(Math.log10(bps)-3)/8)), load = l.capacity ? bps/l.capacity : 0;
        streams.push({cable,bps,level,back:way==='ba',tone:load>=.85 ? full : load>=.6 ? busy : calm,many:Math.max(1,cable.long/(46-level*30))});
      }
    }
    // Every link with traffic keeps at least one point. On a very large site the others get fewer.
    const less = Math.min(1,MOST*.8/streams.reduce((n,s) => n+s.many,0));
    for (const s of streams.sort((a,b) => b.bps-a.bps)) {
      const many = Math.min(MOST-moving.length,Math.max(1,Math.round(s.many*less)));
      for (let i=0;i<many;i++) moving.push({cable:s.cable,back:s.back,shift:i/many,speed:(14+s.level*62)/s.cable.long,tone:s.tone});
    }
    packets.count = moving.length;
    moving.forEach((m,i) => packets.setColorAt(i,m.tone));
    if (packets.instanceColor) packets.instanceColor.needsUpdate = true;
  }

  // ------------------------------------------------------------ drawing
  let spare, matrix;
  function flow(now) {
    moving.forEach((m,i) => {
      const f = (m.shift+now*m.speed)%1, t = m.back ? 1-f : f, k = m.back ? -1 : 1, {p,q,side} = m.cable;
      matrix.makeTranslation(p.x+(q.x-p.x)*t+side.x*k,p.y+(q.y-p.y)*t+side.y*k,p.z+(q.z-p.z)*t+side.z*k);
      packets.setMatrixAt(i,matrix);
    });
    if (moving.length) packets.instanceMatrix.needsUpdate = true;
  }
  const place = n => { n.button.style.transform = `translate3d(${(n.x-n.w/2).toFixed(1)}px,${(n.y-n.h).toFixed(1)}px,0)` };
  function names() {
    const w = gl.domElement.clientWidth3 || 1, h = gl.domElement.clientHeight3 || 1, list = [];
    for (const n of nodes) {
      spare.copy(n.at).project(camera);
      n.x = (spare.x+1)/2*w; n.y = (1-spare.y)/2*h; n.z = spare.z;
      list.push(n);
      if (!n.hit) place(n);
    }
    // Names in front win. A problem is never hidden behind a healthy device.
    if (count%8) return;
    const taken = [], most = EASE[level][2];
    for (const n of list.sort((a,b) => (b.urgent ? 1 : 0)-(a.urgent ? 1 : 0) || a.z-b.z)) {
      const out = n.x<0 || n.x>w || n.y<0 || n.y>h;
      const hit = !n.urgent && (out || taken.length>=most || taken.some(o => Math.abs(o.x-n.x)<(o.w+n.w)/2 && Math.abs(o.y-n.y)<(o.h+n.h)/2));
      if (n.hit!==hit) { n.hit = hit; n.button.classList.toggle('behind',hit); if (!hit) place(n) }
      if (!hit) taken.push(n);
    }
  }
  const alive = () => host && gl && seen && !document.hidden;
  const busy = () => (turn && !still.matches) || moving.length>0;
  function tick(now) {
    frame = 0;
    if (!alive()) return;
    const spent = now-last, dt = Math.min(.05,spent/1000);
    last = now; dirty = false; count++;
    controls.autoRotate = turn && !still.matches;
    controls.update(dt);
    flow(now/1000);
    gl.render(scene,camera);
    names();
    if (busy()) pace(spent);
    if (host && (busy() || dirty)) ask();
  }
  // Looks at the frame rate about every 0.7 seconds. Below 48 frames a second the drawing gets
  // simpler. If the simplest one stays under 30, the flat diagram takes over.
  function pace(spent) {
    if (count<4) { frames = time = 0; return }
    frames++; time += Math.min(spent,200);
    if (time<700) return;
    const each = time/frames;
    frames = time = 0;
    if (each<=21) { late = 0; return }
    if (level<EASE.length-1) {
      level = Math.min(EASE.length-1,level+(each>33 ? 2 : 1));
      count = 0; late = 0;
      traffic(topo); resize();
    } else if (each>33.4 && ++late>4) leave('This computer cannot draw a site of this size smoothly in 3D, so the flat diagram is back.');
  }
  function ask() {
    dirty = true;
    if (!frame && alive()) { if (performance.now()-last>200) last = performance.now()-16; frame = requestAnimationFrame(tick) }
  }
  function resize() {
    const w = host?.clientWidth, h = host?.clientHeight;
    if (!gl || !w || !h) return;
    Object.assign(gl.domElement,{clientWidth3:w,clientHeight3:h});
    gl.setPixelRatio(ratio*EASE[level][0]);
    gl.setSize(w,h,false);
    camera.aspect = w/h;
    camera.updateProjectionMatrix();
    ask();
  }
  function fit() {
    const far = radius/Math.sin(camera.fov*Math.PI/360)/Math.min(1,camera.aspect)*.86;
    controls.target.set(0,-6,0);
    camera.position.set(far*.42,far*.36,far*.83);
    camera.far = far*6; camera.updateProjectionMatrix();
    controls.minDistance = 60; controls.maxDistance = far*3;
    controls.update();
    ask();
  }
  function zoom(factor) {
    camera.position.sub(controls.target).multiplyScalar(1/factor).clampLength(controls.minDistance,controls.maxDistance).add(controls.target);
    ask();
  }

  // ------------------------------------------------------------ on the page
  function button() {
    const b = host.querySelector('[data-turn]');
    b.setAttribute('aria-pressed',String(turn));
    b.innerHTML = icon(turn ? 'pause' : 'play')+(turn ? 'Stop turning' : 'Turn');
    b.hidden = still.matches;
  }
  function start() {
    host = document.createElement('div');
    host.className = 'topo-3d';
    host.innerHTML = `<div class="t3-labels"></div><div class="t3-bar"><span>Drag to turn, scroll to zoom, right-drag to move.</span><button type="button" data-turn></button></div>`;
    const canvas = document.createElement('canvas');
    canvas.tabIndex = 0;
    canvas.setAttribute('role','img');
    canvas.setAttribute('aria-label','The network in three dimensions. Arrow keys turn it, plus and minus zoom. Every device follows as a button.');
    host.prepend(canvas);
    // Without a graphics card the processor draws every point, so there are fewer of them from the start.
    const probe = document.createElement('canvas').getContext('webgl2',{failIfMajorPerformanceCaveat:true});
    const named = probe?.getExtension('WEBGL_debug_renderer_info'), by = probe?.getParameter(named ? named.UNMASKED_RENDERER_WEBGL : probe.RENDERER) || '';
    // Some browsers do not count drawing on the processor as slow, so its name is read as well.
    const card = !!probe && !/swiftshader|llvmpipe|softpipe|basic render|software/i.test(by);
    probe?.getExtension('WEBGL_lose_context')?.loseContext();
    host.card = card;
    gl = new T.WebGLRenderer({canvas,antialias:card,alpha:true,powerPreference:'high-performance'});
    ratio = Math.min(1.5,devicePixelRatio || 1)*(card ? 1 : .8);
    scene = new T.Scene();
    camera = new T.PerspectiveCamera(38,1.6,4,6000);
    scene.add(new T.HemisphereLight(0xffffff,0x8090a8,2.1));
    const sun = new T.DirectionalLight(0xffffff,1.6);
    sun.position.set(120,220,160);
    scene.add(sun);
    spare = new T.Vector3(); matrix = new T.Matrix4(); ray = new T.Raycaster();
    controls = new T.OrbitControls(camera,canvas);
    controls.enableDamping = !still.matches;
    controls.autoRotateSpeed = .9;
    controls.maxPolarAngle = Math.PI*.86;
    controls.addEventListener('change',ask);
    controls.addEventListener('start',() => { if (turn) { turn = false; button() } });
    host.querySelector('[data-turn]').onclick = () => { turn = !turn; button(); ask() };
    canvas.addEventListener('webglcontextlost',e => { e.preventDefault(); leave('The browser stopped the 3D view, so the flat diagram is back.') });
    canvas.addEventListener('keydown',e => {
      const by = {ArrowLeft:[-.12,0],ArrowRight:[.12,0],ArrowUp:[0,-.1],ArrowDown:[0,.1]}[e.key];
      if (e.key==='+' || e.key==='=') zoom(1.2); else if (e.key==='-') zoom(1/1.2); else if (e.key==='0') fit();
      else if (by) {
        turn = false; button();
        const off = camera.position.clone().sub(controls.target), s = {r:off.length(),t:Math.atan2(off.x,off.z)+by[0]};
        s.p = Math.min(controls.maxPolarAngle,Math.max(.1,Math.acos(off.y/s.r)+by[1]));
        camera.position.set(s.r*Math.sin(s.p)*Math.sin(s.t),s.r*Math.cos(s.p),s.r*Math.sin(s.p)*Math.cos(s.t)).add(controls.target);
        ask();
      } else return;
      e.preventDefault();
    });
    let press = null;
    canvas.addEventListener('pointerdown',e => { press = [e.clientX,e.clientY] });
    canvas.addEventListener('click',e => {
      if (!press || Math.hypot(e.clientX-press[0],e.clientY-press[1])>5) return;
      const box = canvas.getBoundingClientRect();
      ray.setFromCamera(new T.Vector2((e.clientX-box.left)/box.width*2-1,1-(e.clientY-box.top)/box.height*2),camera);
      const first = ray.intersectObjects(world.children.filter(o => o.userData.pick),false)[0], hit = first?.object.userData.pick[first.instanceId];
      if (hit?.node) hit.node.button.click();
      else if (hit?.link) { topoView.card = {link:hit.link}; diagramPage() }
    });
    new IntersectionObserver(found => { seen = found.at(-1).isIntersecting; if (seen) ask() }).observe(host);
    new ResizeObserver(resize).observe(host);
  }
  function stop() {
    if (!host) return;
    cancelAnimationFrame(frame);
    clear();
    controls.dispose(); gl.dispose();
    host.remove();
    host = gl = world = null; frame = 0; signature = ''; seen = false;
  }
  function leave(why) {
    topoView.three = false;
    stop();
    if (why) message('warning',why);
    if (page==='diagram') diagramPage();
  }

  // diagram.js calls this after each redraw of its page.
  function sync() {
    const wrap = $('diagram-view').querySelector('.topo-wrap');
    if (!topoView.three || topoEdit || !topo || !wrap) { if (host) stop(); return }
    if (!T) { load().then(sync,e => leave(e.message)); return }
    try {
      if (!host) start();
    } catch {
      host = gl = null;
      return leave('This browser cannot draw in 3D. Turn on hardware acceleration, or use the flat diagram.');
    }
    if (host.parentElement!==wrap) wrap.append(host);
    const key = JSON.stringify([tenant,topoView.site,document.documentElement.dataset.theme,topoView.aps,[...topo.place.values()].filter(p => p.d).map(p => [p.id,Math.round(p.x),Math.round(p.y),p.d.name,status(p.d)]),
      topo.links.map(l => [l.key,l.state,l.capacity]),topo.groups.filter(g => g.aps).map(g => [g.id,g.aps.map(a => [apState(a.ap),a.wired])])]);
    if (key!==signature) {
      const [site] = host.shown || [], other = site!==topoView.site;
      signature = key;
      // Without a graphics card a large site starts simple, instead of stuttering first.
      if (other) { late = 0; level = host.card ? 0 : Math.min(3,Math.floor([...topo.place.values()].filter(p => p.d).length/40)) }
      build(topo);
      resize();
      if (other) fit();
      host.shown = [topoView.site];
      count = 0;
    }
    traffic(topo);
    button();
    ask();
  }
  new MutationObserver(() => { if (host && page==='diagram') sync() }).observe(document.documentElement,{attributes:true,attributeFilter:['data-theme']});
  still.addEventListener('change',() => { if (host) { controls.enableDamping = !still.matches; sync() } });
  return {sync,zoom,fit,get on() { return !!host }};
})();
