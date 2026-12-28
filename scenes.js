'use strict';

// Moving scenes for the artwork side of the sign-in page, chosen under Appearance.
// Every scene is drawn on one canvas without a library: step(dt) moves it, draw(ctx)
// paints it from nothing. One still frame is shown instead when the browser asks for
// reduced motion or the reader pauses it, and nothing runs while the page is hidden.
const scenes = (() => {
  const TAU = Math.PI*2, rnd = (a,b) => a+Math.random()*(b-a);
  const ORANGE = '255,122,26', BLUE = '120,170,255';
  const near = (a,b) => Math.hypot(a.x-b.x,a.y-b.y);

  // The first choice: calm layers of thin lines, with a few points of traffic on them.
  function layers(w,h) {
    const rows = 24, top = h*.24, step = h*.5/rows, main = 9;
    const lights = Array.from({length:5},(_,i) => ({row:[main,3,14,19,main][i],at:i*.21,speed:[.034,.022,.027,.019,.034][i]}));
    let t = 0;
    const y = (row,x) => {
      const u = x/w, d = row/rows;
      return top+row*step+Math.sin(u*4.2+t*.16+d*2.3)*h*.05*(.5+d)+Math.sin(u*8.6-t*.11+d*4.1)*h*.018;
    };
    return {
      step(dt) { t += dt; for (const l of lights) l.at = (l.at+l.speed*dt)%1 },
      draw(c) {
        for (let row=0;row<rows;row++) {
          const g = c.createLinearGradient(0,0,w,0), tone = row===main ? ORANGE : '150,170,200', most = row===main ? .75 : .1+.16*Math.sin(row/rows*Math.PI);
          g.addColorStop(0,`rgba(${tone},0)`); g.addColorStop(.3,`rgba(${tone},${(most*.6).toFixed(3)})`); g.addColorStop(.7,`rgba(${tone},${most.toFixed(3)})`); g.addColorStop(1,`rgba(${tone},0)`);
          c.strokeStyle = g; c.lineWidth = row===main ? 1.5 : 1;
          c.beginPath();
          for (let x=0;x<=w+12;x+=12) c.lineTo(x,y(row,x));
          c.stroke();
        }
        for (const l of lights) {
          const x = l.at*w, shown = Math.sin(l.at*Math.PI), tone = l.row===main ? ORANGE : '190,206,230';
          disc(c,x,y(l.row,x),6,`rgba(${tone},${(.14*shown).toFixed(3)})`);
          disc(c,x,y(l.row,x),2,`rgba(${tone},${(.95*shown).toFixed(3)})`);
        }
      }
    };
  }
  // Points that drift and join when they are close. The pointer joins too, and a click sends a ripple.
  function network(w,h) {
    const dots = Array.from({length:Math.min(130,Math.round(w*h/6200))},() => ({x:rnd(0,w),y:rnd(0,h),vx:rnd(-14,14),vy:rnd(-14,14),r:rnd(1.2,2.4),hot:Math.random()<.22}));
    const rings = [], REACH = 118;
    let at = null;
    return {
      point:p => { at = p }, press:p => { rings.push({...p,r:0}); if (rings.length>6) rings.shift() },
      step(dt) {
        for (const d of dots) {
          if (at) { const far = near(d,at); if (far<190 && far>60) { d.vx += (at.x-d.x)/far*26*dt; d.vy += (at.y-d.y)/far*26*dt } }
          for (const r of rings) { const far = near(d,r); if (Math.abs(far-r.r)<22 && far>1) { d.vx += (d.x-r.x)/far*170*dt; d.vy += (d.y-r.y)/far*170*dt } }
          const speed = Math.hypot(d.vx,d.vy);
          if (speed>22) { d.vx *= 1-1.6*dt; d.vy *= 1-1.6*dt }
          d.x = (d.x+d.vx*dt+w)%w; d.y = (d.y+d.vy*dt+h)%h;
        }
        for (const r of rings) r.r += 260*dt;
        while (rings[0]?.r>Math.max(w,h)) rings.shift();
      },
      draw(c) {
        // Lines of about the same strength share one stroke, which is much faster than one each.
        const bands = Array.from({length:12},() => new Path2D()), put = (a,b,hot,f) => {
          const band = bands[(hot ? 6 : 0)+Math.min(5,Math.floor(f*6))];
          band.moveTo(a.x,a.y); band.lineTo(b.x,b.y);
        };
        for (let i=0;i<dots.length;i++) {
          const a = dots[i];
          for (let j=i+1;j<dots.length;j++) {
            const b = dots[j], dx = a.x-b.x, dy = a.y-b.y, d2 = dx*dx+dy*dy;
            if (d2<REACH*REACH) put(a,b,a.hot || b.hot,1-Math.sqrt(d2)/REACH);
          }
          if (at) { const far = near(a,at); if (far<190) put(a,at,true,1-far/190) }
        }
        c.lineWidth = 1;
        bands.forEach((band,i) => { c.strokeStyle = `rgba(${i>5 ? ORANGE : BLUE},${(.05+(i%6)*.12).toFixed(2)})`; c.stroke(band) });
        for (const d of dots) disc(c,d.x,d.y,d.r,`rgba(${d.hot ? ORANGE : '196,214,245'},.9)`);
        for (const r of rings) { c.strokeStyle = `rgba(${ORANGE},${Math.max(0,.5-r.r/900).toFixed(3)})`; c.beginPath(); c.arc(r.x,r.y,r.r,0,TAU); c.stroke() }
      }
    };
  }
  function line(c,a,b,colour) { c.strokeStyle = colour; c.beginPath(); c.moveTo(a.x,a.y); c.lineTo(b.x,b.y); c.stroke() }
  function disc(c,x,y,r,colour) { c.fillStyle = colour; c.beginPath(); c.arc(x,y,r,0,TAU); c.fill() }

  // A night sky. Stars near the pointer join into a constellation.
  function stars(w,h) {
    const sky = Array.from({length:Math.min(420,Math.round(w*h/2300))},() => ({x:rnd(0,w),y:rnd(0,h),r:rnd(.4,1.7),p:rnd(0,TAU),s:rnd(.6,2.2)}));
    let at = {x:w*.62,y:h*.45}, t = 0, fall = null;
    return {
      point:p => { at = p || at }, press:p => { fall = {...p,life:1} },
      step(dt) {
        t += dt;
        for (const s of sky) s.x = (s.x+dt*1.6*s.r)%w;
        if (!fall && Math.random()<dt*.12) fall = {x:rnd(0,w*.7),y:rnd(0,h*.4),life:1};
        if (fall) { fall.x += 520*dt; fall.y += 230*dt; fall.life -= dt*1.3; if (fall.life<=0) fall = null }
      },
      draw(c) {
        for (const s of sky) disc(c,s.x,s.y,s.r,`rgba(226,234,255,${(.55+.4*Math.sin(t*s.s+s.p)).toFixed(2)})`);
        const close = sky.filter(s => s.r>.7 && near(s,at)<150);
        c.lineWidth = .8;
        close.forEach((a,i) => {
          line(c,a,at,`rgba(${BLUE},${(.35*(1-near(a,at)/150)).toFixed(3)})`);
          for (const b of close.slice(i+1)) { const far = near(a,b); if (far<78) line(c,a,b,`rgba(200,220,255,${(.7*(1-far/78)).toFixed(3)})`) }
        });
        if (fall) {
          const g = c.createLinearGradient(fall.x,fall.y,fall.x-90,fall.y-40);
          g.addColorStop(0,`rgba(255,255,255,${fall.life.toFixed(2)})`); g.addColorStop(1,'rgba(255,255,255,0)');
          c.lineWidth = 1.6; line(c,fall,{x:fall.x-90,y:fall.y-40},g);
        }
      }
    };
  }

  // Newton's gravity between every pair of bodies, in small leapfrog steps so that orbits stay closed.
  function orbits(w,h) {
    const sun = {x:w/2,y:h/2,m:1}, GM = 2.4e6*(Math.min(w,h)/700)**3, unit = Math.min(w,h)/700;
    const tones = ['#ff9a4d','#7fb2ff','#67d6a3','#f2d06b','#d99bff','#ff8a8a'];
    let bodies = [], next = 0;
    // The speed of a round orbit at this distance.
    const add = (x,y,m) => {
      const dx = x-sun.x, dy = y-sun.y, r = Math.max(34*unit,Math.hypot(dx,dy)), v = Math.sqrt(GM/r), a = Math.atan2(dy,dx);
      bodies.push({x:sun.x+Math.cos(a)*r,y:sun.y+Math.sin(a)*r,vx:-Math.sin(a)*v,vy:Math.cos(a)*v,m,r:unit*(2.5+Math.cbrt(m)*42),tone:tones[next++%tones.length],trail:[]});
      if (bodies.length>18) bodies.shift();
    };
    [70,115,170,235,310].forEach((r,i) => add(sun.x+Math.cos(i*2.1)*r*unit,sun.y+Math.sin(i*2.1)*r*unit,[1e-5,4e-5,6e-5,8e-4,3e-4][i]));
    const pull = () => {
      for (const b of bodies) {
        b.ax = b.ay = 0;
        for (const o of [sun,...bodies]) {
          if (o===b) continue;
          const dx = o.x-b.x, dy = o.y-b.y, d2 = dx*dx+dy*dy+20*unit*unit, k = GM*o.m/(d2*Math.sqrt(d2));
          b.ax += dx*k; b.ay += dy*k;
        }
      }
    };
    pull();
    let tick = 0;
    return {
      press:p => { add(p.x,p.y,rnd(1e-5,6e-4)); pull() },
      step(dt) {
        for (let n=0,s=dt/6;n<6;n++) {
          for (const b of bodies) { b.vx += b.ax*s/2; b.vy += b.ay*s/2; b.x += b.vx*s; b.y += b.vy*s }
          pull();
          for (const b of bodies) { b.vx += b.ax*s/2; b.vy += b.ay*s/2 }
        }
        if (++tick%2===0) for (const b of bodies) { b.trail.push({x:b.x,y:b.y}); if (b.trail.length>70) b.trail.shift() }
        bodies = bodies.filter(b => near(b,sun)<Math.max(w,h)*1.6 && near(b,sun)>10*unit);
      },
      draw(c) {
        const g = c.createRadialGradient(sun.x,sun.y,0,sun.x,sun.y,90*unit);
        g.addColorStop(0,'rgba(255,214,140,1)'); g.addColorStop(.17,'rgba(255,150,50,.95)'); g.addColorStop(.24,'rgba(255,122,26,.3)'); g.addColorStop(1,'rgba(255,122,26,0)');
        disc(c,sun.x,sun.y,90*unit,g);
        for (const b of bodies) {
          c.lineWidth = 1.3*unit+.3;
          b.trail.forEach((p,i) => { if (i) { c.globalAlpha = i/b.trail.length*.55; line(c,b.trail[i-1],p,b.tone) } });
          c.globalAlpha = 1;
          disc(c,b.x,b.y,b.r,b.tone);
        }
      }
    };
  }

  // Points joined by threads. Pulling drags the cloth, and a thread stretched too far tears.
  function cloth(w,h) {
    const cols = 30, rows = 20, gap = Math.min(w*.74/cols,h*.6/rows), x0 = (w-gap*(cols-1))/2, y0 = h*.16;
    let dots, threads, t = 0, held = null;
    const hang = () => {
      dots = []; threads = [];
      for (let r=0;r<rows;r++) for (let k=0;k<cols;k++) {
        const x = x0+k*gap, y = y0+r*gap, i = dots.length;
        dots.push({x,y,px:x,py:y,pin:r===0 && (k%4===0 || k===cols-1),k,r});
        if (k) threads.push([i-1,i]);
        if (r) threads.push([i-cols,i]);
      }
    };
    hang();
    return {
      point(p,down) {
        if (!down || !p) { held = null; return }
        held ||= {list:dots.filter(d => !d.pin && near(d,p)<gap*1.7)};
        if (held.at) for (const d of held.list) { d.x += p.x-held.at.x; d.y += p.y-held.at.y; d.px = d.x; d.py = d.y }
        held.at = p;
      },
      again:hang,
      step(dt) {
        t += dt;
        const wind = Math.sin(t*.9)*26+Math.sin(t*2.3)*12, s = Math.min(dt,1/50), taken = new Set(held?.list);
        for (const d of dots) {
          if (d.pin || taken.has(d)) continue;
          const vx = (d.x-d.px)*.985, vy = (d.y-d.py)*.985;
          d.px = d.x; d.py = d.y;
          d.x += vx+wind*(1+Math.sin(d.k*.5+t*2)*.6)*s*s*4; d.y += vy+520*s*s;
        }
        for (let n=0;n<4;n++) threads = threads.filter(([i,j]) => {
          const a = dots[i], b = dots[j], dx = b.x-a.x, dy = b.y-a.y, d = Math.hypot(dx,dy) || 1;
          if (d>gap*4.2) return false;
          const k = (d-gap)/d/2, fa = a.pin || taken.has(a), fb = b.pin || taken.has(b);
          if (!fa) { a.x += dx*k*(fb ? 2 : 1); a.y += dy*k*(fb ? 2 : 1) }
          if (!fb) { b.x -= dx*k*(fa ? 2 : 1); b.y -= dy*k*(fa ? 2 : 1) }
          return true;
        });
      },
      draw(c) {
        c.lineWidth = 1;
        for (let tone=0;tone<4;tone++) {
          c.strokeStyle = `rgba(${[BLUE,'170,190,240','235,170,120',ORANGE][tone]},.72)`;
          c.beginPath();
          for (const [i,j] of threads) {
            const a = dots[i], b = dots[j];
            if (Math.min(3,Math.max(0,Math.floor((near(a,b)/gap-1)*6+a.r/rows*2)))!==tone) continue;
            c.moveTo(a.x,a.y); c.lineTo(b.x,b.y);
          }
          c.stroke();
        }
        for (const d of dots) if (d.pin) disc(c,d.x,d.y,2.6,'#dfe7f5');
      }
    };
  }

  // Falling green characters: the digits of addresses.
  function rain(w,h) {
    const size = 16, signs = '0123456789ABCDEF:./', sign = () => signs[Math.floor(Math.random()*signs.length)];
    const drops = Array.from({length:Math.ceil(w/size*1.7)},(_,i) => ({x:i%Math.ceil(w/size)*size,y:rnd(-h,h),v:rnd(70,230),n:Math.round(rnd(8,24)),text:Array.from({length:24},sign)}));
    return {
      press:p => { for (const d of drops) if (Math.abs(d.x-p.x)<70) { d.y = p.y; d.v = rnd(200,340) } },
      step(dt) {
        for (const d of drops) {
          const before = Math.floor(d.y/size);
          d.y += d.v*dt;
          if (Math.floor(d.y/size)!==before) { d.text.unshift(sign()); d.text.pop() }
          if (Math.random()<dt*2) d.text[Math.floor(Math.random()*d.n)] = sign();
          if (d.y-d.n*size>h) { d.y = rnd(-h*.4,0); d.v = rnd(70,230) }
        }
      },
      draw(c) {
        c.font = '600 14px ui-monospace,Consolas,monospace';
        for (const d of drops) for (let i=0;i<d.n;i++) {
          const y = (Math.floor(d.y/size)-i)*size;
          if (y<0 || y>h+size) continue;
          c.fillStyle = i ? `rgba(56,217,112,${((1-i/d.n)*.75).toFixed(2)})` : '#d9ffe6';
          c.fillText(d.text[i],d.x,y);
        }
      }
    };
  }

  // Sunflower order: each seed turns by the golden angle, the colours travel outward.
  function spiral(w,h) {
    const GOLD = Math.PI*(3-Math.sqrt(5)), count = 620, scale = Math.min(w,h)*.47/Math.sqrt(count);
    let t = 0, lean = {x:0,y:0}, at = null;
    return {
      point:p => { at = p },
      step(dt) {
        t += dt;
        lean.x += ((at ? (at.x-w/2)*.12 : 0)-lean.x)*Math.min(1,dt*3); lean.y += ((at ? (at.y-h/2)*.12 : 0)-lean.y)*Math.min(1,dt*3);
      },
      draw(c) {
        for (let i=1;i<count;i++) {
          const f = i/count, r = scale*Math.sqrt(i), a = i*(GOLD+Math.sin(t*.09)*.0016)+t*.12, wave = .5+.5*Math.sin(t*1.4-f*9);
          disc(c,w/2+Math.cos(a)*r+lean.x*f,h/2+Math.sin(a)*r+lean.y*f,1+f*3.1+wave*1.5,`hsl(${((18+f*210+t*14)%360).toFixed(0)} 88% ${(46+wave*20).toFixed(0)}%)`);
        }
      }
    };
  }

  // Heat rises cell by cell, cools at random and is painted with a short palette.
  function campfire(w,h) {
    const px = Math.max(4,Math.round(Math.min(w,h)/110)), cols = 52, rows = 58, heat = new Float32Array(cols*rows);
    const left = Math.round(w/2/px-cols/2), ground = Math.round(h*.8/px), sparks = [], tones = ['#5a1408','#9c2a08','#d94b00','#ff7a1a','#ffa53b','#ffd06b','#fff2c4'];
    const night = Array.from({length:46},() => [rnd(0,w),rnd(0,h*.5),rnd(.2,.7)]);
    let clock = 0, gust = 0, t = 0;
    // The flames are one small picture, enlarged without smoothing.
    const flames = document.createElement('canvas'), ink = flames.getContext('2d'), cells = new ImageData(cols,rows), palette = tones.map(v => [1,3,5].map(i => parseInt(v.slice(i,i+2),16)));
    flames.width = cols; flames.height = rows;
    const box = (c,x,y,wide,high,tone) => { c.fillStyle = tone; c.fillRect(x*px,y*px,wide*px,high*px) };
    const spark = n => { while (n-->0 && sparks.length<70) sparks.push({x:left+cols/2+rnd(-9,9),y:ground-rnd(6,24),vx:rnd(-4,4),vy:rnd(-26,-12),life:rnd(.8,2.2)}) };
    return {
      point:p => { gust = p ? (p.x/w-.5)*1.6 : 0 }, press:() => spark(26),
      step(dt) {
        t += dt; clock += dt;
        while (clock>1/24) {
          clock -= 1/24;
          for (let x=0;x<cols;x++) { const mid = 1-Math.abs(x-cols/2)/(cols*.36); heat[(rows-1)*cols+x] = mid>0 ? Math.min(1,.62+mid*.6)*rnd(.72,1) : 0 }
          for (let y=0;y<rows-1;y++) for (let x=0;x<cols;x++) {
            const from = Math.min(cols-1,Math.max(0,Math.round(x+(x-cols/2)*.035+rnd(-1.1,1.1)-gust*Math.random())));
            heat[y*cols+x] = Math.max(0,heat[(y+1)*cols+from]-rnd(0,.038));
          }
          if (Math.random()<.3) spark(1);
        }
        for (const s of sparks) { s.x += (s.vx+Math.sin(t*5+s.y)*3+gust*14)*dt; s.y += s.vy*dt; s.life -= dt }
        for (let i=sparks.length;i--;) if (sparks[i].life<=0) sparks.splice(i,1);
      },
      draw(c) {
        for (const [x,y,a] of night) { c.fillStyle = `rgba(214,226,255,${a.toFixed(2)})`; c.fillRect(Math.round(x/px)*px,Math.round(y/px)*px,px/2,px/2) }
        const glow = c.createRadialGradient(w/2,ground*px,0,w/2,ground*px,Math.min(w,h)*.55), flick = .26+.04*Math.sin(t*9)+.03*Math.sin(t*23);
        glow.addColorStop(0,`rgba(255,122,26,${flick.toFixed(3)})`); glow.addColorStop(1,'rgba(255,122,26,0)');
        c.fillStyle = glow; c.fillRect(0,0,w,h);
        box(c,left-10,ground+3,cols+20,1,'#1d2a20'); box(c,left-4,ground+4,cols+8,1,'#16201a');
        heat.forEach((v,i) => {
          const lit = v>.14, [r,g,b] = palette[lit ? Math.min(6,Math.floor((v-.14)/.86*7)) : 0];
          cells.data[i*4] = r; cells.data[i*4+1] = g; cells.data[i*4+2] = b; cells.data[i*4+3] = lit ? 255 : 0;
        });
        ink.putImageData(cells,0,0);
        c.imageSmoothingEnabled = false;
        c.drawImage(flames,left*px,(ground-rows)*px,cols*px,rows*px);
        // The logs lie in front of the lowest flames.
        box(c,left+8,ground-1,36,3,'#5b3520'); box(c,left+8,ground-1,36,1,'#7a4a2b'); box(c,left+13,ground-4,26,3,'#4a2a19'); box(c,left+13,ground-4,26,1,'#6b4026');
        for (const s of sparks) box(c,Math.round(s.x),Math.round(s.y),1,1,s.life>.7 ? '#ffd06b' : '#d94b00');
      }
    };
  }

  // A wire torus knot. Drag to spin it.
  function knot(w,h) {
    const U = 120, V = 7, size = Math.min(w,h)*.145, dots = [], at = a => {
      const r = 2+Math.cos(1.5*a);
      return [r*Math.cos(a),r*Math.sin(a),Math.sin(1.5*a)*1.1];
    };
    for (let i=0;i<U;i++) {
      const a = i/U*TAU*2, p = at(a), q = at(a+.01), d = q.map((n,k) => n-p[k]), l = Math.hypot(...d), tx = d.map(n => n/l);
      let n = [-p[0],-p[1],0]; const dot = n[0]*tx[0]+n[1]*tx[1];
      n = n.map((v,k) => v-dot*tx[k]); const nl = Math.hypot(...n) || 1; n = n.map(v => v/nl);
      const b = [tx[1]*n[2]-tx[2]*n[1],tx[2]*n[0]-tx[0]*n[2],tx[0]*n[1]-tx[1]*n[0]];
      for (let j=0;j<V;j++) { const f = j/V*TAU, c = Math.cos(f)*.36, s = Math.sin(f)*.36; dots.push(p.map((v,k) => v+n[k]*c+b[k]*s)) }
    }
    let rx = .5, ry = 0, vx = .12, vy = .42, last = null, t = 0;
    return {
      point(p,down) {
        if (!down || !p) { last = null; return }
        if (last) { vy = (p.x-last.x)*.35; vx = (p.y-last.y)*.35; ry += (p.x-last.x)*.008; rx += (p.y-last.y)*.008 }
        last = p;
      },
      step(dt) {
        t += dt;
        if (last) return;
        rx += vx*dt; ry += vy*dt;
        vx += (.12-vx)*Math.min(1,dt); vy += (.42-vy)*Math.min(1,dt);
      },
      draw(c) {
        const [sx,cx,sy,cy] = [Math.sin(rx),Math.cos(rx),Math.sin(ry),Math.cos(ry)];
        const flat = dots.map(([x,y,z]) => {
          const X = x*cy+z*sy, Z = z*cy-x*sy, Y = y*cx-Z*sx, D = Z*cx+y*sx, k = 7/(7-D);
          return [w/2+X*size*k,h/2+Y*size*k,D];
        });
        const bands = Array.from({length:10},() => []), put = (a,b,f) => bands[Math.min(9,Math.max(0,Math.floor((flat[a][2]+flat[b][2]+7)/14*10)))].push([a,b,f]);
        for (let i=0;i<U;i++) for (let j=0;j<V;j++) { const o = i*V+j; put(o,i*V+(j+1)%V); put(o,((i+1)%U)*V+j) }
        c.lineWidth = 1;
        bands.forEach((list,n) => {
          c.strokeStyle = `hsl(${(196+n*13+Math.sin(t*.5)*22).toFixed(0)} 100% ${44+n*2}%)`;
          c.globalAlpha = .16+n*.075;
          // Short paths: one long path that crosses itself hundreds of times is slow to paint.
          for (let i=0;i<list.length;i+=24) {
            c.beginPath();
            for (const [a,b] of list.slice(i,i+24)) { c.moveTo(flat[a][0],flat[a][1]); c.lineTo(flat[b][0],flat[b][1]) }
            c.stroke();
          }
        });
        c.globalAlpha = 1;
      }
    };
  }

  // A low-poly valley that keeps coming, under a striped sun. The pointer steers.
  function drive(w,h) {
    const cols = 24, rows = 20, sky = h*.5, hash = (x,z) => { const s = Math.sin(x*127.1+z*311.7)*43758.5453; return s-Math.floor(s) };
    let run = 0, steer = 0, to = 0;
    const high = (x,z) => { const road = Math.max(0,Math.abs(x)-2.2); return Math.min(1,road/5)*(.5+hash(x,z)*2.5) };
    return {
      point:p => { to = p ? (p.x/w-.5)*2.4 : 0 },
      step(dt) { run += dt*3.4; steer += (to-steer)*Math.min(1,dt*2) },
      draw(c) {
        const r = Math.min(w,h)*.21, cy = sky-r*.42, g = c.createLinearGradient(0,cy-r,0,cy+r);
        g.addColorStop(0,'#ffd36b'); g.addColorStop(.5,'#ff7a1a'); g.addColorStop(1,'#e0218a');
        c.save(); c.beginPath(); c.rect(0,0,w,sky);
        c.clip(); c.beginPath(); c.arc(w/2-steer*18,cy,r,0,TAU); c.clip();
        c.fillStyle = g; c.fillRect(0,0,w,sky);
        c.fillStyle = '#0d0f17';
        for (let i=0;i<7;i++) c.fillRect(w/2-r-60,cy-r*.05+i*r*.2,r*2+120,1.5+i*1.5);
        c.restore();
        const base = Math.floor(run), part = run-base, f = h*.62;
        const spot = (x,z) => { const d = z-part+.55; return [w/2+(x-steer*(1+z*.05))*f/d*.34,sky+(1.5-high(x,z+base)*.62)*f/d*.42] };
        for (let z=rows;z>=1;z--) {
          const haze = 1-z/rows;
          c.lineWidth = 1;
          c.strokeStyle = `hsla(${(318-haze*28).toFixed(0)},95%,62%,${(.1+haze*.85).toFixed(2)})`;
          if (z-1-part+.55<=.05) continue;
          // One strip and one stroke for each row. The strip hides the hills behind it.
          const back = [], front = [];
          for (let x=-cols/2;x<=cols/2;x++) { const p = spot(x,z); if (p[0]>-w && p[0]<2*w) { back.push(p); front.push(spot(x,z-1)) } }
          const trace = list => list.forEach(p => c.lineTo(p[0],p[1]));
          c.fillStyle = `hsl(258 ${(38*haze).toFixed(0)}% ${(6+4*haze).toFixed(1)}%)`;
          c.beginPath(); trace(back); trace([...front].reverse()); c.closePath(); c.fill();
          c.beginPath(); c.moveTo(...back[0]); trace(back);
          back.forEach((p,i) => { c.moveTo(p[0],p[1]); c.lineTo(front[i][0],front[i][1]) });
          c.stroke();
        }
      }
    };
  }

  const list = {
    layers:{name:'Layers',make:layers},
    network:{name:'Network',make:network,art:true,hint:'Move the mouse to join the network. Click to send a ripple.'},
    stars:{name:'Night sky',make:stars,hint:'Move the mouse to draw constellations.'},
    orbits:{name:'Solar system',make:orbits,hint:'Click to add a planet. Gravity does the rest.'},
    cloth:{name:'Cloth',make:cloth,hint:'Drag the cloth. Pull hard to tear it. Double-click to hang a new one.'},
    rain:{name:'Digital rain',make:rain,hint:'Click to pull the rain down.'},
    spiral:{name:'Golden spiral',make:spiral,hint:'Move the mouse to lean the spiral.'},
    campfire:{name:'Campfire',make:campfire,hint:'Move the mouse for wind. Click for sparks.'},
    knot:{name:'Neon knot',make:knot,hint:'Drag to spin the knot.'},
    drive:{name:'Night drive',make:drive,hint:'Move the mouse to steer.'},
    off:{name:'Artwork only',art:true}
  };

  // ------------------------------------------------------------ the sign-in page
  const still = matchMedia('(prefers-reduced-motion:reduce)'), small = matchMedia('(max-width:740px)');
  const art = document.querySelector('#access .art'), canvas = document.createElement('canvas'), bar = document.createElement('div');
  const read = key => { try { return localStorage.getItem(key) } catch { return null } };
  const write = (key,value) => { try { localStorage.setItem(key,value) } catch { /* Private browsing. */ } };
  let choice = 'layers', scene = null, size = [0,0], frame = 0, last = 0, paused = read('stratum.scene.paused')==='1', seen = false, down = false;

  // More than 1.5 points per pixel is not visible in motion. A slow computer draws fewer
  // points instead of fewer frames: tick() lowers ease until the motion is smooth.
  let ease = 1, slow = 16, frames = 0;
  const sharp = () => Math.min(1.5,devicePixelRatio || 1)*ease;
  function paint() {
    const c = canvas.getContext('2d');
    c.setTransform(1,0,0,1,0,0);
    c.clearRect(0,0,canvas.width,canvas.height);
    c.setTransform(sharp(),0,0,sharp(),0,0);
    scene.draw(c);
  }
  function settle(made) { for (let i=0;i<110;i++) made.step(1/30); return made }
  const moving = () => scene && seen && !paused && !still.matches && !document.hidden;
  function tick(now) {
    frame = 0;
    if (!moving()) return;
    const spent = now-last;
    scene.step(Math.min(.05,spent/1000 || .016));
    last = now;
    if (spent<250) slow = slow*.93+spent*.07;
    if (++frames>24 && slow>20 && ease>.45) { ease *= .75; frames = 0; slow = 16; canvas.width = Math.round(size[0]*sharp()); canvas.height = Math.round(size[1]*sharp()) }
    paint();
    frame = requestAnimationFrame(tick);
  }
  function run() {
    draw();
    if (moving() && !frame) { last = performance.now(); frame = requestAnimationFrame(tick) }
  }
  function draw() {
    const on = !!scene;
    canvas.hidden = !on;
    art.classList.toggle('plain',on && !list[choice].art);
    bar.hidden = !on || still.matches;
    bar.querySelector('button').innerHTML = icon(paused ? 'play' : 'pause');
    bar.querySelector('button').setAttribute('aria-label',paused ? 'Play the animation' : 'Pause the animation');
    bar.querySelector('span').textContent = paused ? '' : list[choice].hint || '';
  }
  function build() {
    const w = art.clientWidth, h = art.clientHeight, make = list[choice].make;
    scene = null; size = [w,h];
    if (make && w && h && !small.matches) {
      canvas.width = Math.round(w*sharp()); canvas.height = Math.round(h*sharp());
      scene = make(w,h);
      if (still.matches || paused) settle(scene);
      paint();
    }
    run();
  }
  function choose(id) {
    choice = Object.hasOwn(list,id) ? id : 'layers';
    for (const b of document.querySelectorAll('[data-scene]')) b.setAttribute('aria-pressed',String(b.dataset.scene===choice));
    build();
  }

  canvas.className = 'art-scene';
  canvas.setAttribute('aria-hidden','true');
  bar.className = 'art-bar';
  bar.innerHTML = '<span aria-hidden="true"></span><button type="button" class="icon"></button>';
  art.prepend(canvas);
  art.append(bar);
  bar.querySelector('button').onclick = () => { paused = !paused; write('stratum.scene.paused',paused ? '1' : '0'); run() };
  const spot = e => { const b = canvas.getBoundingClientRect(); return {x:e.clientX-b.left,y:e.clientY-b.top} };
  art.addEventListener('pointermove',e => { if (moving()) scene.point?.(spot(e),down) });
  art.addEventListener('pointerleave',() => { if (!down) scene?.point?.(null,false) });
  canvas.addEventListener('pointerdown',e => {
    if (e.button || !moving()) return;
    down = true;
    canvas.setPointerCapture(e.pointerId);
    scene.point?.(spot(e),true); scene.press?.(spot(e));
  });
  for (const end of ['pointerup','pointercancel']) canvas.addEventListener(end,e => { down = false; scene?.point?.(e.pointerType==='mouse' ? spot(e) : null,false) });
  canvas.addEventListener('dblclick',() => { if (moving()) scene.again?.() });
  document.addEventListener('visibilitychange',run);
  new IntersectionObserver(found => { seen = found.at(-1).isIntersecting; run() }).observe(art);
  new ResizeObserver(() => { if (art.clientWidth && (art.clientWidth!==size[0] || art.clientHeight!==size[1])) build() }).observe(art);
  for (const m of [still,small]) m.addEventListener('change',build);
  addEventListener('storage',e => { if (e.key==='stratum.scene') choose(e.newValue) });

  // ------------------------------------------------------------ the picker, below the themes
  const dialog = $('appearance'), box = $('scene-list');
  box.innerHTML = Object.entries(list).map(([id,s]) => `<button type="button" data-scene="${id}" aria-pressed="false">
    <canvas width="288" height="150" aria-hidden="true"></canvas><span>${s.name}</span>${icon('check')}</button>`).join('');
  box.addEventListener('click',e => {
    const b = e.target.closest('[data-scene]');
    if (b) { choose(b.dataset.scene); write('stratum.scene',choice) }
  });
  // The pictures are the scenes themselves, drawn once when the picker first opens.
  let drawn = false;
  new MutationObserver(() => {
    if (!dialog.open || drawn) return;
    drawn = true;
    const queue = [...box.querySelectorAll('canvas')];
    const one = () => {
      const c = queue.shift();
      if (!c) return;
      const make = list[c.parentElement.dataset.scene].make, k = c.getContext('2d');
      if (make) { k.scale(.5,.5); settle(make(576,300)).draw(k) }
      setTimeout(one);
    };
    one();
  }).observe(dialog,{attributes:true,attributeFilter:['open']});
  choose(read('stratum.scene'));
  return {list};
})();
