// Sign-in scenes, the menu icon and the 3D diagram, in the offline demo. Needs Playwright
// and Chromium (TEST_BROWSER picks an installed one, TEST_BROWSER_PATH names a program).
const {chromium} = require('playwright');
const {pathToFileURL} = require('node:url');
const path = require('node:path');
const assert = require('node:assert/strict');

// A picture of the canvas now and a moment later: does it move?
const moves = (page,selector) => page.evaluate(async s => {
  const shot = () => document.querySelector(s).toDataURL(), one = shot();
  await new Promise(done => setTimeout(done,350));
  return shot()!==one;
},selector);
(async () => {
  const browser = await chromium.launch({channel:process.env.TEST_BROWSER,executablePath:process.env.TEST_BROWSER_PATH});
  const start = pathToFileURL(path.join(__dirname,'..','index.html')).href, errors = [];
  const open = async options => {
    const page = await browser.newPage({viewport:{width:1376,height:816},...options});
    page.setDefaultTimeout(8000);
    page.on('pageerror',e => errors.push(e.message));
    await page.goto(start);
    return page;
  };
  try {
    const page = await open();
    const ids = await page.evaluate(() => Object.keys(scenes.list));
    assert.equal(ids.length,11);
    assert.equal(await page.getAttribute('[data-scene=layers]','aria-pressed'),'true','the calm background comes first');
    await page.click('#access .appearance-button');
    for (const id of ids) {
      await page.click(`[data-scene=${id}]`);
      assert.equal(await page.getAttribute(`[data-scene=${id}]`,'aria-pressed'),'true');
      if (id==='off') assert.equal(await page.isVisible('.art-scene'),false);
      else assert.ok(await moves(page,'.art-scene'),id+' stands still');
    }
    await page.click('[data-scene=knot]');
    await page.keyboard.press('Escape');
    await page.click('.art-bar button');
    assert.equal(await moves(page,'.art-scene'),false,'a paused scene moves');
    await page.reload();
    assert.equal(await page.getAttribute('[data-scene=knot]','aria-pressed'),'true');
    assert.equal(await page.getAttribute('.art-bar button','aria-label'),'Play the animation');

    await page.click('#demo');
    await page.waitForSelector('#simulation');
    await page.evaluate(() => { $('site').value = 'Central DC'; $('site').dispatchEvent(new Event('change')); navigate('diagram') });
    await page.click('[data-topo=three]');
    await page.waitForSelector('button.t3-label');
    const flat = await page.evaluate(() => [topo.local.length,document.querySelectorAll('button.t3-label').length,document.querySelectorAll('span.t3-label').length,topo.links.filter(l => l.state==='down').length]);
    assert.equal(flat[0],flat[1],'every device has a name in 3D');
    assert.equal(flat[2],flat[3],'every link that is down is named');
    await page.evaluate(() => document.querySelector('button.t3-label').click());
    assert.equal(await page.evaluate(() => $('detail').open),true);
    await page.evaluate(() => $('detail').close());
    // Buttons: working while the server answers, a check only for a save that it confirmed.
    const pressed = await page.evaluate(async () => {
      const real = callApi, wait = ms => new Promise(done => setTimeout(done,ms)), seen = {};
      for (const [name,label,kind,answer,redraw] of [['saved','Save','primary',{ok:true}],['redrawn','Save','primary',{ok:true},true],['failed','Save','primary',null],
        ['queued','Save','primary',{id:1,state:'queued'}],['job','Save','primary',{job:{id:1}}],['other','Apply','primary',{ok:true}],['removes','Delete site','',{ok:true}],['danger','Save','danger',{ok:true}]]) {
        const box = document.createElement('div');
        const draw = () => {
          box.innerHTML = `<button class="${kind}">${label}</button>`;
          box.firstChild.onclick = async () => { try { await api('x',{a:1}); if (redraw) draw() } catch { /* Shown by the page. */ } };
        };
        document.querySelector('.workspace').prepend(box);
        draw();
        callApi = async () => { await wait(400); if (!answer) throw Error('no'); return answer };
        box.firstChild.click();
        seen[name] = [];
        for (const ms of [260,300,2000]) { await wait(ms); seen[name].push(['working','saved'].find(c => box.firstChild.classList.contains(c)) || '') }
        box.remove();
      }
      callApi = real;
      return seen;
    });
    const none = ['','',''], busy = ['working','',''], good = ['working','saved',''];
    assert.deepEqual(pressed,{saved:good,redrawn:good,failed:busy,queued:busy,job:busy,other:busy,removes:none,danger:none});
    // A switch that saves at once waits for the server, and goes back when that fails.
    const switched = await page.evaluate(async () => {
      const real = callApi, wait = ms => new Promise(done => setTimeout(done,ms)), seen = {};
      for (const works of [true,false]) {
        const box = document.createElement('input');
        box.type = 'checkbox'; box.name = 'enabled';
        box.onchange = async () => { try { await api('x',{a:1}) } catch { /* Shown by the page. */ } };
        document.querySelector('.workspace').prepend(box);
        callApi = async () => { await wait(400); if (!works) throw Error('no'); return {ok:true} };
        box.click();
        await wait(260);
        const row = [box.offsetWidth,box.checked,box.classList.contains('working')];
        await wait(300);
        seen[works] = [...row,box.checked,box.classList.contains('working')];
        box.remove();
      }
      callApi = real;
      return seen;
    });
    assert.deepEqual(switched,{true:[34,true,true,true,false],false:[34,true,true,false,false]});
    // The light follows the mouse over a card, and leaves no trace.
    const card = await page.evaluate(() => {
      const c = document.createElement('div');
      c.className = 'panel'; c.id = 'light-test'; c.style.height = '80px';
      document.querySelector('.workspace').prepend(c);
      scrollTo(0,0);
      const b = c.getBoundingClientRect();
      return {x:b.x,y:b.y};
    });
    await page.mouse.move(card.x+30,card.y+20);
    await page.mouse.move(card.x+50,card.y+40);
    await page.waitForFunction(() => document.querySelector('#light-test.lit')?.style.getPropertyValue('--lit-x')==='50px');
    await page.mouse.move(2,2);
    await page.waitForFunction(() => !document.querySelector('.lit') && !document.querySelector('#light-test').style.getPropertyValue('--lit-x'));
    await page.evaluate(() => document.querySelector('#light-test').remove());
    // A computer that cannot keep up gets the flat diagram back, and there fewer links move.
    await page.evaluate(() => { window.hog = setInterval(() => { const from = performance.now(); while (performance.now()-from<70); },1) });
    await page.waitForFunction(() => !topoView.three && !document.querySelector('.topo-3d'),null,{timeout:30000});
    await page.waitForFunction(() => topoPace.level===TOPO_MOVING.length-1,null,{timeout:30000});
    await page.evaluate(() => clearInterval(window.hog));
    const flows = () => page.evaluate(() => [[...document.querySelectorAll('[data-flow]')].filter(e => e.style.display!=='none').length,document.querySelector('.tleg.flow').textContent]);
    assert.deepEqual(await flows(),[0,'Traffic stands still, to keep this page smooth']);
    await page.evaluate(() => { topoPace.level = 4; topoTraffic() });
    const some = (await flows())[0];
    assert.ok(some>0 && some<=10,'only the busiest links move');

    await page.setViewportSize({width:390,height:844});
    await page.click('#menu');
    assert.equal(await page.getAttribute('#menu','aria-expanded'),'true');
    await page.waitForTimeout(350);
    await page.click('#menu'); // The cross lies above the page and closes the menu.
    assert.equal(await page.getAttribute('#menu','aria-expanded'),'false');
    await page.close();

    const calm = await open({reducedMotion:'reduce'});
    assert.equal(await calm.isVisible('.art-scene'),true);
    assert.equal(await moves(calm,'.art-scene'),false,'a scene moves with reduced motion');
    await calm.click('#demo');
    await calm.waitForSelector('#simulation');
    await calm.evaluate(() => { $('site').value = 'Central DC'; $('site').dispatchEvent(new Event('change')); navigate('diagram') });
    await calm.click('[data-topo=three]');
    await calm.waitForSelector('button.t3-label');
    const place = () => calm.evaluate(() => document.querySelector('button.t3-label').style.transform);
    await calm.waitForTimeout(400);
    const before = await place();
    await calm.waitForTimeout(400);
    assert.equal(await place(),before,'the 3D diagram turns with reduced motion');
    assert.deepEqual(errors,[]);
    console.log('Motion checks passed');
  } finally { await browser.close() }
})().catch(e => { console.error(e); process.exit(1) });
