// NOC dashboard in Chromium with the simulated network: node tests/noc.cjs. No server, no switches.
const {chromium} = require('playwright');
const {pathToFileURL} = require('node:url');
const {resolve} = require('node:path');
const {mkdirSync} = require('node:fs');
const assert = require('node:assert/strict');

(async () => {
  mkdirSync('.ui_cache',{recursive:true});
  const browser = await chromium.launch({channel:process.env.TEST_BROWSER,headless:true});
  try {
    const page = await browser.newPage({viewport:{width:1376,height:900}});
    page.setDefaultTimeout(8000);
    // Full screen would fix the window's size. The layout does not depend on it.
    await page.addInitScript(()=>{Element.prototype.requestFullscreen=undefined});
    const errors = [];
    page.on('pageerror',e=>errors.push(e.message));
    const shot = name => page.screenshot({path:'.ui_cache/noc-'+name+'.png',animations:'disabled'});
    const open = async hash => {
      await page.evaluate(h=>{location.hash=h},hash);
      await page.waitForSelector('#noc-view .noc-map button');
    };
    await page.goto(pathToFileURL(resolve(__dirname,'../index.html')).href);
    await page.getByText('Explore demo').first().click();
    await open('#/noc?org=demo&site=Central+DC');
    await page.waitForSelector('.noc-talkers li');
    // One list of what is wrong, worst first, and the same number above it.
    const tones=await page.locator('.noc-problems .noc-list li').evaluateAll(l=>l.map(e=>e.className));
    assert(tones.length>0);
    assert.deepEqual(tones,[...tones].sort((a,b)=>['error','partial','info'].indexOf(a)-['error','partial','info'].indexOf(b)));
    assert.equal(Number(await page.innerText('.noc-summary .health-metric:first-child strong')),tones.filter(t=>t!=='info').length);
    assert.equal(await page.locator('.noc-map button').count(),await page.evaluate(()=>scoped().length));
    // A cut-off site is one row, a dead internet link is critical, and unread issues are never "all clear".
    const troubled=await page.evaluate(async()=>{
      const read=window.previewData, site=$('site').value, place=locations.find(s=>s.name===site), was={remote:place.remote,connected:place.connected};
      const look=async()=>{extrasReset();await monitor.noc();return {list:$('noc-view').querySelector('.noc-problems').innerText,sum:$('noc-view').querySelector('.noc-summary').innerText}};
      const extrasReset=()=>monitor.forget();
      const here=devices.filter(d=>d.site===site), due=here.map(d=>d.unread);
      place.remote=true;place.connected=0;here.forEach(d=>{d.unread=true});
      window.previewData=(path,t)=>{
        const r=read(path,t);
        if (path.startsWith('wan')) r.links.forEach(l=>{if (l.main) l.status='down'});
        if (path.startsWith('issues')) r.issues=[];
        return r;
      };
      const cut=await look();
      place.remote=was.remote;place.connected=was.connected;here.forEach((d,i)=>{d.unread=due[i]});
      window.previewData=(path,t)=>{if (path.startsWith('issues')) throw Error('No answer.');return read(path,t)};
      const unread=await look();
      window.previewData=read;
      await look();
      return {cut,unread,devices:here.length};
    });
    assert.match(troubled.cut.list,new RegExp('Stratum Relay offline\\s*'+troubled.devices+' devices without a recent report'));
    assert.match(troubled.cut.list,/Internet link down/);
    assert.doesNotMatch(troubled.cut.list,/Not polled on time/);
    assert.match(troubled.cut.sum,/Internet\s*Down/);
    assert.match(troubled.unread.list,/Issues could not be read\. No answer\./);
    assert.doesNotMatch(troubled.unread.list,/Nothing needs attention/);
    assert.match(troubled.unread.sum,/Needs attention\s*—\s*Issues unavailable/);
    // A site with only a wireless controller has a board too, without switch traffic.
    const alone=await page.evaluate(async()=>{
      const all=devices;
      devices=all.filter(d=>d.site===$('site').value && isController(d));
      monitor.forget();await monitor.noc();
      const seen={devices:document.querySelectorAll('.noc-map button').length,problems:document.querySelectorAll('.noc-problems').length,traffic:document.querySelectorAll('.traffic').length};
      devices=all;monitor.forget();await monitor.noc();
      return seen;
    });
    assert.deepEqual(alone,{devices:1,problems:1,traffic:0});
    // Security alerts come from the source of the red Security mark. Several on one page are one row.
    const secured=await page.evaluate(async()=>{
      const was=securityOverview.alerts, site=$('site').value;
      const make=(page,name,item,severity,at=site)=>({page,name,item,severity,sites:[at],title:'Finding '+item,where:'10.0.0.'+item});
      const look=async rows=>{securityOverview.alerts=()=>rows;await monitor.noc();return [...document.querySelectorAll('.noc-problems .noc-list button')].filter(b=>b.dataset.page).map(b=>b.dataset.page+' | '+b.closest('li').className+' | '+b.closest('li').querySelector('div').innerText.replace(/\s+/g,' '))};
      const all=await look([make('cves','CVEs',1,'high'),make('suspicious','Suspicious clients',2,'medium'),make('suspicious','Suspicious clients',3,'medium'),make('cves','CVEs',4,'high','Elsewhere')]);
      const dismissed=await look([]);
      securityOverview.alerts=was;await monitor.noc();
      return {all,dismissed};
    });
    assert.deepEqual(secured.all,['cves | error | Finding 1 10.0.0.1','suspicious | partial | 2 security alerts Finding 2 · 10.0.0.2 and 1 more']);
    assert.deepEqual(secured.dismissed,[]);
    // All clear never claims an answer from a device that was not polled yet.
    const calm=await page.evaluate(async()=>{
      const all=devices, read=window.previewData, was=securityOverview.alerts, fine=all.filter(d=>d.site===$('site').value && status(d)==='online').slice(0,2);
      window.previewData=(path,t)=>{const r=read(path,t);if (path.startsWith('issues')) r.issues=[];return r};
      securityOverview.alerts=()=>[];
      const say=async list=>{devices=list;monitor.forget();await monitor.noc();return document.querySelector('.noc-clear')?.innerText};
      const seen=[await say(fine),await say([fine[0],{...fine[1],latest:{}}])];
      window.previewData=read;securityOverview.alerts=was;devices=all;monitor.forget();await monitor.noc();
      return seen;
    });
    assert.match(calm[0],/Nothing needs attention[\s\S]*Every device answered its last poll/);
    assert.match(calm[1],/1 device still waiting for a first poll/);
    // The figures above lead to the page behind them.
    await page.click('.noc-summary button:has-text("Internet")');
    assert.equal(await page.evaluate(()=>page),'internet');
    await open('#/noc?org=demo&site=Central+DC');
    // An unchanged board is left alone on a refresh.
    const kept=await page.evaluate(async()=>{const el=document.querySelector('.noc-map');await monitor.noc();await monitor.noc();return el===document.querySelector('.noc-map')});
    assert(kept);
    // Boards saved with the earlier panels: both lists hidden means the joined list is hidden.
    await page.click('[data-custom]');
    assert.equal(await page.locator('#noc-form .pin-list :checked').count(),0);
    await page.uncheck('#noc-form [name=panel][value=traffic]');
    await page.fill('#noc-form [name=title]','Main room');
    await page.click('#noc-form .primary');
    await page.getByText('Main room',{exact:true}).waitFor();
    await page.waitForSelector('.traffic',{state:'detached'});
    assert.equal(await page.locator('.ranking').count(),0);
    assert.equal(await page.locator('.noc-problems').count(),1);
    await page.click('[data-custom]');
    await page.check('#noc-form [name=panel][value=traffic]');
    for (const port of ['Ethernet1/5','Ethernet1/6']) await page.check(`#noc-form [value="${port}"]`);
    await page.click('#noc-form .primary');
    await page.waitForSelector('.pin-card[data-interface="Ethernet1/6"]');
    await shot('pinned');
    await page.click('[data-wall]');
    await page.waitForSelector('#shell.wall .wall-clock b:not(:empty)');
    // One screen: nothing to scroll, no row cut in half, and it says how old its figures are.
    for (const [width,height] of [[1920,1080],[1366,768]]) {
      await page.setViewportSize({width,height});
      await page.waitForTimeout(500);
      const over=await page.evaluate(()=>[document.querySelector('#shell'),...document.querySelectorAll('.wall .noc-row>.panel,.wall .noc-list,.wall .noc-map,.wall .noc-talkers')]
        .filter(e=>e.scrollHeight>e.clientHeight+1).map(e=>e.className));
      assert.deepEqual(over,[],width+'x'+height);
      await shot('wall-'+height);
    }
    assert.match(await page.innerText('.wall-clock'),/Updated/);
    await page.evaluate(()=>{lastSync-=600000});
    await page.waitForSelector('.wall-clock.behind');
    assert.match(await page.innerText('.wall-clock'),/Not current/);
    await page.evaluate(()=>{lastSync+=600000});
    await page.click('[data-wall]');
    for (const width of [1024,720,390,320]) {
      await page.setViewportSize({width,height:844});
      assert(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth),'Page wider than '+width);
      await shot(String(width));
    }
    assert.deepEqual(errors,[]);
    console.log('NOC dashboard checks passed');
  } finally {
    await browser.close();
  }
})().catch(e=>{console.error(e);process.exitCode=1});
