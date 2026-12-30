// Devices, access points, clients and people open in the center of the screen, and full
// screen on a phone. Run with Node and Playwright: node tests/centered.cjs. Offline demo only.
const {chromium} = require('playwright');
const {pathToFileURL} = require('node:url');
const path = require('node:path');
const fs = require('node:fs');
const assert = require('node:assert/strict');
const openMenus = require('./open_menus.cjs');

(async () => {
  const browser = await chromium.launch({channel:process.env.TEST_BROWSER || undefined});
  const errors = [];
  fs.mkdirSync('.ui_cache',{recursive:true});
  try {
    for (const [name,width,height] of [['desktop',1920,1080],['laptop',1366,700],['tablet',820,1100],['phone',390,844]]) {
      const page = await browser.newPage({viewport:{width,height},reducedMotion:'reduce'});
      openMenus(page);
      page.on('pageerror',e=>errors.push(name+': '+e.message));
      const go = async where => {
        if (await page.isVisible('#menu') && !await page.isVisible('nav')) await page.click('#menu');
        await page.click(`nav [data-page=${where}]`);
      };
      const check = async (id,phoneFull=true) => {
        await page.waitForSelector(`#${id}[open]`);
        const box = await page.locator('#'+id).evaluate(el=>{ const b = el.getBoundingClientRect(); return {left:b.left,top:b.top,right:innerWidth-b.right,bottom:innerHeight-b.bottom,spill:el.scrollWidth-el.clientWidth} });
        const where = `${name} #${id} ${JSON.stringify(box)}`;
        assert(Math.abs(box.left-box.right)<=1 && Math.abs(box.top-box.bottom)<=1,where);
        assert(box.spill<=0,where);
        if (phoneFull && name==='phone') assert(box.left===0 && box.top===0,where);
        else assert(box.left>=10 && box.top>=10,where);
        await page.screenshot({path:`.ui_cache/centered-${id}-${name}.png`});
      };
      await page.goto(pathToFileURL(path.join(__dirname,'..','index.html')).href);
      await page.click('#demo');
      await page.waitForSelector('#directory .org-table tbody tr');
      await page.evaluate(()=>{ navigate('devices'); inspect('0') });
      await page.waitForSelector('#ports button');
      await check('detail');
      // Close stays in reach at the end of a long device.
      await page.locator('#detail').evaluate(el=>el.scrollTop=el.scrollHeight);
      const close = await page.locator('#detail [data-close]').first().boundingBox(), frame = await page.locator('#detail').boundingBox();
      assert(close.y>=frame.y && close.y+close.height<frame.y+80,name+' close');
      // The expanded terminal still covers the whole screen.
      await page.evaluate(()=>{ $('terminal-dock').hidden = $('terminal-panel').hidden = false; $('terminal-panel').classList.add('expanded') });
      const terminal = await page.locator('#terminal-panel').boundingBox();
      assert(terminal.x===0 && terminal.y===0 && terminal.width===width && terminal.height===height,name+' terminal '+JSON.stringify(terminal));
      await page.evaluate(()=>{ $('terminal-panel').classList.remove('expanded'); $('terminal-panel').hidden = true });
      await page.keyboard.press('Escape');
      await page.waitForSelector('#detail[open]',{state:'detached'});
      // An access point, then one of its clients on top.
      await go('wireless');
      await page.click('#wireless-tabs [data-page=aps]');
      await page.locator('#list [data-ap]').first().click();
      await page.waitForSelector('#ap-clients .signal');
      await check('ap-panel');
      await page.locator('#ap-clients [data-station]').first().click();
      await page.waitForSelector('#signal-chart svg');
      await check('client-panel');
      await page.keyboard.press('Escape');
      assert(await page.isVisible('#ap-panel'));
      await page.keyboard.press('Escape');
      await go('site-clients');
      await page.locator('[data-drill]').first().click();
      await check('client-drill');
      await page.keyboard.press('Escape');
      // A person under Administrators: a small window. tests/tenancy.cjs opens the real one.
      await page.evaluate(()=>{
        page = 'members';
        members = [{username:'sample.person',access:'read',sites:[],tags:[]}];
        openPerson('sample.person');
      });
      await check('person-panel',false);
      await page.keyboard.press('Escape');
      await page.waitForSelector('#person-panel[open]',{state:'detached'});
      await page.close();
    }
    assert.deepEqual(errors,[]);
    console.log('Centered windows passed');
  } finally { await browser.close() }
})().catch(e=>{console.error(e);process.exitCode=1});
