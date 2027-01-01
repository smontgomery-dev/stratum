// Pulse in the demo: each count opens its errors, a zero does not, and a list of one site does not
// repeat the site on every row. Run: node tests/pulse.cjs (SHOTS names a folder for pictures)
const assert = require('node:assert/strict');
const path = require('node:path');
const {pathToFileURL} = require('node:url');
const {chromium} = require('playwright');
(async () => {
  const browser = await chromium.launch({executablePath:process.env.CHROMIUM || undefined});
  try {
    const page = await browser.newPage({viewport:{width:1440,height:800}, reducedMotion:'reduce'});
    page.setDefaultTimeout(6000);
    const errors = [];
    page.on('pageerror', e => errors.push(e.message));
    const shot = name => process.env.SHOTS && page.screenshot({path:path.join(process.env.SHOTS, name+'.png')});
    await page.goto(pathToFileURL(path.join(__dirname, '..', 'index.html')).href);
    await page.click('#demo');
    await page.waitForSelector('#shell:not([hidden])');
    await page.evaluate(() => document.getElementById('release-notes')?.close());
    const visit = id => page.evaluate(x => navigate(x), id);
    await visit('monitoring');
    await page.waitForSelector('.issue-list');
    const site = await page.inputValue('#site');
    assert(!(await page.innerText('.issue-summary')).includes(site));
    await shot('pulse');
    const expected = {links:['Ethernet1/2','dc1-spine-02'], routing:['BGP 192.0.2.5','hold time expired'], hardware:['Power supply 2','failed or shut down']};
    for (const [key, texts] of Object.entries(expected)) {
      await page.click(`.issue-metrics [data-show=${key}]`);
      for (const text of texts) await page.locator('#guide[open]', {hasText:text}).waitFor();
      await shot('pulse-'+key);
      await page.click('#guide [data-close]');
    }
    const zero = page.locator('.issue-metrics .health-metric', {hasText:'Unreachable'});
    assert.match(await zero.innerText(), /0/);
    assert.equal(await zero.evaluate(x => x.tagName), 'DIV');
    await page.locator('.issue-list .issue-title', {hasText:'Routing neighbor down'}).click();
    await page.click('#guide [data-to]');
    await page.waitForSelector('#detail[open]');
    await page.click('#detail [data-close]');

    for (const id of ['interfaces','devices','aps']) {
      await visit(id);
      await page.waitForSelector('#list tbody tr');
      assert(!(await page.innerText('#list')).includes(site), id);
      await shot(id);
    }
    await page.click('#list [data-sort="4"]');
    // All sites in one list: there the site stays.
    await visit('inventory');
    await page.waitForSelector('#list tbody tr');
    assert.match(await page.innerText('#list thead'), /Site/);
    assert((await page.innerText('#list')).includes(site));
    await visit('monitoring');
    await page.setViewportSize({width:390, height:844});
    await page.click('.issue-metrics [data-show=routing]');
    await page.waitForSelector('#guide[open] [data-said] code');
    assert(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth));
    await shot('pulse-phone');
    assert.deepEqual(errors, []);
    console.log('Pulse: ok');
  } finally { await browser.close() }
})().catch(e => { console.error(e); process.exit(1) });
