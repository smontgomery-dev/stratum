// The main menu in the offline demo: closed by default, no submenus, counts, search, narrow rail and phone.
// Run with Node, Playwright and an installed Chromium browser. No server, no switches.
const {chromium} = require('playwright');
const {pathToFileURL} = require('node:url');
const assert = require('node:assert/strict');

(async () => {
  const browser = await chromium.launch({channel:process.env.TEST_BROWSER,headless:true});
  try {
    const page = await browser.newPage({viewport:{width:1376,height:816}});
    page.setDefaultTimeout(6000);
    const errors = [];
    page.on('pageerror',e=>errors.push(e.message));
    const signIn = async () => {
      await page.waitForSelector('#local:not([hidden])');
      await page.click('#demo');
      await page.waitForSelector('#shell:not([hidden])');
      await page.evaluate(()=>document.getElementById('release-notes')?.close());
    };
    const opened = () => page.locator('#sidebar nav details[open]').evaluateAll(all=>all.map(d=>d.dataset.more));
    const sum = id => page.locator(`#sidebar [data-more=${id}]>summary .nav-sum`);
    // What an earlier version saved as open does not count.
    await page.addInitScript(()=>{ if (!localStorage.getItem('stratum.more-network')) localStorage.setItem('stratum.more-network','open') });
    await page.goto(pathToFileURL('index.html').href);
    await signIn();

    // Ten sections (Configuration is hidden for a viewer, and still in the page), all closed, no page showing, nothing to scroll.
    assert.deepEqual(await page.locator('.nav-group>summary>span').allTextContents(),
      ['Overview','Relays','Network','Wireless','Security','Authentication','Troubleshooting','Operations','Configuration','Administration']);
    assert.deepEqual(await opened(),[]);
    assert.equal(await page.locator('#sidebar nav button:visible').count(),0);
    assert(await page.locator('#sidebar nav').evaluate(nav=>nav.scrollHeight<=nav.clientHeight));
    assert.equal(await page.getByText('Read-only polling').count(),0);
    // Each page is in the menu once, in one section, with a title and a name of its own.
    const listed = await page.locator('#sidebar nav button[data-page]').evaluateAll(all=>all.map(b=>b.dataset.page));
    assert.equal(new Set(listed).size,listed.length);
    assert.deepEqual(await page.evaluate(list=>list.filter(id=>!titles[id]),listed),[]);
    assert.deepEqual(await page.locator('[data-more=troubleshooting] button').evaluateAll(all=>all.map(b=>b.dataset.page)),
      ['ping','speedtest','cables','packet-captures','calls','syslog','events']);
    // No submenus: a section shows all its pages at once, as the product owner wants it.
    assert.equal(await page.locator('#sidebar nav details details').count(),0);

    // A page opened from elsewhere marks its closed section and does not open it.
    await page.evaluate(()=>navigate('vpn'));
    assert.deepEqual(await opened(),[]);
    assert(await page.locator('[data-more=network]').evaluate(g=>g.matches(':not([open]):has(.active)')));
    // A section opens on click, also from the keyboard, shows every page, and stays open through a reload.
    await page.click('[data-more=network]>summary');
    assert(await page.locator('[data-more=network] button:not([hidden])').evaluateAll(all=>all.length>5 && all.every(b=>b.offsetParent)));
    await page.focus('[data-more=wifi]>summary');
    await page.keyboard.press('Enter');
    assert(await page.isVisible('nav [data-page=wl-rf]'));
    assert.deepEqual(await opened(),['network','wifi']);
    await page.reload();
    await signIn();
    assert.deepEqual(await opened(),['network','wifi']);

    // A closed section counts the open problems inside it. The number of devices is not one.
    await page.click('[data-more=network]>summary');
    assert(await sum('network').isHidden());
    await page.evaluate(()=>{
      for (const [id,n] of [['security-count',2],['cve-count',3]]) { const el=document.getElementById(id); el.textContent=String(n); el.hidden=false }
    });
    await page.waitForFunction(()=>document.querySelector('[data-more=security]>summary .nav-sum').textContent==='5');
    assert(await sum('security').isVisible());
    await page.click('[data-more=security]>summary');
    assert(await sum('security').isHidden());
    await page.click('[data-more=security]>summary');
    // Any page's count reaches its section, UPS units on battery for one.
    await page.evaluate(()=>{ const el=document.getElementById('ups-count'); el.textContent='1'; el.hidden=false });
    await page.waitForFunction(()=>document.querySelector('[data-more=network]>summary .nav-sum').textContent==='1');
    // Health has a dot instead of a number.
    assert(await sum('org').evaluate(el=>el.matches('.nav-health.partial,.nav-health.error') && !el.hidden));

    // Search names the section of a page.
    await page.keyboard.press('Control+k');
    await page.fill('#query','vpn tunnels');
    await page.locator('#palette').getByText('Network',{exact:true}).first().waitFor();
    await page.fill('#query','speed test');
    await page.locator('#palette').getByText('Troubleshooting',{exact:true}).first().waitFor();
    await page.evaluate(()=>document.getElementById('palette').close());
    // An old link to a page that moved still opens it.
    await page.evaluate(()=>{ location.hash='#/speedtest' });
    await page.waitForFunction(()=>document.getElementById('title').textContent.trim()==='Speed test');
    assert(await page.locator('[data-more=troubleshooting]').evaluate(g=>g.matches(':not([open]):has(.active)')));

    // The narrow rail shows every icon and leaves what was open as it was.
    const before = await opened();
    await page.click('#menu');
    assert(await page.isVisible('#sidebar nav [data-page=vpn]'));
    assert.equal(await page.locator('#sidebar nav summary:visible').count(),0);
    await page.click('#menu');
    assert.deepEqual(await opened(),before);

    await page.click('[data-more=wifi]>summary');
    // Phone: closed as well, with rows large enough to touch, and nothing wider than the drawer.
    await page.setViewportSize({width:390,height:844});
    await page.click('#menu');
    assert.equal(await page.locator('#sidebar nav button:visible').count(),0);
    // The drawer covers the page under it, the site map included.
    assert(await page.evaluate(()=>Number(getComputedStyle(document.getElementById('sidebar')).zIndex)>Number(getComputedStyle(document.getElementById('backdrop')).zIndex) && Number(getComputedStyle(document.getElementById('backdrop')).zIndex)>6));
    assert((await page.locator('[data-more=wifi]>summary').boundingBox()).height>=40);
    for (const id of ['overview','network','wifi','tools','org']) if (!(await opened()).includes(id)) await page.click(`[data-more=${id}]>summary`);
    assert(await page.locator('#sidebar nav').evaluate(nav=>nav.scrollWidth<=nav.clientWidth));

    // A new tab starts closed again.
    const fresh = await browser.newPage({viewport:{width:1376,height:816}});
    await fresh.goto(pathToFileURL('index.html').href);
    await fresh.click('#demo');
    await fresh.waitForSelector('#shell:not([hidden])');
    assert.equal(await fresh.locator('#sidebar nav details[open]').count(),0);
    assert.deepEqual(errors,[]);
    console.log('Menu browser flow passed');
  } finally { await browser.close() }
})().catch(e=>{ console.error(e); process.exit(1) });
