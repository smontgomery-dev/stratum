// Run in the repository root with Playwright and Chromium (TEST_BROWSER=chrome or msedge to
// use an installed browser). A platform administrator creates an organization with its first
// administrator, adds another administrator from the list, and that administrator signs in
// and sees only their own organization. Temporary SQLite, no devices.
const {chromium} = require('playwright');
const {spawn} = require('node:child_process');
const {once} = require('node:events');
const {randomUUID} = require('node:crypto');
const {createInterface} = require('node:readline');
const assert = require('node:assert/strict');
const openMenus = require('./open_menus.cjs');

const server = `
import os, socket, tempfile
import uvicorn
from fastapi import FastAPI
with tempfile.TemporaryDirectory() as tmp:
    os.environ.update(STATE=tmp,LOCAL_HTTP="1",DATABASE_URL="sqlite:///"+tmp+"/tenancy.db",
        STRATUM_KEY="",STRATUM_PUBLIC_URL="",STRATUM_REQUIRE_MFA="off",STRATUM_ACCESS_TEAM="",
        MANAGEMENT_CIDRS="192.0.2.0/24")
    import api, db
    db.init()
    with db.engine.begin() as c:
        db.run(c,"INSERT INTO users(name,digest,role) VALUES ('operator',:pw,'admin')",
            pw=db.digest(os.environ['TEST_PASSWORD']))
        db.run(c,"INSERT INTO sites(tenant,name) VALUES ('default','Head office')")
    app=FastAPI()
    app.mount("/console",api.app)
    sock=socket.socket()
    sock.bind(("127.0.0.1",0))
    service=uvicorn.Server(uvicorn.Config(app,log_level="error"))
    @app.post("/networks")
    def networks():
        with db.engine.begin() as c:
            db.run(c,"UPDATE organizations SET networks='192.0.2.0/24'")
            db.run(c,"UPDATE sites SET networks='192.0.2.0/24'")
    @app.post("/quit")
    def stop():
        service.should_exit=True
    print(sock.getsockname()[1],flush=True)
    service.run(sockets=[sock])
    db.engine.dispose()
`;

(async()=>{
  const password = randomUUID();
  const proc = spawn(process.env.TEST_PYTHON || 'python',['-c',server],
    {stdio:['ignore','pipe','inherit'],env:{...process.env,TEST_PASSWORD:password}});
  let origin, browser, page;
  const errors=[];
  const shot = async name => {
    if (process.env.TENANCY_SCREENSHOTS) {
      await page.mouse.move(2,2);
      await page.screenshot({path:process.env.TENANCY_SCREENSHOTS+'/'+name+'.png',animations:'disabled'});
    }
  };
  const signIn = async (name,secret) => {
    await page.goto(origin+'/console/');
    await page.waitForSelector('#connection.ready');
    await page.fill('#username',name);
    await page.fill('#password',secret);
    await page.click('#enter');
    await page.waitForSelector('#shell:not([hidden])');
    const notes = page.locator('#release-notes[open] footer button');
    if (await notes.count()) await notes.click();
  };
  try {
    const lines = createInterface({input:proc.stdout});
    const [port] = await Promise.race([once(lines,'line'),once(proc,'exit').then(()=>{throw Error('Server exited')})]);
    origin='http://127.0.0.1:'+Number(port);
    browser=await chromium.launch({channel:process.env.TEST_BROWSER,headless:true});
    page=await browser.newPage({viewport:{width:1376,height:850}});
    openMenus(page);
    page.setDefaultTimeout(11000);
    page.on('pageerror',e=>{errors.push(e.message); console.error(e.message)});
    await signIn('operator',password);
    // The organization list opens from the switcher, which can also add one.
    const organizations = async () => {
      await page.click('#choose-org');
      await page.click('#scope-directory');
      await page.waitForSelector('#directory .org-table tbody tr');
    };
    await organizations();
    await page.click('#choose-org');
    await page.fill('#scope-query','Bravo Logistics');
    await page.click('#scope-add');
    assert.equal(await page.inputValue('#editor [name=name]'),'Bravo Logistics');
    await page.fill('#editor [name=site_name]','Warehouse');
    await page.fill('#editor [name=site_location]','Dallas, TX');
    await page.fill('#editor [name=admin_username]','bravo-admin');
    await page.fill('#editor [name=admin_password]',password);
    await shot('create-organization');
    await page.click('#apply');
    // Creating opens the new organization.
    await page.waitForFunction(()=>document.querySelector('#tenant option:checked')?.textContent==='Bravo Logistics');
    // It is open at once, and Getting started has the rest.
    await page.waitForSelector('#operations-view .guide');
    assert.match(await page.innerText('.guide-steps li:nth-child(2)'),/Done/);
    await organizations();
    const row = page.locator('#directory .org-table tbody tr',{hasText:'Bravo Logistics'});
    await row.getByText('bravo-admin').waitFor();
    await row.locator('[data-org-more]').click();
    await page.click('.row-menu [data-menu=admin]');
    await page.fill('#editor [name=admin_username]','bravo-second');
    await page.fill('#editor [name=admin_password]',password);
    await shot('add-administrator');
    await page.click('#apply');
    await row.getByText('bravo-admin, bravo-second').waitFor();
    // Default has no administrators besides the platform's own.
    assert.match(await page.locator('#directory .org-table tbody tr',{hasText:'Default'}).innerText(),/None yet/);
    await shot('organizations');
    await page.click('#logout');
    await page.waitForSelector('#login:visible');
    await page.waitForLoadState('load');
    await signIn('bravo-admin',password);
    // Only Bravo: no list of organizations, no way to create one.
    assert.equal(await page.locator('#tenant option').count(),1);
    assert.equal(await page.locator('#tenant option').innerText(),'Bravo Logistics');
    await page.click('#choose-org');
    assert(await page.isHidden('#scope-add'));
    // Its administrator adds a site from the site list, then is asked how to reach it.
    await page.click('#site-tab');
    await page.click('#scope-add');
    await page.fill('#editor [name=name]','Depot');
    await page.fill('#editor [name=location]','Austin, TX');
    await page.click('#apply');
    await page.click('[data-next=connector]');
    await page.waitForSelector('#connectors[open]');
    assert.match(await page.innerText('#connector-site'),/Depot/);
    await page.click('#connectors [data-close]');
    // Connectors and Synthetic monitoring show the selected site only.
    // A connector needs management networks, which the platform administrator assigns.
    await fetch(origin+'/networks',{method:'POST'});
    const made = await page.evaluate(async()=>{
      const sites = (await (await fetch('./inventory')).json()).sites.map(s=>s.name);
      const post = async(path,body)=>(await fetch(path,{method:'POST',headers:{'Content-Type':'application/json','X-Stratum':'1'},body:JSON.stringify(body)})).status;
      const web = name => ({name,kind:'http',spec:{url:'https://www.example.com/'},every:300,slow:3000,enabled:true});
      const other = sites.find(n=>n!=='Depot');
      return {other,answers:[await post('./connectors',{site:'Depot',name:'depot-01'}),await post('./connectors',{site:other,name:'other-01'}),
        await post('./synthetics',{...web('Depot check'),sites:['Depot']}),await post('./synthetics',{...web('Other check'),sites:[other]}),
        await post('./synthetics',{...web('Shared check'),sites:[]})]};
    });
    assert(made.answers.every(n=>n<300),JSON.stringify(made));
    await page.reload();
    const pick = async name => {
      await page.click('#choose-site');
      await page.locator('#scope-results [data-scope-id]',{hasText:name}).click();
      await page.waitForFunction(n=>document.querySelector('#site-name').textContent===n,name);
    };
    await page.waitForSelector('#shell:visible');
    await pick('Depot');
    await page.click('nav [data-page=connectors]');
    const names = page.locator('.connectors-page tbody b');
    // The list has every site of the organization, not only the chosen one.
    await page.locator('.connectors-page',{hasText:'depot-01'}).waitFor();
    assert.deepEqual((await names.allInnerTexts()).sort(),['depot-01','other-01']);
    await shot('connectors');
    await page.locator('.connectors-page tr',{hasText:'other-01'}).locator('[data-manage]').click();
    await page.waitForSelector('#connectors[open]');
    assert((await page.innerText('#connector-site')).includes(made.other));
    await page.click('#connectors [data-close]');
    await pick(made.other);
    await page.click('nav [data-page=synthetics]');
    const checks = page.locator('.syn-check .syn-top b'), at = page.locator('.syn-check .syn-site b');
    await page.locator('.syn-check',{hasText:'Other check'}).waitFor();
    assert.deepEqual((await checks.allInnerTexts()).sort(),['Other check','Shared check']);
    assert.deepEqual([...new Set(await at.allInnerTexts())],[made.other]);
    await pick('Depot');
    await page.locator('.syn-check',{hasText:'Depot check'}).waitFor();
    assert.deepEqual((await checks.allInnerTexts()).sort(),['Depot check','Shared check']);
    assert.deepEqual([...new Set(await at.allInnerTexts())],['Depot']);
    await shot('synthetics');
    // Sites is not in the menu. The list of every site opens from the site selector.
    assert.equal(await page.locator('nav [data-page=locations]').count(),0);
    await page.click('#choose-site');
    await page.click('#scope-directory');
    await page.locator('#directory .org-table',{hasText:'Depot'}).waitFor();
    assert(await page.isVisible('#create'));
    await page.locator('#directory [data-site-more=Depot]').click();
    await page.click('.row-menu [data-menu=edit]');
    assert.equal(await page.inputValue('#editor [name=name]'),'Depot');
    await shot('all-sites');
    await page.locator('#editor [data-close]').first().click();
    await page.click('nav [data-page=members]');
    await page.locator('#people-list tr',{hasText:'bravo-second'}).waitFor();
    assert.equal(await page.locator('#people-list tr',{hasText:'operator'}).count(),0);
    await shot('bravo-people');
    // A person opens in the center, stays open through a refresh and under a change, and closes with the page.
    await page.locator('#people-list tr',{hasText:'bravo-second'}).locator('[data-do=details]').click();
    await page.waitForSelector('#person-panel[open]');
    await page.waitForFunction(()=>{ const b = $('person-panel').getBoundingClientRect(); return Math.abs(b.left-(innerWidth-b.right))<=1 && Math.abs(b.top-(innerHeight-b.bottom))<=1 });
    await page.evaluate(()=>drawPeople());
    await page.click('#person-panel [data-person-act=edit]');
    assert(await page.isVisible('#manage'));
    await page.locator('#editor [data-close]').first().click();
    assert(await page.isVisible('#person-panel'));
    await page.click('#person-panel [data-person-act=close]');
    await page.evaluate(()=>drawPeople());
    assert.equal(await page.locator('#person-panel[open]').count(),0);
    await page.evaluate(()=>{ openPerson('bravo-second'); navigate('devices') });
    assert.equal(await page.locator('#person-panel[open]').count(),0);
    await page.click('nav [data-page=members]');
    await page.locator('#people-list tr',{hasText:'bravo-second'}).waitFor();
    const blocked = await page.evaluate(async()=>{
      const r = await fetch('./organizations',{method:'POST',headers:{'Content-Type':'application/json','X-Stratum':'1'},
        body:JSON.stringify({name:'Mine',collector:'mine'})});
      const other = await fetch('./inventory',{headers:{'X-Stratum-Organization':'default'}});
      return [r.status, other.status];
    });
    assert.deepEqual(blocked,[403,403]);
    await page.setViewportSize({width:390,height:844});
    assert(await page.evaluate(()=>document.documentElement.scrollWidth <= innerWidth));
    assert.deepEqual(errors,[]);
    console.log('Tenancy browser flow passed');
  } catch(err) {
    if(page) await shot('failure');
    throw err;
  } finally {
    if(browser) await browser.close();
    const cleanup=setTimeout(()=>proc.kill(),5000);
    cleanup.unref();
    if(origin) await fetch(origin+'/quit',{method:'POST'}).catch(()=>proc.kill());
    else proc.kill();
  }
})().catch(err=>{console.error(err);process.exitCode=1});
