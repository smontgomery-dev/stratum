// Run in the repository root with Playwright and Chromium. An organization administrator
// enters a subnet the organization does not have in the Stratum Relays window, and the
// administrator of one site changes that site's subnets. Temporary SQLite, no devices.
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
    os.environ.update(STATE=tmp,LOCAL_HTTP="1",DATABASE_URL="sqlite:///"+tmp+"/subnets.db",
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
    if (process.env.SUBNET_SCREENSHOTS) {
      await page.mouse.move(2,2);
      await page.screenshot({path:process.env.SUBNET_SCREENSHOTS+'/'+name+'.png',animations:'disabled'});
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
    const post = (path,body)=>page.evaluate(async([path,body])=>(await fetch(path,{method:'POST',
      headers:{'Content-Type':'application/json','X-Stratum':'1'},body:JSON.stringify(body)})).status,[path,body]);
    const people = [{username:'boss',access:'full'},{username:'local',access:'none',sites:[{site:'Head office',privilege:'full'}]}];
    assert.equal(await post('./organizations/current',{name:'Main',networks:'192.0.2.0/24'}),200);
    for (const who of people) assert((await post('./members',{...who,password}))<300);
    const out = async () => {
      await page.click('#logout');
      await page.waitForSelector('#login:visible');
      await page.waitForLoadState('load');
    };
    await out();
    // The administrator of the organization adds a site and enters its subnet in the relay window.
    await signIn('boss',password);
    await page.click('#choose-site');
    await page.click('#scope-add');
    await page.fill('#editor [name=name]','wg-test');
    await page.fill('#editor [name=location]','Austin, TX');
    assert(await page.isVisible('#editor [data-net=open]'));
    await shot('add-site');
    await page.click('#apply');
    await page.click('[data-next=connector]');
    const step = page.locator('#connector-setup [data-step=site]');
    await step.getByText('Entering it here is enough.').waitFor();
    await page.fill('#site-network-value','10.15.0.0/24');
    await shot('relay-window-before');
    await page.click('#site-network button');
    await step.getByText('Done').waitFor();
    assert(await page.isHidden('#connector-error'));
    assert.match(await page.innerText('#connector-site'),/10\.15\.0\.0\/24/);
    await shot('relay-window-saved');
    await page.click('#connectors [data-close]');
    await out();
    // The administrator of one site changes the subnets of that site and nothing else.
    await signIn('local',password);
    await page.click('nav [data-page=site]');
    assert.equal(await page.innerText('#create'),'Edit subnets');
    await page.click('#create');
    assert.equal(await page.locator('#editor [name=name]').count(),0);
    await page.click('#editor [data-net=open]');
    await page.fill('#editor [data-net=address]','10.16.0.0');
    await shot('site-admin-edit-subnets');
    await page.click('#editor [data-net=add]');
    await page.click('#apply');
    await page.locator('#directory .facts',{hasText:'10.16.0.0/24'}).waitFor();
    await shot('site-admin-saved');
    assert.deepEqual(errors,[]);
    console.log('Site subnets passed');
  } finally {
    await browser?.close();
    if (origin) await fetch(origin+'/quit',{method:'POST'}).catch(()=>{});
    proc.kill();
  }
})().catch(e=>{ console.error(e); process.exitCode=1 });
