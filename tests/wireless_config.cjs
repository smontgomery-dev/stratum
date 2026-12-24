// Run in the repository root. Configure on a simulated Catalyst 9800 (test_wireless_config.py):
// allow changes, add a network, put it on the air, retag and restart access points.
const {chromium} = require('playwright');
const {spawn} = require('node:child_process');
const {once} = require('node:events');
const {randomUUID} = require('node:crypto');
const {createInterface} = require('node:readline');
const assert = require('node:assert/strict');

const server = `
import asyncio, os, socket, tempfile
from contextlib import asynccontextmanager
with tempfile.TemporaryDirectory() as tmp:
    os.environ.update(STATE=tmp,LOCAL_HTTP="1",DATABASE_URL="sqlite:///"+tmp+"/wifi.db",MANAGEMENT_CIDRS="192.0.2.0/24",
        STRATUM_KEY="",STRATUM_PUBLIC_URL="",STRATUM_REQUIRE_MFA="off",STRATUM_ACCESS_TEAM="",COLLECTOR="local")
    import api, db
    db.init()
    import httpx, poll, uvicorn
    from fastapi import FastAPI
    from fastapi.testclient import TestClient
    import test_wireless_config as sim
    password=os.environ.pop("TEST_PASSWORD")
    with db.engine.begin() as c:
        for name in ("operator","second"):
            db.run(c,"INSERT INTO users(name,digest,role) VALUES (:n,:pw,'admin')",n=name,pw=db.digest(password))
    setup=TestClient(api.app,base_url="http://127.0.0.1",headers={"X-Stratum":"1"})
    assert setup.post("/login",json={"username":"operator","password":password}).is_success
    uid=sim.enroll(setup,"wlc-lab")
    with db.engine.begin() as c:
        db.run(c,"UPDATE devices SET due=:t",t=db.now()+86400)
    box=sim.Controller()
    @asynccontextmanager
    async def lifespan(app):
        async def work():
            while True:
                if not await poll.port_once(httpx.MockTransport(box)):
                    await asyncio.sleep(.1)
        task=asyncio.create_task(work())
        yield
        task.cancel()
    app=FastAPI(lifespan=lifespan)
    app.mount("/console",api.app)
    @app.get("/box")
    def state():
        return {"uid":uid,"lists":box.lists,"sent":len(box.sent),"restarted":box.restarted,"saved":box.saved}
    @app.post("/refuse/{text:path}")
    def refuse(text):
        box.refuse=text
    @app.post("/approvals")
    def approvals():
        setup.post("/login",json={"username":"operator","password":password})
        assert setup.post("/approvals/policy",json={"required":True}).is_success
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

(async () => {
  const password = randomUUID();
  const proc = spawn(process.env.TEST_PYTHON || 'python', ['-c', server],
    {stdio:['ignore','pipe','inherit'], env:{...process.env, TEST_PASSWORD:password}});
  let browser, origin;
  try {
    const [port] = await Promise.race([once(createInterface({input:proc.stdout}), 'line'), once(proc, 'exit').then(() => { throw Error('Server exited') })]);
    origin = 'http://127.0.0.1:'+Number(port);
    browser = await chromium.launch({channel:process.env.TEST_BROWSER, headless:true});
    const page = await browser.newPage({viewport:{width:1376, height:900}});
    page.setDefaultTimeout(15000);
    const errors = [];
    page.on('pageerror', e => errors.push(e.message));
    const shot = name => process.env.WIRELESS_SCREENSHOTS && page.screenshot({path:process.env.WIRELESS_SCREENSHOTS+'/'+name+'.png', animations:'disabled'});
    const box = async () => (await fetch(origin+'/box')).json();
    const said = text => page.locator('#ss-pane').getByText(text).first().waitFor();
    const topic = name => page.click(`.ss-nav [data-topic=${name}]`);
    const next = () => page.click('#ss-next');
    const row = text => page.locator('#ss-pane tbody tr').filter({hasText:text}).first();
    // Review, tick the box when there is one, apply.
    const apply = async name => {
      await page.waitForSelector('#ss-pane .pc-changes');
      if (name) await shot(name);
      if (await page.locator('#ss-form [name=confirm]').count()) {
        assert(await page.isDisabled('#ss-next'));
        await page.check('#ss-form [name=confirm]');
      }
      await next();
      await page.waitForSelector('#ss-pane .pc-changes', {state:'detached'});
      await page.waitForSelector('#ss-pane .ss-head');
      return page.locator('#ss-pane .pc-note').first().innerText();
    };
    await page.goto(origin+'/console/');
    await page.waitForSelector('#connection.ready');
    await page.fill('#username', 'operator');
    await page.fill('#password', password);
    await page.click('#enter');
    await page.click('#release-notes[open] footer button');
    const {uid} = await box();
    await page.waitForFunction(() => typeof devices !== 'undefined' && devices.length);
    await page.evaluate(id => wirelessSetup.open(devices.find(d => d.id === id)), uid);

    // Read-only until it is allowed here.
    await said('This controller is read-only in Stratum.');
    assert.equal(await page.locator('#ss-add').count(), 0);
    await shot('read-only');
    await page.click('#ss-allow');
    await page.check('#ss-form [name=config]');
    await next();
    await said('Changes are allowed on this controller.');
    await shot('access');

    // A new network, with a passphrase that is never shown again.
    await topic('wlans');
    await shot('networks');
    await page.click('#ss-add');
    await page.fill('[name=ssid]', 'Visitors');
    await next();
    await said('Give the network a Wi-Fi password.');
    await page.fill('[name=key]', 'only for this lab');
    await shot('network-form');
    await next();
    await page.waitForSelector('#ss-pane .pc-changes');
    assert(!(await page.innerHTML('#ss-pane')).includes('only for this lab'));
    // Back keeps what was typed.
    await page.click('#ss-back');
    assert.equal(await page.inputValue('[name=ssid]'), 'Visitors');
    await next();
    assert.match(await apply('network-review'), /Visitors/);
    await row('Visitors').waitFor();
    await shot('network-added');
    assert.equal((await box()).lists['wlan-cfg-entry'].find(x => x['profile-name'] === 'Visitors').psk, 'only for this lab');

    // Onto the air: the policy tag of two access points.
    await topic('policy_tags');
    await row('floor').locator('[data-edit]').click();
    await page.click('#ss-rule');
    await page.locator('.ws-pair').last().locator('[name=wlan]').selectOption('Visitors');
    await page.locator('.ws-pair').last().locator('[name=policy]').selectOption('visitors');
    await shot('tag-form');
    await next();
    await apply('tag-review');
    await row('floor').getByText('Visitors').waitFor();

    // Security of a network with devices on it: counted, confirmed, and put back when refused.
    await topic('wlans');
    await row('Guest').locator('[data-edit]').click();
    await page.selectOption('[name=security]', 'psk23');
    await next();
    await apply('security-review');
    await page.locator('#ss-pane .pc-note.ok').waitFor();
    await fetch(origin+'/refuse/dense-5', {method:'POST'});
    await topic('rf_profiles');
    await row('dense-5').locator('[data-edit]').click();
    await page.fill('[name=power_max]', '17');
    await next();
    await apply();
    await page.locator('#ss-pane .pc-note.failed').waitFor();
    await shot('refused');

    // Access points: name and channel, tags, restart.
    await topic('aps');
    await shot('access-points');
    await row('AP-North-1').locator('[data-edit]').click();
    await page.fill('[name=location]', 'North wing, desk 4');
    await page.locator('[data-slot="1"] [name=channel]').selectOption('44');
    await shot('ap-form');
    await next();
    await apply('ap-review');
    await row('North wing, desk 4').waitFor();
    await row('AP-North-2').locator('[data-tags]').click();
    await page.selectOption('[name=rf_tag]', 'dense');
    await shot('ap-tags');
    await next();
    await apply('ap-tags-review');
    await page.locator('#ss-pane .pc-note.ok').waitFor();
    await topic('aps');
    await row('Attic').locator('[data-restart]').click();
    await apply('restart-review');
    await page.locator('#ss-pane .pc-note.ok').waitFor();
    assert.equal((await box()).restarted.length, 1);

    // Every other form opens and closes, and a phone fits it.
    for (const [name, wide] of [['policies'],['site_tags'],['rf_tags'],['wlans']]) {
      await topic(name);
      await page.click('#ss-add');
      await page.waitForSelector('#ss-form');
      await shot('add-'+name);
      await page.click('#ss-back');
    }
    await page.setViewportSize({width:390, height:844});
    await topic('aps');
    await shot('phone');
    assert(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth));
    await page.setViewportSize({width:1376, height:900});

    // With a second administrator the change waits.
    await fetch(origin+'/approvals', {method:'POST'});
    await page.evaluate(id => wirelessSetup.open(devices.find(d => d.id === id), 'wlans'), uid);
    await row('Lab').locator('[data-remove]').click();
    const {sent} = await box();
    await page.waitForSelector('#ss-pane .pc-changes');
    assert.equal(await page.innerText('#ss-next'), 'Send for approval');
    await apply();
    await page.locator('#ss-pane .pc-note.ok').waitFor();
    await shot('approval');
    assert.equal((await box()).sent, sent);

    // The device page has the button.
    await page.click('#ss-again');
    await page.keyboard.press('Escape');
    await page.evaluate(id => inspect(id), uid);
    await page.locator('#wireless-config').waitFor();
    await shot('device');
    await page.click('#wireless-config');
    await said('A network is on the air where a policy tag has it.');
    await page.keyboard.press('Escape');
    // The panel of an access point opens on that one.
    await page.evaluate(id => { const b = document.createElement('button'); b.dataset.ap = devices[0].latest.access_points[0].id; b.dataset.controller = id; document.querySelector('#detail').append(b); b.click() }, uid);
    await page.locator('#ap-config').waitFor();
    await shot('ap-panel');
    await page.click('#ap-config');
    await page.waitForSelector('#ss-find');
    await shot('ap-found');
    assert.deepEqual(errors, []);
    console.log('Configure on a Catalyst 9800: ok');
  } catch (e) {
    await browser?.contexts()[0]?.pages()[0]?.screenshot({path:'/tmp/wifi-fail.png'}).catch(() => {});
    throw e;
  } finally {
    await browser?.close();
    if (origin) await fetch(origin+'/quit', {method:'POST'}).catch(() => {});
    proc.kill();
  }
})().catch(e => { console.error(e); process.exitCode = 1 });
