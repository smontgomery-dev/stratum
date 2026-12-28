// Run in the repository root. Overview > Stratum Sensors says what each sensor's update
// waits for, and its Update button asks for one.
const {chromium} = require('playwright');
const {spawn} = require('node:child_process');
const {once} = require('node:events');
const {randomUUID} = require('node:crypto');
const {createInterface} = require('node:readline');
const assert = require('node:assert/strict');

const server = `
import os, socket, tempfile
import uvicorn
from fastapi import FastAPI
with tempfile.TemporaryDirectory() as tmp:
    os.environ.update(STATE=tmp,LOCAL_HTTP="1",DATABASE_URL="sqlite:///"+tmp+"/agents.db",MANAGEMENT_CIDRS="192.0.2.0/24",
        STRATUM_KEY="",STRATUM_PUBLIC_URL="",STRATUM_REQUIRE_MFA="off",STRATUM_ACCESS_TEAM="")
    import api, connector_updates, db, outer_release
    db.init()
    with db.engine.begin() as c:
        db.run(c,"INSERT INTO users(name,digest,role) VALUES ('operator',:pw,'admin')",pw=db.digest(os.environ.pop("TEST_PASSWORD")))
        db.run(c,"INSERT INTO sites(tenant,name) VALUES ('default','Lab')")
        db.run(c,"INSERT INTO remote_sites(tenant,site) VALUES ('default','Lab')")
        goal=connector_updates.connector_release.version(2)
        wanted=outer_release.target("windows")
        rows=[("old","behind",None,0),("app","installer",None,0),("new","current",wanted,1)]
        for i,(uid,name,outer,updater) in enumerate(rows):
            db.run(c,"INSERT INTO site_connectors(id,tenant,site,name,code_hash,expires,certificate,session_id,last_seen,runtime_kind,runtime_api,can_update,rejected,code_version,code_mode,outer_version,outer_updater) VALUES (:i,'default','Lab',:n,:i,:t,:i,:i,:t,'windows',2,1,'[]',:v,'current',:o,:u)",
                i=uid,n=name,t=db.now()+3600,v="0"*64 if uid=="old" else goal,o=outer,u=updater)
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

(async () => {
  const password = randomUUID();
  const proc = spawn(process.env.TEST_PYTHON || 'python', ['-c', server],
    {stdio:['ignore','pipe','inherit'], env:{...process.env, TEST_PASSWORD:password}});
  let browser, origin;
  try {
    const [port] = await Promise.race([once(createInterface({input:proc.stdout}), 'line'), once(proc, 'exit').then(() => { throw Error('Server exited') })]);
    origin = 'http://127.0.0.1:'+Number(port);
    browser = await chromium.launch({channel:process.env.TEST_BROWSER, headless:true});
    const page = await browser.newPage({viewport:{width:1376, height:850}});
    page.setDefaultTimeout(12000);
    const errors = [];
    page.on('pageerror', e => errors.push(e.message));
    await page.goto(origin+'/console/');
    await page.waitForSelector('#connection.ready');
    await page.fill('#username', 'operator');
    await page.fill('#password', password);
    await page.click('#enter');
    await page.click('#release-notes[open] footer button');
    await page.evaluate(() => { const s = document.querySelector('#site'); s.value = 'Lab'; s.dispatchEvent(new Event('change',{bubbles:true})) });
    await page.evaluate(() => document.querySelector('button[data-page=connector-updates]').click());
    const shot = name => process.env.SENSOR_SCREENSHOTS && page.screenshot({path:process.env.SENSOR_SCREENSHOTS+'/'+name+'.png', animations:'disabled'});
    const row = name => page.locator('.connectors-page tr', {hasText:name});
    const button = name => row(name).locator('[data-update]');

    await row('behind').getByText('Update queued').waitFor();
    assert.equal(await button('behind').innerText(), 'Update');
    await row('installer').getByText('Run the new installer once on this computer').waitFor();
    assert.equal(await button('installer').count(), 0);
    assert.equal(await button('current').count(), 0);
    await shot('sensors');

    // A refused request says why and can be tried again.
    await page.route('**/connectors/old/update', r => r.fulfill({status:503, contentType:'application/json', body:'{"detail":"Not now."}'}), {times:1});
    await button('behind').click();
    await page.locator('#sensor-update-error', {hasText:'Not now.'}).waitFor();
    await button('behind').click();
    await row('behind').getByText('Patch requested').waitFor();
    assert.equal(await button('behind').count(), 0);
    assert.deepEqual(errors, []);
    console.log('Stratum Sensor updates: passed');
  } finally {
    await browser?.close();
    if (origin) await fetch(origin+'/quit', {method:'POST'}).catch(() => {});
    proc.kill();
  }
})().catch(err => { console.error(err); process.exitCode = 1 });
