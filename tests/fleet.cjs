// Run in the repository root. Overview > Stratum Sensors > All sites: every sensor in one
// list, and the test group that takes updates before the other sites.
const {chromium} = require('playwright');
const {spawn} = require('node:child_process');
const {once} = require('node:events');
const {randomUUID} = require('node:crypto');
const {createInterface} = require('node:readline');
const assert = require('node:assert/strict');

const server = `
import json, os, socket, tempfile
import uvicorn
from fastapi import FastAPI
with tempfile.TemporaryDirectory() as tmp:
    os.environ.update(STATE=tmp,LOCAL_HTTP="1",DATABASE_URL="sqlite:///"+tmp+"/agents.db",MANAGEMENT_CIDRS="192.0.2.0/24",
        STRATUM_KEY="",STRATUM_PUBLIC_URL="",STRATUM_REQUIRE_MFA="off",STRATUM_ACCESS_TEAM="")
    import api, connector_updates, db, outer_release
    db.init()
    with db.engine.begin() as c:
        db.run(c,"INSERT INTO users(name,digest,role) VALUES ('operator',:pw,'admin')",pw=db.digest(os.environ.pop("TEST_PASSWORD")))
        goal=connector_updates.connector_release.version(2)
        db.run(c,"INSERT INTO connector_releases(version,label,created) VALUES(:v,'2026.12.26.7',1)",v="0"*64)
        t=db.now()
        rows=[("Main office","office-box","ST-7K3F-9Q2M",goal,t-6*3600,t,41),("Main office","office-backup","ST-2HVN-4C8T",goal,t-5*3600,t,38),
            ("Harbor Dental","dental-box","ST-9PXW-3J6R","0"*64,None,t,57),("Oak Street Clinic","clinic-box","ST-5MDA-8W4K","0"*64,None,t,96),
            ("Riverside Law","law-box","ST-4TQE-6Z7Y","0"*64,None,t-7200,None),("Summit Dental","summit-box",None,"0"*64,None,t,33)]
        for i,(site,name,serial,code,since,seen,disk) in enumerate(rows):
            if name!="office-backup":
                db.run(c,"INSERT INTO sites(tenant,name) VALUES ('default',:s)",s=site)
                db.run(c,"INSERT INTO remote_sites(tenant,site,updates) VALUES ('default',:s,:u)",s=site,u="manual" if site=="Summit Dental" else "auto")
            db.run(c,"INSERT INTO site_connectors(id,tenant,site,name,serial,lan_address,code_hash,expires,certificate,session_id,last_seen,runtime_kind,runtime_api,can_update,rejected,code_version,code_mode,code_since,outer_version,outer_updater) VALUES (:i,'default',:s,:n,:sn,:a,:i,:x,:i,:i,:t,'native',2,1,'[]',:v,'current',:cs,:o,1)",
                i=name,s=site,n=name,sn=serial,a=f"10.20.{i}.5",x=t+3600,t=seen+600 if seen==t else seen,v=code,cs=since,o=outer_release.target("native"))
            if name in ('office-box','clinic-box'):
                db.run(c,"INSERT INTO box_status(connector,updated,facts) VALUES(:i,:t,:f)",i=name,t=t,f=json.dumps({"machine":"physical" if name=='office-box' else "virtual"}))
            if disk:
                part={"used":disk,"free":10**9,"total":10**11}
                words=[["disk-full","high","The disk is 96% full"]] if disk>95 else []
                db.run(c,"INSERT INTO connector_health VALUES(:i,:r,:p,:t)",i=name,t=t+600,p=json.dumps(words),
                    r=json.dumps({"cpu":{"now":12,"busy":10,"over":600,"cores":4},"memory":{"used":44},"disk":part,"spool":None,"clock_off":0}))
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
    page.on('dialog', d => d.accept());
    await page.evaluate(() => document.querySelector('button[data-page=connectors]').click());
    const shot = name => process.env.SENSOR_SCREENSHOTS && page.screenshot({path:process.env.SENSOR_SCREENSHOTS+'/'+name+'.png', animations:'disabled', fullPage:true});
    const go = name => page.evaluate(n => document.querySelector(`nav [data-page="${n}"]`).click(), name);
    const row = name => page.locator('.fleet-list tbody tr, .fleet-versions tbody tr', {hasText:name});
    const status = text => page.locator('.fleet-rollout .badge', {hasText:text}).waitFor();

    // The page shows the sensors of every site, and stays after a reload.
    await row('ST-7K3F-9Q2M').waitFor();
    assert.equal(await page.locator('.fleet-list tbody tr').count(), 6);
    await row('clinic-box').getByText('Virtual machine').waitFor();
    await page.reload();
    await row('ST-7K3F-9Q2M').waitFor();

    // One search for serial number, site, name and version.
    await page.fill('#fleet-find', 'oak 96%');
    assert.deepEqual(await page.locator('.fleet-list tbody tr:visible td:nth-child(2) button').allInnerTexts(), ['clinic-box']);
    await page.fill('#fleet-find', 'nothing like it');
    await page.locator('#fleet-none').waitFor();
    await page.fill('#fleet-find', '');

    await shot('relays');

    // What is wrong stands above the list, and leads to the sensor.
    assert.ok(await page.evaluate(() => document.querySelector('.fleet-problems').compareDocumentPosition(document.querySelector('.fleet-list')) & 4));
    await page.locator('.fleet-problems li').first().waitFor();

    // Updates has a page of its own. The office becomes the test group. Its sensors run the release for six hours already.
    await go('connector-updates');
    await status('No test group');
    await page.click('#fleet-group');
    await page.check('[data-test-site="Main office"]');
    await status('On trial');
    await row('dental-box').locator('[data-update][title*="test group"]').waitFor();
    await shot('fleet');
    await page.click('[data-rollout=hold]');
    await status('Held back');
    await page.click('[data-rollout=resume]');
    await status('On trial');
    // A shorter wait is over, so the release goes out.
    await page.selectOption('#rollout-wait', '4');
    await status('Going out');

    // A refused change says why, and the page shows what is true.
    await page.route('**/connectors/updates', r => r.fulfill({status:503, contentType:'application/json', body:'{"detail":"Not now."}'}), {times:1});
    await page.locator('[data-test-site="Harbor Dental"]').click();
    await page.locator('#sensor-update-error', {hasText:'Not now.'}).waitFor();
    assert.equal(await page.locator('[data-test-site="Harbor Dental"]').isChecked(), false);

    // One sensor is updated past the test group. Its page leads back to the list.
    await row('dental-box').locator('[data-update]').click();
    await row('dental-box').getByText('Patch requested').waitFor();
    await row('clinic-box').locator('[data-box]').click();
    await page.locator('.sensor-name h2', {hasText:'clinic-box'}).waitFor();
    await page.click('[data-back]');
    await row('clinic-box').waitFor();
    assert.match(page.url(), /#\/connectors(\?org=[^&]*)?$/);
    await row('dental-box').locator('[data-manage]').click();
    await page.locator('#connectors[open]', {hasText:'Harbor Dental'}).waitFor();
    await page.keyboard.press('Escape');
    await page.setViewportSize({width:390, height:844});
    await shot('fleet-phone');
    assert.ok(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth), 'wider than the phone');
    await page.setViewportSize({width:1376, height:850});
    // A new one asks for its site first.
    await page.click('#create');
    await page.selectOption('#guide [name=site]', 'Harbor Dental');
    await page.click('#guide footer button');
    await page.locator('#connectors[open]', {hasText:'Harbor Dental'}).waitFor();
    assert.deepEqual(errors, []);
    console.log('Stratum Sensor fleet: passed');
  } finally {
    await browser?.close();
    if (origin) await fetch(origin+'/quit', {method:'POST'}).catch(() => {});
    proc.kill();
  }
})().catch(err => { console.error(err); process.exitCode = 1 });
