// Run in the repository root. The page of one Stratum Relay: what happened to it, how long
// it was online, what it carries and which devices it hears.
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
        t=db.now()
        db.run(c,"INSERT INTO sites(tenant,name,networks) VALUES ('default','Harbor Dental','192.0.2.0/24')")
        db.run(c,"INSERT INTO remote_sites(tenant,site) VALUES ('default','Harbor Dental')")
        goal=connector_updates.connector_release.version(2)
        db.run(c,"INSERT INTO site_connectors(id,tenant,site,name,lan_address,code_hash,expires,certificate,session_id,last_seen,connected_at,last_result,results,relay_seen,runtime_kind,runtime_api,can_update,rejected,code_version,code_mode,outer_version,outer_updater,syslog_port,trap_port) VALUES ('box','default','Harbor Dental','dental-box','192.0.2.5','x',:x,'x','x',:x,:u,:t,8640,:x,'native',2,1,'[]',:v,'current',:o,1,514,162)",
            x=t+600,t=t,u=t-7000,v=goal,o=outer_release.target("native"))
        for uid,name,address in (("sw1","dental-sw-01","192.0.2.11"),("sw2","dental-sw-02","192.0.2.12"),("fw","dental-fw","192.0.2.1")):
            db.run(c,"INSERT INTO devices(id,name,address,platform,site,tenant,collector,latest,due,secret) VALUES(:i,:n,:a,'iosxe','Harbor Dental','default','local',:l,:d,'')",
                i=uid,n=name,a=address,d=t+600,l=json.dumps({"stamp":t,"status":"error" if uid=="sw2" else "online"}))
        def line(ago,kind,text,tone="",lasts=None):
            db.run(c,"INSERT INTO connector_log(connector,stamp,until,kind,tone,text) VALUES('box',:s,:u,:k,:o,:x)",s=t-ago,u=t-ago+lasts if lasts else None,k=kind,o=tone,x=text)
        line(12*86400,"first","Connected for the first time","good")
        line(5*86400,"away","Not connected","bad",5400)
        line(5*86400-5300,"restart","Its computer restarted")
        line(2*86400,"problem","The disk is 87% full","warn")
        line(86400,"solved","Back to normal: disk","good")
        line(40000,"update","Updated to 2026.12.28.4","good")
        line(7600,"away","Not connected","bad",600)
        db.run(c,"INSERT INTO connector_self(connector,run,began,reboot,journal,have) VALUES('box','r',:t,1,'j',400)",t=t-7000)
        own=[(9000,1,"connector","Still running.",{"memory_mb":61,"open_files":34}),(7700,2,"computer","eth0: link is down",{}),(7610,2,"stratum.event","Link unavailable. Check TCP 443, certificates and pairing. Retrying.",{"error":"TimeoutError","retry_seconds":4}),
            (7000,1,"stratum.event","Connected to Stratum Core.",{"transport":"signed channel"}),(900,2,"connector.devices","192.0.2.12 port 443 no longer answers (timeout).",{}),(60,3,"connector","<img src=x onerror=boom()> is only text",{"trouble":"ValueError at connector.py:12"})]
        own=[(8000+i*30,0,"connector",f"Older line {i}",{}) for i in range(260)]+own
        for n,(ago,level,source,text,fields) in enumerate(sorted(own,key=lambda o:-o[0]),1):
            db.run(c,"INSERT INTO connector_lines VALUES('box','j',:n,:s,:l,:o,'',:x,:f,:t)",n=n,s=t-ago,l=max(0,level-1),o=source,x=text,f=json.dumps(fields),t=t-60)
        db.run(c,"INSERT INTO site_connectors(id,tenant,site,name,code_hash,expires,certificate,last_seen,serial) VALUES ('old','default','Harbor Dental','dental-old','y',:x,'y',:s,'ST-7K3F-9Q2M')",x=t,s=t-50*86400)
        db.run(c,"INSERT INTO box_events(connector,id,stamp,received,kind,detail) VALUES('box','ab',:s,:s,'usb','Ultra Fit (0781:5583)')",s=t-90000)
        part={"used":41,"free":10**10,"total":10**11}
        db.run(c,"INSERT INTO connector_health VALUES('box',:r,'[]',:t)",t=t+600,r=json.dumps({"cpu":{"now":12,"busy":10,"over":600,"cores":4},"memory":part,"disk":part,"spool":None,"clock_off":0,"uptime":400000}))
        for i in range(144):
            b=t-t%600-i*600
            db.run(c,"INSERT INTO connector_traffic(tenant,site,connector,bucket,exchanges,bytes,syslog,traps,firewall,results) VALUES('default','Harbor Dental','box',:b,400,90000,:l,2,0,:p)",b=b,l=120+(i*37)%90+(500 if i==60 else 0),p=0 if i==12 else 60)
            db.run(c,"INSERT INTO connector_health_history VALUES('box',:b,:p,44,41)",b=b,p=10+(i*7)%13)
        def sender(a,n,last,refused=None,why=""):
            return {"address":a,"received":n,"refused":3 if refused else 0,"last":last,"last_refused":refused,"reason":why}
        def kind(senders,reasons={}):
            return {"received":sum(s["received"] for s in senders),"refused":3 if reasons else 0,"bytes":1,"last":t-20,"last_refused":t-60 if reasons else None,"reasons":reasons,"minutes":[4]*60,"missed":[],"senders":senders,"sender_count":len(senders)}
        kinds={"udp":kind([sender("192.0.2.11",5120,t-20),sender("192.0.2.12",840,t-9000),sender("192.0.2.1",48210,t-3)]+[sender(f"192.0.2.{n}",n,t-n*60) for n in range(60,72)]),
            "snmp":kind([sender("192.0.2.11",12,t-4000),sender("192.0.2.12",0,None,t-60,"SNMP unknown user")],{"SNMP unknown user":3})}
        db.run(c,"INSERT INTO connector_listeners(connector,report,heard,updated) VALUES('box',:r,'{}',:t)",t=t,
            r=json.dumps({"since":t-7000,"kinds":kinds,"ports":{"udp":{"port":514,"problem":""},"snmp":{"port":162,"problem":""}}}))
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
    await page.evaluate(() => document.querySelector('button[data-page=connectors]').click());
    const shot = name => process.env.SENSOR_SCREENSHOTS && page.screenshot({path:process.env.SENSOR_SCREENSHOTS+'/'+name+'.png', animations:'disabled', fullPage:true});

    // The list: what happened lately at any of them leads to the sensor.
    await page.locator('.sensor-log li', {hasText:'Not connected for 10 min'}).waitFor();
    await shot('lately');
    await page.locator('.sensor-log [data-box]').first().click();
    await page.locator('.sensor-name h2', {hasText:'dental-box'}).waitFor();

    assert.match(await page.locator('.sensor-online p').innerText(), /^99\.01% online, away 2 times/);
    assert.equal(await page.locator('.sensor-span i').count(), 2);
    await shot('status');
    const tab = name => page.locator('.sensor-tabs button', {hasText:name}).click();
    await tab('Activity');
    const log = page.locator('.sensor-log li');
    await log.first().waitFor();
    assert.match(await log.first().innerText(), /Not connected for 10 min/);
    await log.filter({hasText:'A USB device was plugged into the relay'}).filter({hasText:'Ultra Fit'}).waitFor();
    await shot('activity');

    // The tab is in the address, so a reload keeps it.
    await tab('Devices');
    await page.locator('.sensor-heard').waitFor();
    await page.reload();
    // A refused sender comes first, with what to do about it.
    const heard = page.locator('.sensor-heard tbody tr');
    await heard.first().waitFor();
    assert.match(await heard.first().innerText(), /dental-sw-02[\s\S]*SNMP traps refused[\s\S]*another name/);
    assert.equal(await heard.count(), 10);
    await page.click('[data-every]');
    await heard.nth(14).waitFor();
    await page.locator('.sensor-heard', {hasText:'Stratum reads 3 devices at this site. Not answering: dental-sw-02'}).waitFor();
    await page.click('[data-every]');
    await heard.nth(10).waitFor({state:'detached'});
    await shot('sensor');
    await page.setViewportSize({width:390, height:844});
    await shot('sensor-phone');
    assert.ok(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth), 'wider than the phone');
    await page.setViewportSize({width:1376, height:850});
    await page.locator('.sensor-heard tbody [data-device=fw]').click();
    await page.locator('#detail[open]', {hasText:'dental-fw'}).waitFor();
    await page.keyboard.press('Escape');

    // Its own log: what came just before an outage, warnings only, search, older lines.
    await tab('Activity');
    await page.locator('.sensor-log li', {hasText:'Not connected for 10 min'}).locator('[data-log-before]').click();
    const line = page.locator('.sensor-lines .sensor-log li');
    await line.first().waitFor();
    assert.match(await line.first().innerText(), /Connection to Stratum lost/);
    assert.match(await line.nth(1).innerText(), /Link unavailable[\s\S]*TimeoutError/);
    await line.filter({hasText:'eth0: link is down'}).filter({hasText:'Its computer'}).waitFor();
    await shot('log-before');
    await page.click('[data-newest]');
    await line.filter({hasText:'is only text'}).waitFor();
    await line.filter({hasText:'Connected to Stratum again'}).waitFor();
    assert.match(await line.first().innerText(), /<img src=x onerror=boom\(\)> is only text/);
    assert.equal(await page.locator('.sensor-lines img').count(), 0);
    await shot('log');
    const many = await line.count();
    await page.click('[data-older]');
    await line.filter({hasText:/Older line 259/}).waitFor();
    assert.ok(await line.count() > many);
    await page.selectOption('#line-level', 'warning');
    await line.nth(5).waitFor({state:'detached'});
    assert.equal(await line.count(), 4);
    await page.fill('#line-find', 'port 443');
    await line.nth(1).waitFor({state:'detached'});
    assert.equal(await page.evaluate(() => document.activeElement.id), 'line-find');
    const [file] = await Promise.all([page.waitForEvent('download'), page.click('.sensor-lines a[download]')]);
    assert.equal(file.suggestedFilename(), 'dental-box-log.txt');
    await page.fill('#line-find', '');
    await page.selectOption('#line-level', 'info');
    await line.nth(20).waitFor();
    await page.setViewportSize({width:390, height:844});
    await shot('log-phone');
    assert.ok(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth), 'wider than the phone');
    await page.setViewportSize({width:1376, height:850});

    // Start it again: the software or the whole computer, once.
    await page.click('[data-restart]');
    await page.locator('#manage[open]', {hasText:'It is the only Stratum Relay connected at Harbor Dental'}).waitFor();
    await page.selectOption('#manage [name=what]', 'computer');
    await page.locator('[data-computer]:not([hidden])').waitFor();
    await shot('restart');
    await page.click('#apply');
    await page.locator('#sensor-order', {hasText:'Asking it to restart the whole computer'}).waitFor();
    assert.ok(await page.locator('[data-restart]').isDisabled());

    // Everything that can be switched on for this site, with the dialogs of its own pages.
    await tab('Features');
    const feature = name => page.locator('.sensor-feature', {has:page.locator('h3', {hasText:name})});
    for (const name of ['DNS blocking','Threat lists for the firewall','Stratum Intake','Stratum Deception','Intrusion detection']) await feature(name).waitFor();
    await shot('features');
    await feature('Stratum Deception').getByRole('button', {name:'Add'}).click();
    await page.locator('#guide[open]', {hasText:'Add Stratum Deception'}).waitFor();
    await page.click('#guide footer button');
    await feature('Stratum Deception').getByRole('button', {name:'Turn off'}).waitFor();
    await page.setViewportSize({width:390, height:844});
    await shot('features-phone');
    assert.ok(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth), 'wider than the phone');
    await page.setViewportSize({width:1376, height:850});
    // What it found is on its own page, for this site.
    await feature('Stratum Deception').getByRole('button', {name:'See results'}).click();
    await page.locator('.decoy-site', {hasText:'Harbor Dental'}).waitFor();
    assert.equal(await page.locator('#site').inputValue(), 'Harbor Dental');
    // Remove: one that is away goes at once and is listed below, one that is connected
    // stops first.
    await page.evaluate(() => document.querySelector('button[data-page=connectors]').click());
    if (await page.locator('[data-back]').count()) await page.click('[data-back]');
    await page.locator('.sensor-old li', {hasText:'dental-old'}).waitFor();
    await shot('list');
    await page.locator('.sensor-old [data-remove]').click();
    await page.locator('#manage[open]', {hasText:'It is offline since'}).waitFor();
    assert.match(await page.locator('.removal-list').innerText(), /Another Stratum Relay at Harbor Dental takes over/);
    await page.check('#manage [name=block]');
    await shot('remove');
    await page.click('#apply');
    await page.locator('.sensor-old').waitFor({state:'detached'});
    await page.click('.sensor-gone > summary');
    await page.locator('.sensor-gone li', {hasText:'dental-old'}).filter({hasText:'Blocked'}).waitFor();
    await shot('gone');
    await page.locator('.fleet-list [data-box=box]').click();
    await page.click('[data-remove]');
    await page.locator('#manage[open]', {hasText:'It finishes its work, deletes its key and stops'}).waitFor();
    await page.locator('.removal-list', {hasText:'It is the last Stratum Relay at Harbor Dental. 3 devices there are not read any more.'}).waitFor();
    await page.setViewportSize({width:390, height:844});
    await shot('remove-phone');
    await page.setViewportSize({width:1376, height:850});
    await page.click('#apply');
    await page.locator('.sensor-page > .alert', {hasText:'It is being removed'}).waitFor();
    assert.equal(await page.locator('[data-remove]').count(), 0);
    assert.deepEqual(errors, []);
    console.log('Stratum Relay page: passed');
  } finally {
    await browser?.close();
    if (origin) await fetch(origin+'/quit', {method:'POST'}).catch(() => {});
    proc.kill();
  }
})().catch(err => { console.error(err); process.exitCode = 1 });
