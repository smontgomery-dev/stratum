// Run in the repository root. The DHCP/DNS agents window follows an agent that pairs
// and reports, without losing a name that is being typed.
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
    import api, client_identity, db
    db.init()
    client_identity._connectors=lambda c,tenant,site: [{"name":"site-1","address":"192.0.2.30","fingerprint":None}]
    with db.engine.begin() as c:
        db.run(c,"INSERT INTO users(name,digest,role) VALUES ('operator',:pw,'admin')",pw=db.digest(os.environ.pop("TEST_PASSWORD")))
        db.run(c,"INSERT INTO sites(tenant,name) VALUES ('default','Lab')")
    app=FastAPI()
    app.mount("/console",api.app)
    @app.post("/agent/{step}")
    def agent(step):
        sets={"pair":"paired=:t,pair_expires=NULL,hostname='DC01'","report":"last_seen=:t,leases=42"}[step]
        with db.engine.begin() as c:
            db.run(c,"UPDATE dhcp_servers SET "+sets+" WHERE name='dc01'",t=db.now())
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
    let reads = 0;
    page.on('pageerror', e => errors.push(e.message));
    page.on('request', r => { if (r.method() === 'GET' && r.url().includes('/dhcp-servers')) reads++ });
    const agent = step => fetch(origin+'/agent/'+step, {method:'POST'});
    await page.goto(origin+'/console/');
    await page.waitForSelector('#connection.ready');
    await page.fill('#username', 'operator');
    await page.fill('#password', password);
    await page.click('#enter');
    await page.click('#release-notes[open] footer button');
    await page.evaluate(() => { clientDetail.manage('Lab') });
    const body = page.locator('#dhcp-servers-body');
    const shot = name => process.env.AGENT_SCREENSHOTS && page.screenshot({path:process.env.AGENT_SCREENSHOTS+'/'+name+'.png', animations:'disabled'});

    await page.fill('#dhcp-add input[name=name]', 'dc01');
    await page.click('#dhcp-add button[type=submit]');
    await body.getByText('Waiting for setup').waitFor();
    await body.getByText('Show the setup code').click();
    await page.waitForTimeout(6000); // one read later the open setup code is still there
    assert(await body.locator('details[open] input').isVisible());
    await shot('waiting');

    await agent('pair');
    await body.getByText('dc01 is paired').waitFor();
    await body.getByText('Paired, waiting for its first report').waitFor();
    assert.equal(await body.locator('details').count(), 0);
    await shot('paired');

    // A name being typed survives the refresh that shows the first report.
    await page.fill('#dhcp-add input[name=name]', 'dc0');
    await agent('report');
    await body.getByText('Reporting', {exact:true}).waitFor();
    await body.getByText('42 leases').waitFor();
    await page.keyboard.type('2');
    assert.equal(await page.inputValue('#dhcp-add input[name=name]'), 'dc02');
    await shot('reporting');

    // A closed window reads nothing.
    await page.keyboard.press('Escape');
    await page.waitForFunction(() => !document.querySelector('#dhcp-servers').open);
    const before = reads;
    await page.waitForTimeout(6000);
    assert.equal(reads, before);
    assert.deepEqual(errors, []);
    console.log('DHCP/DNS agents window: passed');
  } finally {
    await browser?.close();
    if (origin) await fetch(origin+'/quit', {method:'POST'}).catch(() => {});
    proc.kill();
  }
})().catch(err => { console.error(err); process.exitCode = 1 });
