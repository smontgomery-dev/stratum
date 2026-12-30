// Run in the repository root. Adding a Stratum Relay: one choice of three (installer, Linux,
// Windows), only the steps of that one, and the same three under Download and in the wizard.
// The server only issues codes. The 3 GB image is never fetched: box_image is replaced.
const {chromium} = require('playwright');
const {spawn} = require('node:child_process');
const {once} = require('node:events');
const {randomUUID} = require('node:crypto');
const {createInterface} = require('node:readline');
const assert = require('node:assert/strict');

const server = `
import os, socket, tempfile
import uvicorn
from fastapi import FastAPI, Response
with tempfile.TemporaryDirectory() as tmp:
    os.environ.update(STATE=tmp,LOCAL_HTTP="1",DATABASE_URL="sqlite:///"+tmp+"/relay.db",MANAGEMENT_CIDRS="192.0.2.0/24",
        STRATUM_KEY="",STRATUM_PUBLIC_URL="",STRATUM_REQUIRE_MFA="off",STRATUM_ACCESS_TEAM="",CONNECTOR_KEY_STORE="file",
        CONNECTOR_HOST="hub.example.net")
    import api, box_image, connector_keys, connector_pki, db
    db.init()
    connector_pki.hub_folder()
    (connector_pki.root()/"enrollment").write_text("hub.example.net")
    with db.engine.begin() as c:
        db.run(c,"INSERT INTO users(name,digest,role) VALUES ('operator',:pw,'admin')",pw=db.digest(os.environ.pop("TEST_PASSWORD")))
        db.run(c,"UPDATE organizations SET networks='192.0.2.0/24' WHERE id='default'")
        db.run(c,"INSERT INTO sites(tenant,name,networks) VALUES ('default','Plant','192.0.2.0/25')")
        db.run(c,"INSERT INTO hub_status(name,certificate_expires,updated) VALUES('hub',:x,:x)",x=db.now()+9999999)
    def image(kind): return "stratum-"+("vrelay" if kind=="virtual" else "relay")+"-ubuntu-99.04.iso"
    async def check(kind): return {"name":image(kind),"size":3100000000}
    async def download(request,kind):
        return Response(b"iso",headers={"Content-Disposition":'attachment; filename="'+image(kind)+'"'})
    box_image.check,box_image.download=check,download
    app=FastAPI()
    app.mount("/console",api.app)
    @app.post("/claim-code")
    def code(): return connector_keys.claim_code(connector_keys.generate().public_key())
    sock=socket.socket()
    sock.bind(("127.0.0.1",0))
    service=uvicorn.Server(uvicorn.Config(app,log_level="error"))
    @app.post("/quit")
    def stop(): service.should_exit=True
    print(sock.getsockname()[1],flush=True)
    service.run(sockets=[sock])
    db.engine.dispose()
`;

// tunnel: the hub has a public certificate, so one Linux line fits every site.
async function run(browser, tunnel) {
  const password = randomUUID();
  const proc = spawn(process.env.TEST_PYTHON || 'python', ['-c', server],
    {stdio:['ignore','pipe','inherit'], env:{...process.env, TEST_PASSWORD:password, CONNECTOR_TUNNEL:tunnel ? '1' : '0'}});
  let origin, page;
  try {
    const [port] = await Promise.race([once(createInterface({input:proc.stdout}), 'line'), once(proc, 'exit').then(() => { throw Error('Server exited') })]);
    origin = 'http://127.0.0.1:'+Number(port);
    page = await browser.newPage({viewport:{width:1376, height:1100}});
    page.setDefaultTimeout(12000);
    const errors = [];
    page.on('pageerror', e => errors.push(e.message));
    page.on('dialog', d => d.accept());
    const file = kind => `stratum-${kind==='virtual' ? 'vrelay' : 'relay'}-ubuntu-99.04.iso`;
    const iso = async (click,kind) => {
      const got = page.waitForEvent('download');
      await click();
      assert.equal((await got).suggestedFilename(), file(kind));
    };
    const shot = async (name,what) => {
      if (!process.env.TEST_SHOTS || !tunnel) return;
      await page.waitForTimeout(500);
      await (what ? page.locator(what) : page).screenshot({path:`${process.env.TEST_SHOTS}/${name}.png`});
    };
    const see = async (selector,visible=true) => assert.equal(await page.isVisible(selector), visible, selector);
    const fits = async selector => assert.ok(await page.locator(selector).evaluate(el => el.scrollWidth <= el.clientWidth+1), selector+' scrolls sideways');
    await page.goto(origin+'/console/');
    await page.waitForSelector('#connection.ready');
    await page.fill('#username', 'operator');
    await page.fill('#password', password);
    await page.click('#enter');
    await page.click('#release-notes[open] footer button');
    await page.evaluate(() => document.querySelector('nav [data-page=connectors]').click());

    // Download: the same three, with both installers.
    await page.click('#org-downloads');
    await page.waitForSelector('#connector-downloads:not([hidden])');
    assert.deepEqual(await page.locator('#connector-downloads article b').allTextContents(), ['Installer (ISO)','Linux','Windows']);
    await shot('downloads','#downloads');
    for (const kind of ['physical','virtual']) await iso(() => page.click(`#downloads [data-box-image=${kind}]`), kind);
    assert.match(await page.innerText('#download-iso-help'), /vrelay.*3\.1 GB.*started/);
    await see('#download-linux-line', tunnel);
    if (tunnel) assert.equal(await page.inputValue('#download-linux-line'), 'wget -qO- https://hub.example.net/stratum/site/linux.sh | sudo sh');
    await see('#box-kit', false);
    await page.click('#connector-downloads summary');
    await see('#box-kit');
    await see('#download-agent-msi');
    await fits('#downloads');
    await page.click('#downloads [data-close]');

    // A site: nothing but the question first, then the steps of what was chosen.
    await page.click('#create');
    await page.waitForSelector('#relay-kinds');
    await see('#relay-iso', false);
    await see('#pair-connector', false);
    await shot('add-start','#connectors');
    await page.click('[data-relay=iso]');
    await see('#pair-connector', false);
    await see('[data-for=physical]');
    await see('[data-for=virtual]', false);
    await shot('add-iso-mini-pc','#connectors');
    await iso(() => page.click('#box-image'), 'physical');
    await page.click('#iso-kind [data-kind=virtual]');
    await see('[data-for=physical]', false);
    await see('[data-for=virtual]');
    await see('#box-image-help', false);
    await iso(() => page.click('#box-image'), 'virtual');
    await shot('add-iso-virtual','#connectors');
    // The window refreshes every 4 seconds. The choice stays.
    await page.waitForResponse(r => r.url().includes('connectors?site='));
    await page.waitForTimeout(200);
    await see('[data-for=virtual]');

    const issue = async (way,name) => {
      await page.click(`[data-relay=${way}]`);
      await see('#relay-iso', false);
      await page.fill('#connector-name', name);
      await shot('add-'+way,'#connectors');
      await page.click('#issue-code');
      await page.waitForSelector('#connector-install:not([hidden])');
      await page.waitForSelector('#add-relay', {state:'hidden'});
      await shot('steps-'+way,'#connectors');
    };
    const cancel = async () => {
      await page.click('[data-forget]');
      await page.waitForSelector('#add-relay:not([hidden])');
      await see('#connector-install', false);
    };
    await issue('windows','plant-win');
    await see('#install-msi');
    await see('#install-linux', false);
    await see('#install-docker', false);
    assert.match(await page.inputValue('#setup-code'), /hub\.example\.net /);
    await cancel();
    await issue('linux','plant-lin');
    await see('#install-msi', false);
    // Without a public certificate the line carries the code, so there is no code to copy.
    await see('#setup-code', tunnel);
    await see('#step-paste', tunnel);
    for (const id of ['#install-linux','#install-docker'])
      assert.match(await page.inputValue(id), tunnel ? /^wget -qO- https:\/\/hub\.example\.net\S+ \| sudo sh$/ : /hub\.example\.net \S{43}\./);
    await cancel();

    // The claim code of an installed one.
    const claim = await (await fetch(origin+'/claim-code',{method:'POST'})).json();
    await page.click('[data-relay=iso]');
    await page.fill('#claim-code', claim);
    await page.click('#claim-box button');
    await page.locator('#connector-list').getByText('Waiting for the relay with code '+claim).waitFor();
    await see('#relay-iso', false);
    assert.equal(await page.innerText('#add-relay-title'), 'Add a backup Stratum Relay');
    await page.setViewportSize({width:390, height:844});
    for (const way of ['iso','linux','windows']) { await page.click(`[data-relay=${way}]`); await fits('#connectors') }
    for (const tile of await page.locator('#relay-kinds button').all()) assert.ok(await tile.evaluate(el => el.scrollWidth <= el.clientWidth+1), 'A choice does not fit a phone');
    await page.click('[data-relay=iso]');
    await page.locator('#add-relay').scrollIntoViewIfNeeded();
    await shot('phone');
    await page.setViewportSize({width:1376, height:1100});
    await page.click('#connectors [data-close]');

    // The wizard offers the same three.
    await page.evaluate(() => document.querySelector('[data-workflow=connector]').click());
    await page.fill('#guide [name=name]', 'plant-wizard');
    await page.click('#guide footer .primary');
    await page.waitForSelector('#guide [name=os]');
    assert.deepEqual(await page.locator('#guide [name=os]').evaluateAll(all => all.map(b => b.value)), ['iso','linux','app']);
    await shot('wizard-choice','#guide');
    await page.click('#guide footer .primary');
    await iso(() => page.click('#guide [data-iso=virtual]'), 'virtual');
    await shot('wizard-iso','#guide');
    const other = await (await fetch(origin+'/claim-code',{method:'POST'})).json();
    await page.fill('#guide [name=claim]', other);
    await page.click('#guide footer .primary');
    await page.waitForSelector('#wizard-wait');
    assert.equal(await page.inputValue('#wizard-code'), other);
    assert.deepEqual(errors, []);
  } finally {
    await page?.close();
    if (origin) await fetch(origin+'/quit',{method:'POST'}).catch(()=>{});
    proc.kill();
  }
}

(async () => {
  const browser = await chromium.launch({channel:process.env.TEST_BROWSER, headless:true});
  try {
    await run(browser, true);
    await run(browser, false);
    console.log('Adding a relay: installer, Linux and Windows, in the window, under Download and in the wizard');
  } finally { await browser.close() }
})().catch(error => { console.error(error); process.exit(1) });
