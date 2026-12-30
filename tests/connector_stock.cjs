// Run in the repository root. A box is taken into stock, assigned to a site by its serial
// number, joins by itself, and is later swapped for another one and blocked.
const {chromium} = require('playwright');
const {spawn} = require('node:child_process');
const {once} = require('node:events');
const {randomUUID} = require('node:crypto');
const {createInterface} = require('node:readline');
const assert = require('node:assert/strict');

const server = `
import asyncio, json, os, socket, tempfile
import uvicorn
from fastapi import FastAPI
with tempfile.TemporaryDirectory() as tmp:
    os.environ.update(STATE=tmp,LOCAL_HTTP="1",DATABASE_URL="sqlite:///"+tmp+"/stock.db",MANAGEMENT_CIDRS="192.0.2.0/24",
        STRATUM_KEY="",STRATUM_PUBLIC_URL="",STRATUM_REQUIRE_MFA="off",STRATUM_ACCESS_TEAM="",CONNECTOR_KEY_STORE="file",
        CONNECTOR_HOST="hub.example.net",CONNECTOR_TUNNEL="0")
    import api, connector_hub, connector_keys, connector_pki, connectors, db
    db.init()
    connector_pki.hub_folder()
    (connector_pki.root()/"enrollment").write_text("hub.example.net")
    with db.engine.begin() as c:
        db.run(c,"INSERT INTO users(name,digest,role) VALUES ('operator',:pw,'admin')",pw=db.digest(os.environ.pop("TEST_PASSWORD")))
        db.run(c,"UPDATE organizations SET networks='192.0.2.0/24' WHERE id='default'")
        db.run(c,"INSERT INTO sites(tenant,name,networks) VALUES ('default','Plant','192.0.2.0/25')")
        db.run(c,"INSERT INTO hub_status(name,certificate_expires,updated) VALUES('hub',:x,:x)",x=db.now()+9999999)
    keys={}
    app=FastAPI()
    app.mount("/console",api.app)
    # A box: it only ever shows its own key, as connector_enroll.claim does.
    @app.post("/box/{name}/code")
    def code(name: str):
        keys[name]=connector_keys.generate()
        return connector_keys.claim_code(keys[name].public_key())
    @app.post("/box/{name}/join")
    async def join(name: str):
        sent=[]
        class Link:
            async def recv(self): return json.dumps({"claim":True,"csr":connector_keys.request(keys[name])})
            async def send(self,data): sent.append(json.loads(data))
        await connector_hub.grant(Link())
        if "cert" not in sent[0]: return sent[0]
        from cryptography import x509
        from cryptography.hazmat.primitives import hashes
        keys[name+"-cert"]=x509.load_pem_x509_certificate(sent[0]["cert"].encode()).fingerprint(hashes.SHA256()).hex()
        return call(name)
    @app.post("/box/{name}/call")
    def call(name: str):
        try: identity=connectors.authenticate(keys[name+"-cert"],"",db.now()+3888000)
        except PermissionError: return "refused"
        with db.engine.begin() as c: db.run(c,"UPDATE site_connectors SET lan_address='192.0.2.9' WHERE id=:i",i=identity["uid"])
        return "connected"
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
    const box = async (name,what) => (await fetch(`${origin}/box/${name}/${what}`,{method:'POST'})).json();
    browser = await chromium.launch({channel:process.env.TEST_BROWSER, headless:true});
    const page = await browser.newPage({viewport:{width:1376, height:900}});
    page.setDefaultTimeout(12000);
    const errors = [];
    page.on('pageerror', e => errors.push(e.message));
    const shot = async name => { if (!process.env.TEST_SHOTS) return; await page.waitForTimeout(500); await page.screenshot({path:`${process.env.TEST_SHOTS}/${name}.png`}) };
    await page.goto(origin+'/console/');
    await page.waitForSelector('#connection.ready');
    await page.fill('#username', 'operator');
    await page.fill('#password', password);
    await page.click('#enter');
    await page.click('#release-notes[open] footer button');
    const go = name => page.evaluate(n => document.querySelector(`nav [data-page="${n}"]`).click(), name);
    await go('connector-stock');
    const stock = page.locator('#connector-stock');
    await stock.getByText('No relays in stock').waitFor();

    const take = async (name,note) => {
      const code = await box(name,'code');
      await stock.getByRole('button',{name:'Take in a relay'}).click();
      await page.fill('#editor [name=claim]', code.toLowerCase());
      await page.fill('#editor [name=note]', note);
      await page.click('#apply');
      const serial = await page.locator('.stock-number').textContent();
      assert.match(serial, /^ST-.{4}-.{4}$/);
      await shot('taken-in');
      await page.click('#apply');
      return serial;
    };
    const first = await take('one','Shelf 1');
    assert.equal((await box('one','join')).serial, first);
    await shot('in-stock');

    // To the site by its number.
    await stock.getByRole('button',{name:'Assign to a site '+first}).click();
    await shot('assign');
    await page.click('#apply');
    await stock.getByText('On its way').waitFor();
    assert.equal(await box('one','join'), 'connected');
    await go('connectors');
    await page.locator('.connectors-page .badge.online',{hasText:'Connected'}).waitFor();
    await go('connector-stock');
    await stock.getByText('No relays in stock').waitFor();

    // A copy of its first key asks again: refused, and the site's window says so.
    assert.equal((await box('one','join')).waiting, true);

    // A second one is offered in the site's own window too.
    const second = await take('two','Shelf 2');
    await stock.getByText('Shelf 2').waitFor();
    await go('connectors');
    await page.locator('.connectors-page [data-manage]').first().click();
    await page.click('#relay-kinds [data-relay=iso]');
    await page.locator('#stock-serial option',{hasText:second}).waitFor({state:'attached'});
    await page.locator('#connector-list').getByText('Key was copied').waitFor();
    await shot('site-window');

    // Swap: the old one goes on until the new one is there, then it is refused.
    await page.locator('#connector-list [data-swap]').click();
    assert.equal(await page.locator('#editor [name=with]').inputValue(), second);
    assert.equal(await page.locator('#editor [name=old]').inputValue(), 'later');
    assert.equal(await page.locator('#editor [name=claim]').isVisible(), false);
    await shot('swap');
    await page.click('#apply');
    await page.locator('#connector-list').getByText('Being swapped').waitFor();
    assert.match(await page.locator('#swap-left').textContent(), /192\.0\.2\.9/);
    await shot('being-swapped');
    assert.equal(await box('one','call'), 'connected');
    assert.equal(await box('two','join'), 'connected');
    assert.equal(await box('one','call'), 'refused');
    await page.locator('#connector-list').getByText('Being swapped').waitFor({state:'detached'});
    await page.locator('#connector-list').getByText('Serial number '+second).waitFor();
    assert.equal(await page.locator('#connector-list article').count(), 1);
    assert.equal(await page.locator('#connector-list strong').first().textContent(), 'relay-01');

    // Now by a computer with a setup code, at once.
    await page.locator('#connector-list [data-swap]').click();
    await page.selectOption('#editor [name=with]','code');
    await page.selectOption('#editor [name=old]','now');
    await page.click('#apply');
    await page.locator('#connector-install, #connector-code').first().waitFor();
    assert.equal(await box('two','call'), 'refused');
    await page.locator('#connectors [data-close]').first().click();
    await go('connector-stock');
    await stock.locator('summary').click();
    await shot('menu');
    await stock.getByText(first).first().waitFor();
    await stock.getByText('Refused').nth(1).waitFor();
    await shot('blocked');
    await page.setViewportSize({width:390,height:844});
    assert.ok(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth), 'The page is wider than a phone');
    await stock.scrollIntoViewIfNeeded();
    await shot('phone');
    assert.deepEqual(errors, []);
    console.log('Boxes in stock: taken in, assigned, joined, swapped and blocked');
  } finally {
    await browser?.close();
    if (origin) await fetch(origin+'/quit',{method:'POST'}).catch(()=>{});
    proc.kill();
  }
})().catch(error => { console.error(error); process.exit(1) });
