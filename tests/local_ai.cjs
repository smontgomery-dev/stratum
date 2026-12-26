// Run in the repository root. All inference uses MockTransport on temporary state.
const {chromium} = require('playwright');
const {spawn} = require('node:child_process');
const {once} = require('node:events');
const {randomUUID} = require('node:crypto');
const {createInterface} = require('node:readline');
const assert = require('node:assert/strict');
const openMenus = require('./open_menus.cjs');

const server = `
import os, socket, tempfile
import uvicorn, httpx
from fastapi import FastAPI
with tempfile.TemporaryDirectory() as tmp:
    os.environ.update(STATE=tmp,LOCAL_HTTP="1",DATABASE_URL="sqlite:///"+tmp+"/ai.db",
        STRATUM_KEY="",STRATUM_PUBLIC_URL="",STRATUM_REQUIRE_MFA="off",STRATUM_ACCESS_TEAM="")
    import api, db, lan_ai
    db.init()
    with db.engine.begin() as c:
        db.run(c,"INSERT INTO users(name,digest,role) VALUES ('operator',:pw,'admin')",
            pw=db.digest(os.environ.pop('TEST_PASSWORD')))
        db.run(c,"INSERT INTO sites(tenant,name) VALUES ('default','North campus')")
        db.run(c,"INSERT INTO sites(tenant,name) VALUES ('default','Research lab')")
    def fake(request):
        if request.url.path == "/api/tags":
            return httpx.Response(200,json={"models":[{"name":"llama3.1:8b"},{"name":"qwen3:14b"}]})
        assert request.url.path == "/api/chat"
        return httpx.Response(200,json={"message":{"content":"## Site summary\\nNo operational data yet. <script>0</script>"}})
    lan_ai.TRANSPORT=httpx.MockTransport(fake)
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
    if (process.env.AI_SCREENSHOTS) {
      await page.mouse.move(2,2);
      await page.screenshot({path:process.env.AI_SCREENSHOTS+'/'+name+'.png',animations:'disabled'});
    }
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
    await page.goto(origin+'/console/');
    await page.waitForSelector('#connection.ready');
    await page.fill('#username','operator');
    await page.fill('#password',password);
    await page.click('#enter');
    await page.click('#release-notes[open] footer button');
    await page.click('nav [data-page=settings]');
    await page.click('[data-settings-tab=local-ai]');
    await page.fill('#local-ai-form [name=url]','http://10.0.0.50:11434');
    await page.click('#local-ai-discover');
    await page.click('#local-ai-suggestions button:first-child');
    await page.click('#local-ai-test');
    await page.getByText(/Model replied/).waitFor();
    await shot('discovery');
    await page.click('#local-ai-save');
    await page.waitForSelector('#local-ai-sites');
    await shot('settings');
    await page.setViewportSize({width:390,height:844});
    await shot('mobile');
    assert(await page.evaluate(()=>document.documentElement.scrollWidth <= innerWidth));
    await page.setViewportSize({width:1376,height:850});
    await page.click('#local-ai-sites');
    await page.waitForSelector('[data-site-ai="North campus"]');
    await page.click('nav [data-page=site]');
    await page.click('#directory [data-go="site-ai"]');
    await page.waitForSelector('#site-ai-form');
    assert.equal(await page.isChecked('#site-ai-form [name=enabled]'),false);
    await page.click('#ai-reviews');
    await page.click('[data-site-ai="North campus"]');
    await page.check('#site-ai-form [name=enabled]');
    await page.selectOption('#site-ai-form [name=schedule]','weekly');
    await shot('site');
    await page.click('#site-ai-form [type=submit]');
    await page.waitForSelector('[data-run="North campus"]');
    assert.equal(await page.locator('[data-run="Research lab"]').count(),0);
    await page.selectOption('#ai-task','incident');
    const download = page.waitForEvent('download');
    await page.click('[data-preview="North campus"]');
    assert.equal((await download).suggestedFilename(),'ai-review-North campus.json');
    await page.click('[data-run="North campus"]');
    await page.locator('[data-report]').first().waitFor();
    await page.getByText('Ready',{exact:true}).last().waitFor();
    await page.click('[data-report]');
    await page.locator('.ai-report').getByText(/No operational data/).waitFor();
    assert.equal(await page.locator('.ai-report script').count(),0);
    await shot('reviews');
    await page.click('[data-local-settings]');
    page.once('dialog',d=>d.accept());
    await page.click('#local-ai-pause');
    await page.getByText('AI requests paused.').waitFor();
    page.once('dialog',d=>d.accept());
    await page.click('#local-ai-pause');
    await page.getByText('AI requests resumed.').waitFor();
    page.once('dialog',d=>d.accept());
    await page.click('#local-ai-remove');
    await page.getByText('Connection removed.').waitFor();
    assert.deepEqual(errors,[]);
    console.log('AI browser flow passed');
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
