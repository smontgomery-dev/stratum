// Run with Node, Playwright and an installed Chromium browser. No switches accessed.
const {chromium} = require('playwright');
const {spawn} = require('node:child_process');
const {once} = require('node:events');
const {pathToFileURL} = require('node:url');
const assert = require('node:assert/strict');
const {randomUUID} = require('node:crypto');
const {createInterface} = require('node:readline');
const openMenus = require('./open_menus.cjs');

const server = `
import os, socket, tempfile
from fastapi import FastAPI
import uvicorn
with tempfile.TemporaryDirectory() as folder:
    os.environ.update(STATE=folder, LOCAL_HTTP="1", MANAGEMENT_CIDRS="192.0.2.0/24",
                      DATABASE_URL="sqlite:///" + folder + "/browser.db",STRATUM_KEY="")
    import api, db
    db.init()
    with db.engine.begin() as c:
        db.run(c,"INSERT INTO users(name,digest,role) VALUES ('tester',:pw,'admin')", pw=db.digest(os.environ.pop("TEST_PASSWORD")))
        # A hub running with operator certificates (Connectors: "manual"), so pairing codes can be created.
        db.run(c,"INSERT INTO hub_status(name,certificate_expires,updated) VALUES ('hub',NULL,:t)", t=db.now()+86400)
    os.environ["CONNECTOR_HOST"]="hub.example.test"
    # Run the real claim loop with an isolated HTTP transport. No inventory poller.
    import asyncio, base64, httpx, connection_checks, drivers
    from contextlib import asynccontextmanager
    os.environ.pop('DEVICE_CA',None)
    os.environ.pop('NX_CA',None)
    def identity(request):
        assert request.url.host=='192.0.2.7' and request.url.path=='/command-api'
        user=base64.b64decode(request.headers["authorization"].split()[1]).split(b":",1)[0]
        if user!=b"mock":
            return httpx.Response(401)
        return httpx.Response(200,json={"id":1,"result":[{"modelName":"DCS-7050SX3-48YC8","serialNumber":"SIM-7050-01","version":"4.30.5M"}]})
    def mock_monitor(platform):
        assert platform=="eos"
        return drivers.ConnectionMonitor(platform,httpx.MockTransport(identity))
    connection_checks.ConnectionMonitor=mock_monitor
    @asynccontextmanager
    async def test_lifespan(app):
        async with api.lifespan(app):
            task=asyncio.create_task(connection_checks.worker())
            try:
                yield
            finally:
                task.cancel()
                await asyncio.gather(task,return_exceptions=True)
    app = FastAPI(lifespan=test_lifespan)
    os.environ.pop('STRATUM_VPC_LAB_PLAN', None)
    os.environ.pop('STRATUM_CONSOLE_GRANTS',None)
    os.environ.pop('STRATUM_CONSOLE_ORIGIN',None)
    os.environ['COLLECTOR']='local'
    # Exercise queue and cancellation on the mock inventory. No write worker is started.
    os.environ['STRATUM_CHANGEGUARD']='1'
    app.mount("/console", api.app)
    sock = socket.socket()
    sock.bind(("127.0.0.1",0))
    print(sock.getsockname()[1], flush=True)
    service = uvicorn.Server(uvicorn.Config(app, log_level="error"))
    @app.post("/fixture")
    async def fixture():
        # Inject only sanitized controller data in this temporary loopback harness.
        import httpx, poll
        from test_wireless import controller_responses
        responses = controller_responses()
        def respond(request):
            return httpx.Response(200,json=responses[request.url.path.removeprefix("/restconf/data/")])
        driver = poll.DRIVERS["c9800"](httpx.MockTransport(respond))
        with db.engine.begin() as c:
            db.run(c, "UPDATE devices SET due=:t WHERE platform!='c9800'", t=db.now()+3600)
        assert await poll.once(driver)
    @app.post("/wired-fixture")
    def wired_fixture():
        import poll
        with db.engine.begin() as c:
            db.run(c, "UPDATE devices SET due=:t WHERE platform!='iosxe'", t=db.now()+3600)
        job=poll.claim()
        assert job and job['platform']=='iosxe'
        name='GigabitEthernet1/0/1'
        def port(id,rx,tx):
            return dict(port=id,rx_bps=rx,tx_bps=tx,state='connected',vlan='20',description='Lab',speed='1G')
        poll.record(job,dict(status='online',model='C9300',release='17.12',ports=[
            port(name,125000000,0),port('Gi1/0/2',None,1000),port('Vlan20',100000000,100000000),
            port('Port-channel1',200000000,300000000),port('GigabitEthernet0/0',600000000,600000000)],
            _learned=[dict(port=name,vlan=20,mac='02:aa:11:22:33:44',ip='192.0.2.44',name='lab-44')]))
    @app.post("/vpc-fixture")
    def pair():
        import asyncio, json, gateway
        from pathlib import Path
        from contextlib import asynccontextmanager
        from types import SimpleNamespace
        @asynccontextmanager
        async def fake_connect(host,**opts):
            assert host=='192.0.2.21'
            @asynccontextmanager
            async def process(**kwargs):
                queue=asyncio.Queue()
                queue.put_nowait("lab-nexus-1# ")
                async def read(n):
                    return await queue.get()
                stdin=SimpleNamespace(write=queue.put_nowait,drain=lambda:asyncio.sleep(0))
                yield SimpleNamespace(stdin=stdin,stdout=SimpleNamespace(read=read),change_terminal_size=lambda *a:None)
            yield SimpleNamespace(create_process=process)
        gateway.asyncssh.connect=fake_connect
        pins=Path(folder)/'mock-hosts'
        pins.write_text('mock')
        policy=Path(folder)/'mock-policy.json'
        policy.write_text(json.dumps([dict(tenant='default',actor='tester',device='lab-nexus-1',address='192.0.2.21',
            site='Test lab',expires=db.now()+300,access='configure',username='fixture',password='fixture',known_hosts=str(pins))]))
        os.environ['STRATUM_CONSOLE_GRANTS']=str(policy)
        with db.engine.begin() as c:
            for i in (1,2):
                sample=dict(ports=[dict(port='Eth1/'+str(j),state='notconnect',speed='10G',vlan='1') for j in (1,2)],
                            status='online',stamp=db.now(),release='10.3(4)',model='N9K-C93108TC-EX',serial='SIM-'+str(i))
                db.run(c, """INSERT INTO devices(id,tenant,collector,site,name,address,platform,secret,latest,due)
                        VALUES(:id,'default','local','Test lab',:id,:ip,'nxos',:secret,:sample,:due)""",
                        id='lab-nexus-'+str(i),ip='192.0.2.'+str(20+i),secret=db.vault().encrypt(b'[]').decode(),
                        sample=json.dumps(sample),due=db.now()+120)
    @app.get("/vpc-state")
    def check_state():
        with db.engine.connect() as c:
            return db.run(c,"SELECT status FROM vpc_changes").scalar_one()
    @app.post("/quit")
    def quit():
        service.should_exit = True
    service.run(sockets=[sock])
    db.engine.dispose()
`;
(async () => {
  const password = randomUUID();
  const proc = spawn(process.env.TEST_PYTHON || 'python',['-c',server],
    {stdio:['ignore','pipe','inherit'],env:{...process.env,TEST_PASSWORD:password}});
  let origin, browser;
  try {
    const lines = createInterface({input:proc.stdout});
    const [port] = await Promise.race([once(lines,'line'),once(proc,'exit').then(()=>{throw Error('Test server exited')})]);
    origin = 'http://127.0.0.1:'+port;
    // The port is printed before the server listens on it.
    for (let i=0;i<100 && !await fetch(origin+'/console/').catch(()=>null);i++) await new Promise(r=>setTimeout(r,100));
    browser = await chromium.launch({channel:process.env.TEST_BROWSER,headless:true});
    const page = await browser.newPage({viewport:{width:1376,height:816}});
    page.setDefaultTimeout(6000);
    openMenus(page);
    const errors = [];
    page.on('pageerror',e=>errors.push(e.message));
    // A reload or sign-out cancels the console's own background fetches and images
    // (net::ERR_ABORTED). That is the browser leaving the page, not a failed request.
    page.on('requestfailed',r=>{ if (r.failure()?.errorText!=='net::ERR_ABORTED') errors.push(r.url()+' '+r.failure()?.errorText) });
    const shot = async name => {
      await page.evaluate(()=>document.fonts.ready.then(()=>{}));
      await page.mouse.move(1,1);
      return page.screenshot({path:'.ui_cache/'+name+'.png',animations:'disabled',fullPage:name==='dashboard'});
    };
    const chooseScope=async (type,id)=>{
      await page.click(type==='site'?'#choose-site':'#choose-org');
      await page.click('#scope-results [data-scope-id="'+id+'"]');
      await page.waitForSelector('#scope-picker',{state:'hidden'});
    };
    // All organizations and the organization overview open from the switcher's directory link.
    const openDirectory=async type=>{
      await page.click(type==='site'?'#choose-site':'#choose-org');
      await page.click('#scope-directory');
      await page.waitForSelector('#scope-picker',{state:'hidden'});
    };
    const fit = async () => assert(await page.evaluate(()=>document.documentElement.scrollWidth <= innerWidth));
    const inventoryFits = async () => assert(await page.locator('#list .scroll').evaluate(
      el=>el.scrollWidth <= el.clientWidth), 'Clipped inventory at '+page.viewportSize().width+'px');
    await page.goto(origin+'/console/');
    await page.waitForSelector('#connection.ready');
    await shot('signin');
    const theme = async id => {
      await page.click('[data-theme-choice="'+id+'"]');
      assert.equal(await page.locator('#appearance [data-theme-choice][aria-pressed=true]').getAttribute('data-theme-choice'),id);
    };
    const currentTheme = () => page.locator('html').getAttribute('data-theme');
    assert.equal(await currentTheme(),'stratum');
    await page.emulateMedia({colorScheme:'light'});
    await page.click('#access .appearance-button');
    await theme('system');
    assert.equal(await currentTheme(),'daylight');
    await page.emulateMedia({colorScheme:'dark'});
    await page.waitForSelector('html[data-theme=stratum]');
    await theme('harbor');
    await page.keyboard.press('Escape');
    await page.reload();
    await page.waitForSelector('#connection.ready');
    assert.equal(await currentTheme(),'harbor');
    await page.click('#access .appearance-button');
    await theme('stratum');
    await page.click('#appearance [data-close]');
    assert(await page.evaluate(()=>[...document.fonts].some(f=>f.family==='Inter' && f.status==='loaded')));
    await page.fill('#username','tester');
    await page.fill('#password','wrong');
    await page.click('#enter');
    await page.waitForSelector('#login-error:not([hidden])');
    await page.fill('#password',password);
    await page.click('#enter');
    await page.waitForSelector('#release-notes[open]');
    const release=await page.evaluate(()=>stratumReleases[0]);
    const notes=await page.innerText('#release-content');
    assert.equal(notes.includes('Features and improvements'),release.features.length>0);
    assert.equal(notes.includes('Bug fixes'),release.fixes.length>0);
    assert.deepEqual(await page.locator('#release-content li').allTextContents(),[...release.features,...release.fixes]);
    await shot('whats-new');
    const receipt=page.waitForResponse(r=>r.url().endsWith('/account/release-seen') && r.status()===200);
    await page.click('#release-notes footer button');
    await receipt;
    await page.reload();
    // A new administrator lands on the getting started guide until a device exists.
    await page.waitForSelector('.guide-steps');
    assert.match(await page.innerText('.guide-progress'),/of 9 steps/);
    await shot('getting-started');
    await page.click('nav [data-page=dashboard]');
    await page.waitForSelector('#first');
    assert(await page.isHidden('#release-notes'));
    await page.click('#release-open');
    assert(await page.isVisible('#release-notes[open]'));
    await page.keyboard.press('Escape');
    await shot('empty');
    await page.click('nav [data-page=settings]');
    await page.click('[data-settings-tab=ha]');
    assert(await page.isHidden('#ha-lan'));
    for(const [k,v] of Object.entries({a:'10.80.0.11',b:'10.81.0.12',c:'10.82.0.13',host:'hub.example.net',networks:'192.0.2.0/24'}))
      await page.fill('#ha-setup [name='+k+']',v);
    await shot('ha-routed');
    await page.click('#ha-inputs .primary');
    await page.waitForSelector('#ha-edit');
    const routed=await page.innerText('#ha-review');
    assert.match(routed,/Quorum witness only/);
    assert.match(routed,/sudo sh stratum\.run --ha-init --nodes/);
    for(const bundle of ['/opt/stratum/ha-secrets/a','/secure/b','/secure/c'])
      assert.ok(routed.includes('sudo sh stratum.run --ha-bundle '+bundle));
    assert.doesNotMatch(routed,/--vip|--vrid/);
    await page.click('#ha-edit');
    await page.selectOption('#ha-setup [name=mode]','vip');
    for(const [k,v] of Object.entries({a:'10.80.0.11',b:'10.80.0.12',c:'10.80.0.13',vip:'10.80.0.11/24',host:'hub.example.net',networks:'192.0.2.0/24'}))
      await page.fill('#ha-setup [name='+k+']',v);
    await page.check('#ha-setup [name=confirmed]');
    await page.click('#ha-inputs .primary');
    await page.waitForSelector('#ha-setup [role=status]:has-text("distinct")');
    await page.fill('#ha-setup [name=vip]','10.80.0.20/24');
    await shot('ha-setup');
    await page.click('#ha-inputs .primary');
    await page.waitForSelector('#ha-edit');
    assert.match(await page.innerText('#ha-review'),/ha-init --nodes 10.80.0.11,10.80.0.12,10.80.0.13/);
    await fit();
    await shot('ha-review');
    await page.click('#ha-edit');
    assert.equal(await page.inputValue('#ha-setup [name=vip]'),'10.80.0.20/24');
    await page.click('nav [data-page=dashboard]');
    await page.click('#first');
    await shot('add-switch');
    assert.equal(await page.locator('#enroll-profiles button').count(),6);
    await page.click('[data-profile=ios]');
    assert.equal(await page.inputValue('#platform'),'ios');
    await page.click('[data-vendor=sonic]');
    assert.equal(await page.inputValue('#platform'),'sonic');
    await page.click('[data-vendor=juniper]');
    assert.equal(await page.inputValue('#platform'),'junos');
    assert.match(await page.innerText('#enroll-profiles'),/REST API · 3443/);
    await page.click('[data-vendor=dell]');
    assert.equal(await page.inputValue('#platform'),'os10');
    assert.match(await page.innerText('#enroll-profiles'),/SmartFabric OS10[\s\S]*RESTCONF · 443/);
    // UniFi consoles take a UniFi site and an API key, and skip the switch identity test.
    await page.click('[data-vendor=ubiquiti]');
    await page.click('[data-way=local]');
    assert.equal(await page.inputValue('#platform'),'unifi');
    await page.click('#save');
    assert.equal(await page.innerText('#enroll-title'),'Add UniFi console');
    assert.equal(await page.innerText('#enroll-secret-label'),'API key');
    assert.equal(await page.inputValue('#enroll [name=username]'),'default');
    assert.equal(await page.locator('#test-connection').isVisible(),true);
    await page.click('#enroll-back');
    await page.click('[data-vendor=arista]');
    assert.equal(await page.inputValue('#platform'),'eos');
    assert.equal(await page.inputValue('#enroll [name=username]'),'');
    await page.click('#save');
    assert.match(await page.innerText('#protocol'),/eAPI/);
    await page.fill('#enroll [name=name]','lab-test');
    await page.fill('#enroll [name=address]','300.0.0.2');
    await page.click('#save');
    await page.locator('#enroll-error').getByText(/valid unicast/).waitFor();
    await page.fill('#enroll [name=name]','lab-test');
    await page.fill('#enroll [name=address]','192.0.2.7');
    await page.fill('#enroll [name=site]','Test lab');
    await page.fill('#enroll [name=username]','mock');
    const deviceSecret=randomUUID();
    await page.fill('#enroll [name=password]',deviceSecret);
    await page.click('#enroll-reveal');
    assert.equal(await page.getAttribute('#device-secret','type'),'text');
    await page.click('#enroll-reveal');
    await shot('switch-connection');
    await page.fill('#enroll [name=username]','missing');
    await page.click('#test-connection');
    await page.locator('#test-result').getByText(/Authentication failed/).waitFor();
    await page.fill('#enroll [name=username]','mock');
    assert(await page.isHidden('#test-result'));
    await page.click('#test-connection');
    await page.locator('#test-state').getByText('Connection verified').waitFor();
    assert.match(await page.innerText('#test-result'),/DCS-7050SX3-48YC8/);
    assert.match(await page.innerText('#test-result'),/SIM-7050-01/);
    assert.match(await page.innerText('#test-result'),/4.30.5M/);
    const unsaved=await (await page.request.get(origin+'/console/inventory')).json();
    assert.equal(unsaved.devices.length,0);
    assert.equal(unsaved.sites.length,0);
    await shot('switch-tested');
    await page.fill('#device-secret',randomUUID());
    assert(await page.isHidden('#test-result'));
    await page.fill('#device-secret',deviceSecret);
    await page.click('#test-connection');
    await page.waitForSelector('#test-result dl');
    await page.fill('#enroll [name=address]','192.0.2.9');
    assert(await page.isHidden('#test-result'));
    await page.fill('#enroll [name=address]','192.0.2.7');
    await page.click('#test-connection');
    await page.waitForSelector('#test-result dl');
    await page.click('#save');
    await page.waitForSelector('#enroll-review:visible');
    assert(!(await page.innerHTML('#enroll-review')).includes(deviceSecret));
    assert.match(await page.innerText('#enroll-summary'),/Arista Networks/);
    assert.match(await page.innerText('#test-result'),/SIM-7050-01/);
    assert(await page.isHidden('#test-connection'));
    await shot('switch-review');
    await page.click('#enroll-back');
    assert.equal(await page.inputValue('#enroll [name=address]'),'192.0.2.7');
    await page.click('#save');
    await page.click('#save');
    await page.waitForSelector('#detail[open] dl');
    assert.equal(await page.inputValue('#device-secret'),'');
    await page.locator('#detail').getByText('Arista EOS').waitFor();
    await page.click('#switch-console');
    // No console access yet: the panel offers the in-app setup (read the SSH key first).
    await page.locator('#terminal-state').getByText('Not set up').waitFor();
    assert(await page.isVisible('#console-key'));
    assert(await page.isDisabled('#terminal-connect'));
    await page.click('#terminal-close');
    await page.keyboard.press('Escape');
    await page.click('[data-page=dashboard]');
    await page.waitForSelector('#activity .empty');
    // Every section starts closed and opens on click (tests/menu.cjs covers the menu itself).
    assert(!(await page.isVisible('nav [data-page=backups]')));
    await page.click('.nav-more[data-more=ops]>summary');
    await page.click('nav [data-page=backups]');
    assert.equal(await page.locator('.nav-more[data-more=ops]').getAttribute('open'),'');
    assert.equal(await page.locator('nav [data-page=clients]').count(),0);
    // The audit log is an organization page, like the rest of the organization menu.
    await page.click('nav [data-page=audit]');
    assert(await page.isHidden('#site'));
    await page.getByText('enroll',{exact:true}).waitFor();
    await page.click('nav [data-page=wireless]');
    await page.getByText('No controllers in this view').waitFor();
    // Devices is the one place to add anything, controllers included.
    assert(await page.isHidden('#add'));
    await page.click('#to-devices');
    await page.click('#add');
    await page.click('#enroll-kinds [data-kind=controller]');
    assert.equal(await page.locator('#platform').inputValue(),'c9800');
    await page.click('#enroll-vendors [data-vendor=aruba]');
    assert.match(await page.innerText('#enroll-profiles'),/4343/);
    await page.click('#enroll-vendors [data-vendor=ubiquiti]');
    await page.click('#save');
    assert.equal(await page.innerText('#enroll-secret-label'),'API key');
    await page.click('#enroll-back');
    await page.click('#enroll-vendors [data-vendor=cisco]');
    assert.equal(await page.locator('#platform').inputValue(),'c9800');
    await page.click('#save');
    assert(await page.isHidden('#test-connection'));
    await shot('enroll-controller');
    await page.fill('#enroll [name=name]','lab-wlc');
    await page.fill('#enroll [name=address]','192.0.2.8');
    await page.fill('#enroll [name=site]','Test lab');
    await page.fill('#enroll [name=username]','mock');
    await page.fill('#enroll [name=password]',randomUUID());
    await page.click('#save');
    await page.locator('#detail').getByText('Catalyst 9800',{exact:true}).waitFor();
    await page.waitForSelector('.radio-summary');
    assert.equal(await page.locator('#detail #ports').count(),0);
    assert.equal(await page.locator('#aps-count').textContent(),'—');
    assert.deepEqual(await page.locator('.radio-summary strong').allTextContents(),['—','—']);
    await page.keyboard.press('Escape');
    assert.equal(await page.locator('#list tbody tr').count(),1);
    assert.equal((await fetch(origin+'/fixture',{method:'POST'})).status,200);
    await page.reload();
    await page.click('nav [data-page=wireless]');
    await page.click('#wireless-tabs [data-page=aps]');
    await page.locator('#list').getByText('Lab-1',{exact:true}).click();
    await page.locator('#ap-clients').getByRole('button',{name:/lab-notebook/}).click();
    await page.waitForSelector('#signal-chart svg');
    assert.match(await page.locator('#client-facts').innerText(),/192\.0\.2\.77/);
    assert.match(await page.locator('#signal-readout').innerText(),/-57 dBm/);
    assert.equal(await page.locator('#roaming .move strong').innerText(),'Lab-1');
    await page.click('#client-panel [data-close]');
    await page.click('#ap-panel [data-close]');
    assert.equal((await fetch(origin+'/vpc-fixture',{method:'POST'})).status,200);
    await page.reload();
    await page.click('nav [data-page=devices]');
    await page.click('[data-device="lab-nexus-1"]');
    await page.click('#switch-console');
    await page.click('#terminal-connect');
    await page.locator('#terminal-state').getByText('Connected · Configure').waitFor();
    await page.keyboard.type('show version');
    await page.waitForFunction(()=>document.querySelector('#terminal .xterm-rows').textContent.includes('show version'));
    assert(await page.isVisible('#detail #terminal-panel'));
    await page.evaluate(()=>sync());
    assert.match(await page.innerText('#terminal-state'),/Connected/);
    await page.click('#terminal-size');
    assert(await page.isVisible('#terminal-panel.expanded'));
    await page.click('#terminal-size');
    await page.click('#terminal-connect');
    await page.click('#terminal-close');
    await page.click('#switch-routes');
    await page.locator('#route-message').getByText(/No routing snapshot yet/).waitFor();
    await page.click('[data-page=backups]');
    await page.waitForSelector('#backup-overview');
    await page.click('[data-page=firmware]');
    await page.waitForSelector('#target-version');
    await page.click('[data-page=alerts]');
    await page.waitForSelector('[data-rule=port]');
    await page.click('[data-page=compliance]');
    await page.waitForSelector('#compliance-overview');
    await page.click('[data-page=wizards]');
    for (const mode of ['Two switches','External peer']) {
      // Render a remote delivery on the two-peer preview only. No writes are submitted.
      if(mode==='Two switches')await page.route('**/change-plans',async route=>{
        const response=await route.fetch();
        const plan=await response.json();
        await route.fulfill({response,json:{...plan,delivery:{id:'fixture',name:'Site bridge'}}});
      },{times:1});
      await page.click('[data-workflow=routing]');
      await page.selectOption('#guide [name=site]',{label:'Test lab'});
      await page.selectOption('#guide [name=mode]',{label:mode});
      await page.check('#guide [data-id="lab-nexus-1"] input');
      if(mode==='Two switches')await page.check('#guide [data-id="lab-nexus-2"] input');
      await page.click('#guide .primary');
      for (const [key,val] of Object.entries({local:'192.0.2.1/30',asn:'65001',peer:'192.0.2.2',remote_as:'65002',import:'IN_A',export:'OUT_A',second_import:'IN_B',second_export:'OUT_B'})){
        const input=page.locator('#guide [name="'+key+'"]');
        if(await input.count())await input.fill(val);
      }
      await page.click('#guide .primary');
      await page.getByText('Validation passed',{exact:true}).waitFor();
      await page.click('#guide .primary');
      await page.getByText('Apply with Stratum ChangeGuard',{exact:true}).waitFor();
      assert.equal(await page.locator('#guide article').count(),mode==='Two switches'?2:1);
      assert.match(await page.innerText('#guide'),mode==='Two switches'?/IN_B/:/Palo Alto firewall/);
      if(mode==='Two switches'){
        assert.match(await page.innerText('#guide'),/Site bridge/);
        await page.click('#guide .site-grant summary');
        const draft=JSON.parse(await page.textContent('#guide .site-grant pre'));
        assert.equal(Object.keys(draft).length,2);
        assert.equal(draft['lab-nexus-1'].actor,'tester');
        assert.equal(draft['lab-nexus-1'].tenant,'default');
        assert.equal(draft['lab-nexus-1'].password,'');
        assert.equal(draft['lab-nexus-2'].until,0);
        assert.equal(await page.getAttribute('#guide .site-grant a','download'),'guard-grants.json');
      }
      if (mode==='External peer') {
        await page.check('#guide input[name=consent]');
        await page.click('#guide .primary');
        await page.waitForSelector('#guard-controls [data-act=rollback]');
        await page.click('#guide [data-close]');
        await page.click('#guard-active [data-job]');
        await page.click('#guard-controls [data-act=rollback]');
        await page.getByText('Cancelled before deployment.',{exact:true}).waitFor();
      }
      await page.click('#guide [data-close]');
    }
    // Switch setup replaces the Cisco-only LLDP wizard and is planned for copying by hand.
    assert.equal(await page.locator('[data-workflow=neighbors]').count(),0);
    await page.click('[data-workflow=setup]');
    await page.selectOption('#guide [name=site]',{label:'Test lab'});
    await page.check('#guide [data-id="lab-nexus-1"] input');
    await page.click('#guide .primary');
    await page.click('#guide .primary');
    // Test lab has no connector, and syslog and SNMP never go to the hub. Plan output is covered in test_workflows.
    await page.getByText(/Pair a connector here first/).waitFor();
    await page.click('#guide [data-close]');
    // VXLAN / EVPN plans per-vendor configuration to copy. ChangeGuard is never offered.
    await page.click('[data-workflow=vxlan]');
    await page.selectOption('#guide [name=site]',{label:'Test lab'});
    await page.check('#guide [data-id="lab-nexus-1"] input');
    await page.check('#guide [data-id="lab-nexus-2"] input');
    await page.click('#guide .primary');
    await page.selectOption('#guide [name=stage]',{label:'New fabric'});
    for (const [key,val] of Object.entries({vlan:'100',vni:'10100',asn:'65000',loopbacks:'10.255.0.0/24',peers:'10.255.255.1',vrf:'TENANT',l3vni:'50000',l3vlan:'3000',gateway:'10.1.100.1/24'}))
      await page.fill('#guide [name="'+key+'"]',val);
    await page.click('#guide .primary');
    await page.getByText('Validation passed',{exact:true}).waitFor();
    await page.click('#guide .primary');
    await page.getByText('Approve rehearsal',{exact:true}).waitFor();
    assert.equal(await page.locator('#guide [data-rehearse]').count(),0);
    assert.equal(await page.locator('#guide [data-copy-plan]').count(),2);
    assert.match(await page.innerText('#guide'),/member vni 10100[\s\S]*VTEP 10\.255\.0\.2/);
    assert.match(await page.innerText('#guide'),/does not push this configuration/);
    await shot('wizard-vxlan');
    await page.click('#guide [data-close]');
    // ACL: one rule list, rendered in each switch's syntax for copying by hand.
    await page.click('[data-workflow=acl]');
    await page.selectOption('#guide [name=site]',{label:'Test lab'});
    await page.check('#guide [data-id="lab-nexus-1"] input');
    await page.click('#guide .primary');
    await page.fill('#guide [name=name]','MGMT-IN');
    await page.fill('#guide [name=rules]','remark jump hosts\npermit tcp 192.0.2.0/24 any eq 22\ndeny ip any any log');
    await page.click('#guide .primary');
    await page.getByText('Validation passed',{exact:true}).waitFor();
    await page.click('#guide .primary');
    await page.getByText('Approve rehearsal',{exact:true}).waitFor();
    assert.equal(await page.locator('#guide [data-rehearse]').count(),0);
    assert.match(await page.innerText('#guide'),/ip access-list MGMT-IN[\s\S]*20 permit tcp 192\.0\.2\.0\/24 any eq 22/);
    await shot('wizard-acl');
    await page.click('#guide [data-close]');
    await page.click('#vpc-open');
    await page.click('#vpc-next');
    for(const [i,el] of (await page.locator('#vpc-interfaces select').all()).entries())
      await el.selectOption('Eth1/'+(1+i%2));
    await page.click('#vpc-next');
    await page.check('#vpc-check');
    await page.click('#vpc-next');
    await page.waitForSelector('#vpc-clock');
    assert.equal(await (await fetch(origin+'/vpc-state')).json(),'pending');
    if (process.env.STRATUM_TEST_DEADLINE) {
      await page.goto('about:blank');
      await new Promise(resolve=>setTimeout(resolve,62500));
      assert.equal(await (await fetch(origin+'/vpc-state')).json(),'rolled_back');
      console.log('Verified unattended 60-second rehearsal expiry');
      await page.goto(origin+'/console/');
    } else {
      await page.click('#vpc-next');
      await page.locator('#vpc-result').getByText('Confirmed',{exact:true}).waitFor();
      await page.click('#vpc [data-close]');
    }
    await page.click('[data-page=devices]');
    await page.click('#add');
    const enrollments=[['nxos','Cisco NX-OS'],['iosxe','Catalyst IOS XE'],['ios','Catalyst IOS'],['sonic','SONiC']];
    for (const [i,[key,label]] of enrollments.entries()) {
      if (i) {
        assert.equal(await page.inputValue('#enroll [name=site]'),'Test lab');
        assert.equal(await page.inputValue('#device-secret'),'');
        assert.equal(await page.inputValue('#enroll [name=username]'),'');
        await page.click('#enroll-back');
      }
      if (key==='sonic') await page.click('[data-vendor=sonic]');
      await page.click('[data-profile='+key+']');
      await page.click('#save');
      assert.equal(await page.inputValue('#platform'),key);
      await page.fill('#enroll [name=name]','test-'+key);
      await page.fill('#enroll [name=site]','Test lab');
      await page.fill('#enroll [name=address]','192.0.2.'+(41+i));
      await page.fill('#enroll [name=username]','mock');
      await page.fill('#device-secret',randomUUID());
      await page.click('#save');
      await page.setChecked('#enroll-another',i!==3);
      await page.click('#save');
      if (i!==3) await page.waitForSelector('#enroll-success:visible');
      else {
        await page.locator('#detail').getByText(label,{exact:true}).waitFor();
        await page.click('#detail [data-close]');
      }
    }
    const records=await (await page.request.get(origin+'/console/inventory')).json();
    assert.deepEqual(records.devices.filter(d=>d.name.startsWith('test-')).map(d=>d.platform).sort(),enrollments.map(v=>v[0]).sort());
    assert.equal((await fetch(origin+'/wired-fixture',{method:'POST'})).status,200);
    await page.evaluate(()=>sync());
    await page.click('nav [data-page=site-clients]');
    await page.getByText('02:aa:11:22:33:44',{exact:true}).click();
    await page.waitForSelector('#ports[data-selected="GigabitEthernet1/0/1"]');
    assert.match(await page.innerText('.port-clients'),/lab-44/);
    await page.click('.trace-link');
    await page.waitForSelector('#mac-trace .trace-hop');
    assert.equal(await page.locator('.trace-hop').count(),1);
    assert(!page.url().includes('02:aa'));
    await page.keyboard.press('Escape');
    await page.click('#detail [data-close]');
    await page.click('nav [data-page=noc]');
    await page.waitForSelector('.totals');
    assert.deepEqual(await page.locator('.totals strong').allTextContents(),['125 Mbps','1 Kbps']);
    assert.match(await page.innerText('.rate-issue'),/Partial coverage/);
    await page.click('[data-custom]');
    await page.fill('#noc-form [name=title]','Lab NOC');
    await page.click('#noc-form .primary');
    await page.reload();
    await page.getByText('Lab NOC',{exact:true}).waitFor();
    await openDirectory('org');
    await page.click('#create');
    await page.fill('#editor [name=name]','Branch offices');
    await page.click('.more-options summary');
    await page.click('[data-net=open]');
    await page.fill('[data-net=address]','192.0.2.128/25');
    await page.click('[data-net=add]');
    await page.click('#apply');
    await page.waitForFunction(()=>document.querySelector('#tenant')?.selectedOptions[0]?.text==='Branch offices');
    await openDirectory('site');
    await page.click('#create');
    await page.fill('#editor [name=name]','Downtown');
    await page.fill('#editor [name=location]','Campus');
    await page.click('.more-options summary');
    await page.fill('#editor [name=tags]','branch retail');
    await page.click('[data-net=open]');
    await page.fill('[data-net=address]','192.0.2.128/26');
    await page.click('[data-net=add]');
    await page.click('#apply');
    await page.waitForSelector('.next-choice');
    await page.click('#apply');
    await page.locator('#directory .org-link[data-site="Downtown"]').waitFor();
    assert.match(await page.locator('#directory tr',{hasText:'Downtown'}).innerText(),/branch[\s\S]*retail/);
    await shot('org-overview');
    await page.click('nav [data-page=connectors]');
    await page.click('#org-downloads');
    await page.waitForSelector('#download-msi');
    await shot('connector-downloads');
    for (const [id,name] of [['msi','Stratum-Site-Connector-x64.msi'],['zip','stratum-site-connector.zip']]) {
      const file = page.waitForEvent('download');
      await page.click('#download-'+id);
      const download = await file;
      assert.equal(download.suggestedFilename(),name);
      assert.equal(await download.failure(),null);
      await download.delete();
    }
    await page.click('#downloads [data-close]');
    await openDirectory('site');
    await page.click('[data-do=connectors]');
    await page.click('#site-downloads');
    await page.waitForSelector('#download-zip');
    await page.click('#downloads [data-close]');
    assert.equal(await page.inputValue('#pairing-code'),'');
    assert.equal(await page.locator('#connector-list article').count(),0);
    await page.fill('#connector-name','downtown-01');
    await shot('connector');
    await page.click('#issue-code');
    await page.getByText('Pending',{exact:true}).last().waitFor();
    assert.equal((await page.inputValue('#pairing-code')).length,43);
    await page.click('#connectors [data-close]');
    await page.waitForFunction(()=>!document.querySelector('#pairing-code').value);
    await page.click('[data-do=connectors]');
    await page.waitForSelector('[data-forget]');
    assert.equal(await page.inputValue('#pairing-code'),'');
    await shot('connector-pending');
    page.once('dialog',d=>d.accept());
    await page.click('[data-forget]');
    await page.waitForSelector('#restore-worker');
    page.once('dialog',d=>d.accept());
    await page.click('#restore-worker');
    await page.waitForSelector('#restore-worker',{state:'hidden'});
    await page.click('#connectors [data-close]');
    await page.click('[data-page=members]');
    await page.click('#create');
    await page.fill('#editor [name=username]','branch-viewer');
    await page.fill('#editor [name=password]',password);
    assert.equal(await page.inputValue('#editor [name=access]'),'none');
    await page.selectOption('#editor [name="site:Downtown"]','read');
    await shot('add-administrator');
    await page.selectOption('#editor [name=access]','read');
    assert(await page.isHidden('#editor .grants-editor'));
    await page.selectOption('#editor [name=access]','none');
    await page.click('#apply');
    await page.locator('#people-list tr',{hasText:'branch-viewer'}).waitFor();
    assert.match(await page.locator('#people-list tr',{hasText:'branch-viewer'}).innerText(),/None[\s\S]*Downtown · Read-only/);
    await shot('people');
    await openDirectory('org');
    await shot('organizations');
    await page.click('#logout');
    await page.waitForSelector('#connection.ready');
    await page.fill('#username','branch-viewer');
    await page.fill('#password',password);
    await page.click('#enter');
    await page.waitForSelector('#shell:not([hidden])');
    await page.waitForSelector('#release-notes[open]');
    await page.click('#release-notes footer button');
    assert(await page.isHidden('[data-page=members]'));
    assert(await page.isHidden('#vpc-open'));
    assert.equal(await page.locator('#tenant option').count(),1);
    assert.equal(await page.innerText('#site-name'),'Downtown');
    await page.click('#choose-site');
    assert.equal(await page.locator('#scope-results button').count(),1);
    await page.click('#scope-results [data-scope-id="Downtown"]');
    assert.equal(await page.inputValue('#site'),'Downtown');
    assert.equal(await page.locator('#count').innerText(),'0');
    await page.click('nav [data-page=site-clients]');
    assert.match(await page.innerText('#site-clients-view'),/No devices in this view/);
    await page.click('nav [data-page=noc]');
    assert.match(await page.innerText('#noc-view'),/No switches/);
    await page.click('#logout');
    await page.waitForSelector('#connection.ready');
    await page.setViewportSize({width:390,height:844});
    await fit();
    await shot('mobile-login');
    await page.setViewportSize({width:1376,height:816});
    await page.goto(pathToFileURL('index.html').href);
    await page.waitForSelector('#local:not([hidden])');
    assert(await page.locator('img').first().evaluate(img=>img.naturalWidth > 0));
    await shot('file');
    await page.click('#demo');
    // With more than one organization, sign-in lands on the list of organizations.
    await page.waitForSelector('#directory .org-table tbody tr');
    assert.equal(await page.innerText('#title'),'Organizations');
    assert.equal(await page.locator('#directory .org-table tbody tr').count(),3);
    assert.match(await page.locator('#directory tr',{hasText:'Residential'}).innerText(),/Needs attention[\s\S]*Residential/);
    // The organization and site switcher leads the sidebar, under the logo.
    assert(await page.isVisible('#sidebar .brand + #scope-bar #choose-org'));
    assert(await page.isVisible('#sidebar .brand + #scope-bar #choose-site'));
    await shot('organizations-list');
    assert.equal(await page.locator('#sidebar nav').evaluate(nav=>nav.scrollTop),0);
    assert(await page.locator('#sidebar nav button').evaluateAll(buttons=>buttons.every(b=>
      b.title && b.querySelector('.object-icon path,.illustrated,.security-shield,.cves-bug'))));
    // Menu art only: the switcher reuses the Organizations and Sites art.
    assert.equal(await page.locator('#sidebar .illustrated:not(#scope-bar *)').count(),18);
    assert(await page.locator('#sidebar .illustrated:not(#scope-bar *)').evaluateAll(icons=>
      new Set(icons.map(el=>getComputedStyle(el).backgroundPosition)).size===icons.length &&
      icons.every(el=>getComputedStyle(el).backgroundImage.includes('navigation.png'))));
    // Security › Suspicious clients is its own page: its own title and sidebar icon, no shared tab bar.
    await page.click('nav [data-page=suspicious]');
    await page.waitForSelector('#suspect-body details[data-finding]');
    assert.equal((await page.innerText('#title')).trim(),'Suspicious clients');
    assert.equal(await page.locator('.security-tabs').count(),0);
    assert.equal(await page.locator('#title svg.object-icon').innerHTML(),await page.locator('nav [data-page=suspicious] svg.object-icon').innerHTML());
    assert.deepEqual(await page.locator('nav [data-more=security] button:visible span').allInnerTexts(),['Port security','ACLs','CVEs','Suspicious clients','Firewall logs']);
    await openDirectory('org');
    await page.waitForSelector('#directory .org-table tbody tr');
    // The current organization opens its overview: every site with its health.
    await page.click('#directory [data-org="demo"].org-link');
    await page.waitForSelector('#directory .org-link[data-site="Central DC"]');
    assert.equal(await page.locator('#directory .org-table tbody tr').count(),3);
    assert.equal(await page.innerText('#site-name'),'Choose a site');
    await shot('organization-overview');
    await page.click('nav [data-page=inventory]');
    assert.equal(await page.locator('#list tbody tr').count(),14);
    await shot('inventory');
    // Opening a site scopes every site page to it.
    await openDirectory('site');
    await page.click('#directory .org-link[data-site="Central DC"]');
    assert.equal(await page.innerText('#site-name'),'Central DC');
    await page.click('nav [data-page=monitoring]');
    // Monitoring: switch issues and top talkers at the chosen site.
    await page.waitForSelector('#monitoring-view:not([hidden]) .issue-list');
    assert.match(await page.innerText('#monitoring-view .health-state strong'),/critical issue/);
    assert(await page.locator('#monitoring-view .issue-list > li').count() >= 5);
    assert(await page.locator('#monitoring-view .talker-list > li').count() >= 5);
    await page.click('#monitoring-view [data-group=hardware]');
    assert.equal(await page.locator('#monitoring-view .issue-list > li').count(),2);
    await page.click('#monitoring-view [data-group=""]');
    await page.click('#monitoring-view [data-changes]');
    await page.waitForSelector('#monitoring-view .issue-changes li time');
    await page.click('#monitoring-view [data-talkers="24"]');
    await page.waitForSelector('#monitoring-view [data-talkers="24"][aria-pressed=true]');
    await shot('monitoring');
    await page.click('nav [data-page=dashboard]');
    await page.waitForSelector('.bars button');
    assert(await page.isHidden('#add'));
    assert.match(await page.locator('[data-filter=connected] small').innerText(),/258/);
    assert.equal(await page.locator('#list tbody tr').count(),7);
    assert.equal(await page.locator('#metrics svg').count(),0);
    assert.equal(await page.locator('#metrics .metric').count(),4);
    await shot('overview');
    await page.click('nav [data-page=security]');
    await page.selectOption('#security-state','locked');
    assert.equal(await page.locator('#security-results tbody tr').count(),1);
    await page.click('#security-results [data-interface]');
    await page.waitForSelector('.secure-entries code');
    await page.keyboard.press('Escape');
    await page.click('nav [data-page=acls]');
    assert.equal((await page.innerText('#title')).trim(),'Access control lists');
    await page.fill('#security-search','MGMT-IN');
    assert.equal(await page.locator('#security-results details').count(),1);
    assert.match(await page.innerText('#security-results'),/permit tcp/);
    // Vendor-neutral rules with the attachment and the stored form beside them.
    assert.match(await page.innerText('#security-results summary'),/IPv4 · extended · 2 entries · Vlan20 in/);
    assert.equal(await page.locator('#security-results .acl-table tbody tr').count(),2);
    assert.match(await page.innerText('#security-results .acl-deny'),/20\s+deny ip any any log/);
    await shot('acls');
    await page.click('nav [data-page=dashboard]');
    await page.click('#port-lockouts button[data-interface="Ethernet1/36"]');
    await page.waitForSelector('#ports .security-lock[aria-pressed=true]');
    assert.equal(await page.locator('.secure-entries code').count(),2);
    assert.match(await page.innerText('.secure-entries'),/02:42:16:ab:00:36/);
    assert(!page.url().includes('02:42'));
    // Administrators add a static secure MAC, or remove a static one (Nexus sticky entries are removed by hand).
    assert.equal(await page.locator('#secure-add').count(),1);
    assert.equal(await page.locator('[data-secure-remove]').count(),1);
    await page.click('#secure-add');
    await page.fill('#guide input[name=mac]','0011.2233.4455');
    await page.click('#guide footer .primary');
    await page.waitForFunction(()=>/Sign in/.test(document.querySelector('#guide [role=alert]').textContent));
    await page.keyboard.press('Escape');
    const blink = () => page.locator('.jack.security-lock .socket').evaluate(el=>getComputedStyle(el).animationName);
    assert.equal(await blink(),'security-blink');
    await page.emulateMedia({reducedMotion:'reduce'});
    assert.equal(await blink(),'none');
    await page.emulateMedia({reducedMotion:'no-preference'});
    await page.keyboard.press('Escape');
    await page.click('nav [data-page=interfaces]');
    await page.selectOption('#port-switch','0');
    await page.click('#port-scopes [data-state=trunk]');
    // Configure opens the port form: settings, then a review with the commands, then Apply.
    await page.click('#list [data-configure]');
    await page.waitForSelector('#pc-form');
    assert.equal(await page.getAttribute('.pc-seg[data-name=mode] [data-value=trunk]','aria-pressed'),'true');
    assert.equal(await page.isHidden('#pc-form [name=access_vlan]'),true);
    assert.equal(await page.isDisabled('#pc-apply'),true);
    const native=await page.inputValue('#pc-form [name=native_vlan]');
    await page.fill('#pc-form [name=native_vlan]','4095');
    await page.click('#pc-apply');
    assert.match(await page.innerText('#pc-error'),/Native VLAN must be a number from 1 to 4094/);
    await page.fill('#pc-form [name=native_vlan]','120');
    assert.match(await page.innerText('#pc-summary'),/Native VLAN\s*VLAN \d+ → VLAN 120/);
    // The review says what a change to a trunk can cut off, and asks for a tick first.
    assert.equal(await page.innerText('#pc-apply'),'Review');
    await page.click('#pc-apply');
    await page.waitForSelector('#pc-review');
    assert.match(await page.innerText('#pc-review'),/This is a trunk/);
    assert.match(await page.innerText('#pc-review .cfg-commands'),/native vlan 120/);
    assert.equal(await page.isDisabled('#pc-apply'),true);
    // Back shows what was typed.
    await page.click('#pc-back');
    await page.waitForSelector('#pc-form');
    assert.equal(await page.inputValue('#pc-form [name=native_vlan]'),'120');
    await page.fill('#pc-form [name=native_vlan]',native);
    await page.fill('#pc-form [name=description]','Port form check');
    assert.equal(await page.locator('#pc-summary li').count(),1);
    await page.click('#pc-apply');
    await page.waitForSelector('#pc-review .cfg-commands pre');
    assert.match(await page.locator('#pc-review .cfg-steps [aria-current]').innerText(),/2\s*Review/);
    await page.click('#pc-apply');
    await page.waitForSelector('#pc-form .pc-note.ok');
    assert.equal(await page.isDisabled('#pc-apply'),true);
    await page.click('#port-config .actions [data-pc-close]');
    assert.match(await page.innerText('#list tbody tr'),/Port form check/);
    // Several ports: tick one, shift-click another, set the same value on the whole range.
    await page.click('#port-scopes [data-state=""]');
    await page.locator('#list .port-pick').nth(5).click();
    await page.locator('#list .port-pick').nth(7).click({modifiers:['Shift']});
    assert.equal(await page.innerText('#port-selected-count'),'3 ports selected');
    await page.click('#port-bulk');
    await page.waitForSelector('#pc-form');
    assert.equal(await page.innerText('#port-config-title'),'Configure 3 ports');
    assert.equal(await page.isDisabled('#pc-apply'),true);
    await page.fill('#pc-form [name=description]','Range check');
    await page.click('#pc-apply');
    // The review lists every port and the commands, and waits for one click.
    const go=async()=>{await page.waitForFunction(() => /^Apply to 3 ports$/.test(document.querySelector('#pc-apply:not([hidden])')?.textContent));await page.click('#pc-apply')};
    await go();
    await page.waitForFunction(() => /3 ports changed/.test(document.querySelector('#pc-many-note')?.textContent));
    // Undo puts back what each port had, and the same change can be made again.
    assert.equal(await page.innerText('#pc-apply'),'Undo 3 ports');
    await page.click('#pc-apply');
    await go();
    await page.waitForFunction(() => /Undo/.test(document.querySelector('#port-config-title').textContent) && /3 ports changed/.test(document.querySelector('#pc-many-note')?.textContent));
    assert.doesNotMatch(await page.innerText('#list'),/Range check/);
    await page.click('#pc-apply');
    await go();
    await page.waitForFunction(() => [...document.querySelectorAll('.pc-progress em')].length===3 && /Range check/.test(document.querySelector('#list').textContent));
    await page.click('#port-config .actions [data-pc-close]');
    assert.equal((await page.innerText('#list')).match(/Range check/g).length,3);
    assert.match(await page.innerText('#port-selection'),/Tick ports to change several at once/);
    assert.equal(await page.isHidden('#port-bulk'),true);
    // Select all takes every page of the filtered list, not only the rows on screen.
    await page.click('#port-select-shown');
    assert.ok(parseInt(await page.innerText('#port-selected-count'),10) > await page.locator('#list tbody tr').count());
    await page.click('#port-clear');
    await page.click('#port-scopes [data-state=trunk]');
    // The plan editor for routed ports, SVIs and VXLAN stays reachable under More settings.
    await page.click('#list [data-configure]');
    await page.click('#pc-other');
    await page.fill('#config-fields [name=native]','120');
    await page.fill('#config-fields [name=vlans]','120,121');
    await page.click('#config-preview');
    assert.match(await page.innerText('#config-error'),/Remove the native/);
    await page.fill('#config-fields [name=vlans]','121');
    await page.click('#config-preview');
    assert.match(await page.innerText('#config-lines'),/allowed vlan add 120,121\s+switchport trunk native vlan 120/);
    await page.click('#config-back');
    await page.click('#port-modes [data-kind=VXLAN]');
    await page.fill('#config-fields [name=vlan]','100');
    await page.fill('#config-fields [name=vni]','10100');
    await page.click('#config-preview');
    assert.match(await page.innerText('#config-lines'),/vn-segment 10100/);
    await page.keyboard.press('Escape');
    await page.selectOption('#state','locked');
    assert.equal(await page.locator('#list tbody tr').count(),1);
    await page.click('#list [data-interface]');
    await page.click('#edit-description');
    await page.fill('#guide-form [name=description]','Reception phone');
    await page.click('#guide-form [type=submit]');
    await page.waitForSelector('.port-current:has-text("Reception phone")');
    await page.keyboard.press('Escape');
    assert.match(await page.innerText('#list'),/Reception phone/);
    await page.click('nav [data-page=dashboard]');
    // The command helper opens on the most common platform in scope and fills values into every command.
    await page.click('nav [data-page=commands]');
    await page.waitForSelector('.cmd-page');
    assert.equal(await page.inputValue('#cmd-platform'),'nxos');
    await page.fill('[data-slot=interface]','Ethernet1/7');
    await page.fill('#cmd-search','trunk');
    assert.match(await page.innerText('[data-task=trunkadd]'),/interface Ethernet1\/7\s+switchport trunk allowed vlan add <vlan id>/);
    await page.selectOption('#cmd-platform','junos');
    assert.match(await page.evaluate(()=>location.hash),/#\/commands\?.*platform=junos/);
    assert.match(await page.innerText('[data-task=trunkadd]'),/set interfaces Ethernet1\/7 unit 0 family ethernet-switching vlan members <vlan id>/);
    await page.fill('#cmd-search','');
    await shot('commands');
    await page.click('nav [data-page=dashboard]');
    await page.click('#choose-org');
    assert.equal(await page.locator('#scope-results button').count(),3);
    assert.match(await page.innerText('#scope-directory'),/All organizations/);
    // A simulated UniFi site: one console reports its gateway, switches, ports and APs.
    await page.click('#scope-results [data-scope-id="homes"]');
    await page.waitForSelector('#scope-picker',{state:'hidden'});
    // Another organization opens at its overview. Its one site opens from there.
    await page.click('#directory .org-link[data-site="Lake house"]');
    // The console plus its two UniFi switches, each a device of its own.
    assert.equal(await page.locator('#list tbody tr').count(),3);
    await page.locator('#list tbody tr',{hasText:'office-switch'}).click();
    await page.locator('#ports').waitFor();
    assert.match(await page.innerText('#detail'),/Read through lake-house[\s\S]*Ubiquiti UniFi[\s\S]*USW Pro 24 PoE/);
    assert.match(await page.innerText('#detail'),/Switch face\s*20 of 26 connected/);
    // UniFi has no command line: no terminal, no console button and no command guide.
    for (const id of ['terminal-dock','switch-console','switch-commands']) assert(await page.isHidden('#'+id),id);
    await shot('unifi-switch');
    await page.keyboard.press('Escape');
    await page.locator('#list tbody tr',{hasText:'lake-house'}).click();
    await page.locator('#device-report .unifi-summary').waitFor();
    assert.match(await page.innerText('#device-report'),/UniFi console[\s\S]*Devices online\s*5 of 6/);
    assert.equal(await page.locator('#device-report .uports').count(),3);
    assert.match(await page.innerText('#device-report'),/boathouse-ap[\s\S]*Offline/);
    // WAN health from the console, with the UniFi Network version it reported.
    assert.match(await page.innerText('#device-report'),/Release\s*10\.1\.89[\s\S]*WAN[\s\S]*Lake Fiber[\s\S]*198\.51\.100\.7/i);
    await page.locator('#device-report h3',{hasText:'WAN'}).scrollIntoViewIfNeeded();
    await shot('unifi-console');
    await page.keyboard.press('Escape');
    // UniFi gives no rate per port here, so the dashboard shows the uplink of a switch and says so.
    await page.click('nav [data-page=noc]');
    await page.waitForSelector('#noc-view .traffic .totals');
    assert.match(await page.innerText('#noc-view .traffic'),/so this is the traffic of its uplink[\s\S]*Receive · RX\s*[\d.]+ [KMG]bps\s*Uplink of this switch/);
    assert.equal(await page.locator('#noc-view .traffic polyline').count(),2);
    assert.doesNotMatch(await page.innerText('#noc-view'),/IOS XE/);
    await shot('unifi-noc');
    await page.click('nav [data-page=dashboard]');
    await chooseScope('org','demo');
    await page.click('#choose-org');
    await page.click('#site-tab');
    await shot('scope-sites');
    await page.fill('#scope-query','east campus');
    await page.keyboard.press('Enter');
    assert.equal(await page.innerText('#site-name'),'East DC');
    assert.equal(await page.innerText('#count'),'4');
    // Site pages have no all-sites view. The organization overview covers every site.
    assert.equal(await page.locator('#site option:not([hidden])').count(),3);
    await page.click('#menu');
    assert(await page.isVisible('#tenant'));
    assert(await page.isVisible('#sidebar #scope-bar #choose-site'));
    assert(await page.locator('#scope-bar').evaluate(el=>el.scrollWidth<=el.clientWidth));
    await chooseScope('site','Central DC');
    await page.click('#menu');
    await shot('dashboard');
    await page.click('header .appearance-button');
    const palettes = new Set();
    for (const id of ['daylight','midnight','sage','violet','sand','evergreen','slate','espresso','graphite','lagoon','rosewood','twilight','contrast','ember','paper','lavender','blush','harbor','stratum']) {
      await theme(id);
      assert.equal(await currentTheme(),id);
      palettes.add(await page.locator('header').evaluate(el=>getComputedStyle(el).backgroundColor));
      await fit();
    }
    assert.equal(palettes.size,19);
    assert.deepEqual(await page.locator('#theme-list h3').allInnerTexts(),['DARK','LIGHT','AUTOMATIC']);
    await page.keyboard.press('Escape');
    if (await page.isVisible('#sidebar [data-page=devices]')) await page.click('[data-more=network]>summary');
    assert.equal(await page.isVisible('#sidebar [data-page=devices]'),false);
    await page.click('#menu');
    assert(await page.isVisible('#sidebar [data-page=devices]'));
    await page.click('#menu');
    assert.equal(await page.isVisible('#sidebar [data-page=devices]'),false);
    await page.click('#chart-type');
    await page.waitForSelector('.chart rect.online');
    await page.click('#chart-type');
    await page.waitForSelector('.chart polyline');
    // Health ranks interrupted collection above device problems. Demo connectors are simulated.
    await page.click('nav [data-page=health]');
    await page.waitForSelector('.health-summary');
    assert.equal(await page.locator('.health-state strong').innerText(),'Degraded');
    assert.equal(await page.locator('.health-issues li').count(),5); // includes the demo Lab connector's expiring certificate
    await page.locator('.health-connectors').getByText('east-connector-02').waitFor();
    // Versions at a glance: the simulated offline connector missed the latest release.
    const versions=page.locator('#health-view .panel.versions');
    await versions.getByText('1 behind').waitFor();
    assert.match(await versions.locator('tr').filter({hasText:'east-connector-02'}).innerText(),/a03e77c41b90[\s\S]*Docker[\s\S]*Update queued/);
    assert.match(await versions.innerText(),/Central offers connector version 5f1c0d9e2a7b/);
    assert.equal(await page.locator('#health-view > section.panel tbody tr').first().locator('td').count(),7);
    assert(await page.isVisible('#health-state.partial'));
    await fit();
    await shot('health');
    await page.locator('#health-view > section.panel tbody tr').filter({hasText:'Lab'}).locator('td').nth(2).click();
    await page.waitForFunction(()=>location.hash.includes('#/diagram') && location.hash.includes('site=Lab'));
    assert.equal(await page.locator('.topo-world .tnode[data-device]').count(),3);
    assert.equal(await page.locator('.topo-world .tap:not(.more)').count(),1);
    await page.click('.topo-world [data-device="13"]');
    await page.waitForSelector('#detail[open]');
    await page.keyboard.press('Escape');
    await chooseScope('site','Central DC');
    assert.equal(await page.locator('.topo-world .tnode[data-device]').count(),7);
    assert.equal(await page.locator('.topo-world .tap:not(.more)').count(),8);
    const zoom = ()=>page.locator('.topo-tools [data-zoom]').innerText();
    const fitted = await zoom();
    await page.click('[data-topo=in]');
    assert.notEqual(await zoom(),fitted);
    await page.click('[data-topo=fit]');
    assert.equal(await zoom(),fitted);
    await page.click('[data-topo=aps]');
    assert.equal(await page.locator('.topo-world .tap').count(),0);
    await page.click('[data-topo=aps]');
    // Port names stay hidden until asked for, and the toolbar sits outside the drawing.
    const labelOpacity = ()=>page.locator('.twires .tport.near').first().evaluate(el=>getComputedStyle(el).opacity);
    assert.equal(await labelOpacity(),'0');
    await page.click('[data-topo=ports]');
    assert.equal(await labelOpacity(),'1');
    await page.click('[data-topo=ports]');
    assert.equal(await page.locator('.topo-stage .topo-tools, .topo-stage .topo-legend').count(),0);
    assert.match(await page.locator('.tlink.phys').first().getAttribute('d'),/^M[\d.-]+ [\d.-]+(C|V)/);
    // Traffic moves both ways on links that carry some, and a refresh keeps the motion.
    assert.ok(await page.evaluate(()=>[...document.querySelectorAll('.tflow')].filter(el=>el.getAnimations().length).length)>10);
    await page.evaluate(()=>{ document.querySelector('.tflow').kept = true; diagramPage() });
    assert.ok(await page.evaluate(()=>document.querySelector('.tflow').kept));
    // Link matching: one cable for two reports, whatever each end calls the port.
    const matched = await page.evaluate(()=>{
      const make = (id,name,port,neighbors)=>({id,name,address:'192.0.2.'+id,platform:'iosxe',due:now()+99,latest:{stamp:now(),status:'online',
        ports:[{port,state:'connected',speed:'10G',rx_bps:1,tx_bps:2}],neighbors:neighbors.map(([port,remote_name,remote_port])=>({port,remote_name,remote_port,protocol:'LLDP'}))}});
      const read = (a,b,layout)=>siteLinks([a,b],{nodes:{},added:[],hidden:[],...layout}).map(l=>l.members.map(m=>[m.pa,m.pb,m.evidence]));
      const a = make('1','a','GigabitEthernet1/0/1',[['GigabitEthernet1/0/1','b.example.net','Et1']]);
      const cable = {a:{device:'2',port:'Eth1'},b:{device:'1',port:'Gi1/0/1'}};
      return [read(a,make('2','b','Ethernet1',[['Ethernet1','a(SIM1)','Uplink to core']])),read(a,make('2','b','Ethernet1',[])),
        read(a,make('2','b','Ethernet1',[]),{hidden:[cable]}),read(a,make('2','b','Ethernet1',[]),{hidden:[cable],added:[cable]})];
    });
    const both = ['GigabitEthernet1/0/1','Ethernet1'];
    assert.deepEqual(matched,[[[[...both,'both']]],[[[...both,'dispute']]],[],[[['Gi1/0/1','Eth1','manual']]]]);
    // Edit: move a device, pull a link end to another device, undo, save, and find it all again.
    await page.click('[data-topo=edit]');
    const middle = async selector=>{ const b = await page.locator(selector).first().boundingBox(); return [b.x+b.width/2,b.y+b.height/2] };
    const dragTo = async (from,to)=>{ await page.mouse.move(...from); await page.mouse.down(); await page.mouse.move(...to,{steps:6}); await page.mouse.up() };
    const leaf = '.tnode[data-node="5"]', place = ()=>page.evaluate(()=>topo.place.get('5').x);
    const start = await place(), from = await middle(leaf);
    await dragTo(from,[from[0]-30,from[1]+120]);
    const placed = await place();
    assert.ok(placed<start);
    assert.equal(await page.locator('#detail[open]').count(),0);
    await dragTo(await middle('[data-grip="0 4"][data-end=b]'),await middle('.tnode[data-node="3"]'));
    assert.deepEqual(await page.evaluate(()=>[topo.links.some(l=>l.key==='0 4'),topoEdit.draft.hidden.length,topoEdit.draft.added.length]),[false,1,1]);
    await page.click('[data-topo=undo]');
    assert.equal(await page.evaluate(()=>topo.links.some(l=>l.key==='0 4')),true);
    await page.click('[data-topo=save]');
    await page.waitForSelector('.topo-stage:not(.editing)');
    await page.click('nav [data-page=devices]');
    await page.click('nav [data-page=diagram]');
    assert.equal(await place(),placed);
    await page.click('[data-topo=edit]');
    await page.click('[data-topo=arrange]');
    await page.click('[data-topo=save]');
    await page.waitForSelector('.topo-stage:not(.editing)');
    await fit();
    await shot('diagram');
    // Clients sit under their switch or controller, with the port and its measured rate.
    await page.click('[data-topo=clients]');
    await page.waitForSelector('.tnode-clients .tcl.wired');
    assert.equal(await page.evaluate(()=>topo.clients.groups.every(g=>g.rows.every(r=>r.list[0].kind!=='wired' ||
      r.down===g.host.latest.ports.find(p=>p.port===r.list[0].port).tx_bps))),true);
    await shot('diagram-clients');
    await page.click('.tcl.wired');
    await page.waitForSelector('#client-drill[open]');
    assert.match(await page.innerText('#client-drill-body'),/Traffic\s+↓/i);
    await page.keyboard.press('Escape');
    await page.click('[data-topo=clients]');
    await page.waitForSelector('.tnode-clients',{state:'detached'});
    await page.click('#map-clients');
    await page.fill('#map-client-list input','022a.1000.0501');
    await page.waitForSelector('.tnode.located[data-node="0"]');
    await shot('map-clients');
    await page.click('#map-client-list [data-interface="Ethernet1/5"]');
    await page.waitForSelector('#ports[data-selected="Ethernet1/5"]');
    assert.match(await page.innerText('.port-clients'),/02:2a:10:00:05:01/);
    await page.fill('#port-search','022a10000402');
    assert.match(await page.innerText('#port-total'),/^1 of /);
    await page.click('#detail [data-close]');
    // Old Wired clients links open Clients filtered to wired.
    await page.evaluate(()=>navigate('wired'));
    await page.waitForSelector('#site-clients-view tbody tr');
    assert.equal(await page.inputValue('#sclient-kind'),'wired');
    await shot('wired');
    await page.fill('#sclient-search','02-2a-10-00-04-02');
    assert.equal(await page.locator('#site-clients-view tbody tr').count(),1);
    await page.fill('#sclient-search','');
    await page.selectOption('#sclient-kind','');
    await page.click('nav [data-page=noc]');
    await page.waitForSelector('.traffic .trend');
    // Ports get a card of their own only when someone pins them. Busiest ports lists the rest.
    assert.equal(await page.locator('.pin-card').count(),0);
    assert.equal(await page.locator('.ranking button').count(),5);
    await page.waitForSelector('.noc-talkers li');
    assert.match(await page.innerText('.noc-summary'),/Needs attention[\s\S]*Devices up[\s\S]*Internet[\s\S]*Metro Fiber/);
    assert.match(await page.innerText('.noc-talkers li:first-child .talker-volume strong'),/bps$/);
    assert.ok(await page.locator('.noc-problems .noc-list li').count()>0);
    assert.match(await page.innerText('.noc-maintenance'),/Restart in/);
    assert.match(await page.innerText('.noc-cves'),/Known exploited/);
    await page.click('[data-window=day]');
    await page.waitForSelector('[data-window=day][aria-pressed=true]');
    assert.match(await page.innerText('.noc-talkers li:first-child .talker-volume strong'),/B$/);
    await page.click('[data-window=now]');
    await page.waitForSelector('[data-window=now][aria-pressed=true]');
    await fit();
    await shot('noc');
    await page.locator('.traffic .trend').press('ArrowLeft');
    assert.match(await page.innerText('.traffic .trend-readout'),/RX .+ · TX /);
    await page.locator('.traffic .trend').blur();
    await page.click('[data-custom]');
    await page.fill('#noc-form [name=title]','Core traffic');
    await page.fill('#noc-form [type=search]','Ethernet1/5');
    await page.check('#noc-form [value="Ethernet1/5"]');
    await page.uncheck('#noc-form [name=panel][value=cves]');
    await shot('noc-settings');
    await page.click('#noc-form .primary');
    await page.waitForSelector('.pin-card[data-interface="Ethernet1/5"]');
    assert.equal(await page.locator('.noc-cves').count(),0);
    assert.equal(await page.locator('.noc-clients').count(),1);
    await page.click('[data-wall]');
    await page.waitForFunction(()=>location.hash.includes('wall=1'));
    await page.waitForSelector('#shell.wall .trend');
    await shot('wall');
    await page.click('[data-wall]');
    await page.click('nav [data-page=diagram]');
    assert.equal(await page.locator('.topo-world .tnode[data-device]').count(),7);
    await page.click('nav [data-page=settings]');
    await page.waitForSelector('#settings-view .update-card');
    assert.match(await page.locator('#settings-view > .view-note').textContent(),/Simulated update status/);
    // One card: what is available, the changes and the one button to press.
    assert.match(await page.locator('.update-card h2').textContent(),/An update is available/);
    assert.equal(await page.locator('.update-changes li').count(),3);
    assert.ok(await page.locator('#update-apply').isDisabled());
    assert.ok(await page.locator('#update-preferences select[name=keep]').isDisabled());
    // A failed last run opens by itself to show why; it folds to one line.
    assert.match(await page.locator('.update-last summary').textContent(),/Rolled back/);
    assert.equal(await page.locator('.update-last .update-steps li.error').count(),1);
    assert.ok(await page.locator('.update-last .alert').isVisible());
    await page.click('.update-last summary');
    assert.equal(await page.locator('.update-last .update-steps li').first().isVisible(),false);
    await page.click('.update-last summary');
    assert.ok(await page.locator('.update-last .update-steps li').first().isVisible());
    await fit();
    await shot('settings');
    // Rollback stays folded away until opened, with what each version does to the database.
    assert.equal(await page.locator('#rollback-panel').getAttribute('open'),null);
    await page.click('#rollback-panel summary');
    assert.equal(await page.locator('#rollback-panel tbody tr').count(),3);
    assert.match(await page.locator('#rollback-panel tbody tr').nth(1).textContent(),/Restores a backup/);
    assert.match(await page.locator('#rollback-panel tbody tr').nth(2).textContent(),/Not possible/);
    assert.equal(await page.locator('#rollback-panel [data-rollback]:disabled').count(),3);
    await page.locator('#rollback-panel').scrollIntoViewIfNeeded();
    await shot('settings-rollback');
    await page.click('[data-settings-tab=backups]');
    assert.equal(await page.locator('#settings-view tbody tr').count(),1);
    await page.click('[data-settings-tab=database]');
    assert.match(await page.locator('.settings-database').textContent(),/Bundled PostgreSQL/);
    await shot('settings-database');
    await page.click('[data-settings-tab=updates]');
    await page.click('nav [data-page=wireless]');
    await inventoryFits();
    assert.equal(await page.locator('#list tbody tr').count(),1);
    await shot('wireless');
    await page.click('#wireless-tabs [data-page=ssids]');
    await page.locator('#list').getByText('Training',{exact:true}).waitFor();
    await page.selectOption('#state','disabled');
    assert.equal(await page.locator('#list tbody tr').count(),1);
    await page.click('#wireless-tabs [data-page=wireless]');
    await page.click('#list [data-device="12"]');
    await page.waitForSelector('.radio-summary');
    assert.equal(await page.locator('.radio-summary strong').first().innerText(),'7');
    assert.equal(await page.locator('#inspection td .unjoined').count(),1);
    await shot('controller');
    await page.click('#inspection [data-ap="ap-0"]');
    await page.waitForSelector('#ap-clients .signal');
    assert.equal(await page.locator('#ap-radios meter').count(),3);
    assert.equal(await page.locator('#ap-title').innerText(),'dc1-ap-lobby');
    await shot('access-point');
    await page.fill('#client-search','192.0.2.100');
    assert.equal(await page.locator('#ap-clients [data-station]').count(),1);
    await page.click('#ap-clients [data-station]');
    await page.waitForSelector('#signal-chart svg');
    assert.equal(await page.locator('#client-title').textContent(),'Studio-MacBook-01');
    assert.match(await page.locator('#client-facts').innerText(),/192\.0\.2\.100/);
    assert.match(await page.locator('#client-facts').innerText(),/dc1-ap-lobby/);
    assert.equal(await page.locator('#roaming .move').count(),3);
    assert.match(await page.locator('#roam-source').textContent(),/Controller/);
    await shot('client');
    const current = await page.locator('#signal-readout').innerText();
    await page.locator('#signal-chart').press('ArrowLeft');
    assert.notEqual(current,await page.locator('#signal-readout').innerText());
    await page.click('#signal-range [data-hours="24"]');
    assert.equal(await page.locator('#signal-range [aria-pressed=true]').innerText(),'24h');
    assert.equal(await page.locator('#signal-chart .signal-segment').count(),2);
    await page.keyboard.press('Escape');
    assert.equal(await page.locator('#client-search').inputValue(),'192.0.2.100');
    await page.fill('#client-search','');
    await page.click('[data-station="client-0-10"]');
    await page.locator('#signal-chart').getByText(/No signal readings/).waitFor();
    assert.match(await page.locator('#client-facts').innerText(),/Unavailable/);
    await page.click('#client-panel [data-close]');
    await page.getByRole('button',{name:'Guest',exact:true}).click();
    const names = await page.locator('#ap-clients td[data-column=SSID]').allTextContents();
    assert(names.length>0 && names.every(name=>name==='Guest'));
    await page.fill('#client-search','no-such-station');
    await page.getByText('No clients match your search.').waitFor();
    await page.click('#ap-panel [data-close]');
    await page.waitForSelector('#ap-panel',{state:'hidden'});
    assert(await page.locator('#detail').isVisible());
    await page.keyboard.press('Escape');
    await page.click('#wireless-tabs [data-page=aps]');
    assert.equal(await page.locator('#list tbody tr').count(),8);
    await shot('access-points');
    await page.click('#list [data-controller="12"][data-ap="ap-1"]');
    await page.getByText('dc1-ap-atrium',{exact:true}).and(page.locator('#ap-title')).waitFor();
    await page.waitForSelector('#ap-clients .signal');
    assert.equal(await page.locator('#client-search').inputValue(),'');
    await page.click('#ap-clients [data-station]');
    assert.match(await page.locator('#roam-source').textContent(),/Observed from polls/);
    assert.equal(await page.locator('#roaming .move').count(),3);
    await page.click('#client-panel [data-close]');
    await page.click('#ap-panel [data-close]');
    await page.selectOption('#state','unjoined');
    assert.equal(await page.locator('#list tbody tr').count(),1);
    await page.click('#list [data-ap]');
    await page.locator('#ap-message').getByText(/not joined/).waitFor();
    assert(await page.isHidden('#ap-content'));
    await page.keyboard.press('Escape');
    await chooseScope('site','Lab');
    await page.waitForSelector('#clear');
    await page.click('#clear');
    assert.equal(await page.locator('#list tbody tr').count(),1);
    await page.click('#list [data-ap]');
    await page.getByText('No clients connected.').waitFor();
    await page.locator('#ap-radios .no-reading').waitFor();
    await page.keyboard.press('Escape');
    await chooseScope('tenant','north');
    await page.click('nav [data-page=inventory]');
    assert.equal(await page.locator('#list tbody tr').count(),4);
    // Simulated HPE Aruba switches: the model's port mix fills the face, uplinks are SFP.
    await page.click('#list tbody tr:has-text("north-cx-01")');
    await page.waitForSelector('#detail[open] #face-window');
    assert.match(await page.innerText('#detail'),/HPE Aruba AOS-CX|6300M/);
    assert.equal(await page.locator('#face-window .jack').count(),52);
    assert.match(await page.locator('#face-window .face-label').first().innerText(),/1–48 1000BASE-T.*49–52 SFP56/);
    await shot('aruba-cx-face');
    await page.keyboard.press('Escape');
    await page.click('#list tbody tr:has-text("north-ps-01")');
    await page.waitForSelector('#detail[open] #face-window');
    assert.equal(await page.locator('#face-window .jack').count(),52);
    assert.match(await page.locator('#face-window .face-label').first().innerText(),/49–52 SFP\+/);
    await shot('aruba-aoss-face');
    await page.keyboard.press('Escape');
    await chooseScope('tenant','demo');
    await openDirectory('site');
    await shot('sites');
    await page.click('#directory .org-link[data-site="East DC"]');
    assert.equal(await page.locator('#list tbody tr').count(),4);
    await page.click('[data-page=dashboard]');
    await page.selectOption('#range','168');
    await page.locator('.bars button').first().focus();
    assert.match(await page.locator('#readout').innerText(),/online/);
    await page.selectOption('#range','1');
    await page.click('[data-filter=attention]');
    assert.equal(await page.locator('#list tbody tr').count(),1);
    assert.equal(await page.evaluate(()=>location.hash),'#/devices?org=demo&site=East+DC&state=attention');
    await page.locator('#list tbody tr').first().locator('td').nth(3).click();
    await page.waitForSelector('#detail[open]');
    assert.match(await page.evaluate(()=>location.hash),/&device=/);
    await page.keyboard.press('Escape');
    await page.waitForFunction(()=>!location.hash.includes('device='));
    await page.reload();
    await page.click('#demo');
    await page.waitForSelector('#list tbody tr');
    assert.equal(await page.locator('#title').innerText(),'Devices');
    assert.equal(await page.locator('#state').inputValue(),'attention');
    assert.equal(await page.inputValue('#site'),'East DC');
    assert.equal(await page.locator('#list tbody tr').count(),1);
    await chooseScope('site','Central DC');
    await page.click('[data-page=dashboard]');
    await page.click('#list [data-device="0"]');
    await page.waitForSelector('#ports button');
    assert.equal(await page.locator('#ports button').count(),54);
    assert.equal(await page.locator('#ports .wide button').count(),6);
    assert.equal(await page.locator('#ports .tone-slow').count(),2);
    assert.equal(await page.locator('#ports .jack .tone-disabled').count(),1);
    assert.equal(await page.locator('#ports .jack .tone-fault').count(),1);
    // The face follows the model's port map: a summary line, an always-complete legend,
    // and previous/next stepping through the ports in front-panel order.
    assert.equal(await page.locator('#face-window .face-label').first().innerText(),'1–48 10GBASE-T   ·   49–54 QSFP28');
    assert.match(await page.innerText('.face-key'),/Connected[\s\S]*10 \/ 100 Mbps[\s\S]*Disconnected[\s\S]*Disabled[\s\S]*Error \/ security lock/);
    assert(await page.locator('#face-back').isDisabled());
    await page.click('#face-next');
    assert.match(await page.locator('#ports [aria-pressed=true]').getAttribute('aria-label'),/^Ethernet1\/1 /);
    await page.click('#face-next');
    assert.match(await page.locator('#ports [aria-pressed=true]').getAttribute('aria-label'),/^Ethernet1\/2 /);
    await page.click('#face-back');
    assert.match(await page.locator('#ports [aria-pressed=true]').getAttribute('aria-label'),/^Ethernet1\/1 /);
    await page.click('#ports button');
    await page.locator('#detail').evaluate(el=>el.scrollTop=el.scrollHeight);
    assert(await page.locator('#detail [data-close]').evaluate(el=>el.getBoundingClientRect().top>=0));
    await page.locator('#detail').evaluate(el=>el.scrollTop=0);
    assert(await page.locator('#face-window').evaluate(el=>el.scrollWidth<=el.clientWidth));
    await page.setViewportSize({width:1376,height:1070});
    await shot('device');
    await page.click('#switch-config');
    assert.equal(await page.inputValue('#config-port'),'Ethernet1/1');
    await page.fill('#config-fields [name=description]','Server 1');
    await page.click('#config-preview');
    assert.match(await page.innerText('#config-lines'),/description Server 1/);
    await page.click('#config-open');
    await page.click('#terminal-step');
    await page.keyboard.press('Enter');
    await page.waitForFunction(()=>document.querySelector('#terminal .xterm-rows').textContent.includes('(config)'));
    await page.click('#terminal-close');
    await page.click('#terminal-open');
    await page.keyboard.type('show ip route');
    await page.keyboard.press('Enter');
    await page.waitForFunction(()=>document.querySelector('#terminal .xterm-rows').textContent.includes('198.51.100.0'));
    await page.locator('#terminal-panel').evaluate(el=>el.scrollIntoView({block:'end'}));
    assert(await page.isVisible('#detail #ports'));
    assert(await page.isVisible('#detail #terminal-panel'));
    await page.waitForFunction(()=>{
      const screen=document.querySelector('#terminal .xterm-screen').getBoundingClientRect();
      const box=document.querySelector('#terminal').getBoundingClientRect();
      return screen.bottom<=box.bottom && screen.right<=box.right;
    });
    await shot('terminal');
    await page.setViewportSize({width:1376,height:816});
    await page.click('#terminal-close');
    await page.locator('#port-info').scrollIntoViewIfNeeded();
    assert.equal(await page.locator('#port-info li').count(),2);
    assert.match(await page.locator('#port-info').innerText(),/VLAN 120 → 100/);
    await page.locator('.port-panel').evaluate(el=>el.scrollIntoView({block:'start'}));
    await shot('port');
    const gaps = await page.evaluate(()=>{
      const current = {port:'Ethernet1',state:'connected',speed:'1G',vlan:null};
      const old = {...current,state:'notconnect',speed:'10G',vlan:'100'};
      return portHistory(current,[{stamp:3,ports:[current]},{stamp:2,ports:null},{stamp:1,ports:[old]}]);
    });
    assert.match(gaps,/Waiting for consecutive readings/);
    assert.match(gaps,/class="missing"/);
    assert(!gaps.includes('→'));
    await page.fill('#port-search','Ethernet1/12');
    assert.equal(await page.locator('#port-list tbody tr').count(),1);
    assert.equal(await page.locator('#ports button:enabled').count(),1);
    await page.click('#port-list [data-interface]');
    assert.match(await page.locator('#port-info').innerText(),/No changes/);
    await page.selectOption('#port-state','other');
    await page.getByText('No matching interfaces.').waitFor();
    assert.equal(await page.locator('#ports [aria-pressed=true]').count(),0);
    await page.click('#switch-routes');
    await page.waitForSelector('#route-output [data-plan=BGP]');
    assert.equal(await page.inputValue('#route-device'),'0');
    await shot('routing');
    const validated=await page.evaluate(()=>{
      const config={
        Interface:{state:'Enable'},'Access VLAN':{vlan:'10'},Trunk:{vlans:'10,11'},
        VLAN:{vlan:'20',name:'Servers'},'Routed port':{address:'192.0.2.1/31'},
        SVI:{vlan:'20',address:'192.0.2.1/24'},Static:{network:'2001:db8::/48',hop:'2001:db8:1::2'},
        BGP:{local:'64512',remote:'64513',peer:'192.0.2.2',id:'192.0.2.1'},
        OSPF:{process:'10',id:'192.0.2.1',area:'0.0.0.0'},OSPFv3:{process:'1',id:'192.0.2.1',area:'0'},
        'IS-IS':{tag:'CORE',net:'49.0001.0000.0000.0001.00'},
        EIGRP:{as:'100',network:'192.0.2.0/24'},RIP:{tag:'EDGE',major:'10.0.0.0'},PIM:{},
        'Neighbor discovery':{protocols:'LLDP',scope:''}
      };
      const plans=[true,false].flatMap(nx=>editKinds.map(k=>buildPlan(nx,k,nx?'Ethernet1/1':'Gi1/0/1',config[k])));
      try {
        buildPlan(false,'Interface','Gi1/0/1',{description:'bad;shutdown'});
        return false;
      } catch {
        return plans.length===30 && plans.every(lines=>lines[0]==='configure terminal' &&
          lines.at(-1)==='end' && !lines.join(' ').includes('undefined'));
      }
    });
    assert(validated);
    await page.click('#route-output [data-plan=BGP]');
    for (const [name,value] of Object.entries({local:'64512',remote:'64513',peer:'192.0.2.2',id:'192.0.2.1'}))
      await page.fill('#config-fields [name='+name+']',value);
    await shot('configure');
    await page.click('#config-preview');
    assert.match(await page.innerText('#config-lines'),/neighbor 192.0.2.2 remote-as 64513/);
    await page.click('#config-panel [data-close]');
    await page.click('[data-route=diagnostics]');
    for (const [address,count] of [['10.20.1.1',2],['2001:db8:1::2',1],['10.20.5.4',1]]) {
      await page.fill('#route-ip',address);
      await page.click('#route-lookup button');
      assert.equal(await page.locator('#route-output tbody tr').count(),count);
    }
    await page.click('[data-route=changes]');
    assert.match(await page.innerText('#route-output'),/Removed/);
    await page.click('[data-route=neighbors]');
    await page.selectOption('#route-protocol','BGP');
    assert.equal(await page.locator('#route-output tbody tr').count(),2);
    await page.click('[data-peer="1"]');
    await page.locator('#peer-title').getByText(/192.0.2.5/).waitFor();
    assert.match(await page.innerText('#peer-facts'),/Established/);
    await shot('peer');
    await page.click('#peer-lookup');
    assert.match(await page.innerText('#route-output'),/192.0.2.0\/24/);
    // dc2-core-01 is at East DC, so the routing page follows that site.
    await chooseScope('site','East DC');
    await page.selectOption('#route-device','6');
    await page.click('#route-edit');
    await page.fill('#config-fields [name=network]','198.51.100.2/24');
    await page.fill('#config-fields [name=hop]','192.0.2.2');
    await page.click('#config-preview');
    await page.waitForSelector('#config-error:visible');
    await page.fill('#config-fields [name=network]','198.51.100.0/24');
    await page.click('#config-preview');
    assert.match(await page.innerText('#config-lines'),/255.255.255.0/);
    await page.click('#config-panel [data-close]');
    await page.setViewportSize({width:360,height:800});
    await fit();
    await shot('mobile-routing');
    await page.click('#route-console');
    assert(await page.locator('#terminal-panel').evaluate(el=>el.scrollWidth<=el.clientWidth));
    assert(await page.isVisible('#detail #terminal-panel'));
    await shot('mobile-terminal');
    await page.click('#terminal-close');
    await page.click('#detail [data-close]');
    await page.setViewportSize({width:1376,height:816});
    await chooseScope('site','Central DC');
    await page.click('[data-page=wizards]');
    await page.click('#vpc-open');
    await page.waitForSelector('#vpc-pair:visible');
    await shot('vpc-setup');
    await page.setViewportSize({width:360,height:800});
    assert(await page.locator('#vpc').evaluate(el=>el.scrollWidth<=el.clientWidth));
    await shot('mobile-vpc');
    await page.setViewportSize({width:1376,height:816});
    await page.click('#vpc-next');
    await page.waitForSelector('#vpc-links:visible');
    const links=page.locator('#vpc-interfaces select');
    assert.equal(await links.count(),4);
    const previous=await links.nth(1).inputValue();
    await links.nth(1).selectOption(await links.first().inputValue());
    await page.click('#vpc-next');
    await page.locator('#vpc-alert').getByText(/different interfaces/).waitFor();
    await links.nth(1).selectOption(previous);
    await page.click('#vpc-next');
    await page.waitForSelector('#vpc-review:visible');
    assert.equal(await page.locator('#vpc-review pre').count(),2);
    await page.check('#vpc-check');
    await shot('vpc-review');
    await page.click('#vpc-next');
    await page.waitForSelector('#vpc-clock');
    await shot('vpc-timer');
    await page.click('#vpc [data-close]');
    await page.click('#vpc-open');
    await page.waitForSelector('#vpc-clock');
    await page.click('#vpc-back');
    await page.locator('#vpc-result').getByText('Rolled back').waitFor();
    await page.click('#vpc-next');
    await page.click('#vpc-next');
    await page.click('#vpc-next');
    await page.check('#vpc-check');
    await page.click('#vpc-next');
    await page.waitForSelector('#vpc-clock');
    await page.click('#vpc-next');
    await page.locator('#vpc-result').getByText('Confirmed',{exact:true}).waitFor();
    await page.click('#vpc [data-close]');
    await page.click('[data-page=dashboard]');
    await page.click('[data-device="3"]');
    await page.getByText('No interface data reported.').waitFor();
    await page.keyboard.press('Escape');
    await chooseScope('site','East DC');
    assert.equal(await page.locator('#list tbody tr').count(),4);
    await page.click('[data-filter=connected]');
    await page.fill('#search','Gi1/0/1');
    await page.getByText('Gi1/0/12',{exact:true}).first().waitFor();
    await page.getByText('Gi1/0/12',{exact:true}).first().click();
    await page.locator('#port-info strong').getByText('Gi1/0/12',{exact:true}).waitFor();
    await page.waitForSelector('.peer-info');
    assert.match(await page.innerText('.peer-info'),/Cisco 8841 · Phone/);
    assert.equal(await page.locator('.trace-link').count(),2);
    await page.selectOption('#port-state','multi');
    await page.fill('#port-search','desk-phone-12');
    assert.equal(await page.locator('#port-list tbody tr').count(),1);
    await page.fill('#port-search','');
    await page.locator('.port-panel').evaluate(el=>el.scrollIntoView({block:'start'}));
    await shot('port-discovery');
    await page.click('.trace-link[data-mac="02:2a:10:06:0c:02"]');
    await page.waitForSelector('.trace-hop:enabled');
    assert.equal(await page.locator('.trace-hop').count(),2);
    const trace=await page.innerText('#trace-results');
    assert.match(trace,/Connected through desk-phone-12 on dc2-core-01 Gi1\/0\/12/);
    assert.match(trace,/Behind phone[\s\S]*Seen through uplink/);
    assert.match(trace,/Evidence|No evidence from dc2-edge-01/);
    await shot('mac-sightings');
    await page.click('.trace-hop:enabled');
    await page.waitForSelector('#ports[data-selected="Te1/1/3"]');
    assert.match(await page.innerText('#device-title'),/dc2-core-02/);
    await page.click('.peer-jump');
    await page.waitForSelector('#ports[data-selected="Te1/1/3"]');
    assert.match(await page.innerText('#device-title'),/dc2-core-01/);
    await page.selectOption('#port-state','peers');
    // Four managed links plus the simulated unmanaged switch and access point.
    assert.equal(await page.locator('#port-list tbody tr').count(),6);
    await page.click('#detail [data-close]');
    // Discovered devices: two reports of one switch make one candidate, conflicts need review.
    await chooseScope('site','Lab');
    await page.click('nav [data-page=devices]');
    await page.click('#device-tabs [data-page=discovered]');
    const found=page.locator('#discovered-view tbody tr');
    await found.first().waitFor();
    assert.match(await found.filter({hasText:'dc1-leaf-01.lab'}).innerText(),/Needs review/);
    assert.match(await found.filter({hasText:'lab-tor-old'}).innerText(),/Expired/);
    await chooseScope('site','Central DC');
    assert.match(await found.filter({hasText:'rack-mgmt-sw'}).innerText(),/Needs review/);
    await found.filter({hasText:'rack-mgmt-sw'}).locator('[data-review]').click();
    assert.match(await page.innerText('#discovered-body'),/Resolve the conflict/);
    await page.click('#discovered-review [data-close]');
    await chooseScope('site','East DC');
    assert.equal(await found.filter({hasText:'idf-3-sw'}).count(),1);
    assert.match(await found.filter({hasText:'idf-3-sw'}).innerText(),/Not managed[\s\S]*dc2-core-01 Gi1\/0\/40, dc2-core-02 Gi1\/0\/40/);
    await shot('discovered');
    // A simulated connector scan lists identified switches. Adopting needs the server.
    const scanned=page.locator('#discovered-view .scans tbody tr');
    await scanned.first().waitFor();
    assert.match(await scanned.filter({hasText:'10.20.0.31'}).innerText(),/east-idf-31[\s\S]*Ready to adopt/);
    assert.match(await scanned.filter({hasText:'10.20.0.40'}).innerText(),/Not identified/);
    assert.equal(await page.locator('#new-scan, [data-adopt]').count(),0);
    await found.filter({hasText:'idf-3-sw'}).locator('[data-review]').click();
    await page.click('#discovered-add');
    assert.equal(await page.inputValue('#enroll [name=address]'),'192.0.2.40');
    assert.equal(await page.inputValue('#enroll [name=site]'),'East DC');
    await page.click('#modal .dialog-head [data-close]');
    await page.waitForSelector('#modal',{state:'hidden'});
    // The diagram marks one-sided links and shows unmanaged switches only on request.
    await chooseScope('site','East DC');
    await page.click('nav [data-page=diagram]');
    assert.equal(await page.locator('.tnode.found').count(),0);
    await page.click('[data-topo=found]');
    assert.equal(await page.locator('.tnode.found').count(),1);
    assert.equal(await page.locator('.tlink.found').count(),2);
    await shot('diagram-discovered');
    // Clients is the one place for clients: wired and wireless together, one row per MAC,
    // with IP, MAC and a cable or Wi-Fi icon. Wireless has no separate Clients tab.
    await chooseScope('site','Central DC');
    await page.click('nav [data-page=wireless]');
    assert.equal(await page.locator('#wireless-tabs [data-page=clients]').count(),0);
    await page.click('nav [data-page=site-clients]');
    await page.waitForSelector('#site-clients-view .wclient-list tbody tr');
    assert.equal(await page.innerText('#title'),'Clients');
    assert.match(await page.innerText('#site-clients-view .wclient-meta'),/switches reporting a MAC table[\s\S]*1 of 1 controller reporting/);
    assert.deepEqual(await page.locator('#site-clients-view thead th').allInnerTexts(),['Connection','Client','User','IP address','MAC address','Connected to','Last poll']);
    assert(await page.locator('#site-clients-view .conn.wired svg').count()>0);
    await page.selectOption('#sclient-kind','wireless');
    assert(await page.locator('#site-clients-view .conn.wireless svg').count()>0);
    await page.fill('#sclient-search','ipad');
    assert(await page.locator('#site-clients-view tbody tr').evaluateAll(rows=>rows.length>0 && rows.every(r=>/ipad/i.test(r.innerText))));
    await shot('wireless-clients');
    await page.locator('#site-clients-view .client-open[data-station]').first().click();
    await page.waitForSelector('#signal-chart svg');
    await page.click('#client-panel [data-close]');
    await page.fill('#sclient-search','');
    await page.selectOption('#sclient-kind','');
    const macs = await page.locator('#site-clients-view tbody td[data-column="MAC address"]').allInnerTexts();
    assert.equal(new Set(macs).size,macs.length);
    await page.selectOption('#sclient-kind','wireless');
    assert(await page.locator('#site-clients-view tbody tr').evaluateAll(rows=>rows.length>0 && rows.every(r=>/Wireless/.test(r.innerText))));
    await page.selectOption('#sclient-kind','wired');
    assert(await page.locator('#site-clients-view tbody tr').evaluateAll(rows=>rows.length>0 && rows.every(r=>/Wired/.test(r.innerText))));
    await shot('site-clients');
    await page.selectOption('#sclient-kind','');
    // VLANs at a site: one row per VLAN with gateway subnets and client-address subnets.
    await page.click('nav [data-page=vlans]');
    await page.waitForSelector('#vlans-view .vlan-list tbody tr');
    assert.equal(await page.innerText('#title'),'VLANs');
    assert.deepEqual(await page.locator('#vlans-view .vlan-list thead th').allInnerTexts(),['VLAN','Subnets','Clients','Wired','Wireless','SSIDs','Switches']);
    const vlanNames = await page.locator('#vlans-view .vlan-list [data-vlan]').allInnerTexts();
    assert.equal(new Set(vlanNames).size,vlanNames.length);
    assert.match(await page.innerText('#vlans-view .vlan-list'),/Gateway/);
    await page.locator('#vlans-view .vlan-list [data-vlan]').first().click();
    await page.waitForSelector('#vlans-view .vlan-detail tbody tr');
    await shot('site-vlans');
    await page.click('#vlans-view [data-vclose]');
    // Discovery settings are a reviewed plan only. Nothing is sent to the switch.
    await page.evaluate(()=>configureSwitch(devices.find(d=>d.name==='dc2-core-01'),undefined,'Neighbor discovery'));
    await page.selectOption('#config-form [name=protocols]','LLDP and CDP');
    await page.selectOption('#config-form [name=scope]','Gi1/0/40');
    await page.click('#config-preview');
    assert.equal(await page.innerText('#config-lines'),
      'configure terminal\nlldp run\ncdp run\ninterface Gi1/0/40\n lldp transmit\n lldp receive\n cdp enable\nend');
    await page.click('#config-panel [data-close]');
    await page.keyboard.press('Control+k');
    await page.fill('#query','dashboard');
    await page.keyboard.press('Enter');
    await chooseScope('site','Central DC');
    await page.locator('#title').click();
    for (const width of [1024,901,805,390,320]) {
      await page.setViewportSize({width,height:844});
      await fit();
      await inventoryFits();
      await shot('dashboard-'+width);
    }
    await page.setViewportSize({width:390,height:844});
    await page.click('#menu');
    await page.click('#choose-site');
    await fit();
    await shot('mobile-scope');
    await page.keyboard.press('Escape');
    await page.click('nav [data-page=noc]');
    await page.waitForSelector('.traffic .trend');
    await fit();
    await shot('mobile-noc');
    await page.click('#menu');
    await page.click('[data-page=devices]');
    await page.selectOption('#order','0');
    const ascending = await page.locator('#list [data-device]').allTextContents();
    await page.click('#direction');
    assert.deepEqual(await page.locator('#list [data-device]').allTextContents(),ascending.reverse());
    await inventoryFits();
    await shot('mobile-devices');
    await page.click('#menu');
    await page.evaluate(()=>{const more=document.querySelector('.nav-more[data-more=network]'); if (!more.open) more.querySelector('summary').click()});
    await page.click('nav [data-page=interfaces]');
    await inventoryFits();
    await shot('mobile-interfaces');
    await page.locator('#list [data-device]').first().click();
    await page.waitForSelector('#ports button');
    await page.locator('#detail').evaluate(el=>el.scrollTop=0);
    await shot('mobile-detail');
    await page.click('#ports button');
    assert(await page.locator('#port-list .scroll').evaluate(el=>el.scrollWidth<=el.clientWidth));
    assert(await page.locator('#detail').evaluate(el=>el.scrollWidth<=el.clientWidth));
    await page.click('#detail [data-close]');
    await page.setViewportSize({width:320,height:844});
    await inventoryFits();
    await page.fill('#search','no-such-port');
    await page.click('#clear');
    await inventoryFits();
    await page.click('#menu');
    await page.click('nav [data-page=wireless]');
    await fit();
    await inventoryFits();
    await shot('mobile-wireless');
    await page.click('#wireless-tabs [data-page=aps]');
    await fit();
    await inventoryFits();
    await shot('mobile-aps');
    await page.locator('#list [data-ap]').first().click();
    await page.waitForSelector('#ap-clients .signal');
    assert(await page.locator('#ap-panel,#ap-clients .scroll').evaluateAll(els=>els.length===2 && els.every(el=>el.scrollWidth<=el.clientWidth)));
    await shot('mobile-access-point');
    await page.click('#ap-clients [data-station]');
    await page.waitForSelector('#signal-chart svg');
    assert(await page.locator('#client-panel').evaluate(el=>el.scrollWidth<=el.clientWidth));
    await shot('mobile-client');
    await page.click('#client-panel [data-close]');
    await page.click('#ap-panel [data-close]');
    await page.locator('#list [data-device]').first().click();
    await page.waitForSelector('.radio-summary');
    assert(await page.locator('#inspection .scroll').evaluateAll(rows=>rows.length===3 &&
      rows.every(el=>el.scrollWidth <= el.clientWidth)));
    await shot('mobile-controller');
    await page.click('#detail [data-close]');
    await page.click('#menu');
    await page.click('[data-page=devices]');
    await page.click('#add');
    await page.click('[data-profile=iosxe]');
    assert(await page.locator('#modal').evaluate(el=>el.scrollWidth<=el.clientWidth));
    await shot('mobile-add-switch');
    await page.click('#save');
    assert(await page.isHidden('#device-secret'));
    await page.fill('#enroll [name=name]','demo-campus-11');
    await page.fill('#enroll [name=address]','192.0.2.200');
    await page.fill('#enroll [name=site]','Lab');
    await page.click('#test-connection');
    await page.locator('#test-state').getByText('Simulated identity').waitFor();
    assert(await page.locator('#modal').evaluate(el=>el.scrollWidth<=el.clientWidth));
    await shot('mobile-test');
    await page.click('#save');
    await page.click('#save');
    await page.locator('#detail').getByText('Catalyst IOS XE',{exact:true}).waitFor();
    await page.click('#detail [data-close]');
    await page.click('#exit-demo');
    await page.waitForSelector('#local:not([hidden])');
    await fit();
    await shot('file-mobile');
    assert.deepEqual(errors,[]);
    console.log('Browser checks passed');
  } finally {
    if (browser) await browser.close();
    // A disconnected browser can leave a Windows test socket pending at shutdown.
    const cleanup=setTimeout(()=>proc.kill(),5000);
    cleanup.unref();
    if (origin) await fetch(origin+'/quit',{method:'POST'}).catch(()=>proc.kill());
    else proc.kill();
  }
})().catch(e=>{console.error(e);process.exitCode=1});
