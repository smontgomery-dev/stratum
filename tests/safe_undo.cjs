// Run in the repository root. "Apply all lines" against simulated switches: the undo is
// set first, called off after the last line, and left alone when contact is lost.
const {chromium} = require('playwright');
const {spawn} = require('node:child_process');
const {once} = require('node:events');
const {randomUUID} = require('node:crypto');
const {createInterface} = require('node:readline');
const assert = require('node:assert/strict');

const server = `
import asyncio, json, os, re, socket, tempfile
from contextlib import asynccontextmanager
from pathlib import Path
from types import SimpleNamespace
import uvicorn
from fastapi import FastAPI
with tempfile.TemporaryDirectory() as tmp:
    os.environ.update(STATE=tmp,LOCAL_HTTP="1",DATABASE_URL="sqlite:///"+tmp+"/undo.db",MANAGEMENT_CIDRS="192.0.2.0/24",
        STRATUM_KEY="",STRATUM_PUBLIC_URL="",STRATUM_REQUIRE_MFA="off",STRATUM_ACCESS_TEAM="")
    import api, db, gateway
    db.init()
    sent, mode = [], {"fail": ""}
    class Switch:
        """Just enough of a prompt: what arming and calling off an undo ask for."""
        def __init__(self, nexus):
            self.nexus, self.config, self.where, self.ask = nexus, set(), "", ""
        def answer(self, line):
            if self.ask:
                self.ask = ""
                return "\\r\\n8120 bytes copied in 1.2 secs"
            if line == "configure terminal":
                self.where = "(config)"
            elif line == "end":
                self.where = ""
            elif line.startswith(("event manager applet", "feature ", "scheduler ", "checkpoint ")):
                if mode["fail"] == "arm":
                    return "% Invalid input detected at '^' marker."
                self.config.add(line.split(" authorization")[0])
                return "....Done" if line.startswith("checkpoint") else ""
            elif line.startswith("no "):
                self.config = {x for x in self.config if not x.startswith(line[3:])}
            elif line.startswith("copy running-config flash:"):
                self.ask = "Destination filename [stratum-plan.cfg]? "
                return self.ask
            elif line.startswith("show event manager"):
                return "\\r\\n".join("1    applet    user    timer countdown     Off   " + x.split()[-1] for x in self.config if "applet" in x)
            elif line.startswith("show feature"):
                return "scheduler              1          " + ("enabled" if "feature scheduler" in self.config else "disabled")
            elif line == "show clock":
                return "23:58:41.120 CET Thu Dec 31 2026"
            elif line.startswith("show scheduler"):
                return "\\r\\n".join((x.split()[1] + " Name : " + x.split()[-1]).capitalize().replace("stratum-plan", "STRATUM-PLAN")
                    + ("\\r\\n  rollback running-config checkpoint STRATUM-PLAN best-effort" if " job " in x else "")
                    for x in self.config if x.startswith("scheduler"))
            elif line.startswith("show checkpoint"):
                return "\\r\\n".join("1) STRATUM-PLAN:" for x in self.config if x.startswith("checkpoint"))
            elif line and line == mode["fail"]:
                return "% Invalid input detected at '^' marker."
            return ""
    @asynccontextmanager
    async def connect(host,**opts):
        switch=Switch(host.endswith("22"))
        @asynccontextmanager
        async def process(**kwargs):
            queue=asyncio.Queue()
            queue.put_nowait("lab# ")
            typed=[""]
            def write(data):
                for key in data:
                    if key!="\\r":
                        typed[0]+=key
                        continue
                    line,typed[0]=typed[0],""
                    if line:
                        sent.append(line)
                    if mode["fail"]=="dead" and line.startswith("vlan"):
                        mode["fail"]="gone"
                    if mode["fail"]=="gone":
                        continue
                    out=switch.answer(line)
                    queue.put_nowait(line+"\\r\\n"+(out if switch.ask else out+"\\r\\nlab"+switch.where+"# "))
            async def read(n):
                return await queue.get()
            yield SimpleNamespace(stdin=SimpleNamespace(write=write,drain=lambda:asyncio.sleep(0)),
                stdout=SimpleNamespace(read=read),change_terminal_size=lambda *a:None)
        yield SimpleNamespace(create_process=process)
    gateway.asyncssh.connect=connect
    pins=Path(tmp)/"hosts"
    pins.write_text("mock")
    policy=Path(tmp)/"policy.json"
    os.environ["STRATUM_CONSOLE_GRANTS"]=str(policy)
    devices=[("cat","192.0.2.21","iosxe","C9200-24T"),("nex","192.0.2.22","nxos","N9K-C93108TC-EX")]
    policy.write_text(json.dumps([dict(tenant="default",actor="operator",device=n,address=ip,site="Lab",
        expires=db.now()+3000,access="configure",username="x",password="x",known_hosts=str(pins)) for n,ip,_,_ in devices]))
    with db.engine.begin() as c:
        db.run(c,"INSERT INTO users(name,digest,role) VALUES ('operator',:pw,'admin')",pw=db.digest(os.environ.pop("TEST_PASSWORD")))
        db.run(c,"INSERT INTO sites(tenant,name) VALUES ('default','Lab')")
        for n,ip,platform,model in devices:
            sample=dict(status="online",stamp=db.now(),release="1",model=model,serial="SIM-"+n,
                ports=[dict(port="Eth1/1",state="connected",speed="1G",vlan="1")])
            db.run(c,"""INSERT INTO devices(id,tenant,collector,site,name,address,platform,secret,latest,due)
                VALUES(:n,'default','local','Lab',:n,:ip,:p,:s,:j,:due)""",n=n,ip=ip,p=platform,
                s=db.vault().encrypt(b"[]").decode(),j=json.dumps(sample),due=db.now()+3600)
    app=FastAPI()
    app.mount("/console",api.app)
    @app.post("/mode/{fail:path}")
    def choose(fail):
        mode["fail"]="" if fail=="ok" else fail
        sent.clear()
    @app.get("/sent")
    def lines():
        return sent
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
    page.setDefaultTimeout(15000);
    const errors = [];
    page.on('pageerror', e => errors.push(e.message));
    await page.goto(origin+'/console/');
    await page.waitForSelector('#connection.ready');
    await page.fill('#username', 'operator');
    await page.fill('#password', password);
    await page.click('#enter');
    await page.click('#release-notes[open] footer button');
    const shot = name => process.env.UNDO_SCREENSHOTS && page.screenshot({path:process.env.UNDO_SCREENSHOTS+'/'+name+'.png', animations:'disabled'});
    const notice = text => page.waitForFunction(x => document.querySelector('#terminal-notice').textContent.includes(x), text, {timeout:60000}).catch(async () => { throw Error('Expected "'+text+'", got "'+await page.innerText('#terminal-notice')+'" after '+(await sent()).join(' | ')) });
    const sent = async () => (await fetch(origin+'/sent')).json();
    const plan = async (id, mode, lines) => {
      await fetch(origin+'/mode/'+encodeURIComponent(mode), {method:'POST'});
      await page.evaluate(() => { if (!document.querySelector('#terminal-panel').hidden) document.querySelector('#terminal-close').click() });
      await page.evaluate(([id, lines]) => { openConsole(devices.find(d => d.id === id), lines, true) }, [id, lines]);
      await page.waitForSelector('#terminal-connect:not([disabled])');
      if (await page.innerText('#terminal-connect') === 'Connect') await page.click('#terminal-connect');
      await page.locator('#terminal-state').getByText('Connected · Configure').waitFor();
      await page.click('#terminal-run');
      await page.click('#terminal-run');
    };
    const ios = ['configure terminal', 'vlan 30', 'name Voice', 'end', 'write memory'];

    await plan('cat', 'ok', ios);
    await notice('Setting automatic undo');
    await shot('arming');
    await notice('Applied 5 lines');
    let lines = await sent();
    const at = x => { const i = lines.indexOf(x); assert(i >= 0, x+' in '+lines.join(' | ')); return i };
    assert(at('copy running-config flash:stratum-plan.cfg') < at('vlan 30'));
    assert(lines.lastIndexOf('no event manager applet STRATUM-PLAN') > at('vlan 30'));
    assert(lines.lastIndexOf('no event manager applet STRATUM-PLAN') < at('write memory'));
    assert(at('delete /force flash:stratum-plan.cfg') < at('write memory'));

    // A line the switch refuses: the undo is called off and nothing is saved.
    await plan('cat', 'name Voice', ios);
    await notice('The switch refused line 3 of 5');
    lines = await sent();
    assert(lines.includes('no event manager applet STRATUM-PLAN') && !lines.includes('write memory'));

    // The switch cannot hold it: no line of the plan is sent until asked again.
    await plan('cat', 'arm', ios);
    await notice('could not hold an automatic undo');
    assert(!(await sent()).includes('vlan 30'));
    assert.equal(await page.innerText('#terminal-run'), 'Apply without automatic undo');
    await shot('without');
    await page.click('#terminal-run');
    await page.click('#terminal-run');
    await notice('Applied 5 lines');
    assert((await sent()).includes('vlan 30'));

    const nx = ['configure terminal', 'vlan 30', 'end', 'copy running-config startup-config'];
    await plan('nex', 'ok', nx);
    await notice('Applied 4 lines');
    lines = await sent();
    // 23:58:41 and 300 seconds, in whole minutes, is in the next year.
    assert(at('time start 2027:01:01:00:04') < at('checkpoint STRATUM-PLAN'));
    assert(at('checkpoint STRATUM-PLAN') < at('vlan 30'));
    for (const x of ['no scheduler schedule name STRATUM-PLAN', 'no scheduler job name STRATUM-PLAN', 'no feature scheduler', 'no checkpoint STRATUM-PLAN'])
      assert(at('vlan 30') < at(x) && at(x) < at('copy running-config startup-config'), x);

    // Contact is lost: the undo stays, and the page says what happens next.
    await plan('cat', 'dead', ios);
    await notice('The switch puts its earlier configuration back by itself by ');
    lines = await sent();
    assert(!lines.includes('no event manager applet STRATUM-PLAN') && !lines.includes('write memory'));
    await shot('lost');

    // The port dialog, with the server's answers played back: a switch that holds no
    // undo, the second choice, and contact lost after the change.
    const held = {description:'', enabled:true, mode:'trunk', access_vlan:1, voice_vlan:'off', native_vlan:1, allowed_vlans:'all',
      edge:false, bpdu_guard:'default', speed:'auto', duplex:'auto', poe:null, storm:'off', channel:null};
    const posts = [];
    let id = 0, job;
    const answer = (code, state, config, message = '') => { job = {id:'j'+(++id), code, state, config, message} };
    const view = () => ({supported:true, detail:'', enabled:true, blocked:'', can_enable:false, features:Object.keys(held).filter(k => k !== 'channel'),
      editable:['description','enabled','native_vlan','allowed_vlans'], speeds:['1000'], vlans:[1, 30], can_save:true, hint:'', approval:false, job});
    await page.route('**/devices/cat/port-config**', async route => {
      const url = route.request().url(), body = route.request().postDataJSON();
      if (url.endsWith('/read')) answer('read', 'done', held);
      else if (body && !body.approve) {
        posts.push(body);
        return route.fulfill({json:{plan:{digest:'d', changes:[], lines:[], warnings:['This is a trunk.'], needs_confirm:true, undo:'must', undo_note:'the switch puts the previous settings back by itself'}}});
      } else if (body) {
        posts.push(body);
        if (!body.without_undo) answer('no_undo', 'failed', held, 'The switch could not hold an automatic undo.');
        else {
          answer('undoing', 'queued', null, 'Stratum lost contact after the change.');
          setTimeout(() => answer('undone', 'failed', held, 'The previous settings were put back.'), 7000);
        }
      }
      await route.fulfill({json:view()});
    });
    await page.evaluate(() => { document.querySelector('#terminal-close').click(); portConfig.open(devices.find(d => d.id === 'cat'), 'Eth1/1') });
    await page.click('#pc-form [data-name=enabled] [data-value=false]');
    await page.click('#pc-apply');
    await page.locator('#pc-review').getByText('the switch puts the previous settings back by itself').waitFor();
    await shot('port-warning');
    await page.check('#pc-review [name=confirm]');
    await page.click('#pc-apply');
    await page.waitForSelector('#pc-without');
    await shot('port-without');
    await page.click('#pc-without');
    await page.locator('#pc-review').getByText('Without automatic undo').waitFor();
    await page.check('#pc-review [name=confirm]');
    await page.click('#pc-apply');
    await page.locator('#pc-warning').getByText('Stratum lost contact').waitFor();
    await shot('port-undoing');
    await page.locator('#pc-form .pc-note.failed').getByText('were put back').waitFor({timeout:20000});
    assert.deepEqual(posts.map(x => x.without_undo), [false, false, true, true]);
    assert.equal(posts.at(-1).settings.enabled, false);
    assert.deepEqual(errors, []);
    console.log('Safe undo in the terminal: ok');
  } finally {
    await browser?.close();
    if (origin) await fetch(origin+'/quit', {method:'POST'}).catch(() => {});
    proc.kill();
  }
})().catch(e => { console.error(e); process.exitCode = 1 });
