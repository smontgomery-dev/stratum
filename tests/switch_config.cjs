// Run in the repository root. Configure on one simulated switch of every make
// (tests/switch_lab.py): the menu, the forms and the three steps are the same on all of
// them, and only the commands in the review differ.
const {chromium} = require('playwright');
const {spawn} = require('node:child_process');
const {once} = require('node:events');
const {randomUUID} = require('node:crypto');
const {createInterface} = require('node:readline');
const assert = require('node:assert/strict');

(async () => {
  const password = randomUUID();
  const proc = spawn(process.env.TEST_PYTHON || 'python', ['-W', 'ignore', 'tests/switch_lab.py'],
    {stdio:['ignore','pipe','inherit'], env:{...process.env, TEST_PASSWORD:password, LAB_PORT:'0'}});
  let browser, origin;
  try {
    const [port] = await Promise.race([once(createInterface({input:proc.stdout}), 'line'), once(proc, 'exit').then(() => { throw Error('Server exited') })]);
    origin = 'http://127.0.0.1:'+Number(port);
    browser = await chromium.launch({channel:process.env.TEST_BROWSER, headless:true});
    const page = await browser.newPage({viewport:{width:1376, height:900}});
    page.setDefaultTimeout(20000);
    const errors = [];
    page.on('pageerror', e => errors.push(e.message));
    const shot = name => process.env.SWITCH_SCREENSHOTS && page.screenshot({path:process.env.SWITCH_SCREENSHOTS+'/'+name+'.png', animations:'disabled'});
    await page.goto(origin+'/console/');
    await page.waitForSelector('#connection.ready');
    await page.fill('#username', 'operator');
    await page.fill('#password', password);
    await page.click('#enter');
    await page.click('#release-notes[open] footer button').catch(() => {});
    const {ids} = await (await fetch(origin+'/lab')).json();
    await page.waitForFunction(() => typeof devices !== 'undefined' && devices.length);
    const step = async () => (await page.locator('.cfg-steps [aria-current]').innerText()).replace(/\s+/g, '');
    const commands = async () => {
      const box = page.locator('.cfg-commands').first();
      return {os:await box.locator('header span').innerText(), text:await box.locator('pre').innerText()};
    };
    const tick = async form => { if (await page.locator(form+' [name=confirm]').count()) await page.check(form+' [name=confirm]') };
    const menus = new Set(), forms = new Set(), vlanForms = new Set(), lines = new Map();
    for (const [platform, id] of Object.entries(ids)) {
      await page.evaluate(id => switchSetup.open(devices.find(d => d.id === id)), id);
      await page.waitForSelector('#ss-pane .ss-head', {timeout:60000});
      menus.add((await page.locator('.ss-nav button').allInnerTexts()).map(t => t.split('\n')[0]).filter(t => t !== 'Routing protocols').join('|'));
      // The front of the switch, and the table under it.
      assert(await page.locator('#ss-ports .chassis').count(), platform+': no switch face');
      if (platform === 'iosxe') await shot('ports');

      // One port: settings, review with this switch's commands, apply.
      await page.click('#ss-pane tbody tr:nth-child(6) .ss-open');
      await page.waitForSelector('#pc-form');
      assert.equal(await step(), '1Settings');
      forms.add((await page.locator('#pc-form :is(input,select)[name], #pc-form .pc-seg').evaluateAll(list => list.map(el => el.name || el.dataset.name))).filter(n => n !== 'without_undo').join('|'));
      if (platform === 'junos') await shot('port-settings');
      // SONiC has no command for a description: the box is there and greyed out.
      if (await page.isDisabled('#pc-form [name=description]')) await page.click('#pc-form [data-name=enabled] [data-value=false]');
      else await page.fill('#pc-form [name=description]', 'Front desk');
      assert.equal(await page.innerText('#pc-apply'), 'Review');
      await page.click('#pc-apply');
      await page.waitForSelector('#pc-review');
      assert.equal(await step(), '2Review');
      const port = await commands();
      assert(port.text.trim(), platform+': no commands for the port');
      if (platform === 'junos') await shot('port-review');
      await tick('#pc-review');
      await page.click('#pc-apply');
      await page.locator('#pc-form .pc-note.ok').getByText('Applied and confirmed').waitFor();

      // A VLAN: the same three steps.
      await page.click('.ss-nav [data-topic=vlans]');
      await page.click('#ss-add');
      assert.equal(await step(), '1Settings');
      vlanForms.add((await page.locator('#ss-form label').allInnerTexts()).map(t => t.split('\n')[0]).join('|'));
      await page.fill('#ss-form [name=id]', '77');
      if (await page.locator('#ss-form [name=name]').count()) await page.fill('#ss-form [name=name]', 'CAMERAS');
      await page.click('#ss-next');
      await page.waitForSelector('#ss-pane .pc-changes');
      assert.equal(await step(), '2Review');
      const vlan = await commands();
      assert.equal(vlan.os, port.os);
      lines.set(platform, vlan);
      if (['junos','nxos'].includes(platform)) await shot('vlan-review-'+platform);
      await tick('#ss-form');
      await page.click('#ss-next');
      await page.locator('#ss-pane .pc-note.ok').getByText('Applied and confirmed').waitFor();
      // The dialog's close event comes a moment after Escape and ends what is open.
      await page.keyboard.press('Escape');
      await page.waitForSelector('#switch-setup:not([open])', {state:'attached'});
      await page.waitForTimeout(200);
    }
    // The same menu, the same port form and the same VLAN form on all ten.
    assert.equal(menus.size, 1, [...menus].join('\n'));
    assert.equal(forms.size, 1, [...forms].join('\n'));
    assert.equal(vlanForms.size, 1, [...vlanForms].join('\n'));
    assert.match([...menus][0], /^Ports\|Link aggregation\|VLANs\|IP interfaces\|Static routes\|VRFs\|Spanning tree\|Access lists\|Command line$/);
    // The commands are each make's own.
    assert.equal(lines.get('junos').os, 'Juniper Junos');
    assert.match(lines.get('junos').text, /^set vlans CAMERAS vlan-id 77$/m);
    assert.match(lines.get('nxos').text, /^vlan 77\n\s*name CAMERAS$/m);
    assert.match(lines.get('sonic').text, /config vlan add 77/);
    assert(new Set([...lines.values()].map(x => x.os)).size >= 9);

    // Several ports together, Meraki style: tick them, edit once, review, apply.
    await page.evaluate(id => switchSetup.open(devices.find(d => d.id === id)), ids.os10);
    await page.waitForSelector('#ss-bar');
    assert.match(await page.innerText('#ss-bar'), /Tick ports to change several at once/);
    await page.click('#ss-pane tbody tr:nth-child(5) .ss-pick');
    await page.click('#ss-pane tbody tr:nth-child(6) .ss-pick');
    assert.match(await page.innerText('#ss-bar'), /2 ports selected/);
    assert.equal(await page.locator('#ss-ports button[aria-pressed=true]').count(), 2);
    await shot('ports-selected');
    await page.click('#ss-edit');
    await page.waitForSelector('#pc-form');
    assert.equal(await step(), '1Settings');
    await page.fill('#pc-form [name=description]', 'Desks');
    await page.click('#pc-apply');
    await page.waitForFunction(() => /^Apply to 2 ports$/.test(document.querySelector('#pc-apply:not([hidden])')?.textContent));
    assert.equal(await step(), '2Review');
    assert.match((await commands()).text, /interface ethernet1\/1\/5\n\s*description Desks/);
    await shot('several-review');
    await page.click('#pc-apply');
    await page.waitForFunction(() => /2 ports changed/.test(document.querySelector('#pc-many-note')?.textContent));

    // A topic Stratum has no commands for yet is in the menu all the same, and says so.
    await page.evaluate(id => switchSetup.open(devices.find(d => d.id === id)), ids.sonic);
    await page.waitForSelector('#ss-pane .ss-head');
    const missing = page.locator('.ss-nav button.ss-off');
    if (await missing.count()) {
      await missing.first().click();
      await page.locator('#ss-pane').getByText('Not from Stratum on SONiC yet').waitFor();
      await shot('not-yet');
    }
    assert.deepEqual(errors, []);
    console.log('Configure on every make: ok');
  } finally {
    await browser?.close();
    if (origin) await fetch(origin+'/quit', {method:'POST'}).catch(() => {});
    proc.kill();
  }
})().catch(e => { console.error(e); process.exit(1) });
