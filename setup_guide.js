'use strict';

// Overview › Getting started: walks an organization's administrators through setup.
// The server says which steps are done from the organization itself (setup_guide.py).
// This file holds the words, opens the console's own forms, and keeps a strip at the
// top of a page the guide sent someone to, so they can find their way back.
const setupGuide = (() => {
  const esc = escapeText;
  let data = null, open = '', picked = false, follow = null, at = 0, timer = 0, site = '', request = 0;

  // `run` opens a form over the guide. `page` leaves for another page, with the strip on top.
  const steps = {
    networks:{title:'Choose your management networks', brief:'The IP ranges Stratum may connect to.',
      text:'List the ranges your switches, firewalls and controllers are managed on, such as 10.20.0.0/16. Stratum only connects to addresses inside them.',
      facts:() => data.networks ? [['Networks', data.networks]] : [],
      // Below the platform, subnets are entered on each site, or in its relay's window.
      actions:() => platformAdmin ? [{label:data.networks ? 'Change networks' : 'Add networks', run:() => editOrg(activeOrganization())}]
        : [locations.length ? {label:'Add a site’s subnets', sites:true, run:() => editSite(locations.find(s => s.name === site) || locations[0])}
          : {label:'Add a site with its subnets', run:() => editSite()}]},
    sites:{title:'Add your sites', brief:'One for each building or location.',
      text:'Every device belongs to a site, and most pages show one site at a time. Add the address and the site appears on the map.',
      facts:() => locations.length ? [['Sites', names(locations.map(s => s.name))]] : [],
      actions:() => [{label:locations.length ? 'Add another site' : 'Add a site', run:() => editSite()},
        ...(locations.length ? [{label:'See all sites', page:'locations'}] : [])]},
    connector:{title:'Set up Stratum Relays', brief:'Connects a site’s devices to Stratum.',
      text:'A Stratum Relay is a small program on a Windows or Linux computer at the site. It polls the devices there and sends the results here over an outbound connection. Install one at each site this server cannot reach directly. If it reaches all your devices itself, mark this step as not needed.',
      // A connector needs its site's network, which its window asks for.
      needs:() => locations.length ? '' : 'sites',
      facts:() => locations.filter(s => s.remote).map(s => [s.name, s.connected ? `${s.connected} connected` : 'Waiting for its Stratum Relay']),
      actions:() => [{label:'Set up a Stratum Relay', sites:true, run:() => manageConnectors(locations.find(s => s.name === site) || locations[0])},
        ...(locations.some(s => s.remote) ? [{label:'See Stratum Relays', page:'connectors'}] : [])]},
    devices:{title:'Add your first device', brief:'A switch, firewall, wireless controller, VMware host or UPS.',
      text:'Have its management address and a read-only account ready. The form says what to turn on for each platform and tests the connection before saving. This step is done when the first device answers a poll.',
      needs:() => enrollmentEnabled ? '' : 'networks',
      facts:() => devices.slice(0, 4).map(d => [d.name, {online:'Online', partial:'Online, some data missing', pending:'Waiting for its first poll', stale:'Poll overdue',
        error:'Not answering' + (d.latest.reason ? ': ' + d.latest.reason : '')}[status(d)]]),
      actions:() => [{label:devices.length ? 'Add another device' : 'Add a device', run:() => enroll()},
        ...(devices.length ? [{label:'See devices', page:'devices'}] : [])]},
    alerts:{title:'Turn on alerts', brief:'Hear about it when something goes down.',
      text:'Connect the mailbox alerts are sent from, add who receives them, then turn on a rule such as Device down for 5 minutes for each site.',
      needs:() => locations.length ? '' : 'sites',
      checks:() => [['Mailbox connected', data.alerts.mailbox], ['Someone receives alert email', data.alerts.recipients], ['A rule is on', data.alerts.rule]],
      actions:() => [{label:'Set up alerts', page:'alerts'}]},
    backups:{title:'Back up configurations', brief:'Keep a history of every change.',
      text:'Choose how often each site is backed up. New devices follow the schedule of their site. Stratum stores a new version when a configuration changed, encrypted and with passwords removed.',
      needs:() => devices.length ? '' : 'devices',
      actions:() => [{label:'Set up backups', page:'backups'}]},
    logs:{title:'Receive device logs', brief:'Syslog and SNMP traps in one place.',
      text:'Point your devices’ syslog at Stratum, or at the Stratum Relay where there is one. The page shows the address and port to use. This step is done when the first message arrives.',
      needs:() => locations.length ? '' : 'sites',
      actions:() => [{label:'Open syslog and traps', page:'syslog'}]},
    people:{title:'Add your team', brief:'Give colleagues their own sign-in.',
      text:'Give each person full or read-only access to the organization, or to chosen sites only. A second administrator also helps if you are locked out.',
      actions:() => [{label:'Add administrators', page:'members'}]},
    account:{title:'Protect your account', brief:'Two-step sign-in for you.',
      text:'Add an authenticator app, so a stolen password is not enough to sign in as you. Keep the recovery codes somewhere safe.',
      actions:() => [{label:'Set up two-step sign-in', page:'account'}]},
  };
  const names = list => list.slice(0, 5).join(', ') + (list.length > 5 ? ` and ${list.length - 5} more` : '');
  const find = id => data?.steps.find(s => s.id === id);
  const state = id => { const s = find(id); return s?.done ? 'done' : s?.skipped ? 'skipped' : 'todo' };
  const left = () => data ? data.steps.filter(s => !s.done && !s.skipped) : [];
  // The first step that can be done now.
  const next = () => (left().find(s => !steps[s.id].needs?.()) || left()[0])?.id || '';
  const available = () => accessible('setup');

  function nav() {
    const button = document.querySelector('nav [data-page=setup]'), n = left().length;
    button.hidden = !available() || !data || (page !== 'setup' && (data.hidden || !n));
    $('setup-count').textContent = String(n);
    $('setup-count').hidden = !n;
    $('setup-count').title = `${n} step${n === 1 ? '' : 's'} left`;
  }
  async function load() {
    if (!available()) { data = null; return nav() }
    const id = ++request, result = await api('setup-guide');
    if (id === request && result) { data = result; at = Date.now() }
    nav();
  }
  async function save(body) {
    const id = ++request, result = await api('setup-guide', body);
    if (id === request && result) { data = result; at = Date.now() }
    nav();
  }

  // The strip above a page the guide sent someone to.
  async function bar() {
    const box = $('guide-bar');
    if (follow && page !== follow.page) follow = null;
    clearTimeout(timer);
    if (!follow || !data) { box.hidden = true; return }
    const done = state(follow.id) === 'done', after = next();
    const html = `<span class="guide-mark ${done ? 'done' : ''}">${done ? icon('check') : ''}</span>
      <p><b>${esc(steps[follow.id].title)}</b><span>${done ? after ? 'Done. Next: ' + esc(steps[after].title) : 'Done. That was the last step.' : esc(steps[follow.id].text)}</span></p>
      <button type="button" class="${done ? 'primary' : ''}" data-guide-back>${done ? after ? 'Next step' : 'Finish' : 'Back to the guide'}</button>`;
    if (box.key !== html) { box.key = html; box.innerHTML = html }
    box.hidden = false;
    // What is saved on the page counts within a few seconds.
    if (!done) timer = setTimeout(async () => {
      if (!document.hidden && !isOffline()) await load().catch(() => {});
      bar();
    }, 5000);
  }
  // Called for every page change and refresh.
  function refresh() {
    nav();
    bar();
    if (available() && page !== 'setup' && Date.now() - at > 60000) { at = Date.now(); load().catch(() => {}) }
  }

  function body(s) {
    const step = steps[s.id], needs = s.done ? '' : step.needs?.(), wait = step.wait?.() || '';
    const facts = step.facts?.() || [], checks = step.checks?.() || [], actions = needs ? [] : step.actions();
    const choose = actions.some(a => a.sites) && locations.length > 1
      ? `<label class="guide-site">Site<select data-guide-site>${locations.map(l => `<option ${l.name === site ? 'selected' : ''}>${esc(l.name)}</option>`).join('')}</select></label>` : '';
    return `<p>${step.text}</p>
      ${checks.length ? `<ul class="guide-checks">${checks.map(([text, ok]) => `<li class="${ok ? 'done' : ''}"><span class="guide-mark ${ok ? 'done' : ''}">${ok ? icon('check') : ''}</span>${text}<span class="guide-sr">${ok ? ', done' : ', not done'}</span></li>`).join('')}</ul>` : ''}
      ${facts.length ? `<dl class="guide-facts">${facts.map(([k, v]) => `<div><dt>${esc(k)}</dt><dd>${esc(v)}</dd></div>`).join('')}</dl>` : ''}
      ${wait ? `<p class="guide-note">${esc(wait)}</p>` : ''}
      ${needs ? `<p class="guide-note">First: ${esc(steps[needs].title.toLowerCase())}.</p>` : ''}
      <div class="guide-actions">${choose}
        ${needs ? `<button type="button" data-guide-open="${needs}">Go to that step</button>` : ''}
        ${actions.map((a, i) => `<button type="button" class="${i || s.done ? '' : 'primary'}" data-guide-run="${i}">${esc(a.label)}</button>`).join('')}
        ${s.optional && !s.done ? `<button type="button" class="guide-skip" data-guide-skip="${s.skipped ? '0' : '1'}">${s.skipped ? 'Put back on the list' : 'Not needed'}</button>` : ''}</div>`;
  }
  async function draw(root, current) {
    await load();
    if (current() && data) paint(root);
  }
  function paint(root) {
    const todo = left(), finished = data.steps.length - todo.length;
    if (!picked) open = next();
    if (!locations.some(s => s.name === site)) site = (locations.find(s => !s.remote) || locations[0])?.name || '';
    const org = activeOrganization()?.name || 'Stratum';
    const html = `<div class="guide">
      <section class="guide-head"><div><h2>${todo.length ? 'Set up ' + esc(org) : esc(org) + ' is set up'}</h2>
        <p>${todo.length ? 'Work through the steps in order, or open any of them. You can leave and come back; your progress is kept.' : 'Every step is done or marked as not needed. These pages are a good place to go next.'}</p></div>
        <button type="button" data-guide-hide="${data.hidden ? '0' : '1'}">${data.hidden ? 'Show in the menu' : 'Hide from the menu'}</button>
        <div class="guide-progress"><progress max="${data.steps.length}" value="${finished}" aria-label="Setup progress"></progress><span>${finished} of ${data.steps.length} steps</span></div>
        ${todo.length ? '' : `<div class="guide-actions">${[['monitoring', 'Monitoring'], ['diagram', 'Network diagram'], ['site-clients', 'Clients'], ['health', 'Health']].map(([p, t], i) => `<button type="button" class="${i ? '' : 'primary'}" data-page="${p}">${t}</button>`).join('')}</div>`}
      </section>
      <ol class="guide-steps">${data.steps.map((s, i) => {
        const now = open === s.id, mark = state(s.id);
        return `<li class="${mark}${now ? ' open' : ''}"><button type="button" class="guide-step" data-guide-open="${s.id}" aria-expanded="${now}" aria-controls="guide-${s.id}">
          <span class="guide-mark ${mark}">${mark === 'done' ? icon('check') : i + 1}</span>
          <span class="guide-name"><b>${steps[s.id].title}</b><small>${steps[s.id].brief}</small></span>
          <span class="guide-state">${mark === 'done' ? 'Done' : mark === 'skipped' ? 'Not needed' : s.optional ? 'Optional' : ''}</span>${icon('down')}</button>
          <div class="guide-body" id="guide-${s.id}" ${now ? '' : 'hidden'}>${now ? body(s) : ''}</div></li>`;
      }).join('')}</ol></div>`;
    if (root.key === html && root.children.length) return;
    const focused = root.contains(document.activeElement) ? document.activeElement.dataset.guideOpen : '';
    root.key = html;
    root.innerHTML = html;
    if (focused) root.querySelector(`.guide-step[data-guide-open="${focused}"]`)?.focus();
    root.onchange = e => { if (e.target.matches('[data-guide-site]')) site = e.target.value };
    root.onclick = e => {
      const b = e.target.closest('button');
      if (!b || !root.contains(b) || page !== 'setup') return;
      const go = b.dataset;
      if (go.guideOpen) {
        picked = true;
        open = open === go.guideOpen && b.matches('.guide-step') ? '' : go.guideOpen;
        return paint(root);
      }
      const change = wanted => { b.disabled = true; save(wanted).then(() => { if (page === 'setup') paint(root) }, err => { b.disabled = false; message('warning', err.message) }) };
      if (go.guideHide) return change({hidden:go.guideHide === '1'});
      if (go.guideSkip) { picked = false; return change({step:open, skipped:go.guideSkip === '1'}) }
      if (go.guideRun) {
        const a = steps[open].actions()[Number(go.guideRun)];
        picked = false; // Coming back opens whatever is next by then.
        if (a.run) return a.run();
        follow = {id:open, page:a.page};
        navigate(a.page);
      }
    };
  }
  $('guide-bar').onclick = e => { if (e.target.closest('[data-guide-back]')) { follow = null; navigate('setup') } };
  return {page:draw, refresh};
})();
operationsPages.setup = setupGuide.page;
