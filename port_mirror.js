'use strict';

// Security › Intrusion detection › Copy the firewall's port. Sets up a port mirror (SPAN) on
// a switch, so that a network card of the site's connector gets everything that goes to and
// from the firewall. port_mirror.py finds the ports and says what would go wrong; the change
// goes the way of every switch change (switch_config.py): read, review, apply, read back. A
// switch that Stratum cannot change gets exact steps with the ports filled in.
const portMirror = (() => {
  const esc = v => escapeText(v ?? '');
  const FRESH = 120; // Seconds a read is used again without asking the switch.
  const WAIT = 180000, ARRIVE = 150000;
  let run = 0, held = null, pick = null, view = null, finish = () => {};

  const chosen = () => held.switches.find(s => s.id === pick.id);
  const base = () => 'devices/'+pick.id+'/switch-config';
  const open_ = mine => mine === run && $('guide').open;
  const rate = n => !n ? '' : n >= 1000 ? n/1000+' Gb/s' : n+' Mb/s';
  const list = names => names.map(n => `<b>${esc(n)}</b>`).join(', ');
  const same = (a,b) => { const s = chosen(), full = n => s.ports.find(p => p.name === n)?.full || n; return full(a) === full(b) };

  // Each step replaces the content of the one dialog.
  function show(title,html,submit) {
    return opUI.panel(title,`<div class="pc-host mirror-step">${html}</div>`,submit);
  }
  const foot = (primary,back = 'Back') => `<footer>${back ? `<button type="button" id="mirror-back">${back}</button>` : ''}${primary ? opUI.action(primary,true) : ''}</footer>`;
  const back = act => { if ($('mirror-back')) $('mirror-back').onclick = act };
  const shut = () => { run++; $('guide').close() };
  function waiting(title,text) {
    show(title,`<div class="pc-wait" role="status"><i class="pc-spinner" aria-hidden="true"></i><div><b>${esc(title)}</b><p>${esc(text)}</p></div></div>`);
  }
  function stopped(text,again,label = 'Try again',title = 'This did not work') {
    show(title,`<div class="pc-note failed" role="alert">${esc(text)}</div>${foot(again && label)}`,again);
    back(choose);
  }

  async function open(site,done) {
    const mine = ++run;
    finish = done || (() => {}); pick = held = view = null;
    waiting("Looking for the firewall's port…",'Reading what Stratum knows about the switches at '+site+'.');
    try { const found = await api('port-mirrors?site='+encodeURIComponent(site)); if (!open_(mine)) return; held = found }
    catch (err) { if (open_(mine)) { show('This did not work',`<div class="pc-note failed" role="alert">${esc(err.message)}</div>${foot('','Close')}`); back(shut) } return }
    const first = held.switches[0];
    pick = first ? {id:first.id,source:first.source,target:first.target} : {id:'',source:'',target:''};
    choose();
  }

  // ---------------------------------------------------------------- the ports
  const INTRO = `<p>The switch sends a copy of everything on the firewall's port to a second port. Plug a spare network card of the Stratum Relay into that second port. The firewall needs no setting for this, so it works with any firewall.</p>`;
  const WIRE = `<p class="pc-hint">The copy is what is on the cable: encrypted traffic stays encrypted. Stratum still sees who talks to whom, site names and how connections start. Reading the content needs a firewall that decrypts it.</p>`;
  const about = p => [p.on.length ? p.on.join(', ')+(p.count > p.on.length ? ` and ${p.count-p.on.length} more` : '') : p.count ? p.count+(p.count === 1 ? ' device' : ' devices') : '',p.description,p.up ? rate(p.speed) || 'up' : 'nothing connected'].filter(Boolean).join(' · ');
  function ports(name,label,rows,value,none) {
    return `<label>${label}<select name="${name}" required><option value="">${none}</option>${rows.map(p => `<option value="${esc(p.name)}"${p.name === value ? ' selected' : ''}>${esc(p.name)} · ${esc(about(p))}</option>`).join('')}</select></label>`;
  }
  function choose() {
    run++;
    if (!held.switches.length) return manual();
    const s = chosen(), lead = s.ports.find(p => p.name === s.source);
    const why = !lead ? '<p class="pc-hint">Stratum could not tell which port leads to the firewall. Look at the cable, or at the port descriptions.</p>'
      : `<p class="pc-hint">${lead.firewall === 'neighbor' ? `The device on ${esc(lead.name)} says that it is a firewall.` : `The gateway of this site's network is on ${esc(lead.name)}, which is normally the firewall.`}</p>`;
    // Free ports first. The others stay in the list, and the review says what is wrong.
    const to = s.ports.filter(p => !p.channel && p.name !== pick.source).sort((a,b) => b.free-a.free || b.up-a.up);
    const f = show("Copy the firewall's port · "+held.site,`${INTRO}
      ${held.switches.length > 1 ? `<label>Switch<select name="switch">${held.switches.map(x => `<option value="${esc(x.id)}"${x.id === s.id ? ' selected' : ''}>${esc(x.name)} · ${esc(x.label)}${x.source ? ' · leads to the firewall' : ''}</option>`).join('')}</select></label>` : `<p>Switch: <b>${esc(s.name)}</b> · ${esc(s.label)}</p>`}
      ${ports('source','Port that leads to the firewall',s.ports,pick.source,'Choose a port')}${why}
      ${ports('target','Port for the copy, to the relay',to,pick.target,'Choose a port')}
      <p class="pc-hint">${s.box ? `The relay reaches Stratum through ${esc(s.box)}. Leave that cable where it is and use a second network card for the copy.` : 'Use a second network card of the relay. The one it reaches Stratum with stays as it is.'}</p>
      ${s.able && s.mirrors.length ? `<div class="pc-note warn">This switch already copies ${s.mirrors.map(m => `${list(m.sources) || 'other traffic'} to ${list([m.target || 'another place'])}`).join(', and ')}. You choose next whether that stays.</div>` : ''}
      ${s.able ? '' : `<div class="pc-note">Stratum cannot set up a copy on ${esc(s.label)}. It shows you the exact steps instead.</div>`}
      ${WIRE}<footer>${s.able ? '<button type="button" id="mirror-manual">Show me the steps instead</button>' : ''}${opUI.action(s.able ? 'Continue' : 'Show the steps',true)}</footer>`,
      () => s.able ? read() : manual());
    const el = f.elements;
    if (el.switch) el.switch.onchange = () => { const x = held.switches.find(y => y.id === el.switch.value); pick = {id:x.id,source:x.source,target:x.target}; choose() };
    el.source.onchange = () => { pick.source = el.source.value; if (pick.target === pick.source) pick.target = ''; choose() };
    el.target.onchange = () => { pick.target = el.target.value };
    if ($('mirror-manual')) $('mirror-manual').onclick = () => manual();
  }

  // ---------------------------------------------------------------- by hand
  function manual(kind = held.switches.length ? chosen().guide : 'other') {
    run++;
    const g = held.guides[kind], from = pick.source || "the firewall's port", to = pick.target || "the relay's port";
    const fill = text => text.replaceAll('{source}',pick.source || '<port to the firewall>').replaceAll('{target}',pick.target || '<port to the box>');
    const say = text => esc(text).replaceAll('{source}',`<b>${esc(from)}</b>`).replaceAll('{target}',`<b>${esc(to)}</b>`);
    show('Steps for the switch',`${held.switches.length ? '' : `${INTRO}<p class="pc-hint">Stratum manages no switch at ${esc(held.site)}, so set this up on the switch itself.</p>`}
      <label>Switch<select name="kind">${Object.entries(held.guides).map(([k,x]) => `<option value="${k}"${k === kind ? ' selected' : ''}>${esc(x.label)}</option>`).join('')}</select></label>
      ${g.commands ? `<p>Run this on the switch. It copies ${list([from])} in both directions to ${list([to])}.</p><pre class="mirror-commands"><code>${esc(fill(g.commands))}</code></pre><p><button type="button" id="mirror-copy">Copy the commands</button></p>`
        : `<ol>${g.steps.map(x => `<li>${say(x)}</li>`).join('')}</ol>`}
      <p class="pc-hint">Look first whether the switch already has a port mirror. Many models allow only one or two, and the same number or name replaces what is there. The port to the relay stops being a normal port. It should be at least as fast as the port to the firewall.</p>
      ${WIRE}${foot('I have done this',held.switches.length ? 'Back' : 'Close')}`,() => arrive()).elements.kind.onchange = e => manual(e.target.value);
    if ($('mirror-copy')) $('mirror-copy').onclick = async e => { await navigator.clipboard.writeText(fill(g.commands)); e.target.textContent = 'Copied' };
    back(held.switches.length ? choose : shut);
  }

  // ---------------------------------------------------------------- reading the switch
  async function follow(sent,mine) {
    const started = Date.now();
    let found = sent, told = false;
    while (['queued','sending'].includes(found.job?.state)) {
      const undoing = found.job.code === 'undoing';
      if (undoing && !told) { told = true; waiting('Waiting for '+chosen().name,found.job.message) }
      if (Date.now()-started > (undoing ? 25*60000 : WAIT)) throw Error('The switch has not answered yet. Try again shortly.');
      await new Promise(done => setTimeout(done,Date.now()-started < 10000 ? 500 : 1500));
      if (!open_(mine)) return null;
      found = await api(base());
    }
    return open_(mine) ? found : null;
  }
  async function read(again = false) {
    const mine = ++run, s = chosen();
    waiting('Reading '+s.name+'…','Looking for port mirrors that are already there. Nothing is changed yet.');
    try {
      let found = await api(base());
      if (!open_(mine)) return;
      const busy = ['queued','sending'].includes(found.job?.state);
      if (found.blocked && !busy) return blocked(found);
      if (!busy && (again || !found.state || Date.now()/1000-found.read > FRESH)) found = await api(base()+'/read',{});
      if (!(found = await follow(found,mine))) return;
      if (found.offer) return trust(found.offer);
      if (!found.state || found.job?.state === 'failed') return stopped(found.job?.message || 'The switch did not answer.',() => read(true));
      view = found;
      s.mirrors = found.state.mirrors;
      decide();
    } catch (err) { if (open_(mine)) stopped(err.message,() => read(true)) }
  }
  function blocked(found) {
    show('This switch cannot be changed now',`<div class="pc-note failed" role="alert">${esc(found.blocked)}</div>
      <p><button type="button" id="mirror-manual">Show me the steps instead</button></p>${foot(found.can_enable && 'Turn on port changes')}`,
      async () => { await api('settings/device-writes',{enabled:true,name:'ports'}); await read() });
    $('mirror-manual').onclick = () => manual();
    back(choose);
  }
  function trust(o) {
    show(o.changed ? 'The identity of this switch has changed' : 'Confirm this is your switch',`
      ${o.changed ? '<div class="pc-note warn">Its SSH key is not the one you trusted before. That is normal after a hardware swap or a reset. Otherwise, find out why before you continue.</div>' : ''}
      <p>Stratum configures this switch over SSH and has to be sure that it talks to the right one. This is a one-time step. Compare the fingerprint with the switch if you can.</p>
      <p class="ss-print"><small>${esc(o.algorithm)}</small><code>${esc(o.fingerprint)}</code></p>${foot('Trust and continue')}`,
      async () => { await api(base()+'/trust',{fingerprint:o.fingerprint}); await read() });
    back(choose);
  }

  // ---------------------------------------------------------------- what is there already
  function decide() {
    const there = view.state.mirrors, exact = there.find(m => same(m.target,pick.target) && m.sources.some(x => same(x,pick.source)));
    if (exact) {
      show('This copy is already set up',`<div class="pc-note ok">${esc(chosen().name)} copies ${list(exact.sources)} to ${list([exact.target])}${exact.way === 'both' ? '' : `, but only traffic ${exact.way === 'rx' ? 'into' : 'out of'} that port. Detection needs both directions`}.</div>
        <p><button type="button" id="mirror-remove"${exact.locked ? ' disabled' : ''}>Remove it</button></p>${foot(exact.way === 'both' || exact.locked ? 'Check that it arrives' : 'Copy both directions')}`,
        () => exact.way === 'both' || exact.locked ? arrive() : review({key:exact.name,values:values()}));
      $('mirror-remove').onclick = () => review({key:exact.name,remove:true});
      return back(choose);
    }
    if (!there.length) return review({values:values()});
    show('This switch already has a port mirror',`<p>Something may be reading that copy, for example a phone recorder or another security product. Choose what happens with it.</p>
      <ul class="mirror-list">${there.map((m,i) => `<li><span>${list(m.sources) || 'Other traffic'} to ${list([m.target || 'another place'])}<small>${m.locked ? 'Has settings Stratum does not show, so it stays as it is.' : 'Session '+esc(m.name)}</small></span>${m.locked ? '' : `<button type="button" data-replace="${i}">Replace it</button>`}</li>`).join('')}</ul>
      <p class="pc-hint">Keeping it is the safe choice. If the switch has no room for a second one, it says so and nothing changes.</p>${foot('Keep it and add mine')}`,
      () => review({values:values()}));
    for (const b of document.querySelectorAll('[data-replace]')) b.onclick = () => review({key:there[+b.dataset.replace].name,values:values()});
    back(choose);
  }
  const values = () => ({sources:[pick.source],target:pick.target});

  // ---------------------------------------------------------------- review and apply
  async function review(part) {
    const mine = ++run, change = {topic:'mirrors',...part};
    let plan;
    try { ({plan} = await api(base(),change)) }
    catch (err) { return open_(mine) ? stopped(err.message,null,'','This is not possible') : undefined }
    if (!open_(mine)) return;
    const add = !plan.before.name, gone = !!change.remove;
    const f = show(plan.title,`<p>On <b>${esc(chosen().name)}</b></p>
      <table class="pc-changes"><tbody>${plan.changes.map(c => `<tr><th>${esc(c.label)}</th><td>${add ? esc(c.after) : gone ? esc(c.before) : `<s>${esc(c.before || 'None')}</s> ${esc(c.after)}`}</td></tr>`).join('')}</tbody></table>
      ${plan.warnings.map(w => `<div class="pc-note warn">${esc(w)}</div>`).join('')}
      ${plan.undo_note ? `<p class="pc-hint">${esc(plan.undo_note)}</p>` : ''}
      ${plan.lines.length ? `<details class="pc-more"><summary>Show commands</summary><pre>${esc(plan.lines.join('\n'))}</pre></details>` : ''}
      ${view.can_save ? '<label class="pc-check"><input type="checkbox" name="save" checked><span>Save to startup, so it survives a restart</span></label>' : ''}
      ${view.approval ? '<label>Reason for the approver<input name="reason" maxlength="300" autocomplete="off" placeholder="Optional"></label>' : ''}
      ${plan.needs_confirm ? '<label class="pc-check pc-confirm"><input type="checkbox" name="confirm" required><span>I have read this and want to continue</span></label>' : ''}
      ${foot(view.approval ? 'Send for approval' : gone ? 'Remove' : 'Apply')}`,
      async v => {
        const sent = await api(base(),{...change,approve:plan.digest,confirm:true,save:!!v.save,reason:(v.reason || '').trim()});
        await applied(sent,plan,gone);
      });
    back(choose);
    f.closest('dialog').scrollTop = 0;
  }
  async function applied(sent,plan,gone) {
    const mine = ++run;
    if (sent.asked) {
      approvalsView.refresh();
      show('Sent for approval',`<div class="pc-note ok" role="status">${esc(sent.asked.message)}</div>${foot('','Close')}`);
      return back(shut);
    }
    waiting(plan.title+'…','Sending it to '+chosen().name+', then reading it back.');
    try {
      const found = await follow(sent,mine);
      if (!found) return;
      if (found.job.state !== 'done') return stopped(found.job.message,() => read(true),'Read the switch again');
      sync().catch(() => {});
      finish();
      if (!gone) return arrive(found.job.message);
      show('The copy has stopped',`<div class="pc-note ok" role="status">${esc(found.job.message)}</div>${foot('','Close')}`);
      back(shut);
    } catch (err) { if (open_(mine)) stopped(err.message,() => read(true),'Read the switch again') }
  }

  // ---------------------------------------------------------------- does it arrive?
  async function arrive(said = '') {
    const mine = ++run, started = Date.now(), done = said ? `<div class="pc-note ok">${esc(said)}</div>` : '';
    waiting('Waiting for the copy at the relay…','Plug the spare network card of the relay into '+(pick.target || 'the port you chose')+'. The first packets normally arrive within a minute.');
    let site, last = '';
    while (open_(mine)) {
      try {
        site = (await api('intrusion?site='+encodeURIComponent(held.site))).sites.find(s => s.site === held.site);
        const card = site?.copy.cards.find(k => k.copy);
        if (!open_(mine)) return;
        if (card) {
          finish();
          show('The copy arrives',`${done}<div class="pc-note ok" role="status"><b class="mirror-head">The relay receives the copy on ${esc(card.name)}${card.speed ? ` (${rate(card.speed)})` : ''}.</b>Intrusion detection reads it from now on.</div>
            ${site.copy.notes.map(n => `<div class="pc-note warn">${esc(n)}</div>`).join('')}${WIRE}${foot('','Close')}`);
          return back(shut);
        }
        // Nothing is listening yet, so waiting would not help.
        if (!site?.enabled || !site.copy.used || site.copy.command || ['none','setup','off','failed'].includes(site.copy.state)) break;
      } catch (err) { last = err.message }
      if (Date.now()-started > ARRIVE) break;
      await new Promise(next => setTimeout(next,5000));
    }
    if (!open_(mine)) return;
    finish();
    const command = site?.copy.command;
    const next = !site ? last || 'Stratum could not check whether the copy arrives.'
      : !site.enabled ? 'Intrusion detection is off at this site, so nothing reads the copy yet. Turn it on, then come back here.'
      : !site.copy.used ? 'This site is set not to use a copy. Choose “Use a copy again” on the page.'
      : command ? 'One step is left: the relay needs the engine that reads the copy. Run this on the relay once:'
      : site.copy.state === 'failed' ? site.copy.text
      : site.copy.notes[0] || 'No copy has arrived at the relay yet. Check that the cable goes from the port on the switch to a spare network card of the relay, and that the card shows a light.';
    show('No copy at the relay yet',`${done}<div class="pc-note warn" role="status">${esc(next)}</div>
      ${command ? `<div class="cap-command"><code>${esc(command)}</code><button type="button" id="mirror-command">Copy</button></div>` : ''}
      <p class="pc-hint">You can close this. The page shows “Receiving now” under Copy of the traffic as soon as it arrives.</p>${foot('Check again','Close')}`,() => arrive(said));
    if (command) $('mirror-command').onclick = async e => { await navigator.clipboard.writeText(command); e.target.textContent = 'Copied' };
    back(shut);
  }

  // Stratum Intake on the Features tab of a connector. Its own switches are on their pages.
  connectorFeatures.add({key:'intake', page:'decrypted', name:'Stratum Intake', line:'Reads a copy of the site\'s traffic that a switch or firewall sends, to see what logs cannot show.',
    state:site => pluginsView.feature('intake',site,[["Copy the firewall's port",() => open(site,() => showOperation())]])});
  return {open};
})();
