// Configure one firewall from Stratum, and open its own web page (firewall_config.py,
// firewall_access.py, firewall_web.py). Both are off until an administrator turns them on
// under Access. It uses the dialog and the steps of Configure on a switch (switchsetup.js):
// a list, a short form, one review with what it does, and Apply.
const firewallSetup = (() => {
  const TOPICS = {rules:['Rules','rule'], addresses:['Addresses','address'], services:['Services','service']};
  const LISTS = [['from','From interface'], ['to','To interface'], ['source','Source'], ['target','Destination'], ['service','Service']];
  const FRESH = 120, WAIT = 180000; // Seconds a read is shown again; longest wait for a poller.
  const MOST = 200; // Rows drawn at once.
  let d = null, access = null, view = null, topic = 'rules', wanted = '', find = '', run = 0;

  const esc = v => escapeText(v ?? '');
  const base = () => 'devices/'+d.id+'/firewall-config';
  const capable = x => !!x && isFirewall(x) && !x.parent && !preview() && location.protocol !== 'file:';
  const pending = job => ['queued','sending'].includes(job?.state);
  const pane = () => $('ss-pane') || $('switch-setup-body');
  const state = () => view.state;
  const editable = () => view && !view.read_only;
  const small = text => text ? `<small>${esc(text)}</small>` : '';
  const few = (names, n = 3) => names.length > n ? names.slice(0, n).join(', ')+` and ${names.length-n} more` : names.join(', ');
  const note = n => n ? `<div class="pc-note ${n.ok ? 'ok' : 'failed'}" role="${n.ok ? 'status' : 'alert'}">${esc(n.text)}</div>` : '';
  const ruleName = r => r.name || 'ID '+r.id;
  const keyOf = (t, x) => `${x.place}|${t === 'rules' ? x.id : x.name}`;
  // Every VDOM has the built-in services, so it is listed even without rules.
  const places = () => [...new Set(['services','addresses','rules'].flatMap(t => state()[t].map(x => x.place)))].sort();
  const several = () => places().length > 1;

  // ---------------------------------------------------------------- the frame
  function frame() {
    const topics = view ? view.topics : [];
    const item = (t, label, count) => `<button type="button" data-topic="${t}"${t === topic ? ' aria-current="true"' : ''}>${label}${count == null ? '' : `<small>${count}</small>`}</button>`;
    $('switch-setup-body').innerHTML = `<div class="ss-frame"><nav class="ss-nav" aria-label="What to configure">
      ${topics.length ? '<span class="ss-group">Traffic</span>'+topics.map(t => item(t, TOPICS[t][0], state()?.[t].length)).join('') : ''}
      <span class="ss-group">This firewall</span>${item('web', 'Its web page')}${item('access', 'Access')}</nav>
      <section id="ss-pane" aria-live="polite"></section></div>`;
    for (const b of document.querySelectorAll('.ss-nav [data-topic]')) b.onclick = () => go(b.dataset.topic);
  }
  function go(t) { topic = t; find = ''; run++; frame(); draw() }
  function draw(said) {
    if (topic === 'access') return accessForm(said);
    if (topic === 'web') return webPane(said);
    if (view && !view.state) return unread(said);
    list(said);
  }
  const leave = () => $('switch-setup').close();
  function waiting(title, text) {
    pane().innerHTML = `<div class="pc-wait" role="status"><i class="pc-spinner" aria-hidden="true"></i><div><b>${esc(title)}</b><p>${esc(text)}</p></div></div>`;
  }
  function stopped(title, text, action, act) {
    pane().innerHTML = `<div class="pc-note failed" role="alert"><b>${esc(title)}</b><p>${esc(text)}</p></div>
      <div class="actions"><button type="button" id="ss-close">Close</button>${action ? `<button type="button" class="primary" id="ss-act">${esc(action)}</button>` : ''}</div>`;
    $('ss-close').onclick = leave;
    if (action) $('ss-act').onclick = act;
  }
  function unread(said) {
    const token = view.blocked;
    pane().innerHTML = `${note(said)}<h3>${TOPICS[topic][0]}</h3><p class="ss-empty">${esc(token || view.job?.message || 'The firewall has not been read yet.')}</p>
      ${token ? '' : '<div class="actions"><button type="button" class="primary" id="ss-act">Read the firewall</button></div>'}`;
    if (!token) $('ss-act').onclick = () => load(true);
  }

  // ---------------------------------------------------------------- reading
  async function follow(sent, mine) {
    const started = Date.now();
    let found = sent;
    while (pending(found.job)) {
      if (Date.now()-started > WAIT) throw Error('The firewall has not answered yet. Try again shortly.');
      await new Promise(done => setTimeout(done, Date.now()-started < 10000 ? 500 : 1500));
      if (mine !== run || !$('switch-setup').open) return null;
      found = await api(base());
    }
    return mine === run ? found : null;
  }
  // key opens one rule, as Firewall rules does.
  async function open(chosen, first = 'rules', key = '') {
    d = chosen; topic = first; wanted = key; access = view = null; find = '';
    $('switch-setup-title').textContent = d.name;
    $('switch-setup-context').textContent = [platforms[d.platform], d.latest?.model, d.site].filter(Boolean).join(' · ');
    $('switch-setup-body').innerHTML = '';
    if (!$('switch-setup').open) $('switch-setup').showModal();
    const mine = ++run;
    waiting('Opening '+d.name+'…', '');
    try {
      const found = await api('devices/'+d.id+'/firewall-access');
      if (mine !== run) return;
      access = found;
      if (!access.can_config && TOPICS[topic]) topic = 'web';
      if (access.can_config) return load();
      frame(); draw();
    } catch (err) { if (mine === run) stopped('Could not open this firewall', err.message) }
  }
  async function load(again = false, said) {
    const mine = ++run;
    try {
      let found = await api(base());
      if (mine !== run) return;
      const fresh = found.state && Date.now()/1000-found.read < FRESH;
      view = found;
      frame();
      if (!TOPICS[topic]) return draw(said);
      if (!found.blocked && (pending(found.job) || again || !fresh)) {
        waiting('Reading '+d.name+'…', 'Getting its rules, addresses and services.');
        if (!pending(found.job)) found = await api(base()+'/read', {});
        found = await follow(found, mine);
        if (!found) return;
        view = found; frame();
      }
      const failed = view.job?.state === 'failed' && !said;
      const one = wanted && view.state && state().rules.find(r => keyOf('rules', r) === wanted);
      wanted = '';
      if (one && editable() && !failed) return FORMS.rules(one);
      draw(failed ? {text:view.job.message} : said);
    } catch (err) { if (mine === run) stopped('Could not read the firewall', err.message, 'Try again', () => load(true)) }
  }

  // ---------------------------------------------------------------- the lists
  const none = text => `<span class="ss-none">${text}</span>`;
  const ROWS = {
    rules:() => [['Rule','From and to','Traffic','State'], x => [
      `<strong>${esc(ruleName(x))}</strong>${small([x.name && 'ID '+x.id, several() && x.place, x.comment].filter(Boolean).join(' · '))}`,
      `${esc(few(x.from))} → ${esc(few(x.to))}`,
      `${x.action === 'accept' ? 'Allow' : x.action === 'deny' ? 'Block' : 'Other'} ${esc(few(x.service)) || 'services set elsewhere'}${small(`${few(x.source) || 'other sources'} → ${few(x.target) || 'other destinations'}`)}`,
      x.enabled ? 'On' : none('Off')], () => ''],
    addresses:() => [['Name','Address','Used in'], x => [`<strong>${esc(x.name)}</strong>${small([several() && x.place, x.comment].filter(Boolean).join(' · '))}`,
      esc(x.kind === 'other' ? 'Type '+x.value : x.value), esc(users(x, ['source','target'])) || none('No rule')], x => x.kind === 'other' ? 'Changed on the firewall' : ''],
    services:() => [['Name','Ports','Used in'], x => [`<strong>${esc(x.name)}</strong>${small([several() && x.place, x.comment].filter(Boolean).join(' · '))}`,
      esc([x.tcp && 'TCP '+x.tcp, x.udp && 'UDP '+x.udp].filter(Boolean).join(', ')) || none('Other'), esc(users(x, ['service'])) || none('No rule')], x => x.other ? 'Changed on the firewall' : ''],
  };
  const users = (x, keys) => few(state().rules.filter(r => r.place === x.place && keys.some(k => r[k].includes(x.name))).map(ruleName), 2);
  function list(said) {
    const [heads, cells, fixed] = ROWS[topic](), can = editable(), q = find.trim().toLowerCase();
    const items = state()[topic].filter(x => !q || JSON.stringify(Object.values(x)).toLowerCase().includes(q)), shown = items.slice(0, MOST);
    const act = x => fixed(x) ? none(fixed(x)) : !can ? '' : `<span class="ss-acts">${topic === 'rules' ? `<button type="button" data-turn="${esc(keyOf(topic, x))}">Turn ${x.enabled ? 'off' : 'on'}</button>` : ''}<button type="button" data-edit="${esc(keyOf(topic, x))}">Change</button>${topic === 'rules' && x.enabled ? '' : `<button type="button" data-remove="${esc(keyOf(topic, x))}">Remove</button>`}</span>`;
    pane().innerHTML = `${note(said)}<div class="ss-head"><h3>${TOPICS[topic][0]}</h3><span class="ss-asof">Read ${ago(view.read)} ago</span><button type="button" id="ss-again" title="Read the firewall again">${icon('sync')}Read again</button>${can ? `<button type="button" class="primary" id="ss-add">Add ${TOPICS[topic][1]}</button>` : ''}</div>
      ${can ? '' : `<div class="pc-note">${esc(view.read_only)}${!view.config && view.can_enable ? ' <button type="button" class="pc-link" id="ss-allow">Allow changes</button>' : ''}</div>`}
      <div class="ss-filter"><input type="search" id="ss-find" value="${esc(find)}" placeholder="Name, address, interface or service" aria-label="Find in this list"></div>
      ${topic === 'rules' && items.length ? '<p class="pc-hint ss-order">The first rule that fits decides, from the top.</p>' : ''}
      ${shown.length ? table([...heads, ''], shown.map(x => [...cells(x), act(x)])) : `<p class="ss-empty">${q ? 'Nothing fits.' : 'Nothing here yet.'}</p>`}
      ${items.length > shown.length ? `<p class="pc-hint">The first ${MOST} of ${items.length}. Search for the others.</p>` : ''}`;
    $('ss-again').onclick = () => load(true);
    $('ss-find').oninput = e => { const at = e.target.selectionStart; find = e.target.value; list(); $('ss-find').focus(); $('ss-find').setSelectionRange(at, at) };
    if ($('ss-allow')) $('ss-allow').onclick = () => go('access');
    if (!can) return;
    const item = key => state()[topic].find(x => keyOf(topic, x) === key);
    $('ss-add').onclick = () => FORMS[topic](null);
    for (const b of pane().querySelectorAll('[data-edit]')) b.onclick = () => FORMS[topic](item(b.dataset.edit));
    for (const b of pane().querySelectorAll('[data-remove]')) b.onclick = () => review({topic, key:b.dataset.remove, remove:true}, () => list());
    for (const b of pane().querySelectorAll('[data-turn]')) b.onclick = () => { const x = item(b.dataset.turn); review({topic, key:b.dataset.turn, values:{...values(x), enabled:!x.enabled}}, () => list()) };
  }

  // ---------------------------------------------------------------- the forms
  const values = x => Object.fromEntries(['place','name','enabled','action',...LISTS.map(l => l[0]),'schedule','nat','log','comment','above'].map(k => [k, x[k]]));
  const input = (name, label, value, hint = '', extra = '') => `<label>${label}<input name="${name}" autocomplete="off" spellcheck="false" value="${esc(value)}" placeholder="${esc(hint)}" ${extra}></label>`;
  const options = (rows, value) => rows.map(([k, text]) => `<option value="${esc(k)}"${String(k) === String(value) ? ' selected' : ''}>${esc(text)}</option>`).join('');
  const select = (name, label, rows, value) => `<label>${label}<select name="${name}">${options(rows, value)}</select></label>`;
  const check = (name, label, on) => `<label class="pc-check"><input type="checkbox" name="${name}"${on ? ' checked' : ''}><span>${label}</span></label>`;
  const vdom = x => x || !several() ? '' : select('place', 'VDOM', places().map(p => [p, p]), places()[0]);
  const placeOf = (el, x) => x ? x.place : el.place?.value || places()[0] || '';
  function form(t, title, html, collect, item, wire = () => {}) {
    pane().innerHTML = `<form id="ss-form" novalidate><h3>${esc(title)}</h3>${html}
      <div id="ss-error" class="alert" role="alert" hidden></div>
      <div class="actions"><button type="button" id="ss-back">Back</button><button class="primary" id="ss-next">Review</button></div></form>`;
    const f = $('ss-form'), el = f.elements;
    wire(f, el);
    $('ss-back').onclick = () => { run++; list() };
    f.onsubmit = async e => {
      e.preventDefault();
      const kept = [...pane().childNodes];
      await review({topic:t, key:item ? keyOf(t, item) : '', values:collect(el, f)}, () => pane().replaceChildren(...kept));
    };
    f.querySelector('input:not([type=checkbox]):not([readonly]),select')?.focus();
  }
  function say(text) {
    const box = $('ss-error');
    if (!box) return draw({text});
    box.textContent = text; box.hidden = false;
    box.scrollIntoView({block:'nearest'});
  }
  // Names picked one by one from what the firewall has.
  function pickers(f, chosen, choices) {
    const show = k => {
      const box = f.querySelector(`[data-pick="${k}"]`);
      box.querySelector('.fs-chips').innerHTML = chosen[k].map(v => `<span class="fs-chip">${esc(v)}<button type="button" class="icon" data-drop="${esc(v)}" aria-label="Remove ${esc(v)}">${icon('close')}</button></span>`).join('');
      box.querySelector('datalist').innerHTML = choices()[k].filter(v => !chosen[k].includes(v)).map(v => `<option value="${esc(v)}"></option>`).join('');
    };
    for (const [k] of LISTS) {
      const box = f.querySelector(`[data-pick="${k}"]`), field = box.querySelector('input');
      const add = () => {
        const v = field.value.trim(), known = choices()[k].find(c => c.toLowerCase() === v.toLowerCase());
        if (!known) return false;
        const all = n => ['all','any'].includes(n.toLowerCase());
        // "all" and a single name exclude each other.
        chosen[k] = all(known) ? [known] : [...new Set([...chosen[k].filter(n => !all(n)), known])];
        field.value = ''; show(k);
        return true;
      };
      field.oninput = e => { if (e.inputType === 'insertReplacementText' || !e.inputType) add() };
      field.onchange = add;
      field.onkeydown = e => { if (e.key === 'Enter' && field.value.trim()) { e.preventDefault(); add() } };
      box.querySelector('.fs-chips').onclick = e => { const b = e.target.closest('[data-drop]'); if (b) { chosen[k] = chosen[k].filter(v => v !== b.dataset.drop); show(k) } };
      show(k);
    }
    return () => LISTS.forEach(([k]) => show(k));
  }
  const FORMS = {
    addresses(x) {
      form('addresses', x ? 'Address '+x.name : 'Add an address', `<div class="pc-grid">${vdom(x)}
        ${input('name', 'Name', x?.name, 'Printers', `maxlength="79"${x ? ' readonly' : ''}`)}
        ${input('value', 'Address', x?.value, '10.0.20.0/24')}</div>
        <p class="pc-hint">Like 10.0.10.5, 10.0.20.0/24, 10.0.10.5-10.0.10.9 or www.example.com.</p>
        ${input('comment', 'Comment', x?.comment, 'Optional', 'maxlength="255"')}`,
        el => ({place:placeOf(el, x), name:el.name.value, value:el.value.value, comment:el.comment.value}), x);
    },
    services(x) {
      form('services', x ? 'Service '+x.name : 'Add a service', `<div class="pc-grid">${vdom(x)}
        ${input('name', 'Name', x?.name, 'Camera viewer', `maxlength="79"${x ? ' readonly' : ''}`)}
        ${input('tcp', 'TCP ports', x?.tcp, '443 8000-8010')}${input('udp', 'UDP ports', x?.udp, 'None')}</div>
        ${input('comment', 'Comment', x?.comment, 'Optional', 'maxlength="255"')}`,
        el => ({place:placeOf(el, x), name:el.name.value, tcp:el.tcp.value, udp:el.udp.value, comment:el.comment.value}), x);
    },
    rules(x) {
      const s = state(), start = x || {name:'', enabled:true, action:'accept', from:[], to:[], source:[], target:[], service:[], schedule:'always', nat:false, log:'utm', comment:'', above:0};
      const chosen = Object.fromEntries(LISTS.map(([k]) => [k, [...start[k]]]));
      let place = x ? x.place : places()[0];
      const named = (...rows) => rows.flat().filter(r => (r.place ?? r[0]) === place).map(r => r.name ?? r[1]);
      const choices = () => {
        const links = [...new Set(['any', ...named(s.links)])], hosts = named(s.addresses, s.groups);
        return {from:links, to:links, source:hosts, target:[...hosts, ...named(s.published)], service:named(s.services, s.bundles)};
      };
      const order = () => [[0, 'At the end'], ...s.rules.filter(r => r.place === place && r.id !== x?.id).map(r => [r.id, 'Above '+ruleName(r)])];
      const schedules = () => [...new Set([start.schedule, ...named(s.schedules)])].filter(Boolean).map(n => [n, n]);
      const picker = ([k, label]) => `<div class="fs-pick" data-pick="${k}"><label>${label}<input list="fs-${k}" autocomplete="off" spellcheck="false" placeholder="Type or choose to add"></label><datalist id="fs-${k}"></datalist><div class="fs-chips"></div></div>`;
      const limited = x?.limited;
      form('rules', x ? 'Rule '+ruleName(x) : 'Add a rule', `
        ${limited ? '<div class="pc-note">This rule has settings Stratum does not show. Change its name, state, position and comment here, the rest on the firewall.</div>' : ''}
        <div class="pc-grid">${vdom(x)}${input('name', 'Name', x?.name, 'Printers to server', 'maxlength="35"')}
        ${select('above', 'Position', order(), start.above)}</div>
        ${limited ? '' : `<div class="pc-grid">${select('action', 'Action', [['accept','Allow'], ['deny','Block']], start.action)}${select('schedule', 'When', schedules(), start.schedule)}</div>
        <div class="fs-picks">${LISTS.map(picker).join('')}</div>
        <div class="pc-grid">${select('log', 'Log', [['utm','Security events'], ['all','All sessions'], ['disable','Off']], start.log)}<span data-allow>${check('nat', 'Outgoing interface address (NAT). Usually on towards the internet.', start.nat)}</span></div>`}
        ${input('comment', 'Comment', x?.comment, 'Optional', 'maxlength="255"')}
        ${check('enabled', 'Rule is on', start.enabled)}`,
        el => ({place, name:el.name.value, enabled:el.enabled.checked, comment:el.comment.value, above:+el.above.value,
          ...(limited ? {} : {action:el.action.value, ...chosen, schedule:el.schedule.value, log:el.log.value, nat:el.nat.checked})}), x, (f, el) => {
          if (limited) return;
          const redraw = pickers(f, chosen, choices);
          const sort = () => { f.querySelector('[data-allow]').hidden = el.action.value === 'deny' };
          el.action.onchange = sort; sort();
          if (el.place) el.place.onchange = () => {
            place = el.place.value;
            for (const [k] of LISTS) chosen[k] = [];
            el.above.innerHTML = options(order(), 0); el.schedule.innerHTML = options(schedules(), 'always');
            redraw();
          };
        });
    },
  };

  // ---------------------------------------------------------------- the review
  async function review(change, back) {
    const mine = ++run, button = $('ss-next');
    if (button) button.disabled = true;
    if ($('ss-error')) $('ss-error').hidden = true;
    let plan;
    try { ({plan} = await api(base(), change)) }
    catch (err) { return mine === run ? say(err.message) : undefined }
    finally { if (button) button.disabled = false }
    if (mine !== run) return;
    const add = !plan.before.name && !plan.before.id, gone = !!change.remove;
    pane().innerHTML = `<form id="ss-form" novalidate><h3>${esc(plan.title)}</h3>
      <table class="pc-changes"><tbody>${plan.changes.map(c => `<tr><th>${esc(c.label)}</th><td>${add ? esc(c.after) : gone ? esc(c.before) : `<s>${esc(c.before || 'None')}</s> ${esc(c.after)}`}</td></tr>`).join('')}</tbody></table>
      ${plan.warnings.map(w => `<div class="pc-note warn">${esc(w)}</div>`).join('')}
      <details class="pc-more"><summary>Show commands</summary><pre>${esc(plan.lines.join('\n'))}</pre></details>
      ${view.approval ? '<label>Reason for the approver<input name="reason" maxlength="300" autocomplete="off" placeholder="Optional"></label>' : ''}
      ${plan.needs_confirm ? '<label class="pc-check pc-confirm"><input type="checkbox" name="confirm"><span>I have read this and want to continue</span></label>' : ''}
      <div id="ss-error" class="alert" role="alert" hidden></div>
      <div class="actions"><button type="button" id="ss-back">Back</button><button class="primary" id="ss-next">${view.approval ? 'Send for approval' : gone ? 'Remove' : 'Apply'}</button></div></form>`;
    const f = $('ss-form'), el = f.elements;
    $('ss-back').onclick = () => { run++; back() };
    if (el.confirm) { $('ss-next').disabled = true; el.confirm.onchange = () => { $('ss-next').disabled = !el.confirm.checked } }
    f.onsubmit = async e => {
      e.preventDefault();
      if ($('ss-next').disabled) return;
      const now = ++run;
      $('ss-next').disabled = $('ss-back').disabled = true;
      let sent;
      try { sent = await api(base(), {...change, approve:plan.digest, confirm:true, reason:el.reason?.value.trim() || ''}) }
      catch (err) {
        if (now !== run) return;
        $('ss-next').disabled = $('ss-back').disabled = false;
        return say(err.message);
      }
      if (sent.asked) { approvalsView.refresh(); view = sent; return list({ok:true, text:sent.asked.message}) }
      waiting(plan.title+'…', 'Sending it to '+d.name+', then reading it back over a new connection.');
      try {
        const found = await follow(sent, now);
        if (!found) return;
        const ok = found.job.state === 'done', said = {ok, text:ok ? `${plan.title}: ${found.job.message}` : found.job.message};
        view = found; frame(); draw(said);
      } catch (err) { if (now === run) stopped('No answer yet', err.message, 'Read again', () => load(true)) }
    };
    pane().scrollIntoView({block:'nearest'});
  }

  // ---------------------------------------------------------------- who may do what
  function accessForm(said) {
    const a = access, off = a.can_change ? '' : ' disabled';
    pane().innerHTML = `${note(said)}<form id="ss-form" novalidate><h3>Access</h3>
      <p class="pc-hint">Read-only until you allow more here. ${a.can_change ? '' : 'Only administrators of the whole organization can change this.'}</p>
      ${a.can_config ? `<fieldset class="pc-group"${off}><legend>Changes</legend>${check('config', '<b>Let administrators change rules, addresses and services</b>', a.config)}
        <p>Every change is reviewed, read back and audited. The API token's profile needs Read/Write on Firewall; with Read, nothing can be changed.</p></fieldset>`
        : `<fieldset class="pc-group"><legend>Changes</legend><p>${esc(platforms[d.platform] || 'this firewall')} cannot be configured here yet. Use its own web page.</p></fieldset>`}
      ${a.can_quarantine ? `<fieldset class="pc-group"${off}><legend>Quarantine</legend>${check('quarantine', '<b>Hold clients in quarantine at this firewall</b>', a.quarantine)}
        <p>Lets administrators <b>Block it at the firewall</b>: the client's IP address is banned until released. The token needs Read/Write on User &amp; Authentication, and Read on Network.</p>
        ${a.quarantine_ready ? '' : '<div class="pc-note warn">Off under Settings › Device writes, so nothing is sent yet.</div>'}</fieldset>` : ''}
      <fieldset class="pc-group"${off}><legend>Its web page</legend>${check('web', '<b>Open the firewall\'s own web page through Stratum</b>', a.web)}
        <p>They still sign in on the firewall. A page closes after 30 minutes, or 10 without use.</p>
        ${a.web_problem ? `<div class="pc-note warn">${esc(a.web_problem)}</div>` : ''}
        <div class="ss-ports" id="fs-people">${a.people.map(p => `<label class="pc-check"><input type="checkbox" name="people" value="${esc(p)}"${a.web_users.includes(p) ? ' checked' : ''}><span>${esc(p)}</span></label>`).join('')}</div></fieldset>
      ${a.actor ? `<p class="pc-hint">Last changed by ${esc(a.actor)}, ${ago(a.stamp)} ago.</p>` : ''}
      <div id="ss-error" class="alert" role="alert" hidden></div>
      ${a.can_change ? '<div class="actions"><button class="primary" id="ss-next">Save</button></div>' : ''}</form>`;
    const f = $('ss-form'), el = f.elements;
    const sort = () => { $('fs-people').hidden = !el.web.checked };
    el.web.onchange = sort; sort();
    if (a.web_problem && !a.web) el.web.disabled = true;
    f.onsubmit = async e => {
      e.preventDefault();
      const mine = ++run;
      $('ss-next').disabled = true;
      try {
        const body = {web:el.web.checked, web_users:[...f.querySelectorAll('[name=people]:checked')].map(b => b.value)};
        if (el.quarantine) body.quarantine = el.quarantine.checked;
        if (el.config) body.config = el.config.checked;
        const found = await api('devices/'+d.id+'/firewall-access', body);
        if (mine !== run) return;
        access = found;
        if (access.can_config) view = await api(base());
        if (mine === run) { frame(); accessForm({ok:true, text:'Saved.'}) }
      } catch (err) { if (mine === run) { $('ss-next').disabled = false; say(err.message) } }
    };
  }

  // ---------------------------------------------------------------- its own web page
  function webPane(said) {
    const a = access, where = a.web_address;
    if (!where.url && where.can_set && !a.web_problem.includes('Meraki')) return addressForm(said);
    const why = a.web_problem || (!a.web_open && !a.can_change ? 'You may not open this page. An administrator of the whole organization can allow it.' : '');
    const first = !a.web_open;
    pane().innerHTML = `${note(said)}<h3>Its web page</h3>${why ? `<p class="ss-empty">${esc(why)}</p>` : `
      <p class="pc-hint">Opens the firewall's own page in a new tab${d.site ? ', over the connection to '+esc(d.site) : ''}. Sign in with your firewall account; Stratum does not keep it.</p>
      ${first ? '<p class="pc-hint">This is off for you on this firewall. The button allows it for you; Access lists everyone who may.</p>' : ''}
      <div class="pc-grid">${input('port', 'HTTPS port', a.web_port, '443', 'id="fs-port" inputmode="numeric" maxlength="5"')}</div>
      <div class="actions"><button type="button" class="primary" id="ss-act">${first ? 'Allow me and open' : 'Open web page'}</button></div>
      <p class="pc-hint">The command line inside it does not work here.${where.can_set ? ` Firewall pages open at ${esc(where.url)}. <button type="button" class="pc-link" id="fs-address">Change</button>` : ''}</p>`}`;
    if ($('fs-address')) $('fs-address').onclick = () => addressForm();
    if (why) return;
    $('fs-port').oninput = () => { a.web_port = +$('fs-port').value.trim() || 0 };
    $('ss-act').onclick = () => a.web_port > 0 && a.web_port < 65536 ? enter(undefined, first) : webPane({text:'A number from 1 to 65535, usually 443.'});
  }
  // Once for the whole installation: the web address all firewall pages open at.
  function suggested() {
    const own = location.hostname, parts = own.split('.');
    if (parts.length < 2 || /^[\d.]+$/.test(own)) return '';
    return 'firewalls.'+(parts.length > 2 ? parts.slice(1) : parts).join('.');
  }
  function addressForm(said) {
    const where = access.web_address, own = location.hostname;
    const value = where.url ? where.url.replace('https://', '') : suggested();
    pane().innerHTML = `${note(said)}<form id="ss-form" novalidate><h3>Give firewall pages a web address</h3>
      <p class="pc-hint">Once, for all firewalls. A name apart from Stratum's keeps a firewall's page from doing anything in Stratum.</p>
      <div class="pc-grid">${input('host', 'Name', value, 'firewalls.example.net', 'inputmode="url" maxlength="253"')}</div>
      <fieldset class="pc-group"><legend>At Cloudflare</legend><ol class="fs-steps">
        <li>Open <b>Networking › Tunnels</b>, your tunnel, <b>Routes › Add route › Published application</b>, and enter this name.</li>
        <li>Service URL: the same as for <b>${esc(own)}</b>, such as <b>http://SERVER:8000</b>.</li>
        <li>If Cloudflare Access protects ${esc(own)}, add this name to the same application.</li></ol>
        <p>Without Cloudflare: point the name at the proxy in front of Stratum, with a certificate for it.</p></fieldset>
      <div id="ss-error" class="alert" role="alert" hidden></div>
      <div class="actions">${where.url ? '<button type="button" id="ss-back">Back</button>' : ''}<button class="primary" id="ss-next">Save and check</button></div></form>`;
    if ($('ss-back')) $('ss-back').onclick = () => webPane();
    $('ss-form').onsubmit = async e => {
      e.preventDefault();
      const mine = ++run, host = $('ss-form').elements.host.value.trim();
      if (!host) return say('Enter a name, such as firewalls.example.net.');
      $('ss-next').disabled = true;
      try {
        await api('settings/firewall-web', {host});
        const found = await api('devices/'+d.id+'/firewall-access');
        if (mine !== run) return;
        access = found;
        await checkAddress();
      } catch (err) { if (mine === run) { $('ss-next').disabled = false; say(err.message) } }
    };
  }
  async function checkAddress() {
    const mine = ++run;
    waiting('Checking '+access.web_address.url.replace('https://', '')+'…', 'This takes a few seconds.');
    let found;
    try { found = await api('settings/firewall-web/check', {}) } catch (err) { found = {state:'wrong', text:err.message} }
    if (mine !== run) return;
    if (found.state === 'ready') return webPane({ok:true, text:found.text});
    pane().innerHTML = `<div class="pc-note ${found.state === 'wrong' ? 'failed' : 'warn'}" role="alert"><b>Saved, but not ready yet</b><p>${esc(found.text)}</p></div>
      <div class="actions"><button type="button" id="ss-back">Change the name</button><button type="button" id="fs-on">Continue anyway</button><button type="button" class="primary" id="ss-act">Check again</button></div>`;
    $('ss-back').onclick = () => addressForm();
    $('fs-on').onclick = () => webPane();
    $('ss-act').onclick = () => checkAddress();
  }
  async function enter(trust, allow) {
    const mine = ++run;
    // Opened by the click itself, or the browser blocks it as a pop-up.
    const tab = window.open('about:blank', '_blank');
    if (tab) tab.opener = null;
    waiting('Reaching '+d.name+'…', 'This takes a few seconds.');
    try {
      if (allow) {
        const now = await api('devices/'+d.id+'/firewall-access', {web:true, web_users:[...new Set([...(access.web ? access.web_users : []), access.me])]});
        now.web_port = access.web_port;
        if (mine !== run) return tab?.close();
        access = now;
      }
      const found = await api('devices/'+d.id+'/firewall-web', {port:access.web_port, ...(trust ? {trust} : {})});
      if (found.url && tab) tab.location = found.url; else tab?.close();
      if (mine !== run) return;
      if (found.fingerprint) return confirmPage(found);
      if (!tab) return webPane({text:'Allow pop-ups for Stratum and try again.'});
      webPane({ok:true, text:`Opened in a new tab for ${found.minutes} minutes.`});
    } catch (err) { tab?.close(); if (mine === run) webPane({text:err.message}) }
  }
  function confirmPage(o) {
    pane().innerHTML = `<h3>${o.changed ? 'The certificate of this firewall has changed' : 'Confirm this is your firewall'}</h3>
      ${o.changed ? '<div class="pc-note warn">The certificate changed. Normal after a new certificate or replacement; otherwise find out why first.</div>' : ''}
      <p class="pc-hint">You will type your firewall password here, so compare the fingerprint with the firewall's certificate. Asked once.</p>
      <p class="ss-print"><small>SHA-256</small><code>${esc(o.fingerprint)}</code></p>
      <div class="actions"><button type="button" id="ss-back">Back</button><button type="button" class="primary" id="ss-act">Trust and open</button></div>`;
    $('ss-back').onclick = () => webPane();
    $('ss-act').onclick = () => enter(o.fingerprint);
  }

  $('switch-setup').addEventListener('close', () => { run++ });
  return {open, capable};
})();
