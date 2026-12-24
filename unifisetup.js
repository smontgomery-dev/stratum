// The networks and Wi-Fi networks of a UniFi console, changed through its controller
// (unifi_settings.py). Stratum only reads a console until an administrator allows changes
// under Access, which covers the ports of its switches too. It uses the dialog and the
// steps of Configure on a firewall (firewallsetup.js): a list, a short form, one review
// with what it does, and Apply.
const unifiSetup = (() => {
  const TOPICS = {networks:['Networks','network'], wifi:['Wi-Fi','Wi-Fi network']};
  const SECURITY = [['wpa2wpa3','WPA2 and WPA3'], ['wpa2','WPA2'], ['wpa3','WPA3 only'], ['open','Open, no password']];
  const FRESH = 120, WAIT = 180000; // Seconds a read is shown again; longest wait for a poller.
  let d = null, view = null, topic = 'networks', run = 0;

  const esc = v => escapeText(v ?? '');
  const base = () => 'devices/'+d.id+'/unifi-config';
  const capable = x => !!x && ['unifi','unifi-device'].includes(x.platform) && !preview() && location.protocol !== 'file:';
  const pending = job => ['queued','sending'].includes(job?.state);
  const pane = () => $('ss-pane') || $('switch-setup-body');
  const state = () => view.state;
  const editable = () => view && !view.read_only;
  const small = text => text ? `<small>${esc(text)}</small>` : '';
  const none = text => `<span class="ss-none">${esc(text)}</span>`;
  const note = n => n ? `<div class="pc-note ${n.ok ? 'ok' : 'failed'}" role="${n.ok ? 'status' : 'alert'}">${esc(n.text)}</div>` : '';
  const several = () => state().sites.length > 1;
  const place = ref => state().sites.find(s => s.ref === ref)?.name || ref;
  const network = id => state().networks.find(n => n.id === id);

  // ---------------------------------------------------------------- the frame
  function frame() {
    const item = (t, label, count) => `<button type="button" data-topic="${t}"${t === topic ? ' aria-current="true"' : ''}>${label}${count == null ? '' : `<small>${count}</small>`}</button>`;
    $('switch-setup-body').innerHTML = `<div class="ss-frame"><nav class="ss-nav" aria-label="What to configure">
      <span class="ss-group">UniFi site</span>${Object.keys(TOPICS).map(t => item(t, TOPICS[t][0], state()?.[t].length)).join('')}
      <span class="ss-group">This controller</span>${item('access', 'Access')}${item('limits', 'What works here')}</nav>
      <section id="ss-pane" aria-live="polite"></section></div>`;
    for (const b of document.querySelectorAll('.ss-nav [data-topic]')) b.onclick = () => go(b.dataset.topic);
  }
  function go(t) { topic = t; run++; frame(); draw() }
  function draw(said) {
    if (topic === 'access') return access(said);
    if (topic === 'limits') return limits();
    if (!view.state) return unread(said);
    list(said);
  }
  function waiting(title, text) {
    pane().innerHTML = `<div class="pc-wait" role="status"><i class="pc-spinner" aria-hidden="true"></i><div><b>${esc(title)}</b><p>${esc(text)}</p></div></div>`;
  }
  function stopped(title, text, act) {
    pane().innerHTML = `<div class="pc-note failed" role="alert"><b>${esc(title)}</b><p>${esc(text)}</p></div>
      <div class="actions"><button type="button" class="primary" id="ss-act">Try again</button></div>`;
    $('ss-act').onclick = act;
  }
  function unread(said) {
    pane().innerHTML = `${note(said)}<h3>${TOPICS[topic][0]}</h3><p class="ss-empty">${esc(view.blocked || view.job?.message || 'The controller has not been read yet.')}</p>
      ${view.blocked ? '' : '<div class="actions"><button type="button" class="primary" id="ss-act">Read the controller</button></div>'}`;
    if (!view.blocked) $('ss-act').onclick = () => load(true);
  }

  // ---------------------------------------------------------------- reading
  async function follow(sent, mine) {
    const started = Date.now();
    let found = sent;
    while (pending(found.job)) {
      if (Date.now()-started > WAIT) throw Error('The controller has not answered yet. Try again shortly.');
      await new Promise(done => setTimeout(done, Date.now()-started < 10000 ? 500 : 1500));
      if (mine !== run || !$('switch-setup').open) return null;
      found = await api(base());
    }
    return mine === run ? found : null;
  }
  // From a switch, its console opens: networks and Wi-Fi belong to the whole UniFi site.
  function open(chosen, first = 'networks') {
    d = devices.find(x => x.id === chosen.parent) || chosen;
    topic = first; view = null;
    $('switch-setup-title').textContent = 'Networks and Wi-Fi';
    $('switch-setup-context').textContent = [d.name, platforms[d.platform], d.site].filter(Boolean).join(' · ');
    $('switch-setup-body').innerHTML = '';
    if (!$('switch-setup').open) $('switch-setup').showModal();
    waiting('Opening '+d.name+'…', '');
    return load();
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
        waiting('Reading '+d.name+'…', 'Getting its networks and Wi-Fi networks from the controller.');
        if (!pending(found.job)) found = await api(base()+'/read', {});
        found = await follow(found, mine);
        if (!found) return;
        view = found; frame();
      }
      draw(view.job?.state === 'failed' && !said ? {text:view.job.message} : said);
    } catch (err) { if (mine === run) stopped('Could not read the controller', err.message, () => load(true)) }
  }

  // ---------------------------------------------------------------- the lists
  const ROWS = {
    networks:[['Network','VLAN','Wi-Fi'], x => [`<strong>${esc(x.name)}</strong>${small(several() && place(x.site))}`, x.vlan ? String(x.vlan) : none('None'),
      esc(state().wifi.filter(w => w.network === x.id).map(w => w.name).join(', ')) || none('None')], x => x.fixed ? 'Changed in UniFi' : ''],
    wifi:[['Wi-Fi network','Security','Network','State'], x => [`<strong>${esc(x.name)}</strong>${small([several() && place(x.site), x.hidden && 'Hidden name'].filter(Boolean).join(' · '))}`,
      esc(Object.fromEntries(SECURITY)[x.security] || 'Set in UniFi'), esc(network(x.network)?.name) || none('Default'), x.enabled ? 'On' : none('Off')], () => ''],
  };
  function list(said) {
    const [heads, cells, fixed] = ROWS[topic], can = editable(), items = state()[topic];
    const act = x => fixed(x) ? none(fixed(x)) : !can ? '' : `<span class="ss-acts">${topic === 'wifi' ? `<button type="button" data-turn="${esc(x.id)}">Turn ${x.enabled ? 'off' : 'on'}</button>` : ''}<button type="button" data-edit="${esc(x.id)}">Change</button><button type="button" data-remove="${esc(x.id)}">Remove</button></span>`;
    pane().innerHTML = `${note(said)}<div class="ss-head"><h3>${TOPICS[topic][0]}</h3><span class="ss-asof">Read ${ago(view.read)} ago</span><button type="button" id="ss-again" title="Read the controller again">${icon('sync')}Read again</button>${can ? `<button type="button" class="primary" id="ss-add">Add ${TOPICS[topic][1]}</button>` : ''}</div>
      ${can ? '' : `<div class="pc-note">${esc(view.read_only)}${!view.config && view.can_allow ? ' <button type="button" class="pc-link" id="ss-allow">Allow changes</button>' : ''}</div>`}
      ${items.length ? table([...heads, ''], items.map(x => [...cells(x), act(x)])) : '<p class="ss-empty">Nothing here yet.</p>'}`;
    $('ss-again').onclick = () => load(true);
    if ($('ss-allow')) $('ss-allow').onclick = () => go('access');
    if (!can) return;
    const item = id => items.find(x => x.id === id);
    $('ss-add').onclick = () => FORMS[topic](null);
    for (const b of pane().querySelectorAll('[data-edit]')) b.onclick = () => FORMS[topic](item(b.dataset.edit));
    for (const b of pane().querySelectorAll('[data-remove]')) b.onclick = () => review({topic, item:b.dataset.remove, remove:true}, () => list());
    for (const b of pane().querySelectorAll('[data-turn]')) b.onclick = () => { const x = item(b.dataset.turn); review({topic, item:x.id, values:{...values(x), enabled:!x.enabled}}, () => list()) };
  }

  // ---------------------------------------------------------------- the forms
  const values = x => Object.fromEntries(['site','name','enabled','hidden','security','network'].map(k => [k, x[k]]));
  const input = (name, label, value, hint = '', extra = '') => `<label>${label}<input name="${name}" autocomplete="off" spellcheck="false" value="${esc(value)}" placeholder="${esc(hint)}" ${extra}></label>`;
  const options = (rows, value) => rows.map(([k, text]) => `<option value="${esc(k)}"${String(k) === String(value) ? ' selected' : ''}>${esc(text)}</option>`).join('');
  const select = (name, label, rows, value) => `<label>${label}<select name="${name}">${options(rows, value)}</select></label>`;
  const check = (name, label, on) => `<label class="pc-check"><input type="checkbox" name="${name}"${on ? ' checked' : ''}><span>${label}</span></label>`;
  const where = x => x || !several() ? '' : select('site', 'UniFi site', state().sites.map(s => [s.ref, s.name]), state().sites[0].ref);
  const siteOf = (el, x) => x ? x.site : el.site?.value || state().sites[0]?.ref || '';
  function say(text) {
    const box = $('ss-error');
    if (!box) return draw({text});
    box.textContent = text; box.hidden = false;
    box.scrollIntoView({block:'nearest'});
  }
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
      let wanted;
      try { wanted = collect(el) } catch (err) { return say(err.message) }
      await review({topic:t, item:item?.id || '', values:wanted}, () => pane().replaceChildren(...kept));
    };
    f.querySelector('input:not([type=checkbox]),select')?.focus();
  }
  const FORMS = {
    networks(x) {
      form('networks', x ? 'Network '+x.name : 'Add a network', `<div class="pc-grid">${where(x)}
        ${input('name', 'Name', x?.name, 'Cameras', 'maxlength="64"')}${input('vlan', 'VLAN', x?.vlan, '2 to 4094', 'inputmode="numeric" maxlength="4"')}</div>
        <p class="pc-hint">A VLAN for switch ports and Wi-Fi. Its addresses and DHCP come from your router or firewall.</p>`,
        el => {
          const vlan = +el.vlan.value.trim();
          if (!Number.isInteger(vlan) || vlan < 2 || vlan > 4094) throw Error('The VLAN is a number from 2 to 4094.');
          return {site:siteOf(el, x), name:el.name.value.trim(), vlan};
        }, x);
    },
    wifi(x) {
      const nets = ref => state().networks.filter(n => n.site === ref).map(n => [n.id, n.name+(n.vlan ? ' · VLAN '+n.vlan : '')]);
      const kinds = x?.security === 'other' ? [['other','Set in UniFi']] : SECURITY;
      form('wifi', x ? 'Wi-Fi network '+x.name : 'Add a Wi-Fi network', `<div class="pc-grid">${where(x)}
        ${input('name', 'Name', x?.name, 'Guests', 'maxlength="32"')}
        ${select('network', 'Network its clients join', nets(x?.site || state().sites[0]?.ref), x?.network)}
        ${select('security', 'Security', kinds, x?.security || 'wpa2wpa3')}
        <label data-key>Password<input name="password" type="password" autocomplete="new-password" maxlength="63" placeholder="${x ? 'Leave empty to keep it' : '8 to 63 characters'}"></label></div>
        ${check('enabled', 'Wi-Fi network is on', x ? x.enabled : true)}${check('hidden', 'Hide its name', x?.hidden)}
        ${x ? '' : '<p class="pc-hint">It goes out on every access point of the UniFi site, at 2.4 and 5 GHz.</p>'}`,
        el => ({site:siteOf(el, x), name:x && el.name.value === x.name ? x.name : el.name.value.trim(), network:el.network.value, security:el.security.value,
          password:['open','other'].includes(el.security.value) ? '' : el.password.value, enabled:el.enabled.checked, hidden:el.hidden.checked}), x, (f, el) => {
          const sort = () => { f.querySelector('[data-key]').hidden = ['open','other'].includes(el.security.value) };
          el.security.onchange = sort; sort();
          if (el.site) el.site.onchange = () => { el.network.innerHTML = options(nets(el.site.value)) };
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
    const add = !plan.before.name, gone = !!change.remove;
    pane().innerHTML = `<form id="ss-form" novalidate><h3>${esc(plan.title)}</h3>
      <table class="pc-changes"><tbody>${plan.changes.map(c => `<tr><th>${esc(c.label)}</th><td>${add ? esc(c.after) : gone ? esc(c.before) : `<s>${esc(c.before || 'None')}</s> ${esc(c.after)}`}</td></tr>`).join('')}</tbody></table>
      ${plan.warnings.map(w => `<div class="pc-note warn">${esc(w)}</div>`).join('')}
      <p class="pc-hint">Stratum sends this to the UniFi controller and reads it back. The controller gives it to the devices and keeps it, also after a restart.</p>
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
      waiting(plan.title+'…', 'Sending it to the controller, then reading it back over a new connection.');
      try {
        const found = await follow(sent, now);
        if (!found) return;
        const ok = found.job.state === 'done';
        view = found; frame(); draw({ok, text:ok ? `${plan.title}: ${found.job.message}` : found.job.message});
        if (ok) sync().catch(() => {});
      } catch (err) { if (now === run) stopped('No answer yet', err.message, () => load(true)) }
    };
    pane().scrollIntoView({block:'nearest'});
  }

  // ---------------------------------------------------------------- who may do what
  function access(said) {
    const off = view.can_allow ? '' : ' disabled';
    pane().innerHTML = `${note(said)}<form id="ss-form" novalidate><h3>Access</h3>
      <p class="pc-hint">Stratum only reads this controller until you allow more here. ${view.can_allow ? '' : 'Only administrators of the whole organization can change this.'}</p>
      <fieldset class="pc-group"${off}><legend>Changes</legend>${check('config', '<b>Let administrators change ports, networks and Wi-Fi</b>', view.config)}
        <p>Every change goes to the UniFi controller, is reviewed first, read back afterwards, and written to the audit log. The account or API key Stratum uses needs the Site Admin role. With View Only nothing can be changed, whatever is set here.</p></fieldset>
      <div id="ss-error" class="alert" role="alert" hidden></div>
      ${view.can_allow ? '<div class="actions"><button class="primary" id="ss-next">Save</button></div>' : ''}</form>`;
    $('ss-form').onsubmit = async e => {
      e.preventDefault();
      const mine = ++run;
      $('ss-next').disabled = true;
      try {
        const found = await api(base()+'/access', {config:e.target.elements.config.checked});
        if (mine !== run) return;
        view = found; frame(); access({ok:true, text:'Saved.'});
      } catch (err) { if (mine === run) { $('ss-next').disabled = false; say(err.message) } }
    };
  }
  function limits() {
    pane().innerHTML = `<h3>What works here</h3>
      <p class="pc-hint">Stratum changes UniFi through its controller, never over SSH. A UniFi device takes its settings from the controller, so what is typed on the device itself is lost at the next update or restart.</p>
      <p class="ss-limit"><b>Works:</b> a switch port's description, on or off, VLANs, speed, PoE and broadcast storm control; networks that only carry a VLAN; Wi-Fi networks; restarting a device and the power of a port.</p>
      <h3>Does not work</h3>
      ${view.limits.map(x => `<p class="ss-limit"><b>${esc(x.what)}</b><br>${esc(x.why)}</p>`).join('')}
      <p class="pc-hint">Ubiquiti's published API cannot set up switch ports, networks on older versions, or everything about Wi-Fi. For those Stratum uses the controller's own API, which Ubiquiti does not document. That is why every change is read back, and called done only when the controller shows it.</p>`;
  }

  $('switch-setup').addEventListener('close', () => { run++ });
  return {open, capable};
})();
