// Configure the Wi-Fi of a Catalyst 9800 (wireless_config.py): its networks, the profiles
// and tags that decide which access points broadcast them, and the access points. It uses
// the dialog and the steps of Configure on a switch (switchsetup.js): a list, a short form,
// one review with what it does and who loses Wi-Fi, and Apply. Read-only until an
// administrator of the whole organization allows changes under Access.
const wirelessSetup = (() => {
  const TOPICS = {
    wlans:['Networks','network'], policies:['Policy profiles','policy profile'], aps:['Access points','access point'],
    policy_tags:['Policy tags','policy tag'], site_tags:['Site tags','site tag'], rf_tags:['RF tags','RF tag'], rf_profiles:['RF profiles','RF profile'],
  };
  const ABOUT = {
    wlans:'A network is on the air where a policy tag has it.',
    policies:'A policy profile says which VLAN the devices of a network land in, and for how long they stay signed in.',
    policy_tags:'A policy tag lists the networks an access point broadcasts, each with its policy profile.',
    site_tags:'A site tag says how an access point joins the controller, and whether it is here or at a remote site.',
    rf_tags:'An RF tag gives an access point one RF profile for each band.',
    rf_profiles:'An RF profile limits how loud radios may be and how wide their channels are.',
  };
  const FRESH = 120, WAIT = 180000; // Seconds a read is shown again; longest wait for a poller.
  const MOST = 200; // Rows drawn at once.
  const KEYED = ['psk2','psk23','sae'], SIGNED = ['dot1x2','dot1x23','dot1x3'];
  let d = null, view = null, topic = 'wlans', wanted = '', find = '', run = 0;

  const esc = v => escapeText(v ?? '');
  const base = () => 'devices/'+d.id+'/wireless-config';
  const capable = x => !!x && !preview() && (platformRegistry[x.platform]?.capabilities || []).includes('wireless_config');
  const pending = job => ['queued','sending'].includes(job?.state);
  const pane = () => $('ss-pane') || $('switch-setup-body');
  const state = () => view.state;
  const editable = () => !view.locked;
  const small = text => text ? `<small>${esc(text)}</small>` : '';
  const none = text => `<span class="ss-none">${text}</span>`;
  const few = (names, n = 3) => names.length > n ? names.slice(0, n).join(', ')+` and ${names.length-n} more` : names.join(', ');
  const note = n => n ? `<div class="pc-note ${n.ok ? 'ok' : 'failed'}" role="${n.ok ? 'status' : 'alert'}">${esc(n.text)}</div>` : '';
  const keyOf = (t, x) => t === 'aps' ? x.id : x.name;
  const uses = (t, x) => view.uses ? view.uses[t]?.[x.name] || 0 : null;
  const points = n => n === null ? none('Unknown') : n ? `${formatCount(n)} access point${n === 1 ? '' : 's'}` : none('None');
  const span = s => !s ? 'Never' : s%3600 === 0 ? s/3600+' h' : s%60 === 0 ? s/60+' min' : s+' s';

  // ---------------------------------------------------------------- the frame
  function frame() {
    const item = (t, label) => `<button type="button" data-topic="${t}"${t === topic ? ' aria-current="true"' : ''}>${label || TOPICS[t][0]}${label || !state()?.[t] ? '' : `<small>${state()[t].length}</small>`}</button>`;
    const group = (name, list) => `<span class="ss-group">${name}</span>${list.map(t => item(t)).join('')}`;
    $('switch-setup-body').innerHTML = `<div class="ss-frame"><nav class="ss-nav" aria-label="What to configure">
      ${group('Wi-Fi', ['wlans','aps'])}${group('What goes where', ['policy_tags','site_tags','rf_tags'])}${group('Profiles', ['policies','rf_profiles'])}
      <span class="ss-group">This controller</span>${item('access', 'Access')}</nav>
      <section id="ss-pane" aria-live="polite"></section></div>`;
    for (const b of document.querySelectorAll('.ss-nav [data-topic]')) b.onclick = () => go(b.dataset.topic);
  }
  function go(t) { topic = t; find = ''; run++; frame(); draw() }
  function draw(said) {
    if (topic === 'access') return accessForm(said);
    if (!state()) return unread(said);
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
    pane().innerHTML = `${note(said)}<h3>${TOPICS[topic][0]}</h3><p class="ss-empty">${esc(view.job?.state === 'failed' ? view.job.message : 'The controller has not been read yet.')}</p>
      <div class="actions"><button type="button" class="primary" id="ss-act">Read the controller</button></div>`;
    $('ss-act').onclick = () => load(true);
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
  // With the name of an access point it opens on that one.
  function open(chosen, first = 'wlans', name = '') {
    d = chosen; topic = first; wanted = name; view = null; find = '';
    $('switch-setup-title').textContent = 'Configure '+d.name;
    $('switch-setup-context').textContent = [platforms[d.platform], d.latest?.model, d.site].filter(Boolean).join(' · ');
    $('switch-setup-body').innerHTML = '';
    if (!$('switch-setup').open) $('switch-setup').showModal();
    waiting('Opening '+d.name+'…', '');
    load();
  }
  async function load(again = false, said) {
    const mine = ++run;
    try {
      let found = await api(base());
      if (mine !== run) return;
      if (found.blocked) return stopped('This controller cannot be opened', found.blocked);
      view = found;
      frame();
      const fresh = found.state && Date.now()/1000-found.read < FRESH;
      if (pending(found.job) || again || !fresh) {
        waiting('Reading '+d.name+'…', 'Getting its networks, tags and access points. A large controller takes up to a minute.');
        if (!pending(found.job)) found = await api(base()+'/read', {});
        found = await follow(found, mine);
        if (!found) return;
        view = found; frame();
      }
      const failed = view.job?.state === 'failed' && !said;
      if (wanted && state()?.aps) find = wanted;
      wanted = '';
      draw(failed ? {text:view.job.message} : said);
    } catch (err) { if (mine === run) stopped('Could not read the controller', err.message, 'Try again', () => load(true)) }
  }

  // ---------------------------------------------------------------- the lists
  const onOff = on => on ? 'On' : none('Off');
  const locked = x => x.name === view.defaults[topic];
  const radioLine = r => `${r.band} GHz ${r.enabled ? `${r.on_channel ? 'ch '+r.on_channel : 'on'}${r.channel === 'auto' ? '' : ' fixed'}${r.power === 'auto' ? '' : ', power '+r.power}` : 'off'}`;
  const ROWS = {
    wlans:() => [['Network','Security','On the air','State'], x => [
      `<strong>${esc(x.ssid)}</strong>${small([x.name !== x.ssid && x.name, 'No. '+x.id, x.hidden && 'Hidden', x.description].filter(Boolean).join(' · '))}`,
      `${esc(view.security[x.security])}${small([x.portal && 'Sign-in page', x.bands.length && x.bands.join(' and ')+' GHz only'].filter(Boolean).join(' · '))}`,
      points(x.enabled ? uses('wlans', x) : 0), onOff(x.enabled)]],
    policies:() => [['Policy profile','VLAN','Signed in for','Used by','State'], x => [`<strong>${esc(x.name)}</strong>${small(x.description)}`,
      esc(x.vlan), span(x.session), points(uses('policies', x)), onOff(x.enabled)]],
    policy_tags:() => [['Policy tag','Networks','Used by'], x => [`<strong>${esc(x.name)}</strong>${small(x.description)}`,
      locked(x) && !x.maps.length ? 'Networks with numbers 1 to 16' : esc(few(x.maps.map(m => m.wlan))) || none('None'), points(uses('policy_tags', x))]],
    site_tags:() => [['Site tag','AP join profile','Site','Used by'], x => [`<strong>${esc(x.name)}</strong>${small(x.description)}`,
      esc(x.join), x.local ? 'Local' : `Remote${small(x.flex)}`, points(uses('site_tags', x))]],
    rf_tags:() => [['RF tag','Profiles','Used by'], x => [`<strong>${esc(x.name)}</strong>${small(x.description)}`,
      `<small>2.4 GHz ${esc(x.rf24)}</small><small>5 GHz ${esc(x.rf5)}</small>${view.six ? `<small>6 GHz ${esc(x.rf6)}</small>` : ''}`, points(uses('rf_tags', x))]],
    rf_profiles:() => [['RF profile','Band','Power and width','Used by','State'], x => [`<strong>${esc(x.name)}</strong>${small(x.description)}`,
      x.band ? x.band+' GHz' : none('Unknown'), `${x.power_min} to ${x.power_max} dBm${small(x.band === '2.4' ? '' : x.width === 'best' ? 'Width automatic' : x.width === 'other' ? '' : x.width+' MHz')}`,
      points(uses('rf_profiles', x)), onOff(x.enabled)]],
    aps:() => [['Access point','Tags','Radios'], x => [
      `<strong>${esc(x.name)}</strong>${x.enabled ? '' : ' '+none('Off')}${small([x.model, x.location].filter(Boolean).join(' · '))}`,
      `<small>${esc(x.policy_tag)}</small><small>${esc(x.site_tag)}</small><small>${esc(x.rf_tag)}</small>`,
      x.radios.map(r => `<small>${esc(radioLine(r))}</small>`).join('')]],
  };
  function acts(x) {
    const key = esc(keyOf(topic, x));
    if (topic === 'aps') return `<span class="ss-acts"><button type="button" data-edit="${key}">Change</button><button type="button" data-tags="${key}">Tags</button><button type="button" data-restart="${key}">Restart</button></span>`;
    if (topic === 'policy_tags' && locked(x)) return none('Built in');
    return `<span class="ss-acts"><button type="button" data-edit="${key}">Change</button>${locked(x) ? '' : `<button type="button" data-remove="${key}">Remove</button>`}</span>`;
  }
  function readOnly() {
    const act = !view.access && view.can_allow ? ' <button type="button" class="pc-link" id="ss-allow">Allow changes</button>'
      : view.access && view.can_enable ? ' <button type="button" class="pc-link" id="ss-enable">Turn on port changes</button>' : '';
    return `<div class="pc-note">${esc(view.locked)}${act}</div>`;
  }
  function wireReadOnly() {
    if ($('ss-allow')) $('ss-allow').onclick = () => go('access');
    if ($('ss-enable')) $('ss-enable').onclick = async e => {
      e.target.disabled = true;
      try { await api('settings/device-writes', {enabled:true, name:'ports'}); load(false, {ok:true, text:'Port changes are on.'}) }
      catch (err) { draw({text:err.message}) }
    };
  }
  function list(said) {
    const [heads, cells] = ROWS[topic](), can = editable(), q = find.trim().toLowerCase(), rows = state()[topic];
    const items = (rows || []).filter(x => !q || JSON.stringify(Object.values(x)).toLowerCase().includes(q)), shown = items.slice(0, MOST);
    pane().innerHTML = `${note(said)}<div class="ss-head"><h3>${TOPICS[topic][0]}</h3><span class="ss-asof">Read ${ago(view.read)} ago</span><button type="button" id="ss-again" title="Read the controller again">${icon('sync')}Read again</button>${can && topic !== 'aps' ? `<button type="button" class="primary" id="ss-add">Add ${TOPICS[topic][1]}</button>` : ''}</div>
      ${can ? '' : readOnly()}
      ${ABOUT[topic] ? `<p class="pc-hint ws-about">${ABOUT[topic]}</p>` : ''}
      ${rows?.length > 8 || q ? `<div class="ss-filter"><input type="search" id="ss-find" value="${esc(find)}" placeholder="${topic === 'aps' ? 'Name, place, model or tag' : 'Name'}" aria-label="Find in this list"></div>` : ''}
      ${shown.length ? table([...heads, ...(can ? [''] : [])], shown.map(x => [...cells(x), ...(can ? [acts(x)] : [])])) : `<p class="ss-empty">${rows === null ? 'The controller did not list its access points. Read it again.' : q ? 'Nothing fits.' : 'Nothing here yet.'}</p>`}
      ${items.length > shown.length ? `<p class="pc-hint">The first ${MOST} of ${formatCount(items.length)} are shown. Search to find the others.</p>` : ''}`;
    $('ss-again').onclick = () => load(true);
    if ($('ss-find')) $('ss-find').oninput = e => { const at = e.target.selectionStart; find = e.target.value; list(); $('ss-find')?.focus(); $('ss-find')?.setSelectionRange(at, at) };
    if (!can) return wireReadOnly();
    const item = key => rows.find(x => keyOf(topic, x) === key);
    const back = () => list();
    if ($('ss-add')) $('ss-add').onclick = () => FORMS[topic](null);
    for (const b of pane().querySelectorAll('[data-edit]')) b.onclick = () => FORMS[topic](item(b.dataset.edit));
    for (const b of pane().querySelectorAll('[data-tags]')) b.onclick = () => tagsForm(item(b.dataset.tags));
    for (const b of pane().querySelectorAll('[data-remove]')) b.onclick = () => review({topic, key:b.dataset.remove, remove:true}, back);
    for (const b of pane().querySelectorAll('[data-restart]')) b.onclick = () => review({topic, key:b.dataset.restart, restart:true}, back);
  }

  // ---------------------------------------------------------------- the forms
  const input = (name, label, value, hint = '', extra = '') => `<label>${label}<input name="${name}" autocomplete="off" spellcheck="false" value="${esc(value)}" placeholder="${esc(hint)}" ${extra}></label>`;
  const options = (rows, value) => rows.map(([k, text]) => `<option value="${esc(k)}"${String(k) === String(value) ? ' selected' : ''}>${esc(text)}</option>`).join('');
  const select = (name, label, rows, value) => `<label>${label}<select name="${name}">${options(rows, value)}</select></label>`;
  const check = (name, label, on) => `<label class="pc-check"><input type="checkbox" name="${name}"${on ? ' checked' : ''}><span>${label}</span></label>`;
  const number = v => /^-?\d+$/.test(v.trim()) ? +v : v.trim();
  const about = x => input('description', 'Description', x?.description, 'Optional', 'maxlength="128"');
  // Names of a list, with what the item has now and the controller's own default.
  const names = (rows, ...more) => [...new Set([...more, ...rows])].filter(Boolean).sort(collator.compare).map(n => [n, n]);
  const title = (t, x) => x ? `${TOPICS[t][1][0].toUpperCase()+TOPICS[t][1].slice(1)} ${x.name}` : 'Add a'+(/^[aeiouR]/.test(TOPICS[t][1]) ? 'n ' : ' ')+TOPICS[t][1];
  const nameField = (x, hint) => x ? '' : input('name', 'Name on the controller', '', hint, 'maxlength="32"');
  function form(t, head, html, collect, item, wire = () => {}) {
    pane().innerHTML = `<form id="ss-form" novalidate><h3>${esc(head)}</h3>${html}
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
    f.querySelector('input:not([type=checkbox]),select')?.focus();
  }
  function say(text) {
    const box = $('ss-error');
    if (!box) return draw({text});
    box.textContent = text; box.hidden = false;
    box.scrollIntoView({block:'nearest'});
  }
  const FORMS = {
    wlans(x) {
      const own = x?.security === 'other', kinds = Object.entries(view.security).filter(([k]) => (k === 'other') === own);
      form('wlans', x ? 'Network '+x.ssid : 'Add a network', `
        <div class="pc-grid">${input('ssid', 'Wi-Fi name, as devices see it', x?.ssid, 'Visitors', 'maxlength="32"')}${x ? '' : nameField(x, 'Same as the Wi-Fi name')}
        ${select('security', 'Security', kinds, x?.security || 'psk23')}
        <span data-keyed><label>${x?.has_key ? 'New Wi-Fi password' : 'Wi-Fi password'}<span class="ws-key"><input name="key" type="password" autocomplete="new-password" spellcheck="false" maxlength="64" placeholder="${x?.has_key ? 'Leave empty to keep it' : '8 to 63 characters'}"><button type="button" id="ws-show">Show</button></span></label></span>
        <span data-signed>${input('auth', 'Authentication list (AAA)', x?.auth, 'Name on the controller', 'maxlength="64"')}</span></div>
        ${own ? '<div class="pc-note">This network has security options that Stratum does not set. They stay as they are.</div>' : ''}
        ${check('enabled', 'Network is on', x ? x.enabled : true)}
        <details class="pc-more"${x && (x.hidden || x.isolate !== 'none' || x.description) ? ' open' : ''}><summary>More settings</summary>
          ${check('hidden', 'Hide the name. Devices have to be told about it.', x?.hidden)}
          ${x?.isolate === 'other' ? '' : check('isolate', 'Keep devices apart, so they cannot reach each other. Usual for guests.', x?.isolate === 'drop')}
          <div class="pc-grid">${x ? '' : input('id', 'Number', '', 'Next free from 17', 'inputmode="numeric" maxlength="4"')}${about(x)}</div></details>`,
        el => ({...(x ? {} : {name:el.name.value.trim() || el.ssid.value.trim(), ...(el.id.value.trim() ? {id:number(el.id.value)} : {})}), ssid:el.ssid.value, security:el.security.value,
          key:KEYED.includes(el.security.value) ? el.key.value : '', auth:SIGNED.includes(el.security.value) ? el.auth.value : '',
          enabled:el.enabled.checked, hidden:el.hidden.checked, isolate:el.isolate ? el.isolate.checked ? 'drop' : 'none' : x.isolate, description:el.description.value}),
        x, (f, el) => {
          const sort = () => {
            f.querySelector('[data-keyed]').hidden = !KEYED.includes(el.security.value);
            f.querySelector('[data-signed]').hidden = !SIGNED.includes(el.security.value);
          };
          el.security.onchange = sort; sort();
          $('ws-show').onclick = e => { const hide = el.key.type === 'text'; el.key.type = hide ? 'password' : 'text'; e.target.textContent = hide ? 'Show' : 'Hide' };
        });
    },
    policies(x) {
      form('policies', title('policies', x), `<div class="pc-grid">${nameField(x, 'visitors')}${input('vlan', 'VLAN', x?.vlan, 'Number or name', 'maxlength="32"')}
        ${input('session', 'Sign in again after (seconds, 0 for never)', x?.session ?? 28800, '28800', 'inputmode="numeric"')}
        ${input('idle', 'Forget a silent device after (seconds)', x?.idle ?? 300, '300', 'inputmode="numeric"')}${about(x)}</div>
        ${check('enabled', 'Profile is on', x ? x.enabled : true)}`,
        el => ({...(x ? {} : {name:el.name.value}), vlan:el.vlan.value, session:number(el.session.value), idle:number(el.idle.value), enabled:el.enabled.checked, description:el.description.value}), x);
    },
    policy_tags(x) {
      const s = state(), policies = names(s.policies.map(p => p.name), view.defaults.policies);
      const label = w => { const n = s.wlans.find(y => y.name === w); return n && n.ssid !== w ? `${n.ssid} (${w})` : w };
      const nets = now => names(s.wlans.map(w => w.name), now).map(([k]) => [k, label(k)]);
      const row = m => `<div class="ws-pair">${select('wlan', 'Network', nets(m.wlan), m.wlan)}${select('policy', 'Policy profile', names(policies.map(p => p[0]), m.policy), m.policy)}<button type="button" class="icon" data-drop aria-label="Take this network out">${icon('close')}</button></div>`;
      form('policy_tags', title('policy_tags', x), `<div class="pc-grid">${nameField(x, 'floor-1')}${about(x)}</div>
        <div id="ws-pairs">${(x?.maps || []).map(row).join('')}</div>
        ${s.wlans.length ? '<button type="button" id="ss-rule">Add a network</button>' : ''}
        <p class="pc-hint">Up to 16 networks. Give the tag to access points under Access points, Tags.</p>`,
        (el, f) => ({...(x ? {} : {name:el.name.value}), description:el.description.value,
          maps:[...f.querySelectorAll('.ws-pair')].map(p => ({wlan:p.querySelector('[name=wlan]').value, policy:p.querySelector('[name=policy]').value}))}), x, f => {
          const box = $('ws-pairs');
          box.onclick = e => e.target.closest('[data-drop]')?.closest('.ws-pair').remove();
          if ($('ss-rule')) $('ss-rule').onclick = () => {
            const have = [...f.querySelectorAll('.ws-pair [name=wlan]')].map(i => i.value);
            const next = s.wlans.find(w => !have.includes(w.name));
            if (next && have.length < 16) box.insertAdjacentHTML('beforeend', row({wlan:next.name, policy:policies[0][0]}));
          };
        });
    },
    site_tags(x) {
      form('site_tags', title('site_tags', x), `<div class="pc-grid">${nameField(x, 'headquarters')}${select('join', 'AP join profile', names(state().joins, x?.join, 'default-ap-profile'), x?.join || 'default-ap-profile')}
        ${select('local', 'Where the access points are', [['1','Here, their traffic goes through the controller'], ['','At a remote site (FlexConnect)']], x && !x.local ? '' : '1')}
        <span data-flex>${input('flex', 'Flex profile', x?.flex || 'default-flex-profile', 'default-flex-profile', 'maxlength="32"')}</span>${about(x)}</div>`,
        el => ({...(x ? {} : {name:el.name.value}), join:el.join.value, local:!!el.local.value, flex:el.local.value ? '' : el.flex.value, description:el.description.value}), x, (f, el) => {
          const sort = () => { f.querySelector('[data-flex]').hidden = !!el.local.value };
          el.local.onchange = sort; sort();
        });
    },
    rf_tags(x) {
      const own = {'2.4':'default_rf_24gh', '5':'default_rf_5gh', '6':'default-rf-profile-6ghz'};
      const pick = (field, band) => select(field, `RF profile for ${band} GHz`, names(state().rf_profiles.filter(p => p.band === band).map(p => p.name), x?.[field], own[band]), x?.[field] || own[band]);
      form('rf_tags', title('rf_tags', x), `<div class="pc-grid">${nameField(x, 'dense-area')}${pick('rf24', '2.4')}${pick('rf5', '5')}${view.six ? pick('rf6', '6') : ''}${about(x)}</div>`,
        el => ({...(x ? {} : {name:el.name.value}), rf24:el.rf24.value, rf5:el.rf5.value, ...(el.rf6 ? {rf6:el.rf6.value} : {}), description:el.description.value}), x);
    },
    rf_profiles(x) {
      const bands = ['2.4','5',...(view.six ? ['6'] : [])].map(b => [b, b+' GHz']);
      const widths = [['best','Automatic'], ...['20','40','80','160'].map(w => [w, w+' MHz']), ...(x?.width === 'other' ? [['other','Set on the controller']] : [])];
      form('rf_profiles', title('rf_profiles', x), `<div class="pc-grid">${nameField(x, 'office-5ghz')}${x ? '' : select('band', 'Band', bands, '5')}
        ${input('power_min', 'Lowest power (dBm)', x?.power_min ?? -10, '-10', 'maxlength="3"')}${input('power_max', 'Highest power (dBm)', x?.power_max ?? 30, '30', 'maxlength="3"')}
        <span data-width>${select('width', 'Channel width', widths, x?.width || 'best')}</span>${about(x)}</div>
        ${check('enabled', 'Profile is on', x ? x.enabled : true)}`,
        el => ({...(x ? {} : {name:el.name.value, band:el.band.value}), power_min:number(el.power_min.value), power_max:number(el.power_max.value), width:(x?.band || el.band?.value) === '2.4' ? x?.width || 'best' : el.width.value,
          enabled:el.enabled.checked, description:el.description.value}), x, (f, el) => {
          const sort = () => { f.querySelector('[data-width]').hidden = (x?.band || el.band?.value) === '2.4' };
          if (el.band) el.band.onchange = sort;
          sort();
        });
    },
    aps(x) {
      const fixed = r => r.flexible ? 'This radio can change its band. Set it on the controller.' : r.band === '6' && !view.six_radios ? 'Changing 6 GHz radios needs IOS XE 17.12 or later.' : '';
      const channels = r => [['auto', `Automatic${r.channel === 'auto' && r.on_channel ? `, now ${r.on_channel}` : ''}`], ...[...new Set([...(r.channel === 'auto' ? [] : [r.channel]), ...view.channels[r.band]])].sort((a, b) => a-b).map(c => [c, 'Channel '+c])];
      const levels = r => [['auto','Automatic'], ...Array.from({length:r.levels}, (_, i) => [i+1, i ? `Level ${i+1}` : 'Level 1, the loudest'])];
      const radio = r => `<fieldset class="pc-group"${fixed(r) ? '' : ` data-slot="${r.slot}"`}><legend>${esc(r.band)} GHz radio</legend>
        ${fixed(r) ? `<p>${esc(radioLine(r))}. ${fixed(r)}</p>` : `${check('radio', 'Radio is on', r.enabled)}<div class="pc-grid">${select('channel', 'Channel', channels(r), r.channel)}${select('power', 'Power', levels(r), r.power)}</div>
        <p>${[r.width && r.width+' MHz wide', r.dbm !== null && r.dbm+' dBm'].filter(Boolean).join(', ') || 'Not on the air'}</p>`}</fieldset>`;
      form('aps', x.name, `<div class="pc-grid">${input('name', 'Name', x.name, 'AP-Lobby', 'maxlength="32"')}${input('location', 'Location', x.location, 'Lobby', 'maxlength="256"')}</div>
        ${check('enabled', 'Access point is on', x.enabled)}${x.radios.map(radio).join('')}
        <p class="pc-hint">Leave channel and power on Automatic, unless one spot needs a fixed value.</p>`,
        (el, f) => ({name:el.name.value, location:el.location.value, enabled:el.enabled.checked, radios:[...f.querySelectorAll('[data-slot]')].map(b => ({slot:+b.dataset.slot, enabled:b.querySelector('[name=radio]').checked,
          channel:number(b.querySelector('[name=channel]').value), power:number(b.querySelector('[name=power]').value)}))}), x);
    },
  };
  function tagsForm(x) {
    const s = state(), pick = (field, label) => select(field, label, names(s[field+'s'].map(t => t.name), x[field], view.defaults[field+'s']), x[field]);
    form('aps', 'Tags of '+x.name, `<div class="pc-grid">${pick('policy_tag', 'Policy tag, which networks it broadcasts')}${pick('site_tag', 'Site tag, how it joins')}${pick('rf_tag', 'RF tag, how its radios behave')}</div>
      <p class="pc-hint">${x.pinned ? '' : 'It has these tags from a rule or the default of the controller. Once you change them here, they are its own. '}The access point is away for about a minute while it takes new tags.</p>`,
      el => ({policy_tag:el.policy_tag.value, site_tag:el.site_tag.value, rf_tag:el.rf_tag.value}), x);
  }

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
    const gone = !!change.remove, add = !change.key || change.restart;
    const label = change.restart ? 'Restart' : gone ? 'Remove' : 'Apply';
    pane().innerHTML = `<form id="ss-form" novalidate><h3>${esc(plan.title)}</h3>
      <table class="pc-changes"><tbody>${plan.changes.map(c => `<tr><th>${esc(c.label)}</th><td>${add ? esc(c.after) : gone ? esc(c.before) : `<s>${esc(c.before || 'None')}</s> ${esc(c.after || 'None')}`}</td></tr>`).join('')}</tbody></table>
      ${plan.warnings.map(w => `<div class="pc-note ${plan.needs_confirm ? 'warn' : ''}">${esc(w)}</div>`).join('') || `<div class="pc-note ok">${plan.clients === 0 ? 'No device loses Wi-Fi.' : 'This interrupts nothing.'}</div>`}
      <details class="pc-more"><summary>Show what is sent</summary><pre>${esc(plan.lines.join('\n'))}</pre></details>
      ${view.can_save && !change.restart ? '<label class="pc-check"><input type="checkbox" name="save" checked><span>Save to startup, so it survives a restart of the controller</span></label>' : ''}
      ${view.approval ? '<label>Reason for the approver<input name="reason" maxlength="300" autocomplete="off" placeholder="Optional"></label>' : ''}
      ${plan.needs_confirm ? '<label class="pc-check pc-confirm"><input type="checkbox" name="confirm"><span>I have read this and want to continue</span></label>' : ''}
      <div id="ss-error" class="alert" role="alert" hidden></div>
      <div class="actions"><button type="button" id="ss-back">Back</button><button class="primary" id="ss-next">${view.approval ? 'Send for approval' : label}</button></div></form>`;
    const f = $('ss-form'), el = f.elements;
    $('ss-back').onclick = () => { run++; back() };
    if (el.confirm) { $('ss-next').disabled = true; el.confirm.onchange = () => { $('ss-next').disabled = !el.confirm.checked } }
    f.onsubmit = async e => {
      e.preventDefault();
      if ($('ss-next').disabled) return;
      const now = ++run;
      $('ss-next').disabled = $('ss-back').disabled = true;
      let sent;
      try { sent = await api(base(), {...change, approve:plan.digest, confirm:true, save:!!el.save?.checked, reason:el.reason?.value.trim() || ''}) }
      catch (err) {
        if (now !== run) return;
        $('ss-next').disabled = $('ss-back').disabled = false;
        return say(err.message);
      }
      if (sent.asked) { approvalsView.refresh(); view = sent; return list({ok:true, text:sent.asked.message}) }
      waiting(plan.title+'…', change.restart ? 'Sending it to '+d.name+'.' : 'Sending it to '+d.name+', then reading it back.');
      try {
        const found = await follow(sent, now);
        if (!found) return;
        const ok = found.job.state === 'done', added = topic === 'wlans' && !change.key ? ' To put it on the air, add it to a policy tag.' : '', said = {ok, text:ok ? `${plan.title}: ${found.job.message}${added}` : found.job.message};
        view = found; frame(); draw(said);
      } catch (err) { if (now === run) stopped('No answer yet', err.message, 'Read again', () => load(true)) }
    };
    pane().scrollIntoView({block:'nearest'});
  }

  // ---------------------------------------------------------------- who may change it
  function accessForm(said) {
    const off = view.can_allow ? '' : ' disabled';
    pane().innerHTML = `${note(said)}<form id="ss-form" novalidate><h3>Access</h3>
      <p class="pc-hint">Stratum only reads this controller until you allow more here. ${view.can_allow ? '' : 'Only administrators of the whole organization can change this.'}</p>
      <fieldset class="pc-group"${off}><legend>Changes</legend>${check('config', '<b>Let administrators change networks, tags and access points</b>', view.access)}
        <p>Every change is reviewed first, read back afterwards, and written to the audit log. The login stored for the controller needs privilege 15.</p></fieldset>
      ${view.access && view.locked ? readOnly() : ''}
      ${view.actor ? `<p class="pc-hint">Last changed by ${esc(view.actor)}, ${ago(view.stamp)} ago.</p>` : ''}
      <div id="ss-error" class="alert" role="alert" hidden></div>
      ${view.can_allow ? '<div class="actions"><button class="primary" id="ss-next">Save</button></div>' : ''}</form>`;
    wireReadOnly();
    const f = $('ss-form');
    f.onsubmit = async e => {
      e.preventDefault();
      const mine = ++run;
      $('ss-next').disabled = true;
      try {
        const found = await api(base()+'/access', {config:f.elements.config.checked});
        if (mine !== run) return;
        view = found;
        frame(); accessForm({ok:true, text:view.access ? 'Saved. Changes are allowed on this controller.' : 'Saved. Stratum only reads this controller now.'});
      } catch (err) { if (mine === run) { $('ss-next').disabled = false; say(err.message) } }
    };
  }

  $('switch-setup').addEventListener('close', () => { run++ });
  return {open, capable};
})();
