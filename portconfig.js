// Configure one switch port from the console (port_config.py). One screen: the dialog
// reads the port's live settings into a form, lists what will change as you edit, and
// Apply sends it. The server still plans, checks and reads back every change. Both steps ride on the switch's next poll, centrally or by the site
// connector. In the offline demo the same screens run against the demo inventory.
const portConfig = (() => {
  const FIELDS = {
    description:'Description', enabled:'Port', mode:'Type', access_vlan:'VLAN', voice_vlan:'Voice VLAN',
    native_vlan:'Native VLAN', allowed_vlans:'Allowed VLANs', edge:'Edge port (PortFast)', bpdu_guard:'BPDU guard',
    speed:'Speed', duplex:'Duplex', poe:'PoE', storm:'Broadcast storm control', mtu:'MTU',
  };
  const DEMO_FEATURES = {
    iosxe:Object.keys(FIELDS), ios:Object.keys(FIELDS).filter(f=>f!=='mtu'),
    nxos:Object.keys(FIELDS).filter(f=>!['voice_vlan','poe'].includes(f)),
    eos:Object.keys(FIELDS).filter(f=>!['voice_vlan','poe','speed','duplex','mtu'].includes(f)),
    aoscx:['description','enabled','mode','access_vlan','native_vlan','allowed_vlans'],
    cbs:['description','enabled','mode','access_vlan','native_vlan','allowed_vlans','edge','bpdu_guard','poe','storm'],
    'unifi-device':['description','enabled','mode','access_vlan','native_vlan','allowed_vlans','speed','duplex','poe','storm'],
  };
  const BPDU_TWO = ['fortiswitch','os10','aoss']; // drivers.BPDU_TWO
  const WAIT = 180000;
  const UNDOING = 25*60000; // Longer than port_config.UNDO_UNTIL.
  const BULK = 200; // Matches approvals.BULK.
  const SPEEDS = ['10','100','1000','2500','5000','10000','25000','40000','100000']; // drivers.PORT_SPEEDS
  let ctx = null, run = 0, timer = 0;

  // Where the screens are drawn: the dialog, or a place another page gave (mount).
  let host = null;
  const body = () => host?.el || $('port-config-body');
  const alive = () => host ? host.el.isConnected : $('port-config').open;
  const shut = () => host ? host.close() : $('port-config').close();
  const dialog = (title, context) => {
    host = null;
    $('port-config-title').textContent = title;
    $('port-config-context').textContent = context;
    if (!$('port-config').open) $('port-config').showModal();
  };
  // A FortiSwitch is configured through the FortiGate that manages it, a UniFi switch
  // through its controller. The ports of a UniFi gateway carry its internet connection.
  const capable = d => !!d && (!d.parent || d.platform === 'fortiswitch' || (d.platform === 'unifi-device' && d.latest?.unifi_member?.role !== 'gateway')) && (platformRegistry[d.platform]?.capabilities || []).includes('port_config');
  // Ports with settings of their own: not VLAN interfaces, loopbacks and the like.
  const physical = p => !/^(vlan|vl|loopback|lo|tunnel|tu|nve|null|mgmt|bdi|vxlan|bluetooth|appgigabit)[-\s]?\d/i.test(p.port);
  const pending = job => ['queued','sending'].includes(job?.state);
  const WITHOUT = 'Without automatic undo, somebody has to put the settings back at the switch if this cuts Stratum off.';
  const speedName = v => v==='auto' ? 'Automatic' : +v>=1000 ? (+v/1000)+' Gb/s' : v+' Mb/s';
  const url = () => 'devices/'+ctx.d.id+'/port-config';

  function draw(html) {
    body().innerHTML = html;
    for (const b of body().querySelectorAll('[data-pc-close]')) b.onclick = shut;
  }
  function waiting(title, text) {
    draw(`<div class="pc-wait" role="status"><i class="pc-spinner" aria-hidden="true"></i><div><b>${escapeText(title)}</b><p>${escapeText(text)}</p></div></div>
      <div class="actions"><button type="button" data-pc-close>Close</button></div>`);
  }
  function problem(title, text, actions='') {
    draw(`<div class="pc-note failed" role="alert"><b>${escapeText(title)}</b><p>${escapeText(text)}</p></div>
      <div class="actions"><button type="button" data-pc-close>Close</button>${actions}</div>`);
  }


  // ---------------------------------------------------------------- shared by every change
  // Every change to a switch takes the same three steps, whatever its make.
  const STEPS = ['Settings','Review','Apply'];
  const steps = at => `<ol class="cfg-steps" aria-label="Steps">${STEPS.map((name, i) => `<li${i+1 === at ? ' aria-current="step"' : ''} class="${i+1 < at ? 'done' : ''}"><b>${i+1}</b>${name}</li>`).join('')}</ol>`;
  // The one part that differs between makes: the lines for this switch's software.
  function commands(d, lines) {
    const os = platforms[d.platform] || d.platform, through = {'unifi-device':'its UniFi controller', fortiswitch:'its FortiGate'}[d.platform];
    return `<section class="cfg-commands"><header><h4>Commands</h4><span>${escapeText(os)}</span>${lines?.length ? '<button type="button" data-copy>Copy</button>' : ''}</header>
      ${lines?.length ? `<pre>${escapeText(lines.join('\n'))}</pre>` : `<p class="pc-hint">${through ? `No command lines: Stratum makes this change through ${through}.` : 'No command lines are needed for this.'}</p>`}</section>`;
  }
  function wireCopy(el, lines) {
    const b = el.querySelector('.cfg-commands [data-copy]');
    if (b) b.onclick = async () => { try { await navigator.clipboard.writeText(lines.join('\n')); b.textContent = 'Copied' } catch { b.textContent = 'Select the text to copy' } };
  }

  // ---------------------------------------------------------------- server calls
  async function follow(view, mine, base = url(), port = ctx.port, lost = () => {}) {
    // Wait for the poll that carries the request, then hand back the finished view.
    const started = Date.now();
    let told = false;
    while (pending(view.job)) {
      // Stratum lost the switch, which is putting the old settings back by itself.
      const undoing = view.job.code === 'undoing';
      if (undoing && !told) { told = true; lost(view.job.message) }
      if (Date.now()-started > (undoing ? UNDOING : WAIT)) throw Error('The switch has not answered yet. It is polled every couple of minutes; try again shortly.');
      // Port jobs run at once, so the answer is usually there within a second or two.
      await new Promise(done => { timer = setTimeout(done, undoing ? 5000 : Date.now()-started < 10000 ? 500 : 1500) });
      if (mine !== run || !alive()) return null;
      view = await api(base+'?port='+encodeURIComponent(port));
    }
    return mine === run ? view : null;
  }
  async function read() {
    const mine = ++run;
    waiting('Reading '+ctx.port+'…', 'Getting the current settings from '+ctx.d.name+'.');
    try {
      let view = preview() ? demoView() : await api(url()+'?port='+encodeURIComponent(ctx.port));
      if (mine !== run) return;
      if (!view.supported) return problem('This port cannot be configured here', view.detail);
      if (view.blocked) return blocked(view);
      ctx.noUndo = view.job?.code === 'no_undo';
      if (!preview()) {
        if (!pending(view.job)) view = await api(url()+'/read', {port:ctx.port});
        view = await follow(view, mine, url(), ctx.port, text => waiting('Waiting for '+ctx.d.name, text));
        if (!view) return;
      }
      ctx.view = view;
      if (view.job?.config && view.job.code === 'read') return form(view.job.config);
      // A change that was still on its way when the form was opened.
      if (view.job?.config) return form(view.job.config, {ok:view.job.state === 'done', text:view.job.message});
      problem('Could not read the port', view.job?.message || 'The switch did not answer.',
        '<button type="button" class="primary" id="pc-retry">Try again</button>');
      $('pc-retry').onclick = read;
    } catch (err) {
      if (mine !== run) return;
      problem('Could not read the port', err.message, '<button type="button" class="primary" id="pc-retry">Try again</button>');
      $('pc-retry').onclick = read;
    }
  }
  function blocked(view) {
    problem('Port changes are not available', view.blocked,
      view.can_enable ? '<button type="button" class="primary" id="pc-enable">Turn on port changes</button>'
        : view.can_allow ? '<button type="button" class="primary" id="pc-allow">Allow changes for this controller</button>' : '');
    // One switch for a whole UniFi controller (unifi_settings.py).
    if ($('pc-allow')) $('pc-allow').onclick = async e => {
      e.target.disabled = true;
      try { await api('devices/'+ctx.d.id+'/unifi-config/access', {config:true}); read() }
      catch (err) { problem('Changes are still off', err.message) }
    };
    if ($('pc-enable')) $('pc-enable').onclick = async e => {
      e.target.disabled = true;
      try { await api('settings/device-writes', {enabled:true, name:'ports'}); read() }
      catch (err) { problem('Port changes are still off', err.message) }
    };
  }

  // The Change impact tab (impact.js), for the settings that can cut something off. With
  // the settings of one port as they are now, only what really changes counts.
  function showImpact(list, changed, collect, now = null) {
    let s = {};
    try { s = changed(collect()) } catch { /* said on Apply */ }
    const cuts = now?.enabled !== false && s.enabled !== true && (['mode','access_vlan','native_vlan','allowed_vlans','speed','duplex'].some(k => k in s) || s.poe === 'off');
    const effect = s.enabled === false ? 'shut' : cuts ? 'change' : '';
    impact.live($('pc-form'), list.map(t => ({device:t.d.id, port:t.port})), effect, effect && now ? {topic:'port', before:now, after:{...now, ...s}} : null);
  }

  // ---------------------------------------------------------------- one screen
  const show = (f, x) => x == null ? (['access_vlan','native_vlan'].includes(f) ? 'None' : 'Not managed') : f === 'enabled' ? (x ? 'On' : 'Off') : f === 'edge' ? (x ? 'On' : 'Off')
    : f === 'description' ? (x || 'None') : f === 'mode' ? ({access:'Access', trunk:'Trunk', routed:'Routed', dynamic:'Automatic'}[x] || x)
    : ['access_vlan','native_vlan'].includes(f) || (f === 'voice_vlan' && x !== 'off') ? 'VLAN '+x
    : f === 'allowed_vlans' ? ({all:'All', none:'None'}[x] || x) : f === 'speed' ? speedName(x) : f === 'storm' && x !== 'off' ? x+'%' : f === 'mtu' && x !== 'default' ? x+' bytes'
    : ({off:'Off', auto:'Automatic', default:'Switch default', on:'On', full:'Full', half:'Half'}[x] || String(x));

  // The whole workflow: edit, see what will change, Apply. The result shows in place.
  // Step 1 of 3, the same on every switch: all settings in one order. A setting the
  // switch's software has no command for stays in its place, greyed out with the reason.
  function form(config, note, typed = null) {
    const view = ctx.view, can = f => view.editable.includes(f), has = f => view.features.includes(f);
    const v = config, os = platforms[ctx.d.platform] || ctx.d.platform;
    ctx.config = config;
    const options = (list, value) => list.map(([k,label]) => `<option value="${escapeText(k)}"${String(k)===String(value)?' selected':''}>${escapeText(label)}</option>`).join('');
    const seg = (name, list, value, off) => `<div class="segmented pc-seg" role="group" data-name="${name}">${list.map(([k,label]) =>
      `<button type="button" data-value="${k}" aria-pressed="${String(k)===String(value)}"${off?' disabled':''}>${label}</button>`).join('')}</div>`;
    const fixed = ['routed','other'].includes(config.mode);
    // Junos, OS10, SONiC and ArubaOS-Switch keep a port's tagged VLANs as a list (drivers.PORT_OTHERS).
    const listed = ['junos','os10','sonic','aoss'].includes(ctx.d.platform);
    const mtuDefault = ['iosxe','junos','os10'].includes(ctx.d.platform); // drivers.MTU_DEFAULT
    const member = config.channel != null, unifi = ctx.d.platform === 'unifi-device';
    const own = unifi ? 'Custom (set in UniFi)' : 'Custom (set on the switch)';
    const modes = [['access','Access'],['trunk','Trunk']];
    if (config.mode === 'dynamic') modes.unshift(['dynamic','Automatic']);
    if (config.mode === 'routed') modes.push(['routed','Routed']);
    if (config.mode === 'other') modes.push(['other','Special']);
    const L2 = ['mode','access_vlan','native_vlan','allowed_vlans','voice_vlan','edge','bpdu_guard'];
    // Why a setting cannot be changed here, or '' when it can.
    const why = f => !has(f) ? 'Not available on '+os
      : member && !['description','enabled'].includes(f) ? (unifi ? 'Set in UniFi for the link aggregation' : 'Set on port-channel '+config.channel)
      : fixed && L2.includes(f) ? (config.mode === 'routed' ? 'Not on a routed port' : unifi ? 'Set by a port profile in UniFi' : 'Set by a special mode on the switch')
      : !can(f) ? (unifi ? 'Set in UniFi' : 'Cannot be changed on this port') : '';
    const off = f => !!why(f);
    const tip = f => why(f) ? `<small class="pc-why">${escapeText(why(f))}</small>` : '';
    const vlanInput = (name, value, hint='') => `<input name="${name}" inputmode="numeric" list="pc-vlans" autocomplete="off" value="${escapeText(off(name) ? '' : value ?? '')}" placeholder="${escapeText(off(name) ? '—' : hint || '1 to 4094')}"${off(name)?' disabled':''}>`;
    const speeds = [['auto','Automatic'], ...view.speeds.map(s => [s, speedName(s)])];
    if (config.speed === 'custom') speeds.unshift(['custom',own]);
    const poe = [['auto','On'],['off','Off']];
    if (config.poe === 'custom') poe.unshift(['custom', own]);
    const pick = (name, label, list, value) => `<label>${label}<select name="${name}"${off(name)?' disabled':''}>${off(name) ? '<option>—</option>' : options(list, value)}</select>${tip(name)}</label>`;
    const other = ['nxos','iosxe'].includes(ctx.d.platform);
    draw(`<form id="pc-form" novalidate>${steps(1)}
      ${note ? `<div class="pc-note ${note.ok ? 'ok' : 'failed'}" role="${note.ok ? 'status' : 'alert'}">${escapeText(note.text)}${note.without ? '<br><button type="button" id="pc-without">Review without automatic undo</button>' : ''}</div>` : ''}
      <label>Name<input name="description" maxlength="64" autocomplete="off" value="${escapeText(v.description || '')}" placeholder="${off('description') ? '—' : 'What is plugged in here'}"${off('description')?' disabled':''}>${tip('description')}</label>
      <div class="pc-row"><span class="pc-label">Port status${tip('enabled')}</span>${seg('enabled', [['true','Enabled'],['false','Disabled']], String(v.enabled), off('enabled'))}</div>
      <div class="pc-row"><span class="pc-label">Type${tip('mode')}</span>${seg('mode', modes, v.mode, off('mode'))}</div>
      <div class="pc-grid">
        <label data-for="access">VLAN${vlanInput('access_vlan', v.access_vlan)}${tip('access_vlan')}</label>
        <label data-for="access">Voice VLAN${vlanInput('voice_vlan', Number.isInteger(v.voice_vlan) ? v.voice_vlan : '', v.voice_vlan==='custom' ? own : 'None')}${tip('voice_vlan')}</label>
        <label data-for="trunk">Native VLAN${vlanInput('native_vlan', v.native_vlan, listed && config.native_vlan == null ? 'None' : '')}${tip('native_vlan')}</label>
        <label data-for="trunk">Allowed VLANs<input name="allowed_vlans" autocomplete="off" value="${escapeText(off('allowed_vlans') || v.allowed_vlans === 'all' || (listed && v.allowed_vlans === 'none') ? '' : v.allowed_vlans)}" placeholder="${off('allowed_vlans') ? '—' : listed && ctx.d.platform !== 'junos' ? 'Such as 20,30-40' : 'All'}"${off('allowed_vlans')?' disabled':''}>${tip('allowed_vlans')}</label>
      </div>
      <p class="pc-hint" id="pc-vlan-hint" hidden></p>
      <h4 class="pc-part">Link</h4>
      <div class="pc-grid">
        ${pick('speed', 'Link speed', speeds, v.speed)}
        ${pick('duplex', 'Duplex', [['auto','Automatic'],['full','Full'],['half','Half']], v.duplex)}
        ${pick('poe', 'PoE', poe, v.poe)}
        <label>MTU (bytes)<input name="mtu" inputmode="numeric" autocomplete="off" value="${escapeText(off('mtu') || v.mtu === 'default' ? '' : v.mtu ?? '')}" placeholder="${off('mtu') ? '—' : mtuDefault ? 'Switch default' : '1280 to 9216'}"${off('mtu')?' disabled':''}>${tip('mtu')}</label>
      </div>
      <h4 class="pc-part">Protection</h4>
      <div class="pc-grid">
        ${pick('edge', 'Edge port (PortFast)', [['','Off'],['1','On: for end devices only']], v.edge ? '1' : '')}
        ${pick('bpdu_guard', 'BPDU guard', [...(BPDU_TWO.includes(ctx.d.platform) ? [] : [['default','Switch default']]),['on','On'],['off','Off']], v.bpdu_guard)}
        <label>Storm control %<input name="storm" inputmode="decimal" autocomplete="off" value="${escapeText(off('storm') || ['off','custom'].includes(v.storm) ? '' : v.storm ?? '')}" placeholder="${off('storm') ? '—' : v.storm==='custom' ? own : 'Off'}"${off('storm')?' disabled':''}>${tip('storm')}</label>
      </div>
      ${other ? '<button type="button" id="pc-other" class="pc-link">Routed port, SVI and VXLAN</button>' : ''}
      ${unifi && !preview() && ['auto','custom'].includes(config.poe) && ctx.p.poe ? '<div id="pc-power"><button type="button" class="pc-link" id="pc-cycle">Restart the power of this port (PoE)</button></div>' : ''}
      <datalist id="pc-vlans">${view.vlans.map(id => `<option value="${id}">`).join('')}</datalist>
      <div id="pc-summary" class="pc-summary" aria-live="polite"></div>
      ${ctx.noUndo ? '<label class="pc-check"><input type="checkbox" name="without_undo"><span>Apply without automatic undo. This switch could not hold one for the last change.</span></label>' : ''}
      <div id="pc-error" class="alert" role="alert" hidden></div>
      <div class="actions"><button type="button" data-pc-close>Close</button><button class="primary" id="pc-apply" disabled>Review</button></div>
    </form>`);
    const f = $('pc-form');
    const value = name => f.querySelector(`.pc-seg[data-name=${name}] [aria-pressed=true]`)?.dataset.value;
    const fail = text => { $('pc-error').textContent = text; $('pc-error').hidden = false };
    let busy = false;

    // What the form says now, as the server expects it. Throws a sentence for a bad value.
    function collect() {
      const s = {}, mode = value('mode');
      const vlan = (name, label) => {
        const text = f[name].value.trim();
        if (!/^\d{1,4}$/.test(text) || +text < 1 || +text > 4094) throw Error(label+' must be a number from 1 to 4094.');
        return +text;
      };
      if (!off('description')) s.description = f.description.value.trim();
      if (!off('enabled')) s.enabled = value('enabled') === 'true';
      if (!off('mode') && ['access','trunk'].includes(mode)) s.mode = mode;
      if (mode !== 'trunk' && !off('access_vlan')) s.access_vlan = vlan('access_vlan', 'VLAN');
      if (mode !== 'access') {
        // A trunk of these may carry no untagged VLAN, and an empty box leaves that as it is.
        if (!off('native_vlan') && !(listed && config.native_vlan == null && !f.native_vlan.value.trim())) s.native_vlan = vlan('native_vlan', 'Native VLAN');
        if (!off('allowed_vlans')) {
          const list = f.allowed_vlans.value.replace(/\s+/g, '').toLowerCase() || 'all';
          if (!['all','none'].includes(list) && !/^\d{1,4}(-\d{1,4})?(,\d{1,4}(-\d{1,4})?)*$/.test(list)) throw Error('Allowed VLANs is a list such as 10,20,30-40. Leave it empty for all.');
          s.allowed_vlans = list;
        }
      }
      if (!off('voice_vlan')) {
        if (f.voice_vlan.value.trim()) s.voice_vlan = vlan('voice_vlan', 'Voice VLAN');
        else if (config.voice_vlan !== 'custom') s.voice_vlan = 'off';
      }
      if (!off('edge')) s.edge = !!f.edge.value;
      for (const name of ['bpdu_guard','speed','duplex','poe']) if (!off(name) && f[name].value !== 'custom') s[name] = f[name].value;
      if (!off('storm')) {
        const text = f.storm.value.trim().replace(/%$/, '');
        if (text && !(+text > 0 && +text < 100)) throw Error('Storm control is a percentage between 0.01 and 99.99. Leave it empty for off.');
        if (text) s.storm = String(+text);
        else if (config.storm !== 'custom') s.storm = 'off';
      }
      if (!off('mtu')) {
        const text = f.mtu.value.trim();
        if (text && !(/^\d{4}$/.test(text) && +text >= 1280 && +text <= 9216)) throw Error('The MTU is a number from 1280 to 9216.'+(mtuDefault ? ' Leave it empty for the switch default.' : ''));
        // An empty box is the switch default where the switch can go back to it, and no change elsewhere.
        if (text) s.mtu = +text;
        else if (mtuDefault) s.mtu = 'default';
      }
      return s;
    }
    function refresh() {
      const mode = value('mode');
      for (const el of f.querySelectorAll('[data-for]')) el.hidden = ['access','trunk'].includes(mode) && el.dataset.for !== mode;
      $('pc-error').hidden = true;
      let changes = [], unknown = [];
      try {
        const s = collect();
        changes = Object.keys(s).filter(k => s[k] !== config[k] && !(k === 'edge' && !s[k] && !config[k])).map(k => `<li><span>${FIELDS[k]}</span>${escapeText(show(k, config[k]))} → <b>${escapeText(show(k, s[k]))}</b></li>`);
        unknown = [s.access_vlan, s.native_vlan, s.voice_vlan].filter(n => Number.isInteger(n) && n !== 1 && view.vlans.length && !view.vlans.includes(n));
      } catch { changes = null }
      $('pc-vlan-hint').hidden = !unknown.length;
      $('pc-vlan-hint').textContent = unknown.length ? `VLAN ${unknown.join(', ')} is not in use on this switch yet. Make sure it exists.` : '';
      $('pc-summary').innerHTML = changes?.length ? `<ul>${changes.join('')}</ul>` : '';
      $('pc-apply').disabled = busy || (changes !== null && !changes.length);
    }
    for (const group of f.querySelectorAll('.pc-seg')) group.onclick = e => {
      const b = e.target.closest('button');
      if (!b || b.disabled) return;
      for (const item of group.children) item.setAttribute('aria-pressed', String(item === b));
      refresh();
    };
    // Back from the review: what was typed is there again.
    if (typed) {
      for (const [name, text] of Object.entries(typed.fields)) if (f[name] && !f[name].disabled) f[name].value = text;
      for (const [name, text] of Object.entries(typed.segs)) for (const b of f.querySelectorAll(`.pc-seg[data-name=${name}] button`)) b.setAttribute('aria-pressed', String(b.dataset.value === text));
    }
    f.oninput = refresh;
    refresh();
    if ($('pc-other')) $('pc-other').onclick = () => { shut(); configureSwitch(ctx.d, ctx.port, portMode(ctx.p) === 'Trunk' ? 'Trunk' : 'Interface') };
    if ($('pc-cycle')) $('pc-cycle').onclick = () => cycle(config);
    // Step 2: the server plans the change, and the review shows it with its commands.
    const plan = async (settings, without) => {
      const mine = ++run, button = $('pc-apply');
      const request = {port:ctx.port, revision:view.job.id, settings, without_undo:without};
      const kept = {fields:Object.fromEntries([...f.elements].filter(el => el.name && el.type !== 'checkbox').map(el => [el.name, el.value])),
        segs:Object.fromEntries([...f.querySelectorAll('.pc-seg')].map(g => [g.dataset.name, g.querySelector('[aria-pressed=true]')?.dataset.value]))};
      busy = true;
      button.disabled = true;
      try {
        // The digest covers Save to startup, so the review asks again when that is unticked.
        const found = preview() ? demoPlan(settings) : (await api(url(), {...request, save:view.can_save})).plan;
        if (mine === run) review(found, request, config, () => form(config, null, kept));
      } catch (err) { if (mine === run) fail(err.message) }
      finally { busy = false; if (button.isConnected) button.disabled = false }
    };
    if (note?.without) $('pc-without').onclick = () => plan(note.without.settings, true);
    f.onsubmit = e => {
      e.preventDefault();
      if (busy) return;
      let settings;
      try { settings = collect() } catch (err) { return fail(err.message) }
      plan(settings, !!f.without_undo?.checked);
    };
  }

  // Steps 2 and 3: what changes in plain words, the commands for this switch, and Apply.
  function review(plan, request, config, back) {
    const view = ctx.view, d = ctx.d, fields = plan.changes.map(c => c.field);
    const after = plan.after || {...config, ...request.settings};
    const cuts = config.enabled !== false && after.enabled !== false && (['mode','access_vlan','native_vlan','allowed_vlans','speed','duplex'].some(k => fields.includes(k)) || fields.includes('poe') && after.poe === 'off');
    const effect = fields.includes('enabled') && after.enabled === false ? 'shut' : cuts ? 'change' : '';
    const table = `<table class="pc-changes"><tbody>${plan.changes.map(c => `<tr><th>${escapeText(c.label)}</th><td><s>${escapeText(c.before || 'None')}</s> ${escapeText(c.after)}</td></tr>`).join('')}</tbody></table>
      ${plan.warnings.map(w => `<div class="pc-note warn">${escapeText(w)}</div>`).join('')}
      ${request.without_undo ? `<div class="pc-note warn">${WITHOUT}</div>` : plan.undo_note ? `<p class="pc-hint">${escapeText(plan.undo_note)}</p>` : ''}`;
    const label = preview() ? 'Update demo' : view.approval ? 'Send for approval' : 'Apply';
    draw(`<form id="pc-review" novalidate>${steps(2)}
      <h3 class="ci-keep">Review the change to ${escapeText(ctx.port)}</h3>
      ${effect && !preview() ? impact.tabs(table, [{device:d.id, port:ctx.port}], effect, {topic:'port', before:config, after}) : table}
      ${commands(d, plan.lines)}
      ${view.can_save ? '<label class="pc-check"><input type="checkbox" name="save" checked><span>Save to startup, so the change survives a restart</span></label>' : ''}
      ${view.approval ? '<label>Reason for the approver<input name="reason" maxlength="300" autocomplete="off" placeholder="Optional"></label>' : ''}
      ${plan.needs_confirm || request.without_undo ? '<label class="pc-check pc-confirm"><input type="checkbox" name="confirm"><span>I have read this and want to continue</span></label>' : ''}
      <div id="pc-warning" class="pc-note ci-keep warn" role="alert" hidden></div>
      <div id="pc-error" class="alert" role="alert" hidden></div>
      <div class="actions"><button type="button" id="pc-back">Back</button><button class="primary" id="pc-apply">${label}</button></div>
    </form>`);
    const f = $('pc-review'), button = $('pc-apply');
    wireCopy(f, plan.lines);
    $('pc-back').onclick = () => { run++; back() };
    if (f.confirm) { button.disabled = true; f.confirm.onchange = () => { button.disabled = !f.confirm.checked } }
    let busy = false;
    f.onsubmit = async e => {
      e.preventDefault();
      if (busy || button.disabled) return;
      const mine = ++run, save = !!f.save?.checked;
      busy = true;
      button.disabled = $('pc-back').disabled = true;
      $('pc-error').hidden = true;
      try {
        if (preview()) {
          window.previewPortConfig(d.id, ctx.port, plan.after);
          await sync();
          return form(plan.after, {ok:true, text:'Done. The demo was updated; nothing was sent.'});
        }
        const body = {...request, save, reason:f.reason?.value.trim() || ''};
        // Unticking Save to startup makes it another plan with another digest.
        const digest = save === !!view.can_save ? plan.digest : (await api(url(), body)).plan.digest;
        if (mine !== run) return;
        button.innerHTML = '<i class="pc-spinner" aria-hidden="true"></i>'+(view.approval ? 'Sending…' : 'Applying…');
        for (const el of f.elements) el.disabled = true;
        let result = await api(url(), {...body, approve:digest, confirm:true});
        if (result.asked) { approvalsView.refresh(); return form(config, {ok:true, text:result.asked.message}) }
        result = await follow(result, mine, url(), ctx.port, text => {
          $('pc-warning').textContent = text;
          $('pc-warning').hidden = false;
          button.innerHTML = '<i class="pc-spinner" aria-hidden="true"></i>Waiting for the switch…';
        });
        if (!result) return;
        ctx.view = result;
        sync().catch(() => {});
        // Once more after the switch's own poll has caught up.
        setTimeout(() => sync().catch(() => {}), 6000);
        const job = result.job, note = {ok:job.state === 'done', text:job.message, without:job.code === 'no_undo' ? request : null};
        if (job.config) return form(job.config, note);
        problem('Change not confirmed', job.message, '<button type="button" class="primary" id="pc-retry">Read the port again</button>');
        $('pc-retry').onclick = read;
      } catch (err) {
        if (mine !== run) return;
        form(config, {ok:false, text:err.message});
      }
    };
  }

  // The power of a UniFi port off and on. Its settings stay (port_config.bounce).
  async function cycle(config) {
    const base = 'devices/'+ctx.d.id+'/port-bounce', box = $('pc-power'), mine = ++run;
    const fail = text => { if (mine === run) box.innerHTML = `<div class="pc-note failed" role="alert">${escapeText(text)}</div>` };
    try {
      const {plan} = await api(base, {port:ctx.port});
      if (mine !== run) return;
      box.innerHTML = `<div class="pc-note warn"><b>Restart the power of ${escapeText(ctx.port)}?</b><p>${plan.warnings.map(escapeText).join(' ')}</p>
        <div class="actions"><button type="button" id="pc-no">Cancel</button><button type="button" class="primary" id="pc-yes">${plan.approval ? 'Send for approval' : 'Restart power'}</button></div></div>`;
      $('pc-no').onclick = () => form(config);
      $('pc-yes').onclick = async () => {
        try {
          const sent = await api(base, {port:ctx.port, confirm:true});
          if (mine !== run) return;
          if (sent.asked) { approvalsView.refresh(); return form(config, {ok:true, text:sent.asked.message}) }
          waiting('Restarting the power of '+ctx.port+'…', 'The controller tells the switch.');
          const found = await follow(sent, mine);
          if (!found) return;
          ctx.view = found;
          const said = {ok:found.job.state === 'done', text:found.job.message};
          if (found.job.config) return form(found.job.config, said);
          problem('The power was not restarted', said.text);
        } catch (err) { fail(err.message) }
      };
    } catch (err) { fail(err.message) }
  }

  // ---------------------------------------------------------------- VLANs of a FortiSwitch
  // The VLANs its ports can use, and a form that creates one on the FortiGate.
  async function vlans(d) {
    clearTimeout(timer);
    const mine = ++run, base = 'devices/'+d.id+'/switch-vlans';
    ctx = null;
    dialog('VLANs', d.name+' · '+d.site);
    waiting('Loading…', 'Getting the VLANs of '+d.name+'.');
    try {
      let view = await api(base);
      if (pending(view.job)) view = await follow(view, mine, base, '');
      if (view && mine === run) vlanForm(d, base, view);
    } catch (err) { if (mine === run) problem('Could not load the VLANs', err.message) }
  }
  function vlanForm(d, base, view, note, values = {}) {
    const rows = view.vlans.filter(v => !/^(quarantine|qtn)\./.test(v.name));
    draw(`<form id="pc-form" novalidate>
      ${note ? `<div class="pc-note ${note.ok ? 'ok' : 'failed'}" role="${note.ok ? 'status' : 'alert'}">${escapeText(note.text)}</div>` : ''}
      ${rows.length ? '<div class="pc-vlans">'+table(['VLAN','Name'], rows.map(v => [String(v.id), escapeText(v.name)]))+'</div>' : '<p>No VLANs reported yet.</p>'}
      ${view.blocked ? `<p class="pc-hint">${escapeText(view.blocked)}</p>` : `<h3>Create a VLAN</h3><div class="pc-grid">
        <label>VLAN ID<input name="id" inputmode="numeric" maxlength="4" autocomplete="off" value="${escapeText(values.id ?? '')}" placeholder="1 to 4094"></label>
        <label>Name<input name="name" maxlength="15" autocomplete="off" spellcheck="false" value="${escapeText(values.name ?? '')}" placeholder="guest"></label>
        <label>Description<input name="description" maxlength="63" autocomplete="off" value="${escapeText(values.description ?? '')}" placeholder="Optional"></label></div>
      <p class="pc-hint">Created on the FortiGate for all switches on this FortiLink. It has no IP address, DHCP or firewall policy until you add them on the FortiGate.</p>`}
      <div id="pc-error" class="alert" role="alert" hidden></div>
      <div class="actions"><button type="button" data-pc-close>Close</button>${view.blocked ? '' : `<button class="primary" id="pc-apply">${view.approval ? 'Send for approval' : 'Create VLAN'}</button>`}</div>
    </form>`);
    const f = $('pc-form');
    f.onsubmit = async e => {
      e.preventDefault();
      if (view.blocked) return;
      const fail = text => { $('pc-error').textContent = text; $('pc-error').hidden = false };
      const wanted = {id:+f.elements.id.value.trim(), name:f.elements.name.value.trim(), description:f.elements.description.value.trim()};
      if (!Number.isInteger(wanted.id) || wanted.id < 1 || wanted.id > 4094) return fail('The VLAN ID must be a number from 1 to 4094.');
      if (!wanted.name) return fail('Enter a name.');
      const mine = ++run;
      $('pc-apply').disabled = true;
      $('pc-apply').innerHTML = '<i class="pc-spinner" aria-hidden="true"></i>Creating…';
      try {
        const sent = await api(base, wanted);
        if (sent.asked) { approvalsView.refresh(); return vlanForm(d, base, sent, {ok:true, text:sent.asked.message}) }
        const result = await follow(sent, mine, base, '');
        if (!result) return;
        const ok = result.job.state === 'done';
        sync().catch(() => {});
        vlanForm(d, base, result, {ok, text:result.job.message}, ok ? {} : wanted);
      } catch (err) {
        if (mine !== run) return;
        $('pc-apply').disabled = false;
        $('pc-apply').textContent = view.approval ? 'Send for approval' : 'Create VLAN';
        fail(err.message);
      }
    };
  }

  // ---------------------------------------------------------------- VRFs of a switch
  // The VRFs the switch has, and a form that adds one (vrfs.py). The lines are reviewed
  // before anything is sent. Junos, OS10 and SONiC get the lines to paste.
  const PASTE_VRFS = ['junos','os10','sonic'];
  const vrfCapable = d => !!d && !d.parent && !preview()
    && ((platformRegistry[d.platform]?.capabilities || []).includes('vrfs') || PASTE_VRFS.includes(d.platform));
  async function vrfs(d, into) {
    clearTimeout(timer);
    const mine = ++run, base = 'devices/'+d.id+'/vrfs';
    ctx = null;
    if (into) { host = into; $('port-config-body').innerHTML = '' } else dialog('VRFs', d.name+' · '+d.site);
    waiting('Reading VRFs…', 'Getting the VRFs of '+d.name+'.');
    try {
      let view = await api(base), note;
      if (view.sends && admin && !pending(view.job)) view = await api(base+'/read', {});
      view = await follow(view, mine, base, '');
      if (!view) return;
      if (view.sends && view.job?.state === 'failed') note = {text:view.job.message};
      vrfForm(d, base, view, note);
    } catch (err) { if (mine === run) problem('Could not load the VRFs', err.message) }
  }
  function vrfTable(view) {
    if (!view.vrfs) return view.sends ? '<p>The VRFs of this switch have not been read yet.</p>' : '';
    if (!view.vrfs.length) return '<p>This switch has no VRFs besides the default one.</p>';
    const families = view.fields.includes('ipv4'), rd = view.fields.includes('rd');
    const ports = list => !list ? '—' : !list.length ? 'None'
      : `<span title="${escapeText(list.join(', '))}">${escapeText(list.slice(0,3).join(', '))}${list.length>3 ? ` and ${list.length-3} more` : ''}</span>`;
    return '<div class="pc-vlans">'+table(['VRF', ...(rd ? ['Route distinguisher'] : []), ...(families ? ['Routes'] : []), 'Interfaces'],
      view.vrfs.map(v => [`<strong>${escapeText(v.name)}</strong>${v.description ? `<small>${escapeText(v.description)}</small>` : ''}`,
        ...(rd ? [escapeText(v.rd || '—')] : []),
        ...(families ? [[v.ipv4 && 'IPv4', v.ipv6 && 'IPv6'].filter(Boolean).join(', ') || '—'] : []), ports(v.interfaces)]))+'</div>';
  }
  function vrfForm(d, base, view, note, values = {}) {
    const has = f => view.fields.includes(f);
    draw(`<form id="pc-form" novalidate>
      ${note ? `<div class="pc-note ${note.ok ? 'ok' : 'failed'}" role="${note.ok ? 'status' : 'alert'}">${escapeText(note.text)}</div>` : ''}
      ${vrfTable(view)}
      ${view.blocked ? `<p class="pc-hint">${escapeText(view.blocked)}</p>` : `<h3>Add a VRF</h3>${steps(1)}<div class="pc-grid">
        <label>Name<input name="name" maxlength="32" autocomplete="off" spellcheck="false" value="${escapeText(values.name ?? '')}" placeholder="${d.platform === 'sonic' ? 'VrfGuest' : 'GUEST'}"></label>
        ${has('rd') ? `<label>Route distinguisher<input name="rd" maxlength="32" autocomplete="off" spellcheck="false" value="${escapeText(values.rd ?? '')}" placeholder="Optional, 65000:10${d.platform === 'nxos' ? ' or auto' : ''}"></label>` : ''}
        ${has('description') ? `<label>Description<input name="description" maxlength="63" autocomplete="off" value="${escapeText(values.description ?? '')}" placeholder="Optional"></label>` : ''}
        ${has('ipv4') ? `<label class="pc-check"><input type="checkbox" name="ipv4"${values.ipv4 === false ? '' : ' checked'}><span>IPv4 routing</span></label>
        <label class="pc-check"><input type="checkbox" name="ipv6"${values.ipv6 ? ' checked' : ''}><span>IPv6 routing</span></label>` : ''}
        ${view.can_save ? `<label class="pc-check"><input type="checkbox" name="save"${values.save === false ? '' : ' checked'}><span>Save to startup, so the VRF survives a restart</span></label>` : ''}</div>
      <p class="pc-hint">${view.sends ? 'A new VRF has no interfaces, so adding it interrupts nothing.' : `Stratum does not send VRFs to ${escapeText(view.platform)} yet. It writes the commands for you to paste.`}</p>`}
      <div id="pc-error" class="alert" role="alert" hidden></div>
      <div class="actions"><button type="button" data-pc-close>Close</button>${view.can_enable ? '<button type="button" id="pc-enable">Turn on port changes</button>' : ''}${view.blocked ? '' : '<button class="primary" id="pc-apply">Review</button>'}</div>
    </form>`);
    const f = $('pc-form'), fail = text => { $('pc-error').textContent = text; $('pc-error').hidden = false };
    if ($('pc-enable')) $('pc-enable').onclick = async () => {
      try { await api('settings/device-writes', {enabled:true, name:'ports'}); vrfs(d, host) } catch (err) { fail(err.message) }
    };
    f.onsubmit = async e => {
      e.preventDefault();
      if (view.blocked) return;
      const el = f.elements, wanted = {name:el.name.value.trim(), save:!!el.save?.checked};
      for (const k of ['rd','description']) if (el[k]) wanted[k] = el[k].value.trim();
      for (const k of ['ipv4','ipv6']) if (el[k]) wanted[k] = el[k].checked;
      if (!wanted.name) return fail('Enter a name.');
      const mine = ++run;
      $('pc-apply').disabled = true;
      try {
        const {plan} = await api(base, wanted);
        if (mine === run) vrfReview(d, base, view, wanted, plan);
      } catch (err) {
        if (mine !== run) return;
        $('pc-apply').disabled = false;
        fail(err.message);
      }
    };
  }
  function vrfReview(d, base, view, wanted, plan) {
    draw(`<form id="pc-form" novalidate>${steps(2)}
      <h3>Add VRF ${escapeText(wanted.name)}</h3>
      ${commands(d, plan.lines)}
      <p class="pc-hint">${!view.sends ? 'Paste these on the switch. Stratum sends nothing.'
        : `Stratum checks that the name is free, adds the VRF and reads it back.${plan.save ? ' Then it saves the configuration to startup.' : ''}`}</p>
      ${view.sends && view.approval ? '<label>Reason for the approver<input name="reason" maxlength="300" autocomplete="off" placeholder="Optional"></label>' : ''}
      <div id="pc-error" class="alert" role="alert" hidden></div>
      <div class="actions"><button type="button" id="pc-back">Back</button>${view.sends ? `<button class="primary" id="pc-apply">${view.approval ? 'Send for approval' : 'Add VRF'}</button>` : ''}</div>
    </form>`);
    const f = $('pc-form');
    wireCopy(f, plan.lines);
    $('pc-back').onclick = () => { run++; vrfForm(d, base, view, null, wanted) };
    impact.live(f, [{device:d.id}], 'change', {topic:'vrfs', after:{name:wanted.name}}, 'Review');
    f.onsubmit = async e => {
      e.preventDefault();
      if (!view.sends) return;
      const mine = ++run;
      $('pc-apply').disabled = $('pc-back').disabled = true;
      $('pc-apply').innerHTML = `<i class="pc-spinner" aria-hidden="true"></i>${view.approval ? 'Sending…' : 'Adding…'}`;
      try {
        const sent = await api(base, {...wanted, approve:plan.digest, reason:f.elements.reason?.value.trim() || ''});
        if (sent.asked) { approvalsView.refresh(); return vrfForm(d, base, sent, {ok:true, text:sent.asked.message}) }
        const result = await follow(sent, mine, base, '');
        if (!result) return;
        const ok = result.job.state === 'done';
        if (ok) sync().catch(() => {});
        vrfForm(d, base, result, {ok, text:result.job.message}, ok ? {} : wanted);
      } catch (err) {
        if (mine !== run) return;
        $('pc-apply').disabled = $('pc-back').disabled = false;
        $('pc-apply').textContent = view.approval ? 'Send for approval' : 'Add VRF';
        $('pc-error').textContent = err.message;
        $('pc-error').hidden = false;
      }
    };
  }

  // ---------------------------------------------------------------- offline demo
  function demoView(d = ctx.d, p = ctx.p) {
    const features = DEMO_FEATURES[d.platform] || [];
    const mode = {Trunk:'trunk', Routed:'routed'}[portMode(p)] || 'access';
    const native = +(p.native_vlan ?? p.native) || 1;
    const base = {description:p.description || '', enabled:p.state !== 'disabled', mode, access_vlan:+p.vlan || 1, voice_vlan:'off',
      native_vlan:native, allowed_vlans:p.tagged?.length ? [...new Set([native, ...p.tagged.map(Number)])].sort((a,b)=>a-b).join(',') : 'all',
      edge:false, bpdu_guard:'default', speed:'auto', duplex:'auto', poe:'auto', storm:'off', mtu:d.platform === 'nxos' ? 1500 : 'default'};
    const config = Object.fromEntries(Object.keys(FIELDS).map(f => [f, features.includes(f) ? base[f] : null]));
    const vlans = [...new Set(d.latest.ports.flatMap(x => [x.vlan, x.native_vlan, ...(x.tagged || [])]).map(Number).filter(n => n > 0 && n < 4095))].sort((a,b)=>a-b);
    const editable = mode === 'routed' ? features.filter(f => !['mode','access_vlan','voice_vlan','native_vlan','allowed_vlans','edge','bpdu_guard'].includes(f)) : features;
    return {supported:features.length > 0, detail:'Stratum does not change ports on this platform yet. Use the command guide or the Remote console.',
      blocked:'', features, editable, speeds:SPEEDS, vlans, can_save:false,
      job:{id:'demo', code:'read', state:'done', config:{...config, channel:null}}};
  }
  function demoPlan(settings, d = ctx.d, port = ctx.port, before = ctx.config) {
    const after = {...before, ...settings};
    const fields = Object.keys(FIELDS).filter(f => before[f] !== after[f]);
    if (!fields.length) throw Error('Nothing to change: the port already has these settings.');
    const nx = d.platform === 'nxos', cx = d.platform === 'aoscx', cbs = d.platform === 'cbs', trunk = after.mode === 'trunk';
    const line = {
      description:() => after.description ? 'description '+(cbs && after.description.includes(' ') ? '"'+after.description+'"' : after.description) : 'no description',
      access_vlan:() => (cx ? 'vlan access ' : 'switchport access vlan ')+after.access_vlan,
      voice_vlan:() => after.voice_vlan === 'off' ? 'no switchport voice vlan' : 'switchport voice vlan '+after.voice_vlan,
      native_vlan:() => (cx ? 'vlan trunk native ' : 'switchport trunk native vlan ')+after.native_vlan,
      allowed_vlans:() => (cx ? 'vlan trunk allowed ' : 'switchport trunk allowed vlan ')+after.allowed_vlans,
      mode:() => cx ? null : 'switchport mode '+after.mode,
      edge:() => after.edge ? (nx ? 'spanning-tree port type edge' : 'spanning-tree portfast')+(trunk && !cbs && d.platform !== 'eos' ? ' trunk' : '') : nx ? 'no spanning-tree port type' : 'no spanning-tree portfast',
      bpdu_guard:() => after.bpdu_guard === 'default' ? 'no spanning-tree bpduguard' : 'spanning-tree bpduguard '+(after.bpdu_guard === 'on' ? 'enable' : 'disable'),
      speed:() => 'speed '+after.speed, duplex:() => 'duplex '+after.duplex,
      mtu:() => after.mtu === 'default' ? 'no mtu' : 'mtu '+after.mtu,
      poe:() => 'power inline '+(after.poe === 'off' ? 'never' : 'auto'),
      storm:() => after.storm === 'off' ? 'no storm-control broadcast'+(cbs ? '' : ' level') : 'storm-control broadcast level '+(cbs ? after.storm : (+after.storm).toFixed(2)),
      enabled:() => after.enabled ? 'no shutdown' : 'shutdown',
    };
    const order = ['description','access_vlan','voice_vlan','native_vlan','allowed_vlans','mode','edge','bpdu_guard','speed','duplex','poe','storm','mtu','enabled'];
    const risky = fields.some(f => ['mode','access_vlan','native_vlan','allowed_vlans'].includes(f)) || (fields.includes('enabled') && !after.enabled);
    const uplink = before.mode === 'trunk' && risky;
    const warnings = [];
    if (uplink) warnings.push('This is a trunk. The change can cut off everything behind it, including Stratum\'s own path to this switch.');
    if (fields.includes('enabled') && !after.enabled) warnings.push('Shutting the port down disconnects whatever is plugged in.');
    if (fields.some(f => ['mode','access_vlan','native_vlan'].includes(f))) warnings.push('Connected devices lose the network for a few seconds.');
    return {changes:fields.map(f => ({field:f, label:FIELDS[f], before:show(f, before[f]), after:show(f, after[f])})),
      lines:d.platform === 'unifi-device' ? [] : ['interface '+port, ...order.filter(f => fields.includes(f)).map(f => line[f]()).filter(Boolean).map(x => ' '+x)],
      warnings, needs_confirm:uplink, save:false, after,
      undo_note:!uplink ? '' : ['iosxe','ios','nxos','eos','aoscx'].includes(d.platform)
        ? 'If this cuts Stratum off, the switch puts the previous settings back by itself within about 4 minutes.'
        : d.platform === 'unifi-device' ? 'If the switch stops reporting to its controller, Stratum puts the previous settings back in the controller.'
        : 'This switch cannot undo a change by itself. If this cuts Stratum off, you need another way to reach it.'};
  }

  // ---------------------------------------------------------------- several ports at once
  // Tick ports on Network › Interfaces (shift-click for a range), then one form sets
  // the same values on all of them. Each port still goes through its own read,
  // plan and read-back on the server, one after another per switch.
  const picked = new Map();
  let lastPick = null;
  // Every port the current filters match, on all pages of the list.
  let shown = [];
  const pickKey = (id, port) => id+'\n'+port;
  function pickBox(d, p) {
    if (!(admin || preview()) || !capable(d) || !physical(p)) return '';
    return `<input type="checkbox" class="port-pick" data-pick="${escapeText(d.id)}" data-port="${escapeText(p.port)}" aria-label="Select ${escapeText(d.name+' '+p.port)}"${picked.has(pickKey(d.id, p.port)) ? ' checked' : ''}>`;
  }
  function drawBar(rows) {
    const bar = $('port-selection');
    if (rows) shown = page === 'interfaces' && (admin || preview()) ? rows.filter(({d, p}) => capable(d) && physical(p)) : [];
    // Ports that left the inventory (a removed switch) leave the selection too.
    for (const [key, item] of picked) if (!devices.some(d => d.id === item.id && d.latest.ports?.some(p => p.port === item.port))) picked.delete(key);
    bar.hidden = page !== 'interfaces' || !(picked.size || shown.length);
    $('port-selected-count').textContent = !picked.size ? 'Tick ports to change several at once' : picked.size === 1 ? '1 port selected' : picked.size+' ports selected';
    $('port-bulk').hidden = $('port-clear').hidden = !picked.size;
    $('port-select-shown').hidden = !shown.length;
    $('port-select-shown').textContent = shown.length === 1 ? 'Select the port shown' : 'Select all '+shown.length.toLocaleString();
  }
  function setPick(box, on) {
    box.checked = on;
    const key = pickKey(box.dataset.pick, box.dataset.port);
    if (on) picked.set(key, {id:box.dataset.pick, port:box.dataset.port}); else picked.delete(key);
  }
  $('list').addEventListener('click', e => {
    const box = e.target.closest('.port-pick');
    if (!box) return;
    e.stopPropagation();
    const boxes = [...$('list').querySelectorAll('.port-pick')];
    const at = boxes.indexOf(box), from = boxes.findIndex(b => pickKey(b.dataset.pick, b.dataset.port) === lastPick);
    // Shift-click selects the range, like "interface range".
    if (e.shiftKey && from >= 0) for (const b of boxes.slice(Math.min(at, from), Math.max(at, from)+1)) setPick(b, box.checked);
    else setPick(box, box.checked);
    lastPick = pickKey(box.dataset.pick, box.dataset.port);
    drawBar();
  });
  $('port-select-shown').onclick = () => {
    for (const {d, p} of shown) picked.set(pickKey(d.id, p.port), {id:d.id, port:p.port});
    for (const b of $('list').querySelectorAll('.port-pick')) b.checked = true;
    drawBar();
  };
  $('port-clear').onclick = () => { picked.clear(); lastPick = null; for (const b of $('list').querySelectorAll('.port-pick')) b.checked = false; drawBar() };
  $('port-bulk').onclick = () => openMany();

  function targets() {
    return [...picked.values()].map(item => {
      const d = devices.find(x => x.id === item.id);
      return d && {d, port:item.port, p:d.latest.ports?.find(p => p.port === item.port), key:pickKey(item.id, item.port)};
    }).filter(t => t?.p);
  }
  function openMany() {
    const list = targets();
    if (!list.length) return;
    if (list.length === 1) return open(list[0].d, list[0].port);
    clearTimeout(timer);
    run++;
    ctx = null;
    const names = [...new Set(list.map(t => t.d.name))];
    dialog('Configure '+list.length+' ports', names.length === 1 ? names[0]+' · '+list.slice(0, 6).map(t => t.port).join(', ')+(list.length > 6 ? ' and '+(list.length-6)+' more' : '')
      : list.length+' ports on '+names.length+' switches');
    manyForm(list);
  }
  // "10,20,30-40" as a set and back. The server checks and shortens the list again.
  const VLAN_LIST = /^\d{1,4}(-\d{1,4})?(,\d{1,4}(-\d{1,4})?)*$/;
  function vlanSet(text) {
    const all = new Set();
    if (text === 'none') return all;
    for (const part of (text === 'all' ? '1-4094' : text).split(',')) {
      const [a, b = a] = part.split('-').map(Number);
      if (a < 1 || b > 4094 || a > b) throw Error('VLANs are numbers from 1 to 4094, such as 10,20,30-40.');
      for (let v = a; v <= b; v++) all.add(v);
    }
    return all;
  }
  function vlanText(set) {
    if (!set.size) return 'none';
    if (set.size === 4094) return 'all';
    const spans = [];
    for (const v of [...set].sort((a, b) => a-b)) {
      if (spans.length && spans.at(-1)[1] === v-1) spans.at(-1)[1] = v; else spans.push([v, v]);
    }
    return spans.map(([a, b]) => a === b ? a : a+'-'+b).join(',');
  }
  // What one port gets, from its own settings now: VLANs added to a trunk depend on
  // the list that trunk has.
  function wishes(settings, add, remove) {
    return config => {
      const want = {...settings}, left = [];
      if (add || remove) {
        const trunk = settings.mode ? settings.mode === 'trunk' : config.mode === 'trunk';
        const base = settings.allowed_vlans ?? config.allowed_vlans;
        if (!trunk || base == null) left.push('trunk VLANs');
        else {
          const set = vlanSet(base);
          for (const v of vlanSet(add || 'none')) set.add(v);
          for (const v of vlanSet(remove || 'none')) set.delete(v);
          want.allowed_vlans = vlanText(set);
        }
      }
      return {want, left};
    };
  }
  // Undo: back to what each port had, unless somebody changed that setting since.
  function restores(changed) {
    return (config, t) => {
      const {before, now} = changed.get(t.key), want = {}, left = [];
      for (const k of Object.keys(FIELDS)) {
        if (before[k] === now[k]) continue;
        const old = k === 'description' ? before[k] || '' : before[k];
        if (old == null) continue;
        if (config[k] !== now[k] || ['custom','dynamic','routed','other'].includes(old)) left.push(FIELDS[k]);
        else want[k] = old;
      }
      return {want, left};
    };
  }
  function manyForm(list) {
    const approval = !preview() && approvalsView.required();
    const seg = (name, choices) => `<div class="segmented pc-seg" role="group" data-name="${name}">${choices.map(([k,label], i) =>
      `<button type="button" data-value="${k}" aria-pressed="${i === 0}">${label}</button>`).join('')}</div>`;
    const keep = [['','Leave as is']];
    const select = (name, choices) => `<select name="${name}">${[...keep, ...choices].map(([k,label]) => `<option value="${k}">${label}</option>`).join('')}</select>`;
    draw(`<form id="pc-form" novalidate>${steps(1)}
      <p class="pc-hint pc-lead">Only what you set here changes. Everything else stays as it is on each port.</p>
      <label>Description<input name="description" maxlength="64" autocomplete="off" placeholder="Leave as is"></label>
      <div class="pc-row"><span class="pc-label">Port</span>${seg('enabled', [...keep, ['true','On'], ['false','Off']])}</div>
      <div class="pc-row"><span class="pc-label">Type</span>${seg('mode', [...keep, ['access','Access'], ['trunk','Trunk']])}</div>
      <div class="pc-grid">
        <label data-for="access">VLAN<input name="access_vlan" inputmode="numeric" autocomplete="off" placeholder="1 to 4094"></label>
        <label data-for="trunk">Native VLAN<input name="native_vlan" inputmode="numeric" autocomplete="off" placeholder="Leave as is"></label>
        <label data-for="trunk">Allowed VLANs<input name="allowed_vlans" autocomplete="off" placeholder="Leave as is, or 10,20,30-40 or all"></label>
        <label data-for="any trunk">Add VLANs to trunks<input name="add_vlans" autocomplete="off" placeholder="30 or 30,40-45"></label>
        <label data-for="any trunk">Remove VLANs from trunks<input name="remove_vlans" autocomplete="off" placeholder="30 or 30,40-45"></label>
      </div>
      <div class="pc-row"><span class="pc-label">PoE</span>${seg('poe', [...keep, ['auto','On'], ['off','Off']])}</div>
      <details class="pc-more"><summary>More settings</summary><div class="pc-grid">
        <label>Voice VLAN<input name="voice_vlan" autocomplete="off" placeholder="Leave as is, or a VLAN or off"></label>
        <label>Edge port (PortFast)${select('edge', [['true','On'], ['false','Off']])}</label>
        <label>BPDU guard${select('bpdu_guard', [['on','On'], ['off','Off'], ...(list.every(t => BPDU_TWO.includes(t.d.platform)) ? [] : [['default','Switch default']])])}</label>
        <label>Speed${select('speed', [['auto','Automatic'], ...SPEEDS.map(s => [s, speedName(s)])])}</label>
        <label>Duplex${select('duplex', [['auto','Automatic'], ['full','Full'], ['half','Half']])}</label>
        <label>Storm control %<input name="storm" autocomplete="off" placeholder="Leave as is, or 5 or off"></label>
      </div></details>
      ${approval ? '<label>Reason for the approver<input name="reason" maxlength="300" autocomplete="off" placeholder="Optional"></label>' : ''}
      <div id="pc-error" class="alert" role="alert" hidden></div>
      <div class="actions"><button type="button" data-pc-close>Close</button><button class="primary" id="pc-apply" disabled>Review</button></div>
    </form>`);
    const f = $('pc-form');
    const value = name => f.querySelector(`.pc-seg[data-name=${name}] [aria-pressed=true]`)?.dataset.value;
    function collect() {
      const s = {}, mode = value('mode');
      const vlan = (name, label, needed) => {
        const text = f[name].value.trim();
        if (!text && !needed) return undefined;
        if (!/^\d{1,4}$/.test(text) || +text < 1 || +text > 4094) throw Error(label+' must be a number from 1 to 4094.');
        return +text;
      };
      if (f.description.value.trim()) s.description = f.description.value.trim();
      if (value('enabled')) s.enabled = value('enabled') === 'true';
      if (mode) s.mode = mode;
      if (mode === 'access') s.access_vlan = vlan('access_vlan', 'VLAN', true);
      if (mode === 'trunk') {
        s.native_vlan = vlan('native_vlan', 'Native VLAN');
        const allowed = f.allowed_vlans.value.replace(/\s+/g, '').toLowerCase();
        if (allowed && !['all','none'].includes(allowed) && !VLAN_LIST.test(allowed)) throw Error('Allowed VLANs is a list such as 10,20,30-40, or all.');
        if (allowed) s.allowed_vlans = allowed;
      }
      s.voice_vlan = f.voice_vlan.value.trim().toLowerCase() === 'off' ? 'off' : vlan('voice_vlan', 'Voice VLAN');
      if (value('poe')) s.poe = value('poe');
      if (f.edge.value) s.edge = f.edge.value === 'true';
      for (const k of ['bpdu_guard','speed','duplex']) if (f[k].value) s[k] = f[k].value;
      const storm = f.storm.value.trim().toLowerCase().replace(/%$/, '');
      if (storm && storm !== 'off' && !(+storm > 0 && +storm < 100)) throw Error('Storm control is a percentage between 0.01 and 99.99, or off.');
      if (storm) s.storm = storm === 'off' ? 'off' : String(+storm);
      for (const k of Object.keys(s)) if (s[k] === undefined) delete s[k];
      return s;
    }
    // VLANs to add or remove on the ports that are trunks, whatever else they allow.
    function edits() {
      if (value('mode') === 'access') return ['', ''];
      const lists = ['add_vlans','remove_vlans'].map(name => f[name].value.replace(/\s+/g, ''));
      for (const text of lists) {
        if (text && !VLAN_LIST.test(text)) throw Error('VLANs to add or remove are a list such as 10,20,30-40.');
        if (text) vlanSet(text);
      }
      return lists;
    }
    const refresh = () => {
      const mode = value('mode');
      for (const el of f.querySelectorAll('[data-for]')) el.hidden = !el.dataset.for.split(' ').includes(mode || 'any');
      $('pc-error').hidden = true;
      let any = true;
      try { any = edits().some(Boolean) || Object.keys(collect()).length > 0 } catch { /* said on Apply */ }
      showImpact(list, s => f.remove_vlans.value.trim() && mode !== 'access' ? {allowed_vlans:'', ...s} : s, collect);
      $('pc-apply').disabled = !any;
    };
    for (const group of f.querySelectorAll('.pc-seg')) group.onclick = e => {
      const b = e.target.closest('button');
      if (!b) return;
      for (const item of group.children) item.setAttribute('aria-pressed', String(item === b));
      refresh();
    };
    f.oninput = refresh;
    refresh();
    f.onsubmit = e => {
      e.preventDefault();
      let wants;
      try { wants = wishes(collect(), ...edits()) } catch (err) { $('pc-error').textContent = err.message; $('pc-error').hidden = false; return }
      manyRun(list, wants, f.reason?.value.trim() || '');
    };
  }
  async function manyRun(list, wants, reason, without = false) {
    const mine = ++run;
    const live = () => mine === run && alive();
    const several = new Set(list.map(t => t.d.id)).size > 1;
    draw(`<div id="pc-many-steps">${steps(2)}</div><ul class="pc-progress">${list.map((t, i) => `<li data-row="${i}"><span>${escapeText((several ? t.d.name+' · ' : '')+t.port)}</span><em>Waiting</em></li>`).join('')}</ul>
      <div id="pc-warning" class="pc-note ci-keep warn" role="alert" hidden></div>
      <p class="pc-hint" id="pc-many-note">Checking each port on the switch…</p>
      <div id="pc-many-commands"></div>
      <div class="actions"><button type="button" data-pc-close>Close</button><button type="button" class="primary" id="pc-apply" hidden></button></div>`);
    const say = (i, text, tone='') => {
      const row = body().querySelector(`[data-row="${i}"]`);
      if (!row) return;
      row.className = tone;
      row.lastChild.textContent = text;
    };
    const base = t => 'devices/'+t.d.id+'/port-config';
    // One switch takes one port request at a time, so each switch has its own queue.
    const perSwitch = fn => Promise.all([...new Set(list.map(t => t.d.id))].map(async id => {
      for (const [i, t] of list.entries()) if (t.d.id === id && live()) await fn(t, i);
    }));
    const plans = new Map();
    await perSwitch(async (t, i) => {
      say(i, 'Checking…', 'busy');
      try {
        let view = preview() ? demoView(t.d, t.p) : await api(base(t)+'?port='+encodeURIComponent(t.port));
        if (!view.supported || view.blocked) return say(i, view.blocked || view.detail, 'skip');
        if (!preview()) {
          if (!pending(view.job)) view = await api(base(t)+'/read', {port:t.port});
          view = await follow(view, mine, base(t), t.port);
          if (!view) return;
        }
        if (!(view.job?.config && view.job.code === 'read')) return say(i, view.job?.message || 'The switch did not answer.', 'failed');
        // A switch only gets the settings it has (no PoE on a fibre uplink, for example).
        const {want, left} = wants(view.job.config, t);
        const mine_ = Object.fromEntries(Object.entries(want).filter(([k]) => view.editable.includes(k)));
        left.push(...Object.keys(want).filter(k => !(k in mine_)).map(k => FIELDS[k]));
        if (!Object.keys(mine_).length) return say(i, 'Skipped: '+left.join(', ')+' cannot be set on this port.', 'skip');
        const request = {port:t.port, revision:view.job.id, settings:mine_, without_undo:without};
        const plan = preview() ? demoPlan(mine_, t.d, t.port, view.job.config) : (await api(base(t), request)).plan;
        plans.set(i, {request, plan, save:view.can_save, left, approval:view.approval, before:view.job.config});
        say(i, plan.changes.map(c => c.label+' → '+c.after).join(', ')+(left.length ? ' (no '+left.join(', ')+' on this port)' : ''), 'ready');
      } catch (err) {
        say(i, /Nothing to change/.test(err.message) ? 'Already set' : err.message, /Nothing to change/.test(err.message) ? 'same' : 'skip');
      }
    });
    if (!live()) return;
    const note = $('pc-many-note'), button = $('pc-apply');
    if (!plans.size) { note.textContent = 'Nothing to change on these ports.'; return }
    const risky = [...plans].filter(([, x]) => x.plan.needs_confirm).map(([i]) => list[i].port);
    // A VLAN nobody uses on the switch is worth one question before 48 ports move to it.
    const unseen = [...new Set([...plans.values()].flatMap(x => x.plan.warnings).filter(w => /was not seen on any port/.test(w)))];
    // The commands, for each switch in its own words.
    const ordered = [...plans].sort((a, b) => a[0]-b[0]);
    const boxes = [...new Set(ordered.map(([i]) => list[i].d))].map(d => ({d, lines:ordered.filter(([i]) => list[i].d === d).flatMap(([, x]) => x.plan.lines || [])}));
    $('pc-many-commands').innerHTML = boxes.map(x => `<div>${several ? `<p class="pc-hint">${escapeText(x.d.name)}</p>` : ''}${commands(x.d, x.lines)}</div>`).join('');
    for (const [n, x] of boxes.entries()) wireCopy($('pc-many-commands').children[n], x.lines);
    if (risky.length || unseen.length) {
      // Said first when some of the ports are trunks or uplinks.
      $('pc-warning').textContent = [...unseen, !risky.length ? '' : (risky.length === 1 ? risky[0]+' is a trunk or an uplink.' : risky.length+' of these are trunks or uplinks ('+risky.slice(0, 5).join(', ')+(risky.length > 5 ? '…' : '')+').')
        +' Changing '+(risky.length === 1 ? 'it' : 'them')+' can cut off everything behind '+(risky.length === 1 ? 'it' : 'them')+', including Stratum\'s own path to the switch.',
        ...(without && risky.length ? [WITHOUT] : new Set([...plans.values()].map(x => x.plan.undo_note)))].filter(Boolean).join(' ');
      $('pc-warning').hidden = false;
    }
    // Step 2 ends with one click, as for a single port.
    const waits = [...plans.values()].some(x => x.approval);
    note.textContent = '';
    button.textContent = risky.length ? (waits ? 'Send anyway' : 'Apply anyway') : waits ? 'Send for approval' : plans.size === 1 ? 'Apply to 1 port' : 'Apply to '+plans.size+' ports';
    button.hidden = false;
    await new Promise(done => { button.onclick = done });
    if (!live()) return;
    button.hidden = $('pc-warning').hidden = true;
    $('pc-many-steps').innerHTML = steps(3);
    let done = 0, failed = 0, asked = 0;
    const last = new Map([...plans.keys()].map(i => [list[i].d.id, i]));
    // Save to startup once per switch, after its last port.
    const saving = async (t, i, item) => item.save && last.get(t.d.id) === i
      ? {save:true, approve:(await api(base(t), {...item.request, save:true})).plan.digest} : {save:false, approve:item.plan.digest};
    if (!preview() && [...plans.values()].some(x => x.approval)) {
      // One request for the second administrator, with every port in it.
      note.textContent = 'Sending for approval…';
      const changes = [], rows = [];
      for (const [i, item] of [...plans].sort((a, b) => a[0]-b[0])) {
        const t = list[i];
        try {
          changes.push({...item.request, device:t.d.id, confirm:true, ...await saving(t, i, item)});
          rows.push(i);
        } catch (err) { failed++; say(i, err.message, 'failed') }
      }
      // The server takes this many ports in one request.
      for (let at = 0; at < changes.length; at += BULK) {
        try {
          const sent = await api('port-changes', {changes:changes.slice(at, at+BULK), reason});
          sent.results.forEach((r, k) => {
            const i = rows[at+k];
            if (r.error) { failed++; return say(i, r.error, 'failed') }
            asked++;
            picked.delete(list[i].key);
            say(i, 'Sent for approval', 'ok');
          });
        } catch (err) {
          for (const i of rows.slice(at, at+BULK)) { failed++; say(i, err.message, 'failed') }
        }
      }
      approvalsView.refresh();
      drawBar();
      if (!live()) return;
      note.textContent = (asked ? (asked === 1 ? '1 port waits' : asked+' ports wait')+' for a second administrator under Configuration › Approvals. Nothing was sent to the switches yet.' : 'Nothing was sent.')
        +(failed && asked ? ' '+failed+' could not be sent for approval.' : '');
      return;
    }
    note.textContent = 'Applying…';
    const unsaved = [], changed = new Map(), refused = [];
    await perSwitch(async (t, i) => {
      const item = plans.get(i);
      if (!item) return;
      say(i, 'Applying…', 'busy');
      try {
        if (preview()) {
          window.previewPortConfig(t.d.id, t.port, item.plan.after);
          changed.set(t.key, {before:item.before, now:item.plan.after});
        } else {
          let view = await api(base(t), {...item.request, confirm:true, ...await saving(t, i, item)});
          // Approvals were turned on while this ran.
          if (view.asked) { asked++; picked.delete(t.key); return say(i, 'Sent for approval', 'ok') }
          view = await follow(view, mine, base(t), t.port, text => say(i, text, 'busy'));
          if (!view) return;
          if (view.job.code === 'no_undo') refused.push(t);
          if (view.job.state !== 'done') throw Error(view.job.message);
          if (view.job.config) changed.set(t.key, {before:item.before, now:view.job.config});
        }
        done++;
        picked.delete(t.key);
        say(i, 'Done'+(item.left.length ? ' (no '+item.left.join(', ')+' on this port)' : ''), 'ok');
      } catch (err) {
        failed++;
        say(i, err.message, 'failed');
        // The switch saves after its last port. Without it, the others only run.
        if (item.save && last.get(t.d.id) === i && list.some((x, k) => k !== i && x.d.id === t.d.id && plans.has(k))) unsaved.push(t.d.name);
      }
    });
    if (!live()) return;
    if (asked) approvalsView.refresh();
    note.textContent = asked ? (asked === 1 ? '1 change waits' : asked+' changes wait')+' for a second administrator. Nothing was sent to the switches yet.'+(failed ? ' '+failed+' could not be sent for approval.' : '')
      : (done === 1 ? '1 port changed' : done+' ports changed')+(failed ? ', '+failed+' not changed. Those keep their previous settings unless the line says otherwise.' : '.')
      +(unsaved.length ? ' Not saved to startup on '+unsaved.join(', ')+': use Save to startup on the switch page.' : '')
      +(preview() ? ' The demo was updated; nothing was sent.' : '');
    if (refused.length) {
      const go = document.createElement('button');
      go.type = 'button';
      go.id = 'pc-without';
      go.textContent = 'Apply '+(refused.length === 1 ? '1 port' : refused.length+' ports')+' without automatic undo';
      go.onclick = () => manyRun(refused, wants, reason, true);
      button.before(go);
    }
    if (changed.size) {
      button.className = '';
      button.textContent = changed.size === 1 ? 'Undo' : 'Undo '+changed.size+' ports';
      button.hidden = false;
      button.onclick = () => {
        // The inventory was read again since: take the ports as they are now.
        const back = list.filter(t => changed.has(t.key)).map(t => {
          const d = devices.find(x => x.id === t.d.id);
          return d && {...t, d, p:d.latest.ports?.find(p => p.port === t.port)};
        }).filter(t => t?.p);
        $('port-config-title').textContent = 'Undo on '+(back.length === 1 ? '1 port' : back.length+' ports');
        manyRun(back, restores(changed), 'Undo of a bulk change');
      };
    }
    sync().catch(() => {}).finally(() => drawBar());
  }

  // into: {el, close} draws the form inside another page, as switchsetup.js does.
  function open(d, port, into) {
    const p = d.latest.ports?.find(x => x.port === port);
    if (!p) return;
    clearTimeout(timer);
    ctx = {d, port, p};
    if (into) { host = into; $('port-config-body').innerHTML = '' }
    else dialog('Configure '+port, d.name+' · '+(platforms[d.platform] || d.platform)+(d.site ? ' · '+d.site : ''));
    read();
  }
  // Several ports of one switch, in the page that asked (switchsetup.js).
  function many(d, names, into) {
    const list = names.map(port => ({d, port, p:d.latest.ports?.find(p => p.port === port), key:pickKey(d.id, port)})).filter(t => t.p);
    if (!list.length) return;
    clearTimeout(timer);
    run++;
    ctx = null;
    host = into;
    manyForm(list);
  }
  // From a switch's page to its ports, ready to tick.
  function several(d) {
    $('detail').close();
    navigate('interfaces');
    $('port-switch').value = d.id;
    drawTable();
  }
  $('port-config').addEventListener('close', () => { run++; clearTimeout(timer) });
  // The page that held a mounted form went away.
  const release = () => { if (host) { host = null; run++; clearTimeout(timer) } };
  return {open, several, many, vlans, vrfs, vrfCapable, capable, physical, release, pickBox, drawBar, steps, commands, wireCopy};
})();
