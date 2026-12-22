// Configure one switch port from the console (port_config.py). One screen: the dialog
// reads the port's live settings into a form, lists what will change as you edit, and
// Apply sends it. The server still plans, checks and reads back every change. Both steps ride on the switch's next poll, centrally or by the site
// connector. In the offline demo the same screens run against the demo inventory.
const portConfig = (() => {
  const FIELDS = {
    description:'Description', enabled:'Port', mode:'Type', access_vlan:'VLAN', voice_vlan:'Voice VLAN',
    native_vlan:'Native VLAN', allowed_vlans:'Allowed VLANs', edge:'Edge port (PortFast)', bpdu_guard:'BPDU guard',
    speed:'Speed', duplex:'Duplex', poe:'PoE', storm:'Broadcast storm control',
  };
  const DEMO_FEATURES = {
    iosxe:Object.keys(FIELDS), ios:Object.keys(FIELDS),
    nxos:Object.keys(FIELDS).filter(f=>!['voice_vlan','poe'].includes(f)),
    eos:Object.keys(FIELDS).filter(f=>!['voice_vlan','poe','speed','duplex'].includes(f)),
    aoscx:['description','enabled','mode','access_vlan','native_vlan','allowed_vlans'],
  };
  const WAIT = 180000;
  let ctx = null, run = 0, timer = 0;

  const body = () => $('port-config-body');
  const capable = d => !!d && !d.parent && (platformRegistry[d.platform]?.capabilities || []).includes('port_config');
  const pending = job => ['queued','sending'].includes(job?.state);
  const speedName = v => v==='auto' ? 'Automatic' : +v>=1000 ? (+v/1000)+' Gb/s' : v+' Mb/s';
  const url = () => 'devices/'+ctx.d.id+'/port-config';

  function draw(html) {
    body().innerHTML = html;
    for (const b of body().querySelectorAll('[data-pc-close]')) b.onclick = () => $('port-config').close();
  }
  function waiting(title, text) {
    draw(`<div class="pc-wait" role="status"><i class="pc-spinner" aria-hidden="true"></i><div><b>${escapeText(title)}</b><p>${escapeText(text)}</p></div></div>
      <div class="actions"><button type="button" data-pc-close>Close</button></div>`);
  }
  function problem(title, text, actions='') {
    draw(`<div class="pc-note failed" role="alert"><b>${escapeText(title)}</b><p>${escapeText(text)}</p></div>
      <div class="actions"><button type="button" data-pc-close>Close</button>${actions}</div>`);
  }

  // ---------------------------------------------------------------- server calls
  async function follow(view, mine) {
    // Wait for the poll that carries the request, then hand back the finished view.
    const started = Date.now();
    while (pending(view.job)) {
      if (Date.now()-started > WAIT) throw Error('The switch has not answered yet. It is polled every couple of minutes; try again shortly.');
      // Port jobs run at once, so the answer is usually there within a second or two.
      await new Promise(done => { timer = setTimeout(done, Date.now()-started < 10000 ? 500 : 1500) });
      if (mine !== run || !$('port-config').open) return null;
      view = await api(url()+'?port='+encodeURIComponent(ctx.port));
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
      if (!preview()) {
        if (!pending(view.job)) view = await api(url()+'/read', {port:ctx.port});
        view = await follow(view, mine);
        if (!view) return;
      }
      ctx.view = view;
      if (view.job?.config && view.job.code === 'read') return form(view.job.config);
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
      view.can_enable ? '<button type="button" class="primary" id="pc-enable">Turn on port changes</button>' : '');
    if ($('pc-enable')) $('pc-enable').onclick = async e => {
      e.target.disabled = true;
      try { await api('settings/device-writes', {enabled:true, name:'ports'}); read() }
      catch (err) { problem('Port changes are still off', err.message) }
    };
  }

  // ---------------------------------------------------------------- one screen
  const show = (f, x) => x == null ? 'Not managed' : f === 'enabled' ? (x ? 'On' : 'Off') : f === 'edge' ? (x ? 'On' : 'Off')
    : f === 'description' ? (x || 'None') : f === 'mode' ? ({access:'Access', trunk:'Trunk', routed:'Routed', dynamic:'Automatic'}[x] || x)
    : ['access_vlan','native_vlan'].includes(f) || (f === 'voice_vlan' && x !== 'off') ? 'VLAN '+x
    : f === 'allowed_vlans' ? ({all:'All', none:'None'}[x] || x) : f === 'speed' ? speedName(x) : f === 'storm' && x !== 'off' ? x+'%'
    : ({off:'Off', auto:'Automatic', default:'Switch default', on:'On', full:'Full', half:'Half'}[x] || String(x));

  // The whole workflow: edit, see what will change, Apply. The result shows in place.
  function form(config, note) {
    const view = ctx.view, can = f => view.editable.includes(f), has = f => view.features.includes(f);
    const v = config;
    ctx.config = config;
    const options = (list, value) => list.map(([k,label]) => `<option value="${escapeText(k)}"${String(k)===String(value)?' selected':''}>${escapeText(label)}</option>`).join('');
    const seg = (name, list, value, off) => `<div class="segmented pc-seg" role="group" data-name="${name}">${list.map(([k,label]) =>
      `<button type="button" data-value="${k}" aria-pressed="${String(k)===String(value)}"${off?' disabled':''}>${label}</button>`).join('')}</div>`;
    const vlanInput = (name, value, off, hint='') => `<input name="${name}" inputmode="numeric" list="pc-vlans" autocomplete="off" value="${escapeText(value ?? '')}" placeholder="${escapeText(hint || '1 to 4094')}"${off?' disabled':''}>`;
    const fixed = ['routed','other'].includes(config.mode);
    const member = config.channel != null;
    const modes = [['access','Access'],['trunk','Trunk']];
    if (config.mode === 'dynamic') modes.unshift(['dynamic','Automatic']);
    const hints = [];
    if (member) hints.push(`Part of port-channel ${escapeText(config.channel)}: VLANs are set on the port-channel.`);
    if (config.mode === 'routed') hints.push('Routed port: VLANs do not apply.');
    if (config.mode === 'other') hints.push('This port uses a special mode set on the switch, so its VLANs are not changed here.');
    const more = ['voice_vlan','edge','bpdu_guard','speed','duplex','poe','storm'].filter(f => has(f) && !member && !(fixed && ['voice_vlan','edge','bpdu_guard'].includes(f)));
    const speeds = [['auto','Automatic'], ...view.speeds.map(s => [s, speedName(s)])];
    if (config.speed === 'custom') speeds.unshift(['custom','Custom (set on the switch)']);
    const poe = [['auto','On'],['off','Off']];
    if (config.poe === 'custom') poe.unshift(['custom','Custom (set on the switch)']);
    const other = ['nxos','iosxe'].includes(ctx.d.platform);
    draw(`<form id="pc-form" novalidate>
      ${note ? `<div class="pc-note ${note.ok ? 'ok' : 'failed'}" role="${note.ok ? 'status' : 'alert'}">${escapeText(note.text)}</div>` : ''}
      <label>Description<input name="description" maxlength="64" autocomplete="off" value="${escapeText(v.description || '')}" placeholder="What is plugged in here"${can('description')?'':' disabled'}></label>
      <div class="pc-row"><span class="pc-label">Port</span>${seg('enabled', [['true','On'],['false','Off']], String(v.enabled), !can('enabled'))}</div>
      ${fixed || member || !has('mode') ? '' : `
      <div class="pc-row"><span class="pc-label">Type</span>${seg('mode', modes, v.mode, !can('mode'))}</div>
      <div class="pc-grid">
        <label data-for="access">VLAN${vlanInput('access_vlan', v.access_vlan, !can('access_vlan'))}</label>
        <label data-for="trunk">Native VLAN${vlanInput('native_vlan', v.native_vlan, !can('native_vlan'))}</label>
        <label data-for="trunk">Allowed VLANs<input name="allowed_vlans" autocomplete="off" value="${escapeText(v.allowed_vlans === 'all' ? '' : v.allowed_vlans)}" placeholder="All"${can('allowed_vlans')?'':' disabled'}></label>
      </div>`}
      ${hints.map(n => `<p class="pc-hint">${n}</p>`).join('')}
      <p class="pc-hint" id="pc-vlan-hint" hidden></p>
      ${more.length || view.can_save || other ? `<details class="pc-more"><summary>More settings</summary><div class="pc-grid">
        ${more.includes('voice_vlan') ? `<label>Voice VLAN${vlanInput('voice_vlan', Number.isInteger(v.voice_vlan) ? v.voice_vlan : '', !can('voice_vlan'), v.voice_vlan==='custom' ? 'Custom (set on the switch)' : 'None')}</label>` : ''}
        ${more.includes('poe') ? `<label>PoE<select name="poe">${options(poe, v.poe)}</select></label>` : ''}
        ${more.includes('speed') ? `<label>Speed<select name="speed">${options(speeds, v.speed)}</select></label>` : ''}
        ${more.includes('duplex') ? `<label>Duplex<select name="duplex">${options([['auto','Automatic'],['full','Full'],['half','Half']], v.duplex)}</select></label>` : ''}
        ${more.includes('bpdu_guard') ? `<label>BPDU guard<select name="bpdu_guard"${can('bpdu_guard')?'':' disabled'}>${options([['default','Switch default'],['on','On'],['off','Off']], v.bpdu_guard)}</select></label>` : ''}
        ${more.includes('storm') ? `<label>Storm control %<input name="storm" inputmode="decimal" autocomplete="off" value="${escapeText(['off','custom'].includes(v.storm) ? '' : v.storm)}" placeholder="${v.storm==='custom' ? 'Custom (set on the switch)' : 'Off'}"></label>` : ''}
        ${more.includes('edge') ? `<label class="pc-check"><input type="checkbox" name="edge"${v.edge?' checked':''}${can('edge')?'':' disabled'}><span>Edge port (PortFast): for end devices only</span></label>` : ''}
        ${view.can_save ? `<label class="pc-check"><input type="checkbox" name="save" checked><span>Save to startup, so the change survives a restart</span></label>` : ''}
      </div>${other ? '<button type="button" id="pc-other" class="pc-link">Routed port, SVI and VXLAN</button>' : ''}</details>` : ''}
      <datalist id="pc-vlans">${view.vlans.map(id => `<option value="${id}">`).join('')}</datalist>
      <div id="pc-summary" class="pc-summary" aria-live="polite"></div>
      <div id="pc-warning" class="pc-note warn" role="alert" hidden></div>
      <div id="pc-error" class="alert" role="alert" hidden></div>
      <div class="actions"><button type="button" data-pc-close>Close</button><button class="primary" id="pc-apply" disabled>Apply</button></div>
    </form>`);
    const f = $('pc-form');
    const value = name => f.querySelector(`.pc-seg[data-name=${name}] [aria-pressed=true]`)?.dataset.value;
    const fail = text => { $('pc-error').textContent = text; $('pc-error').hidden = false };
    let confirmed = false, busy = false, sending = false;

    // What the form says now, as the server expects it. Throws a sentence for a bad value.
    function collect() {
      const s = {}, mode = value('mode');
      const vlan = (name, label) => {
        const text = f[name].value.trim();
        if (!/^\d{1,4}$/.test(text) || +text < 1 || +text > 4094) throw Error(label+' must be a number from 1 to 4094.');
        return +text;
      };
      if (can('description')) s.description = f.description.value.trim();
      if (can('enabled')) s.enabled = value('enabled') === 'true';
      if (mode && can('mode') && mode !== 'dynamic') s.mode = mode;
      if (mode && mode !== 'trunk' && can('access_vlan')) s.access_vlan = vlan('access_vlan', 'VLAN');
      if (mode && mode !== 'access') {
        if (can('native_vlan')) s.native_vlan = vlan('native_vlan', 'Native VLAN');
        if (can('allowed_vlans')) {
          const list = f.allowed_vlans.value.replace(/\s+/g, '').toLowerCase() || 'all';
          if (!['all','none'].includes(list) && !/^\d{1,4}(-\d{1,4})?(,\d{1,4}(-\d{1,4})?)*$/.test(list)) throw Error('Allowed VLANs is a list such as 10,20,30-40. Leave it empty for all.');
          s.allowed_vlans = list;
        }
      }
      if (f.voice_vlan && can('voice_vlan')) {
        if (f.voice_vlan.value.trim()) s.voice_vlan = vlan('voice_vlan', 'Voice VLAN');
        else if (config.voice_vlan !== 'custom') s.voice_vlan = 'off';
      }
      if (f.edge && can('edge')) s.edge = f.edge.checked;
      for (const name of ['bpdu_guard','speed','duplex','poe']) if (f[name] && can(name) && f[name].value !== 'custom') s[name] = f[name].value;
      if (f.storm && can('storm')) {
        const text = f.storm.value.trim().replace(/%$/, '');
        if (text && !(+text > 0 && +text < 100)) throw Error('Storm control is a percentage between 0.01 and 99.99. Leave it empty for off.');
        if (text) s.storm = String(+text);
        else if (config.storm !== 'custom') s.storm = 'off';
      }
      return s;
    }
    function refresh() {
      const mode = value('mode');
      for (const el of f.querySelectorAll('[data-for]')) el.hidden = mode !== 'dynamic' && el.dataset.for !== mode;
      confirmed = false;
      $('pc-warning').hidden = $('pc-error').hidden = true;
      $('pc-apply').textContent = preview() ? 'Update demo' : 'Apply';
      let changes = [], unknown = [];
      try {
        const s = collect();
        changes = Object.keys(s).filter(k => s[k] !== config[k]).map(k => `<li><span>${FIELDS[k]}</span>${escapeText(show(k, config[k]))} → <b>${escapeText(show(k, s[k]))}</b></li>`);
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
    f.oninput = refresh;
    refresh();
    if ($('pc-other')) $('pc-other').onclick = () => { $('port-config').close(); configureSwitch(ctx.d, ctx.port, portMode(ctx.p) === 'Trunk' ? 'Trunk' : 'Interface') };
    f.onsubmit = async e => {
      e.preventDefault();
      if (busy) return;
      let settings;
      try { settings = collect() } catch (err) { return fail(err.message) }
      const mine = ++run, button = $('pc-apply');
      const request = {port:ctx.port, revision:view.job.id, settings, save:!!f.save?.checked};
      busy = true;
      button.disabled = true;
      try {
        const plan = preview() ? demoPlan(settings) : (await api(url(), request)).plan;
        if (mine !== run) return;
        if (plan.needs_confirm && !confirmed) {
          // One extra click, only where the change can cut off a trunk or an uplink.
          confirmed = true;
          $('pc-warning').textContent = plan.warnings[0];
          $('pc-warning').hidden = false;
          button.textContent = 'Apply anyway';
          return;
        }
        if (preview()) {
          window.previewPortConfig(ctx.d.id, ctx.port, plan.after);
          await sync();
          return form(plan.after, {ok:true, text:'Done. The demo was updated; nothing was sent.'});
        }
        sending = true;
        button.innerHTML = '<i class="pc-spinner" aria-hidden="true"></i>Applying…';
        for (const el of f.elements) if (el !== button && !el.dataset.pcClose) el.disabled = true;
        let result = await api(url(), {...request, approve:plan.digest, confirm:confirmed});
        result = await follow(result, mine);
        if (!result) return;
        ctx.view = result;
        sync().catch(() => {});
        // Once more after the switch's own poll has caught up.
        setTimeout(() => sync().catch(() => {}), 6000);
        const job = result.job, note = {ok:job.state === 'done', text:job.message};
        if (job.config) return form(job.config, note);
        problem('Change not confirmed', job.message, '<button type="button" class="primary" id="pc-retry">Read the port again</button>');
        $('pc-retry').onclick = read;
      } catch (err) {
        if (mine !== run) return;
        // After the fields were locked for sending, start again from the last read.
        if (sending) return form(config, {ok:false, text:err.message});
        fail(err.message);
      } finally {
        busy = false;
        if (button.isConnected) button.disabled = false;
      }
    };
  }

  // ---------------------------------------------------------------- offline demo
  function demoView() {
    const p = ctx.p, features = DEMO_FEATURES[ctx.d.platform] || [];
    const mode = {Trunk:'trunk', Routed:'routed'}[portMode(p)] || 'access';
    const native = +(p.native_vlan ?? p.native) || 1;
    const base = {description:p.description || '', enabled:p.state !== 'disabled', mode, access_vlan:+p.vlan || 1, voice_vlan:'off',
      native_vlan:native, allowed_vlans:p.tagged?.length ? [...new Set([native, ...p.tagged.map(Number)])].sort((a,b)=>a-b).join(',') : 'all',
      edge:false, bpdu_guard:'default', speed:'auto', duplex:'auto', poe:'auto', storm:'off'};
    const config = Object.fromEntries(Object.keys(FIELDS).map(f => [f, features.includes(f) ? base[f] : null]));
    const vlans = [...new Set(ctx.d.latest.ports.flatMap(x => [x.vlan, x.native_vlan, ...(x.tagged || [])]).map(Number).filter(n => n > 0 && n < 4095))].sort((a,b)=>a-b);
    const editable = mode === 'routed' ? features.filter(f => !['mode','access_vlan','voice_vlan','native_vlan','allowed_vlans','edge','bpdu_guard'].includes(f)) : features;
    return {supported:features.length > 0, detail:'Stratum does not change ports on this platform yet. Use the command guide or the Remote console.',
      blocked:'', features, editable, speeds:['10','100','1000','2500','5000','10000','25000','40000','100000'], vlans, can_save:false,
      job:{id:'demo', code:'read', state:'done', config:{...config, channel:null}}};
  }
  function demoPlan(settings) {
    const before = ctx.config, after = {...before, ...settings};
    const fields = Object.keys(FIELDS).filter(f => before[f] !== after[f]);
    if (!fields.length) throw Error('Nothing to change: the port already has these settings.');
    const nx = ctx.d.platform === 'nxos', cx = ctx.d.platform === 'aoscx', trunk = after.mode === 'trunk';
    const line = {
      description:() => after.description ? 'description '+after.description : 'no description',
      access_vlan:() => (cx ? 'vlan access ' : 'switchport access vlan ')+after.access_vlan,
      voice_vlan:() => after.voice_vlan === 'off' ? 'no switchport voice vlan' : 'switchport voice vlan '+after.voice_vlan,
      native_vlan:() => (cx ? 'vlan trunk native ' : 'switchport trunk native vlan ')+after.native_vlan,
      allowed_vlans:() => (cx ? 'vlan trunk allowed ' : 'switchport trunk allowed vlan ')+after.allowed_vlans,
      mode:() => cx ? null : 'switchport mode '+after.mode,
      edge:() => after.edge ? (nx ? 'spanning-tree port type edge' : 'spanning-tree portfast')+(trunk && ctx.d.platform !== 'eos' ? ' trunk' : '') : nx ? 'no spanning-tree port type' : 'no spanning-tree portfast',
      bpdu_guard:() => after.bpdu_guard === 'default' ? 'no spanning-tree bpduguard' : 'spanning-tree bpduguard '+(after.bpdu_guard === 'on' ? 'enable' : 'disable'),
      speed:() => 'speed '+after.speed, duplex:() => 'duplex '+after.duplex,
      poe:() => 'power inline '+(after.poe === 'off' ? 'never' : 'auto'),
      storm:() => after.storm === 'off' ? 'no storm-control broadcast level' : 'storm-control broadcast level '+(+after.storm).toFixed(2),
      enabled:() => after.enabled ? 'no shutdown' : 'shutdown',
    };
    const order = ['description','access_vlan','voice_vlan','native_vlan','allowed_vlans','mode','edge','bpdu_guard','speed','duplex','poe','storm','enabled'];
    const risky = fields.some(f => ['mode','access_vlan','native_vlan','allowed_vlans'].includes(f)) || (fields.includes('enabled') && !after.enabled);
    const uplink = before.mode === 'trunk' && risky;
    const warnings = [];
    if (uplink) warnings.push('This is a trunk. The change can cut off everything behind it, including Stratum\'s own path to this switch.');
    if (fields.includes('enabled') && !after.enabled) warnings.push('Shutting the port down disconnects whatever is plugged in.');
    if (fields.some(f => ['mode','access_vlan','native_vlan'].includes(f))) warnings.push('Connected devices lose the network for a few seconds.');
    return {changes:fields.map(f => ({field:f, label:FIELDS[f], before:show(f, before[f]), after:show(f, after[f])})),
      lines:['interface '+ctx.port, ...order.filter(f => fields.includes(f)).map(f => line[f]()).filter(Boolean).map(x => ' '+x)],
      warnings, needs_confirm:uplink, save:false, after};
  }

  function open(d, port) {
    const p = d.latest.ports?.find(x => x.port === port);
    if (!p) return;
    clearTimeout(timer);
    ctx = {d, port, p};
    $('port-config-title').textContent = 'Configure '+port;
    $('port-config-context').textContent = d.name+' · '+(platforms[d.platform] || d.platform)+(d.site ? ' · '+d.site : '');
    if (!$('port-config').open) $('port-config').showModal();
    read();
  }
  $('port-config').addEventListener('close', () => { run++; clearTimeout(timer) });
  return {open, capable};
})();
