// Configure one switch port from the console (port_config.py). The dialog reads the
// port's live settings from the switch, shows them in a form, and applies a reviewed
// change. Both steps ride on the switch's next poll, centrally or by the site
// connector. In the offline demo the same screens run against the demo inventory.
const portConfig = (() => {
  const FIELDS = {
    description:'Description', enabled:'Port', mode:'Mode', access_vlan:'Access VLAN', voice_vlan:'Voice VLAN',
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
      await new Promise(done => { timer = setTimeout(done, 1500) });
      if (mine !== run || !$('port-config').open) return null;
      view = await api(url()+'?port='+encodeURIComponent(ctx.port));
    }
    return mine === run ? view : null;
  }
  async function read() {
    const mine = ++run;
    waiting('Reading '+ctx.port+' from '+ctx.d.name+'…', 'Stratum asks the switch for the port\'s current settings. This usually takes a few seconds.');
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

  // ---------------------------------------------------------------- form
  function form(config, keep) {
    const view = ctx.view, can = f => view.editable.includes(f), has = f => view.features.includes(f);
    const v = {...config, ...keep};
    ctx.config = config;
    const options = (list, value) => list.map(([k,label]) => `<option value="${escapeText(k)}"${String(k)===String(value)?' selected':''}>${escapeText(label)}</option>`).join('');
    const seg = (name, list, value, off) => `<div class="segmented pc-seg" role="group" data-name="${name}">${list.map(([k,label]) =>
      `<button type="button" data-value="${k}" aria-pressed="${String(k)===String(value)}"${off?' disabled':''}>${label}</button>`).join('')}</div>`;
    const vlanInput = (name, value, off, hint='') => `<input name="${name}" inputmode="numeric" list="pc-vlans" autocomplete="off" value="${escapeText(value ?? '')}" placeholder="${escapeText(hint || '1 to 4094')}"${off?' disabled':''}>`;
    const fixed = ['routed','other'].includes(config.mode);
    const member = config.channel != null;
    const modes = [['access','Access'],['trunk','Trunk']];
    if (config.mode === 'dynamic') modes.unshift(['dynamic','Automatic']);
    const listed = !['all','none'].includes(v.allowed_vlans);
    const notes = [];
    if (member) notes.push(`This port belongs to port-channel ${escapeText(config.channel)}. Its VLANs and link settings come from the port-channel, so only the description and on/off can be changed here.`);
    if (config.mode === 'routed') notes.push('This is a routed port, so VLAN settings do not apply.');
    if (config.mode === 'other') notes.push('This port uses a special mode (for example a tunnel or private VLAN) that is set on the switch. VLAN settings are not changed here.');
    if (config.mode === 'dynamic') notes.push('This port negotiates access or trunk with whatever is plugged in. Choose Access or Trunk to fix it.');
    const advanced = ['edge','bpdu_guard','speed','duplex','poe','storm'].filter(has);
    const speeds = [['auto','Automatic'], ...view.speeds.map(s => [s, speedName(s)])];
    if (config.speed === 'custom') speeds.unshift(['custom','Custom (set on the switch)']);
    const poe = [['auto','Automatic'],['off','Off']];
    if (config.poe === 'custom') poe.unshift(['custom','Custom (set on the switch)']);
    draw(`<form id="pc-form" novalidate>
      ${notes.map(n => `<p class="pc-note">${n}</p>`).join('')}
      <label>Description<input name="description" maxlength="64" autocomplete="off" value="${escapeText(v.description || '')}" placeholder="What is plugged in here"${can('description')?'':' disabled'}></label>
      <div class="pc-row"><span class="pc-label">Port</span>${seg('enabled', [['true','Enabled'],['false','Shut down']], String(v.enabled), !can('enabled'))}</div>
      ${fixed || member || !has('mode') ? '' : `
      <div class="pc-row"><span class="pc-label">Mode</span>${seg('mode', modes, v.mode, !can('mode'))}</div>
      <fieldset class="pc-group" data-for="access">
        <legend>Access</legend>
        <p>One VLAN, untagged. For computers, printers, phones and cameras.</p>
        <div class="pc-grid"><label>Access VLAN${vlanInput('access_vlan', v.access_vlan, !can('access_vlan'))}</label>
        ${has('voice_vlan') ? `<label>Voice VLAN <small>optional</small>${vlanInput('voice_vlan', Number.isInteger(v.voice_vlan) ? v.voice_vlan : '', !can('voice_vlan'), v.voice_vlan==='custom' ? 'Custom (set on the switch)' : 'None')}</label>` : ''}</div>
      </fieldset>
      <fieldset class="pc-group" data-for="trunk">
        <legend>Trunk</legend>
        <p>Several VLANs, tagged. For other switches, access points and hypervisors.</p>
        <div class="pc-grid"><label>Native VLAN <small>untagged</small>${vlanInput('native_vlan', v.native_vlan, !can('native_vlan'))}</label>
        <label>Allowed VLANs<select name="allowed_kind"${can('allowed_vlans')?'':' disabled'}>${options([['all','All VLANs'],['list','Only these VLANs'], ...(ctx.d.platform==='aoscx' ? [] : [['none','None']])], listed ? 'list' : v.allowed_vlans)}</select></label></div>
        <label id="pc-allowed">VLAN list<input name="allowed_vlans" autocomplete="off" value="${escapeText(listed ? v.allowed_vlans : '')}" placeholder="10,20,30-40"${can('allowed_vlans')?'':' disabled'}></label>
      </fieldset>`}
      ${advanced.length && !member ? `<details class="pc-more"${keep?.open ? ' open' : ''}><summary>More settings</summary><div class="pc-grid">
        ${has('edge') ? `<label class="pc-check"><input type="checkbox" name="edge"${v.edge?' checked':''}${can('edge')?'':' disabled'}><span><b>Edge port (PortFast)</b><br>Forwards at once when a device is plugged in. Never use towards another switch.</span></label>` : ''}
        ${has('bpdu_guard') ? `<label>BPDU guard<select name="bpdu_guard"${can('bpdu_guard')?'':' disabled'}>${options([['default','Switch default'],['on','On'],['off','Off']], v.bpdu_guard)}</select></label>` : ''}
        ${has('speed') ? `<label>Speed<select name="speed">${options(speeds, v.speed)}</select></label>` : ''}
        ${has('duplex') ? `<label>Duplex<select name="duplex">${options([['auto','Automatic'],['full','Full'],['half','Half']], v.duplex)}</select></label>` : ''}
        ${has('poe') ? `<label>PoE<select name="poe">${options(poe, v.poe)}</select></label>` : ''}
        ${has('storm') ? `<label>Broadcast storm control <small>% of the link</small><input name="storm" inputmode="decimal" autocomplete="off" value="${escapeText(['off','custom'].includes(v.storm) ? '' : v.storm)}" placeholder="${v.storm==='custom' ? 'Custom (set on the switch)' : 'Off'}"></label>` : ''}
      </div></details>` : ''}
      ${view.can_save ? `<label class="pc-check"><input type="checkbox" name="save"${keep?.save?' checked':''}><span><b>Save to startup after the change is confirmed</b><br>Without this the change is lost when the switch restarts.</span></label>` : ''}
      <datalist id="pc-vlans">${view.vlans.map(id => `<option value="${id}">`).join('')}</datalist>
      <div id="pc-error" class="alert" role="alert" hidden></div>
      <div class="actions">${['nxos','iosxe'].includes(ctx.d.platform) ? '<button type="button" id="pc-other" class="pc-link">Routed port, SVI and more</button>' : ''}
        <button type="button" data-pc-close>Cancel</button><button class="primary">Review change</button></div>
    </form>`);
    const f = $('pc-form');
    const value = name => f.querySelector(`.pc-seg[data-name=${name}] [aria-pressed=true]`)?.dataset.value;
    const show = () => {
      const mode = value('mode');
      for (const g of f.querySelectorAll('.pc-group')) g.hidden = mode !== 'dynamic' && g.dataset.for !== mode;
      if ($('pc-allowed')) $('pc-allowed').hidden = f.allowed_kind.value !== 'list';
    };
    for (const group of f.querySelectorAll('.pc-seg')) group.onclick = e => {
      const b = e.target.closest('button');
      if (!b || b.disabled) return;
      for (const other of group.children) other.setAttribute('aria-pressed', String(other === b));
      show();
    };
    if (f.allowed_kind) f.allowed_kind.onchange = () => { show(); if (f.allowed_kind.value === 'list') f.allowed_vlans.focus() };
    show();
    if ($('pc-other')) $('pc-other').onclick = () => { $('port-config').close(); configureSwitch(ctx.d, ctx.port, portMode(ctx.p) === 'Trunk' ? 'Trunk' : 'Interface') };
    f.onsubmit = e => {
      e.preventDefault();
      const fail = text => { $('pc-error').textContent = text; $('pc-error').hidden = false };
      $('pc-error').hidden = true;
      const s = {}, vlan = (name, label) => {
        const text = f[name].value.trim();
        if (!/^\d{1,4}$/.test(text) || +text < 1 || +text > 4094) throw Error(label+' must be a number from 1 to 4094.');
        return +text;
      };
      const mode = value('mode');
      try {
        if (can('description')) s.description = f.description.value.trim();
        if (can('enabled')) s.enabled = value('enabled') === 'true';
        if (mode && can('mode') && mode !== 'dynamic') s.mode = mode;
        if (mode && mode !== 'trunk') {
          if (can('access_vlan')) s.access_vlan = vlan('access_vlan', 'Access VLAN');
          if (can('voice_vlan')) {
            if (f.voice_vlan.value.trim()) s.voice_vlan = vlan('voice_vlan', 'Voice VLAN');
            else if (config.voice_vlan !== 'custom') s.voice_vlan = 'off';
          }
        }
        if (mode && mode !== 'access') {
          if (can('native_vlan')) s.native_vlan = vlan('native_vlan', 'Native VLAN');
          if (can('allowed_vlans')) {
            const kind = f.allowed_kind.value, list = f.allowed_vlans.value.replace(/\s+/g, '');
            if (kind === 'list' && !/^\d{1,4}(-\d{1,4})?(,\d{1,4}(-\d{1,4})?)*$/.test(list)) throw Error('Enter the allowed VLANs as a list such as 10,20,30-40.');
            s.allowed_vlans = kind === 'list' ? list : kind;
          }
        }
        if (f.edge && can('edge')) s.edge = f.edge.checked;
        for (const name of ['bpdu_guard','speed','duplex','poe']) if (f[name] && can(name) && f[name].value !== 'custom') s[name] = f[name].value;
        if (f.storm && can('storm')) {
          const text = f.storm.value.trim().replace(/%$/, '');
          if (text && !(+text > 0 && +text < 100)) throw Error('Storm control is a percentage between 0.01 and 99.99. Leave it empty to turn it off.');
          if (text) s.storm = String(+text);
          else if (config.storm !== 'custom') s.storm = 'off';
        }
      } catch (err) { return fail(err.message) }
      review(s, {...s, mode:mode || config.mode, save:!!f.save?.checked, open:!!f.querySelector('.pc-more')?.open,
        allowed_vlans:s.allowed_vlans ?? config.allowed_vlans}, fail);
    };
  }

  // ---------------------------------------------------------------- review and apply
  async function review(settings, keep, fail) {
    const request = {port:ctx.port, revision:ctx.view.job.id, settings, save:keep.save};
    const button = $('pc-form').querySelector('button.primary');
    button.disabled = true;
    let plan;
    try { plan = preview() ? demoPlan(settings) : (await api(url(), request)).plan }
    catch (err) { button.disabled = false; return fail(err.message) }
    draw(`<p class="pc-lead">Check the change before it is sent to <b>${escapeText(ctx.d.name)}</b>.</p>
      <table class="pc-changes"><thead><tr><th>Setting</th><th>Now</th><th>After</th></tr></thead><tbody>
        ${plan.changes.map(c => `<tr><th>${escapeText(c.label)}</th><td>${escapeText(c.before)}</td><td><b>${escapeText(c.after)}</b></td></tr>`).join('')}
      </tbody></table>
      ${plan.warnings.map(w => `<p class="pc-note warn">${escapeText(w)}</p>`).join('')}
      <details class="pc-more"><summary>Equivalent commands</summary><pre>${escapeText(plan.lines.join('\n'))}</pre></details>
      <p class="pc-how">${preview() ? 'Simulated: the demo updates its own inventory and nothing is sent.' :
        'Stratum sends only these settings, reads the port back and puts the old settings back if the switch did not take them.'+(plan.save ? ' Then it saves to startup.' : '')}</p>
      ${plan.needs_confirm ? '<label class="pc-check pc-confirm"><input type="checkbox" id="pc-confirm"><span><b>I understand this can cut off the devices behind this port.</b></span></label>' : ''}
      <div id="pc-error" class="alert" role="alert" hidden></div>
      <div class="actions"><button type="button" id="pc-back">Back</button><button type="button" class="primary" id="pc-apply"${plan.needs_confirm?' disabled':''}>${preview() ? 'Update demo' : 'Apply to switch'}</button></div>`);
    $('pc-back').onclick = () => form(ctx.config, keep);
    if ($('pc-confirm')) $('pc-confirm').onchange = e => { $('pc-apply').disabled = !e.target.checked };
    $('pc-apply').onclick = async () => {
      const mine = ++run;
      $('pc-apply').disabled = true;
      try {
        if (preview()) {
          window.previewPortConfig(ctx.d.id, ctx.port, plan.after);
          await sync();
          return done({state:'done', code:'applied', message:'The demo inventory was updated.', config:plan.after});
        }
        let view = await api(url(), {...request, approve:plan.digest, confirm:!!$('pc-confirm')?.checked});
        waiting('Applying to '+ctx.port+'…', 'Stratum sends the change, then reads the port back to confirm it. Keep this open, or come back later: the result is kept.');
        view = await follow(view, mine);
        if (!view) return;
        ctx.view = view;
        done(view.job);
        sync().catch(() => {});
      } catch (err) {
        if (mine !== run) return;
        if ($('pc-apply')) { $('pc-apply').disabled = false; $('pc-error').textContent = err.message; $('pc-error').hidden = false }
        else problem('The change was not confirmed', err.message);
      }
    };
  }
  function done(job) {
    const ok = job.state === 'done';
    draw(`<div class="pc-note ${ok ? 'ok' : 'failed'}" role="${ok ? 'status' : 'alert'}"><b>${ok ? 'Change applied' : 'Change not applied'}</b><p>${escapeText(job.message)}</p></div>
      <div class="actions">${job.config ? `<button type="button" id="pc-again">${ok ? 'Change something else' : 'Back to the settings'}</button>` : '<button type="button" id="pc-reread">Read the port again</button>'}
        <button type="button" class="primary" data-pc-close>Done</button></div>`);
    if ($('pc-again')) $('pc-again').onclick = () => preview() ? read() : form(job.config);
    if ($('pc-reread')) $('pc-reread').onclick = read;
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
    const show = (f, x) => x == null ? 'Not managed' : f === 'enabled' ? (x ? 'Enabled' : 'Shut down') : f === 'edge' ? (x ? 'On' : 'Off')
      : f === 'description' ? (x || 'None') : f === 'mode' ? {access:'Access', trunk:'Trunk', routed:'Routed'}[x]
      : ['access_vlan','native_vlan'].includes(f) || (f === 'voice_vlan' && x !== 'off') ? 'VLAN '+x
      : f === 'allowed_vlans' ? ({all:'All VLANs', none:'None'}[x] || x) : f === 'speed' ? speedName(x) : f === 'storm' && x !== 'off' ? x+'% of the link'
      : ({off:'Off', auto:'Automatic', default:'Switch default', on:'On', full:'Full', half:'Half'}[x] || String(x));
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
