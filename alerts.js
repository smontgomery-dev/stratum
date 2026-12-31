// Alerts: email delivery (workflows.js), Teams, Slack, PagerDuty and webhook channels
// (alert_channels.py), notification rules, and maintenance windows (maintenance.py).
(() => {
  const {esc, panel, field, action, options} = opUI;
  const RULES = {device:'Device down for 5 minutes', port:'Port down', connector:'Stratum Relay down',incident:'Incident: related alarms as one alert', config:'Configuration changed', backup:'Configuration backup failing', compliance:'Configuration drifted from its baseline', scope:'DHCP scope almost full', address:'IP address conflict', agent:'DHCP/DNS agent stopped reporting or cannot read its server', lan:'Rogue DHCP server, ARP spoofing or unknown switch', synthetic:'Synthetic check failing or slow', lifecycle:'Support, warranty or contract ending', threat:'Quarantine recommended, or done by Stratum', intrusion:'Serious match in Intrusion detection',decoy:'Somebody touched a decoy, or no decoy listens',box:'Possible tampering with a relay',exposure:'Serious finding in an exposure scan',newcomer:'New device on the network', dns:'Client looked up a malicious domain', quarantine:'Client got out of quarantine or could not be released', lookalike:'Somebody set up a serious lookalike of a client\'s domain', calls:'Several people with bad voice or video calls', behavior:'Unusual behavior of a device', capacity:'Uplink, PoE or DHCP range runs out within 30 days', authentication:'Sign-in failures, password guessing, RADIUS servers and certificates'};
  const KINDS = {
    teams:{name:'Microsoft Teams', button:'Add Teams', label:'Workflow webhook address', hint:'https://…powerplatform.com/…',
      steps:`<ol><li>In Teams, open the channel's <b>⋯</b> menu and choose <b>Workflows</b>.</li>
        <li>Pick the template that posts to a channel when a webhook request is received, and finish it.</li>
        <li>Copy the address it shows and paste it here.</li></ol>`},
    slack:{name:'Slack', button:'Add Slack', label:'Incoming webhook address', hint:'https://hooks.slack.com/services/…',
      steps:`<ol><li>At <b>api.slack.com/apps</b>, create an app in your workspace and turn on <b>Incoming Webhooks</b>.</li>
        <li>Choose <b>Add New Webhook</b> and pick the Slack channel.</li><li>Copy the webhook address and paste it here.</li></ol>`},
    pagerduty:{name:'PagerDuty', button:'Add PagerDuty',
      steps:`<ol><li>In PagerDuty, open the service that should be paged and go to <b>Integrations</b>.</li>
        <li>Add <b>Events API V2</b> and copy its <b>Integration Key</b>.</li></ol>
        <p>An outage opens an incident and the recovery resolves it. Configuration changes appear as change events and page no one.</p>`},
    webhook:{name:'Webhook', button:'Add webhook', label:'Address', hint:'https://example.com/stratum-alerts',
      steps:'<p>Stratum posts each alert as signed JSON. You get the signing secret once, after you save.</p>'}
  };
  const DAYS = ['Monday','Tuesday','Wednesday','Thursday','Friday','Saturday','Sunday'];
  const WEEKS = [['1','First'],['2','Second'],['3','Third'],['4','Fourth'],['-1','Last']];
  const LENGTHS = [15,30,60,120,180,240,360,480,720,1440,2880,10080,43200];
  const plural = (n, word) => `${n} ${word}${n === 1 ? '' : 's'}`;
  const length = m => m % 1440 === 0 ? plural(m / 1440, 'day') : m % 60 === 0 ? plural(m / 60, 'hour') : m > 60 ? `${Math.floor(m / 60)} h ${m % 60} min` : `${m} minutes`;
  const refresh = () => { if ($('guide').open) $('guide').close(); showOperation() };
  const complain = error => alert(error.message);

  operationsPages.alerts = async (root, current) => {
    const [data, mail] = await Promise.all([api('alerts'), api('mail').catch(() => null)]);
    if (!current()) return;
    const site = $('site').value;
    const sites = locations.filter(s => !site || s.name === site);
    if (!sites.length) { root.textContent = 'Create a site first.'; return }
    const windows = data.maintenance.filter(w => !site || w.sites.includes(site) || w.devices.some(d => d.site === site));
    const channels = data.channels.filter(c => !site || !c.site || c.site === site);
    const named = token => token === '' ? 'Muted by maintenance' : token === 'email' ? 'Email' : token === 'push' ? 'Phones'
      : token === 'webhook' ? 'Webhook (server)' : token === 'teams' ? 'Teams (server)'
      : data.channels.find(c => 'ch:' + c.id === token)?.name || 'Removed channel';
    const events = data.events.filter(r => !site || site === r.site);
    const active = windows.filter(w => w.state === 'active');
    root.innerHTML = `<div id="alerts-page">${adviceView.slot('always')}
      ${active.map(w => `<div class="mute-now" role="status"><b>${esc(w.name)}</b><span>Alerts for ${esc(covers(w))} are muted until ${date(w.end)}</span></div>`).join('')}
      ${mail ? mailSection(mail, site) : ''}
      <div class="op-row mail-head"><h2>Alert channels</h2></div>
      <p>Send alerts to a chat channel, an on-call service or your own system, as well as email.</p>
      ${channels.length ? `<div class="mail-grid">${channels.map(channelCard).join('')}</div>` : ''}
      <div class="channel-add">${Object.entries(KINDS).map(([k, v]) => `<button type="button" data-channel-add="${k}">${v.button}</button>`).join('')}</div>
      <p>Phones: pick <b>Phones (Stratum app)</b> in a rule. Each person opens <b>/app</b> on their phone and turns alerts on; the QR code is under <button type="button" class="link" data-phone-app>Your account</button>.</p>
      <h2>Notification rules</h2><p>Choose a rule to pick where its alerts go for each site.</p>
      <div class="op-grid">${Object.entries(RULES).filter(([kind]) => kind !== 'calls' || accessible('calls') || data.rules.some(r => r.kind === 'calls' && r.channels.length)).map(([kind, name]) => {
        const on = data.rules.filter(r => r.kind === kind && r.channels.length && (!site || r.site === site));
        return `<button data-rule="${kind}">${icon('pulse')}<b>${name}</b><span>${site ? esc(on[0]?.channels.map(named).join(' · ') || 'Off') : on.length ? plural(on.length, 'site') + ' on' : 'Off'}</span></button>`
      }).join('')}</div>
      <div class="op-row mail-head"><h2>Maintenance windows</h2><button type="button" data-window-add>Add window</button></div>
      <p>Mute alerts while you work. Anything still down when a window is over raises its alert then, after one more check (about ${Math.round(data.settle / 60)} minutes).</p>
      ${windows.map(windowRow).join('') || '<p>None planned.</p>'}
      <h2>Delivery history</h2>${events.map(r => `<article class="op-row"><b>${esc(r.site)} · ${esc(r.message)}</b><span>${date(r.stamp)} · ${esc(outcome(r, named))}</span>${r.problem && r.outcome !== 'sent' ? `<small class="removed">${esc(r.problem)}</small>` : ''}</article>`).join('') || '<p>No alerts yet.</p>'}</div>`;
    for (const b of root.querySelectorAll('[data-rule]')) b.onclick = () => rulePanel(b.dataset.rule, data, sites, site);
    adviceView.mount();
    root.querySelector('[data-phone-app]').onclick = () => navigate('account');
    const find = b => data.channels.find(c => c.id === b.closest('[data-channel]').dataset.channel);
    for (const b of root.querySelectorAll('[data-channel-add]')) b.onclick = () => channelPanel(b.dataset.channelAdd, null, sites);
    for (const b of root.querySelectorAll('[data-channel-edit]')) b.onclick = () => { const c = find(b); channelPanel(c.kind, c, sites) };
    for (const b of root.querySelectorAll('[data-channel-remove]')) b.onclick = async () => {
      const c = find(b);
      if (!confirm(`Remove ${c.name}? Rules that use it stop sending there.`)) return;
      try { await api(`alerts/channels/${c.id}/remove`, {}); refresh() } catch (e) { complain(e) }
    };
    for (const b of root.querySelectorAll('[data-channel-test]')) b.onclick = async () => {
      const c = find(b), note = b.closest('article').querySelector('[role=status]');
      if (c.kind === 'pagerduty' && !confirm('This opens a test incident and resolves it right away. Whoever is on call may be notified. Send it?')) return;
      b.disabled = true; note.textContent = 'Sending…';
      try {
        const r = await api(`alerts/channels/${c.id}/test`, {});
        if (r.sent) { note.textContent = `Sent. Check ${KINDS[c.kind].name}.`; b.disabled = false } else showOperation()
      } catch (e) { note.textContent = e.message; b.disabled = false }
    };
    const pick = b => data.maintenance.find(w => w.id === b.closest('[data-window]').dataset.window);
    root.querySelector('[data-window-add]').onclick = () => windowPanel(null, sites, site).catch(complain);
    for (const b of root.querySelectorAll('[data-window-edit]')) b.onclick = () => windowPanel(pick(b), sites, site).catch(complain);
    for (const b of root.querySelectorAll('[data-window-end]')) b.onclick = async () => {
      try { await api(`alerts/maintenance/${pick(b).id}/end`, {}); refresh() } catch (e) { complain(e) }
    };
    for (const b of root.querySelectorAll('[data-window-remove]')) b.onclick = async () => {
      const w = pick(b);
      if (w.state !== 'ended' && !confirm(`Delete ${w.name}?`)) return;
      try { await api(`alerts/maintenance/${w.id}/remove`, {}); refresh() } catch (e) { complain(e) }
    };
    if (mail) bindMail(root, mail);
  };

  const outcome = (r, named) => r.outcome === 'muted' ? 'Muted by maintenance'
    : `${named(r.channel)} · ${({queued:r.attempts ? 'will retry' : 'waiting', sent:'sent', failed:'not delivered', cancelled:'cancelled'})[r.outcome] || r.outcome}${r.attempts > 1 ? ` · ${r.attempts} attempts` : ''}`;

  function channelCard(c) {
    const bad = c.problem, badge = bad ? ['error','Failing'] : c.delivered ? ['online','Working'] : ['pending','Not tested'];
    return `<article class="mail-card" data-channel="${esc(c.id)}"><header><b>${esc(c.name)}</b><span class="badge ${badge[0]}">${badge[1]}</span></header>
      <p class="mail-from"><b>${KINDS[c.kind].name}</b><small>${esc(c.hint)}</small><small>${c.site ? esc(c.site) + ' only' : 'All sites'}${c.delivered ? ` · last sent ${date(c.delivered)}` : ''}</small></p>
      ${bad ? `<p class="alert">${esc(bad)}</p>` : ''}
      ${c.editable ? '<div class="mail-actions"><button type="button" data-channel-test>Send test</button><button type="button" data-channel-edit>Change</button><button type="button" data-channel-remove>Remove</button></div>' : '<small>Managed by organization administrators</small>'}
      <small role="status"></small></article>`;
  }

  function channelPanel(kind, c, sites) {
    const k = KINDS[kind];
    const where = c ? `<p>${c.site ? 'For ' + esc(c.site) : 'For all sites'}</p>`
      : currentUser.scope ? `<input type="hidden" name="site" value="${esc(currentUser.scope)}">`
      : `<label>Can be used by<select name="site">${options([['', 'All sites'], ...sites.map(s => [s.name, s.name + ' only'])], '')}</select></label>`;
    const secret = kind === 'pagerduty'
      ? `<label>Integration key<input name="key" autocomplete="off" maxlength="100" ${c ? 'placeholder="Saved. Leave blank to keep"' : 'required'}></label>
        <label>PagerDuty region<select name="region">${options([['us', 'United States'], ['eu', 'Europe']], 'us')}</select></label>`
      : `<label>${k.label}<input name="url" type="url" autocomplete="off" maxlength="2000" placeholder="${c ? 'Saved. Leave blank to keep' : esc(k.hint)}" ${c ? '' : 'required'}></label>`;
    const f = panel(c ? `Change ${c.name}` : `Add ${k.name}`, `<div class="mail-steps">${k.steps}</div>
      <label>Name<input name="name" maxlength="80" required value="${esc(c?.name || '')}" placeholder="Network team"></label>${secret}${where}` + action('Save channel', true), async v => {
      const r = await api('alerts/channels', {id:c?.id || '', kind, name:v.name, url:v.url || '', key:v.key || '', region:v.region || 'us', site:c ? '' : v.site || ''});
      if (!r.signing_secret) return refresh();
      showOperation();
      panel('Signing secret', `<p>Copy it now. Stratum does not show it again.</p><p><code class="signing">${esc(r.signing_secret)}</code></p>
        <p>Each request carries <code>X-Stratum-Timestamp</code> and <code>X-Stratum-Signature</code>: <code>sha256=</code> and the HMAC-SHA256 of the timestamp, a dot and the body.</p>` + action('Done', true), async () => $('guide').close());
    });
    if (kind === 'pagerduty' && c) {
      // The region belongs to the key, so it only changes together with it.
      const sync = () => { f.elements.region.closest('label').hidden = !f.elements.key.value };
      f.elements.key.oninput = sync; sync();
    }
  }

  function rulePanel(kind, data, sites, site) {
    const f = panel(RULES[kind], field('site', 'Site', sites.map(s => s.name), site) + '<div data-choices></div><p>Clear every box to turn this rule off.</p>' + action('Save rule', true), async v => {
      await api('alerts', {site:v.site, kind, channels:new FormData(f).getAll('channel')});
      refresh();
    });
    const select = () => {
      const name = f.elements.site.value;
      const on = data.rules.find(r => r.site === name && r.kind === kind)?.channels || [];
      const list = [['push', 'Phones (Stratum app)'], ['email', 'Email'], ...data.channels.filter(c => !c.site || c.site === name).map(c => ['ch:' + c.id, `${c.name} (${KINDS[c.kind].name})`])];
      // Destinations from STRATUM_ALERT_ROUTES stay available where a rule already uses them.
      for (const [token, label] of [['teams', 'Teams, set up on the server'], ['webhook', 'Webhook, set up on the server']]) if (data.rules.some(r => r.channels.includes(token))) list.push([token, label]);
      f.querySelector('[data-choices]').innerHTML = list.map(([token, label]) => `<label class="inline"><input name="channel" type="checkbox" value="${esc(token)}" ${on.includes(token) ? 'checked' : ''}> ${esc(label)}</label>`).join('')
        + (data.channels.length ? '' : '<p>Add Teams, Slack, PagerDuty or a webhook under Alert channels to see it here.</p>');
    };
    f.elements.site.onchange = select; select();
  }

  const covers = w => {
    const list = w.devices.length ? w.devices.map(d => d.name) : w.sites;
    return list.slice(0, 3).join(', ') + (list.length > 3 ? ` and ${list.length - 3} more` : '');
  };
  const pattern = w => w.repeats === 'weekly' ? (w.days.length === 7 ? 'Every day' : 'Every ' + w.days.map(d => DAYS[d]).join(', '))
    : w.repeats === 'monthly' ? `${WEEKS.find(x => x[0] === String(w.week))[1]} ${DAYS[w.days[0]]} of the month` : '';
  function windowRow(w) {
    const badge = {active:['pending','Muting now'], planned:['online','Planned'], ended:['muted','Ended']}[w.state];
    const when = w.state === 'ended' ? (w.repeats === 'once' ? `${date(w.start)} to ${date(w.end)}` : `Last day ${w.until}`) : `${w.repeats === 'once' ? '' : 'Next: '}${date(w.start)} to ${date(w.end)}`;
    const repeat = w.repeats === 'once' ? '' : `${pattern(w)} at ${w.time} (${w.timezone.replaceAll('_', ' ')}), ${length(w.minutes)}${w.until ? `, until ${w.until}` : ''}`;
    return `<article class="op-row window-row" data-window="${esc(w.id)}"><div><b>${esc(w.name)}</b> <span class="badge ${badge[0]}">${badge[1]}</span>
      <small>${esc(covers(w))}</small><small>${w.state === 'active' && w.repeats !== 'once' ? 'Until ' + date(w.end) : when}</small>${repeat ? `<small>${esc(repeat)}</small>` : ''}</div>
      ${w.editable ? `<div class="mail-actions">${w.state === 'active' ? '<button type="button" data-window-end>End now</button>' : ''}<button type="button" data-window-edit>${w.state === 'ended' ? 'Plan again' : 'Change'}</button>${w.state === 'active' ? '' : '<button type="button" data-window-remove>Delete</button>'}</div>` : '<small>Managed by organization administrators</small>'}</article>`;
  }

  async function windowPanel(w, sites, site) {
    const zones = await api('timezones').catch(() => []);
    const names = Array.isArray(zones) ? zones : zones.timezones || [];
    const local = Intl.DateTimeFormat().resolvedOptions().timeZone;
    const known = name => name && names.includes(name) ? name : '';
    const zone = known(w?.timezone) || known(locations.find(s => s.name === (site || sites[0].name))?.timezone) || known(local) || 'UTC';
    const devices = scoped().filter(d => sites.some(s => s.name === d.site));
    const chosen = new Set(w ? w.devices.map(d => d.id) : []);
    const picked = new Set(w ? w.sites : site || sites.length === 1 ? [sites[0].name] : []);
    const lengths = [...new Set([...LENGTHS, w?.minutes || 120])].sort((a, b) => a - b);
    const ended = w?.state === 'ended';
    const f = panel(w ? (ended ? 'Plan again' : 'Change window') : 'Add maintenance window', `
      <label>Name<input name="name" maxlength="120" required value="${esc(w?.name || '')}" placeholder="Core switch upgrade"></label>
      <label>Mute<select name="cover">${options([['sites', 'Everything at a site'], ['devices', 'Only some devices']], chosen.size ? 'devices' : 'sites')}</select></label>
      <div class="mute-list" data-pick="sites">${sites.map(s => `<label class="inline"><input type="checkbox" name="sites" value="${esc(s.name)}" ${picked.has(s.name) ? 'checked' : ''}> ${esc(s.name)}</label>`).join('')}</div>
      <div data-pick="devices"><input type="search" placeholder="Search devices" aria-label="Search devices" data-filter>
        <div class="mute-list">${devices.map(d => `<label class="inline"><input type="checkbox" name="devices" value="${esc(d.id)}" ${chosen.has(d.id) ? 'checked' : ''}> ${esc(d.name)} <small>${esc(d.site)}</small></label>`).join('') || '<p>No devices here yet.</p>'}</div></div>
      <label>When<select name="when">${options([['now', 'Start now'], ['once', 'Once, at a set time'], ['weekly', 'Every week'], ['monthly', 'Every month']], w && !ended ? w.repeats : 'now')}</select></label>
      <div class="pick-days" data-when="weekly">${DAYS.map((d, i) => `<label class="inline"><input type="checkbox" name="days" value="${i}" ${w?.repeats === 'weekly' && w.days.includes(i) ? 'checked' : ''}> ${d.slice(0, 3)}</label>`).join('')}</div>
      <div class="mail-row" data-when="monthly"><label>Week<select name="week">${options(WEEKS, String(w?.week || 1))}</select></label><label>Day<select name="day">${options(DAYS.map((d, i) => [String(i), d]), String(w?.repeats === 'monthly' ? w.days[0] : 1))}</select></label></div>
      <div class="mail-row" data-when="once weekly monthly"><label><span data-first>Date</span><input type="date" name="date" value="${w && !ended ? esc(w.date) : ''}"></label><label>Start time<input type="time" name="time" value="${esc(w?.time || '')}"></label></div>
      <label>Lasts<select name="minutes">${options(lengths.map(m => [String(m), length(m)]), String(w?.minutes || 120))}</select></label>
      <label data-when="weekly monthly">Last day (optional)<input type="date" name="until" value="${esc(w?.until || '')}"></label>
      <label data-when="once weekly monthly">Time zone<select name="timezone">${options((names.length ? names : [zone]).map(n => [n, n.replaceAll('_', ' ')]), zone)}</select></label>
      ` + action(w ? 'Save window' : 'Add window', true), async v => {
      const data = new FormData(f), when = v.when, repeating = when === 'weekly' || when === 'monthly';
      await api('alerts/maintenance', {id:w && !ended ? w.id : '', name:v.name, minutes:Number(v.minutes),
        sites:v.cover === 'sites' ? data.getAll('sites') : [], devices:v.cover === 'devices' ? data.getAll('devices') : [],
        repeats:repeating ? when : 'once', date:when === 'now' ? '' : v.date || '', time:when === 'now' ? '' : v.time || '', timezone:v.timezone,
        days:when === 'weekly' ? data.getAll('days').map(Number) : when === 'monthly' ? [Number(v.day)] : [], week:when === 'monthly' ? Number(v.week) : 0,
        until:repeating ? v.until || '' : ''});
      refresh();
    });
    const sync = () => {
      const when = f.elements.when.value;
      for (const el of f.querySelectorAll('[data-pick]')) el.hidden = el.dataset.pick !== f.elements.cover.value;
      for (const el of f.querySelectorAll('[data-when]')) el.hidden = !el.dataset.when.split(' ').includes(when);
      f.elements.time.required = when !== 'now';
      f.elements.date.required = when === 'once';
      f.querySelector('[data-first]').textContent = when === 'once' ? 'Date' : 'First day (optional)';
      for (const o of f.elements.minutes.options) o.hidden = o.disabled = (when === 'weekly' || when === 'monthly') && Number(o.value) > 1440;
      if (f.elements.minutes.selectedOptions[0]?.disabled) f.elements.minutes.value = '120';
    };
    f.elements.cover.onchange = sync; f.elements.when.onchange = sync; sync();
    f.querySelector('[data-filter]').oninput = e => {
      const q = e.target.value.trim().toLowerCase();
      for (const l of f.querySelectorAll('[data-pick=devices] label')) l.hidden = !!q && !l.textContent.toLowerCase().includes(q);
    };
  }
})();
