'use strict';

// Security › Firewall rules (firewall_rules.py): FortiGate policies that nothing uses,
// that an earlier rule hides, or that let too much through. This page only reads them: the
// commands are for an administrator to run, and a firewall whose changes are allowed
// (firewallsetup.js) opens there.
const firewallRulesView = (() => {
  const {esc, panel, action} = opUI;
  const state = {show:'clean', kind:'', days:90, firewall:'', q:'', note:'', kept:false, limit:50};
  const plural = (n, one, many = one + 's') => `${formatCount(n)} ${n === 1 ? one : many}`;
  const again = () => { $('operations-view').ruleKey = null; return showOperation() };
  const days = seconds => { const n = Math.floor(seconds / 86400); return n < 1 ? 'less than a day' : plural(n, 'day') };
  const kinds = {hidden:'Hidden', open:'Too open', unused:'Unused', disabled:'Switched off'};
  const tones = {high:'error', medium:'partial', low:'muted'};
  const label = r => r.name ? `${r.name} (ID ${r.id})` : `Rule ID ${r.id}`;
  const list = (names, none = 'none') => names.length ? names.slice(0, 4).join(', ') + (names.length > 4 ? ` and ${formatCount(names.length - 4)} more` : '') : none;
  const not = (r, ends, text) => ends.some(e => r.negated.includes(e)) ? 'everything except ' + text : text;
  const source = r => not(r, ['src','src6','isdb_src','isdb_src6'], list(r.source.map(plain)));
  const target = r => not(r, ['dst','dst6','isdb_dst','isdb_dst6'], list(r.target.map(plain)));
  const service = r => r.service.length ? not(r, ['service'], list(r.service)) : 'set by the internet service';
  // Internet services arrive as "name:Microsoft-Office365".
  const plain = name => name.replace(/^(?:name|id|group|custom|custom-group|fortiguard|dynamic):/, '');
  const verb = {accept:'Allow', deny:'Block', other:'IPsec'};

  // ------------------------------------------------------------ findings in words

  const other = by => by ? (by.name ? `${by.name} (ID ${by.id})` : `rule ID ${by.id}`) : 'an earlier rule';
  function words(f, r) {
    if (f.kind === 'hidden') {
      if (f.same) return [`<b>${esc(other(f.by))}</b> comes first and already ${r.action === 'deny' ? 'blocks' : 'allows'} everything this rule does, so this rule never does anything.`,
        `Switch it off. Check first that ${other(f.by)} has the security profiles and logging you want, because those are the ones in use.`];
      return r.action === 'deny'
        ? [`This rule should block traffic, but <b>${esc(other(f.by))}</b> comes first and allows all of it. Nothing is blocked here.`, `If the traffic must be blocked, move this rule above ${other(f.by)}. If not, switch it off.`]
        : [`This rule should allow traffic, but <b>${esc(other(f.by))}</b> comes first and blocks all of it.`, `If the traffic is needed, move this rule above ${other(f.by)}. If not, switch it off.`];
    }
    if (f.kind === 'open') return {
      internet_all:['Anyone on the internet can reach the destination on all ports.', 'Limit the service to the ports you publish and the source to the addresses that need it, or use a VPN instead.'],
      internet_risky:[`Anyone on the internet can reach ${esc(f.ports.join(', '))}. Attackers scan for ${f.ports.length === 1 ? 'this' : 'these'} all the time.`, 'Use a VPN for this access, or limit the source to the addresses that need it.'],
      internet_anywhere:['Anyone on the internet may use this service to every address behind the firewall.', 'Set the destination to the one server that offers it.'],
      internal:['Every device on one side can reach everything on the other side, on all ports. The firewall does not separate these networks.', 'Look at what uses the rule in the traffic log, then allow only those services and addresses.'],
      outbound:['Every device can use every port to the internet. This is common and often fine.', 'To tighten it, allow only what is needed, such as web, DNS and mail, or limit the source to your own networks.'],
    }[f.why];
    if (f.kind === 'unused') return [f.used ? `Last used ${esc(day(f.used))}. Nothing has matched this rule for ${days(f.idle)}.` : `Nothing has matched this rule in the ${days(f.idle)} Stratum has watched it.`,
      r.action === 'deny' ? 'A block that has nothing to block can still be there for a reason. Switch it off only if you know it is not needed.' : 'Switch it off, wait a month, then delete it. Think of things that run rarely, such as a yearly job or a backup line.'];
    return [f.since ? `This rule is switched off, since ${esc(day(f.since))} or earlier.` : 'This rule is switched off.', 'Delete it if nobody needs it back.'];
  }
  function card(r, many) {
    const worst = r.findings[0]?.severity || 'low', body = r.findings.map(f => [f, words(f, r)]);
    const where = [many ? `${r.firewall}${$('site').value ? '' : ', ' + r.site}` : '', r.vdom ? `VDOM ${r.vdom}` : ''].filter(Boolean).join(' · ');
    return `<article class="ip-conflict fwr-card ${worst}"><div>${icon('warning')}<span><strong>${esc(label(r))}</strong> ${r.findings.map(f => `<span class="badge ${tones[f.severity]}">${kinds[f.kind]}</span>`).join(' ')}${where ? ` <small>${esc(where)}</small>` : ''}
      <small class="fwr-path">${esc(verb[r.action])} · ${esc(list(r.from))} → ${esc(list(r.to))} · ${esc(source(r))} → ${esc(target(r))} · ${esc(service(r))}</small>
      ${r.comment ? `<small class="fwr-path">Comment: ${esc(r.comment)}</small>` : ''}
      ${body.map(([f, [why, fix]]) => `<p>${why}</p><p><b>What to do:</b> ${esc(fix)} <button type="button" class="link" data-keep="${esc(r.key)}" data-on="${esc(r.device)}" data-kind="${f.kind}">Keep as it is</button></p>`).join('')}</span></div>
      <span class="lan-actions">${r.commands && r.findings.some(f => f.kind !== 'open') ? `<button type="button" data-off="${esc(r.key)}" data-on="${esc(r.device)}">${r.config ? 'Change this rule' : 'How to switch it off'}</button>` : ''}</span></article>`;
  }

  // ------------------------------------------------------------ how reading goes

  function reading(f) {
    const help = 'On the FortiGate, open System > Admin Profiles and give the profile of Stratum\'s REST API administrator Read on Firewall.';
    const why = {
      no_key:['partial', 'Needs a token', 'Stratum reads rules over the REST API. Add a FortiOS REST API token: open the firewall on Devices and choose Edit. Its profile needs Read on Firewall.'],
      denied:['error', 'Not allowed', `The token may not read firewall rules. ${help}`],
      untrusted:['partial', 'Certificate not trusted', 'Open the firewall, then compare and trust its certificate. The token was not sent.'],
      changed:['error', 'Certificate changed', 'The certificate is not the one that was trusted, so the token was not sent.'],
      unreachable:['error', 'Not reached', 'The firewall did not answer on its HTTPS management port.'],
      unavailable:['error', 'No rules', 'The firewall answered, but gave no list of rules.'],
    }[f.state];
    const last = f.read ? ` The rules below were read ${ago(f.read)} ago.` : '';
    if (why) return [why[0], why[1], why[2] + last];
    if (!f.state) return ['stale', 'Waiting', 'Not read yet. If this stays for an hour, update the Stratum Sensor.'];
    if (!f.fresh) return ['stale', 'Not read lately', last.trim()];
    if (!f.counted) return ['partial', 'No counters', `The rules were read, but not how often they are used, so unused rules cannot be found. ${help}`];
    return ['online', 'Read', `${plural(f.rules, 'rule')}, ${formatCount(f.on)} switched on. Read ${ago(f.read)} ago.`];
  }
  function firewalls(data) {
    return `<section class="panel"><div class="panel-title"><h2>Firewalls</h2></div><ul class="vpnc-firewalls fwr-firewalls">${data.firewalls.map(f => {
      const [tone, word, why] = reading(f);
      const notes = [f.waiting ? `${plural(f.waiting, 'rule has', 'rules have')} no use so far. Stratum has not watched ${f.waiting === 1 ? 'it' : 'them'} for ${data.days} days yet.` : '',
        f.policy_mode.length ? `${f.policy_mode.length === 1 ? 'VDOM ' + f.policy_mode[0] + ' uses' : 'VDOMs ' + f.policy_mode.join(', ') + ' use'} policy-based mode, which Stratum does not compare.` : '',
        f.complete ? '' : 'Only the first 5,000 rules were read.'].filter(Boolean).join(' ');
      return `<li>${firewallVendors.badge('fortigate')}<span class="vpnc-name"><button type="button" class="link" data-device="${esc(f.id)}">${esc(f.name)}</button>${$('site').value ? '' : `<small>${esc(f.site)}</small>`}</span>
        <span>${f.rules ? `<button type="button" class="link" data-list="${esc(f.id)}">All rules</button>` : ''}</span><span class="vpnc-state"><span class="badge ${tone}">${word}</span><small>${esc(why)}${notes ? ' ' + esc(notes) : ''}</small></span></li>`;
    }).join('')}</ul></section>`;
  }

  // ------------------------------------------------------------ the page

  const segmented = (items, chosen, name, title) => `<div class="segmented" role="group" aria-label="${title}">${items.map(([k, t]) => `<button type="button" data-${name}="${k}" aria-pressed="${k === chosen}">${t}</button>`).join('')}</div>`;
  const period = data => `<label class="fwr-days">Unused for <select name="days">${opUI.options(data.periods.map(n => [String(n), n === 365 ? '1 year' : `${n} days`]), String(state.days))}</select></label>`;

  function clean(data) {
    const many = data.firewalls.length > 1, tile = (k, text, tone) => `<button type="button" class="metric fwr-tile ${tone}" data-pick="${k}" aria-pressed="${state.kind === k}"><span>${text}</span><strong>${formatCount(data.counts[k])}</strong></button>`;
    const live = data.rules.filter(r => r.findings.length && (!state.kind || r.findings.some(f => f.kind === state.kind)));
    const kept = data.rules.flatMap(r => r.kept.map(f => ({...f, rule:r}))), shown = live.slice(0, state.limit), read = data.firewalls.some(f => f.rules);
    const empty = !read ? 'No rules have been read yet. See the firewalls below.' : state.kind ? 'Nothing of this kind.' : 'Nothing to clean up was found.';
    return `<section class="panel"><div class="wclient-stats">${tile('hidden', 'Hidden by another rule', data.counts.hidden ? 'weak' : '')}${tile('open', 'Too open', data.counts.open ? 'weak' : '')}${tile('unused', 'Unused', data.counts.unused ? 'weak' : '')}${tile('disabled', 'Switched off', '')}</div>
      ${state.note ? `<p class="wclient-meta" role="alert">${esc(state.note)}</p>` : ''}
      ${shown.length ? shown.map(r => card(r, many)).join('') : `<p class="wclient-meta">${empty}</p>`}
      ${live.length > shown.length ? `<p class="wclient-meta"><button type="button" class="link" data-more>Show more</button> ${formatCount(shown.length)} of ${formatCount(live.length)} rules are shown.</p>` : ''}
      ${kept.length ? `<details class="ip-group" data-group ${state.kept ? 'open' : ''}><summary>Kept as they are <b>${formatCount(kept.length)}</b></summary><ul class="fwr-kept">${kept.map(f => `<li><span><b>${esc(label(f.rule))}</b> ${kinds[f.kind]}<small>${esc(f.actor)}, ${esc(day(f.stamp))}${f.note ? `: ${esc(f.note)}` : ''}</small></span><button type="button" data-review="${esc(f.rule.key)}" data-on="${esc(f.rule.device)}" data-kind="${f.kind}">Show again</button></li>`).join('')}</ul></details>` : ''}</section>`;
  }
  function used(r) {
    if (r.used) return `<span title="${esc(date(r.used))}">${ago(r.used)} ago</span>`;
    return r.idle == null ? '—' : `Never seen<small class="port-sub">watched for ${days(r.idle)}</small>`;
  }
  function every(data, all) {
    const find = state.q.trim().toLowerCase();
    const fits = r => !find || [r.name, String(r.id), r.comment, r.vdom, ...r.from, ...r.to, ...r.source, ...r.target, ...r.service, ...r.who].some(v => v && v.toLowerCase().includes(find));
    const rows = all.rules.filter(fits), shown = rows.slice(0, state.limit);
    const choices = data.firewalls.filter(f => f.rules).map(f => [f.id, f.name]);
    return `<section class="panel"><div class="panel-title"><h2>${esc(all.firewall.name)}</h2><span class="muted">${plural(rows.length, 'rule')}</span></div>
      <form class="fwr-find" role="search">${choices.length > 1 ? `<label>Firewall <select name="firewall">${opUI.options(choices, state.firewall)}</select></label>` : ''}<input type="search" name="q" maxlength="80" aria-label="Search rules" placeholder="Name, address, interface or service" value="${esc(state.q)}"><button type="submit">${icon('search')}Search</button></form>
      ${shown.length ? `<div class="ip-table fwr-table">${table(['Rule', 'From and to', 'Source', 'Destination', 'Service', 'Action', 'Last used'], shown.map(r => [
        `${esc(r.name || 'No name')}<small class="port-sub">ID ${r.id}, position ${r.place}${r.vdom ? `, ${esc(r.vdom)}` : ''}</small>${r.findings.length ? `<small class="port-sub">${r.findings.map(f => `<span class="badge ${tones[f.severity]}">${kinds[f.kind]}</span>`).join(' ')}</small>` : ''}`, `${esc(list(r.from))} → ${esc(list(r.to))}`,
        esc(source(r)) + (r.who.length ? `<small class="port-sub">Users: ${esc(list(r.who))}</small>` : ''), esc(target(r)), esc(service(r)), r.enabled ? verb[r.action] : '<span class="muted">Switched off</span>', used(r)]))}</div>` : '<p class="wclient-meta">No rule matches.</p>'}
      ${rows.length > shown.length ? `<p class="wclient-meta"><button type="button" class="link" data-more>Show more</button> ${formatCount(shown.length)} of ${formatCount(rows.length)} rules are shown.</p>` : ''}</section>`;
  }

  function draw(root, data, all) {
    const none = !data.firewalls.length;
    for (const r of data.rules) r.config = data.firewalls.some(f => f.id === r.device && f.config);
    root.innerHTML = `<div class="ipam lan-threats fwr">${none ? `<section class="panel">${empty('shield', 'No FortiGate here yet', 'Add a FortiGate on Devices with a REST API token. Stratum then finds rules nothing uses, rules hidden behind others and rules that are too open.')}</section>`
      : `<div class="fwr-bar">${segmented([['clean', 'To clean up'], ['all', 'All rules']], state.show, 'show', 'View')}${period(data)}</div>${state.show === 'all' && all ? every(data, all) : clean(data)}${firewalls(data)}
      <p class="fwr-foot">${data.firewalls.some(f => f.config) ? 'This page only reads the rules. They change only when an administrator reviews and applies a change, on a firewall where that is allowed.' : 'Stratum only reads the rules. It never changes a firewall.'} “Hidden” means one earlier rule covers a rule completely. Objects such as countries and domain names are compared by name.</p>`}</div>`;
    const rule = b => [...data.rules, ...(all?.rules || [])].find(r => r.key === (b.dataset.off || b.dataset.keep) && r.device === b.dataset.on);
    const on = (query, run) => root.querySelectorAll(query).forEach(b => b.onclick = () => run(b));
    on('[data-show]', b => { state.show = b.dataset.show; state.limit = 50; again() });
    on('[data-pick]', b => { state.kind = state.kind === b.dataset.pick ? '' : b.dataset.pick; state.limit = 50; draw(root, data, all) });
    on('[data-more]', () => { state.limit += 100; draw(root, data, all) });
    on('[data-list]', b => { state.firewall = b.dataset.list; state.show = 'all'; state.limit = 50; again() });
    on('[data-device]', b => inspect(b.dataset.device));
    on('[data-off]', b => commands(rule(b)));
    on('[data-keep]', b => keep(rule(b), b.dataset.kind));
    on('[data-review]', async b => {
      b.disabled = true;
      try { await api(`firewall-rules/${encodeURIComponent(b.dataset.on)}/keep`, {rule:b.dataset.review, kind:b.dataset.kind, keep:false}); state.note = '' } catch (error) { state.note = error.message }
      again();
    });
    root.querySelectorAll('[data-group]').forEach(d => d.ontoggle = () => { state.kept = d.open });
    root.querySelectorAll('select[name=days]').forEach(s => s.onchange = () => { state.days = Number(s.value); again() });
    root.querySelectorAll('select[name=firewall]').forEach(s => s.onchange = () => { state.firewall = s.value; again() });
    root.querySelectorAll('.fwr-find').forEach(f => f.onsubmit = e => { e.preventDefault(); state.q = f.elements.q.value; state.limit = 50; draw(root, data, all) });
  }

  function commands(r) {
    if (r.config) return firewallSetup.open(devices.find(d => d.id === r.device), 'rules', `${r.vdom || 'root'}|${r.id}`);
    const form = panel(`Switch off ${label(r)}`, `<p>Stratum does not change the firewall. Paste these lines into the command line of ${esc(r.firewall)}. The rule stays there and can be switched on again with <span class="mono">set status enable</span>.</p>
      <div class="q-lines"><pre>${esc(r.commands)}</pre></div><button type="button" data-copy>Copy</button>`);
    form.querySelector('[data-copy]').onclick = async e => {
      try { await navigator.clipboard.writeText(r.commands); e.target.textContent = 'Copied' } catch { e.target.textContent = 'Select the text to copy it' }
    };
  }
  function keep(r, kind) {
    panel(`Keep ${label(r)}`, `<p>Stratum stops listing this rule as “${kinds[kind]}”. It lists it again when what the rule matches changes.</p><label>Reason <input name="note" maxlength="200" placeholder="Why it stays, optional"></label>${action('Keep it', true)}`,
      async v => { await api(`firewall-rules/${encodeURIComponent(r.device)}/keep`, {rule:r.key, kind, note:v.note}); $('guide').close(); state.note = ''; again() });
  }

  async function show(root, current) {
    if (preview()) { root.innerHTML = demoOnly('Firewall rules', 'Rules are read from a FortiGate.'); return }
    if (root.querySelector('.fwr-find input') === document.activeElement && document.activeElement) return;
    let data, all = null;
    try {
      data = await api(`firewall-rules?site=${encodeURIComponent($('site').value)}&days=${state.days}`);
      const readable = data.firewalls.filter(f => f.rules);
      if (!readable.some(f => f.id === state.firewall)) state.firewall = readable[0]?.id || '';
      if (state.show === 'all' && state.firewall) all = await api(`firewall-rules/${encodeURIComponent(state.firewall)}?days=${state.days}`);
    } catch (error) {
      if (!current()) return;
      root.innerHTML = `<section class="panel">${empty('warning', 'This page is unavailable', error.message)}</section>`; root.ruleKey = null;
      return;
    }
    if (!current()) return;
    const key = JSON.stringify([state.show, state.days, state.note, $('site').value, {...data, generated:0}, all && {...all, generated:0}]);
    if (key === root.ruleKey && root.children.length) return;
    root.ruleKey = key;
    draw(root, data, all);
  }
  // Every rule to clean up, so that one of them can be found.
  const focus = () => { Object.assign(state, {show:'clean', kind:'', limit:1000}); $('operations-view').ruleKey = null };
  return {page:show, focus};
})();
operationsPages['firewall-rules'] = firewallRulesView.page;
