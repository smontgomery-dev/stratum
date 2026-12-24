'use strict';

// After Replace on a device page: put the old switch's VLANs and ports back on the new
// one and check that every link came back (replacement.py). It continues in the dialog
// of offboard.js and can be closed while it runs: the server does the work.
const replacementView = (() => {
  const esc = escapeText;
  const body = () => $('offboard-body');
  const base = id => 'devices/'+encodeURIComponent(id)+'/replacement';
  const plural = (n, one) => `${formatCount(n)} ${one}${n===1 ? '' : 's'}`;
  let timer = 0, shown = '', picks = {}, links = false, drawn = '';
  const fail = text => { const box = $('offboard-error'); box.hidden = !text; box.textContent = text || '' };
  const live = id => shown === id && $('offboard-dialog').open && body().querySelector('#replacement');
  const results = {
    back:['online','Up'], down:['error','No link'], missing:['error','No such port'],
    neighbor:['partial','Different neighbor'], slower:['partial','Slower']};
  const states = {ok:['online','Set'], same:['online','Already right'], failed:['error','Failed'], held:['partial','Held back'],
    missing:['partial','No match'], todo:['muted','Waiting'], apply:['pending','Setting'], reading:['pending','Reading'], applying:['pending','Setting']};
  const badge = ([tone, text]) => `<span class="badge ${tone}">${text}</span>`;
  const code = lines => `<div class="offboard-code"><pre><code>${esc(lines.join('\n'))}</code></pre><button type="button" data-copy>Copy</button></div>`;
  const list = items => `<ul class="offboard-notes">${items.map(t => `<li>${esc(t)}</li>`).join('')}</ul>`;

  function open(d) {
    clearTimeout(timer);
    shown = d.id; picks = {}; links = false; drawn = '';
    offboardView.open('Replace '+d.name, '<div id="replacement"><p>Loading…</p></div>');
    load(d);
  }
  async function load(d) {
    clearTimeout(timer);
    let v;
    try { v = await api(base(d.id)) }
    catch (err) { if (live(d.id)) { fail(err.message); timer = setTimeout(() => load(d), 10000) } return }
    if (!live(d.id)) return;
    draw(d, v);
    if (v.active) timer = setTimeout(() => load(d), v.state === 'running' ? 1500 : 5000);
  }

  // ---------------------------------------------------------------- the parts

  function units(v) {
    const unit = (label, u, extra) => `<div><small>${label}</small><b>${esc(u.model || 'Unknown model')}</b><span>${esc([u.serial && 'Serial '+u.serial, extra].filter(Boolean).join(' · '))}</span></div>`;
    return `<div class="replace-units">${unit('Old switch', v.old, v.backup ? 'backup of '+date(v.backup) : 'no backup')}${v.new.answered ? unit('New switch', v.new, '') :
      `<div><small>New switch</small><b>${v.new.status === 'error' ? 'Not answering' : 'Waiting for its first poll'}</b><span>${esc(v.new.reason || 'This takes up to two minutes.')}</span></div>`}</div>`;
  }
  function portNotes(v) {
    const rows = v.ports.filter(p => p.state === 'failed' || p.hand.length);
    return rows.length ? `<details ${rows.some(p => p.state === 'failed') ? 'open' : ''} data-keep="hand"><summary>${plural(rows.length,'port')} to look at</summary><ul class="offboard-notes">${rows.map(p =>
      `<li><b>${esc(p.new || p.old)}</b> ${p.note ? esc(p.note) : ''} ${p.hand.length ? 'By hand: '+esc(p.hand.join('; '))+'.' : ''}</li>`).join('')}</ul></details>` : '';
  }
  function unmatched(v) {
    const rows = v.ports.filter(p => p.state === 'missing');
    if (!rows.length) return '';
    return `<details open data-keep="map"><summary>${plural(rows.length,'port')} without a match</summary><p>The new switch has no port with the same name. ${v.free.length ? 'Choose where each one moves to, or leave it out.' : 'It has no free port either, so they are left out.'}</p>
      ${v.free.length ? `<div class="replace-map">${rows.map(p => `<label><span>${esc(p.old)}</span><select data-map="${esc(p.old)}"><option value="">Leave out</option>${v.free.map(n => `<option ${picks[p.old] === n ? 'selected' : ''}>${esc(n)}</option>`).join('')}</select></label>`).join('')}</div>` : `<p>${esc(rows.map(p => p.old).join(', '))}</p>`}</details>`;
  }
  function heldPorts(v) {
    const rows = v.ports.filter(p => p.state === 'held');
    if (!rows.length) return '';
    return `<label class="check replace-held"><input type="checkbox" id="replace-links" ${links ? 'checked' : ''}><span>Also set ${esc(rows.slice(0,6).map(p => p.new).join(', '))}${rows.length > 6 ? ` and ${rows.length-6} more` : ''}
      <small>Stratum may be reaching the new switch through ${rows.length === 1 ? 'this port' : 'these ports'}. ${rows.length === 1 ? 'It is' : 'They are'} set last, but a wrong setting can cut the switch off until someone is at it.</small></span></label>`;
  }
  function linkCheck(v) {
    if (!v.new.answered || !v.had_links) return '';
    const bad = v.check.filter(x => x.result !== 'back'), good = v.check.length-bad.length;
    const facts = x => [x.speed, x.neighbor].filter(Boolean).join(' · ') || '—';
    return `<section class="replace-check"><h3>Links ${badge(bad.length ? ['partial', `${good} of ${v.check.length} back`] : ['online', 'All '+v.check.length+' back'])}</h3>
      ${bad.length ? `<div class="table-scroll"><table><thead><tr><th>Port</th><th>Before</th><th>Now</th></tr></thead><tbody>${bad.map(x =>
        `<tr><td>${esc(x.new || x.old)}${x.new && x.new !== x.old ? `<br><small>was ${esc(x.old)}</small>` : ''}${x.was.description ? `<br><small>${esc(x.was.description)}</small>` : ''}</td><td>${esc(facts(x.was))}</td>
          <td>${badge(results[x.result])}${x.now && ['neighbor','slower'].includes(x.result) ? `<br><small>${esc(facts(x.now))}</small>` : ''}</td></tr>`).join('')}</tbody></table></div>`
        : '<p>Every link the old switch had is up again.</p>'}
      ${v.new.stamp ? `<small>As of ${esc(date(v.new.stamp))}. Updates with each poll.</small>` : ''}</section>`;
  }
  function rest(v) {
    return v.backup ? `<details data-keep="rest" id="replace-rest"><summary>The rest of the configuration</summary><div><p>Loading…</p></div></details>` : '';
  }

  function intro(v) {
    const t = v.tally;
    if (v.state === 'running') return `<p role="status"><b>${v.vlans.state === 'todo' ? 'Creating VLANs' : `Setting ports: ${t.done+t.failed} of ${t.ports-t.left}`}</b></p>
      <progress max="${Math.max(1,t.ports-t.left)}" value="${t.done+t.failed}"></progress><p>You can close this window. Stratum carries on, and Replace on the switch's page opens it again.</p>`;
    if (v.state === 'asked') return '<p><b>Waiting for approval.</b> A second administrator has to approve this under Configuration › Approvals. It starts by itself then.</p>';
    if (v.state === 'paused') return `<p class="approval-warning"><b>Paused.</b> ${esc(v.note)}</p><p>${t.done} of ${plural(t.ports,'port')} done.</p>`;
    if (v.state === 'loaded') return `<p><b>${t.done === t.ports ? `All ${plural(t.ports,'port')} are set as they were.` : `${t.done} of ${plural(t.ports,'port')} are set as they were.`}</b> ${esc(v.note)}</p>`;
    if (!v.sends) return `<p>${v.ports.length ? 'Stratum cannot set ports on this platform. It checks the links below.' : v.backup ? 'Stratum cannot put ports back from this backup. It checks the links below.' : 'There is no backup of the old switch, so its ports cannot be put back. Stratum checks the links below.'}</p>`;
    if (!v.new.answered) return `<p>When the new switch answers, Stratum can put back ${plural(v.vlans.total,'VLAN')} and ${plural(t.ports,'port')} from the backup.</p>`;
    return `<p>Stratum can put back <b>${plural(v.vlans.total,'VLAN')} and ${plural(t.ports-t.left,'port')}</b> from the backup: description, on or off, access or trunk, VLANs, PoE and the other port settings. Each port is read first and checked afterwards.</p>`;
  }

  function draw(d, v) {
    if (!v.active) {
      body().innerHTML = '<div id="replacement"><p>Nothing left to do.</p><div class="actions"><button type="button" class="primary" data-close-offboard>Done</button></div></div>';
      return;
    }
    const key = JSON.stringify([v, links]);
    // Redrawing would close a list somebody is choosing from.
    if (key === drawn || drawn && body().contains(document.activeElement) && document.activeElement.matches('select,input[type=text]')) return;
    drawn = key;
    const opened = new Map([...body().querySelectorAll('details[data-keep]')].map(x => [x.dataset.keep, x.open]));
    const restHtml = $('replace-rest')?.dataset.loaded === v.state ? $('replace-rest').querySelector('div').innerHTML : '';
    const idle = ['ready','paused','loaded'].includes(v.state);
    const left = v.ports.some(p => ['todo','failed','held','missing'].includes(p.state)) || v.vlans.state !== 'done';
    const go = v.sends && v.new.answered && idle && left && !v.blocked;
    body().innerHTML = `<div id="replacement">${units(v)}${intro(v)}
      ${v.blocked && idle ? `<p class="approval-warning">${esc(v.blocked)}</p>` : ''}
      ${v.vlans.note ? `<p class="approval-warning">${esc(v.vlans.note)}</p>` : ''}
      ${v.partial && v.state !== 'running' ? '<p class="approval-warning">This backup is from before Stratum stored which ports are edge ports (PortFast). Check that setting yourself.</p>' : ''}
      ${v.names.length && v.state === 'loaded' ? `<details data-keep="names"><summary>${plural(v.names.length,'VLAN name')} to set by hand</summary>${list(v.names)}</details>` : ''}
      ${v.sends && idle && v.new.answered ? unmatched(v)+heldPorts(v) : ''}${v.state !== 'ready' ? portNotes(v) : ''}
      ${v.lines.length ? `<details data-keep="lines"><summary>Configuration lines</summary><p>What this amounts to on a new switch. Only settings that differ are sent.</p>${code(v.lines)}</details>` : ''}
      ${v.state !== 'ready' && v.ports.length ? `<details data-keep="ports"><summary>Each port</summary><ul class="replace-ports">${v.ports.map(p => `<li><span>${esc(p.new || p.old)}${p.new && p.new !== p.old ? ` <small>was ${esc(p.old)}</small>` : ''}</span>${badge(states[p.state])}</li>`).join('')}</ul></details>` : ''}
      ${linkCheck(v)}${v.state !== 'running' && v.new.answered ? rest(v) : ''}
      ${go && v.approval ? '<label>Reason for the approver · optional <input type="text" id="replace-reason" maxlength="300"></label>' : ''}
      <div class="actions">${v.state === 'running' ? '<button type="button" id="replace-pause">Pause</button>' : ''}
        ${idle ? '<button type="button" id="replace-finish">Finish</button>' : ''}
        ${go ? `<button type="button" class="primary" id="replace-start">${v.approval ? 'Send for approval' : v.state === 'ready' ? 'Put ports back' : v.state === 'paused' ? 'Continue' : 'Try the rest again'}</button>`
          : '<button type="button" class="primary" data-close-offboard>Close</button>'}</div></div>`;
    for (const x of body().querySelectorAll('details[data-keep]')) if (opened.has(x.dataset.keep)) x.open = opened.get(x.dataset.keep);
    const post = async (button, path, data={}) => {
      button.disabled = true; fail();
      try {
        const next = await api(base(d.id)+path, data);
        drawn = '';
        draw(d, next);
        clearTimeout(timer);
        if (next.active) timer = setTimeout(() => load(d), 1000);
        else { status(d); sync() }
      } catch (err) { fail(err.message); button.disabled = false }
    };
    for (const s of body().querySelectorAll('[data-map]')) s.onchange = () => { picks[s.dataset.map] = s.value; s.blur() };
    if ($('replace-links')) $('replace-links').onchange = e => { links = e.target.checked };
    if ($('replace-start')) $('replace-start').onclick = e => {
      const map = Object.fromEntries(Object.entries(picks).filter(([k, n]) => n && v.ports.some(p => p.old === k && p.state === 'missing')));
      post(e.target, '/start', {map, links, reason:$('replace-reason')?.value || ''});
    };
    if ($('replace-pause')) $('replace-pause').onclick = e => post(e.target, '/pause');
    if ($('replace-finish')) $('replace-finish').onclick = e => {
      const down = v.check.filter(x => x.result !== 'back').length;
      const undone = v.sends && v.tally.done < v.tally.ports;
      if ((down || undone || !v.new.answered) && !confirm('Finish anyway? '+[undone && `${v.tally.ports-v.tally.done} ports are not set`, down && `${down} links are not as they were`, !v.new.answered && 'the new switch has not answered yet'].filter(Boolean).join(', ')+'. The link check closes and cannot be opened again.')) return;
      post(e.target, '/finish');
    };
    const box = $('replace-rest');
    if (box) {
      const target = box.querySelector('div');
      if (restHtml) { target.innerHTML = restHtml; box.dataset.loaded = v.state }
      const fill = async () => {
        if (!box.open || box.dataset.loaded === v.state) return;
        try {
          const r = await api(base(d.id)+'/rest');
          if (!box.isConnected) return;
          target.innerHTML = !r.ready ? '<p>Stratum compares the new switch with the old backup once it has a backup of the new one. That comes with one of the next polls.</p>'
            : `<p>Addresses, routing, port-channels, users and passwords are never sent. ${r.supported ? r.lines.length ? 'These lines make up the difference to the old backup.' : 'Nothing else differs from the old backup.' : ''}</p>
              ${r.lines.length ? code(r.lines) : ''}${r.manual.length ? '<h4>By hand</h4>'+list(r.manual) : ''}${r.lines.length || !r.supported ? list(r.notes) : ''}`;
          if (r.ready) box.dataset.loaded = v.state;
          const b = document.createElement('button');
          b.type = 'button'; b.textContent = 'Open Config backups';
          b.dataset.backups = '';
          target.append(b);
        } catch (err) { target.textContent = err.message }
      };
      box.ontoggle = fill;
      target.onclick = e => { if (e.target.closest('[data-backups]')) { $('offboard-dialog').close(); $('detail').close(); backupsView.open(d.id) } };
      fill();
    }
  }

  // ---------------------------------------------------------------- device page

  // One line on the device page while a replacement is open.
  async function status(d) {
    const box = $('replace-state');
    box.hidden = true;
    if (!admin || d.parent || isController(d) || preview()) return;
    let v;
    try { v = await api(base(d.id)) } catch { return }
    if (selected !== d.id || !v?.active) return;
    const t = v.tally, down = v.check.filter(x => x.result !== 'back').length;
    const text = v.state === 'running' ? `Putting ports back: ${t.done+t.failed} of ${t.ports-t.left}.` : v.state === 'asked' ? 'Putting ports back waits for approval.'
      : v.state === 'paused' ? 'Putting ports back is paused.' : !v.new.answered ? 'Hardware replaced. Waiting for the new switch.'
      : v.state === 'ready' && v.sends ? 'Hardware replaced. Its ports are not put back yet.' : down ? `Hardware replaced. ${plural(down,'link')} not back yet.` : 'Hardware replaced. All links are back.';
    box.innerHTML = `<span>${esc(text)}</span> <button type="button">Open</button>`;
    box.querySelector('button').onclick = () => open(d);
    box.hidden = false;
  }
  // Replace on the device page: carry on with an open one, or start a new swap.
  async function begin(d) {
    let v = null;
    try { v = await api(base(d.id)) } catch { /* The swap dialog reports what is wrong. */ }
    if (v?.active) open(d); else offboardView.replace(d);
  }
  return {open, status, begin};
})();
