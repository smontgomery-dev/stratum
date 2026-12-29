'use strict';

// Three things about one Stratum Relay itself: starting it again, its own log (the Logs tab
// of sensor.js) and taking it out of Stratum. The server's half is connector_self.py and
// connector_removal.py. The page draws; nothing here decides whether something is allowed.
const connectorSelf = (() => {
  const esc = escapeText;
  const path = id => 'connectors/'+encodeURIComponent(id);
  const levels = {info:'Everything', warning:'Warnings and errors', error:'Errors only'};
  const badges = {warning:['partial','Warning'], error:['error','Error'], critical:['error','Error']};
  // The parts of the program, as somebody reads them. Others keep the name they have.
  const parts = {connector:'Relay', 'stratum.event':'Relay', 'connector.runtime':'Updates', 'connector.devices':'Devices', 'connector.dhcp':'DHCP/DNS agents', 'stratum.intake':'Logs from devices',
    'stratum.spool':'Kept logs', 'stratum.flows':'Flow records', 'stratum.radius':'RADIUS', 'stratum.dns':'DNS blocking', 'stratum.decoy':'Stratum Deception', computer:'Its computer'};
  const names = {version:'version', mode:'code', runs_as:'runs as', memory_mb:'memory of the program (MB)', open_files:'open files', threads:'threads', computer_memory_free_mb:'free memory (MB)',
    disk_free_mb:'free disk (MB)', computer_up_hours:'computer up for (h)', times:'more times', retry_seconds:'next try in (s)', error:'kind', trouble:'where'};
  const facts = fields => Object.entries(fields).map(([k,v]) => k==='times' ? `came ${v} more times` : `${names[k] || k.replaceAll('_',' ')} ${v}`).join(' · ');

  // ---------------------------------------------------------------- start it again

  const things = {software:'relay software', computer:'whole computer'};
  function told(data) {
    const o = data.restart?.order;
    if (!o || now()-o.changed > 3600) return '';
    const what = things[o.what], words = {
      asked:`Asking it to restart the ${what}…`,
      taken:o.what==='computer' ? 'Its computer restarts. This takes a few minutes.' : 'The relay software restarts. This takes less than a minute.',
      done:`The ${what} was restarted.`}[o.state] || `The ${what} was not restarted. ${o.why || ''}`;
    return `<p class="alert${['asked','taken','done'].includes(o.state) ? ' info' : ''}" id="sensor-order" role="status">${esc(words)} <small>${esc('Asked by '+o.by+', '+date(o.at))}</small></p>`;
  }
  function restart(data, done) {
    const both = data.restart.computer;
    const alone = data.alone ? `It is the only Stratum Relay connected at ${data.site}. Until it is back, the devices there are not read, and what they send in that time can be lost.`
      : `The other Stratum Relay at ${data.site} takes over meanwhile.`;
    editor('Restart '+data.name, alone,
      dropdown('What to restart', 'what', [['software','The relay software, less than a minute'], ...(both ? [['computer','The whole computer, a few minutes']] : [])], 'software')
      + (both ? '<small data-computer hidden>DNS blocking and the other services on this relay stop too until it is back. If it does not come back, somebody has to look at it at the site.</small>'
        : '<small>Only the software can be restarted from here. Restarting the whole computer needs a mini PC or virtual machine that was installed from Stratum’s own image, with its current install.</small>'),
      ({what}) => api(path(data.id)+'/restart', {what}), 'Restart', done);
    const pick = $('editor-fields').querySelector('[name=what]'), more = $('editor-fields').querySelector('[data-computer]');
    if (more) pick.onchange = () => { more.hidden = pick.value !== 'computer' };
  }

  // ------------------------------------------------------------------- its own log

  const fresh = id => ({id, level:'info', search:'', at:'', older:[], more:false});
  let view = fresh('');
  const key = line => line.at+'.'+line.n;
  const query = before => path(view.id)+'/log?'+new URLSearchParams({level:view.level, search:view.search, before});
  async function load(id) {
    if (view.id!==id) view = fresh(id);
    const mine = view, first = await api(query(view.at));
    return mine===view && first ? first : null;
  }
  // Shows the lines up to a moment, for example the start of an outage.
  function before(id, at) { view = {...fresh(id), at:String(at+1)} }

  function rows(first) {
    const seen = new Set(first.lines.map(key));
    const lines = [...first.lines, ...view.older.filter(l => !seen.has(key(l)))];
    const from = lines.length ? lines[lines.length-1].at : 0, marks = view.level==='info' && !view.search ? (first.away || []).flatMap(([a,b]) => [{at:a, mark:'Connection to Stratum lost'}, {at:b, mark:'Connected to Stratum again'}])
      .filter(m => m.at >= from && (!view.at || m.at < Number(view.at))) : [];
    return [...lines.map((line,i) => ({...line, i})), ...marks].sort((a,b) => b.at-a.at || (a.i ?? -1)-(b.i ?? -1));
  }
  function html(first) {
    if (!first) return '';
    const all = rows(first), more = view.older.length ? view.more : first.more;
    const list = all.map(l => {
      if (l.mark) return `<li class="mark"><time>${esc(date(l.at))}</time><span>${esc(l.mark)}</span></li>`;
      const [tone,label] = badges[l.level] || [], extra = facts(l.fields);
      return `<li class="${tone==='error' ? 'bad' : tone ? 'warn' : ''}"><time>${esc(date(l.at))}</time><span>${label ? `<span class="badge ${tone}">${label}</span>` : ''}<small>${esc(parts[l.source] || l.source)}</small><span>${esc(l.text)}</span>${extra ? `<small>${esc(extra)}</small>` : ''}</span></li>`;
    }).join('');
    const nothing = !first.supported ? 'This Stratum Relay does not send its log yet. It starts with its next update.' : view.search || view.level!=='info' ? 'No line matches.' : 'Nothing yet.';
    return `<section class="panel sensor-lines"><div class="panel-title"><h2>Log of this relay</h2><small class="muted">Last ${first.days} days</small>
        <a class="button" href="./${path(view.id)}/log/file" download>${icon('download')}Download</a></div>
      <div class="sensor-line-tools"><select id="line-level" aria-label="Which lines">${Object.entries(levels).map(([k,name]) => `<option value="${k}"${k===view.level ? ' selected' : ''}>${name}</option>`).join('')}</select>
        <input type="search" class="filter" id="line-find" placeholder="Search the log" aria-label="Search the log" value="${esc(view.search)}"></div>
      ${view.at ? `<p class="sensor-note">Lines up to ${esc(date(Number(view.at)-1))}. <button type="button" class="cell-link" data-newest>Show the newest</button></p>` : ''}
      ${list ? `<ol class="sensor-log">${list}</ol>` : `<p class="sensor-note">${nothing}</p>`}
      ${more ? '<p class="sensor-note"><button type="button" data-older>Show older lines</button></p>' : ''}
      <p class="sensor-note">What the relay software says about itself. It keeps this log on its own disk, so lines from an outage or from before a crash arrive once it is connected again. It holds no passwords and nothing that a device sent.</p></section>`;
  }
  // Handles a click or change on the tab. again: draws the page.
  function clicked(target, first, again) {
    if (target.closest('[data-newest]')) { view = {...view, at:'', older:[]}; again(); return true }
    const older = target.closest('[data-older]');
    if (!older) return false;
    const mine = view, all = rows(first).filter(l => !l.mark), last = all[all.length-1];
    older.disabled = true;
    api(query(key(last))).then(next => {
      if (!next || mine!==view) return;
      view.older = [...all, ...next.lines];
      view.more = next.more;
      again();
    }, error => { older.disabled = false; older.textContent = error.message });
    return true;
  }
  let timer;
  function changed(target, again) {
    if (target.id==='line-level') view = {...view, level:target.value, older:[]};
    else if (target.id==='line-find') {
      clearTimeout(timer);
      timer = setTimeout(() => { view = {...view, search:target.value.trim(), older:[]}; again() }, 300);
      return;
    } else return;
    again();
  }

  // ------------------------------------------------------------ take it out of Stratum

  // How to take the program off its computer. Nothing here runs remotely.
  function cleanup(runtime, box) {
    if (box) return `<details><summary>Use or throw away this ${box==='virtual' ? 'virtual machine' : 'mini PC'}</summary><p>${box==='virtual'
      ? 'Delete the virtual machine and its disk at the host.' : 'To use it at a site again, install it again from the USB stick. That erases its disk.'}</p></details>`;
    const steps = runtime==='windows'
      ? '<p>On the site computer open Settings › Apps, find Stratum Site Connector and choose Uninstall.</p>'
      : runtime==='native'
      ? '<p>On the site computer:</p><code>sudo stratum-site uninstall</code>'
      : `<p>Linux or Raspberry Pi:</p><code>sudo stratum-site uninstall</code>
        <p>An install from before that command existed:</p><code>cd /opt/stratum-site &amp;&amp; { [ ! -f site-firewall.sh ] || sudo sh site-firewall.sh remove; } &amp;&amp; sudo docker compose -f compose.connector.yaml down -v --rmi local &amp;&amp; cd / &amp;&amp; sudo rm -rf /opt/stratum-site</code>
        <p>Windows with Docker Desktop (PowerShell as administrator):</p><code>cd $env:ProgramData\\StratumSite; docker compose -f compose.connector.yaml down -v --rmi local; cd \\; Remove-Item -Recurse -Force $env:ProgramData\\StratumSite</code>`;
    return `<details><summary>Remove the software from its computer</summary>${steps}<small>Use the folder you installed into if you changed it.</small></details>`;
  }

  const many = (n, one, more) => n===1 ? one : more.replace('#', formatCount(n));
  async function remove(id, done) {
    const r = await api(path(id)+'/removal');
    if (!r) return;
    const up = r.state==='connected', loses = [];
    if (r.last) {
      if (r.devices) loses.push(`It is the last Stratum Relay at ${r.site}. ${many(r.devices, 'One device', '# devices')} there ${r.devices===1 ? 'is' : 'are'} not read any more.`);
      else loses.push(`It is the last Stratum Relay at ${r.site}.`);
    } else loses.push(`Another Stratum Relay at ${r.site} takes over the reading of devices.`);
    if (r.senders) loses.push(`${many(r.senders, 'One device sends', '# devices send')} logs to ${r.address || 'its address'}. Point ${r.senders===1 ? 'it' : 'them'} to another address.`);
    if (r.agents && r.last) loses.push(`${many(r.agents, 'One DHCP/DNS agent reports', '# DHCP/DNS agents report')} through it.`);
    if (r.replacement) loses.push(`${r.replacement} still takes over its name and settings when it connects.`);
    editor('Remove '+r.name, up ? 'It finishes its work, deletes its key and stops. Then it is gone from Stratum, at the latest after 10 minutes.'
      : `It is offline${r.last_seen ? ' since '+date(r.last_seen) : ''}. It is removed from Stratum now, and its key does not work any more.`,
      `<ul class="removal-list">${loses.map(text => `<li>${esc(text)}</li>`).join('')}<li>Its history, the logs of the devices and the audit log stay.</li></ul>
      ${r.last && r.devices ? dropdown('Afterwards the devices are read by', 'local', [['no','Nobody, until a new relay is added'],['yes','This server itself, if it can reach them']], 'no') : ''}
      ${up ? '<label class="check"><input type="checkbox" name="now"> Remove it at once, without waiting for it</label>' : ''}
      ${r.serial ? `<label class="check"><input type="checkbox" name="block"> It is lost or stolen: never let ${esc(r.serial)} join again</label>` : ''}
      ${r.replacement ? '' : '<small>Do you have another one for this site? Choose Swap under Manage instead. It keeps the name and the settings.</small>'}`,
      v => api(path(id)+'/remove', {now:!!v.now, block:!!v.block, local:v.local==='yes'}), 'Remove', done);
  }

  // Under the list of all of them: what is old, and what is gone.
  function old(data) {
    const rows = data.connectors.filter(c => c.state==='expired' || c.state==='offline' && c.last_seen && now()-c.last_seen > data.old_after);
    const free = (data.waiting || []).filter(w => w.devices);
    const items = [...rows.map(c => `<li><span class="badge stale">${c.state==='expired' ? 'Never came' : 'Offline'}</span><span><b>${esc(c.name)}</b> <small class="muted">${esc(c.site)}</small> ${c.state==='expired' ? 'Its setup code was never used.' : 'Not seen since '+esc(date(c.last_seen))+'.'}</span>
        ${preview() ? '' : `<button type="button" data-remove="${esc(c.id)}" data-plain="${c.state==='expired' ? 1 : ''}" aria-label="Remove ${esc(c.name)}">Remove</button>`}</li>`),
      ...free.map(w => `<li><span class="badge partial">No relay</span><span><b>${esc(w.site)}</b> ${many(w.devices, 'One device is', '# devices are')} not read, because this site waits for a Stratum Relay and has none.</span>
        ${preview() ? '' : `<button type="button" data-local="${esc(w.site)}" title="Stop waiting for a Stratum Relay">Read from this server</button>`}</li>`)];
    return items.length ? `<section class="panel sensor-problems sensor-old"><div class="panel-title"><h2>To clean up</h2></div><ul>${items.join('')}</ul></section>` : '';
  }
  function gone(data) {
    if (!data.removed?.length) return '';
    return `<details class="panel sensor-gone"><summary>Removed in the last 90 days <small class="muted">${data.removed.length}</small></summary><ul>${data.removed.map(g => `<li><b>${esc(g.name)}</b> <small class="muted">${esc([g.site, g.serial].filter(Boolean).join(' · '))}</small>
      ${g.blocked ? '<span class="badge error">Blocked</span>' : ''}<p>${esc('Removed '+date(g.at)+(g.by && g.by!=='connector' ? ' by '+g.by : '')+'. '+(g.stopped ? 'It stopped and deleted its key.' : 'It was not connected, so its software may still be there. It cannot connect any more.'))}</p>${cleanup(g.runtime, g.box)}</li>`).join('')}</ul></details>`;
  }
  // A click in either of them. again: draws the page.
  function cleaned(target, again, failed) {
    const run = target.closest('[data-remove]'), local = target.closest('[data-local]');
    if (!run && !local) return false;
    if (local) {
      if (confirm('Let this server read the devices at '+local.dataset.local+' itself? It has to reach them over the network.')) api('connectors/local', {name:local.dataset.local}).then(again, failed);
    } else if (run.dataset.plain) api(path(run.dataset.remove)+'/remove', {}).then(again, failed);
    else remove(run.dataset.remove, again).catch(failed);
    return true;
  }
  return {told, restart, load, before, html, clicked, changed, cleanup, remove, old, gone, cleaned};
})();
