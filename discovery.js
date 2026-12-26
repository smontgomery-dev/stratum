'use strict';

// Devices that enrolled switches advertise over LLDP or CDP but Stratum does not manage.
// Everything here is derived from the latest authorized reports in the browser. Nothing
// contacts a device, and an advertisement alone never enrolls one: Review opens the
// normal wizard, where the operator confirms platform, site and address and tests access.
const discovery = (() => {
  const esc = escapeText;
  const kinds = {infrastructure:'Network device',ap:'Access point',phone:'Phone',endpoint:'Endpoint',unknown:'Unclassified'};
  const states = {
    unmanaged:['pending','Not managed'],
    ambiguous:['partial','Needs review'],
    expired:['stale','Expired']
  };
  const fresh = d => ['online','partial'].includes(status(d));
  function classify(caps,platform) {
    if (caps.has('telephone')) return 'phone';
    if (caps.has('access-point') || /\b(AIR-|C91\d\d|CW91|AP\d)/i.test(platform)) return 'ap';
    if (caps.has('router') || caps.has('bridge') || /switch|nexus|catalyst|dcs-|ex\d|qfx|powerswitch|sonic/i.test(platform)) return 'infrastructure';
    if (caps.has('station')) return 'endpoint';
    return 'unknown';
  }
  // Suggest a profile from the advertised platform. The operator still chooses it.
  function platformHint(text) {
    const t = String(text || '');
    if (/N[3579]K|Nexus/i.test(t)) return 'nxos';
    if (/Arista|DCS-|CCS-/i.test(t)) return 'eos';
    // The 220 series runs other software and is read over SNMP.
    if (/CBS220/i.test(t)) return 'snmp-cbs';
    if (/CBS[23]50/i.test(t)) return 'cbs';
    if (/C9[2-6]\d\d|Catalyst 9|IOS[ -]?XE/i.test(t)) return 'iosxe';
    if (/WS-C|Catalyst [23]\d{3}/i.test(t)) return 'ios';
    if (/Juniper|\bEX\d|\bQFX/i.test(t)) return 'junos';
    if (/Dell|PowerSwitch|OS10|S5[0-9]{3}F/i.test(t)) return 'os10';
    // Aruba advertises the release train: AOS-CX FL.10.13.1050, AOS-S WC.16.11.0018.
    if (/AOS-CX|ArubaOS-CX|\b[A-Z]{2}\.10\.\d{2}\.\d{4}\b/i.test(t)) return 'aoscx';
    if (/ProCurve|ArubaOS|Aruba\s*(?:2530|2540|2920|2930|3810|5400R)|HP J\d{4}|\b[A-Z]{2}\.16\.\d/i.test(t)) return 'aoss';
    if (/SONiC/i.test(t)) return 'sonic';
    return '';
  }
  const join = list => list.length < 3 ? list.join(' and ') : list.slice(0,-1).join(', ')+' and '+list.at(-1);

  // Group the advertisements at one site. Matching is same-site only: a name or
  // address used at another site, or by two enrolled devices, is never merged.
  function candidates(site) {
    const local = devices.filter(d=>d.site===site);
    const names = new Map(), here = new Map(local.map(d=>[d.address,d]));
    for (const d of local) for (const n of [d.name,d.latest?.hostname]) if (n) {
      const k = topoKey(n);
      (names.get(k) || names.set(k,new Set()).get(k)).add(d);
    }
    const away = new Map();
    for (const d of devices) if (d.site!==site) {
      away.set('a:'+d.address,d);
      for (const n of [d.name,d.latest?.hostname]) if (n) away.set('n:'+topoKey(n),d);
    }
    const groups = new Map();
    for (const d of local) {
      if (!Array.isArray(d.latest?.neighbors) || isController(d)) continue;
      for (const n of d.latest.neighbors) {
        if (!n || typeof n.port!=='string') continue;
        const k = topoKey(n.remote_name), named = k ? names.get(k) : null;
        if (here.has(n.remote_address) || named?.size===1) continue;
        const key = k ? 'n:'+k : n.remote_address ? 'a:'+n.remote_address : '';
        if (!key) continue;
        const g = groups.get(key) || groups.set(key,{key,site,name:n.remote_name || n.remote_address,addresses:new Set(),
          platforms:new Set(),protocols:new Set(),caps:new Set(),sightings:[],collision:named?.size>1}).get(key);
        if (n.remote_address) g.addresses.add(n.remote_address);
        if (n.platform) g.platforms.add(n.platform);
        if (n.protocol) g.protocols.add(n.protocol);
        for (const c of n.capabilities || []) g.caps.add(c);
        g.sightings.push({d,port:n.port,remote:n.remote_port,stamp:d.latest.stamp,fresh:fresh(d)});
        g.elsewhere ||= away.get(key) || (n.remote_address && away.get('a:'+n.remote_address)) || null;
      }
    }
    return [...groups.values()].map(g=>{
      const platform = [...g.platforms].join(' · ');
      const kind = classify(g.caps,platform);
      const live = g.sightings.filter(s=>s.fresh);
      const addresses = [...g.addresses];
      const from = [...new Set(live.map(s=>s.d.name))];
      const protocol = [...g.protocols].join(' and ') || 'a neighbor protocol';
      let state = 'unmanaged', reason;
      if (!live.length) {
        state = 'expired';
        reason = `Last advertised to ${join([...new Set(g.sightings.map(s=>s.d.name))])}, which ${g.sightings.length>1?'are':'is'} not reporting now. Shown for reference only.`;
      } else if (g.collision) {
        state = 'ambiguous';
        reason = 'The advertised name matches more than one enrolled device at this site, so it is not merged with either.';
      } else if (addresses.length>1) {
        state = 'ambiguous';
        reason = `Advertised with ${addresses.length} different addresses (${addresses.join(', ')}). Confirm which device you mean before adding it.`;
      } else if (g.elsewhere) {
        state = 'ambiguous';
        reason = `Uses the same ${g.key.startsWith('a:') || g.elsewhere.address===addresses[0] ? 'address' : 'name'} as ${g.elsewhere.name} at ${g.elsewhere.site}. Sites are never merged, so this needs review.`;
      } else {
        reason = `Advertised over ${protocol} by ${join(from)}`+(live.length>1 ? `, ${live.length} links with one name${addresses.length?' and one address':''}.` : '.')+
          (addresses.length ? '' : ' No management address was advertised.');
      }
      const last = Math.max(...g.sightings.map(s=>s.stamp || 0));
      return {...g,platform,kind,state,reason,addresses,last,live,hint:platformHint(platform)};
    }).sort((a,b)=>Object.keys(states).indexOf(a.state)-Object.keys(states).indexOf(b.state) || collator.compare(a.name,b.name));
  }
  function scopeCandidates() {
    const site = $('site').value;
    const sites = site ? [site] : [...new Set(scoped().map(d=>d.site))];
    return sites.flatMap(candidates);
  }
  // Infrastructure a site's switches currently advertise, for the diagram layer.
  const ghosts = site => candidates(site).filter(c=>c.kind==='infrastructure' && c.state!=='expired');

  const canAdd = c => c.kind==='infrastructure' && c.state!=='expired' && (preview() || (admin && enrollmentEnabled)) &&
    (!currentUser.scope || currentUser.scope===c.site);
  const seen = c => c.live.length ? c.live : c.sightings;
  const ports = c => seen(c).map(s=>`${s.d.name} ${shortPort(s.port)}`);
  function row(c,showSite) {
    const [tone,text] = states[c.state];
    const review = c.kind==='infrastructure' ? `<button class="ap-link" data-review="${esc(c.key)}" data-site="${esc(c.site)}">Review${icon('right')}</button>` : '';
    return [
      `<b class="found-name">${esc(c.name)}</b><small class="observation-why">${esc(c.reason)}</small>`,
      `<span class="badge ${tone}">${text}</span>`,esc(kinds[c.kind]),esc(c.platform || null),esc(c.addresses.join(', ') || null),
      ...(showSite ? [esc(c.site)] : []),esc(ports(c).join(', ')),
      `<time title="${date(c.last)}">${date(c.last)}</time>`,review
    ];
  }
  function page() {
    const view = $('discovered-view');
    const all = scopeCandidates();
    const showSite = !$('site').value;
    const switches = scoped().filter(d=>!isController(d));
    const reporting = switches.filter(d=>fresh(d) && Array.isArray(d.latest.neighbors));
    const infra = all.filter(c=>c.kind==='infrastructure');
    const others = all.filter(c=>c.kind!=='infrastructure');
    const head = ['Advertised device','State','Type','Platform','Address',...(showSite?['Site']:[]),'Seen from','Last report',''];
    const coverage = `${reporting.length} of ${switches.length} ${switches.length===1?'switch':'switches'} in this view report neighbors.`+
      (reporting.length<switches.length ? ' Devices behind the others cannot appear here.' : '');
    const counts = Object.keys(states).map(s=>[s,infra.filter(c=>c.state===s).length]).filter(([,n])=>n);
    const html = `${tabs('discovered')}
      <section class="panel discovered">
        <div class="panel-title"><h2>Network devices</h2><span class="discovered-counts">${counts.map(([s,n])=>`<span class="badge ${states[s][0]}">${n} ${states[s][1].toLowerCase()}</span>`).join('')}</span></div>
        <p class="view-note">${icon('shield')}<span>${preview()?'Simulated neighbor reports. ':''}Switches and routers that your devices advertise over LLDP or CDP but Stratum does not monitor. ${esc(coverage)}</span></p>
        ${infra.length ? table(head,infra.map(c=>row(c,showSite))) : empty('topology','No unmanaged network devices',
          reporting.length ? 'Every advertised switch or router in this view is already enrolled.' : 'Neighbor reports appear after switches with LLDP or CDP collection are polled.')}
      </section>
      ${scanPanel()}
      ${readinessPanel(switches)}
      ${others.length ? `<details class="panel discovered-other"><summary><b>Phones, access points and endpoints</b><span>${formatCount(others.length)}</span></summary>
        <p class="view-note"><span>These advertise themselves to a switch port. They are listed for context and are not candidates for switch monitoring.</span></p>
        ${table(head.slice(0,-1),others.map(c=>row(c,showSite).slice(0,-1)))}</details>` : ''}`;
    draw('discovered-view',html);
    view.querySelector('details')?.addEventListener('toggle',e=>{open=e.target.open});
    if (open) view.querySelector('details')?.setAttribute('open','');
  }
  let open = false;
  // Why a switch adds nothing to discovery, and whether Stratum can prepare the settings.
  // Only Catalyst IOS XE reports neighbor tables today. Enabling LLDP on any switch
  // still lets its IOS XE neighbors see it.
  const prepared = d => (d.platform==='nxos' && /^10\.3\(/.test(d.latest.release)) ||
    (d.platform==='iosxe' && /^17\.12(?:\.|$)/.test(d.latest.release));
  function readiness(d) {
    if (!fresh(d)) return ['stale','No current report','Neighbor data returns after the next successful poll.'];
    if (d.latest.neighbors?.length) return null;
    if (d.platform==='ios') return ['pending','Not collected yet','Classic IOS neighbor collection is unavailable.'];
    if (['os10','sonic'].includes(d.platform) && d.latest.neighbors==null) return ['pending','SSH tables unavailable','Verify DEVICE_KNOWN_HOSTS and the read-only SSH account on the site collector.'];
    if (['aoscx','aoss'].includes(d.platform) && d.latest.neighbors==null) return ['pending','Aruba tables unavailable','Stratum reads LLDP and MAC tables on AOS-CX 10.08 to 10.16 and AOS-S 16.08 to 16.11. Check the release and the REST account.'];
    if (d.latest.neighbors==null) return ['error','Neighbor tables unavailable','LLDP and CDP may be off, or the monitoring account cannot read their tables.'];
    if (!d.latest.neighbors.length) return ['partial','No neighbors reported','LLDP and CDP may be off on this switch or on the ports facing its neighbors.'];
    return null;
  }
  function readinessPanel(switches) {
    const rows = switches.map(d=>[d,readiness(d)]).filter(([,r])=>r);
    if (!rows.length) return '';
    const can = admin || preview();
    return `<section class="panel discovered readiness">
      <div class="panel-title"><h2>Discovery readiness</h2><span class="discovered-counts"><span class="badge partial">${formatCount(rows.length)} not contributing</span></span></div>
      <p class="view-note">${icon('shield')}<span>Discovery reads LLDP and CDP from your switches. Nothing is changed by Stratum. <b>Prepare settings</b> builds a reviewed plan that an administrator with a configure grant types into the switch console.</span></p>
      ${table(['Switch','Platform','Status','What it means',...(can?['']:[])],rows.map(([d,[tone,text,why]])=>[
        `<button class="ap-link" data-device="${esc(d.id)}"><span>${esc(d.name)}</span></button>`,
        esc([platforms[d.platform],d.latest.release].filter(Boolean).join(' ')),`<span class="badge ${tone}">${esc(text)}</span>`,
        `<small class="observation-why">${esc(why)}</small>`,
        ...(can?[tone==='stale' ? '' : prepared(d) ? `<button class="ap-link" data-prepare="${esc(d.id)}">Prepare settings${icon('right')}</button>` :
          '<small class="observation-why">Configure on the switch. Guided plans cover NX-OS 10.3 and IOS XE 17.12.</small>']:[])
      ]))}
    </section>`;
  }
  document.addEventListener('click',e=>{
    const id = e.target.closest('[data-prepare]')?.dataset.prepare;
    if (id) configureSwitch(devices.find(d=>d.id===id),undefined,'Neighbor discovery');
  });
  function tabs(current) {
    const count = scopeCandidates().filter(c=>c.kind==='infrastructure' && c.state!=='expired').length;
    return `<div class="view-tabs" role="group" aria-label="Device inventory">
      <button data-page="devices" aria-pressed="${current==='devices'}">Enrolled <small>${formatCount(scoped().length)}</small></button>
      <button data-page="discovered" aria-pressed="${current==='discovered'}">Discovered <small>${formatCount(count)}</small></button></div>`;
  }

  // Connector scans: a site connector sweeps the site's management ranges with one
  // read-only account and runs the wizard's identity check. Results wait here until an
  // administrator adopts them. The account never comes back from the server.
  let scans = {at:0,list:null,error:'',busy:false,picked:new Set()};
  const scanStates = {queued:['pending','Waiting for Stratum Sensor'],running:['pending','Scanning'],complete:['online','Complete'],failed:['error','Failed']};
  const scanSites = () => locations.filter(s=>s.remote && (!currentUser.scope || currentUser.scope===s.name) && (!$('site').value || $('site').value===s.name));
  const canScan = () => !preview() && admin && enrollmentEnabled;
  async function loadScans(force) {
    const active = scans.list?.some(s=>['queued','running'].includes(s.state));
    if (scans.busy || (!force && scans.list && Date.now()-scans.at < (active ? 4000 : 30000))) return;
    scans.busy = true;
    try { scans.list = await api('discovery/scans?site='+encodeURIComponent($('site').value)) || []; scans.error = '' }
    catch (err) { scans.error = err.message }
    finally {
      scans.busy = false; scans.at = Date.now();
      if (shown()) {
        page();
        if (scans.list?.some(s=>['queued','running'].includes(s.state))) setTimeout(()=>shown() && loadScans(false),4100);
      }
    }
  }
  const adoptable = f => ['online','partial'].includes(f.status) && !f.adopted && !f.managed;
  function scanResult(f) {
    if (f.adopted) return '<span class="badge online">Adopted</span>';
    if (f.managed) return '<span class="badge stale">Already managed</span>';
    if (adoptable(f)) return `<span class="badge ${f.status}">${f.status==='online'?'Ready to adopt':'Partial identity'}</span>`;
    return `<span class="badge error">Not identified</span><small class="observation-why">${esc(f.reason || 'No identity')}</small>`;
  }
  function scanPanel() {
    if (!(admin || preview())) return '';
    const sites = scanSites();
    if (!sites.length && !scans.list?.length) return '';
    setTimeout(()=>loadScans(false));
    const list = scans.list || [];
    const body = scans.error ? `<p class="view-note">${esc(scans.error)}</p>` : !scans.list ? '<p class="view-note">Loading scans…</p>' :
      !list.length ? empty('search','No scans yet','Start a scan to find switches on a Stratum Sensor site’s management networks.') :
      list.slice(0,3).map(s=>{
        const [tone,text] = scanStates[s.state] || ['unknown',esc(s.state)];
        const rows = s.found.map(f=>[
          adoptable(f) && canScan() ? `<input type="checkbox" data-pick="${esc(s.id)}|${esc(f.address)}" ${scans.picked.has(s.id+'|'+f.address)?'checked':''} aria-label="Adopt ${esc(f.address)}">` : '',
          `<span class="mono">${esc(f.address)}</span>`,esc(f.hostname || null),esc(platforms[f.platform] || null),esc(f.model || null),esc(f.serial || null),esc(f.release || null),scanResult(f)]);
        const ready = s.found.filter(adoptable).length;
        return `<div class="scan-run">
          <div class="scan-head"><b>${esc(s.site)}</b><span class="mono">${esc(s.networks)}</span><span class="badge ${tone}">${text}</span>
            <small>Started by ${esc(s.actor)} ${date(s.created)}${s.state==='complete' ? ` · ${formatCount(s.scanned || 0)} addresses checked, ${formatCount(s.found.length)} answered` : ''}</small>
            <span class="scan-actions">${canScan() && ready ? `<button class="primary" data-adopt="${esc(s.id)}">Adopt selected</button>` : ''}
            ${canScan() ? `<button data-discard="${esc(s.id)}">Discard</button>` : ''}</span></div>
          ${s.found.length ? table(['','Address','Hostname','Platform','Model','Serial','Release','Result'],rows) :
            `<p class="view-note">${s.state==='complete' ? 'No management port answered in these ranges.' : 'Results appear when the Stratum Sensor finishes. A /24 usually takes under a minute.'}</p>`}
        </div>`;
      }).join('');
    return `<section class="panel discovered scans">
      <div class="panel-title"><h2>Scan with a Stratum Sensor</h2>${canScan() && sites.length ? '<span class="discovered-counts"><button class="primary" id="new-scan">New scan</button></span>' : ''}</div>
      <p class="view-note">${icon('shield')}<span>${preview()?'Simulated scan. ':''}The Stratum Sensor checks the management ports in the ranges you choose and runs the same read-only identity check as <b>Test connection</b>. It only sends the account to switches whose HTTPS certificate or SSH host key the Stratum Sensor already trusts. Nothing is monitored until you adopt it. The account is deleted with the scan after 24 hours.</span></p>
      <div id="scan-error" class="alert" role="alert" hidden></div>
      ${body}
    </section>`;
  }
  // Inside this module, page is the render function, so check the view itself.
  const shown = () => !$('discovered-view').hidden;
  const scanDialog = $('scan-dialog');
  function newScan() {
    const sites = scanSites();
    const form = $('scan-form');
    form.reset();
    message('scan-form-error');
    $('scan-site').innerHTML = sites.map(s=>`<option>${esc(s.name)}</option>`).join('');
    const fill = () => { $('scan-networks').value = sites.find(s=>s.name===$('scan-site').value)?.networks || '' };
    $('scan-site').onchange = fill; fill();
    $('scan-platforms').innerHTML = Object.entries(platforms).filter(([k])=>!['aos8','c9800','unifi','unifi-device','meraki','meraki-ms','meraki-mx','fortiswitch','fortiap'].includes(k)).map(([k,v])=>
      `<label><input type="checkbox" name="platform" value="${k}" ${['nxos','iosxe','eos'].includes(k)?'checked':''}> ${esc(v)}</label>`).join('');
    scanDialog.showModal();
  }
  $('scan-form').onsubmit = async e => {
    e.preventDefault();
    const chosen = [...$('scan-platforms').querySelectorAll('input:checked')].map(i=>i.value);
    if (!chosen.length) return message('scan-form-error','Choose at least one platform.');
    const submit = $('scan-start');
    submit.disabled = true;
    try {
      await api('discovery/scans',{site:$('scan-site').value,networks:$('scan-networks').value.trim(),
        username:$('scan-username').value,password:$('scan-password').value,platforms:chosen});
      $('scan-password').value = '';
      scanDialog.close();
      loadScans(true);
    } catch (err) { message('scan-form-error',err.message) }
    finally { submit.disabled = false }
  };
  scanDialog.onclose = () => { $('scan-password').value = '' };
  document.addEventListener('change',e=>{
    const pick = e.target.closest('[data-pick]')?.dataset.pick;
    if (pick) e.target.checked ? scans.picked.add(pick) : scans.picked.delete(pick);
  });
  document.addEventListener('click',async e=>{
    if (e.target.closest('#new-scan')) return newScan();
    const adopt = e.target.closest('[data-adopt]')?.dataset.adopt;
    const drop = e.target.closest('[data-discard]')?.dataset.discard;
    if (!adopt && !drop) return;
    const button = e.target.closest('button');
    try {
      if (adopt) {
        const addresses = [...scans.picked].filter(p=>p.startsWith(adopt+'|')).map(p=>p.split('|')[1]);
        if (!addresses.length) return message('scan-error','Select the switches to adopt.');
        button.disabled = true;
        const result = await api(`discovery/scans/${encodeURIComponent(adopt)}/adopt`,{addresses});
        addresses.forEach(a=>scans.picked.delete(adopt+'|'+a));
        const note = `${result.created.length} adopted`+(result.skipped.length ? `. Skipped: ${result.skipped.map(s=>s.address+' ('+s.reason+')').join(', ')}` : '.');
        await sync();
        await loadScans(true);
        message('scan-error',note);
      } else if (confirm('Discard this scan, its results and its stored account?')) {
        button.disabled = true;
        await api(`discovery/scans/${encodeURIComponent(drop)}/discard`,{});
        await loadScans(true);
      }
    } catch (err) { message('scan-error',err.message); button.disabled = false }
  });

  const dialog = $('discovered-review');
  let reviewing = null;
  function review(site,key) {
    const c = candidates(site).find(x=>x.key===key);
    if (!c) return;
    reviewing = c;
    const [tone,text] = states[c.state];
    const sure = c.state==='unmanaged';
    $('discovered-title').textContent = c.name;
    $('discovered-body').innerHTML = `<p><span class="badge ${tone}">${text}</span> ${esc(c.reason)}</p>
      <dl class="found-facts">${[['Site',c.site],['Advertised platform',c.platform || 'Not advertised'],
        ['Management address',c.addresses.join(', ') || 'Not advertised'],['Protocol',[...c.protocols].join(', ') || 'Unknown'],
        ['Capabilities',[...c.caps].join(', ') || 'Not advertised']].map(([k,v])=>`<div><dt>${k}</dt><dd>${esc(v)}</dd></div>`).join('')}</dl>
      <h3>Evidence</h3><ul class="found-evidence">${c.sightings.map(s=>`<li>
        <button class="ap-link" data-device="${esc(s.d.id)}" data-interface="${esc(s.port)}">${esc(s.d.name)} · ${esc(shortPort(s.port))}</button>
        <span>${esc(s.remote ? 'their port '+s.remote : 'remote port not advertised')} · ${s.fresh?'polled '+date(s.stamp):'report expired'}</span></li>`).join('')}</ul>
      <p class="found-note">${sure ? 'Adding opens the switch wizard with these details filled in. Choose the platform, confirm the address is the switch’s management address and test the connection. Stratum checks your site and network assignment again before saving.' :
        c.state==='expired' ? 'This advertisement is no longer current, so it cannot be added from here.' :
        'Resolve the conflict first. The wizard opens without an address so nothing is assumed.'}</p>`;
    $('discovered-add').hidden = !canAdd(c);
    $('discovered-add').textContent = preview() ? 'Add as simulated switch' : 'Add device';
    dialog.showModal();
  }
  $('discovered-add').onclick = () => {
    const c = reviewing;
    dialog.close();
    if (!c) return;
    const name = String(c.name).replace(/[^\w.-]/g,'-').slice(0,64);
    enroll(false,{name,site:c.site,platform:c.hint,address:c.state==='unmanaged' ? c.addresses[0] || '' : ''});
  };
  dialog.onclose = () => { reviewing = null; $('discovered-body').replaceChildren() };
  dialog.addEventListener('click',e=>{
    const b = e.target.closest('button[data-device]');
    if (!b) return;
    dialog.close();
    inspect(b.dataset.device,b.dataset.interface || undefined);
  });
  document.addEventListener('click',e=>{
    const b = e.target.closest('[data-review]');
    if (b) review(b.dataset.site,b.dataset.review);
  });
  return {candidates,ghosts,page,review,tabs,platformHint,newScan};
})();
