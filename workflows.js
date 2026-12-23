// Operations pages use the same organization and site selection as inventory.
const operationsPages = Object.create(null);
let operationEpoch=0;
async function showOperation(){
  const id=++operationEpoch, key=page, site=$('site').value;
  const root=$(key==='wizards'?'plan-history':'operations-view');
  const current=()=>id===operationEpoch && page===key && $('site').value===site;
  const scope=JSON.stringify([key,tenant,site]);
  if(root.dataset.scope!==scope){ root.dataset.scope=scope; root.replaceChildren() }
  try {await operationsPages[key](root,current)}
  catch(error){if(current()) root.textContent=error.message}
}
const opUI=(()=>{
  const esc=escapeText;
  const options=(list,value)=>list.map(item=>{
    const [key,label]=Array.isArray(item)?item:[item,item];
    return `<option value="${esc(key)}" ${value===key?'selected':''}>${esc(label)}</option>`
  }).join('');
  const field=(name,label,items=null,value='',optional=false)=>`<label>${esc(label)}${items?
    `<select name="${name}" ${optional?'':'required'}>${options(items,value)}</select>`:
    `<input maxlength="160" name="${name}" value="${esc(value)}" ${optional?'':'required'}>`}</label>`;
  const action=(label,primary=false)=>`<button type="submit" class="${primary?'primary':''}">${label}</button>`;
  const panel=(title,html,submit)=>{
    const dialog=$('guide'), form=$('guide-form');
    $('guide-title').textContent=title;
    form.innerHTML=html+'<div role="alert"></div>';
    form.onsubmit=async event=>{
      event.preventDefault();
      const btn=event.submitter, message=form.querySelector('[role=alert]');
      if(btn)btn.disabled=true;
      try{await submit?.(Object.fromEntries(new FormData(form)),form)}
      catch(error){message.textContent=error.message}
      finally{if(btn)btn.disabled=false}
    };
    if(!dialog.open)dialog.showModal();
    dialog.scrollTop=0;
    return form;
  };
  return {esc,options,field,action,panel};
})();
const startWorkflow=(()=>{
  const {esc,field,action,panel}=opUI;
  const catalog={
    routing:['routing','Routing · BGP','Peer two switches or connect to an upstream firewall or router.'],
    vlan:['topology','Site-wide VLAN','Extend a VLAN across switches and trunks. Optionally add one gateway.'],
    wireless:['wifi','Wireless setup','Map an SSID and AP group on Catalyst 9800 controllers or UniFi consoles.'],
    port_vlan:['ports','Port VLANs','',true],
    port_vxlan:['topology','VXLAN attachment','',true],
    description:['configure','Port description','',true], // Launched from a selected interface.
    port_security:['shield','Port security MAC','',true], // Launched from a selected interface.
    profile:['ports','Port profile','Roll out access or voice settings to edge ports.'],
    setup:['switch','Switch setup for Stratum','Turn on the API, LLDP, syslog, NTP and optional SNMP so every dashboard view fills in. All vendors.'],
    // Replaced by Switch setup. Kept so earlier approvals keep their title.
    neighbors:['routing','Enable LLDP / CDP','Prepare neighbor discovery on supported Cisco releases.',true],
    lacp:['switch','Port-channel / LACP','Check member links and plan both ends of a bundle.'],
    firmware:['sync','Firmware upgrade','Sequence reboots and health checks by wave.'],
    restart:['power','Restart device','Plan a restart and the checks that confirm recovery.'],
    poe:['plug','PoE power-cycle','Power-cycle PoE ports to reboot access points, cameras or phones.'],
    bootstrap:['pin','New site','Create a site, pair a connector and review devices for adoption.'],
    vxlan:['topology','VXLAN / EVPN','Stretch a VLAN over a routed fabric with a VNI, EVPN and an optional anycast gateway.'],
    edge:['shield','Edge port protection','Mark access ports as edge ports and add BPDU guard against loops.'],
    static:['routing','Static route','Add one route on several switches, in the global table or a VRF.'],
    management:['sync','NTP and syslog','Point switches at the same time and log servers.'],
    acl:['shield','Access control list','Write one rule list and get the ACL for every vendor: Cisco, Arista, Juniper, Dell, Aruba, SONiC and UniFi.']
  };
  // These wizards plan and explain. The operator applies the configuration by hand.
  const referenceKinds=['vxlan','edge','static','management','setup','acl'];
  for(const [kind,[glyph,title,summary,retired]] of Object.entries(catalog)){
    if(retired)continue;
    const b=document.createElement('button');
    b.innerHTML=(wizardArt(kind)||icon(glyph))+'<b>'+title+'</b><span>'+summary+'</span>';
    b.dataset.workflow=kind;
    b.onclick=()=>start(kind);
    $('wizard-grid').append(b);
  }
  // Copy a reference plan's configuration from the wizard or from Recent approvals.
  for(const zone of [$('guide-form'),$('plan-history')])zone.addEventListener('click',async event=>{
    const button=event.target.closest('[data-copy-plan]');
    if(!button)return;
    const pre=button.parentElement.querySelector('pre');
    try{await navigator.clipboard.writeText(pre.textContent);button.lastChild.textContent='Copied'}
    catch{getSelection().selectAllChildren(pre);button.lastChild.textContent='Press Ctrl+C'}
  });
  // Plans and history hold placeholders. An administrator's review fills in the site's generated
  // SNMPv3 secrets from the syslog intake, which also delivers them to the connector.
  async function fillSecrets(root,site){
    const status=document.createElement('p');
    status.className='guard-note';
    root.querySelector('.vpc-risk').after(status);
    try{
      const cred=await api('sites/'+encodeURIComponent(site)+'/snmp');
      if(!root.isConnected)return;
      for(const pre of root.querySelectorAll('.cmd-code pre'))
        pre.textContent=pre.textContent.replaceAll('<AUTH-SECRET>',cred.auth_password).replaceAll('<PRIV-SECRET>',cred.priv_password);
      status.textContent=`SNMPv3 user ${cred.username} · SHA / AES-128 · created by Stratum and sent to the connector at ${cred.connectors.join(', ')} on its next check-in.`;
    }catch(error){status.textContent='SNMP secrets unavailable: '+error.message}
  }
  // Plans whose exact lines the remote console can run: Cisco CLI, not the reference guides.
  const applies=(plan,d)=>admin&&['iosxe','ios','nxos'].includes(d.platform)&&!referenceKinds.includes(plan.intent?.kind)&&d.reference?.length&&devices.some(x=>x.id===d.id);
  for(const zone of [$('guide-form'),$('plan-history')])zone.addEventListener('click',event=>{
    const button=event.target.closest('[data-apply-plan]');
    if(!button)return;
    const d=devices.find(x=>x.id===button.dataset.applyPlan);
    if(!d)return;
    const lines=button.closest('details').querySelector('pre').textContent.split('\n').map(l=>l.trim()).filter(l=>l&&!l.startsWith('!'));
    if($('guide').open)$('guide').close();
    openConsole(d,['configure terminal',...lines,'end',d.platform==='nxos'?'copy running-config startup-config':'write memory'],true);
  });
  function diff(plan){
    // Switches left out of a site-wide VLAN, by name.
    const left=(plan.intent?.exclude||[]).map(id=>devices.find(d=>d.id===id)?.name||id);
    return `<div class="vpc-risk">${esc(plan.risk)}</div>`+(left.length?`<p class="guard-note">Left out of this plan: ${esc(left.join(', '))}. They keep their current VLANs and trunks.</p>`:'')+plan.devices.map(d=>{
      let commands='';
      const bgp=d.bgp;
      if(d.reference)return `<article><b>${esc(d.name)} · ${esc(platforms[d.platform]||d.platform)}</b><pre class="removed">− ${esc(d.before)}</pre><pre class="added">+ ${esc(d.after)}</pre>${d.reference.length?`<details open><summary>${applies(plan,d)?'Configuration to apply':'Configuration to apply by hand'}</summary><div class="cmd-code"><pre>${esc(d.reference.join('\n'))}</pre><button type="button" class="cmd-copy" data-copy-plan="${esc(d.id)}">${icon('copy')}Copy</button></div>${applies(plan,d)?`<div class="plan-apply"><button type="button" class="primary" data-apply-plan="${esc(d.id)}">${icon('console')}Apply to switch</button><span>Opens the console on ${esc(d.name)} and asks once before running these lines and saving.</span></div>`:''}</details>`:''}${(d.notes||[]).map(n=>`<p class="guard-note">${esc(n)}</p>`).join('')}<span>Rollback · ${esc(d.rollback)}</span></article>`;
      if(d.lines?.length)commands=d.lines.join('\n');
      else if(plan.intent.kind==='neighbors'){
        const ports=plan.intent.members[d.id];
        commands=(ports.length?ports:['']).map(scope=>{
          if(scope && !/^[A-Za-z][\w./:-]+$/.test(scope))return 'Verify interface name';
          return buildPlan(d.platform==='nxos','Neighbor discovery','',{...plan.intent.fields,scope}).join('\n');
        }).join('\n');
      }
      return `<article><b>${esc(d.name)}</b><pre class="removed">− ${esc(d.before)}</pre><pre class="added">+ ${esc(d.after)}</pre>${commands?'<details><summary>Switch configuration</summary><pre>'+esc(commands)+'</pre></details>':''}${(d.notes||[]).map(n=>`<p class="guard-note">${esc(n)}</p>`).join('')}
        ${bgp?.external?`<div class="guard-peer"><b>${esc(bgp.label)} · configure separately</b><p>Local IP ${esc(bgp.neighbor)} · local AS ${bgp.remote_as}<br>Neighbor ${esc(bgp.source)} · remote AS ${bgp.asn}</p>Enable IPv4 unicast and verify inbound and outbound policy before applying the switch plan.</div>`:''}<span>Rollback · ${esc(d.rollback)}</span></article>`
    }).join('');
  }
  operationsPages.wizards=async(root,current)=>{
    $('wizard-grid').querySelector('[data-workflow=bootstrap]').hidden=!!currentUser.scope||!admin;
    connectorWizard.visible();
    window.refreshChanges();
    const history=preview()?[]:await api('change-plans');
    if(!current())return;
    const rows=history.filter(r=>!$('site').value||r.site===$('site').value);
    const html=rows.length?'<h2>Recent approvals</h2>'+rows.map(r=>`<details><summary>${esc(catalog[r.kind][1])} · ${esc(r.site)} · ${esc(r.actor)} · ${date(r.stamp)} · ${esc(r.state)}</summary>${diff(r.plan)}</details>`).join(''):'';
    if(root.source!==html){root.innerHTML=html;root.source=html}
  };
  function start(kind,preset={}){
    const title=catalog[kind][1],all=kind==='vlan',bootstrap=kind==='bootstrap';
    let mode='Two switches';
    const x={kind,site:preset.site||$('site').value,members:{...preset.members},fields:preset.fields||{},exclude:[...preset.exclude||[]]};
    const heading=(n,name)=>`<small>Step ${n} of 4</small><h3>${name}</h3>`;
    const back='<button type="button" data-back>Back</button>';
    const controls=text=>'<footer>'+back+action(text,true)+'</footer>';
    function editDescription(){
      const d=preset.device,p=preset.port;
      x.members={[d.id]:[p.port]};
      const form=panel(title,`<div class="description-target">${icon('ports')}<div>
        <strong>${esc(d.name)} · ${esc(p.port)}</strong><small>${esc(d.site)} · ${esc(d.address)}</small></div></div>
        ${field('description','Description',null,x.fields.description??p.description??'')}
        <p>Use up to 64 characters. ${preview()?'Demo edits last until you reload.':'Review the change in ChangeGuard. VLAN and security settings stay the same.'}</p>
        <footer><button type="button" data-cancel>Cancel</button>${action(preview()?'Update demo':'Review change',true)}</footer>`,async values=>{
        const description=values.description.trim();
        if(!/^[A-Za-z0-9_. :/()-]{1,64}$/.test(description))throw Error('Use letters, numbers, spaces or . _ : / ( ) -');
        if(description===(p.description||''))throw Error('Enter a different description.');
        x.fields={description};
        if(preview()){
          window.previewDescription(d.id,p.port,description);
          $('guide').close();
          await sync();
          return;
        }
        const plan=await api('change-plans',x);
        if($('guide').open && form.contains(input))review(plan);
      });
      const input=form.elements.description;
      input.maxLength=64;
      input.select();
      form.querySelector('[data-cancel]').onclick=()=>$('guide').close();
    }
    // Add one static secure MAC, or remove a listed static or sticky one, on the selected port.
    function editPortSecurity(){
      const d=preset.device,p=preset.port,e=preset.entry,remove=!!e;
      x.members={[d.id]:[p.port]};
      const xe=d.platform==='iosxe';
      if(!remove&&['lock','sticky','unlock'].includes(x.fields.action))return editPortLock(d,p,xe);
      // An address on another VLAN than the access VLAN is on the voice VLAN, as on the server.
      const voice=e&&xe&&/^\d+$/.test(String(p.vlan??''))&&String(e.vlan)!==String(p.vlan);
      const target=`<div class="description-target">${icon('shield')}<div>
        <strong>${esc(d.name)} · ${esc(p.port)}</strong><small>${esc(d.site)} · ${esc(d.address)} · ${p.vlan!=null?'VLAN '+esc(p.vlan):'VLAN unknown'}</small></div></div>`;
      const body=remove?
        `<p>Remove <code>${esc(e.mac)}</code> (${esc(e.type)}, VLAN ${esc(e.vlan)}) from this port's allowed addresses. A device that uses it can be blocked or shut the port down.</p>`:
        field('mac','MAC address',null,x.fields.mac||'')+
        (xe?`<label class="inline"><input type="checkbox" name="voice" value="yes" ${x.fields.voice==='yes'?'checked':''}> On the voice VLAN (an IP phone)</label>`:'')+
        '<p>Use 00:11:22:33:44:55, 00-11-22-33-44-55 or 0011.2233.4455. The switch adds it as a static secure address on this port. Ports allow one address unless their maximum is raised.</p>';
      const form=panel(title,target+body+
        `<footer><button type="button" data-cancel>Cancel</button>${action(remove?'Review removal':'Review change',true)}</footer>`,async values=>{
        if(preview())throw Error('Sign in to plan changes against a current poll.');
        if(remove)x.fields={action:'remove',mac:e.mac,source:e.type,...(voice?{voice:'yes'}:{})};
        else{
          const mac=(values.mac||'').trim();
          if(!/^(?:[0-9a-f]{2}([:-])(?:[0-9a-f]{2}\1){4}[0-9a-f]{2}|[0-9a-f]{4}\.[0-9a-f]{4}\.[0-9a-f]{4}|[0-9a-f]{12})$/i.test(mac))throw Error('Enter one MAC address, such as 00:11:22:33:44:55.');
          x.fields={action:'add',mac,...(values.voice==='yes'?{voice:'yes'}:{})};
        }
        const plan=await api('change-plans',x);
        if($('guide').open && form.isConnected)review(plan);
      });
      if(form.elements.mac){form.elements.mac.maxLength=17;form.elements.mac.focus()}
      form.querySelector('[data-cancel]').onclick=()=>$('guide').close();
    }
    // Lock, sticky lock or turn off: one form whose fields follow the chosen kind.
    function editPortLock(d,p,xe){
      const kinds=[['lock','Lock','Accept only a set number of devices. The port forgets them when it goes down.'],
        ['sticky','Sticky lock','The same, and the port remembers the devices it sees, also after a restart.'],
        ['unlock','Turn off','Remove port security from this port. Any device can connect.']];
      const f=x.fields;
      const target=`<div class="description-target">${icon('shield')}<div>
        <strong>${esc(d.name)} · ${esc(p.port)}</strong><small>${esc(d.site)} · ${esc(d.address)} · ${p.vlan!=null?'VLAN '+esc(p.vlan):'VLAN unknown'}${p.secure_count!=null?' · '+esc(p.secure_count)+' secure now':''}</small></div></div>`;
      const form=panel('Port security',target+
        `<div class="lock-kinds" role="radiogroup" aria-label="Kind of lock">${kinds.map(([v,l,t])=>`<label><input type="radio" name="action" value="${v}" ${f.action===v?'checked':''}><span><b>${l}</b><small>${t}</small></span></label>`).join('')}</div>
        <div class="lock-options">
          <label>Devices allowed<input type="number" name="maximum" min="1" max="1024" step="1" value="${esc(f.maximum||'1')}" required></label>
          <label>When another device connects<select name="violation">${[['shutdown','Shut the port down'],['restrict','Block it and log it'],['protect','Block it silently']].map(([v,l])=>`<option value="${v}" ${(f.violation||'shutdown')===v?'selected':''}>${l}</option>`).join('')}</select></label>
          ${xe?`<label class="inline"><input type="checkbox" name="access" value="yes" ${f.access==='no'?'':'checked'}> Set the port to access mode first (needed when it is still on automatic)</label>`:''}
          <p data-lock-help></p>
        </div>
        <footer><button type="button" data-cancel>Cancel</button>${action('Review change',true)}</footer>`,async values=>{
        if(preview())throw Error('Sign in to plan changes against a current poll.');
        const kind=values.action;
        if(kind==='unlock')x.fields={action:kind};
        else{
          const n=Number(values.maximum);
          if(!Number.isInteger(n)||n<1||n>1024)throw Error('Allow between 1 and 1024 devices.');
          x.fields={action:kind,maximum:String(n),violation:values.violation,...(values.access==='yes'?{access:'yes'}:{})};
        }
        const plan=await api('change-plans',x);
        if($('guide').open && form.isConnected)review(plan);
      });
      const show=()=>{
        const kind=form.elements.action.value, off=kind==='unlock';
        form.querySelector('.lock-options').classList.toggle('off',off);
        for(const el of form.querySelectorAll('.lock-options :is(input,select)'))el.disabled=off;
        const n=Number(form.elements.maximum.value)||1;
        form.querySelector('[data-lock-help]').textContent=off?'':
          (kind==='sticky'?`The first ${n===1?'device':n+' devices'} seen on this port ${n===1?'is':'are'} remembered. `:`Up to ${n===1?'one device':n+' devices'} at a time. `)+
          ({shutdown:'Anything else shuts the port down until it is bounced.',restrict:'Anything else is blocked and logged. The port stays up.',protect:'Anything else is blocked without a log entry. The port stays up.'}[form.elements.violation.value]);
      };
      form.oninput=show;show();
      form.querySelector('[data-cancel]').onclick=()=>$('guide').close();
    }
    function scope(){
      const form=panel(title,heading(1,'Choose scope')+(bootstrap?field('site','New site name',null,x.site):field('site','Site',locations.map(s=>s.name),x.site))+
        (kind==='routing'?field('mode','Connection',['Two switches','External peer'],mode)+'<p id="peer-help"></p>':'')+
        '<div id="guide-devices"></div><footer>'+action('Continue',true)+'</footer>',({site})=>{
        x.site=site;
        x.members={};
        x.exclude=[];
        for(const box of form.querySelectorAll('article')){
          if(box.querySelector('input').checked)x.members[box.dataset.id]=Array.from(box.querySelector('select')?.selectedOptions||[],o=>o.value);
          else if(all)x.exclude.push(box.dataset.id);
        }
        // A gateway switch that was left out cannot own the SVI.
        if(all&&x.exclude.includes(x.fields.gateway))x.fields={...x.fields,gateway:''};
        if(kind==='routing'&&Object.keys(x.members).length!==(mode==='Two switches'?2:1))throw Error(mode==='Two switches'?'Select two switches.':'Select one local switch.');
        if(!bootstrap&&!Object.keys(x.members).length)throw Error(all?'Include at least one switch.':'Choose a device.');
        details()
      });
      function list(){
        if(bootstrap)return;
        // Which devices a wizard can plan for comes from the platform registry, as on the server.
        const eligible=d=>kind==='firmware'||kind==='restart'||(kind==='wireless'?can(d.platform,'wireless_plan'):
          kind==='acl'?can(d.platform,'acl_plan')&&!isController(d):!isController(d));
        const rows=devices.filter(d=>d.site===form.elements.site.value&&eligible(d)&&(!preset.platform||d.platform===preset.platform));
        // Site-wide VLAN: every switch starts included. Clear one to leave it out of the plan.
        $('guide-devices').innerHTML=(all&&rows.length?`<p>Choose the switches that get this VLAN. All are included until you clear one. Select additional uplinks where trunk data is missing.</p>
          <div class="guide-pick"><button type="button" data-pick="all">Include all</button><button type="button" data-pick="none">Clear all</button><span id="guide-count"></span></div>`:'')+rows.map(d=>
          `<article data-id="${esc(d.id)}"><label class="inline"><input type="checkbox" ${all?(x.exclude.includes(d.id)?'':'checked'):Object.hasOwn(x.members,d.id)||preset.ids?.includes(d.id)?'checked':''}> ${esc(d.name)} · ${esc(status(d))}</label>
          ${['profile','lacp','neighbors','vlan','poe','edge','acl'].includes(kind)&&!(kind==='acl'&&d.parent)?`<label>${all?'Additional uplinks':kind==='neighbors'?'Ports · optional':kind==='acl'?'Attach to · optional':kind==='poe'?'PoE ports':kind==='edge'?'Access ports':'Member ports'}<select multiple size="4">${(d.latest.ports||[]).filter(p=>kind!=='poe'||p.poe).map(p=>`<option value="${esc(p.port)}" ${x.members[d.id]?.includes(p.port)?'selected':''}>${esc(p.port)} · ${esc(p.description||p.vlan||p.state)}</option>`).join('')}</select></label>`:''}</article>`).join('')||'<p>No matching devices at this site.</p>';
        if(all){
          const boxes=()=>[...$('guide-devices').querySelectorAll('article input[type=checkbox]')];
          const count=()=>{const n=boxes().filter(b=>b.checked).length,c=$('guide-count');if(c)c.textContent=n+' of '+boxes().length+' switches included'};
          $('guide-devices').onchange=event=>{if(event.target.type==='checkbox')count()};
          for(const b of $('guide-devices').querySelectorAll('[data-pick]'))b.onclick=()=>{for(const c of boxes())c.checked=b.dataset.pick==='all';count()};
          count();
        }
      }
      if(kind==='routing'){
        const help=()=>{
          mode=form.elements.mode.value;
          $('peer-help').textContent=mode==='Two switches'?'Choose both directly connected switches. Each will get a reciprocal BGP neighbor.':'Select the switch facing the upstream peer. The firewall remains under your control.';
        };
        form.elements.mode.onchange=()=>{x.members={};x.fields={};help();list()};help()
      }
      form.elements.site.onchange=list;list()
    }
    function details(){
      if(preset.reviewed){$('guide').close();return preset.back()}
      if(kind==='description')return editDescription();
      if(kind==='port_security')return editPortSecurity();
      const input=(key,label,items=null,def='',optional=false)=>field(key,label,items,x.fields[key]??def,optional);
      const vlan=input('vlan','VLAN ID · 1–4094');
      const names=devices.filter(d=>Object.hasOwn(x.members,d.id)).map(d=>esc(d.name));
      const pair=mode==='Two switches';
      const fields={
        routing:`<p>Use the existing routed link addresses and exact names of preconfigured route maps. Equal AS numbers use iBGP.</p>
          <article><b>${names[0]}</b>
          ${input('local','Local IPv4 / prefix · e.g. 192.0.2.1/30')}${input('asn','Local AS number')}
          <div class="guard-fields">${input('import','Import route map')}${input('export','Export route map')}</div></article>
          <article><b>${pair?names[1]:'Upstream peer'}</b>${pair?'':input('label','Peer name',null,'Palo Alto firewall')}
          ${input('peer','Peer IPv4 address')}${input('remote_as','Peer AS number')}
          ${pair?`<div class="guard-fields">${input('second_import','Import route map')}${input('second_export','Export route map')}</div>`:'<p>Only the local switch is managed by this plan.</p>'}</article>`,
        vlan:vlan+input('name','VLAN name · optional',null,'',true)+input('svi','SVI IPv4 / prefix · optional',null,'',true)+input('gateway','Gateway switch',[['','None'],...devices.filter(d=>x.members[d.id]).map(d=>[d.id,d.name])],'',true),
        profile:input('mode','Mode',['Access','Voice'])+vlan+input('description','Description · optional',null,'',true)+input('fast','PortFast',['Leave unchanged','Enable']),
        lacp:input('channel','Port-channel ID',null,'10'),
        neighbors:input('protocols','Advertise',['LLDP','LLDP and CDP']),
        wireless:input('ssid','SSID')+vlan+input('group','AP group'),
        firmware:input('version','Target version')+input('batch','Devices per wave',null,'1'),
        bootstrap:input('location','Address, or latitude and longitude')+input('networks','Site subnets · comma separated'),
        restart:input('reason','Reason'),
        poe:input('reason','Reason'),
        vxlan:`<p>Select the leaf switches that act as VTEPs. Spines and route reflectors keep their own configuration. Switches take VTEP addresses in the order listed: ${names.join(', ')}.</p>`+
          input('stage','Fabric',['Add segment','New fabric'])+
          `<div class="guard-fields">${input('vlan','VLAN ID · 1–4094')}${input('vni','VNI · e.g. 10100')}</div>`+
          input('name','VLAN name · optional',null,'',true)+
          `<div class="guard-fields">${input('asn','Overlay AS number')}${input('loopbacks','VTEP loopback range · e.g. 10.255.0.0/24')}</div>`+
          input('peers','Overlay peers · route reflector loopbacks, comma separated · new fabric only',null,'',true)+
          '<p>Routing between segments · optional</p>'+
          `<div class="guard-fields">${input('vrf','Tenant VRF',null,'',true)}${input('l3vni','L3 VNI',null,'',true)}</div>`+
          `<div class="guard-fields">${input('l3vlan','L3 VNI VLAN',null,'',true)}${input('gateway','Anycast gateway IPv4 / prefix',null,'',true)}</div>`,
        edge:input('guard','Protection',['BPDU guard and edge port','Edge port only']),
        static:`<div class="guard-fields">${input('prefix','Destination · e.g. 10.40.0.0/16')}${input('nexthop','Next hop IPv4')}</div>`+input('vrf','VRF · optional',null,'',true)+input('label','Route name · optional',null,'',true),
        setup:'<p>Syslog and SNMP go to this site\'s connector on the local network, never to the Stratum hub, so the hub needs no extra open ports. Stratum uses the address the connector reports and creates the SNMPv3 user for you.</p>'+
          input('protocols','Neighbor discovery',['LLDP and CDP','LLDP only'])+
          input('snmp','SNMP',['SNMPv3 read-only','Skip SNMP'])+
          input('ntp','NTP servers · optional, comma separated',null,'',true)+
          input('vrf','Management VRF · optional',null,'',true),
        management:input('ntp','NTP servers · up to three, comma separated')+input('syslog','Syslog server · optional',null,'',true)+input('vrf','Management VRF · optional',null,'',true),
        acl:`<p>Write the rules once. Stratum turns them into each switch's own syntax, and edits an existing list in place by sequence number when the newest backup has it.</p>`+
          `<div class="guard-fields">${input('name','ACL name',null,'MGMT-IN')}${input('family','Family',['IPv4','IPv6','MAC'],'IPv4')}</div>`+
          `<label>Rules · one per line<textarea name="rules" rows="10" maxlength="12000" required spellcheck="false" class="acl-rules">${esc(x.fields.rules??'10 remark Management stations\n20 permit tcp 192.0.2.0/24 any eq 22\n30 deny ip any any log')}</textarea></label>`+
          (preset.note?`<p class="guard-note">${esc(preset.note)}</p>`:'')+
          `<details><summary>Rule syntax</summary><p><code>[seq] permit|deny &lt;protocol&gt; &lt;source&gt; [ports] &lt;destination&gt; [ports] [established] [count] [log]</code></p>
          <p>Protocol: ip, tcp, udp, icmp or a number. Address: any, host 192.0.2.1 or 192.0.2.0/24. Ports: eq 22 443, neq 23, lt 1024, gt 1023 or range 8000 8080. MAC rules: permit host 00:11:22:33:44:55 any. Use remark for comments.</p></details>`+
          input('direction','Direction on chosen ports',[['in','Inbound'],['out','Outbound']],'in')
      };
      panel(title,heading(2,'Configure · '+esc(x.site))+fields[kind]+controls('Validate'),async values=>{
        x.fields=kind==='routing'?{...values,mode}:values;
        if(preview())throw Error('Sign in to validate against a current poll.');
        const plan=await api('change-plans',x);
        if(!$('guide').open)return;
        panel(title,heading(3,'Validation passed')+`<p>${plan.devices.length} ${bootstrap?'site':'devices'} · ${esc(x.site)}</p><p>${esc(plan.risk)}</p>`+controls('Review plan'),()=>review(plan)).querySelector('[data-back]').onclick=details;
      }).querySelector('[data-back]').onclick=scope
    }
    function grantTemplate(plan){
      if(!admin||!plan.delivery||!plan.devices.every(d=>d.lines?.length&&d.serial))return '';
      const draft=Object.fromEntries(plan.devices.map(d=>[d.id,{
        tenant:currentUser.tenant,site:plan.intent.site,actor:currentUser.name,address:d.address,
        platform:d.platform,serial:d.serial,release:d.release,workflows:[plan.intent.kind],
        from:0,until:0,username:'',password:'',...(d.platform==='nxos'?{baseline:'',candidate:''}:{})
      }]));
      const data=JSON.stringify(draft,null,2);
      return `<details class="site-grant"><summary>Connector setup · grant template</summary>
        <p>Complete the time window and credentials privately on the site host. Include verified known_hosts and release.pub in its certificate folder. Validate again after setup.</p>
        <a download="guard-grants.json" href="data:application/json;charset=utf-8,${encodeURIComponent(data)}">Download inactive template</a>
        <pre>${esc(data)}</pre></details>`;
    }
    function review(plan){
      const manual=referenceKinds.includes(kind);
      if(!bootstrap&&admin&&!plan.apply_blocked&&!manual){
        const nx=plan.devices.some(d=>d.platform==='nxos');
        const f=panel(title,heading(4,'ChangeGuard review')+diff(plan)+grantTemplate(plan)+
          `<div class="guard-peer"><b>60-second automatic rollback</b>
          ${plan.delivery?`<p>Via <b>${esc(plan.delivery.name)}</b> · Outbound TLS on TCP 443</p><p>This connector applies and confirms the change. If it disconnects, let the timers expire. A standby can verify recovery.</p>`:''}
          <p>Applying starts a timer on each device. Confirm before the cutoff or the switches revert. Keep recovery access available. A connection loss during confirmation can leave a partial change.</p>
          ${nx?'<p>Nexus requires independently approved full configuration files on bootflash.</p>':''}
          <label class="inline"><input type="checkbox" name="consent" required>I reviewed the plan and approve applying it to ${plan.devices.length} ${plan.devices.length===1?"switch":"switches"}.</label></div>
          <footer>${back}<button type="button" data-rehearse>Rehearse only</button>${action('Apply with ChangeGuard',true)}</footer>`,async()=>{
            const job=await api('changeguard',{...x,approve:plan.digest});
            window.refreshChanges();
            if($('guide').open)observeChange(job.id)
          });
        f.querySelector('[data-back]').onclick=details;
        f.querySelector('[data-rehearse]').onclick=()=>rehearse();
        return
      }
      rehearse();
      function rehearse(){
      const label=bootstrap?'Create site':'Approve rehearsal';
      const unifiRun=typeof plan.unifi_run==='string';
      const unifiNote=unifiRun?'<p class="guard-note">'+(plan.unifi_run?esc(plan.unifi_run):'After approval you can send this '+(kind==='poe'?'PoE power-cycle':'restart')+' through the UniFi console\'s API. Nothing else is sent.')+'</p>':'';
      const shown=panel(title,heading(4,'ChangeGuard review')+diff(plan)+grantTemplate(plan)+unifiNote+(unifiRun?'':manual?'<p class="guard-note">Stratum does not push this configuration. Copy it into each switch in a maintenance window, then approve the rehearsal to keep a record.</p>':!bootstrap&&plan.devices.some(d=>applies(plan,d))?'<p class="guard-note">Use <b>Apply to switch</b> above to run the lines through the remote console. Approving below only keeps a record of the plan.</p>':!bootstrap&&plan.apply_blocked?'<p>'+esc(plan.apply_blocked)+'</p>':'')+(admin?'<label class="inline"><input type="checkbox" required>I approve this '+(bootstrap?'site creation':'rehearsal. No device writes.')+'</label>'+controls(label):'<p>Administrator approval required.</p>'+back),async()=>{
        if(!admin)return;
        const saved=await api('change-plans',{...x,approve:plan.digest});
        await sync();
        if(unifiRun&&!plan.unifi_run&&saved?.id)return unifiSend(saved.id);
        if(!bootstrap)return panel(title,'<h3>Rehearsal saved</h3><p>Devices are unchanged. Review the plan and rollback instructions under Recent approvals.</p>');
        const form=panel(title,'<h3>Site created</h3><p>Pair the connector, then open discovery to scan and adopt approved devices.</p><button type="button" id="guide-pair">1 · Pair connector</button>'+action('2 · Scan and adopt',true),async()=>{
          await sync();
          const s=locations.find(s=>s.name===x.site);
          if(!s?.connected)throw Error('Connect the site connector first.');
          $('guide').close();$('site').value=x.site;navigate('discovered');discovery.newScan()
        });
        form.querySelector('#guide-pair').onclick=()=>manageConnectors(locations.find(s=>s.name===x.site))
      });
      shown.querySelector('[data-back]').onclick=details;
      if(kind==='setup'&&admin&&plan.intent.fields.snmp==='SNMPv3 read-only')fillSecrets(shown,plan.intent.site);
      }
    }
    // Approved UniFi restarts and PoE power-cycles go to the console's API on request.
    function unifiSend(id){
      const what=kind==='poe'?'power-cycle':'restart';
      panel(title,`<h3>Rehearsal saved</h3><p>Nothing has been sent. Send the approved ${what} to the UniFi console now?</p>`+
        `<label class="inline"><input type="checkbox" required>Send the ${what} through the UniFi API.</label>`+controls('Send to UniFi'),async()=>{
        let status=await api('change-plans/'+id+'/unifi',{});
        const show=s=>panel(title,'<h3>'+({applying:'Sending to UniFi…',confirmed:'Sent',failed:'Not completed'}[s.state]||esc(s.state))+'</h3>'+
          '<ul>'+s.actions.map(a=>`<li>${esc(a.name)}${a.port?' · '+esc(a.port):''} · ${esc(a.state)}${a.reason?' · '+esc(a.reason):''}</li>`).join('')+'</ul>'+
          (s.state==='confirmed'?'<p>The console accepted every action. Check that devices return online.</p>':''));
        show(status);
        for(let i=0;i<30&&status.state==='applying'&&$('guide').open;i++){
          await new Promise(r=>setTimeout(r,2000));
          status=await api('change-plans/'+id+'/unifi');
          show(status);
        }
        window.refreshChanges?.();
      });
    }
    if(preset.reviewed){Object.assign(x,preset.reviewed.intent);review(preset.reviewed)}
    else if(kind==='description')editDescription();
    else if(kind==='port_security')editPortSecurity();
    else scope()
  }
  return start;
})();

// Connector setup: one guided path through what Sites › Connectors offers, for the
// common case of putting one connector at a site. It uses the same API, and the
// only thing it creates is a pairing code (step 3). Everything else is read-only.
const connectorWizard=(()=>{
  const {esc,options,panel,action}=opUI;
  const title='Connector setup';
  const kinds={
    app:['Windows app','A Windows PC or server that stays on at the site. Runs as a service with a tray icon and guided setup.'],
    linux:['Linux or Raspberry Pi','One command in a terminal. Installs Docker if it is missing.'],
    windows:['Windows with Docker','One command in PowerShell. Installs Docker Desktop if it is missing.']};
  const heading=(n,name)=>`<small>Step ${n} of 4</small><h3>${name}</h3>`;
  const controls=(text,back=true)=>'<footer>'+(back?'<button type="button" data-back>Back</button>':'')+action(text,true)+'</footer>';
  const hubProblem={
    starting:'The connector service on the server is still starting. Wait a few seconds and try again.',
    down:'The connector service on the server is set up but not running, so nothing can pair. On the server run: sudo ./stratumctl doctor',
    off:'This server has no address for connectors to reach yet. On the server run: sudo ./stratumctl set-hub'};
  let timer=0, x={};
  const stop=()=>{clearInterval(timer);timer=0};
  $('guide').addEventListener('close',stop);
  const status=site=>preview()
    ?{remote:false,connectors:x.issued&&x.connected?[{id:'demo',name:x.name,state:'connected',version:'demo',runtime:x.os==='app'?'windows':'docker'}]:x.issued?[{id:'demo',name:x.name,state:'pending'}]:[],setup:{hub:'ready'}}
    :api('connectors?site='+encodeURIComponent(site));

  function choose(){
    stop();
    const sites=locations.map(s=>s.name);
    const form=panel(title,heading(1,'Choose the site')+
      `<p>A connector is a small program on a computer at the site. It reaches the switches there and reports to Stratum over one outbound connection, so the site needs no inbound firewall rule.</p>
      <label>Site<select name="site" required>${options(sites,x.site||$('site').value||sites[0]||'')}</select></label>
      <label>Name for this connector<input name="name" required maxlength="64" pattern="[\\w.\\-]{1,64}" value="${esc(x.name||'')}" placeholder="for example office-pc-01">
        <small>Usually the name of the computer it runs on. Letters, digits, dots and dashes.</small></label>`+controls('Continue',false),
      async data=>{
        x.site=data.site;x.name=data.name.trim();
        const row=locations.find(s=>s.name===x.site);
        const info=await status(x.site);
        if(!preview()&&!row?.networks)throw Error('This site has no management network yet. Open Sites, choose Connectors for this site and enter the network of its switches (for example 10.42.50.0/24). Then run this wizard again.');
        if(info.setup&&hubProblem[info.setup.hub])throw Error(hubProblem[info.setup.hub]);
        if((info.connectors||[]).some(c=>c.name===x.name))throw Error('This site already has a connector with that name. Choose another name, or remove the old one under Sites › Connectors.');
        x.remote=!!info.remote;x.manual=info.setup?.hub==='manual';x.existing=(info.connectors||[]).filter(c=>c.state==='connected').length;
        where();
      });
    if(!sites.length)form.querySelector('[role=alert]').textContent='Create a site first: Wizards › New site, or Sites › Add site.';
  }

  async function where(){
    stop();
    let packages={};
    try{packages=preview()?{windows:'demo',windows_version:'0.7.0',tunnel:false}:await api('connectors/downloads')}catch{packages={}}
    if(!packages.windows&&x.os==='app')x.os='linux';
    const choice=([k,[name,text]])=>k==='app'&&(!packages.windows||x.manual)?'':
      `<label class="inline wizard-choice"><input type="radio" name="os" value="${k}" ${x.os===k?'checked':''} required><span><b>${name}${k==='app'&&packages.windows_version?' · '+esc(packages.windows_version):''}</b><small>${text}</small></span></label>`;
    panel(title,heading(2,'Where will it run?')+
      `<p>Pick a computer at <b>${esc(x.site)}</b> that stays on and can reach the switches. ${x.existing?'This site already has '+x.existing+' connected. A second one on another computer gives it a backup.':''}</p>
      ${Object.entries(kinds).map(choice).join('')}
      ${x.manual?'<p class="guard-note">This server runs with your own connector certificates, so the Windows app and one-line installs are not offered. The wizard gives you the pairing code for a manual install (docs/connectors.md).</p>':''}`+
      controls('Continue'),data=>{x.os=data.os;install()}).querySelector('[data-back]').onclick=choose;
  }

  function install(){
    stop();
    const move=x.remote?'':`<p class="guard-note">From this step on, the switches at ${esc(x.site)} are polled by its connector instead of by the server. Polling pauses until the connector is connected.</p>`;
    const first=x.os==='app'?`<ol class="wizard-steps"><li>Download the installer and run it on the site computer.<br><a class="button" href="./connectors/download/Stratum-Site-Connector-x64.msi" download>${icon('download')}Download Windows installer</a></li>
        <li>Create the setup code below and paste it into the installer's guided setup.</li></ol>`
      :`<ol class="wizard-steps"><li>Open ${x.os==='windows'?'PowerShell as an administrator':'a terminal'} on the site computer.</li><li>Create the command below, paste it there and press Enter.</li></ol>`;
    panel(title,heading(3,'Install and pair')+first+move+
      `<p>The ${x.os==='app'?'setup code':'command'} works once and for one hour. Treat it like a password until it is used.</p>`+
      controls(x.os==='app'?'Create setup code':'Create command'),async()=>{
        const issued=preview()?{id:'demo',code:'DEMO-ONLY',expires:now()+3600,install:{app:'https://stratum.example DEMO-ONLY',linux:'curl … | sudo sh   (simulated)',windows:'curl.exe … ; powershell …   (simulated)'}}
          :await api('connectors',{site:x.site,name:x.name});
        x.issued=issued;x.connected=false;
        wait();
      }).querySelector('[data-back]').onclick=where;
  }

  function wait(){
    stop();
    const issued=x.issued, text=issued.install?.[x.os]||issued.code;
    const what=!issued.install?'Pairing code':x.os==='app'?'Setup code':'Command';
    const form=panel(title,heading(4,'Waiting for the connector')+
      `<label>${what}<textarea id="wizard-code" readonly rows="${x.os==='app'||!issued.install?2:5}" spellcheck="false">${esc(text)}</textarea></label>
      <p><button type="button" id="wizard-copy">${icon('copy')}<span>Copy</span></button> <small>Works once, until ${esc(date(issued.expires))}.</small></p>
      ${issued.install?'':'<p class="guard-note">Save this code in the connector\'s pairing-code file as described in docs/connectors.md.</p>'}
      <div class="wizard-wait" id="wizard-wait" role="status"><span class="badge pending">Waiting</span> <span>Run it on the site computer. This page notices by itself when the connector connects.</span></div>
      <footer><button type="button" data-back>New code</button><button type="button" id="wizard-done" class="primary" hidden>Done</button></footer>`);
    form.querySelector('[data-back]').onclick=install;
    $('wizard-copy').onclick=async()=>{
      $('wizard-code').select();
      try{await navigator.clipboard.writeText(text);$('wizard-copy').lastElementChild.textContent='Copied'}
      catch{$('wizard-copy').lastElementChild.textContent='Press Ctrl+C'}
    };
    $('wizard-done').onclick=()=>{$('guide').close();navigate('devices')};
    const box=$('wizard-wait');
    let ticks=0;
    const check=async()=>{
      if(!box.isConnected)return stop();
      if(preview()&&++ticks>2)x.connected=true;
      let info;
      try{info=await status(x.site)}catch{return}
      if(!box.isConnected)return;
      const c=(info.connectors||[]).find(c=>c.id===issued.id);
      if(c?.state==='connected'){
        stop();
        box.innerHTML=`<span class="badge online">Connected</span> <span><b>${esc(c.name)}</b> is connected${c.version?' · version '+esc(c.version):''}${c.runtime?' · '+esc({docker:'Docker',windows:'Windows service',native:'Python'}[c.runtime]||c.runtime):''}. It starts polling the switches at ${esc(x.site)} now.</span>`;
        form.querySelector('[data-back]').hidden=true;
        $('wizard-done').hidden=false;
        $('wizard-done').textContent='Done · Show devices';
        x={};
      }else if(!c||c.state==='expired'||now()>issued.expires){
        stop();
        box.innerHTML='<span class="badge error">Expired</span> <span>The code was not used in time or was cancelled. Choose New code and try again.</span>';
      }else if(c.state==='offline'){
        box.innerHTML='<span class="badge partial">Paired</span> <span>The connector paired but is not connected right now. It reconnects by itself; check that the computer is on and can reach Stratum.</span>';
      }
    };
    timer=setInterval(check,3000);
  }

  const card=document.createElement('button');
  card.innerHTML=icon('plug')+'<b>'+title+'</b><span>Put a connector at a site: pick the computer, install, pair and watch it connect.</span>';
  card.dataset.workflow='connector';
  card.onclick=()=>{x={os:/Windows/.test(navigator.userAgent)?'app':'linux'};choose()};
  $('wizard-grid').append(card);
  return {visible:()=>{card.hidden=!preview()&&!(admin&&platformAdmin)}};
})();

// Security uses the same scoped devices, snapshots and backup permissions as Devices.
operationsPages.security=operationsPages.acls=async(root,current)=>{
  const acl=page==='acls', {esc,options}=opUI;
  // ACLs come from saved configurations, including a UniFi console's ACL rules.
  const switches=scoped().filter(d=>acl?can(d.platform,'acl_read'):!isController(d)&&!d.parent);
  const signature=JSON.stringify([page,tenant,currentUser.name,admin,switches.map(d=>[d.id,d.name])]);
  if(root.dataset.security!==signature||!root.querySelector('#security-view')){
    root.dataset.security=signature;
    root.innerHTML=`<section id="security-view" class="op-box">
      <div class="security-tools">
        <select id="security-device" aria-label="Switch">${acl?'':'<option value="">All switches</option>'}${options(switches.map(d=>[d.id,d.name]),'')}</select>
        ${acl?'<select id="security-version" aria-label="Backup version"></select><button id="read-acls">View ACLs</button>'+(admin?'<button id="new-acl" type="button">New ACL</button>':''):
          '<select id="security-state" aria-label="Port status"><option value="reported">Locked or secured</option><option value="locked">Locked only</option><option value="secured">Has secure MACs</option><option value="all">All ports</option></select>'}
        <input id="security-search" type="search" aria-label="Search security" placeholder="${acl?'Find ACL or rule':'Find switch, port or VLAN'}">
      </div>
      <p id="security-source" role="status"></p><div id="security-results"></div>
      <div id="security-pages"></div></section>`;
  }
  const picker=$('security-device'), query=$('security-search'), source=$('security-source'), out=$('security-results'), pager=$('security-pages');
  if(!switches.length){source.textContent='No switches in the selected site.';return}
  if(!acl){
    const state=$('security-state');
    const renderPorts=()=>{
      const selected=switches.filter(d=>!picker.value||d.id===picker.value);
      const rows=ports(selected.filter(d=>['online','partial'].includes(status(d))));
      const locked=rows.filter(({p})=>p.security_locked).length;
      const secured=rows.filter(({p})=>p.secure_count>0).length;
      const covered=selected.filter(d=>['online','partial'].includes(status(d))&&d.latest.ports?.some(p=>p.secure_count!=null)).length;
      source.textContent=locked+' locked · '+secured+' with secure MACs · '+covered+' of '+selected.length+' switches reporting secure addresses. Select a port for details.';
      const q=query.value.trim().toLowerCase();
      const matches=rows.filter(({d,p})=>
        (state.value==='all'||(state.value!=='secured'&&p.security_locked)||(state.value!=='locked'&&p.secure_count>0))&&
        [p.port,p.description,d.name,d.site,p.vlan].join(' ').toLowerCase().includes(q))
        .sort((a,b)=>Number(!!b.p.security_locked)-Number(!!a.p.security_locked));
      const start=Number(pager.dataset.start||0)<matches.length?Number(pager.dataset.start||0):0;
      out.innerHTML=matches.length?table(['Interface','Switch','Link','Secure MACs','VLAN','Last poll'],matches.slice(start,start+40).map(({d,p})=>[
        portLink(p,d),deviceLink(d),linkBadge(p,d.latest.model),formatCount(p.secure_count),esc(p.vlan),lastPoll(d)])):
        '<p>No matching ports in the latest reports. Unavailable counts are shown as a dash.</p>';
      pager.innerHTML=matches.length>40?'<button '+(!start?'disabled':'')+'>Previous</button><span>'+(start+1)+'–'+Math.min(matches.length,start+40)+' of '+matches.length+'</span><button '+(start+40>=matches.length?'disabled':'')+'>Next</button>':'';
      pager.onclick=e=>{if(e.target.tagName==='BUTTON'){pager.dataset.start=start+(e.target===pager.firstElementChild?-40:40);renderPorts()}};
    };
    query.oninput=picker.onchange=state.onchange=()=>{pager.dataset.start=0;renderPorts()};
    return renderPorts();
  }
  const versions=$('security-version'), read=$('read-acls');
  // Lists arrive in the vendor-neutral model (acl.py): one rule notation for every vendor,
  // with the entry as the switch stores it kept beside it.
  const familyNames={ipv4:'IPv4',ipv6:'IPv6',mac:'MAC'};
  const editable=a=>admin&&can(picker.value&&devices.find(d=>d.id===picker.value)?.platform,'acl_plan')&&!/^UniFi/.test(a.kind||'');
  const display=()=>{
    const q=query.value.trim().toLowerCase();
    const filtered=(out.lists||[]).map((a,i)=>[a,i]).filter(([a])=>[a.name,a.family,a.kind,...a.rules.map(r=>r.text+' '+r.raw),...a.bindings.map(b=>b.interface)].join(' ').toLowerCase().includes(q));
    out.innerHTML=filtered.map(([a,i])=>{
      const bound=a.bindings.length?a.bindings.map(b=>esc(b.interface)+' '+esc(b.direction)).join(', '):'not attached';
      const rows=a.rules.map(r=>`<tr class="${r.action==='deny'?'acl-deny':r.action==='remark'?'acl-remark':''}"><td>${r.seq??''}</td><td><code>${esc(r.seq!=null?r.text.replace(/^\d+ /,''):r.text)}</code>${r.partial?' <span class="badge" title="Some of this entry could not be normalized. The stored form is shown below it.">check</span>':''}${r.partial&&r.raw?`<br><small>${esc(r.raw)}</small>`:''}</td></tr>`).join('');
      return `<details open><summary><strong>${esc(a.name)}</strong> · ${esc(familyNames[a.family]||a.family)}${a.kind?' · '+esc(a.kind):''} · ${a.rules.length} entries · ${bound}</summary>
        <table class="acl-table"><thead><tr><th>Seq</th><th>Rule</th></tr></thead><tbody>${rows||'<tr><td></td><td>No entries.</td></tr>'}</tbody></table>
        ${a.partial?`<p class="guard-note">${a.partial} ${a.partial===1?'entry':'entries'} could not be fully normalized. The stored form is shown.</p>`:''}
        ${editable(a)?`<button type="button" data-edit-acl="${i}">Edit in wizard</button>`:''}</details>`}).join('')||
      '<p>'+(q?'No matching ACLs.':'No access lists in this backup.')+'</p>';
  };
  out.onclick=e=>{
    const b=e.target.closest('[data-edit-acl]');
    if(!b)return;
    const a=out.lists[Number(b.dataset.editAcl)], d=devices.find(x=>x.id===picker.value);
    const skipped=a.rules.filter(r=>r.partial).length;
    const ports=new Set((d?.latest?.ports||[]).map(p=>p.port));
    const bound=a.bindings.filter(x=>ports.has(x.interface));
    startWorkflow('acl',{site:d.site,ids:[d.id],members:{[d.id]:bound.map(x=>x.interface)},
      note:skipped?`${skipped} ${skipped===1?'entry':'entries'} could not be read exactly and ${skipped===1?'is':'are'} not included. Add ${skipped===1?'it':'them'} by hand or they will be removed.`:'',
      fields:{name:a.name,family:familyNames[a.family],direction:bound[0]?.direction==='out'?'out':'in',rules:a.rules.filter(r=>!r.partial).map(r=>r.text).join('\n')}});
  };
  if($('new-acl'))$('new-acl').onclick=()=>{const d=devices.find(x=>x.id===picker.value);startWorkflow('acl',{site:d?.site,ids:d?[d.id]:[]})};
  query.oninput=()=>{if(out.lists)display()};
  const clear=()=>{out.lists=null;out.replaceChildren();query.value=''};
  const choose=async()=>{
    clear();
    versions.replaceChildren();read.disabled=true;versions.hidden=read.hidden=false;
    const id=picker.value, base='devices/'+encodeURIComponent(id)+'/backups';
    const valid=()=>page==='acls'&&picker.isConnected&&picker.value===id&&root.dataset.security===signature;
    source.textContent='Checking backup history…';
    try{
      const data=preview()?{versions:[{id:'example',stamp:now()-3600}]}:await api(base);
      if(!valid())return;
      for(const v of data.versions)versions.add(new Option(date(v.stamp),v.id));
      read.disabled=!versions.value;
      // Without a backup there is nothing to choose: hide the empty picker and say where to get one.
      versions.hidden=read.hidden=read.disabled;
      if(read.disabled)source.innerHTML='ACLs are read from saved configurations, and this switch has none yet. '+
        (admin?'<button type="button" class="link" data-page="backups">Open Config backups</button> to capture one.':'Ask an administrator to capture one in Config backups.');
      else source.textContent='Saved configuration · Showing the newest version. Pick another to compare. Live policy may differ.';
      versions.onchange=()=>read.click();
      read.onclick=async()=>{
        const vid=versions.value;
        clear();read.disabled=true;
        try{
          const result=preview()?{lists:[
            {name:'MGMT-IN',family:'ipv4',kind:'extended',partial:0,bindings:[{interface:'Vlan20',direction:'in'}],rules:[
              {seq:10,action:'permit',text:'10 permit tcp 192.0.2.0/24 any eq 22',raw:'10 permit tcp 192.0.2.0 0.0.0.255 any eq 22'},
              {seq:20,action:'deny',text:'20 deny ip any any log',raw:'20 deny ip any any log'}]},
            {name:'GUEST-IN',family:'ipv4',kind:'extended',partial:0,bindings:[],rules:[
              {seq:10,action:'deny',text:'10 deny ip any 10.0.0.0/8',raw:'10 deny ip any 10.0.0.0 0.255.255.255'},
              {seq:20,action:'permit',text:'20 permit ip any any',raw:'20 permit ip any any'}]}
          ]}:await api(base+'/'+encodeURIComponent(vid)+'/acls');
          if(valid()&&versions.value===vid){out.lists=result.lists;display()}
        }catch(e){if(valid())out.textContent=e.message}
        finally{if(valid())read.disabled=false}
      };
      // Show the newest saved version straight away instead of waiting for a click.
      if(!read.disabled)read.click();
    }catch(e){if(valid())source.textContent=e.message}
  };
  picker.onchange=choose;
  if(versions.dataset.ready!=='yes'){versions.dataset.ready='yes';await choose()}
};

operationsPages.backups=async(root,current)=>{
  const {field,esc,panel,action}=opUI;
  // A UniFi switch's settings are captured in its console's snapshot.
  const choices=scoped().filter(d=>!['unifi-device','meraki','meraki-ms','meraki-mx'].includes(d.platform)).map(d=>[d.id,d.name]);
  if(!choices.length){root.textContent='No devices in this scope.';return}
  const id=root.querySelector('[name=device]')?.value||choices[0][0];
  const base='devices/'+encodeURIComponent(id)+'/backups';
  const data=await api(base);
  if(!current())return;
  const key=JSON.stringify([choices,id,data]);
  if(root.key===key&&root.children.length)return;
  root.key=key;
  const {versions,schedule:s}=data;
  root.innerHTML=`<div class="op-box">${field('device','Device',choices,id)}
    <p>Read-only · encrypted after redaction. Identical snapshots share one version.</p>
    <form>${field('interval','Capture interval',['0','1','6','12','24','168'].map(n=>[n,n==='0'?'Off':'Every '+n+' hours']),String(s.hours||0))}
    <div class="op-row">${action('Save schedule',true)}<button type="button" id="capture">Capture now</button><span role="status">${esc(s.outcome||'No captures')} · ${date(s.checked)} ${s.due?'· Next poll after '+date(s.due):''}</span></div></form></div>
    <h2>Version history</h2><div id="version-actions"></div>${versions.map((v,i)=>`<article class="op-row"><b>${date(v.stamp)}</b><span>${esc(v.release)} · ${v.digest.slice(0,12)}</span><button data-read="${i}">View</button></article>`).join('')||'<p>No versions yet. Enable a schedule or request a capture on the next poll.</p>'}`;
  root.querySelector('[name=device]').onchange=showOperation;
  async function save(immediate){
    const msg=root.querySelector('[role=status]');
    try{
      const hours=immediate?s.hours||0:Number(root.querySelector('[name=interval]').value);
      await api(base,{hours,immediate});root.key=null;await showOperation()
    }catch(e){msg.textContent=e.message}
  }
  root.querySelector('form').onsubmit=e=>{e.preventDefault();save(false)};
  $('capture').onclick=()=>save(true);
  if(versions.length>1){
    const list=versions.map(v=>[v.id,date(v.stamp)+' · '+v.digest.slice(0,8)]);
    const actions=$('version-actions');
    actions.innerHTML=`<form class="op-row">${field('left','Before',list,list[1][0])}${field('right','After',list)}${action('Compare',true)}</form><div></div>`;
    actions.firstElementChild.onsubmit=async e=>{
      e.preventDefault();
      const params=new URLSearchParams(new FormData(e.target));
      const output=actions.lastElementChild;
      output.textContent='Comparing…';
      try{
        const result=await api('devices/'+encodeURIComponent(id)+'/comparison?'+params);
        const count=result.rows.filter(([op])=>op!=='equal').length;
        output.innerHTML=`<label class="inline"><input type="checkbox"> Changes only · ${count} changed rows</label>
          <div class="op-scroll"><table class="op-diff"><thead><tr><th>Before</th><th>After</th></tr></thead><tbody>${result.rows.map(([op,i,a,j,b])=>`<tr class="${op}"><td><small>${i||''}</small> ${esc(a)}</td><td><small>${j||''}</small> ${esc(b)}</td></tr>`).join('')}</tbody></table></div>`;
        output.querySelector('input').onchange=e=>output.classList.toggle('only-changes',e.target.checked)
      }catch(err){output.textContent=err.message}
    }
  }
  for(const b of root.querySelectorAll('[data-read]'))b.onclick=async()=>{
    try{
      const v=versions[b.dataset.read], r=await api(base+'/'+v.id);
      if(root.key===key&&page==='backups')panel('Configuration · '+date(v.stamp),'<pre>'+esc(r.config)+'</pre>')
    }catch(e){root.querySelector('[role=status]').textContent=e.message}
  }
};

// Restore active jobs after reload, independent of the wizard and browser countdown.
window.refreshChanges=async()=>{
  if(!admin||preview())return;
  const scope=tenant;
  try{
    const jobs=await api('changeguard');
    if(tenant!==scope||!jobs)return;
    $('guard-count').hidden=!jobs.length;
    $('guard-count').textContent=jobs.length;
    const zone=$('guard-active');
    zone.innerHTML=jobs.map(j=>`<article class="op-row"><b>${escapeText(j.site)} · ${escapeText(j.kind)}</b><span>${escapeText(j.state)}</span><button data-job="${escapeText(j.id)}">Review change</button></article>`).join('');
    for(const b of zone.querySelectorAll('[data-job]'))b.onclick=()=>observeChange(b.dataset.job);
  }catch{if(page==='wizards')$('guard-active').textContent='ChangeGuard status unavailable. Device timers continue independently.'}
};
function observeChange(id){
  const {panel,esc}=opUI;
  const form=panel('ChangeGuard','<div id="guard-progress" role="status">Checking devices…</div><footer id="guard-controls"></footer>');
  const zone=$('guard-progress'),controls=$('guard-controls'),path='changeguard/'+id;
  const valid=()=>zone.isConnected&&$('guide').open;
  let busy=false,job,stamp;
  const messages={
    queued:'Waiting for the deployment worker.',preflight:'Checking device identity, policies and rollback support.',
    applying:'Arming native timers and applying the approved configuration.',
    pending:'Check connectivity before confirming. Confirmation closes five seconds early for verification.',
    confirming:'Confirmation requested. Verifying the running configuration and routing health.',
    committing:'Confirming on the switches. Keep recovery access available.',
    confirmed:'Running configuration confirmed on all targets. Startup configuration was not saved.',
    reverting:'Waiting for switch timers to expire. ChangeGuard will verify each baseline.',
    verifying:'Checking the original configuration on every switch.',
    rolled_back:'Original configuration verified on all switches.',
    uncertain:'Recovery could not be verified. Check each switch before retrying verification.',
    rejected:'The change was rejected before deployment.',cancelled:'Cancelled before deployment.'
  };
  function display(){
    if(!valid()||!job)return;
    const sec=Math.max(0,Math.ceil(job.deadline-job.server_time-(performance.now()-stamp)/1000));
    const timer=['applying','pending','confirming','committing'].includes(job.state);
    zone.innerHTML=`<small>${job.remote?"Remote connector · ":""}${esc(job.site)} · ${esc(job.kind)} · ${esc(job.actor)}</small>
      <h3>${esc(job.state)} ${timer?`<strong>${sec}s</strong>`:''}</h3>
      <p>${esc(job.remote && job.state==='queued'?'Waiting for the approved site connector.':messages[job.state])}</p>${job.reason?`<p class="vpc-risk">${esc(job.reason)}</p>`:''}`;
    const buttons=(job.state==='uncertain'?'<button type="button" data-act="verify">Verify rollback</button>':'')+
      (['queued','preflight','applying','pending','confirming'].includes(job.state)?'<button type="button" data-act="rollback">Cancel / let revert</button>':'')+
      (job.state==='pending'&&sec>5?'<button type="button" class="primary" data-act="confirm">Confirm change</button>':'');
    if(controls.innerHTML!==buttons)controls.innerHTML=buttons;
  }
  async function refresh(act){
    if(busy||!valid())return;
    busy=true;
    try{
      const started=performance.now();
      job=await api(path+(act?'/'+act:''),act?{}:undefined);
      if(!valid())return;
      stamp=started;display();form.querySelector('[role=alert]').textContent='';
      if(!job.active||job.state==='uncertain'){window.refreshChanges();if(page==='wizards')showOperation()}
    }catch(e){
      if(valid()){form.querySelector('[role=alert]').textContent=e.message+' No success assumed.';controls.replaceChildren()}
    }finally{busy=false}
  }
  controls.onclick=e=>{if(e.target.dataset.act)refresh(e.target.dataset.act)};
  const poll=setInterval(()=>{
    if(!valid()||job&&!job.active){clearInterval(poll);return}
    if(job?.state!=='uncertain')refresh()
  },1000);
  refresh()
}

operationsPages.compliance=async(root,current)=>{
  const {esc,panel,action}=opUI;
  const {templates,policies,devices:rows}=await api('compliance');
  if(!current())return;
  const sites=locations.filter(s=>!$('site').value||s.name===$('site').value);
  root.innerHTML='<h2>Configuration compliance</h2><p>Checks look for explicit settings in the latest sanitized backup. Defaults and inherited policies may require manual review.</p>'+sites.map(({name})=>{
    const list=policies[name]||[];
    return `<article><div class="op-row"><b>${esc(name)}</b><button data-controls="${esc(name)}">Choose templates · ${list.length}</button></div>
    ${list.length?rows.filter(r=>r.site===name).map(r=>`<details><summary>${esc(r.name)} · ${Object.values(r.checks).includes('Unavailable')?'Unavailable':Object.values(r.checks).filter(s=>s==='Pass').length+' / '+list.length+' passed'} · ${date(r.stamp)}</summary>
    ${list.map(k=>`<p>${esc(templates[k])} · <strong class="${r.checks[k]==='Fail'?'removed':r.checks[k]==='Pass'?'added':''}">${r.checks[k]}</strong></p>`).join('')}</details>`).join(''):'<p>No active checks.</p>'}</article>`
  }).join('');
  for(const b of root.querySelectorAll('[data-controls]'))b.onclick=()=>{
    const site=b.dataset.controls;
    const form=panel(site,Object.entries(templates).map(([k,v])=>`<label class="inline"><input type="checkbox" name="rule" value="${k}" ${policies[site]?.includes(k)?'checked':''}> ${esc(v)}</label>`).join('')+action('Apply checks',true),async()=>{
      await api('compliance',{site,templates:new FormData(form).getAll('rule')});
      $('guide').close();showOperation()
    })
  }
};

operationsPages.firmware=async(root,current)=>{
  const {esc,field,panel,action}=opUI;
  const {targets,devices:all}=preview()?{targets:{},devices:scoped().map(d=>({...d,version:d.latest.release,model:d.latest.model,status:'No target'}))}:await api('firmware');
  if(!current())return;
  const rows=all.filter(r=>!$('site').value||r.site===$('site').value);
  const key=JSON.stringify([targets,rows]);
  if(root.children.length&&root.key===key)return;
  root.key=key;
  const groups=new Map();
  for(const r of rows){
    const key=JSON.stringify([r.platform,r.model,r.version]);
    if(!groups.has(key))groups.set(key,[]);
    groups.get(key).push(r)
  }
  root.innerHTML=`<div class="op-row"><h2>Firmware inventory</h2>${admin&&!currentUser.scope?'<button id="target-version">Manage targets</button>':''}</div>
    <p>${rows.filter(r=>r.status==='Compliant').length} compliant · ${rows.filter(r=>r.status==='Mismatch').length} mismatched · ${rows.length} in scope</p>`+
    (Array.from(groups.values()).map(group=>{
      const r=group[0];
      return `<details><summary>${esc(platforms[r.platform])} · ${esc(r.model)} · ${esc(r.version)} · ${group.length} devices · <strong>${esc(r.status)}</strong> · target ${esc(r.target||'unset')}</summary>
      ${group.map(d=>`<article class="op-row"><b>${esc(d.name)}</b><span>${esc(d.site)}</span>${d.status==='Mismatch'?`<button data-stage="${esc(d.id)}">Plan upgrade</button>`:''}</article>`).join('')}</details>`
    }).join('')||'<p>No devices in this scope.</p>');
  const edit=$('target-version');
  if(edit)edit.onclick=()=>{
    const f=panel('Organization targets','<p>Applies across all sites. Clear a version to remove the target.</p>'+field('platform','Platform',Object.entries(platforms))+field('version','Exact version',null,'',true)+action('Save target',true),async values=>{
      await api('firmware',values);$('guide').close();showOperation()
    });
    const update=()=>f.elements.version.value=targets[f.elements.platform.value]||'';
    f.elements.platform.onchange=update;update()
  };
  for(const b of root.querySelectorAll('[data-stage]'))b.onclick=()=>{
    const d=rows.find(r=>r.id===b.dataset.stage);
    startWorkflow('firmware',{site:d.site,platform:d.platform,ids:[d.id],fields:{version:d.target}})
  }
};

operationsPages.alerts=async(root,current)=>{
  const {esc,panel,field,action}=opUI;
  const [data,mail]=await Promise.all([api('alerts'),api('mail').catch(()=>null)]);
  if(!current())return;
  const rules={device:'Device down',port:'Port down',connector:'Connector down',config:'Configuration changed'};
  const site=$('site').value;
  const rows=data.events.filter(r=>!site||site===r.site);
  const sites=locations.filter(s=>!site||s.name===site);
  if(!sites.length){root.textContent='Create a site first.';return}
  root.innerHTML=(mail?mailSection(mail,site):'')+'<h2>Notification rules</h2><p>Choose a rule to manage site deliveries. Email goes through the mailbox above; webhooks and Teams use the destinations configured on the worker.</p><div class="op-grid">'+Object.entries(rules).map(([kind,name])=>{
    const active=data.rules.filter(r=>r.kind===kind&&r.channels.length&&(!site||r.site===site));
    return `<button data-rule="${kind}">${icon('pulse')}<b>${name}</b><span>${site?esc(active[0]?.channels.join(' · ')||'Off'):active.length+' sites enabled'}</span></button>`
  }).join('')+'</div><h2>Delivery history</h2>'+ (rows.map(r=>`<article class="op-row"><b>${esc(r.site)} · ${esc(r.message)}</b><span>${date(r.stamp)} · ${r.channel} · ${r.outcome} · ${r.attempts} attempts</span></article>`).join('')||'<p>No notifications recorded.</p>');
  for(const b of root.querySelectorAll('[data-rule]'))b.onclick=()=>{
    const kind=b.dataset.rule;
    const f=panel(rules[kind],field('site','Site',sites.map(s=>s.name),site)+['email','webhook','teams'].map(ch=>`<label class="inline"><input name="channel" type="checkbox" value="${ch}"> ${ch}</label>`).join('')+'<p>Clear all channels to turn this rule off.</p>'+action('Save rule',true),async values=>{
      await api('alerts',{site:values.site,kind,channels:new FormData(f).getAll('channel')});
      $('guide').close();showOperation()
    });
    const select=()=>{const rule=data.rules.find(r=>r.site===f.elements.site.value&&r.kind===kind);for(const box of f.querySelectorAll('[name=channel]'))box.checked=!!rule?.channels.includes(box.value)};
    f.elements.site.onchange=select;select()
  };
  if(mail)bindMail(root,mail);
};

// Alert email (mail.py). The simple path is one click: Sign in with Google or
// Sign in with Microsoft. More ways to connect (own app registration, Google
// service account, SMTP with a password) sit behind "More ways to connect".
const MAIL_STATUS={ready:['online','Working'],untested:['pending','Connected'],connect:['pending','Sign-in needed'],failing:['error','Failing'],incomplete:['muted','Not set up']};
const MAIL_METHODS={
  google:[['service','Service account with domain-wide delegation (Google Workspace)'],['oauth','Your own Google OAuth app']],
  microsoft:[['app','App registration with Mail.Send'],['oauth','Your own Microsoft app, signed-in mailbox']],
  smtp:[['password','User name and password']]
};
const MAIL_LOGOS={
  google:'<svg viewBox="0 0 48 48" width="18" height="18" aria-hidden="true"><path fill="#FFC107" d="M43.6 20.5H42V20H24v8h11.3C33.7 32.7 29.2 36 24 36c-6.6 0-12-5.4-12-12s5.4-12 12-12c3.1 0 5.8 1.2 7.9 3.1l5.7-5.7C34 6.1 29.3 4 24 4 12.9 4 4 12.9 4 24s8.9 20 20 20 20-8.9 20-20c0-1.3-.1-2.4-.4-3.5z"/><path fill="#FF3D00" d="m6.3 14.7 6.6 4.8C14.7 15.1 19 12 24 12c3.1 0 5.8 1.2 7.9 3.1l5.7-5.7C34 6.1 29.3 4 24 4 16.3 4 9.7 8.3 6.3 14.7z"/><path fill="#4CAF50" d="M24 44c5.2 0 9.9-2 13.4-5.2l-6.2-5.2C29.2 35.1 26.7 36 24 36c-5.2 0-9.6-3.3-11.3-8l-6.5 5C9.5 39.6 16.2 44 24 44z"/><path fill="#1976D2" d="M43.6 20.5H42V20H24v8h11.3c-.8 2.2-2.2 4.2-4.1 5.6l6.2 5.2C37 39.2 44 34 44 24c0-1.3-.1-2.4-.4-3.5z"/></svg>',
  microsoft:'<svg viewBox="0 0 21 21" width="18" height="18" aria-hidden="true"><path fill="#f25022" d="M1 1h9v9H1z"/><path fill="#7fba00" d="M11 1h9v9h-9z"/><path fill="#00a4ef" d="M1 11h9v9H1z"/><path fill="#ffb900" d="M11 11h9v9h-9z"/></svg>'
};
function mailSection(mail,site){
  const esc=escapeText;
  const org=mail.organization;
  const list=mail.sites.filter(s=>!site||s.site===site);
  const status=s=>{const [tone,text]=MAIL_STATUS[s?.status||'incomplete']||MAIL_STATUS.incomplete;return `<span class="badge ${tone}">${text}</span>`};
  const signin=key=>`<div class="mail-signin">${['google','microsoft'].map(p=>`<button class="mail-provider" data-mail-signin="${p}" data-site="${esc(key)}" ${!mail.signin[p]&&!mail.can_platform?'disabled title="Not set up on this Stratum yet"':''}>${MAIL_LOGOS[p]}Sign in with ${p==='google'?'Google':'Microsoft'}</button>`).join('')}</div>
    <button class="link" data-mail-sender="${esc(key)}">More ways to connect, including SMTP with a password</button>`;
  const chips=(key,items,own)=>`<div class="mail-chips">${items.map(a=>`<span class="mail-chip">${esc(a)}${own?`<button aria-label="Remove ${esc(a)}" data-mail-remove="${esc(a)}" data-site="${esc(key)}">×</button>`:''}</span>`).join('')||'<small>No one yet</small>'}</div>
    ${own?`<form class="mail-add" data-mail-add="${esc(key)}"><input type="email" name="address" maxlength="254" placeholder="Add an email address" required><button type="submit">Add</button></form>`:''}`;
  const sender=s=>`<p class="mail-from"><b>${esc(s.sender||'Waiting for sign-in')}</b><small>${esc(s.label)}</small></p>${s.problem?`<p class="alert">${esc(s.problem)}</p>`:''}`;
  const actions=(key,s)=>`<div class="mail-actions"><button data-mail-test="${esc(key)}">Send test</button>
    ${s.method==='oauth'&&!s.connected?`<button class="primary" data-mail-connect="${esc(key)}">Sign in again</button>`:''}
    ${s.certificate?`<button data-mail-cert="${esc(key)}">Download certificate</button>`:''}
    <button data-mail-change="${esc(key)}">Change</button><button data-mail-remove-sender="${esc(key)}">${key?'Use organization mailbox':'Disconnect'}</button></div>`;
  const orgCard=`<article class="mail-card"><header><b>Organization</b>${status(org.sender)}</header>
    ${org.sender?sender(org.sender)+(mail.can_organization?actions('',org.sender):''):
      mail.can_organization?'<p>Send alert email from your own mailbox. Sign in once and you are done.</p>'+signin(''):'<p>No mailbox yet. Organization administrators set it up.</p>'}
    <div class="mail-to"><small>Alert email goes to</small>${chips('',org.recipients,mail.can_organization)}</div></article>`;
  const siteCards=list.map(s=>{
    const own=s.recipients!==null&&s.recipients!==undefined;
    return `<article class="mail-card"><header><b>${esc(s.site)}</b>${s.sender?status(s.sender):'<span class="badge muted">Organization mailbox</span>'}</header>
    ${s.sender?sender(s.sender)+actions(s.site,s.sender):`<p>Sends from ${esc(s.effective_sender||'the organization mailbox, once it is set up')}.</p><button class="link" data-mail-change="${esc(s.site)}">Use a different mailbox for this site</button>`}
    <div class="mail-to"><small>${own?'Alert email for this site goes to':"Alert email for this site goes to the organization's recipients"}</small>${chips(s.site,own?s.recipients:s.effective_recipients,own)}
    <button class="link" data-mail-own="${esc(s.site)}" data-own="${own?'0':'1'}">${own?"Use the organization's recipients":'Use different recipients for this site'}</button></div></article>`}).join('');
  return `<div class="op-row mail-head"><h2>Email delivery</h2>${mail.can_platform?'<button class="link" data-mail-apps>Sign-in apps</button>':''}</div>
    <p>Alerts and automation email are sent from your organization's own mailbox. A site can use its own mailbox or recipients.</p>
    ${mail.notice?`<p class="alert">${esc(mail.notice)} <button class="link" data-mail-apps>Renew now</button></p>`:''}
    <div class="mail-grid">${orgCard}${siteCards}</div>`;
}
function bindMail(root,mail){
  const {esc,panel,action}=opUI;
  const find=key=>key?mail.sites.find(s=>s.site===key):{site:'',sender:mail.organization.sender,recipients:mail.organization.recipients};
  const refresh=()=>{if($('guide').open)$('guide').close();showOperation()};
  const recipientsOf=key=>{const s=find(key);return (key?(s.recipients??s.effective_recipients):s.recipients)||[]};
  const save=async(key,list)=>{await api('mail/recipients',{site:key,recipients:list});refresh()};
  const fail=error=>alert(error.message);
  // The sign-in opens in a new tab; this page notices when the mailbox changes.
  const openSignIn=async(path,body)=>{
    const tab=window.open('about:blank','_blank');
    try{
      const r=await api(path,body);
      if(tab){tab.opener=null;tab.location=r.url}else{location.href=r.url;return}
      const before=JSON.stringify(find(body.site||'').sender);
      for(let i=0;i<90;i++){
        await new Promise(done=>setTimeout(done,2000));
        const now=await api('mail').catch(()=>null);
        const s=now&&(body.site?now.sites.find(x=>x.site===body.site)?.sender:now.organization.sender);
        if(now&&JSON.stringify(s)!==before){showOperation();return}
        if(!root.isConnected)return
      }
    }catch(error){tab?.close();fail(error)}
  };
  const signIn=b=>{
    const p=b.dataset.mailSignin;
    if(!mail.signin[p]&&mail.can_platform){
      // No Microsoft app yet: Stratum registers one, then signs in to the mailbox.
      if(p==='microsoft')return mailMicrosoftSetup(refresh,()=>{$('guide').close();openSignIn('mail/signin',{site:b.dataset.site||'',provider:p})});
      return mailAppsPanel(p,refresh)
    }
    openSignIn('mail/signin',{site:b.dataset.site||'',provider:p})
  };
  for(const b of root.querySelectorAll('[data-mail-signin]'))b.onclick=()=>signIn(b);
  for(const b of root.querySelectorAll('[data-mail-sender]'))b.onclick=()=>mailSenderPanel(b.dataset.mailSender,find(b.dataset.mailSender).sender,mail.redirect_uri,refresh);
  for(const b of root.querySelectorAll('[data-mail-change]'))b.onclick=()=>{
    const key=b.dataset.mailChange;
    const f=panel(key?`Mailbox for ${key}`:'Organization mailbox',`<p>Sign in to the mailbox Stratum should send from. The current one keeps working until you finish.</p>
      <div class="mail-signin">${['google','microsoft'].map(p=>`<button type="button" class="mail-provider" data-mail-signin="${p}" data-site="${esc(key)}" ${!mail.signin[p]&&!mail.can_platform?'disabled':''}>${MAIL_LOGOS[p]}Sign in with ${p==='google'?'Google':'Microsoft'}</button>`).join('')}</div>
      <button type="button" class="link" data-more>More ways to connect, including SMTP with a password</button>`);
    for(const x of f.querySelectorAll('[data-mail-signin]'))x.onclick=()=>{$('guide').close();signIn(x)};
    f.querySelector('[data-more]').onclick=()=>mailSenderPanel(key,find(key).sender,mail.redirect_uri,refresh)
  };
  for(const b of root.querySelectorAll('[data-mail-remove-sender]'))b.onclick=async()=>{
    const key=b.dataset.mailRemoveSender;
    if(!key&&!confirm('Disconnect the organization mailbox? Alert email stops until another mailbox is connected.'))return;
    try{await api('mail/sender',{site:key,provider:''});refresh()}catch(e){fail(e)}
  };
  for(const f of root.querySelectorAll('[data-mail-add]'))f.onsubmit=async e=>{
    e.preventDefault();
    const key=f.dataset.mailAdd, address=f.elements.address.value.trim().toLowerCase();
    if(!address)return;
    try{await save(key,[...new Set([...recipientsOf(key),address])])}catch(err){fail(err)}
  };
  for(const b of root.querySelectorAll('[data-mail-remove]'))b.onclick=async()=>{
    const key=b.dataset.site;
    try{await save(key,recipientsOf(key).filter(a=>a!==b.dataset.mailRemove))}catch(e){fail(e)}
  };
  for(const b of root.querySelectorAll('[data-mail-own]'))b.onclick=async()=>{
    const key=b.dataset.mailOwn;
    try{await save(key,b.dataset.own==='1'?[...mail.organization.recipients]:null)}catch(e){fail(e)}
  };
  for(const b of root.querySelectorAll('[data-mail-test]'))b.onclick=()=>{
    const key=b.dataset.mailTest;
    panel('Send a test email','<p>Stratum sends a test email right now through '+(key?`the mailbox site ${esc(key)} uses`:'the organization mailbox')+'.</p><label>Send to (leave blank for the alert recipients)<input name="to" type="email" maxlength="254"></label>'+action('Send test',true),async(values,form)=>{
      const r=await api('mail/test',{site:key,to:values.to||''});
      if(!r.sent)throw Error(r.problem||'The test email was not sent');
      form.querySelector('[role=alert]').textContent=`Sent to ${r.recipients} recipient${r.recipients===1?'':'s'}. Check the inbox, then close this window.`;
      setTimeout(()=>showOperation(),50)
    })
  };
  for(const b of root.querySelectorAll('[data-mail-connect]'))b.onclick=()=>openSignIn('mail/connect',{site:b.dataset.mailConnect});
  for(const b of root.querySelectorAll('[data-mail-cert]'))b.onclick=()=>{
    const s=find(b.dataset.mailCert).sender;
    const link=document.createElement('a');
    link.href=URL.createObjectURL(new Blob([s.certificate],{type:'application/x-pem-file'}));
    link.download=`stratum-mail-${(b.dataset.mailCert||'organization').replace(/[^\w.-]+/g,'-')}.cer`;
    link.click();setTimeout(()=>URL.revokeObjectURL(link.href),1000)
  };
  for(const b of root.querySelectorAll('[data-mail-apps]'))b.onclick=()=>mailAppsPanel('',refresh);
}
// Platform administrators register one Google and one Microsoft app for the
// whole installation, once. Every organization then signs in with one click.
async function mailAppsPanel(focus,done,problem=''){
  const {esc,panel,action}=opUI;
  const a=await api('mail/apps');
  const day=t=>new Date(t*1000).toLocaleDateString(undefined,{year:'numeric',month:'long',day:'numeric'});
  const ms=a.microsoft;
  // Microsoft: Stratum can register the app itself; the steps are the fallback.
  const auto=ms.from_environment?'':`<div class="mail-auto">
    ${ms.automatic?`<p>Registered by Stratum as <b>Stratum email</b>${ms.secret_expires?`. Its secret is valid until <b>${esc(day(ms.secret_expires))}</b>`:''}.${ms.consented===false?' Each directory approves it at its first sign-in.':''}</p>`:
      '<p>Stratum can register the app for you: sign in once as a Microsoft 365 administrator and it creates the app, its permissions and secret.</p>'}
    <button type="button" class="mail-provider" data-ms-auto>${MAIL_LOGOS.microsoft}${ms.automatic?'Renew with Microsoft':'Set up automatically with Microsoft'}</button>
    ${problem?`<p class="alert">${esc(problem)}</p>`:''}</div>`;
  const block=(p,title,steps,extra='')=>{
    const x=a[p];
    const fields=x.from_environment?'<p class="alert">Set by STRATUM_'+p.toUpperCase()+'_CLIENT_ID on the server; change it there.</p>':`
      <label>Client ID<input name="${p}_client_id" maxlength="200" value="${esc(x.client_id)}"></label>
      <label>Client secret<input name="${p}_client_secret" type="password" autocomplete="off" maxlength="2000" placeholder="${x.secret_set?'Saved · leave blank to keep':''}"></label>${extra}`;
    const manual=p==='microsoft'&&!x.from_environment;
    return `<fieldset class="mail-app" ${focus&&focus!==p?'hidden':''}><legend>${title}</legend>${manual?auto+`<details class="mail-manual" ${problem||(x.client_id&&!x.automatic)?'open':''}><summary>Set it up by hand</summary>${steps}${fields}</details>`:steps+fields}</fieldset>`
  };
  const uri=`<code>${esc(a.redirect_uri)}</code>`;
  const f=panel('Sign-in apps',`<p>Set these up once for this Stratum. After that, every organization connects its mailbox with one click.</p>
    ${block('google','Sign in with Google',`<ol class="mail-steps"><li>In Google Cloud, turn on the <b>Gmail API</b>.</li><li>OAuth consent screen: User type <b>External</b> (or Internal if only your own Workspace uses Stratum). Add the scope <code>…/auth/gmail.send</code> and publish the app. Google reviews apps that ask for Gmail scopes; until then each customer sees an "unverified app" notice, and an app left in Testing loses its sign-ins after 7 days.</li><li>Credentials › Create OAuth client ID › <b>Web application</b>, authorized redirect URI ${uri}.</li></ol>`)}
    ${block('microsoft','Sign in with Microsoft',`<ol class="mail-steps"><li>Microsoft Entra › App registrations › New registration. Supported accounts: <b>Accounts in any organizational directory</b> (multitenant). Redirect URI: Web, ${uri}.</li><li>API permissions › Microsoft Graph › <b>Delegated</b>: Mail.Send, User.Read, offline_access.</li><li>Certificates &amp; secrets › New client secret. Copy its <b>value</b>.</li></ol>`,
      `<label>Directory <small>(organizations for any work account, common to also allow outlook.com)</small><input name="microsoft_directory" maxlength="253" value="${esc(a.microsoft.directory||'')}" placeholder="organizations"></label>`)}
    `+action('Save sign-in apps',true),async values=>{
      const keys=p=>a[p].from_environment?null:{client_id:values[p+'_client_id']||'',client_secret:values[p+'_client_secret']||'',directory:values[p+'_directory']||''};
      await api('mail/apps',{google:keys('google'),microsoft:keys('microsoft')});done()
    });
  const go=f.querySelector('[data-ms-auto]');
  if(go)go.onclick=()=>mailMicrosoftSetup(done);
  return f
}
// Stratum registers its own Microsoft app. The administrator signs in once at
// microsoft.com/devicelogin with a code; the server creates the app registration,
// permissions and secret and saves them (mail.setup_start / setup_poll).
async function mailMicrosoftSetup(done,next){
  const {esc,panel}=opUI;
  const tab=window.open('about:blank','_blank');
  let s;
  try{s=await api('mail/apps/microsoft/setup',{})}
  catch(error){tab?.close();return mailAppsPanel('microsoft',done,error.message)}
  if(tab){tab.opener=null;tab.location=s.verification_uri}
  const copy=()=>navigator.clipboard?.writeText(s.user_code).then(()=>true,()=>false);
  const copied=await copy();
  const f=panel('Set up Sign in with Microsoft',`<ol class="mail-steps mail-setup">
      <li>${tab?'On the Microsoft page that just opened':`Open <a href="${esc(s.verification_uri)}" target="_blank" rel="noopener">${esc(s.verification_uri)}</a>`}, enter this code${copied?' (it is copied, just paste it)':''}:
        <div class="mail-code"><b>${esc(s.user_code)}</b><button type="button" class="link" data-copy>Copy</button></div></li>
      <li>Sign in as a Microsoft 365 administrator and accept the permissions Microsoft shows for <b>Microsoft Graph Command Line Tools</b>.</li>
      <li>That's it. Stratum creates the app registration <b>Stratum email</b> with its permissions and secret, and saves them.</li></ol>
    <p class="mail-wait" data-state>Waiting for you to sign in…</p><div data-done></div>`);
  f.dataset.setup=s.id;
  f.querySelector('[data-copy]').onclick=copy;
  const state=f.querySelector('[data-state]'), after=f.querySelector('[data-done]');
  const open=()=>$('guide').open&&f.dataset.setup===s.id;
  const finish=(html,bind)=>{after.innerHTML=html;bind?.()};
  let wait=s.interval, until=Date.now()+s.expires_in*1000;
  while(Date.now()<until){
    await new Promise(r=>setTimeout(r,wait*1000));
    if(!open())return;
    const r=await api('mail/apps/microsoft/setup/check',{id:s.id}).catch(()=>({status:'waiting'}));
    if(!open())return;
    if(r.status==='waiting'){if(r.slow)wait+=5;continue}
    if(r.status==='done'){
      state.textContent='Done. Stratum registered its Microsoft app'+(r.apps.microsoft.secret_expires?` (secret valid until ${new Date(r.apps.microsoft.secret_expires*1000).toLocaleDateString()})`:'')+'.';
      state.classList.remove('mail-wait');
      return finish(next?`<button type="button" class="mail-provider" data-next>${MAIL_LOGOS.microsoft}Now sign in to the mailbox</button>`:'<button type="button" class="primary" data-close>Close</button>',()=>{
        f.querySelector('[data-next]')?.addEventListener('click',next);
        f.querySelector('[data-close]')?.addEventListener('click',done)
      })
    }
    state.classList.remove('mail-wait');
    state.textContent='';
    return finish(`<p class="alert">${esc(r.problem||'The setup did not finish.')}</p><div class="mail-row"><button type="button" class="primary" data-again>Try again</button><button type="button" class="link" data-manual>Set it up by hand instead</button></div>`,()=>{
      f.querySelector('[data-again]').onclick=()=>mailMicrosoftSetup(done,next);
      f.querySelector('[data-manual]').onclick=()=>mailAppsPanel('microsoft',done,r.problem||'')
    })
  }
  if(open()){state.classList.remove('mail-wait');state.textContent='The code expired. Start again.';finish('<button type="button" class="primary" data-again>Start again</button>',()=>{f.querySelector('[data-again]').onclick=()=>mailMicrosoftSetup(done,next)})}
}
function mailSenderPanel(key,s,redirect,done){
  const {esc,action,panel}=opUI;
  const opt=(v,l,cur)=>`<option value="${v}" ${v===cur?'selected':''}>${esc(l)}</option>`;
  const provider=s&&!s.shared?s.provider:'smtp';
  const steps={
    'smtp:password':`<p>Any mail server that accepts a user name and password over STARTTLS (port 587) or TLS (port 465). Microsoft 365 and Google often turn this off for their mailboxes; use Sign in with Microsoft or Google there.</p>`,
    'google:service':`<ol><li>In Google Cloud, turn on the <b>Gmail API</b> and create a <b>service account</b>. Under Keys, add a JSON key and paste the file below.</li>
      <li>In the Google Admin console, open Security › Access and data control › API controls › <b>Domain-wide delegation</b>. Add the service account's client ID with the scope <code>https://www.googleapis.com/auth/gmail.send</code>.</li>
      <li>Enter the Workspace mailbox to send from, for example alerts@yourdomain.com.</li></ol>`,
    'google:oauth':`<ol><li>In Google Cloud, turn on the <b>Gmail API</b>. On the OAuth consent screen choose <b>Internal</b> for Workspace (an External app in Testing loses its sign-in after 7 days).</li>
      <li>Under Credentials, create an <b>OAuth client ID</b> of type Web application with this authorized redirect URI:<br><code>${esc(redirect)}</code></li>
      <li>Paste the client ID and secret, save, then choose <b>Sign in again</b> and sign in as the sending mailbox.</li></ol>`,
    'microsoft:app':`<ol><li>In Microsoft Entra, open App registrations › <b>New registration</b> (single tenant). Copy the Directory (tenant) ID and Application (client) ID here.</li>
      <li>API permissions › Add › Microsoft Graph › <b>Application</b> permissions › <b>Mail.Send</b>, then <b>Grant admin consent</b>.</li>
      <li>Credential: keep <b>Certificate</b>. Save, choose <b>Download certificate</b> and upload it under Certificates &amp; secrets. Or paste a client secret's value.</li>
      <li>Limit the app to the sending mailbox with Exchange Online <b>RBAC for Applications</b>, so it cannot send as anyone else.</li></ol>`,
    'microsoft:oauth':`<ol><li>In Microsoft Entra, open App registrations › New registration. Add a <b>Web</b> redirect URI:<br><code>${esc(redirect)}</code></li>
      <li>API permissions › Microsoft Graph › <b>Delegated</b>: Mail.Send, User.Read and offline_access.</li>
      <li>Certificates &amp; secrets › New client secret. Paste the client ID, the secret's value and your directory (tenant) ID, save, then choose <b>Sign in again</b> as the sending mailbox.</li></ol>`
  };
  const f=panel(key?`More ways to connect · ${key}`:'More ways to connect',`
    <label>Connect with<select name="provider">${opt('smtp','SMTP server (user name and password)',provider)}${opt('microsoft','Microsoft 365, your own app registration',provider)}${opt('google','Google Workspace, service account or your own app',provider)}</select></label>
    <label data-mail="method">Sign-in<select name="method"></select></label>
    <div data-mail="steps" class="mail-steps"></div>
    <label data-mail="host">Mail server<input name="host" maxlength="253" value="${esc(s?.host||'')}" placeholder="smtp.example.com"></label>
    <div data-mail="smtp_row" class="mail-row">
      <label>Port<select name="port">${['587','465','25','2525'].map(p=>opt(p,p,String(s?.port||587))).join('')}</select></label>
      <label>Security<select name="security">${opt('starttls','STARTTLS',s?.security||'starttls')}${opt('tls','TLS',s?.security)}</select></label></div>
    <label data-mail="username">User name<input name="username" maxlength="254" autocomplete="off" value="${esc(s?.username||'')}"></label>
    <label data-mail="password">Password<input name="password" type="password" autocomplete="new-password" maxlength="500" placeholder="${s?.password_set?'Saved · leave blank to keep':''}"></label>
    <label data-mail="sender">Send from (address)<input name="sender" type="email" maxlength="254" value="${esc(s?.sender||'')}"></label>
    <label data-mail="display">Display name<input name="display" maxlength="80" placeholder="Stratum" value="${esc(s?.display||'')}"></label>
    <label data-mail="service_key">Service account key (JSON)<textarea name="service_key" rows="5" maxlength="10000" placeholder="${s?.secret_set&&s.method==='service'?'Saved · paste a new key to replace it':'{ &quot;type&quot;: &quot;service_account&quot;, … }'}"></textarea></label>
    <label data-mail="directory">Directory (tenant) ID<input name="directory" maxlength="253" value="${esc(s?.directory||'')}" placeholder="00000000-0000-0000-0000-000000000000"></label>
    <label data-mail="client_id">Application (client) ID<input name="client_id" maxlength="200" value="${esc(s?.shared?'':s?.client_id||'')}"></label>
    <label data-mail="credential">Credential<select name="credential">${opt('certificate','Certificate created by Stratum (recommended)',s?.credential||'certificate')}${opt('secret','Client secret',s?.credential)}</select></label>
    <label data-mail="client_secret">Client secret value<input name="client_secret" type="password" autocomplete="off" maxlength="2000" placeholder="${s?.secret_set?'Saved · leave blank to keep':''}"></label>
    <label data-mail="new_certificate" class="inline"><input type="checkbox" name="new_certificate"> Create a new certificate (upload it to Entra again)</label>
    `+action('Save',true),async values=>{
      const body={site:key,provider:values.provider||'',method:values.method||'',sender:values.sender||'',display:values.display||'',
        directory:values.directory||'',client_id:values.client_id||'',client_secret:values.client_secret||'',credential:values.credential||'',
        service_key:values.service_key||'',new_certificate:!!values.new_certificate,
        host:values.host||'',port:Number(values.port)||587,security:values.security||'starttls',username:values.username||'',password:values.password||''};
      await api('mail/sender',body);
      if(body.provider==='smtp'){
        const r=await api('mail/test',{site:key,to:''}).catch(e=>({sent:false,problem:e.message}));
        if(!r.sent&&r.problem!=='No alert email recipients are set'){done();alert('Saved, but the first email did not go out: '+r.problem);return}
      }
      done()
    });
  const show=()=>{
    const p=f.elements.provider.value, m=f.elements.method;
    const keep=m.value||s?.method;
    m.innerHTML=(MAIL_METHODS[p]||[]).map(([v,l])=>opt(v,l,keep)).join('');
    const method=m.value, kind=p+':'+method, cred=f.elements.credential.value, smtp=p==='smtp';
    const visible={method:!!p&&!smtp,steps:!!p,sender:!!p&&method!=='oauth',display:!!p,service_key:kind==='google:service',
      host:smtp,smtp_row:smtp,username:smtp,password:smtp,
      directory:p==='microsoft',client_id:!smtp&&!!p&&kind!=='google:service',credential:kind==='microsoft:app',
      client_secret:!smtp&&!!p&&kind!=='google:service'&&(kind!=='microsoft:app'||cred==='secret'),
      new_certificate:kind==='microsoft:app'&&cred==='certificate'&&!!s?.certificate};
    for(const el of f.querySelectorAll('[data-mail]')){
      const on=visible[el.dataset.mail];el.hidden=!on;
      for(const input of el.querySelectorAll('input,select,textarea'))input.disabled=!on
    }
    f.querySelector('[data-mail=steps]').innerHTML=steps[kind]||'';
    f.elements.sender.required=visible.sender;
    f.elements.host.required=smtp
  };
  f.elements.provider.onchange=()=>{f.elements.method.value='';show()};
  f.elements.method.onchange=show;f.elements.credential.onchange=show;show()
}

