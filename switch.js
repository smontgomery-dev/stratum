// VLAN and VXLAN intents go through ChangeGuard. Other plans remain manual.
const editKinds=['Interface','Access VLAN','Trunk','VLAN','Routed port','SVI','Neighbor discovery',...routingProtocols];
function portList(d) {
  return (d.latest.ports||[]).map(p=>p.port).filter(name=>
    /^(?:Eth(?:ernet)?|Gi(?:gabitEthernet)?|Te(?:nGigabitEthernet)?|Fa(?:stEthernet)?|Fo(?:rtyGigabitEthernet)?|Hu(?:ndredGigE)?|Twe(?:ntyFiveGigE)?|Tw(?:oGigabitEthernet)?|Fi(?:veGigabitEthernet)?|Po(?:rt-channel)?|Vlan|Lo(?:opback)?)\d+(?:[/.]\d+){0,4}$/i.test(name));
}
function portPolicy(kind,p) {
  const id=(value,max=4094)=>{
    if(!/^[1-9]\d*$/.test(value)||+value>max)throw Error('Enter an ID between 1 and '+max+'.');
    return value;
  };
  if(kind==='Access VLAN')return {mode:'access',vlan:id(p.vlan)};
  if(kind==='VXLAN'){
    if(p.vlan==='1')throw Error('Choose a non-default VLAN for VXLAN.');
    return {mode:p.attachment==='Tagged trunk'?'trunk':'access',vlan:id(p.vlan),vni:id(p.vni,16777215)};
  }
  const native=p.native?id(p.native):'', tagged=p.vlans?p.vlans.split(',').map(v=>id(v.trim())):[];
  const create=p.trunk==='New trunk';
  if(!native&&create)throw Error('Choose a native VLAN for the new trunk.');
  if(!native&&!tagged.length)throw Error('Set a native VLAN or add tagged VLANs.');
  if(tagged.includes(native))throw Error('Remove the native VLAN from the tagged list.');
  if(tagged.length>24||new Set(tagged).size!==tagged.length)throw Error('Enter up to 24 distinct tagged VLANs.');
  return {mode:create?'new-trunk':'trunk',native,tagged:tagged.join(',')};
}
// Releases this form writes commands for. They are pasted or sent to the console.
const writesCommands=d=>d.platform==='nxos'&&/^10\.3\(/.test(d.latest.release)||d.platform==='iosxe'&&/^17\.12(?:\.|$)/.test(d.latest.release);
function configureSwitch(d,selectedPort,kind='Interface') {
  if (!d || isController(d) || !(admin||routingDemo)) return;
  const nx=d.platform==='nxos' && /^10\.3\(/.test(d.latest.release);
  const xe=d.platform==='iosxe' && /^17\.12(?:\.|$)/.test(d.latest.release);
  const supported=nx||xe;
  const panel=$('config-panel'),ports=portList(d);
  $('config-title').textContent='Configure '+d.name;
  $('config-context').textContent=`${platforms[d.platform]} ${d.latest.release||''} · ${d.address} · ${d.site}`;
  routeOptions('config-kind',[...editKinds,...(nx?['VXLAN']:[])].map(k=>[k,k==='Static'?'Static route':k]),kind);
  routeOptions('config-port',ports.map(k=>[k,k]),selectedPort);
  const form=$('config-form');
  let plan=[];
  function fields() {
    message('config-error');
    const k=$('config-kind').value;
    const current=d.latest.ports?.find(p=>p.port===$('config-port').value);
    const main=['Interface','Access VLAN','Trunk',...(nx?['VXLAN']:[]),'Routed port'];
    const labels=['General','Access','Trunk',...(nx?['VXLAN']:[]),'Routed','More'];
    const advanced=!main.includes(k);
    $('port-modes').hidden=!supported;
    $('port-modes').innerHTML=[...main,'VLAN'].map((key,i)=>
      '<button type="button" data-kind="'+key+'" aria-pressed="'+(i===main.length?advanced:k===key)+'">'+labels[i]+'</button>').join('');
    $('advanced-config').hidden=!advanced;
    $('fabric-start').hidden=k!=='VXLAN';
    $('fabric-start').onclick=()=>{
      const values=Object.fromEntries(new FormData(form));
      panel.close();
      startWorkflow('vxlan',{site:d.site,ids:[d.id],fields:{vlan:values.vlan,vni:values.vni}});
    };
    const viaPort=['Interface','VXLAN','Access VLAN','Trunk','Routed port','OSPF','OSPFv3','IS-IS','PIM'].includes(k) || nx&&['EIGRP','RIP'].includes(k);
    $('config-selectors').hidden=!supported;
    $('config-port-label').hidden=!viaPort;
    $('config-preview').disabled=supported && viaPort && !ports.length;
    $('port-snapshot').hidden=!supported||!viaPort||!current;
    $('port-snapshot').textContent=current?[linkName(current.state),current.speed,portMode(current),current.description].filter(Boolean).join(' · '):'';
    const controls=[];
    const field=(id,label,hint='',optional=false)=>{
      controls.push(`<label>${label}<input name="${id}" autocomplete="off" maxlength="64" placeholder="${hint}" ${optional?'':'required'}></label>`);
    };
    const select=(id,label,options)=>controls.push(`<label>${label}<select name="${id}">${options.map(v=>`<option>${v}</option>`).join('')}</select></label>`);
    const vlan=()=>field('vlan','VLAN ID','1–4094');
    const process=()=>field('process','Process ID','1–65535');
    const network=()=>field('network','Network prefix','10.10.0.0/16');
    if (k==='Interface') {
      field('description','Description (optional)','Server rack 4',true);
      select('state','Administrative state',['Keep current','Enable','Disable']);
    } else if (k==='VLAN') {
      vlan();field('name','VLAN name','Servers');
    } else if (k==='Neighbor discovery') {
      select('protocols','Protocols',['LLDP','LLDP and CDP']);
      controls.push(`<label>Apply to<select name="scope"><option value="">Whole switch</option>${ports.map(v=>`<option value="${escapeText(v)}">Interface ${escapeText(v)}</option>`).join('')}</select></label>`);
    } else if (k==='Access VLAN') {
      field('vlan','Untagged VLAN','1–4094');
    } else if (k==='Trunk') {
      const create=!!current?.vlan && /^\d+$/.test(current.vlan) && portMode(current)!=='Trunk';
      const choices=['Existing trunk','New trunk'];
      select('trunk','Port mode',create?choices.reverse():choices);
      field('native','Native VLAN · untagged','Keep current',true);
      field('vlans','Tagged VLANs','100,105,120',true);
    } else if (k==='VXLAN') {
      select('attachment','Carry traffic as',portMode(current)==='Trunk'?['Tagged trunk','Untagged access']:['Untagged access','Tagged trunk']);
      vlan();field('vni','Layer 2 VNI','10100');
    }
    else if (k==='Routed port' || k==='SVI') {
      if (k==='SVI') vlan();
      field('address','Interface IP and prefix','192.0.2.5/30');
    } else if (k==='Static') {
      select('operation','Action',['Add route','Remove route']);
      field('network','IPv4 or IPv6 prefix','198.51.100.0/24');
      field('hop','Next hop','192.0.2.1');
      field('distance','Distance (optional)','1–255',true);
    } else if (k==='BGP') {
      field('local','Local AS','64512');
      field('id','Router ID','192.0.2.1');
      field('peer','Peer IPv4 address','192.0.2.2');
      field('remote','Remote AS','64513');
    } else if (k==='OSPF'||k==='OSPFv3') {
      process();field('id','Router ID','192.0.2.1');field('area','Area ID','0.0.0.0');
    } else if (k==='IS-IS') {
      field('tag','Process tag','CORE');field('net','Network entity title','49.0001.0000.0000.0001.00');
    } else if (k==='EIGRP') {
      field('as','Autonomous system','1–65535');
      if (!nx) network();
    } else if (k==='RIP') {
      if (nx) field('tag','Process tag','EDGE');
      else field('major','Major network address','10.0.0.0');
    }
    $('config-fields').innerHTML=supported?controls.join(''):'';
    const attachment=['Trunk','Access VLAN','VXLAN'].includes(k);
    $('config-preview').textContent=!supported?'Open remote console':attachment&&!preview()?'Review in Stratum ChangeGuard':'Review configuration';
    if(attachment&&supported){
      if(form.elements.vlan && current?.vlan && /^\d+$/.test(current.vlan))form.elements.vlan.value=current.vlan;
      for(const field of ['vlan','native','vni'])if(form.elements[field])form.elements[field].inputMode='numeric';
      if(k==='Trunk'){
        const update=()=>{
          const create=form.elements.trunk.value==='New trunk';
          form.elements.native.required=create;
          form.elements.native.placeholder=create?'1–4094':'Keep current';
          $('config-help').textContent=create?'New trunk · Only these VLANs will be allowed. Set the same native VLAN on both ends.':'Existing trunk · Leave native blank to keep it. Tagged VLANs are added to the current list. Match the native VLAN at both ends.';
        };
        form.elements.trunk.onchange=update;
        update();
        return;
      }
    }
    const hints={
      'Routed port':'Converting a switchport removes Layer 2 service. Verify out-of-band access first.',
      'Access VLAN':'The port will become an access port. Verify the VLAN exists and this is not an uplink.',
      'VXLAN':'Attach to an existing Nexus EVPN leaf. The VLAN mapping applies across the switch. The L2 VNI must already be a member of nve1. Use Fabric wizard for a new fabric.',
      'SVI':'Verify the VLAN exists and the subnet does not overlap an existing interface.',
      'BGP':'IPv4 unicast session. Confirm the existing router ID, authentication requirements and route policies before peering.',
      'PIM':'Sparse mode on a routed interface. Confirm unicast reachability, multicast policy and RP mapping first.',
      'Static':'Use a directly reachable, same-family next hop in the default VRF.',
      'RIP':'Use on a trusted segment only. Verify route filters and passive interfaces.',
      'Neighbor discovery':'Lets this switch advertise its name, port, platform and management address to directly connected devices and read theirs, so Stratum can map links and find unmanaged switches. Leave it off on ports facing the internet, customers or other untrusted networks. Add CDP only where Cisco phones or older Cisco devices need it.'
    };
    $('config-help').textContent=!supported?'Guided commands are unavailable for this release. You can configure the switch directly through an authorized SSH session.':
      viaPort&&!ports.length?'No usable interfaces were reported. Request a fresh poll or use the remote console.':
      hints[k] || (routingProtocols.includes(k)?'Default VRF only. Verify Layer 3 addressing, license, process identifiers and routing policy before applying.':'Review current settings and check that your management path will remain available.');
    if(k==='Interface'&&supported)$('config-help').textContent='Choose Access for one untagged VLAN or Trunk to carry multiple VLANs.';
  }
  function edit() {
    form.hidden=false;
    $('config-review').hidden=true;
    message('config-error');
    panel.scrollTop=0;
  }
  $('config-kind').onchange=fields;
  $('port-modes').onclick=e=>{
    const button=e.target.closest('[data-kind]');
    if(!button)return;
    $('config-kind').value=button.dataset.kind;
    fields();
  };
  $('config-port').onchange=fields;
  $('config-back').onclick=edit;
  function handoff() {
    panel.close();
    openConsole(d,plan);
  }
  form.onsubmit=async function submit(event){
    event.preventDefault();
    if (!supported) return handoff();
    $('config-preview').disabled=true;
    $('config-demo').hidden=true;
    try {
      const params=Object.fromEntries([...new FormData(form)].map(([k,v])=>[k,v.trim()]));
      const port=$('config-port').value;
      if (!$('config-port-label').hidden && !ports.includes(port)) throw Error('Select a reported interface.');
      if (params.scope && !ports.includes(params.scope)) throw Error('Select a reported interface.');
      const task=$('config-kind').value;
      const attachment=['Trunk','Access VLAN','VXLAN'].includes(task);
      if(attachment){
        const fields=portPolicy(task,params);
        const workflow=task==='VXLAN'?'port_vxlan':'port_vlan';
        const p=d.latest.ports.find(p=>p.port===port);
        if(p.security_locked)throw Error('Resolve the port security lock before changing VLANs.');
        if(fields.mode!=='trunk' && (portMode(p)==='Trunk'||p.uplink))throw Error('Use the existing trunk option for this uplink.');
        if(fields.mode==='trunk' && portMode(p)!=='Trunk' && /^\d+$/.test(p.vlan))throw Error('This port reports an access VLAN. Choose New trunk to convert it.');
        if(!preview()){
          const intent={kind:workflow,site:d.site,members:{[d.id]:[port]},fields};
          const reviewed=await api('change-plans',intent);
          if(!panel.open||form.onsubmit!==submit||$('config-port').value!==port||$('config-kind').value!==task)return;
          panel.close();
          startWorkflow(workflow,{reviewed,back:()=>panel.showModal()});
          return;
        }
        $('config-demo').hidden=false;
        $('config-demo').onclick=async()=>{
          window.previewPortPolicy(d.id,port,fields);
          panel.close();
          await sync();
        };
      }
      plan=buildPlan(nx,task,port,params);
      $('config-risk').textContent='Manual SSH changes take effect immediately. Stratum ChangeGuard cannot roll them back. Confirm your recovery path and check each command against the running configuration.';
      $('config-lines').textContent=plan.join('\n');
      $('config-note').textContent='Nothing has been sent. A configure grant is required to enter these commands on the switch.';
      if(attachment){
        $('config-risk').textContent='Simulation only · Check the VLAN and peer settings. No switch commands are sent.';
        $('config-note').textContent='Demo changes last until the page reloads.';
      }
      $('config-open').hidden=attachment;
      const onPort=!$('config-port-label').hidden||params.scope;
      impact.live($('config-review'),[onPort?{device:d.id,port:params.scope||port}:{device:d.id}],onPort?'change':'depends',null,'Commands');
      $('config-review').hidden=false;
      form.hidden=true;
      panel.scrollTop=0;
    } catch(error) {message('config-error',error.message)}
    finally {if(form.onsubmit===submit)$('config-preview').disabled=false}
  };
  $('config-open').onclick=handoff;
  $('config-copy').onclick=async()=>{
    try {
      await navigator.clipboard.writeText(plan.join('\n'));
      $('config-note').textContent='Plan copied. No commands were sent.';
    } catch {
      const range=document.createRange();
      range.selectNodeContents($('config-lines'));
      window.getSelection().removeAllRanges();
      window.getSelection().addRange(range);
      $('config-note').textContent='Press Ctrl+C or ⌘C to copy the selection.';
    }
  };
  edit();
  fields();
  panel.showModal();
}
function buildPlan(nx,k,port,p) {
  const out=['configure terminal'];
  const put=(...lines)=>out.push(...lines);
  function requireValue(ok,why) {if (!ok) throw Error(why)}
  function number(value,name,max=65535,min=1) {
    requireValue(/^(?:0|[1-9]\d*)$/.test(value) && +value>=min && +value<=max,`${name} must be between ${min} and ${max}.`);
    return +value;
  }
  const checkIP=(address,bits=32)=>requireValue(ipNumber(address)?.bits===bits,'Enter a valid '+(bits===32?'IPv4':'IPv6')+' address.');
  function cidr(value,network=true) {
    const [ip,len,...rest]=value.split('/'),addr=ipNumber(ip);
    requireValue(addr && !rest.length,'Enter an address with a prefix length.');
    const size=number(len,'Prefix length',addr.bits,network?0:1);
    const mask=(1n<<BigInt(addr.bits-size))-1n;
    requireValue(!network || !(addr.n&mask),'Use the network address with all host bits set to zero.');
    const dotted=n=>[24n,16n,8n,0n].map(s=>Number((n>>s)&255n)).join('.');
    return {addr,ip,mask:dotted(~mask),wildcard:dotted(mask),v6:addr.bits===128};
  }
  const tag=()=>requireValue(/^[A-Za-z][\w-]{0,18}$/.test(p.tag),'Use a process tag of up to 19 letters, digits, dashes or underscores.');
  if (p.vlan!==undefined) number(p.vlan,'VLAN ID',4094);
  const iface='interface '+port;
  if (k==='Interface') {
    put(iface);
    requireValue(p.description || p.state!=='Keep current','Enter a description or change the port state.');
    if (p.description) {
      requireValue(/^[A-Za-z0-9 _.:/-]{1,64}$/.test(p.description),'Use letters, numbers, spaces, underscores, dots, colons, slashes or dashes.');
      put(' description '+p.description);
    }
    if (p.state!=='Keep current') put(p.state==='Enable'?' no shutdown':' shutdown');
  } else if (k==='VLAN') {
    requireValue(/^[A-Za-z0-9_-]{1,32}$/.test(p.name),'Use a VLAN name of up to 32 letters, digits, dashes or underscores.');
    put('vlan '+p.vlan,' name '+p.name);
  } else if (['Access VLAN','Trunk','VXLAN'].includes(k)) {
    const f=portPolicy(k,p);
    if(k==='VXLAN'){
      requireValue(nx,'VXLAN attachments require a Nexus leaf.');
      put('vlan '+f.vlan,' vn-segment '+f.vni);
    }
    put(iface);
    if(f.mode==='access')put(' switchport mode access',' switchport access vlan '+f.vlan);
    else{
      const list=[f.native,f.tagged||f.vlan].filter(Boolean).join(',');
      put(' switchport trunk allowed vlan '+(f.mode==='trunk'?'add ':'')+list);
      if(f.native)put(' switchport trunk native vlan '+f.native);
      if(f.mode==='new-trunk')put(' switchport mode trunk');
    }
  } else if (k==='Routed port'||k==='SVI') {
    const addr=cidr(p.address,false);
    if (k==='SVI'&&nx) put('feature interface-vlan');
    put(k==='SVI'?'interface Vlan'+p.vlan:iface);
    if (k==='Routed port') put(' no switchport');
    put(addr.v6?' ipv6 address '+p.address:' ip address '+(nx?p.address:addr.ip+' '+addr.mask),' no shutdown');
  } else if (k==='Static') {
    const dest=cidr(p.network);
    checkIP(p.hop,dest.addr.bits);
    const distance=p.distance?' '+number(p.distance,'Distance',255):'';
    put((p.operation==='Remove route'?'no ':'')+(dest.v6?'ipv6':'ip')+' route '+(nx||dest.v6?p.network:dest.ip+' '+dest.mask)+' '+p.hop+distance);
  } else if (k==='BGP') {
    number(p.local,'Local AS',4294967294);number(p.remote,'Remote AS',4294967294);
    checkIP(p.id);checkIP(p.peer);
    if (nx) put('feature bgp');
    put('router bgp '+p.local,(nx?' router-id ':' bgp router-id ')+p.id,' neighbor '+p.peer+' remote-as '+p.remote);
    if (nx) put('  address-family ipv4 unicast');
    else put(' address-family ipv4 unicast','  neighbor '+p.peer+' activate');
  } else if (k==='OSPF'||k==='OSPFv3') {
    const v6=k==='OSPFv3',proto=k.toLowerCase();
    number(p.process,'Process ID');
    checkIP(p.id);
    if (p.area.includes('.')) checkIP(p.area);
    else number(p.area,'Area',4294967295,0);
    if (nx) put('feature '+proto);
    put((!nx&&v6?'ipv6 router ospf ':'router '+proto+' ')+p.process,' router-id '+p.id,' exit',iface,
      (v6?' ipv6 ':' ip ')+(nx?'router '+proto:'ospf')+' '+p.process+' area '+p.area);
  } else if (k==='IS-IS') {
    tag();
    requireValue(/^\w{2}(?:\.[\da-f]{4}){4,7}\.00$/i.test(p.net)&&/^[\da-f.]+$/i.test(p.net),'Use a dotted hexadecimal NET ending in .00.');
    if (nx) put('feature isis');
    put('router isis '+p.tag,' net '+p.net,' exit',iface,' ip router isis '+p.tag);
  } else if (k==='EIGRP') {
    number(p.as,'Autonomous system');
    if (nx) put('feature eigrp','router eigrp '+p.as,' exit',iface,' ip router eigrp '+p.as);
    else {
      const net=cidr(p.network);
      checkIP(net.ip);
      put('router eigrp '+p.as,' network '+net.ip+' '+net.wildcard);
    }
  } else if (k==='RIP') {
    if (nx) {
      tag();
      put('feature rip','router rip '+p.tag,' exit',iface,' ip router rip '+p.tag);
    } else {
      checkIP(p.major);
      const first=+p.major.split('.')[0];
      requireValue(first>0&&first<224&&first!==127,'Use a unicast major network.');
      cidr(p.major+'/'+(first<128?8:first<192?16:24));
      put('router rip',' version 2',' no auto-summary',' network '+p.major);
    }
  } else if (k==='PIM') put(nx?'feature pim':'ip multicast-routing',iface,' ip pim sparse-mode');
  else if (k==='Neighbor discovery') {
    // Fixed commands for NX-OS 10.3 and IOS XE 17.12 only. Once LLDP is on it sends and
    // receives on every interface by default, so a whole-switch plan only turns it on.
    const cdp=p.protocols==='LLDP and CDP';
    put(nx?'feature lldp':'lldp run');
    if (cdp) put(nx?'cdp enable':'cdp run');
    if (p.scope) {
      put('interface '+p.scope,' lldp transmit',' lldp receive');
      if (cdp) put(' cdp enable');
    }
  }
  else throw Error('Select a supported configuration.');
  return [...out,'end'];
}

// Keep the terminal outside the report fragments replaced by polling.
let activeTerminal=null;
function closeTerminal() {
  activeTerminal?.dispose();
}
function terminalVisibility(open) {
  $('terminal-open').hidden=open;
  $('terminal-panel').hidden=!open;
  for (const id of ['switch-console','terminal-open']) $(id).setAttribute('aria-expanded',String(open));
}

// How long saved console access lasts before an administrator renews it (server caps it).
function consoleDays(info) {
  const most=info?.max_days||90;
  return [7,30,90].filter(n=>n<=most).map(n=>`<option value="${n}"${n===30?' selected':''}>${n} days</option>`).join('');
}
// apply: the plan is a reviewed change, so Apply all lines is offered first.
// Safe undo for Apply all lines. The switch keeps a copy of its configuration and a
// timer. Unless Stratum calls it off after the last line, the switch puts the copy back
// by itself. `run` sends one line and returns what the switch printed.
// drivers.py does the same for single ports, under another name.
const consoleUndo=(()=>{
  const name='STRATUM-PLAN',file='flash:stratum-plan.cfg';
  const need=(text,shape)=>{ if (!shape.test(text)) throw new Error('refused') };
  const cisco={
    // Embedded Event Manager. The applet is set first, so the copy holds it too and
    // putting the copy back does not remove it before it is finished.
    async arm(run,seconds) {
      await cisco.disarm(run);
      for (const line of ['configure terminal','event manager applet '+name+' authorization bypass',
        'event timer countdown time '+seconds+' maxrun 300','action 001 cli command "enable"',
        'action 002 cli command "configure replace '+file+' nolock force"','action 003 cli command "configure terminal"',
        'action 004 cli command "no event manager applet '+name+'"','action 005 cli command "end"',
        'action 006 cli command "delete /force '+file+'"','end']) await run(line);
      need(await run('show event manager policy registered | include countdown'),/timer countdown.*STRATUM-PLAN/i);
      need(await run('copy running-config '+file),/bytes copied|\[OK\b/i);
    },
    async disarm(run) {
      const held=()=>run('show event manager policy registered | include countdown');
      if (/timer countdown.*STRATUM-PLAN/i.test(await held())) {
        for (const line of ['configure terminal','no event manager applet '+name,'end']) await run(line);
        if (/timer countdown.*STRATUM-PLAN/i.test(await held())) throw new Error('refused');
      }
    },
    clean:run=>run('delete /force '+file),
  };
  const nexus={
    // The scheduler, at a time on the switch's own clock. The checkpoint is taken last,
    // so going back to it does not remove the job that is running.
    async arm(run,seconds,mark) {
      await nexus.disarm(run);
      const on=/scheduler\s+\d+\s+enabled/.test(await run('show feature | include scheduler'));
      const clock=(await run('show clock')).match(/(\d\d):(\d\d):(\d\d)\.\d+ .*?([A-Z][a-z]{2}) +(\d{1,2}) (\d{4})/);
      const month=clock ? ['Jan','Feb','Mar','Apr','May','Jun','Jul','Aug','Sep','Oct','Nov','Dec'].indexOf(clock[4]) : -1;
      if (month<0) throw new Error('refused');
      mark.ours=!on;
      // Whole minutes only, never earlier than asked.
      const at=new Date(Date.UTC(+clock[6],month,+clock[5],+clock[1],+clock[2],+clock[3])+(seconds+59)*1000).toISOString();
      const when=at.slice(0,16).replace(/[-T]/g,':');
      for (const line of ['configure terminal',...(on?[]:['feature scheduler']),'scheduler job name '+name,
        'rollback running-config checkpoint '+name+' best-effort','exit','scheduler schedule name '+name,
        'job name '+name,'time start '+when,'end']) await run(line);
      const held=await run('show scheduler config | include '+name);
      need(held,/schedule name\s*:\s*STRATUM-PLAN/i);
      need(held,/rollback running-config checkpoint STRATUM-PLAN/i);
      need(await run('checkpoint '+name),/\bDone\b/i);
    },
    async disarm(run,mark={}) {
      const on=/scheduler\s+\d+\s+enabled/.test(await run('show feature | include scheduler'));
      const held=async()=>on ? await run('show scheduler config | include Name') : '';
      const text=await held(),has=(kind,x)=>new RegExp('\\b'+kind+' name\\s*:\\s*'+name,'i').test(x);
      const lines=['schedule','job'].filter(kind=>has(kind,text)).map(kind=>'no scheduler '+kind+' name '+name);
      if (lines.length) {
        for (const line of ['configure terminal',...lines,'end']) await run(line);
        const left=await held();
        if (has('schedule',left) || has('job',left)) throw new Error('refused');
        // Stratum turned the scheduler on, and nobody else uses it by now.
        if (mark.ours && !/\bname\s*:\s*\S/i.test(left)) for (const line of ['configure terminal','no feature scheduler','end']) await run(line);
      }
      if (/STRATUM-PLAN/.test(await run('show checkpoint summary | include PLAN'))) await run('no checkpoint '+name);
    },
    clean:async()=>{},
  };
  return {iosxe:cisco,ios:cisco,nxos:nexus};
})();
async function openConsole(d,plan=[],apply=false) {
  const panel=$('terminal-panel'),button=$('terminal-connect');
  if (!d || isController(d) || !(admin||routingDemo)) return;
  if (!$('detail').open || selected!==d.id) await inspect(d.id);
  if (!$('detail').open || selected!==d.id || $('terminal-dock').hidden) return;
  if (activeTerminal) {
    activeTerminal.reveal(plan,apply);
    return;
  }
  let socket=null,finished=false,access=null,ready=false,step=0,lost=0,beat=null,again=null;
  let running=false,heard='',heardAt=0,armed=null;
  // Safe undo: until when the switch may put its earlier configuration back, and whether
  // the administrator chose to go on without it.
  let undoUntil=0,without=false;
  // Resume: the server keeps the switch session when the browser's connection drops.
  // kept is the ticket of the open session, got how much of its output arrived here,
  // keepUntil how long the server holds it, limits what the server enforces.
  let kept=null,got=0,keepUntil=0,tries=0,limits={idle:900,limit:14400,grace:90};
  const minutes=s=>{const m=Math.round(s/60);return m>=120&&m%60===0?(m/60)+' hours':m+' minutes'};
  const state=(v,enabled=false)=>{
    $('terminal-state').textContent=v;
    $('terminal-state').classList.toggle('rt-good',enabled);
  };
  const note=v=>message('terminal-notice',v);
  $('terminal-title').textContent='Terminal';
  $('terminal-address').textContent=d.name+' · '+d.address;
  $('terminal-plan').hidden=!plan.length;
  $('terminal-plan').open=!!plan.length;
  $('terminal-commands').textContent=plan.join('\n');
  $('terminal').replaceChildren();
  $('terminal-setup').hidden=true;
  $('terminal-setup').replaceChildren();
  panel.classList.remove('expanded');
  button.disabled=true;
  button.textContent='Connect';
  note('');
  state('Checking access');
  terminalVisibility(true);
  const term=new Terminal({
    fontFamily:'Consolas, monospace',fontSize:14,lineHeight:1.24,cursorBlink:true,
    disableStdin:true,scrollback:1500,allowProposedApi:false,
    theme:{background:'#090c10',foreground:'#e2e8ed',cursor:'#ff940b',selectionBackground:'#444b5a',green:'#53dbb0'}
  });
  const fit=new FitAddon.FitAddon();
  term.loadAddon(fit);
  term.open($('terminal'));
  const resize=()=>{if (!finished && !panel.hidden && $('terminal').clientWidth>30) fit.fit()};
  const observer=new ResizeObserver(resize);
  observer.observe($('terminal'));
  resize();
  const send=payload=>{if(socket?.readyState===WebSocket.OPEN) socket.send(JSON.stringify(payload))};
  // bye: the administrator closed it, so the switch session ends too. Without it
  // (a lost connection) the server keeps the session for this browser to pick up.
  const stop=(bye=false)=>{
    ready=false;
    term.options.disableStdin=true;
    button.textContent='Connect';
    button.disabled=!access;
    $('terminal-step').disabled=true;
    $('terminal-run').disabled=true;
    clearInterval(beat);
    clearTimeout(again);
    if (bye) { send({bye:true}); kept=null }
    socket?.close();
    socket=null;
  };
  // After a lost session: 3, 10 and 20 seconds, so a restarting server has time to come back.
  const retry=()=>{
    clearTimeout(again);
    again=setTimeout(()=>{if (!finished && !socket) button.onclick(null)},[3000,10000,20000][lost-1] || 20000);
  };
  const dispose=()=>{
    activeTerminal=null;
    terminalVisibility(false);
    panel.classList.remove('expanded');
    $('terminal-size').setAttribute('aria-pressed','false');
    finished=true;
    stop(true);
    observer.disconnect();
    term.dispose();
    $('terminal').replaceChildren();
    $('terminal-commands').textContent='';
    $('terminal-setup').hidden=true;
    $('terminal-setup').replaceChildren();
    helper(false);
    $('terminal-help').onclick=null;
    clearTimeout(armed);
    $('terminal-run').hidden=true;
    $('terminal-run').onclick=$('terminal-step').onclick=$('terminal-size').onclick=$('terminal-copy').onclick=$('terminal-clear').onclick=button.onclick=$('terminal-close').onclick=null;
  };
  // Apply all lines: runs the reviewed plan line by line, waiting for the prompt after
  // each, and stops at the first line the switch refuses. Asks once before starting.
  const runnable=()=>!routingDemo && plan.length>0;
  const runLabel=()=>{
    const run=$('terminal-run');
    run.hidden=!runnable();
    run.disabled=running || !ready || access!=='configure';
    run.classList.toggle('primary',apply && !running);
    run.classList.remove('danger');
    run.textContent=running?'Applying…':without?'Apply without automatic undo':'Apply all lines';
  };
  const plain=text=>text.replace(/\x1b\[[0-9;?]*[A-Za-z]|\x1b[=>]|\r/g,'');
  const prompt=async(limit,answer)=>{
    const until=Date.now()+limit;
    for (;;) {
      await new Promise(r=>setTimeout(r,150));
      if (!ready || finished) throw new Error('lost');
      const last=plain(heard).split('\n').pop();
      if (Date.now()-heardAt>350) {
        if (/^[\w.\-\/:()@+ ]{1,80}[#>] ?$/.test(last)) return last.trim();
        // "Destination filename [x]?" and "Overwrite? [confirm]": the default is right.
        if (answer && /(\]\?|\[confirm\])\s*$/.test(last)) { heard+='\n';heardAt=Date.now();send({data:'\r'}) }
      }
      if (Date.now()>until) throw new Error('quiet');
    }
  };
  const refusal=/(^|\n)\s*(% ?(Error|Invalid|Incomplete|Ambiguous|Unknown|Unrecognized|Bad |Access denied|Permission denied|Authorization failed|Not allowed)|ERROR:|Syntax error|Invalid command|Command rejected|Command authorization failed)/i;
  const say=async(line,answer=false)=>{
    heard='';heardAt=Date.now();
    send({data:line+'\r'});
    const at=await prompt(/^(write|copy|checkpoint) /.test(line)?90000:20000,answer);
    if (refusal.test(plain(heard))) throw new Error('refused');
    return at;
  };
  const undoNote=()=>' The switch puts its earlier configuration back by itself by '+new Date(undoUntil).toLocaleTimeString([],{hour:'2-digit',minute:'2-digit'})+'. Wait until then, then check it before applying again.';
  const saves=line=>/^(write|copy) /.test(line.trim());
  const applyAll=async()=>{
    if (running || !ready || access!=='configure') return;
    const guard=!without && plan.some(l=>l.trim()==='configure terminal') && consoleUndo[d.platform];
    // Time for every line and then some, so it never ends while lines are still going in.
    const seconds=Math.max(300,120+3*plan.length);
    const mark={};
    let phase='',fires=0;
    const run=async line=>{ await say(line,true); return plain(heard) };
    const callOff=async()=>{
      await guard.disarm(run,mark);
      undoUntil=0;
      if (Date.now()>fires) throw new Error('late');
      try { await guard.clean(run) } catch { /* only a leftover file */ }
    };
    const callOffWhenReached=async()=>{
      state('Checking the connection',true);
      note('All lines ran. Checking that the switch still answers before the undo is called off…');
      // Spanning tree and routing take a moment to act on a change.
      await new Promise(r=>setTimeout(r,8000));
      await say('');
      await callOff();
    };
    running=true;
    term.options.disableStdin=true;
    $('terminal-step').disabled=true;
    runLabel();
    let at=0,line='';
    const total=plan.length;
    try {
      let where=await say('');
      if (where.includes('(config')) where=await say('end');
      if (where.endsWith('>')) throw new Error('user');
      if (guard) {
        phase='arm';
        state('Setting automatic undo',true);
        note('Setting automatic undo on '+d.name+'. If the change cuts Stratum off, the switch puts its present configuration back by itself.');
        fires=Date.now()+seconds*1000;
        undoUntil=fires+60000;
        await guard.arm(run,seconds,mark);
        // The switch counts from somewhere in between, and needs a moment to do it.
        undoUntil=Date.now()+(seconds+60)*1000;
        phase='armed';
      }
      for (;at<total;at++) {
        line=plan[at].trim();
        if (phase==='armed' && saves(line)) {
          phase='check';
          await callOffWhenReached();
          phase='';
        }
        state('Applying '+(at+1)+' of '+total,true);
        note('Applying line '+(at+1)+' of '+total+': '+line);
        await say(line);
      }
      if (phase==='armed') { phase='check'; await callOffWhenReached(); phase='' }
      state('Connected · Configure',true);
      note('Applied '+total+' lines on '+d.name+'. Polling the switch so the change shows in Stratum…');
      try { await api('devices/'+d.id+'/refresh',{}); await sync(); note('Applied '+total+' lines on '+d.name+' and polled the switch.') }
      catch { note('Applied '+total+' lines on '+d.name+'. Choose Poll now to see the change.') }
    } catch(error) {
      const done=at ? ' The '+at+' '+(at===1?'line':'lines')+' before it ran.' : '';
      const saved=plan.slice(at).some(saves) ? ' The configuration was not saved to startup.' : '';
      if (error.message==='user') note('This login opens in user mode (the prompt ends with >), so configuration is not allowed. Type enable, then choose Apply all lines again. Nothing was changed.');
      else if (phase==='arm') {
        // Nothing of the plan was sent. Take back what was set for the undo.
        if (ready) { try { await say('end'); await guard.disarm(run,mark); undoUntil=0 } catch { /* said below */ } }
        without=ready;
        note((ready ? d.name+' could not hold an automatic undo, so no line of the plan was sent. You can apply it without automatic undo. If that cuts Stratum off, somebody has to put the settings back at the switch.'
          : 'The connection was lost before any line of the plan was sent.')+(undoUntil ? undoNote() : ''));
      }
      else if (error.message==='late') note('The change took longer than the automatic undo allows, so the switch may have put its earlier configuration back.'+saved+' Check the switch before applying again.');
      else if (phase && error.message!=='refused' || phase==='check') note(({lost:'The connection was lost',refused:'The automatic undo could not be called off'}[error.message] || 'The switch stopped answering')
        +(at<total && !saves(line) ? ' at line '+(at+1)+' of '+total : ' after the change')+'.'+saved+undoNote());
      else if (error.message==='lost') note('The connection was lost while applying line '+(at+1)+' of '+total+'.'+done+saved+' Check the switch before applying again.');
      else {
        // Leave configuration mode so the session is not left half way through.
        if (ready && at>0) { try { await say('end') } catch { /* the note below says where it stopped */ } }
        // The lines before it stay, as the note says, so the undo is called off.
        if (phase && ready) { try { await callOff() } catch { /* said below */ } }
        note((error.message==='refused' ? 'The switch refused line '+(at+1)+' of '+total+': '+line+'.' : 'The switch did not answer line '+(at+1)+' of '+total+': '+line+'.')+done+saved+(undoUntil ? undoNote() : ' Read the terminal for its reason.'));
      }
      if (ready) state('Connected · Configure',true);
    } finally {
      running=false;
      if (ready) { term.options.disableStdin=false; $('terminal-step').disabled=step>=plan.length; term.focus() }
      runLabel();
    }
  };
  $('terminal-run').onclick=()=>{
    const run=$('terminal-run');
    if (running || !ready || access!=='configure') return;
    if (Date.now()<undoUntil) return note('An earlier change is being undone.'+undoNote());
    if (!run.classList.contains('danger')) {
      // Ask once: the second click within 8 seconds runs it.
      run.classList.add('danger');
      run.textContent='Confirm: run '+plan.length+' lines on '+d.name;
      clearTimeout(armed);
      armed=setTimeout(runLabel,8000);
      return;
    }
    clearTimeout(armed);
    applyAll();
  };
  const reveal=(lines,reviewed=false)=>{
    if (lines.length) {
      plan=lines;
      without=false;
      apply=reviewed;
      step=0;
      $('terminal-plan').hidden=false;
      $('terminal-plan').open=true;
      $('terminal-commands').textContent=plan.join('\n');
      $('terminal-step').hidden=false;
      $('terminal-step').textContent='Type next line';
      $('terminal-step').disabled=!ready || access!=='configure';
      if (access==='observe') note('This session is for observation. A configure grant is required for the plan.');
      else if (apply) note('Read the reviewed configuration above, then choose Apply all lines. Nothing runs until you confirm.');
    }
    runLabel();
    panel.scrollIntoView({block:'nearest'});
    if (ready) term.focus();
    else if (!button.disabled) button.focus({preventScroll:true});
  };
  // The command helper types one line at a time and never sends Enter, so the user reads it on the prompt first.
  const helper=open=>{
    $('terminal-helper').hidden=!open;
    $('terminal-help').setAttribute('aria-expanded',String(open));
    if (!open) return $('terminal-helper').replaceChildren();
    commandHelper.terminal($('terminal-helper'),d.platform,{
      type:(line,changes)=>{
        if (!ready) return note('Connect before typing a command.');
        if (changes && access!=='configure') return note('This session is for observation. A configure grant is required for configuration commands.');
        term.paste(line);
        term.focus();
      }
    });
    resize();
  };
  $('terminal-help').hidden=!commandHelper.supports(d.platform);
  $('terminal-help').onclick=()=>{helper($('terminal-helper').hidden);resize()};
  activeTerminal={dispose,reveal};
  $('terminal-close').onclick=()=>{
    dispose();
    $('terminal-open').focus({preventScroll:true});
    $('terminal-open').scrollIntoView({block:'nearest'});
  };
  $('terminal-size').onclick=()=>{
    const expanded=panel.classList.toggle('expanded');
    $('terminal-size').setAttribute('aria-pressed',String(expanded));
    resize();
    reveal([]);
  };
  $('terminal-clear').onclick=()=>{term.clear();term.focus()};
  $('terminal-copy').onclick=async()=>{
    if (!term.hasSelection()) return note('Select terminal text before copying.');
    try {await navigator.clipboard.writeText(term.getSelection());term.focus()}
    catch {note('Clipboard unavailable. Copy the selected text using the browser.')}
  };
  $('terminal-step').hidden=!plan.length;
  $('terminal-step').disabled=true;
  $('terminal-step').textContent='Type next line';
  $('terminal-step').onclick=()=>{
    if (!ready || access!=='configure' || step>=plan.length) return;
    term.paste(plan[step++].trim());
    $('terminal-step').disabled=step===plan.length;
    $('terminal-step').textContent=step===plan.length?'All lines typed':'Type line '+(step+1);
    term.focus();
  };
  if (routingDemo) {
    access='configure';
    ready=true;
    term.options.disableStdin=false;
    $('terminal-step').disabled=false;
    button.hidden=true;
    note('Simulation only. Type help for commands. No SSH connection or device changes.');
    state('Demo console',true);
    window.demoTerminal(term,d);
    reveal([]);
    return;
  }
  button.hidden=false;
  reveal([]);
  const endpoint='devices/'+encodeURIComponent(d.id);
  // Console access set up here: confirm the switch's SSH key, then choose the login.
  const setup=info=>{
    const box=$('terminal-setup'),e=escapeText;
    box.hidden=false;
    // The key is read straight away: there is no separate step to ask for it.
    box.innerHTML='<p id="console-reading">Reading the switch\'s SSH key…</p><button type="button" id="console-key" hidden>Try again</button>';
    $('console-key').onclick=async()=>{
      $('console-key').hidden=true;
      $('console-key').disabled=true;
      let key;
      try { key=await api(endpoint+'/console-setup/key',{}) }
      catch(error) { if (finished) return; $('console-key').disabled=false; $('console-key').hidden=false; $('console-reading').textContent='The SSH key could not be read.'; return note(error.message) }
      if (finished) return;
      // Configure follows Settings › Device writes; Observe needs its own read-only login.
      const configure=info.configure_allowed!==false, monitoring=info.monitoring_login&&configure;
      box.innerHTML=`<p>SSH key (${e(key.algorithm)})</p><code class="fingerprint">${e(key.fingerprint)}</code>
        <p>Compare it with what your SSH client showed when you first connected (PuTTY: right-click the title bar, Event Log, "Host key fingerprint").</p>
        <form id="console-form" class="console-form">
          ${monitoring?'<label class="inline"><input type="radio" name="login" value="monitoring" checked> Use the monitoring login</label><label class="inline"><input type="radio" name="login" value="other"> Use another login</label>':''}
          <div id="console-login" ${monitoring?'hidden':''}><label>SSH username <input name="username" autocomplete="off" maxlength="100"></label>
          <label>SSH password <input name="password" type="password" autocomplete="new-password" maxlength="512"></label></div>
          <label>Access <select name="access">${configure?'<option value="configure">Configure</option>':''}<option value="observe">Observe</option></select></label>
          <label>Available for <select name="days">${consoleDays(info)}</select></label>
          ${configure?'<p class="muted">Observe needs its own read-only SSH login on the switch (for example privilege 1).</p>':'<p class="muted">Configure-mode console is off under Settings › Device writes. Enter a read-only SSH login (for example privilege 1) for Observe.</p>'}
          <div class="actions">${info.configured?'<button type="button" id="console-remove">Turn off console</button>':''}<button class="primary">Trust this key and turn on console</button></div>
        </form>`;
      const form=$('console-form');
      form.onchange=()=>{ if (monitoring) $('console-login').hidden=form.login.value!=='other' };
      if ($('console-remove')) $('console-remove').onclick=async()=>{
        try { await api(endpoint+'/console-setup/remove',{}); dispose(); openConsole(d,plan) }
        catch(error) { note(error.message) }
      };
      form.onsubmit=async event=>{
        event.preventDefault();
        const other=!monitoring||form.login.value==='other';
        const body={fingerprint:key.fingerprint,access:form.access.value,
          username:other?form.username.value.trim():'',password:other?form.password.value:'',days:Number(form.days.value)};
        form.querySelector('button.primary').disabled=true;
        try { await api(endpoint+'/console-setup',body); dispose(); openConsole(d,plan) }
        catch(error) { note(error.message); form.querySelector('button.primary').disabled=false }
      };
    };
    $('console-key').onclick();
  };
  // One link to the hand setup (another login, a changed key), never the first thing shown.
  const byHand=(info,label)=>{
    const box=$('terminal-setup');
    box.hidden=false;
    box.insertAdjacentHTML('beforeend','<button type="button" class="link" id="console-change">'+label+'</button>');
    $('console-change').onclick=()=>setup(info);
  };
  let result;
  try {
    result=await api(endpoint+'/access');
    if (finished) return;
    access=result?.access;
  } catch(error) {
    if (finished) return;
    state('Unavailable');
    note(error.message);
    return;
  }
  // Saved access that ran out is approved again here, never renewed on its own.
  const renew=(info,text)=>{
    const box=$('terminal-setup');
    box.hidden=false;
    box.innerHTML=`<form id="console-renew" class="console-form"><p>${escapeText(text)}</p>
      <label>Renew for <select name="days">${consoleDays(info)}</select></label>
      <div class="actions"><button type="button" id="console-change">Change SSH login or key</button><button class="primary">Renew console access</button></div></form>`;
    $('console-change').onclick=()=>setup(info);
    $('console-renew').onsubmit=async event=>{
      event.preventDefault();
      const go=event.target.querySelector('button.primary');
      go.disabled=true;
      try { await api(endpoint+'/console-setup/renew',{days:Number(event.target.days.value)}); dispose(); openConsole(d,plan) }
      catch(error) { note(error.message); go.disabled=false }
    };
  };
  if (!access && result.expired && !result.setup) {
    state('Access expired');
    note('Console access for this switch expired'+(result.expires?' on '+new Date(result.expires*1000).toLocaleDateString():'')+'.');
    renew(result,'Renew to keep the pinned SSH key and login, or change them.');
    term.writeln('No session opened.');
    reveal([]);
    return;
  }
  let refused='';
  const lacking=()=>!access || (plan.length>0 && access!=='configure');
  if (lacking() && !result.setup && result.configure_allowed===false) {
    // Configure mode is a device write that is off: one click for a platform administrator.
    state('Configure mode is off');
    const box=$('terminal-setup');
    box.hidden=false;
    const why=plan.length?'Applying this plan needs the console in configure mode.':'The console needs configure mode to open with the monitoring login.';
    if (platformAdmin) {
      note(why+' It is off under Settings › Device writes.');
      box.innerHTML='<p>Turning it on lets administrators open a configure-mode console on their switches. Stratum cannot limit what is typed there.</p><button type="button" class="primary" id="console-enable">Turn on configure mode</button> ';
      $('console-enable').onclick=async()=>{
        $('console-enable').disabled=true;
        try { await api('settings/device-writes',{enabled:true,name:'console'}); dispose(); openConsole(d,plan) }
        catch(error) { note(error.message); if ($('console-enable')) $('console-enable').disabled=false }
      };
    } else {
      note(why+' '+(result.configure_help||'A Global administrator can turn it on under Settings › Device writes › Configure-mode console.'));
      box.replaceChildren();
    }
    if (!plan.length) byHand(result,'Use a read-only login instead');
    term.writeln('No session opened.');
    reveal([]);
    return;
  }
  if (lacking() && !result.setup && result.monitoring_login) {
    // No questions: the server pins the key the switch presents now (or keeps the one
    // already pinned) and uses the monitoring login.
    state('Turning on console…');
    try {
      await api(endpoint+'/console-setup/auto',{configure:plan.length>0 || !access});
      result=await api(endpoint+'/access');
      access=result?.access;
    } catch(error) { refused=error.message }
    if (finished) return;
  }
  if (lacking()) {
    state('Not set up');
    if (result.setup) note(result.setup);
    else {
      note(result.blocked || refused || (plan.length && access ? 'This console login is read-only, so it cannot apply the plan.' : 'The console could not be turned on automatically.'));
      $('terminal-setup').replaceChildren();
      byHand(result,'Set up the SSH login by hand');
    }
    term.writeln('No session opened.');
    reveal([]);
    return;
  }
  if (access==='configure' && result.approval && !result.approval.until) {
    // Configure mode needs a second administrator (approvals.py).
    state('Approval needed');
    note(plan.length?'Applying this plan needs an approved console.':'Changes need a second administrator in this organization.');
    $('terminal-setup').hidden=false;
    $('terminal-setup').replaceChildren(approvalsView.consoleForm(d,result.approval,plan,()=>{approvalsView.refresh();dispose();openConsole(d,plan)}));
    term.writeln('No session opened.');
    reveal([]);
    return;
  }
  if (result.configured) {
    $('terminal-setup').hidden=false;
    const ends=result.expires?' · Access until '+escapeText(new Date(result.expires*1000).toLocaleDateString()):'';
    $('terminal-setup').innerHTML='<button type="button" class="link" id="console-change">Change SSH login or key</button> <button type="button" class="link" id="console-extend">Renew</button><small>'+ends+'</small>';
    $('console-change').onclick=()=>setup(result);
    $('console-extend').onclick=()=>renew(result,'Renewing ends an open session. Choose how long the console stays available.');
  }
  const configure=access==='configure';
  const warning=configure?'Manual configuration · No automatic rollback. Verify the prompt before each command.':'Observation account · Permissions are enforced by the switch.';
  note(warning+' Sessions close after 15 minutes without input.');
  button.disabled=false;
  state(configure?'Configure access':'Observe access');
  term.writeln('Opening the SSH session…');
  reveal([]);
  term.onResize(({cols,rows})=>{if (ready) send({resize:[cols,rows]})});
  term.onData(data=>{
    if (!ready) return;
    if (data.length>8192) return note('Input exceeds 8,192 characters. Send smaller blocks.');
    send({data});
  });
  button.onclick=async event=>{
    // A click starts over; a reconnect after a lost session keeps counting.
    if (event) { lost=0; tries=0 }
    // An automatic retry picks the kept session up; a click always starts a new one.
    const resume=!event && kept && Date.now()<keepUntil;
    if (socket || (event && kept && !ready && button.textContent==='Disconnect')) {
      stop(true);
      state('Disconnected');
      term.writeln('\r\nSession closed.');
      return;
    }
    if (!resume) {
      kept=null;
      button.disabled=true;
      state('Connecting…');
      note(warning);
    }
    try {
      const ticket=resume?kept:await api(endpoint+'/console',{purpose:access});
      if (finished || !ticket) return;
      const url=new URL('./'+endpoint+'/console',location.href);
      url.protocol=location.protocol==='https:'?'wss:':'ws:';
      const ws=socket=new WebSocket(url);
      let failure='',ended='',seen=Date.now(),since=0,gone=false;
      // The end of this socket, whether the browser reports it or the heartbeat stops.
      const closed=()=>{
        if (ws!==socket || finished) return;
        clearInterval(beat);
        const was=ready;
        stop();
        if (ended) kept=null;
        if (kept && !ended && Date.now()<keepUntil) {
          // The session is still open on the switch: pick it up, quickly at first.
          button.textContent='Disconnect';
          button.disabled=false;
          state('Reconnecting…');
          if (was) term.writeln('\r\n\x1b[33mConnection interrupted. Your session is kept. Reconnecting…\x1b[0m');
          note('The connection to Stratum was interrupted. Your switch session is kept open and will continue where it was.');
          clearTimeout(again);
          again=setTimeout(()=>{if (!finished && !socket) button.onclick(null)},[400,1000,2000,3000][tries++] || 5000);
          return;
        }
        if (kept || gone) {
          // No longer there (too long ago, or the server restarted): open a new session.
          kept=null;
          if (!ended) { lost++; state('Reconnecting…'); term.writeln('\r\nThe session could not be kept. Opening a new one…'); note('The earlier session ended. Opening a new one…'); return retry() }
        }
        if (!was) {
          state('Connection unavailable');
          note(failure||'Check your grant, the pinned host key and gateway connectivity.');
          return;
        }
        const why={idle:'Closed after '+minutes(limits.idle)+' without input.',limit:'Closed at the '+minutes(limits.limit)+' session limit.',closed:'The switch closed the session.',
          user:'Session closed.',replaced:'Closed because the console was opened again.',revoked:'Closed because your access or sign-in ended.',gone:'Closed after the connection stayed lost.'}[ended];
        if (why || lost>=3) {
          state('Disconnected');
          term.writeln('\r\n'+(why||'Connection lost.'));
          note((why||'The connection to the switch was lost.')+' Select Connect to open a new session.');
          return;
        }
        // Lost without a reason (a server or connector restart, a network drop): open it again.
        lost++;
        state('Reconnecting…');
        term.writeln('\r\nConnection lost. Reconnecting…');
        note('The connection to the switch was lost. Reconnecting ('+lost+' of 3)…');
        retry();
      };
      ws.onopen=()=>{if (ws===socket) send(resume?{...ticket,resume:got}:ticket)};
      ws.onmessage=event=>{
        if (ws!==socket || finished) return;
        seen=Date.now();
        // The server holds the session this long after the last thing heard from it.
        keepUntil=seen+limits.grace*1000-5000;
        const msg=JSON.parse(event.data);
        if (msg.alive) return;
        if (typeof msg.ended==='string') { ended=msg.ended; return }
        if (msg.resume===false) {
          // The server no longer has it (it restarted, or the time ran out).
          kept=null; keepUntil=0; gone=true;
          return;
        }
        if (msg.ready) {
          kept=ticket;
          tries=0;
          for (const k of ['idle','limit','grace']) if (msg[k]>0) limits[k]=msg[k];
          if (!msg.resumed) got=0;
          if (msg.reset) { got=0; term.reset() }
          since=Date.now();
          clearInterval(beat);
          // The server sends a heartbeat every 5 seconds while the session is open.
          beat=setInterval(()=>{
            if (ws!==socket) return clearInterval(beat);
            if (Date.now()-since>60000) lost=0;
            if (Date.now()-seen>20000) closed();
          },5000);
          if (msg.resumed) { if (!msg.reset) term.writeln('\x1b[32mReconnected. Continuing your session.\x1b[0m') }
          else if (lost) term.writeln('\r\nReconnected with a new session.'); else term.reset();
          if (!msg.resumed) step=0;
          ready=true;
          term.options.disableStdin=false;
          $('terminal-step').disabled=!configure;
          $('terminal-step').textContent='Type next line';
          button.disabled=false;
          button.textContent='Disconnect';
          runLabel();
          if (msg.resumed) note(warning+' Reconnected to the same session.');
          else note(warning+' Sessions close after '+minutes(limits.idle)+' without input or '+minutes(limits.limit)+' in total.');
          if (apply && configure && !lost && !msg.resumed) note('Read the reviewed configuration above, then choose Apply all lines. Nothing runs until you confirm.');
          state(configure?'Connected · Configure':'Connected · Observe',true);
          if (Date.now()<undoUntil) note('Reconnected.'+undoNote());
          if (msg.legacy) note('This switch offers only older SSH algorithms (SHA-1), so the session uses them. Its pinned SSH key is still checked. Newer switch software removes the need.');
          send({resize:[term.cols,term.rows]});
          term.focus();
        } else if (ready && typeof msg.data==='string') {
          if (msg.at>0) got=msg.at;
          term.write(msg.data);
          if (running) { heard=(heard+msg.data).slice(-6000); heardAt=Date.now() }
        }
        // Why no session opened, in the server's own fixed words (drivers.SSH_FAILURES).
        else if (!ready && typeof msg.error==='string') { failure=msg.error; term.writeln('\r\n'+msg.error) }
      };
      ws.onclose=closed;
    } catch(error) {
      if (finished) return;
      stop();
      if (lost && lost<3) {
        // Still coming back (the server restarting, or the old session not released yet).
        lost++;
        state('Reconnecting…');
        note('The connection to the switch was lost. Reconnecting ('+lost+' of 3)…');
        return retry();
      }
      state('Unavailable');
      note(error.message);
    }
  };
  // The session opens with the terminal. Connect stays for opening it again.
  button.onclick(null);
}
