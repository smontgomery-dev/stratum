// Only loaded from a local file. The production image excludes this dataset.
function sampleRoutes(d) {
  const [a,b,c]=(d.latest.ports || []).map(p=>p.port);
  const tables={IPv4:[],IPv6:[],BGP:[],OSPF:[],OSPFv3:[],'IS-IS':[],EIGRP:[],RIP:[],PIM:[]};
  function path(prefix,protocol,next_hop,port,distance,metric,vrf='default') {
    tables[prefix.includes(':')?'IPv6':'IPv4'].push({prefix,protocol,next_hop,interface:port,distance,metric,vrf});
  }
  function neighbor(protocol,peer,state,port,asn=null,prefixes=null) {
    tables[protocol].push({protocol,peer,state,interface:port,vrf:'default',asn,prefixes});
  }
  path('0.0.0.0/0','Static','192.0.2.1',a,1,0);
  path('192.0.2.0/24','Connected',null,a,0,0);
  path('198.51.100.0/24','BGP','192.0.2.2',a,20,0);
  path('203.0.113.0/24','BGP','192.0.2.2',a,20,0);
  path('10.20.0.0/16','OSPF','192.0.2.3',b,110,20);
  path('10.20.0.0/16','OSPF','192.0.2.4',c,110,20);
  path('10.20.5.0/24','Connected',null,'Vlan105',0,0);
  path('2001:db8:1::/48','OSPFv3','fe80::3',b,110,10);
  path('2001:db8::/64','Connected',null,b,0,0);
  path('10.70.0.0/16','Static','192.0.2.254',a,1,0,'management');
  neighbor('BGP','192.0.2.2','Established',a,64512,2);
  neighbor('BGP','192.0.2.5','Active',a,64513);
  neighbor('OSPF','192.0.2.3','FULL',b);
  neighbor('OSPF','192.0.2.4','FULL',c);
  neighbor('OSPFv3','fe80::3','FULL',b);
  neighbor('PIM','192.0.2.3','Present',b);
  const previous=structuredClone(tables);
  Object.assign(previous.BGP[1],{state:'Established',prefixes:1});
  previous.IPv4.push({...previous.IPv4[2],prefix:'10.30.0.0/16',next_hop:'192.0.2.5'});
  return {stamp:d.latest.stamp,tables,previous,previous_stamp:d.latest.stamp-120,supported:true};
}


window.demoTerminal=function(term,d) {
  const {tables}=sampleRoutes(d);
  const commands=['show version','show interface status','show ip route','show ipv6 route','show ip bgp summary','show ip ospf neighbor','show running-config','configure terminal','exit','end','clear'];
  const conf=[];
  let line='',mode='';
  const prompt=()=>term.write('\x1b[32m'+d.name+mode+'\x1b[0m# ');
  const print=s=>term.writeln(String(s));
  function command(input) {
    const cmd=input.toLowerCase().trim();
    if (!cmd) return;
    if (cmd==='help'||cmd==='?') return commands.forEach(print);
    if (cmd==='clear') return term.clear();
    if (cmd==='end') {mode='';return}
    if (cmd==='exit') {mode=mode==='(config)'?'':'(config)';return}
    if (/^(configure terminal|conf t)$/.test(cmd)) {mode='(config)';return}
    if (cmd==='show version') return print(`${d.latest.model} · ${platforms[d.platform]} ${d.latest.release} · simulated`);
    if (/^show interfaces? status$/.test(cmd)) return (d.latest.ports||[]).forEach(p=>print(p.port.padEnd(21)+String(p.state).padEnd(18)+'VLAN '+(p.vlan||'-')));
    if (cmd==='show ip route'||cmd==='show ipv6 route') {
      print('VRF default');
      print('Source      Destination                 Next hop              Interface');
      return tables[cmd.includes('ipv6')?'IPv6':'IPv4'].filter(p=>p.vrf==='default').forEach(p=>
        print(p.protocol.padEnd(12)+p.prefix.padEnd(28)+(p.next_hop||'direct').padEnd(22)+(p.interface||'-')));
    }
    if (/^show (ip )?bgp summary$/.test(cmd)||/^show ip ospf neighbors?$/.test(cmd)) {
      return tables[cmd.includes('bgp')?'BGP':'OSPF'].forEach(n=>print(n.peer.padEnd(20)+n.state.padEnd(18)+(n.asn||n.interface||'')));
    }
    if (cmd==='show running-config') return (conf.length?conf:['No commands entered in this simulation.']).forEach(print);
    if (mode && /^(?:no |interface |vlan |description |name |shutdown|feature |ip |ipv6 |router |router-id |switchport|neighbor |net |version |address-family |network |bgp )/.test(cmd)) {
      if (cmd.startsWith('interface ')) mode='(config-if)';
      if (cmd.startsWith('router ')) mode='(config-router)';
      conf.push(input.trim());
      return;
    }
    print('Command unavailable in the demo. Type help.');
  }
  print('Stratum · Simulated session');
  print('Type help for supported commands.');
  prompt();
  term.onData(data=>{
    if (data.startsWith('\x1b')) return;
    for (const ch of data) {
      if (ch==='\r'||ch==='\n') {
        print('');
        command(line);
        line='';
        prompt();
      } else if (ch==='\x7f' && line.length) {line=line.slice(0,-1);term.write('\b \b')}
      else if (ch>=' '&&ch<='\x7e'&&line.length<256) {term.write(ch);line+=ch}
    }
  });
};

(() => {
  if (location.protocol !== 'file:') return;
  const descriptions=new Map();
  const portEdits=new Map();
  window.previewPortPolicy=(id,port,f)=>{
    const key=id+'|'+port;
    const old=portEdits.get(key)||{};
    portEdits.set(key,{...old,mode:f.mode==='access'?'access':'trunk',vlan:f.mode==='access'?f.vlan:'trunk',
      native_vlan:f.mode==='access'?null:f.native||old.native_vlan,vni:f.vni||null,
      tagged:[...new Set([...(f.mode==='trunk'?old.tagged||[]:[]),...(f.tagged||'').split(',').filter(Boolean),...(f.vni&&f.mode==='trunk'?[f.vlan]:[])])].filter(v=>v!==f.native)});
  };
  window.previewDescription=(id,port,value)=>descriptions.set(id+'|'+port,value);
  // The Configure port dialog (portconfig.js): show the reviewed settings in the demo inventory.
  window.previewPortConfig=(id,port,c)=>{
    const key=id+'|'+port, trunk=c.mode==='trunk';
    const tagged=trunk&&!['all','none'].includes(c.allowed_vlans)?c.allowed_vlans.split(',').flatMap(x=>{
      const [a,b=a]=x.split('-').map(Number);
      return b-a>63?[]:Array.from({length:b-a+1},(_,n)=>String(a+n));
    }).filter(v=>+v!==c.native_vlan):[];
    descriptions.set(key,c.description);
    const edit={...portEdits.get(key),...(c.mode==='routed'?{}:{mode:trunk?'trunk':'access',vlan:trunk?'trunk':String(c.access_vlan),
      native_vlan:trunk?c.native_vlan:null,tagged})};
    // Turning a port back on returns it to the link state the demo gave it.
    if(c.enabled){delete edit.state;delete edit.speed}else Object.assign(edit,{state:'disabled',speed:null});
    portEdits.set(key,edit);
  };
  function secureAddresses(index,j,p) {
    if(index===0 && j===35)return [
      {port:p.port,mac:'02:42:16:ab:00:36',type:'sticky',vlan:104},
      {port:p.port,mac:'02:42:16:cd:00:36',type:'static',vlan:204}
    ];
    if(p.vlan==='trunk'||j%4!==3||!p.mac_count)return [];
    return Array.from({length:p.mac_count},(_,k)=>({
      port:p.port,mac:[2,42,16,index,j+1,k+1].map(n=>n.toString(16).padStart(2,'0')).join(':'),
      type:k?'dynamic':'sticky',vlan:Number(p.vlan)
    }));
  }
  const fixtures = [
    ['dc1-spine-01','Central DC','N9K-C93108TC-EX','online'],
    ['dc1-spine-02','Central DC','N9K-C93180YC-EX','online'],
    ['dc1-leaf-01','Central DC','Nexus 3172PQ','online'],
    ['dc1-leaf-02','Central DC','Nexus 3172PQ','partial'],
    ['dc1-leaf-03','Central DC','DCS-7050','online','eos'],
    ['dc1-leaf-04','Central DC','DCS-7050','online','eos'],
    ['dc2-core-01','East DC','C9300-48P','online','iosxe'],
    ['dc2-core-02','East DC','C9300-48P','online','iosxe'],
    ['dc2-edge-01','East DC','Nexus 3172PQ','error'],
    ['dc2-edge-02','East DC','WS-C2960','online','ios'],
    ['lab-sw-01','Lab','Nexus 3172PQ','stale'],
    ['lab-sw-02','Lab',null,'online','sonic'],
    ['dc1-wlc-01','Central DC','C9800-L-F-K9','online','c9800'],
    ['lab-wlc-01','Lab','C9800-CL-K9','online','c9800'],
    ['north-sw-01','North campus','C9300-48P','online','iosxe'],
    ['north-sw-02','North campus','DCS-7050','online','eos'],
    // Simulated HPE Aruba access layer: an AOS-CX 6300M and an AOS-S 2930F.
    ['north-cx-01','North campus','6300M 48G CL4 PoE 4SFP56 Switch','online','aoscx'],
    ['north-ps-01','North campus','Aruba 2930F-48G-PoE+-4SFP+ Switch','online','aoss'],
    // A simulated UniFi console read through its local Network API by the site connector.
    ['lake-house','Lake house','UniFi Network','partial','unifi','192.168.1.1','homes']
  ];
  // Simulated LLDP neighbor reports for the network diagram. [device, port, peer, peer port, down]
  const cabling = [
    ['dc1-spine-01','Ethernet1/1','dc1-leaf-01','Ethernet1/49'],['dc1-spine-01','Ethernet1/2','dc1-leaf-02','Ethernet1/49'],
    ['dc1-spine-01','Ethernet1/3','dc1-leaf-03','Ethernet47'],['dc1-spine-01','Ethernet1/4','dc1-leaf-04','Ethernet47'],
    ['dc1-spine-02','Ethernet1/1','dc1-leaf-01','Ethernet1/50'],['dc1-spine-02','Ethernet1/2','dc1-leaf-02','Ethernet1/50',true],
    ['dc1-spine-02','Ethernet1/3','dc1-leaf-03','Ethernet48'],['dc1-spine-02','Ethernet1/4','dc1-leaf-04','Ethernet48'],
    ['dc1-spine-01','Ethernet1/53','dc1-spine-02','Ethernet1/53'],['dc1-leaf-01','Ethernet1/48','dc1-wlc-01','Te0/1/0'],
    ['dc2-core-01','Te1/1/3','dc2-core-02','Te1/1/3'],['dc2-core-01','Te1/1/1','dc2-edge-01','Ethernet1/49'],
    ['dc2-core-02','Te1/1/1','dc2-edge-01','Ethernet1/50'],['dc2-core-01','Te1/1/2','dc2-edge-02','Gi1/0/47'],
    ['dc2-core-02','Te1/1/2','dc2-edge-02','Gi1/0/48'],['lab-sw-02','Ethernet0','lab-sw-01','Ethernet1/49'],
    ['lab-sw-01','Ethernet1/48','lab-wlc-01','Gi1'],
    ['north-sw-01','Te1/1/1','north-cx-01','1/1/49'],['north-cx-01','1/1/50','north-ps-01','49']
  ];
  const cables = host => cabling.flatMap(([a,pa,b,pb,down])=>a===host ? [[pa,b,pb,down]] : b===host ? [[pb,a,pa,down]] : []);
  function sample(index, stamp, status) {
    const [hostname,,model,,platform='nxos'] = fixtures[index];
    const neighbors = cables(hostname).map(([port,remote_name,remote_port])=>({
      port,remote_name,remote_port,protocol:'LLDP',capabilities:['bridge']
    }));
    // Simulated devices that switches advertise but Stratum does not manage.
    const unmanaged = {
      6:[{port:'Gi1/0/40',remote_name:'idf-3-sw.example.net',remote_address:'192.0.2.40',remote_port:'Gi1/0/1',platform:'cisco C9200L-24P-4G',capabilities:['bridge','router']},
         {port:'Gi1/0/30',remote_name:'east-ap-lobby',remote_address:'198.51.100.30',remote_port:'GigabitEthernet0',platform:'cisco C9120AXI-B',capabilities:['access-point','bridge']}],
      7:[{port:'Gi1/0/40',remote_name:'idf-3-sw',remote_address:'192.0.2.40',remote_port:'Gi1/0/2',platform:'cisco C9200L-24P-4G',capabilities:['bridge','router']}],
      4:[{port:'Ethernet40',remote_name:'rack-mgmt-sw',remote_address:'192.0.2.60',remote_port:'ge-0/0/47',platform:'Juniper EX2300-48T',capabilities:['bridge']}],
      5:[{port:'Ethernet40',remote_name:'rack-mgmt-sw',remote_address:'192.0.2.61',remote_port:'ge-0/0/46',platform:'Juniper EX2300-48T',capabilities:['bridge']}],
      10:[{port:'Ethernet1/40',remote_name:'lab-tor-old',remote_address:'192.0.2.95',remote_port:'Ethernet12',platform:'Arista DCS-7010T',capabilities:['bridge']}],
      11:[{port:'Ethernet160',remote_name:'dc1-leaf-01.lab.example.net',remote_address:'192.0.2.97',remote_port:'Ethernet1/1',platform:'Cisco Nexus 3048',capabilities:['bridge']}]
    };
    for (const n of unmanaged[index] || []) neighbors.push({...n,protocol:'LLDP'});
    if (index===6) neighbors.push({port:'Gi1/0/12',remote_name:'desk-phone-12',remote_address:'198.51.100.12',
      remote_port:'SW',protocol:'LLDP + CDP',platform:'Cisco 8841',capabilities:['telephone','bridge']});
    if (platform==='unifi') return unifiSample(stamp,status);
    if (platform==='c9800') {
      const lab = hostname.startsWith('lab');
      const count = lab ? 1 : 7;
      return {stamp,status,model,hostname,release:'17.12',serial:'SIM-'+(index+1),uptime_seconds:Math.floor(86400*41+stamp%86400),
        ports:null,joined_aps:count,clients:lab ? 0 : 120+Math.floor(stamp/120)%9,neighbors};
    }
    const juniper = platform==='junos', dell = platform==='os10', cx = platform==='aoscx', procurve = platform==='aoss';
    const business = platform==='cbs';
    const campus = platform.startsWith('ios') || business || juniper || cx || procurve;
    if (status === 'error') return {stamp,status,reason:'Timeout'};
    const optical = platform==='nxos' ? 6 : platform==='iosxe' || juniper || dell || cx || procurve ? 4 : 0;
    const ports = status !== 'online' ? null : Array.from({length:business ? 28 : 48+optical},(_,j) => {
      if (j>=48) {
        const used = j<50 || j===52;
        const uplink = juniper ? 'xe-0/2/'+(j-48) : dell ? 'ethernet1/1/'+(j+1) : cx ? '1/1/'+(j+1) : procurve ? String(j+1) :
          campus ? 'Te1/1/'+(j-47) : 'Ethernet1/'+(j+1);
        const speed = cx ? '25G' : campus ? '10G' : model.endsWith('PQ') ? '40G' : '100G';
        return {port:uplink,speed:used?speed:null,state:used?'connected':'notconnect',
          vlan:'trunk',description:used?'Distribution '+(j-47):''};
      }
      const connected = (j + index*2) % 7 > 1;
      return {
        port:juniper ? 'ge-0/0/'+j : dell ? 'ethernet1/1/'+(j+1) : cx ? '1/1/'+(j+1) : procurve ? String(j+1) : business ? 'gi1/0/'+(j+1) : campus ? 'Gi1/0/'+(j+1) : platform==='sonic' ? 'Ethernet'+(j*4) :
          platform==='eos' ? 'Ethernet'+(j+1) : 'Ethernet1/'+(j+1),
        speed:(index===0 || campus) && j===10 ? '100M' : campus ? '1G' : dell ? '25G' : '10G', vlan:platform==='sonic' ? null : String(100+Math.floor(j/8)),
        state:(index===0 || campus) && j===21 ? 'disabled' :
          index===0 && j===35 ? 'err-disabled' : connected ? 'connected' : 'notconnect',
        description:connected ? index===6 && j===11?'Reception':'Server '+(j+1) : ''
      };
    });
    for (const [name,peer,,down] of cables(hostname)) {
      const p = ports?.find(x=>x.port===name);
      if (p) Object.assign(p,{state:down ? 'notconnect' : 'connected',description:peer,speed:down ? null : p.speed || '10G'});
    }
    for (const [j,p] of (ports||[]).entries()) {
      const active=p.state==='connected', uplink=cables(hostname).some(c=>c[0]===p.port);
      if(uplink && j>0 && ['nxos','iosxe'].includes(platform))Object.assign(p,{mode:'trunk',vlan:'trunk',native_vlan:'1'});
      const base=(uplink?420:18+(index*9+j*7)%62)*1000000;
      const t=stamp/120, wave=phase=>Math.abs(Math.sin(t*.29+phase)*.4+Math.cos(t*.79+phase*2)*.25+Math.sin(t*.08+phase)*.16+.8);
      p.rx_bps=active?Math.round(base*wave(index+j)*.63):0;
      p.tx_bps=active?Math.round(base*wave(index+j+.74)*.35):0;
      p.mac_count=active?(uplink?4:(j%8===3?2:1)):0;
      if(index===0 && j===35)p.security_locked=true;
      if(index<2 || platform==='iosxe')p.secure_count=secureAddresses(index,j,p).length;
    }
    const versions = {iosxe:'17.12',eos:'4.30',ios:'15.2(7)E',cbs:'3.4.0.17',junos:'23.4R2-S3',os10:'10.5.6.2',aoscx:'FL.10.13.1050',aoss:'WC.16.11.0018',sonic:model?'SONiC.202405':null,
      nxos:model?.endsWith('PQ') ? '9.3(8)' : '10.3(4)'};
    return {stamp,status,model,hostname,serial:platform==='sonic'&&!model||dell?null:'SIM-'+(index+1),
      release:versions[platform],uptime_seconds:dell||procurve?null:Math.floor(86400*(3+index*11)+stamp%86400),ports,neighbors,learned_count:ports?.reduce((s,p)=>s+p.mac_count,0)};
  }
  // Simulated UniFi Network site: a gateway, two switches and three APs, one offline.
  function unifiSample(stamp,status) {
    const t=stamp/120, wave=p=>Math.abs(Math.sin(t*.31+p)*.5+.7);
    const port=(idx,up,speed,poe,sfp)=>({port:'Port '+idx,state:up?'up':'down',connector:sfp?'SFP+':'RJ45',speed_mbps:up?speed:null,
      max_mbps:sfp?10000:2500,poe:poe===undefined?null:{enabled:true,state:poe,standard:'802.3at'}});
    const radios=(retries)=>[{band_ghz:2.4,channel:6,width_mhz:20,standard:'802.11ax',retries_pct:retries+3.1},
      {band_ghz:5,channel:36,width_mhz:80,standard:'802.11be',retries_pct:retries},{band_ghz:6,channel:37,width_mhz:160,standard:'802.11be',retries_pct:retries/2}];
    const devices=[
      {id:'u-gw',name:'lake-gateway',model:'UDM Pro Max',address:'192.168.1.1',role:'gateway',state:'online',firmware:'4.1.13',updatable:false,
        uplink:null,uptime:1209600+stamp%86400,cpu_pct:11+Math.round(wave(1)*6),memory_pct:46,rx_bps:Math.round(310e6*wave(2)),tx_bps:Math.round(42e6*wave(3)),
        ports:[port(1,true,2500),port(2,true,1000),port(3,false),port(4,true,1000),port(9,true,10000,undefined,true)],radios:null,clients:4},
      {id:'u-sw1',name:'office-switch',model:'USW Pro 24 PoE',address:'192.168.1.10',role:'switch',state:'online',firmware:'7.1.26',updatable:true,
        uplink:'u-gw',uptime:604800,cpu_pct:7,memory_pct:38,rx_bps:Math.round(88e6*wave(4)),tx_bps:Math.round(210e6*wave(5)),
        ports:Array.from({length:24},(_,j)=>port(j+1,j%5!==3,j<4?2500:1000,j<6?(j===2?'limited':'up'):undefined)).concat([port(25,true,10000,undefined,true),port(26,false,null,undefined,true)]),radios:null,clients:14},
      {id:'u-sw2',name:'garage-switch',model:'USW Lite 8 PoE',address:'192.168.1.11',role:'switch',state:'online',firmware:'7.0.50',updatable:true,
        uplink:'u-sw1',uptime:432000,cpu_pct:5,memory_pct:31,rx_bps:Math.round(12e6*wave(6)),tx_bps:Math.round(30e6*wave(7)),
        ports:Array.from({length:8},(_,j)=>port(j+1,j<5,1000,j<4?'up':undefined)),radios:null,clients:3},
      {id:'u-ap1',name:'living-room-ap',model:'U7 Pro',address:'192.168.1.21',role:'ap',state:'online',firmware:'8.0.19',updatable:false,
        uplink:'u-sw1',uptime:604800,cpu_pct:4,memory_pct:52,rx_bps:null,tx_bps:null,ports:null,radios:radios(4.2),clients:17},
      {id:'u-ap2',name:'upstairs-ap',model:'U7 Pro Wall',address:'192.168.1.22',role:'ap',state:'online',firmware:'8.0.19',updatable:false,
        uplink:'u-sw1',uptime:604800,cpu_pct:3,memory_pct:49,rx_bps:null,tx_bps:null,ports:null,radios:radios(6.8),clients:9},
      {id:'u-ap3',name:'boathouse-ap',model:'U6 Mesh',address:'192.168.1.23',role:'ap',state:'offline',firmware:'6.6.55',updatable:true,
        uplink:'u-sw2',uptime:null,cpu_pct:null,memory_pct:null,rx_bps:null,tx_bps:null,ports:null,radios:null,clients:0}
    ];
    const aps=devices.filter(d=>d.role==='ap');
    return {stamp,status,model:'UniFi Network',hostname:'Lake house',release:'10.1.89',ports:null,
      joined_aps:aps.filter(d=>d.state==='online').length,clients:26,reason:'Unavailable: some device statistics',
      access_points:aps.map(d=>({id:d.id,name:d.name,address:d.address,joined:d.state==='online'})),
      unifi:{site:'Lake house',devices,wired_clients:21,wireless_clients:26,version:'10.1.89',legacy:true,
        wan:[{name:'WAN',status:'up',ip:'198.51.100.7',isp:'Lake Fiber',latency_ms:11,availability_pct:99.98,internet:'up',down_mbps:940,up_mbps:880},{name:'Internet 2',status:'unknown'}]}};
  }
  function unifiMembers(console) {
    const all = console.latest.unifi?.devices || [];
    const byId = new Map(all.map(m=>[m.id,m]));
    const speed = n=>n ? (n>=1000 ? n/1000+'G' : n+'M') : null;
    return all.filter(m=>(m.role==='switch'||m.role==='gateway') && m.address!==console.address).map(m=>{
      const up = byId.get(m.uplink);
      return {id:console.id+'-'+m.id,parent:console.id,platform:'unifi-device',address:m.address,name:m.name,site:console.site,
        due:console.due,until_at:0,latest:{stamp:console.latest.stamp,status:m.state==='online'?'online':'error',learned_count:m.clients,
          reason:m.state==='online'?undefined:'Offline in UniFi',model:m.model,hostname:m.name,serial:null,release:m.firmware,uptime_seconds:m.uptime??null,
          ports:(m.ports||[]).map(p=>({port:p.port,state:p.state==='up'?'connected':'notconnect',speed:speed(p.speed_mbps),
            vlan:null,description:null,rx_bps:null,tx_bps:null,connector:p.connector,max_speed:speed(p.max_mbps),
            poe:p.poe?.enabled?p.poe:null})),
          neighbors:up ? [{port:'Uplink',remote_name:up.name,remote_address:up.address,remote_port:null,protocol:null,
            platform:'UniFi',capabilities:['bridge']}] : null,
          unifi_member:{role:m.role,updatable:m.updatable,uptime:m.uptime,cpu_pct:m.cpu_pct,memory_pct:m.memory_pct,
            rx_bps:m.rx_bps,tx_bps:m.tx_bps,clients:m.clients,site:console.site}}};
    });
  }
  function history(index, end, count) {
    const state = fixtures[index][3];
    const last = end - (state === 'stale' ? 900 : (index*11+12)%120);
    return Array.from({length:count},(_,n) => {
      const status = state === 'stale' || n > 8 ? 'online' : state;
      const reading = sample(index,last - n*120,status);
      if (reading.ports && n>=3 && n<=8) {
        Object.assign(reading.ports[0],{state:'connected',speed:'1G'});
        if (reading.ports[0].vlan) reading.ports[0].vlan = '120';
        reading.ports[2].state = 'notconnect';
      }
      return reading;
    });
  }
  const spot = (latitude,longitude) => ({latitude,longitude,label:'',source:'pin'});
  // Collection paths are simulated. East DC has one of two connectors offline.
  const locations = [
    {name:'Central DC',location:'Main data center',position:spot(32.777,-96.797),tags:'datacenter primary',remote:false,connected:0},
    {name:'East DC',location:'East campus',position:spot(39.044,-77.487),tags:'datacenter east',remote:true,connected:1},
    {name:'Lab',location:'Integration lab',position:spot(39.739,-104.985),tags:'lab',remote:true,connected:1}
  ];
  const connectors = {
    'East DC':[['east-connector-01','connected',4],['east-connector-02','offline',2400]],
    'Lab':[['lab-connector-01','connected',7,12]]
  };
  const organizations=[{id:'demo',name:'Demo network',access:'read'},{id:'north',name:'North campus',access:'read'},{id:'homes',name:'Residential',access:'read'}];
  const addedSites={demo:[],north:[],homes:[]};
  const models={nxos:'N9K-C93108TC-EX',eos:'DCS-7050',iosxe:'C9300-48P',ios:'WS-C2960',cbs:'CBS350-24P-4G',sonic:'SONiC-LAB-48',junos:'EX4300-48P',os10:'S5248F-ON',
    aoscx:'6300M 48G CL4 PoE 4SFP56 Switch',aoss:'Aruba 2930F-48G-PoE+-4SFP+ Switch',unifi:'UniFi Network'};
  // OS10's version reply has no service tag, so a Dell test is partial, as on a real switch.
  window.demoTest=platform=>({
    status:platform==='os10'?'partial':'online',model:models[platform],serial:platform==='os10'?null:'SIM-'+(fixtures.length+1),
    release:{nxos:'10.3(4)',eos:'4.30',iosxe:'17.12',ios:'15.2(7)E',cbs:'3.4.0.17',sonic:'SONiC.202405',junos:'23.4R2-S3',os10:'10.5.6.2',aoscx:'FL.10.13.1050',aoss:'WC.16.11.0018'}[platform]
  });
  window.demoEnroll = ({name,site,address,platform},tenant) => {
    const inventory=window.previewData('inventory',tenant);
    if (!inventory.sites.some(s=>s.name===site)) addedSites[tenant].push({name:site,location:'Simulated site',position:null,tags:'',remote:false,connected:0});
    const id=fixtures.push([name,site,models[platform],'online',platform,address,tenant])-1;
    return {id:String(id)};
  };
  const speedRuns=new Map(), pingRuns=new Map(), exposureRuns=new Map();
  window.previewData = (path,tenant='demo') => {
    const visible = i => tenant===(fixtures[i]?.[6] || (fixtures[i]?.[1]==='North campus'?'north':'demo'));
    const end = Math.floor(Date.now()/1000);
    const [route, query] = path.split('?');
    if (route==='wired') {
      const params=new URLSearchParams(query);
      const rows=window.previewData('inventory',tenant).devices;
      return Object.fromEntries(rows.filter(d=>d.latest.ports && (!params.get('site')||params.get('site')===d.site) &&
        (!params.get('device')||params.get('device')===d.id)).map(d=>{
        const entries=d.latest.ports.flatMap((p,j)=>Array.from({length:p.mac_count},(_,k)=>({
          mac:[2,42,16,Number(d.id),j+1,k+1].map(n=>n.toString(16).padStart(2,'0')).join(':'),
          vlan:Number(p.vlan)||100,port:p.port,ip:k?null:'198.51.100.'+(j+1),
          name:k||p.vlan==='trunk'?null:['Workstation','IP phone','Printer','Access point'][j%4]+'-'+(j+1)
        })));
        // UniFi with an API key names the switch of a client, but not the port.
        if (d.platform==='unifi-device') entries.push(...Array.from({length:d.latest.unifi_member.clients},(_,j)=>({
          mac:[2,42,16,d.name.length,1,j+1].map(n=>n.toString(16).padStart(2,'0')).join(':'),vlan:null,port:null,
          ip:'192.168.1.'+(d.name.length*10+j-70),name:['desktop','printer','television','camera'][j%4]+'-'+(j+1)})));
        // The phone is directly advertised. Its downstream PC is learned on
        // the same jack and on the uplink of the other switch at this site.
        if (d.id==='6') {
          const desk=entries.filter(e=>e.port==='Gi1/0/12');
          desk[0].name='desk-phone-12';
          desk[1].ip='198.51.100.112';
        }
        if (d.id==='7') Object.assign(entries.find(e=>e.port==='Te1/1/3'),
          {mac:'02:2a:10:06:0c:02',vlan:101,ip:'198.51.100.112',name:null});
        const secure=d.latest.ports.flatMap((p,j)=>p.secure_count?secureAddresses(Number(d.id),j,p):[]);
        return [d.id,{stamp:d.latest.stamp,entries,secure}];
      }));
    }
    // Network › Search (netsearch.py): the simulated MAC tables, each client with an earlier place.
    if (route==='search') {
      const q=(new URLSearchParams(query).get('q')||'').trim().toLowerCase(), flat=q.replace(/[.:\s-]/g,'');
      const vlan=Number(q.match(/^(?:vlan|vl)?\s*(\d{1,4})$/)?.[1])||null;
      const kind=vlan ? 'vlan' : /^\d+(\.\d+){3}$/.test(q) ? 'ip' : /^[a-f0-9]{4,12}$/.test(flat) ? 'mac' : 'name';
      const rows=window.previewData('inventory',tenant).devices, best=new Map();
      for (const [id,report] of Object.entries(window.previewData('wired',tenant))) for (const e of report.entries) {
        const d=rows.find(x=>x.id===id), port=d.latest.ports.find(p=>p.port===e.port);
        if (!best.has(e.mac) || port.vlan!=='trunk') best.set(e.mac,{d,e,trunk:port.vlan==='trunk'});
      }
      const fits=({e})=>vlan ? e.vlan===vlan : kind==='ip' ? e.ip===q : kind==='mac' ? e.mac.replaceAll(':','').includes(flat) : (e.name||'').toLowerCase().includes(q);
      const found=q.length<2 && !vlan ? [] : [...best.values()].filter(fits);
      const clients=found.slice(0,50).map(({d,e,trunk},i)=>{
        const stay={device:d.id,device_name:d.name,kind:'wired',port:e.port,how:trunk?'transit':e.name?'advertised':'learned',vlan:e.vlan,ip:e.ip,name:e.name,detail:null,
          since:end-86400*(2+i%9),last_seen:end-60,current:true,match:true};
        const before=d.latest.ports.find(p=>p.port!==e.port && p.vlan!=='trunk');
        return {site:d.site,mac:e.mac,ip:e.ip,name:e.name,nickname:null,dns:[],os:null,category:null,current:true,match_now:true,last_seen:end-60,lease:null,more:false,
          stays:[stay,...(before ? [{...stay,port:before.port,how:'learned',since:stay.since-86400*21,last_seen:stay.since-5400,current:false}] : [])]};
      });
      const at=[...new Set(rows.map(d=>d.site))].map(site=>({site,names:[],clients:found.filter(x=>x.d.site===site).length,earlier:0,
        devices:rows.filter(d=>d.site===site).map(d=>[d,(d.latest.ports||[]).filter(p=>Number(p.vlan)===vlan)]).filter(([,p])=>p.length)
          .map(([d,p])=>({id:d.id,name:d.name,ports:p.length,first:p.slice(0,6).map(x=>x.port)}))}));
      return {kind,text:q,exact:kind!=='name',clients,total:found.length,vlans:vlan ? at.filter(v=>v.devices.length || v.clients) : [],days:90,generated:end,short:q.length<2 && !vlan,
        devices:kind==='mac' || q.length<2 ? [] : rows.filter(d=>d.address===q || d.name.toLowerCase().includes(q)).map(({id,name,address,site,platform})=>({id,name,address,site,platform})),
        subnets:[],notes:[],recorded:end-86400*30};
    }
    // DHCP and DNS server data for Clients and its drill-down (client_identity.py).
    if (route==='clients/identities') {
      const params=new URLSearchParams(query);
      const wired=window.previewData('wired?site='+(params.get('site')||''),tenant);
      const rows=window.previewData('inventory',tenant).devices;
      const kinds={Workstation:['Windows 10 or 11','computer',90,'MSFT 5.0'],'IP phone':['Cisco IP phone','phone-voip',95,'Cisco Systems, Inc. IP Phone CP-8845'],
        Printer:['HP printer','printer',85,'Hewlett-Packard JetDirect'],'Access point':['Cisco access point','network',90,'Cisco AP c9120']};
      const identities=[];
      const all=Object.entries(wired).flatMap(([id,report])=>report.entries.map(e=>[rows.find(x=>x.id===id),e])).sort((a,b)=>!a[1].name-!b[1].name);
      {
        for (const [d,e] of all) {
          const kind=kinds[String(e.name||'').split('-')[0]];
          if ((!e.ip && !kind) || identities.some(i=>i.mac===e.mac)) continue;
          identities.push({site:d.site,mac:e.mac,ip:e.ip||'198.51.100.'+(150+identities.length%90),hostname:e.name ? e.name.toLowerCase() : null,
            dns:e.name ? e.name.toLowerCase()+'.corp.example' : null,os:kind?.[0]||null,category:kind?.[1]||null,confidence:kind?.[2]||0,
            state:'Active',expires:end+86400,source:'demo',last_seen:end-60,active:true,randomized:false});
        }
      }
      const site=params.get('site')||rows[0]?.site||'';
      [['LAPTOP-9QX2M1','Windows 10 or 11','computer',90],['iPhone','iOS or iPadOS','phone',75],['Chromecast','Google Chromecast','media',70]].forEach(([h,os,cat,conf],i)=>
        identities.push({site,mac:'00:1b:63:84:45:e'+i,ip:'198.51.100.'+(240+i),hostname:h,dns:null,os,category:cat,confidence:conf,state:'Active',expires:end+86400,source:'demo',last_seen:end-120,active:true,randomized:false}));
      return {identities,servers:1};
    }
    // Vendor names and signed-in users for the Clients list (client_profile.py). The demo
    // knows a few address blocks; the server ships the whole IEEE registry.
    if (route==='clients/facts' || route==='clients/profile') {
      const blocks={'001b63':'Apple','00000c':'Cisco','005056':'VMware','ecb1d7':'HP','3c22fb':'Apple','001b21':'Intel','f4f5d8':'Google','b827eb':'Raspberry Pi','0050c2':'Dell','a4bb6d':'Dell','7c2e0d':'Dell','001e4f':'Dell','00155d':'Microsoft','000c29':'VMware','fcecda':'Ubiquiti'};
      const flat=m=>String(m||'').toLowerCase().replace(/[^0-9a-f]/g,'');
      const priv=m=>flat(m).startsWith('daa1');  // the demo's own MACs are made up, so only this block counts as private
      const fallback=['Dell','Intel','HP','Lenovo','Cisco','Apple','Zebra','Brother'];
      const vendor=m=>priv(m) ? '' : blocks[flat(m).slice(0,6)] || fallback[parseInt(flat(m).slice(-2),16)%fallback.length];
      const people=['CORP\\dana.reyes','CORP\\lee.okafor','CORP\\priya.nair','CORP\\sam.whitfield','CORP\\ana.duarte'];
      const person=m=>{const n=parseInt(flat(m).slice(-3),16);return n%3===0 ? people[n%people.length] : null};
      const ask=JSON.parse(decodeURIComponent(new URLSearchParams(query).get('q')||'{}'));
      if (route==='clients/facts') {
        const site=window.previewData('inventory',tenant).devices[0]?.site||'';
        return {vendors:Object.fromEntries(ask.map(m=>[m,{name:vendor(m)||null,level:'likely',source:'mac',private:priv(m),adapter:vendor(m)||null}])),
          users:ask.filter(person).map((m,i)=>({site:'',mac:m,ip:null,user:person(m),active:i%4!==3,last:end-600*i})).map(u=>({...u,site:u.site||site}))};
      }
      const base=window.previewData('clients/detail?q='+encodeURIComponent(JSON.stringify(ask)),tenant);
      const mac=ask.mac||base.identity?.mac||'00:1b:63:84:45:e1', ip=base.ip, who=person(mac)||people[0];
      const name=vendor(mac), isPrivate=priv(mac), host=base.identity?.hostname;
      const rows=window.previewData('inventory',tenant).devices.filter(d=>d.site===ask.site&&d.latest?.ports?.length);
      const sw=rows[0], sw2=rows[1]||rows[0];
      const port=d=>d?.latest.ports[3]?.port||'Gi1/0/4';
      const places=sw ? [
        {device:sw.id,device_name:sw.name,kind:'wired',port:port(sw),how:'learned',vlan:20,ip,name:host,detail:null,since:end-3*3600,last_seen:end-60,current:true},
        {device:sw2.id,device_name:sw2.name,kind:'wired',port:sw2.latest.ports[7]?.port||'Gi1/0/8',how:'learned',vlan:20,ip:'198.51.100.87',name:host,detail:'Conference room',since:end-2*86400,last_seen:end-86400-7200,current:false},
        {device:sw.id,device_name:sw.name,kind:'wired',port:port(sw),how:'learned',vlan:20,ip:'198.51.100.87',name:host,detail:null,since:end-9*86400,last_seen:end-2*86400-600,current:false}] : [];
      const where=sw ? sw.name+' · '+port(sw) : 'access-1 · Gi1/0/4';
      const addresses=[{ip:ip||'198.51.100.61',sources:['DHCP server','Switch','RADIUS accounting'],first:end-3*3600,last:end-60,current:true},
        {ip:'198.51.100.87',sources:['Switch','RADIUS accounting'],first:end-9*86400,last:end-86400-7200,current:false},
        {ip:'10.99.0.14',sources:['RADIUS accounting'],first:end-5*86400,last:end-5*86400+5400,current:false}];
      const users=[{user:who,who:who.split('\\')[1],sessions:14,first:end-9*86400,last:end-60,active:true,where,method:'802.1X',failed:3},
        {user:'CORP\\helpdesk.temp',who:'helpdesk.temp',sessions:1,first:end-6*86400,last:end-6*86400+2400,active:false,where,method:'802.1X',failed:0}];
      const events=[
        {at:end-3*3600,kind:'signin',title:who+' signed in on '+where,detail:'802.1X · '+(ip||'')+' · VLAN 20 · still signed in'},
        {at:end-3*3600-20,kind:'place',title:'Seen on '+where,detail:'VLAN 20 · '+(ip||'')},
        {at:end-3*3600-140,kind:'failed',title:'Sign-in failed: Wrong password',detail:who+' · '+where+' · 3 times'},
        {at:end-2*86400,kind:'place',title:'Seen on '+(sw2?.name||'access-2')+' · '+(sw2?.latest.ports[7]?.port||'Gi1/0/8'),detail:'VLAN 20 · 198.51.100.87 · Conference room'},
        {at:end-2*86400+40,kind:'signin',title:who+' signed in on '+(sw2?.name||'access-2')+' · '+(sw2?.latest.ports[7]?.port||'Gi1/0/8'),detail:'802.1X · 198.51.100.87 · VLAN 20'},
        {at:end-5*86400,kind:'signin',title:who+' signed in on Corp-WiFi · AP-Lobby',detail:'802.1X · 10.99.0.14 · VLAN 30'},
        {at:end-6*86400,kind:'signin',title:'CORP\\helpdesk.temp signed in on '+where,detail:'802.1X · 198.51.100.87 · VLAN 20'},
        {at:end-9*86400,kind:'place',title:'Seen on '+where,detail:'VLAN 20 · 198.51.100.87'}];
      return {...base,mac,randomized:isPrivate,
        vendor:isPrivate ? {private:true} : {name:{Apple:'Apple, Inc.',Dell:'Dell Inc.',HP:'Hewlett Packard',Intel:'Intel Corporate',Cisco:'Cisco Systems, Inc'}[name]||name,short:name,block:mac.slice(0,8)},
        maker:isPrivate ? {name:null,confidence:0,level:'unknown',source:null,adapter:null,private:true,component:false,evidence:['Its MAC address is private (randomized): the device made it up, so it names no manufacturer']}
          : {name,confidence:base.identity?.os ? 80 : 70,level:'likely',source:'mac',private:false,component:false,adapter:{name,short:name,block:mac.slice(0,8)},
            evidence:['Its MAC address ('+mac.slice(0,8)+') is registered to '+name,...(base.identity?.vendor_class ? ['It names itself to the DHCP server as “'+base.identity.vendor_class+'”'] : [])]},
        summary:{first_seen:end-9*86400,last_seen:end-60,online:true,user:who,user_active:true},addresses,users,places,places_more:false,
        names:[host&&{name:host,source:'DHCP host name',last:end-60},base.dns?.[0]&&{name:base.dns[0],source:'DNS',last:end-60},host&&{name:host.toUpperCase(),source:'Switch',last:end-60}].filter(Boolean),
        auth:{known:true,active:1,passed:14,failed:3,certificates:[{subject:'CN='+(host||'laptop')+'.corp.example',issuer:'Corp Issuing CA 2',expires:end+21*86400,seen:end-3*3600,days:21}],
          failures:[{at:end-3*3600-140,user:who,title:'Wrong password',where,hits:3,detail:''}],
          sessions:[{user:who,ip,where,method:'802.1X',vlan:'20',started:end-3*3600,ended:0,seconds:3*3600,bytes:734003200},
            {user:who,ip:'198.51.100.87',where:(sw2?.name||'access-2')+' · '+(sw2?.latest.ports[7]?.port||'Gi1/0/8'),method:'802.1X',vlan:'20',started:end-2*86400+40,ended:end-86400-7200,seconds:79000,bytes:2210003200},
            {user:who,ip:'10.99.0.14',where:'Corp-WiFi · AP-Lobby',method:'802.1X',vlan:'30',started:end-5*86400,ended:end-5*86400+5400,seconds:5400,bytes:96000000}]},
        vpn:[],
        flows:{hours:24,collecting:true,sent:182000000,received:1420000000,applications:[{name:'HTTPS',bytes:1210000000},{name:'Microsoft Teams',bytes:262000000},{name:'SMB file sharing',bytes:98000000},{name:'DNS',bytes:4200000}],
          peers:[{address:'52.112.0.10',name:'Microsoft Teams',sent:41000000,received:221000000},{address:'198.51.100.10',name:'fs01.corp.example',sent:22000000,received:76000000}]},
        findings:[],
        related:[{mac:'da:a1:19:3c:07:5e',name:who.split('\\')[1].split('.')[0]+'s-iPhone',ip:'10.99.0.52',vendor:null,private:true,last:end-1800,why:who+' also signed in on it'},
          {mac:'3c:22:fb:9a:10:42',name:host ? host+'-dock' : 'dock',ip:'198.51.100.63',vendor:'Apple',private:false,last:end-86400,why:'Same host name: likely another adapter of this device'}],
        events,
        sources:[{key:'switches',label:'Switches and controllers',state:'on',hint:''},{key:'dhcp',label:'DHCP and DNS server',state:base.identity?.server ? 'on' : 'quiet',hint:'The site\'s DHCP/DNS agent has not reported this client.'},
          {key:'radius',label:'Authentication (RADIUS)',state:'on',hint:''},{key:'firewall',label:'Firewall logs',state:'on',hint:''},{key:'flows',label:'NetFlow and sFlow',state:'on',hint:''}]};
    }
    if (route==='clients/detail') {
      const ask=JSON.parse(decodeURIComponent(new URLSearchParams(query).get('q')||'{}'));
      const known=window.previewData('clients/identities?site='+encodeURIComponent(ask.site||''),tenant).identities
        .find(i=>(ask.mac && i.mac===ask.mac) || (ask.ip && i.ip===ask.ip));
      const ip=ask.ip||known?.ip||null;
      return {site:ask.site,mac:ask.mac||null,ip,randomized:false,dns:known?.dns ? [known.dns] : [],
        identity:known ? {...known,vendor_class:known.os?.startsWith('Windows') ? 'MSFT 5.0' : null,prl:known.os?.startsWith('Windows') ? '1,3,6,15,31,33,43,44,46,47,119,121,249,252' : null,
          scope:'198.51.100.0',server:'dc01',first_seen:end-86400*12,category_label:null,
          evidence:known.os ? ['DHCP vendor class “MSFT 5.0” → Windows','DHCP options requested (1,3,6,15,31,33,43,44,46,47,119,121,249,252) match Windows 10 or 11'].slice(0,known.os.startsWith('Windows')?2:0) : []} : null,
        firewall_leases:[],suspicious:[],lookups:ip ? [{name:'outlook.office365.com',qtype:'A',blocked:0,hits:412},{name:'teams.microsoft.com',qtype:'A',blocked:0,hits:208},{name:'ads.example.net',qtype:'A',blocked:1,hits:9}] : [],
        traffic:{hours:24,totals:ip ? [{action:'allow',hits:1840,bytes:734003200,destinations:38},{action:'block',hits:12,bytes:0,destinations:2}] : [],
          destinations:ip ? [{address:'52.112.0.10',port:443,proto:'tcp',action:'allow',hits:620,bytes:412000000,name:'Microsoft Teams'},
            {address:'40.97.0.5',port:443,proto:'tcp',action:'allow',hits:310,bytes:96000000,name:'Microsoft 365'},
            {address:'203.0.113.66',port:25,proto:'tcp',action:'block',hits:12,bytes:0,name:null}] : []},generated:end};
    }
    // Simulated findings for the Recommendations page (rules from recommendations.py).
    if (route==='recommendations') {
      const params=new URLSearchParams(query);
      const rows=window.previewData('inventory',tenant).devices.filter(d=>!params.get('site')||params.get('site')===d.site);
      const sites=[...new Set(rows.map(d=>d.site))];
      const pick=(name)=>rows.find(d=>d.name===name)||rows[0];
      const make=(rule,category,severity,title,criterion,d,subject,evidence,action,page)=>({id:rule+'-'+(d?.id||'')+subject,rule,category,severity,title,criterion,
        site:d?.site||'',device:d?.id||null,device_name:d?.name||null,platform:d?.platform||null,subject,evidence:evidence.map(([label,value])=>({label,value})),action,page});
      const all=rows.length ? [
        make('link_down_open','availability','critical','Infrastructure link down','An open link-down issue on a switch-to-switch, router or AP link.',pick('dc1-spine-02'),'Ethernet1/2',[['Port','Ethernet1/2'],['Down for (minutes)',40]],'Restore the link: check optics, cabling and the far end. Until then the path has no redundancy.','monitoring'),
        make('lifecycle_security_ended','lifecycle','high','Release has no security support','The running release train is past the vendor\'s end of security support.',rows.find(d=>d.platform==='nxos'&&d.latest.release==='9.3(8)')||rows[0],'',[['Release','9.3(8)'],['Train','9.3'],['End of maintenance','2024-01-10'],['End of security support','2025-04-10'],['Source','https://www.cisco.com/c/en/us/products/collateral/switches/nexus-9000-series-switches/nexus-3000-9000-releases-9-3x-eol.html']],'Move to a supported recommended release for the model and set it as the organization\'s firmware target.','firmware'),
        make('single_uplink','redundancy','high','Single uplink','A switch with exactly one connected infrastructure link that is not an aggregate.',rows.find(d=>d.platform==='iosxe')||rows[0],'Te1/1/1',[['Uplink','Te1/1/1'],['Neighbor','dist-1'],['Speed','10G']],'Add a second uplink, ideally to a second upstream switch, and bundle the links (LACP or MLAG/vPC).','wizards'),
        make('port_flapping','stability','high','Recurring port flaps','A port flap open now, or two or more flap episodes on one port in 7 days.',rows[1]||rows[0],'Gi1/0/7',[['Subject','Gi1/0/7'],['Episodes (7 days)',3],['State changes',14],['Active now','no']],'Replace the cable or optic, check the far-end NIC, and look for power-saving features on the host.','monitoring'),
        make('err_disabled','stability','medium','Ports error-disabled','One or more ports error-disabled now.',rows[0],'',[['Ports',1],['Examples','Ethernet1/36']],'Find the cause (BPDU guard, port security, storm control), fix it, then bounce the port.','interfaces'),
        make('firmware_mixed','lifecycle','low','Mixed releases on the same model','Devices of the same platform and model run different releases.',null,'nxos/N9K-C93180YC-FX',[['Model','N9K-C93180YC-FX'],['Releases','10.3(4) (3), 9.3(8) (1)']],'Standardize on one release per model and set it as the firmware target.','firmware'),
        make('no_syslog','visibility','low','Device not sending syslog','The site has a syslog receiver but the device sent nothing in 7 days.',rows[2]||rows[0],'',[['Messages (7 days)',0]],'Run the switch setup wizard to point syslog and SNMPv3 traps at the Stratum Relay.','wizards')
      ] : [];
      const weight={critical:20,high:8,medium:3,low:1};
      const score=list=>{const v=Math.max(0,100-list.reduce((n,x)=>n+weight[x.severity],0));return {score:v,grade:v>=90?'A':v>=75?'B':v>=50?'C':'D'}};
      const counts=list=>Object.fromEntries(['critical','high','medium','low'].map(k=>[k,list.filter(x=>x.severity===k).length]));
      return {generated:Math.floor(Date.now()/1000),criteria_version:'1',lifecycle_reviewed:'2026-12-16',window_days:7,site:params.get('site')||'',
        overall:{...score(all),devices:rows.length,counts:counts(all)},
        sites:Object.fromEntries(sites.map(s=>{const mine=all.filter(x=>x.site===s);return [s,{...score(mine),devices:rows.filter(d=>d.site===s).length,counts:counts(mine)}]})),
        categories:{availability:'Availability',redundancy:'Redundancy',stability:'Stability',capacity:'Capacity',lifecycle:'Software lifecycle',security:'Security posture',configuration:'Configuration and drift',visibility:'Monitoring coverage',wireless:'Wireless'},
        findings:all};
    }
    if (route==='recommendations/ai') {
      const sites=[...new Set(window.previewData('inventory',tenant).devices.map(d=>d.site))];
      return {connection:{url:'http://10.20.0.5:3000',api:'openwebui',model:'llama3.1:70b',has_key:true,has_ca:false,timeout:300,updated:0,actor:'admin'},
        can_connect:true,sites:sites.map((s,i)=>({site:s,enabled:i===0,schedule:i===0?'weekly':'off',hour:6,weekday:0,configs:false,due:i===0?Math.floor(Date.now()/1000)+86400*3:null}))};
    }
    if (route==='recommendations/ai/reviews') return {reports:[]};
    // Simulated Security › Suspicious clients (rules from suspicious.py).
    if (route==='suspicious') {
      const params=new URLSearchParams(query);
      const rows=window.previewData('inventory',tenant).devices.filter(d=>d.latest.ports && !params.get('site')||params.get('site')===d.site).filter(d=>d.latest.ports);
      const rules={port_replug:['Port unplugged and replugged repeatedly','Devices swapped on this port, or a failing cable, network card or dock.','Check what is plugged in. A dock or a sleeping PC: mark it as expected.'],
        many_macs:['Many MAC addresses on one access port','Often an unmanaged switch, hub, wireless router or VM host. Can be a MAC flooding tool.','Find out what is behind the port. Limit its MAC addresses, or make it a trunk if the switch belongs there.'],
        mac_two_ports:['Same MAC address on two access ports','A cloned or spoofed MAC, or a loop between two wall ports.','Compare the devices on the two ports.'],
        ip_two_macs:['One IP address claimed by several MAC addresses','ARP spoofing (a man-in-the-middle), or an address conflict.','Check in DHCP which MAC owns the address. Turn on dynamic ARP inspection for the VLAN.'],
        security_logs:['Security violations logged on the port','A protection feature (port security, DHCP snooping, ARP inspection, 802.1X or similar) logged a failure on this port.','Open the port\'s syslog messages. Look for a rogue DHCP server or failed 802.1X sign-ins.'],
        err_disabled_security:['Port shut by a security feature','A protection feature shut this port. BPDU guard means a switch was plugged into a desk port.','Find the device that triggered it before bouncing the port.'],
        random_mac:['Randomized or locally administered MAC on a wired port','Unusual on cable. VMs, containers and tethered phones do this, and tools that hide the real hardware.','Usually harmless. Matters more with other signals on the port.'],
        after_hours:['Plugged in after hours','A device connected to an access port at night, site local time.','Check whether someone was on site. Cleaning staff and wake-on-LAN are common reasons.']};
      rules.unusual_upload=['Unusual upload to the internet','This device sent far more to the internet than it ever did. That is how stolen data leaves a network, and also how a new backup looks.','Check what the device is and where the data went. If it is a new backup or a camera with cloud storage, mark it as expected.'];
      const mac=(a,b)=>['00','1b','21',a,b,'4e'].join(':');
      const desk=(d,j)=>d.latest.ports.filter(p=>p.vlan!=='trunk')[j]||d.latest.ports[0];
      const make=(rule,severity,d,j,extra)=>{const p=desk(d,j);const [title,why,check]=rules[rule];
        return {id:rule+':'+d.id+':'+p.port,rule,severity,title,why,check,device:d.id,device_name:d.name,site:d.site,port:p.port,macs:[],ips:[],last:end-600*(j+1),
          evidence:[],clients:[{mac:mac('3c',String(10+j)),ip:'10.20.'+(100+j)+'.41',name:'desk-'+(j+11),vlan:Number(p.vlan)||100}],clients_total:1,signals_on_port:1,expected:null,...extra}};
      const [a,b,c]=rows;
      const all=!a?[]:[
        make('many_macs','medium',a,4,{count:11,evidence:[{label:'MAC addresses now',value:11},{label:'VLAN',value:'101'}],clients_total:11,signals_on_port:2,
          clients:Array.from({length:8},(_,k)=>({mac:mac('a0',(k+16).toString(16)),ip:k<3?'10.20.101.'+(60+k):null,name:k===0?'tp-link-ap':null,vlan:101}))}),
        make('port_replug','medium',a,4,{count:9,evidence:[{label:'Unplugged in 24 hours',value:9},{label:'Unplugged in 7 days',value:14},{label:'Seen by',value:'syslog and polling'}],signals_on_port:2}),
        make('mac_two_ports','high',b||a,2,{macs:['00:1b:21:3c:7e:02'],count:2,evidence:[{label:'Seen on',value:`${(b||a).name} ${desk(b||a,2).port}, ${(c||a).name} ${desk(c||a,6).port}`}]}),
        make('ip_two_macs','high',a,7,{ips:['10.20.100.1'],macs:['00:1b:21:3c:7e:11','00:50:56:9a:01:22'],count:2,evidence:[{label:'MAC addresses',value:2}]}),
        make('security_logs','high',c||a,9,{count:23,macs:['00:1b:21:44:19:af'],evidence:[{label:'Type',value:'DHCP snooping'},{label:'In 24 hours',value:12},{label:'Messages in 7 days',value:23}]}),
        make('unusual_upload','high',a,3,{id:'unusual_upload:demo',device:null,port:null,device_name:'lobby-camera',clients:[],clients_total:0,ips:['10.20.103.41'],macs:['00:1b:21:3c:13:4e'],evidence:[{label:'What happened',value:'4.2 GB sent to the internet in one hour. Before, 38 MB at most.'},{label:'Where to',value:'203.0.113.77: 4.2 GB'}],chart:true}),
        make('err_disabled_security','high',a,12,{evidence:[{label:'Reason',value:'bpduguard'},{label:'State',value:'still shut'}]}),
        make('random_mac','low',b||a,5,{macs:['02:42:ac:11:00:02'],count:1}),
        make('after_hours','low',a,1,{count:2,evidence:[{label:'Last plugged in',value:'Thu 17 Dec 02:14 (America/New_York)'},{label:'Night plug-ins in 7 days',value:2}]}),
        make('port_replug','low',b||a,8,{count:4,evidence:[{label:'Unplugged in 24 hours',value:4},{label:'Unplugged in 7 days',value:21},{label:'Seen by',value:'polling only (quick replugs between polls are missed)'}],
          expected:{actor:'admin',stamp:end-86400*2,note:'Hot desk dock'}})];
      const live=all.filter(f=>!f.expected);
      return {generated:end,version:'2026-12-19',findings:all,counts:{high:live.filter(f=>f.severity==='high').length,medium:live.filter(f=>f.severity==='medium').length,low:live.filter(f=>f.severity==='low').length},
        expected:all.length-live.length,watched:{switches:rows.length,access_ports:rows.reduce((n,d)=>n+d.latest.ports.filter(p=>p.vlan!=='trunk').length,0)},time_zone:true,
        thresholds:{replug_24h:{low:4,medium:8,high:20},macs_per_port:{low:4,medium:8,high:32},ips_per_mac:8,night:'22:00-06:00 site time'},
        rules:Object.fromEntries(Object.entries(rules).map(([k,[title,why,check]])=>[k,{title,why,check}]))};
    }
    if (route==='behavior') {
      const sites=[...new Set(window.previewData('inventory',tenant).devices.map(d=>d.site))].filter(s=>!new URLSearchParams(query).get('site')||new URLSearchParams(query).get('site')===s);
      return {generated:end,learn_days:7,levels:{normal:{upload:{floor:500e6,times:5},spread:{floor:25,times:4},contacts:{floor:400,times:5}}},
        sites:sites.map((s,i)=>({site:s,enabled:true,sensitivity:'normal',devices:46-i*7,known:i===2 ? 0 : 41-i*7,ready:end+(i===2 ? 4 : -20)*86400,measured:i!==1}))};
    }
    if (route==='behavior/chart') {
      const last=Math.floor(end/3600)*3600, from=last-14*86400;
      return {points:Array.from({length:14*24+1},(_,k)=>[from+k*3600,k===14*24 ? 4.2e9 : k%24===3 ? 38e6 : 4e6+k%7*2e6]),from,until:last+3600,found:[last,last],normal:38e6,same_time:false,unit:'bytes'};
    }
    if (route==='suspicious/ai') {
      const sites=[...new Set(window.previewData('inventory',tenant).devices.map(d=>d.site))];
      return {connected:true,model:'llama3.1:70b',sites:Object.fromEntries(sites.map((s,i)=>[s,i===0])),
        reports:[{id:'demo-clients-1',site:sites[0],stamp:end-1800,origin:'manual',actor:'admin',model:'llama3.1:70b',state:'done',findings:8,kind:'clients'}]};
    }
    if (route==='recommendations/ai/reviews/demo-clients-1') {
      const site=window.previewData('inventory',tenant).devices[0].site;
      return {id:'demo-clients-1',site,stamp:end-1800,model:'llama3.1:70b',findings:8,state:'done',kind:'clients',advice:
`## Summary
Two findings look deliberate rather than accidental. The rest are most likely docks and VMs.

## Most suspicious
1. **DHCP offers from a desk port** (security_logs). 23 DHCP snooping drops in 7 days from one MAC means a device is acting as a DHCP server. Benign case: a home router someone brought in. Check: look up 00:1b:21:44:19:af and walk to the port.
2. **Gateway 10.20.100.1 claimed by two MACs** (ip_two_macs). One of them is a VMware OUI on an access VLAN. That is the classic ARP spoofing pattern. Check: compare with the router's own MAC; if 00:50:56:9a:01:22 is not yours, shut the port.
3. **Same MAC on two desk ports** (mac_two_ports). Check whether both ports have a link light at the same time.

## Likely benign
- 02:42:ac:11:00:02 is a Docker bridge address, normal on a developer machine.
- The replugs on the hot desk port are already marked expected.

## Hardening
- Turn on DHCP snooping and dynamic ARP inspection on VLANs 100 and 101.
- Limit access ports to 3 MACs with port security; the 11-MAC port has a TP-Link access point behind it.

## Data gaps
- No 802.1X data, so the identity behind each MAC is unknown.`};
    }
    // Simulated issues and traffic for the Monitoring page.
    if (route==='issues' || route==='talkers' || route.startsWith('issues/')) {
      const params=new URLSearchParams(query);
      const rows=window.previewData('inventory',tenant).devices.filter(d=>!params.get('site')||params.get('site')===d.site);
      const byName=Object.fromEntries(rows.map(d=>[d.name,d]));
      if (route==='issues' || route.startsWith('issues/')) {
        const raised=[
          ['dc1-spine-02','link_down','Ethernet1/2','critical','Uplink to dc1-leaf-02','poll',2400,60,null,1],
          ['dc2-edge-01','device_down','','critical','Timeout','poll',5400,30,null,0],
          ['dc1-leaf-03','port_flap','Ethernet12','warning','6 changes in 30 minutes','syslog',1500,240,null,6],
          ['dc1-spine-01','neighbor_down','BGP 192.0.2.5','critical','Adjacency down','syslog',3300,3300,null,1],
          ['dc1-leaf-01','hardware','Power supply 2','critical','PLATFORM-2-PS_FAIL','syslog',7200,7200,null,0],
          ['dc1-leaf-04','hardware','Temperature','warning','ENVMON-3-TEMP_HIGH','syslog',900,300,null,0],
          ['dc1-leaf-01','cable_errors','Ethernet1/49','warning','2314 damaged frames in 24 hours up from about 190 a day','poll',50000,600,null,0],
          ['dc2-core-01','optic_weak','Te1/1/3','warning','Received light fell by 3.4 dB to -8.9 dBm. At this pace it reaches the warning level in about 21 days','poll',90000,600,null,0],
          ['dc2-edge-02','err_disabled','Gi1/0/14','critical','bpduguard','syslog',4100,4100,null,0],
          ['dc2-core-02','port_flap','Gi1/0/7','warning','4 changes in 30 minutes','poll',14400,12600,10800,4],
          ['dc1-leaf-04','route_flap','OSPF 192.0.2.4','critical','5 changes in 30 minutes','syslog',30000,28800,27000,5],
          ['north-sw-01','mac_flap','VLAN 120: Gi1/0/9 and Gi1/0/10','warning','MAC ••:••:••:3c:91:0e','syslog',700,120,null,0],
          ['north-cx-01','link_down','1/1/49','critical',null,'poll',1200,1200,null,1]
        ].map((row,i)=>[i,...row]).filter(([,name])=>byName[name]).map(([i,name,kind,subject,severity,detail,source,opened,seen,closed,changes])=>({
          id:'issue-'+i,device:byName[name].id,device_name:name,site:byName[name].site,platform:byName[name].platform,kind,subject,severity,
          detail,source,opened:end-opened,seen:end-seen,closed:closed==null?null:end-closed,changes}));
        if (route.startsWith('issues/')) {
          const issue=raised.find(i=>i.id===route.split('/')[1]);
          if (!issue) throw Error('Issue unavailable');
          return {changes:Array.from({length:Math.max(issue.changes,1)},(_,k)=>({state:k%2?'up':'down',stamp:issue.seen-k*240,source:issue.source})),
            messages:issue.source==='syslog' ? [{stamp:issue.opened,...({neighbor_down:{tag:'BGP-5-ADJCHANGE',message:'neighbor 192.0.2.5 Down BGP Notification received, hold time expired'},
              hardware:{tag:issue.detail,message:issue.subject==='Temperature' ? 'Inlet temperature is above the minor threshold' : issue.subject+' failed or shut down'},
              err_disabled:{tag:'PM-4-ERR_DISABLE',message:'bpduguard error detected on '+issue.subject+', putting it in err-disable state'},
              mac_flap:{tag:'SW_MATM-4-MACFLAP_NOTIF',message:'Host is flapping between two ports in '+issue.subject},
              port_flap:{tag:'LINK-3-UPDOWN',message:'Interface '+issue.subject+', changed state to down'}}[issue.kind] || {tag:'',message:issue.detail||''})}] : []};
        }
        const hours=Number(params.get('hours'))||24;
        const listed=raised.filter(i=>i.closed==null||i.closed>=end-hours*3600);
        const active=listed.filter(i=>i.closed==null);
        const kinds=['device_down','link_down','port_flap','err_disabled','neighbor_down','route_flap','hardware','mac_flap','cable_errors','link_slow','optic_weak','fabric_down','fabric_mismatch'];
        return {issues:listed,hours,window:1800,changes:4,syslog_seen:end-45,summary:{active:active.length,
          critical:active.filter(i=>i.severity==='critical').length,warning:active.filter(i=>i.severity==='warning').length,
          devices:new Set(active.map(i=>i.device)).size,kinds:Object.fromEntries(kinds.map(k=>[k,active.filter(i=>i.kind===k).length]))}};
      }
      const hours=Number(params.get('hours'))||1;
      const wired=Object.entries(window.previewData('wired'+(params.get('site')?'?site='+encodeURIComponent(params.get('site')):''),tenant))
        .filter(([id])=>rows.find(d=>d.id===id)?.platform==='iosxe')
        .flatMap(([id,r])=>r.entries.filter(e=>e.name&&e.ip).map(e=>({...e,device:id})));
      let wireless=[];
      try { wireless=window.previewData('wireless/clients'+(params.get('site')?'?site='+encodeURIComponent(params.get('site')):''),tenant).clients.filter(c=>c.hostname) } catch {}
      const mask=mac=>'••:••:••:'+mac.slice(-8);
      const clients=[
        ...wired.slice(0,14).map((e,i)=>({id:'w'+i,kind:'wired',mac:mask(e.mac),ip:null,name:e.name,port:e.port,vlan:e.vlan,device:e.device,seed:i*3+1})),
        ...wireless.slice(0,10).map((c,i)=>({id:'a'+i,kind:'wireless',mac:c.mac.startsWith('••')?c.mac:mask(c.mac),ip:null,name:c.hostname,ap:c.ap_name,ssid:c.ssid,device:c.controller,seed:i*3+2}))
      ].map(c=>{
        const d=rows.find(x=>x.id===String(c.device));
        const scale=hours===24?18:1, weight=1/(c.seed**0.9);
        const tx=Math.round(5.2e9*scale*weight), rx=Math.round(tx*(c.kind==='wireless'?0.18:0.35));
        return {...c,device_name:d?.name,site:d?.site,rx,tx,last:end-30,rx_bps:Math.round(rx*8/3600/scale*1.4),tx_bps:Math.round(tx*8/3600/scale*1.4)};
      }).filter(c=>c.device_name).sort((a,b)=>b.rx+b.tx-a.rx-a.tx);
      const total=clients.reduce((t,c)=>({rx:t.rx+c.rx,tx:t.tx+c.tx}),{rx:0,tx:0});
      return {hours,clients:clients.slice(0,25),total,client_count:clients.length,reporting_devices:new Set(clients.map(c=>c.device)).size};
    }
    // Simulated CVE matches and scheduled tasks for the NOC dashboard. The CVEs and
    // Scheduled tasks pages say they need the server and do not read these.
    // A simulated VXLAN fabric on the Nexus switches of the first site.
    if (route==='fabric') {
      const site=new URLSearchParams(query).get('site');
      const rows=window.previewData('inventory',tenant).devices.filter(d=>['dc1-spine-01','dc1-spine-02','dc1-leaf-01','dc1-leaf-02'].includes(d.name));
      const nexus=window.previewData('inventory',tenant).devices.filter(d=>d.platform==='nxos'&&(!site||d.site===site)).length;
      if (rows.length<4 || site && rows[0].site!==site) return {fabrics:[],nexus,blocked:''};
      const [s1,s2,l1,l2]=['dc1-spine-01','dc1-spine-02','dc1-leaf-01','dc1-leaf-02'].map(name=>rows.find(d=>d.name===name));
      const neighbors=(list,down)=>list.map((address,i)=>({address,asn:'65000',up:i!==down,state:i===down?'Idle':'Established',routes:i===down?0:42}));
      const leaf=(d,n,sessions)=>({id:d.id,name:d.name,site:d.site,model:d.latest.model,release:d.latest.release,role:'leaf',asn:'65000',router_id:'10.0.0.1'+n,vtep:'10.0.1.1'+n,shared:'10.0.1.100',vpc:7,
        up:true,read:end-120,config_read:end-1500,fresh:true,configured:true,peers:{up:0,all:0},peer_list:[],sessions,vnis:3});
      const spine=(d,n)=>({id:d.id,name:d.name,site:d.site,model:d.latest.model,release:d.latest.release,role:'spine',asn:'65000',router_id:'10.0.0.10'+n,vtep:'',shared:'',vpc:null,up:null,read:end-120,config_read:end-1500,
        fresh:true,configured:true,peers:null,peer_list:[],sessions:neighbors(['10.0.0.11','10.0.0.12'],n===2?1:-1),vnis:0});
      const net=(vni,name,vlan,gateway,on)=>({vni,name,vrf:gateway?'prod':'',gateway,mtu:9000,arp:true,flood:'bgp',rt:'',leafs:Object.fromEntries(on.map(d=>[d.id,{vlan,gateway,up:true}]))});
      const wrong=(d,severity,subject,text,action,since)=>({device:d.id,name:d.name,severity,subject,text,action,since});
      const problems=[
        wrong(l2,'critical','EVPN 10.0.0.102','EVPN neighbor 10.0.0.102 (dc1-spine-02) is Idle','Check that both loopbacks can reach each other and that the AS numbers match on both sides.',end-2400),
        wrong(l2,'warning','VNI 10050','dc1-leaf-01 has VNI 10050 (VLAN 50) and this switch, its vPC partner, does not','Add the network here too. Traffic arrives at either of the two.',end-86400)];
      return {nexus,blocked:'The offline demo changes no switches.',fabrics:[{id:s1.id,title:s1.site+' · AS 65000',problem_count:2,problems,pairs:[[l1.id,l2.id]],
        switches:[leaf(l1,1,neighbors(['10.0.0.101','10.0.0.102'],-1)),leaf(l2,2,neighbors(['10.0.0.101','10.0.0.102'],1)),spine(s1,1),spine(s2,2)],
        networks:[net(10030,'web',30,'172.16.30.1/24',[l1,l2]),net(10040,'app',40,'172.16.40.1/24',[l1,l2]),net(10050,'backup',50,'',[l1])],
        tenants:[{name:'prod',vni:50999,mtu:9216,rt:'',leafs:{[l1.id]:{vlan:999,up:true},[l2.id]:{vlan:999,up:true}}}]}]};
    }
    if (route==='links' || /^devices\/[^/]+\/links$/.test(route)) {
      const params=new URLSearchParams(query), DAY=86400;
      const rows=window.previewData('inventory',tenant).devices.filter(d=>!params.get('site')||params.get('site')===d.site);
      const errors=(text,severity='warning')=>({kind:'errors',severity,text,rising:true,action:'Clean the fiber connectors, then try another fiber or transceiver.'});
      // device, port, neighbor, type, received light now and 90 days ago, damaged frames a day now, problems
      const list=[
        ['dc2-core-01','Te1/1/3','dc2-core-02','SFP-10G-LR',-8.9,-5.5,0,[{kind:'optic',severity:'warning',text:'Received light fell by 3.4 dB to -8.9 dBm. At this pace it reaches the warning level in about 21 days',days:21,
          action:'Clean the connectors and check the fiber for sharp bends. If the light stays low, replace the transceiver at the other end.'}]],
        ['dc1-leaf-01','Ethernet1/49','dc1-spine-01','QSFP-100G-SR4',-3.2,-3,2314,[errors('2,314 damaged frames in 24 hours, up from about 190 a day')]],
        ['dc2-core-01','Te1/1/2','dc2-edge-02','GLC-TE',null,null,0,[{kind:'slow',severity:'warning',text:'Runs at 100 Mb/s, it was 1 Gb/s before',since:end-3*3600,
          action:'Replace the cable: one broken pair makes a gigabit link fall back to 100 Mb/s. If another device was connected on purpose, choose Mark as fixed.'}],'100 Mb/s'],
        ['dc2-core-02','Te1/1/3','dc2-core-01','SFP-10G-LR',-5.6,-5.5,0,[]],['dc2-core-02','Te1/1/1','dc2-edge-01','SFP-10G-SR',-2.8,-2.8,0,[]],
        ['dc1-spine-01','Ethernet1/1','dc1-leaf-01','QSFP-100G-SR4',-2.4,-2.3,0,[]],['dc1-spine-01','Ethernet1/2','dc1-leaf-02','QSFP-100G-SR4',-3.6,-3.6,0,[]],
        ['north-sw-01','Te1/1/1','north-cx-01','SFP-10G-SR',-4.1,-4,0,[]]
      ].flatMap(([name,port,peer,type,rx,before,frames,problems,speed])=>{
        const d=rows.find(x=>x.name===name);
        const four=type.includes('SR4');
        return d?[{device:d.id,device_name:name,site:d.site,stamp:end-300,port,description:null,peer,up:true,speed:speed||(four?'100 Gb/s':'10 Gb/s'),duplex:'full',problems,before,frames,
          margin:rx==null?null:Math.round((rx+11)*10)/10,optic:rx==null?null:{type,temp:34,temp_high:75,rx_low_alarm:-14,rx_low_warn:-11,rx_high_alarm:2,tx_low_alarm:-9,
            lanes:Array.from({length:four?4:1},(_,i)=>({lane:i+1,rx:Math.round((rx+i*.3)*10)/10,tx:-2.1}))}}]:[];
      });
      if (route==='links') {
        const problems=list.filter(x=>x.problems.length), optics=list.filter(x=>x.optic).sort((a,b)=>a.margin-b.margin);
        return {problems,optics,optic_count:optics.length,counts:Object.fromEntries(['errors','slow','optic'].map(k=>[k,problems.filter(x=>x.problems.some(p=>p.kind===k)).length])),
          coverage:{devices:rows.filter(d=>d.latest.ports).length,errors:new Set(list.map(x=>x.device)).size,light:new Set(optics.map(x=>x.device)).size,waiting:0}};
      }
      const x=list.find(x=>x.device===route.split('/')[1]&&x.port===params.get('port'));
      if (!x) throw Error('No readings of this port yet');
      const series=(step,length)=>Array.from({length},(_,i)=>{
        const age=(length-1-i)*step/DAY, at=end-end%step-(length-1-i)*step;
        const noise=Math.sin(i*2.3)*.08, fade=Math.max(0,1-age/45);
        return {at,errors:Math.round(x.frames*(age<1.5?1:.08+.02*Math.sin(i*1.7))*step/DAY),
          rx:x.optic?Math.round((x.before+(x.optic.lanes[0].rx-x.before)*fade+noise)*100)/100:null,tx:x.optic?-2.1:null,temp:x.optic?34:null};
      });
      return {...x,counts_errors:true,days:series(DAY,90),hours:series(3600,48),reset:null};
    }
    if (route==='cves' || route==='restarts' || route==='software/jobs') {
      const params=new URLSearchParams(query);
      const rows=window.previewData('inventory',tenant).devices.filter(d=>!params.get('site')||params.get('site')===d.site);
      const pick=platform=>rows.find(d=>d.platform===platform);
      if (route==='cves') {
        const today=new Date().toISOString().slice(0,10), shift=n=>new Date(Date.now()+n*86400000).toISOString().slice(0,10);
        const nx=pick('nxos'), xe=pick('iosxe');
        const findings=[
          nx && {id:'CVE-2026-20143',priority:1,priority_label:'P1',score:8.6,kev:{due:shift(-2)},overdue:true,deadline:shift(-2),releases:['nxos '+nx.latest.release],devices:[nx.id]},
          xe && {id:'CVE-2026-20188',priority:2,priority_label:'P2',score:7.7,kev:null,overdue:false,deadline:shift(12),releases:['iosxe '+xe.latest.release],devices:[xe.id]},
          nx && {id:'CVE-2026-20111',priority:3,priority_label:'P3',score:5.3,kev:null,overdue:false,deadline:shift(60),releases:['nxos '+nx.latest.release],devices:[nx.id]}
        ].filter(Boolean);
        return {enabled:true,state:{finished:end-3600},findings,plans:[],next_steps:[],policy:[],
          devices:rows.filter(d=>!['c9800','unifi'].includes(d.platform)).map(d=>({id:d.id,state:'scanned',cves:findings.filter(f=>f.devices.includes(d.id)).map(f=>f.id)})),today};
      }
      const local=at=>{const t=new Date(at*1000);return {local:new Date(t-t.getTimezoneOffset()*60000).toISOString().slice(0,16),abbr:''}};
      if (route==='restarts') {
        const d=rows.find(x=>x.platform==='iosxe') || rows[0];
        if (!d) return [];
        const at=end+3600*5;
        return [{id:1,device:d.id,device_name:d.name,site:d.site,at,...local(at),state:'scheduled',reason:'Monthly maintenance window'}];
      }
      const d=rows.filter(x=>x.platform==='iosxe')[1];
      if (!d) return [];
      const at=end+86400+3600*3;
      return [{id:2,device:d.id,device_name:d.name,site:d.site,at,...local(at),state:'staged',image:{version:'17.15.3',filename:'cat9k_iosxe.17.15.03.SPA.bin'}}];
    }
    // Simulated accounts. The demo user is a viewer, so this list shows only in screenshots and tests.
    const person = (username,access,sites=[],tags=[]) => ({username,access,sites:sites.map(([site,privilege])=>({site,privilege})),
      tags:tags.map(([tag,privilege])=>({tag,privilege}))});
    if (route === 'members') return tenant==='north' ? [person('north-noc','read')] : [
      person('avery.ops','full'),person('central-noc-wall','none',[['Central DC','monitor']]),
      person('east-lead','none',[['East DC','full']]),person('east-helpdesk','none',[['East DC','read']]),
      person('dc-ops','none',[],[['datacenter','read']]),person('lab-intern','none',[['Lab','read']]),person('customer-portal','read')];
    // Every simulated organization, summarized from its own simulated inventory.
    if (route === 'organizations/overview') return organizations.map(o=>{
      const inv = window.previewData('inventory',o.id);
      const state = d => !d.latest.stamp ? 'pending' : d.latest.status==='online' ? 'online' : d.latest.status==='error' ? 'offline' : 'attention';
      const count = key => inv.devices.filter(d=>state(d)===key).length;
      const connectors = inv.sites.filter(s=>s.remote).length;
      const row = {id:o.id,name:o.name,access:o.access,sites:inv.sites.length,devices:inv.devices.length,online:count('online'),
        attention:count('attention'),offline:count('offline'),pending:count('pending'),connectors,
        connected:inv.sites.filter(s=>s.remote&&s.connected).length,people:window.previewData('members',o.id).length,
        firmware_mismatch:o.id==='demo'?2:0,tags:[...new Set(inv.sites.flatMap(s=>String(s.tags||'').split(' ')).filter(Boolean))].sort()};
      row.status = row.offline ? 'offline' : row.attention ? 'attention' : row.online ? 'online' : row.devices ? 'pending' : 'empty';
      return row;
    });
    if (route === 'wireless/insight') {
      // A plausible RF report per simulated Catalyst 9800, steady between reloads.
      const params=new URLSearchParams(query);
      const rnd=seed=>{ let x=seed*9301+49297; return ()=>(x=(x*9301+49297)%233280)/233280 };
      const controllers=window.previewData('inventory',tenant).devices.filter(d=>d.platform==='c9800' && (!params.get('site')||d.site===params.get('site'))).map((d,n)=>{
        const r=rnd(n+7), points=(d.latest.access_points||[]).filter(p=>p.joined);
        const plan24=[1,6,11], plan5=[36,44,52,100,149,157];
        const radios=points.flatMap((p,i)=>[['2.4 GHz',0,plan24[i%3],20,plan24],['5 GHz',1,plan5[i%6],40,[36,40,44,48,52,56,60,64,100,104,108,112,149,153,157,161]]].map(([band,slot,channel,width,scan])=>{
          const utilization=Math.round(band==='2.4 GHz'?25+r()*50:4+r()*30);
          return {ap:p.id,slot,band,channel,width,up:!(i===3&&slot===0),enabled:true,power_dbm:band==='2.4 GHz'?17:20,power_level:1+Math.floor(r()*3),utilization,
            rx_util:Math.round(utilization*.3),tx_util:Math.round(utilization*.2),interference:Math.round(utilization*(band==='2.4 GHz'?.6:.2)),stations:Math.floor(r()*(band==='2.4 GHz'?5:22)),
            noise:-95+Math.floor(r()*9),changes:Math.floor(r()*4),changed:end-Math.floor(r()*200000),tx_frames:4e6,retries:Math.round(4e6*(.05+r()*.4)),failed:1e4,
            flags:utilization>65?['load']:i===1&&slot===0?['interference']:[],
            scan:scan.map(ch=>({channel:ch,noise:-95+Math.floor(r()*10),strongest:-90+Math.floor(r()*40),networks:Math.floor(r()*(band==='2.4 GHz'?14:6)),busy:Math.floor(r()*(band==='2.4 GHz'?60:25))}))};
        }));
        const names=['Cafe Guest','NETGEAR-5G','Harbor Dental','xfinitywifi',null,'DIRECT-printer','Staff','Suite 210','ATT-9F2K','eduroam',null,'TP-Link_6A10'];
        const rogues=names.map((ssid,i)=>({mac:'02:99:00:00:'+String(n).padStart(2,'0')+':'+(10+i).toString(16),ssid,kind:i===6?'malicious':'unclassified',channel:i%2?plan5[i%6]:plan24[i%3],
          band:i%2?'5 GHz':'2.4 GHz',rssi:-48-i*4,snr:40-i*3,heard_by:points[i%Math.max(1,points.length)]?.name||null,first:end-86400*(1+i),last:end-60*i,clients:i%4,wired:i===6,
          contained:false,security:i===4?'Open':i===9?'WPA2 Enterprise':'WPA2'})).sort((a,b)=>b.rssi-a.rssi);
        const counters={auth_ok:5120,auth_failed:143,web_failed:4,mab_failed:0,associations:5400,assoc_failed:6,assoc_rejected:0,roams:1890,roam_failed:9,fast_roams:1204,sae_attempts:320,sae_rejected:3,
          clients_24:sum(radios,'2.4 GHz'),clients_5:sum(radios,'5 GHz'),clients_6:0,signing_in:2,getting_address:1,web_pending:0,connected:d.latest.clients||0,random_mac:11,excluded:1};
        function sum(list,band){return list.filter(x=>x.band===band).reduce((a,x)=>a+x.stations,0)}
        const history=Array.from({length:96},(_,i)=>{ const day=Math.sin((i/96)*Math.PI);
          return {t:end-(95-i)*900,clients:[Math.round(counters.clients_24*(.3+.7*day)),Math.round(counters.clients_5*(.3+.7*day)),0],util:Math.round(12+25*day),peak:Math.round(30+45*day+r()*8),
            rogues:rogues.length,totals:{auth_failed:143-Math.round((95-i)*1.2)+(i>70?Math.round((i-70)*.6):0)-15,auth_ok:5120-(95-i)*20,web_failed:4,mab_failed:0,assoc_failed:6,roams:1890-(95-i)*8,roam_failed:9},failed:300} });
        const first=points[0]?.name||'AP', second=points[1]?.name||first;
        const events=[[600,'auth','warn','802.1X sign-in timed out: 6 clients.'],[2400,'rf','info',second+' 5 GHz moved from channel 36 to 149.'],[5200,'rogue','bad','Rogue access point “Staff” is connected to your wired network.'],
          [9000,'rf','warn',first+' 2.4 GHz channel is 78% busy.'],[20000,'ap','warn',second+' restarted. Reason: power loss.'],[20400,'ap','good',second+' joined the controller.'],
          [40000,'auth','warn','Wrong Wi-Fi password or key exchange timed out: 3 clients.'],[90000,'rogue','info','New nearby network “Cafe Guest” at -48 dBm on channel 1.']].map(([ago,kind,level,text])=>({t:end-ago,kind,level,text,ap:null}));
        return {id:d.id,name:d.name,site:d.site,platform:d.platform,status:'online',release:d.latest.release,joined_aps:d.latest.joined_aps,clients:d.latest.clients,stamp:d.latest.stamp,current:true,
          report:{aps:points.map((p,i)=>({id:p.id,name:p.name,model:i%3?'C9130AXI-B':'C9120AXI-B',software:'17.12.4.1',booted:end-86400*(3+i*5),joined_at:end-86400*(3+i*5)+160,reboot:null,
            site_tag:d.site,rf_tag:'default-rf-tag',policy_tag:'default-policy-tag',country:'US',uplink_mbps:i===2?100:1000,uplink_errors:i===2?412:0})),radios,rogues,
            rogue_counts:{total:rogues.length,malicious:1,friendly:0,unclassified:rogues.length-1,wired:1,contained:0,adhoc:0,clients:18},counters,
            failures:{'eap-timeout-fail':61,'key-exchange-timeout':44,'client-dhcp-fail':12,'iplearn-connect-timeout':9,'sae-auth-fail':3},
            wlans:(d.site==='Lab'?['Lab']:['Staff','Guest','IoT']).map((w,i)=>({id:i+1,profile:w+' WLAN',connected:Math.round((d.latest.clients||0)/(i+1.5)),signing_in:i?0:2,bytes:(9-i*3)*3e11}))},
          history,events};
      });
      // UniFi reports radios and neighboring networks, but no sign-in counters.
      for (const d of window.previewData('inventory',tenant).devices.filter(d=>d.platform==='unifi' && (!params.get('site')||d.site===params.get('site')))) {
        const points=(d.latest.access_points||[]).filter(p=>p.joined), r=rnd(41), layout=[['2.4 GHz',20,17,[1,6,11]],['5 GHz',80,23,[36,149,44]],['6 GHz',160,20,[37,69,5]]];
        const rogues=[['Cafe Guest',0,6,-49,'Open'],['Lakeview 5G',1,36,-57,'WPA2'],['Marina Office',1,149,-63,'WPA2 Enterprise'],['NETGEAR-22',0,1,-66,'WPA2'],[null,0,6,-70,'WPA2'],['ATT-9F2K',0,11,-72,'WPA2'],
          ['Lake house',0,11,-74,'WPA2'],['DIRECT-printer',0,6,-78,'WPA2'],['Suite 210',2,37,-79,'WPA3'],['TP-Link_6A10',1,44,-83,'WPA2'],['Dockside',1,36,-86,'WPA3']]
          .map(([ssid,b,channel,rssi,security],i)=>({mac:'06:99:00:00:00:'+(16+i).toString(16),ssid,kind:i===6?'rogue':'neighbor',channel,band:layout[b][0],rssi,snr:rssi+96,heard_by:points[i%points.length]?.name||null,
            first:null,last:end-90*i,clients:null,wired:null,contained:null,security}));
        const radios=points.flatMap((p,i)=>layout.map(([band,width,power_dbm,plan],slot)=>{
          const channel=plan[i%3], utilization=Math.round((slot?6:38)+r()*(slot?14:30)), near=rogues.filter(x=>x.band===band);
          return {ap:p.id,slot,band,channel,width,up:true,enabled:true,power_dbm,power_level:null,utilization,rx_util:Math.round(utilization*.2),tx_util:Math.round(utilization*.3),interference:null,
            stations:[3,8,2][slot],noise:null,changes:null,changed:null,tx_frames:4e6,retries:Math.round(4e6*(.04+r()*.1)),failed:null,flags:[],
            scan:[...new Set([channel,...near.map(x=>x.channel)])].sort((a,b)=>a-b).map(ch=>({channel:ch,noise:null,strongest:Math.max(-120,...near.filter(x=>x.channel===ch).map(x=>x.rssi)),
              networks:near.filter(x=>x.channel===ch).length,busy:ch===channel?utilization:null}))};
        }));
        controllers.push({id:d.id,name:d.name,site:d.site,platform:'unifi',status:d.latest.status,classic:'full',release:d.latest.release,joined_aps:d.latest.joined_aps,clients:d.latest.clients,stamp:d.latest.stamp,current:true,
          report:{aps:points.map((p,i)=>({id:p.id,name:p.name,model:i?'U7 Pro Wall':'U7 Pro',software:'8.0.19',booted:end-86400*7,joined_at:null,reboot:null,site_tag:null,rf_tag:null,policy_tag:null,country:null,uplink_mbps:i?1000:2500,uplink_errors:0})),
            radios,rogues,rogue_counts:{total:rogues.length,flagged:1},counters:{clients_24:6,clients_5:16,clients_6:4},failures:null,
            wlans:[['Lake house',19],['Lake guest',7]].map(([profile,connected])=>({id:null,profile,connected,signing_in:null,bytes:null}))},
          history:Array.from({length:96},(_,i)=>{ const day=Math.sin(i/96*Math.PI); return {t:end-(95-i)*900,clients:[Math.round(2+4*day),Math.round(5+11*day),Math.round(4*day)],util:Math.round(10+12*day),peak:Math.round(35+25*day+r()*6),rogues:rogues.length,totals:{},failed:null} }),
          events:[[1500,'rf','info','upstairs-ap 5 GHz moved from channel 36 to 149.'],[7200,'rogue','info','New nearby network “Cafe Guest” at -49 dBm on channel 6, heard by living-room-ap.'],[30000,'ap','bad','boathouse-ap left the controller.']]
            .map(([ago,kind,level,text])=>({t:end-ago,kind,level,text,ap:null}))});
      }
      return {controllers,failure_names:{'key-exchange-timeout':'Wrong Wi-Fi password or key exchange timed out','eap-timeout-fail':'802.1X sign-in timed out','client-dhcp-fail':'No address from DHCP',
        'iplearn-connect-timeout':'Client never got an IP address','sae-auth-fail':'WPA3 sign-in failed'}};
    }
    if (route === 'wireless/health') {
      // The causes the simulated controllers can show, worst first, like wifi_health.py.
      const list=window.previewData('wireless/clients'+(query?'?'+query:''),tenant), causes=new Map(), totals={poor:0,fair:0,good:0,unknown:0};
      const clients=list.clients.map(c=>{
        const h=window.previewData('devices/'+c.controller+'/clients/'+c.id+'/health',tenant), real=h.findings.filter(f=>f.severity!=='info');
        totals[h.verdict]++;
        for (const f of real) {
          const x=causes.get(f.code)||{code:f.code,title:f.title,where:f.where,fix:f.fix,clients:0,poor:0,aps:new Map()};
          if (f.severity==='bad' && !x.poor) x.title=f.title;
          x.clients++; x.poor+=f.severity==='bad';
          x.aps.set(c.ap_name,(x.aps.get(c.ap_name)||0)+1); causes.set(f.code,x);
        }
        return {id:c.id,controller:c.controller,site:c.site,hostname:c.hostname,ip:c.ip,mac:c.mac,ssid:c.ssid,ap_id:c.ap_id,ap_name:c.ap_name,band:c.band,rssi:c.rssi,
          verdict:h.verdict,cause:h.findings[0]?.title||null,fix:h.findings[0]?.fix||null,codes:real.map(f=>f.code)};
      });
      const order={poor:0,fair:1,unknown:2,good:3};
      clients.sort((a,b)=>order[a.verdict]-order[b.verdict]||b.codes.length-a.codes.length||(a.rssi||0)-(b.rssi||0));
      const platforms=Object.fromEntries(window.previewData('inventory',tenant).devices.map(d=>[d.id,d.platform]));
      return {clients,total:clients.length,limit:5000,totals,
        causes:[...causes.values()].sort((a,b)=>b.clients-a.clients).map(x=>({...x,aps:[...x.aps].map(([name,n])=>({name,n,site:''})).sort((a,b)=>b.n-a.n).slice(0,5)})),
        controllers:list.controllers.map(c=>({...c,platform:platforms[c.id],reads_clients:true}))};
    }
    if (route.startsWith('devices/') && route.endsWith('/health')) {
      const [,uid,,id]=route.split('/');
      const c=window.previewData('wireless/clients',tenant).clients.find(x=>x.controller===uid && x.id===id);
      if (!c) throw Error('Client unavailable.');
      const uni=window.previewData('inventory',tenant).devices.find(d=>d.id===uid).platform==='unifi';
      const radio=window.previewData('devices/'+uid+'/access-points/'+c.ap_id,tenant).radios.find(r=>r.band===c.band);
      const used=radio?.utilization??null, slow=!uni && Number(id.split('-').at(-1))%9===4, findings=[];
      const find=(code,severity,title,where,text,fix)=>findings.push({code,severity,title,where,text,fix});
      const level=(n,warn,bad)=>n==null?'unknown':n>=bad?'bad':n>=warn?'warn':'ok';
      const signal=c.rssi==null?'unknown':c.rssi>=-67?'ok':c.rssi>=-75?'warn':'bad', channel=level(used,50,70);
      if (signal==='warn'||signal==='bad') find('signal',signal,signal==='bad'?'Weak signal':'Signal could be better','client',`${c.ap_name} hears this client at ${c.rssi} dBm. -75 dBm or lower is weak, and -67 dBm or better is good for calls and video.`,
        'Bring the client closer or remove what is in between. If this spot matters, add or move an access point.');
      if (channel==='warn'||channel==='bad') find('channel',channel,'Crowded channel','ap',`Channel ${c.channel} (${c.band}) is in use ${used}% of the time, so every client on it waits its turn.`,
        'Let the controller choose the channel, and use a narrower channel width so that access points overlap less.'+(c.band==='2.4 GHz'?' Move clients that can to 5 GHz, it has far more room.':''));
      if (slow) find('roaming','warn','Slow roaming','network','2 of 5 moves in the last day took over half a second, the slowest 1.4 seconds. Calls and video stop for that long. 2 of the slow ones were full sign-ins instead of fast roaming.',
        'Turn on fast roaming (802.11r) for this network, and check that the client supports it.');
      if (c.band==='2.4 GHz') find('band','info','Uses the slow 2.4 GHz band','client','Other clients of this network use 5 GHz, which is faster and less crowded.','If the client supports 5 GHz, set it to prefer that band, or turn on band steering. Many small devices only know 2.4 GHz.');
      const rank={bad:0,warn:1,info:2}, check=(key,label,state,value,text=null)=>({key,label,state,value,text});
      findings.sort((a,b)=>rank[a.severity]-rank[b.severity]);
      return {verdict:{bad:'poor',warn:'fair'}[findings[0]?.severity]||(c.rssi==null?'unknown':'good'),findings,checks:[
        check('signal','Signal',signal,c.rssi==null?null:c.rssi+' dBm',c.rssi==null?'The controller did not report a signal for this client.':null),
        check('snr','Signal over noise',c.rssi==null?'unknown':level(-(c.rssi+93),-19,-9),c.rssi==null?null:c.rssi+93+' dB',c.rssi==null?'The controller did not report the noise around this client.':null),
        check('channel','Channel use',channel,used==null?null:used+'%',used==null?'The controller did not report how busy this channel is.':null),
        check('band','Band',c.band==='2.4 GHz'?'info':'ok',c.band+', channel '+c.channel),
        check('roaming','Moving between access points',uni?'unknown':slow?'warn':'ok',uni?'0 moves in the last hour':'5 moves in the last day, slowest '+(slow?'1.4 seconds':'84 ms'),uni?'UniFi does not report how long a move takes. Moves are counted from the polls.':null),
        check('address','IP address','ok',c.ip),
        check('uplink',"Access point's cable",uni?'unknown':'ok',uni?null:'1 Gbps',uni?"UniFi does not report it with the wireless data. See the access point's switch port.":null)],
        stamp:c.stamp,platform:uni?'unifi':'c9800',ap_name:c.ap_name,ssid:c.ssid,band:c.band,rate_mbps:c.rssi==null?null:c.band==='2.4 GHz'?144:574,streams:c.rssi==null?null:2};
    }
    if (route === 'wireless/ssids') {
      const params=new URLSearchParams(query);
      return Object.fromEntries(window.previewData('inventory',tenant).devices.filter(d=>
        ['unifi','c9800'].includes(d.platform) && (!params.get('device')||d.id===params.get('device')) &&
        (!params.get('site')||d.site===params.get('site'))).map(d=>{
        const uni=d.platform==='unifi';
        const names=uni?['Lake','Boathouse']:d.site==='Lab'?['Lab']:['Staff','Guest','IoT','Training'];
        return [d.id,{stamp:d.latest.stamp,networks:names.map(ssid=>({ssid,enabled:ssid!=='Training',
          profile:uni?null:ssid+' WLAN',site:uni?d.site:null}))}];
      }));
    }
    if (route === 'wireless/clients') {
      const site = new URLSearchParams(query).get('site');
      const controllers = window.previewData('inventory',tenant).devices.filter(d=>(d.platform==='c9800'||d.platform==='unifi') && (!site || d.site===site));
      const clients = controllers.flatMap(d=>(d.latest.access_points||[]).filter(p=>p.joined).flatMap(p=>{
        const report = window.previewData('devices/'+d.id+'/access-points/'+p.id,tenant);
        const bands = new Map(report.radios.map(r=>[r.slot,r.band]));
        return report.clients.map((c,i)=>({...c,...(d.platform==='unifi' ? {} : {tx_bps:Math.round(3.1e7/(1+(i*7+p.name.length*3)%23)**1.6),rx_bps:Math.round(4.2e6/(1+(i*5+p.name.length)%19)**1.5)}),band:bands.get(c.slot),ap_id:p.id,ap_name:p.name,controller:d.id,
          controller_name:d.name,site:d.site,stamp:report.stamp}));
      }));
      return {clients,total:clients.length,limit:5000,
        controllers:controllers.map(d=>({id:d.id,name:d.name,site:d.site,stamp:d.latest.stamp,current:true}))};
    }
    if (route === 'pings' || route === 'pings/start') {
      // Simulated ping tests: a short history, and a run that answers once a second.
      const params=new URLSearchParams(query), site=params.get('site'), key=tenant+'|'+site;
      const inventory=window.previewData('inventory',tenant), remote=!!inventory.sites.find(s=>s.name===site)?.remote;
      const devices=inventory.devices.filter(d=>d.site===site&&/^[\d.]+$/.test(d.address||'')).map(({id,name,address})=>({id,name,address}));
      if (route.endsWith('start')) { pingRuns.set(key,{at:end,device:devices.find(d=>d.id===params.get('device')),address:params.get('address'),count:+params.get('count'),size:+params.get('size'),kind:params.get('kind')}); return {id:'demo'} }
      const one=(id,at,device,count,size,sent,quiet)=>{
        const replies=Array.from({length:sent},(_,i)=>quiet||i%13===8?null:Math.round((1.2+size/900+(i*7%5)*.3+(i%11===4?4:0))*10)/10);
        const heard=replies.filter(r=>r!=null), n=heard.length;
        return {id:'demo-'+id,kind:'ping',actor:'Demo admin',runner:remote?'demo':'',connector:remote?'site-connector-1':null,device:device.id||null,name:device.name||null,address:device.address,count,size,
          state:sent<count?'running':'done',created:at,started:at,finished:sent<count?null:at+count,port:quiet?443:null,error:null,replies,sent,lost:sent-n,
          average_ms:n?Math.round(heard.reduce((a,b)=>a+b)/n*10)/10:null,low_ms:n?Math.min(...heard):null,high_ms:n?Math.max(...heard):null,jitter_ms:n>1?.8:null};
      };
      const tests=devices.slice(0,3).map((d,i)=>one(i,end-3600*(i*20+2),d,[10,30,5][i],56,[10,30,5][i],i===2)), began=pingRuns.get(key);
      const trace=(id,at,device,done)=>{
        const way=[...(remote?[['172.18.0.1',null,.1]]:[]),['10.20.0.1','site-gateway',.6],null,[device.address,device.name||null,1.4]].slice(0,done);
        const total=remote?4:3, over=way.length===total;
        return {id:'demo-'+id,kind:'trace',actor:'Demo admin',runner:remote?'demo':'',connector:remote?'site-connector-1':null,device:device.id||null,name:device.name||null,address:device.address,count:10,size:56,
          state:over?'done':'running',created:at,started:at,finished:over?at+total:null,port:null,error:null,ending:over?'reached':null,
          hops:way.map((h,i)=>({hop:i+1,routers:h?[{address:h[0],name:h[1]}]:[],ms:h?[h[2],Math.round((h[2]+.2)*10)/10,h[2]]:[null,null,null],own:remote&&!i}))};
      };
      if (devices[0]) tests.splice(1,0,trace('trace',end-3600*9,devices[0],9));
      if (began?.kind==='trace') tests.unshift(trace('run',began.at,began.device||{address:began.address},Math.floor(end-began.at)));
      else if (began) tests.unshift(one('run',began.at,began.device||{address:began.address},began.count,began.size,Math.min(began.count,Math.floor(end-began.at)),false));
      return {runner:remote?'connector':'server',connectors:remote?[{id:'demo',name:'site-connector-1',connected:true}]:[],devices,tests};
    }
    if (route.startsWith('site-scans')) {
      // Simulated exposure scans: one of each kind, findings, a new device, and a run that plays through.
      const params=new URLSearchParams(query), inventory=window.previewData('inventory',tenant);
      const own=(key)=>{ if (!exposureRuns.has(key)) exposureRuns.set(key,{accepted:new Map(),known:false,plans:{network:{kind:'network',every:7,hour:2,target:'',skip:'',ports:'common',due:end+3*86400,actor:'Demo admin'}},runs:[]}); return exposureRuns.get(key) };
      if (route === 'site-scans/demo') {
        const path=params.get('path'), body=JSON.parse(params.get('body')), mine=own(tenant+'|'+(body.site||inventory.sites[0]?.name));
        if (path === '') { mine.runs.unshift({...body,at:end}); return {id:'demo'} }
        if (path === '/plan') { if (body.every) mine.plans[body.kind]={skip:'',ports:'common',...body,target:body.networks||'',due:end+body.every*86400,actor:'Demo admin'}; else delete mine.plans[body.kind] }
        else if (path === '/accept') { if (body.accepted) mine.accepted.set(body.finding,{note:body.note,actor:'Demo admin',created:end}); else mine.accepted.delete(body.finding) }
        else if (path === '/devices') mine.known=true;
        else if (path.endsWith('/stop')) for (const m of exposureRuns.values()) m.runs=m.runs.filter(r=>end-r.at>=20);
        return {ok:true};
      }
      const site=params.get('site')||'', state=own(tenant+'|'+site), at=end-9*3600, net='10.20.0.0/24', ip='203.0.113.130';
      const f=(kind,address,port,code,severity,title,why,fix,more={})=>{ const id=`${kind}/${address}/tcp${port}/${code}`; return {id,code,port,proto:'tcp',severity,title,why,fix,new:false,accepted:state.accepted.get(id)||null,...more} };
      const s=(port,name,more={})=>({port,proto:'tcp',name,banner:'',flags:[],new:false,...more});
      const h=(address,name,what,vendor,mac,services,findings,more={})=>({kind:'network',address,name,what,vendor,mac,seen:'ping',open:services.length,services,findings,trust:null,at,new:false,...more});
      const smb=(a)=>f('network',a,445,'smb1','high','Old Windows file sharing (SMB version 1) is on','WannaCry and other ransomware spread through it.','Turn off SMB 1. Update or replace a printer or storage box that still needs it.');
      const hosts=[
        h(ip,null,'Public address',null,null,[s(443,'Web (HTTPS)',{http:{title:'Customer portal'}}),s(3389,'Remote Desktop',{new:true}),s(8443,'Web (HTTPS)',{http:{title:'Firewall login'}})],[
          f('public',ip,3389,'open','high','Remote Desktop is open to the internet','Remote control that the whole internet can try passwords on is a leading way in for ransomware.','Remove the port forward or rule on the firewall. If people need it from outside, give them a VPN.',{new:true}),
          f('public',ip,8443,'open','medium','A sign-in page is open to the internet (“Firewall login”)','Fine for a page that people use from outside. Not for the page of a firewall, camera, printer or server.','If it manages a device, close it to the internet. Otherwise turn on two-step sign-in and accept this finding.')],{kind:'public',trust:'outside'}),
        h('10.20.0.12','files-01','File server','Synology','00:11:32:5a:10:12',[s(22,'SSH'),s(139,'Windows file sharing'),s(445,'Windows file sharing (SMB)'),s(5001,'Web (HTTPS)')],[smb('10.20.0.12')]),
        h('10.20.0.31','Front desk printer','Printer','HP','3c:d9:2b:44:81:0e',[s(80,'Web (HTTP)'),s(445,'Windows file sharing (SMB)'),s(9100,'Printer (raw)')],[smb('10.20.0.31'),f('network','10.20.0.31',80,'basic','low','A sign-in page without encryption','The password travels in plain text.','Turn on HTTPS on the device and turn plain HTTP off.')]),
        h('10.20.0.44','web-dev','Linux or Unix computer','Dell','b0:83:fe:91:20:44',[s(22,'SSH',{banner:'SSH-2.0-OpenSSH_9.6p1'}),s(80,'Web (HTTP)',{http:{server:'Apache/2.4.49'}})],[f('network','10.20.0.44',80,'cve Apache web server 2.4.49','high','Apache web server 2.4.49 has known vulnerabilities','1 published vulnerability lists this version. 1 of them is used in real attacks (CISA).',"Install the maker's current version.",{count:1,cves:[{id:'CVE-2021-41773',score:7.5,kev:true,epss:.94,summary:'A path traversal in Apache HTTP Server 2.4.49 lets an attacker read files outside the document root.'}]})]),
        h('10.20.0.60',null,'Camera or recorder','Hikvision','44:19:b6:0c:72:60',[s(23,'Telnet',{new:true}),s(80,'Web (HTTP)',{new:true}),s(554,'Camera video (RTSP)',{new:true})],[f('network','10.20.0.60',23,'telnet','medium','Telnet is on','Passwords travel in plain text.','Use SSH, then turn Telnet off.',{new:true})],{new:true}),
        h('10.20.0.85','reception-pc','Windows computer','Lenovo','54:ee:75:3a:9b:85',[s(135,'Windows RPC'),s(445,'Windows file sharing (SMB)'),s(3389,'Remote Desktop')],[]),
      ];
      const counts={high:0,medium:0,low:0,accepted:0};
      hosts.forEach(x=>x.findings.forEach(y=>counts[y.accepted?'accepted':y.severity]++));
      if (route === 'site-scans/results') return {hosts,counts,lookup:true,new:state.known?[]:[{mac:'44:19:b6:0c:72:60',address:'10.20.0.60',name:null,vendor:'Hikvision',first_seen:at,last_seen:at}]};
      if (route === 'site-scans/summary') { const n=site?1:inventory.sites.length; return {scanned:n,last_finished:at,open_public:3*n,devices:5*n,high:counts.high*n,medium:counts.medium*n,low:counts.low*n,accepted:counts.accepted*n} }
      const remote=!!inventory.sites.find(x=>x.name===site)?.remote, connector=remote?'site-connector-1':null;
      const scan=(id,kind,when,more={})=>({id:'demo-'+id,kind,target:kind==='public'?ip:net,skip:'',ports:'common',actor:'Demo admin',planned:kind==='network',runner:kind==='network'&&remote?'demo':'',connector:kind==='network'?connector:null,trust:kind==='public'?'outside':'unknown',
        state:'done',created:when,started:when,finished:when+(kind==='public'?40:260),progress:null,scanned:kind==='public'?1:254,cut:false,error:null,found:kind==='public'?1:5,...more});
      const runs=state.runs.map((r,i)=>{ const took=end-r.at; return scan('run'+i,r.kind,r.at,{planned:false,finished:r.at+20,ports:r.ports||'common',target:r.kind==='public'?r.address:r.networks||net,...(took<20 ? {state:'running',finished:null,found:0,progress:r.kind==='public'?{phase:'ports',done:Math.round(took*6),total:124}:took<10?{phase:'devices',done:Math.round(took*25),total:254}:{phase:'ports',done:Math.floor((took-10)/2),total:5}}:{})}) });
      return {remote,connector,problem:null,networks:net,limit:4096,timezone:'America/Chicago',stamp:end,plans:state.plans,
        subnets:[{prefix:net,name:'Office',size:256,allowed:true},{prefix:'10.20.8.0/24',name:'Voice',size:256,allowed:true},{prefix:'10.20.40.0/24',name:'Guests',size:256,allowed:false}],
        public:[{address:ip,source:'wan',provider:'Metro Fiber',last_seen:end-60,actor:'Demo admin',confirmed:true,vantages:[]}],
        scans:[...runs,scan('a','network',at-260),scan('b','public',at-40)]};
    }
    if (route === 'speedtests' || route === 'speedtests/start') {
      // Simulated speed tests: a finished history, and a run that plays through in 16 seconds.
      const site=new URLSearchParams(query).get('site'), key=tenant+'|'+site;
      const remote=!!window.previewData('inventory',tenant).sites.find(s=>s.name===site)?.remote;
      const lines={'Central DC':[934,921,6,'wan1','Metro Fiber','198.51.100.10'],'East DC':[812,790,11,'port1','Metro Fiber','198.51.100.66'],
        'North campus':[486,52,14,'wan1','Prairie Telecom','203.0.113.130'],'Lake house':[941,868,11,'WAN','Lake Fiber','198.51.100.7']};
      const [down,up,base,name,isp,ip]=lines[site]||[212,24,18,null,null,'203.0.113.201'];
      if (route.endsWith('start')) { speedRuns.set(key,end); return {id:'demo'} }
      const one=(at,n)=>{
        const r=k=>1-(n*37%11)/100*k;
        return {id:'demo-'+at,actor:'Demo admin',light:false,state:'done',runner:remote?'connector':'server',connector:remote?'site-connector-1':null,created:at-22,started:at-20,finished:at,progress:null,error:null,
          result:{down_mbps:Math.round(down*r(1)*10)/10,up_mbps:Math.round(up*r(1.4)*10)/10,latency_ms:base+n%3*.4,jitter_ms:.7,down_latency_ms:base+21,up_latency_ms:base+(up<100?94:26),limited:false,bytes:Math.round(Math.min(500,down)+Math.min(250,up))*1e6,server:'speed.cloudflare.com',colo:'ORD',ip,link:name&&{name,main:true,isp}}};
      };
      const tests=[3,27,75,171].map((h,n)=>one(end-h*3600,n+1)), began=speedRuns.get(key);
      if (began) {
        const t=end-began;
        if (t>=16) tests.unshift(one(began+16,0));
        else tests.unshift({...one(end,0),result:null,finished:null,state:t<1?'queued':'running',progress:t<1?null:t<3?{phase:'latency',mbps:null}:t<10?{phase:'down',mbps:down*(.93+t%3*.03)}:{phase:'up',mbps:up*(.93+t%3*.03)}});
      }
      return {runner:remote?'connector':'server',connected:true,server:'speed.cloudflare.com',stamp:end,tests};
    }
    if (route === 'wan') {
      // Simulated internet links: [site, firewall, link, ISP, address, latency, main].
      const params=new URLSearchParams(query);
      const site=params.get('site'), hours=Number(params.get('hours')||24), step=hours<=24?600:hours*25;
      const first=end-hours*3600, start=first-first%step;
      const links=[
        ['Central DC','dc1-fw-01','wan1','Metro Fiber','198.51.100.10',6,true,[52,53]],
        ['Central DC','dc1-fw-01','wan2','Coax Broadband','203.0.113.44',19,false,[101,102,103]],
        ['East DC','dc2-fw-01','port1','Metro Fiber','198.51.100.66',11,true,[]],
        ['North campus','north-fw-01','wan1','Prairie Telecom','203.0.113.130',14,true,[30]],
        ['Lake house','lake-house','WAN','Lake Fiber','198.51.100.7',11,true,[]]
      ].filter(([name])=>window.previewData('inventory',tenant).sites.some(s=>s.name===name)).map(([name,firewall,link,isp,ip,base,main,down],n)=>{
        const timeline=[];
        for(let at=start,i=0;at<end;at+=step,i++) {
          const out=down.includes(i), gap=n===2&&i>70&&i<76, slow=n===1&&i%41===7;
          timeline.push({at,seconds:step,polls:gap?0:5,up:gap?0:out?1:5,latency_ms:gap?null:Math.round((base+(i*7%5)*.6+(slow?22:0))*10)/10,loss_pct:gap?null:slow?6.4:0});
        }
        const heard=timeline.filter(s=>s.polls), polls=heard.length*5, up=heard.reduce((v,s)=>v+s.up,0);
        const last=down.length?start+(down.at(-1)+1)*step:first-86400*12;
        return {device:'demo-fw-'+n,firewall,platform:firewall==='lake-house'?'unifi':'fortigate',site:name,name:link,status:'up',since:last,first_seen:first-86400*30,last_seen:end-20,
          isp,source:'sla',rx_bps:(main?212e6:3e6)/(n+1),tx_bps:(main?48e6:1e6)/(n+1),speed:1e9,main,ip,public_ip:ip,gateway:null,
          now:{latency_ms:base+.4,jitter_ms:.8,loss_pct:0},availability:Math.round(up/polls*1e4)/100,drops:down.length?1:0,
          latency_ms:Math.round(heard.reduce((v,s)=>v+s.latency_ms,0)/heard.length*10)/10,latency_max_ms:Math.max(...heard.map(s=>s.latency_ms)),
          jitter_ms:.8,loss_pct:Math.round(heard.reduce((v,s)=>v+s.loss_pct,0)/heard.length*100)/100,gap_seconds:(timeline.length-heard.length)*step,...(name===site?{timeline}:{})};
      });
      return {hours,stamp:end,links};
    }
    if (route === 'internet') {
      // Simulated pings, one a second: [provider, network, latency, seconds down and when, backup provider].
      const params=new URLSearchParams(query), site=params.get('site'), minutes=Number(params.get('minutes')||60);
      const lines={
        'Central DC':['Metro Fiber',64500,6,[1290,41],'Coax Broadband'],'East DC':['Metro Fiber',64500,11,null],
        'North campus':['Prairie Telecom',64502,14,[2040,9]],'Lake house':['Lake Fiber',64503,11,null]
      };
      const known=window.previewData('inventory',tenant).sites.map(s=>s.name), line=lines[site];
      if (!known.includes(site)) throw Error('Site unavailable.');
      const span=minutes*60, unit=minutes<=1440?10:300, step=Math.max(unit,Math.ceil(span/360/unit)*unit), start=end-span;
      const settings={enabled:true,every:1,targets:['1.1.1.1','8.8.8.8'],here:false};
      const base={site,minutes,stamp:end,start,step,enabled:true,settings};
      if (!line) return {...base,source:'none',live:null,summary:null,points:[],targets:[],outages:[],isp:{lookup:true,connections:[],same_provider:[],earlier:[]}};
      const [name,asn,usual,cut,backup]=line, tenth=v=>Math.round(v*10)/10;
      const started=cut && end-end%10-cut[0], ended=cut && started+cut[1], points=[];
      for(let at=start-start%step+step,i=0;at+step<=end;at+=step,i++) {
        const down=cut ? Math.max(0,Math.min(at+step,ended)-Math.max(at,started)) : 0, busy=i%67===23;
        const latency=usual+Math.sin(i/9)*.5+(i*7%5)*.12+(busy?3:0), out=down>=step;
        points.push({at,seconds:step,down,latency_ms:out?null:tenth(latency),low_ms:out?null:tenth(latency*.92),high_ms:out?null:tenth(latency*(busy?2.6:1.25)),
          jitter_ms:out?null:tenth(busy?3.4:.6+(i%4)*.1),loss_pct:tenth(Math.max(down/step*100,busy?100/step:0))});
      }
      const heard=points.filter(p=>p.latency_ms!=null), mean=k=>heard.reduce((v,p)=>v+p[k],0)/heard.length;
      const inside=cut && started>=start, measured=points.length*step, away=inside ? cut[1] : 0;
      const loss=Math.round(points.reduce((v,p)=>v+p.loss_pct,0)/points.length*100)/100;
      const summary={availability:Math.floor((1-away/measured)*1e5)/1e3,measured_seconds:measured,down_seconds:away,outages:inside?1:0,latency_ms:tenth(mean('latency_ms')),
        low_ms:Math.min(...heard.map(p=>p.low_ms)),high_ms:Math.max(...heard.map(p=>p.high_ms)),jitter_ms:tenth(mean('jitter_ms')),loss_pct:loss,p95_ms:tenth(usual+1.4),quality:4.4};
      const target=(address,title,kind,scale,drops)=>({address,name:title,kind,method:'icmp',latency_ms:tenth(summary.latency_ms*scale),high_ms:tenth(summary.high_ms*scale),
        jitter_ms:summary.jitter_ms,loss_pct:drops,answers:true,points:points.map(p=>({at:p.at,latency_ms:p.latency_ms==null?null:tenth(p.latency_ms*scale),loss_pct:p.loss_pct}))});
      const link=(n,isp,number,main,address,gateway)=>({asn:number,name:isp,registered:isp.toUpperCase().replace(' ','-'),country:'US',range:address.replace(/\d+$/,'0/24'),since:end-86400*48,
        network:{name:isp,website:'https://example.com/',status_page:'https://example.com/',looking_glass:null,type:'Cable, DSL or fiber provider'},
        link:n,firewall:'firewall',main,status:'up',reported:isp,address,gateway,private:false});
      return {...base,source:'connector',live:{at:end-6,source:'connector',down:false,latency_ms:usual+.3,jitter_ms:.7,loss_pct:0},summary,points,
        targets:minutes>1440?[]:[target('1.1.1.1','Cloudflare','internet',1,loss),target('8.8.8.8','Google','internet',1.3,loss),target('198.51.100.1','Provider\'s gateway','gateway',.3,0)],
        outages:inside?[{started,ended,gateway:'answered',ongoing:false}]:[],
        isp:{lookup:true,connections:[link('wan1',name,asn,true,'198.51.100.10','198.51.100.1'),...(backup?[link('wan2',backup,64501,false,'203.0.113.44','203.0.113.1')]:[])],
          same_provider:asn===64500?['Central DC','East DC'].filter(s=>known.includes(s)).map(s=>({site:s,asn,availability:s==='East DC'?100:99.95,latency_ms:lines[s][2]+.4,jitter_ms:.7,loss_pct:s==='East DC'?0:.05,down_seconds:s==='East DC'?0:41})):[],earlier:[]}};
    }
    if (route === 'outages') {
      // Simulated reports around the sites that are on the map.
      const site=new URLSearchParams(query).get('site'), read={fetched:end-240,stale:false,failed:false,old:false,asof:null};
      const none=()=>({power:[],weather:[],internet:[],seen:[]});
      const reports={'Central DC':{
        power:[{fips:'1',county:'Dallas',state:'Texas',km:0,customers:4210,incidents:17,since:end-9000,home:true},{fips:'2',county:'Tarrant',state:'Texas',km:21,customers:380,incidents:3,since:end-3000,home:false}],
        weather:[{id:'a',event:'High Wind Warning',severity:'Severe',headline:'',advice:'Damaging winds may blow down trees and power lines. Scattered power outages are expected.',start:end-7200,end:end+20000,ongoing:true,part:true}],
        internet:[{name:'Metro Fiber',start:end-1500,end:end-1200,ongoing:false,signal:'addresses stopped answering',score:40,scope:'provider',link:'https://ioda.inetintel.cc.gatech.edu/'}],
        seen:[{kind:'internet',start:end-1290,end:end-1249,gateway:'answered',ongoing:false}]}};
      const where={'Central DC':['Dallas','Texas','Metro Fiber'],'East DC':['Loudoun','Virginia','Metro Fiber'],Lab:['Denver','Colorado'],'North campus':['Hennepin','Minnesota','Prairie Telecom'],'Lake house':['Miller','Missouri','Lake Fiber']};
      return {stamp:end,enabled:true,sources:{power:read,weather:read,internet:read},sites:window.previewData('inventory',tenant).sites.map(s=>{
        const at=s.position, [county,state,isp]=where[s.name]||[];
        const found=at && reports[s.name] || none();
        return {site:s.name,position:at,place:at?{county:county||null,state:state||null,country:'US'}:null,provider:isp?{asn:64500,name:isp}:null,
          counts:Object.fromEntries(Object.entries(found).map(([k,v])=>[k,v.filter(x=>x.ongoing!==false).length])),...(s.name===site?{...found,utilities:at&&county?[{name:'Prairie Power',page:'https://example.com/',phone:null,state:'reports',outages:found.power.length?20:0,received:end-300},{name:'Lake Electric Coop',page:null,phone:null,state:'none',outages:null,received:null}]:[]}:{})};
      })};
    }
    if (route === 'inventory') {
      const devices = fixtures.map(([name,site,,,platform='nxos'],i) => {
        const latest = history(i,end,1)[0];
        for(const p of latest.ports||[])p.description=descriptions.get(i+'|'+p.port)??p.description;
        for(const p of latest.ports||[])Object.assign(p,portEdits.get(i+'|'+p.port));
        if (platform==='c9800') {
          const lab = site==='Lab';
          const names = lab ? ['lab-ap-01'] : ['lobby','atrium','north-hall','south-hall','office-01','office-02','cafe','mezzanine'];
          latest.access_points = names.map((ap,j)=>({
            id:'ap-'+j,name:lab ? ap : 'dc1-ap-'+ap, address:'192.0.2.'+(lab?90:71+j), joined:j<latest.joined_aps
          }));
        }
        return {id:String(i),platform,address:fixtures[i][5]||'192.0.2.'+(i+1),name,site,latest,due:latest.stamp+120,until_at:0};
      }).filter((_,i)=>visible(i));
      // UniFi switches appear as their own devices, read through their console.
      for (const d of devices.filter(x=>x.platform==='unifi')) devices.push(...unifiMembers(d));
      return {user:{role:'viewer',name:'Demo viewer',tenant,organizations,access:'read',privilege:'read',scope:'',sites:null,monitor_only:false},devices,
        sites:[...(tenant==='north'?[{name:'North campus',location:'Campus network',position:spot(44.977,-93.265),tags:'campus',remote:false,connected:0}]:
          tenant==='homes'?[{name:'Lake house',location:'Residential · UniFi',position:spot(38.2,-92.63),tags:'unifi home',remote:false,connected:0}]:locations),...addedSites[tenant]]};
    }
    if (route === 'system/update') {
      // A simulated history: the last update failed its checks and was rolled back.
      const sha = n => n.repeat(40).slice(0,40);
      const steps = ['Check the update','Stop services','Back up database and key','Download the new version','Build','Start services']
        .map(name=>({name,state:'passed'}));
      steps[2].detail = 'Saved simulated-backup-1 · 1,284 rows in 8 tables';
      return {enabled:true,pending:false,branch:'main',source:'github.com/example/stratum.git · main',checked:end-1800,
        current:{commit:sha('4c1d'),subject:'Simulated running version',stamp:end-86400*3},available:sha('9e7a'),reason:'',
        commits:[['9e7a','Add interface error counters'],['8b2f','Show uplink neighbors in device details'],['77c0','Tighten Stratum Relay heartbeat timing']]
          .map(([c,subject],i)=>({commit:sha(c),author:'Simulated author',stamp:end-3600*(i+2),subject})),
        run:{id:'0000000000000001',action:'apply',actor:'Simulated admin',state:'rolled back',started:end-86400,finished:end-86200,
          from:sha('4c1d'),to:sha('3aa9'),error:'Database check failed: missing 011.sql',
          steps:[...steps,{name:'Health checks',state:'failed',detail:'Database check failed: missing 011.sql'},
            ...['Stop new version','Restore database and key','Restore previous code','Rebuild previous version','Start previous version','Health checks after rollback']
              .map(name=>({name,state:'passed'}))]},
        backups:[{name:'simulated-backup-1',stamp:end-86400,commit:sha('4c1d'),size:18874368}],
        // Earlier versions offered for rollback, one of each database outcome.
        versions:[
          {commit:sha('3b0e'),author:'Simulated author',stamp:end-86400*5,subject:'Tune poll intervals for large sites',schema:'012',undo:[],backup:null,allowed:true,note:'The database stays as it is.'},
          {commit:sha('2f61'),author:'Simulated author',stamp:end-86400*9,subject:'Add firmware inventory',schema:'011',undo:['012'],backup:'simulated-backup-1',backup_stamp:end-86400,allowed:true,
            note:'Undoes database changes 012 by restoring the backup simulated-backup-1. Changes made since that backup are lost.'},
          {commit:sha('1a2c'),author:'Simulated author',stamp:end-86400*30,subject:'Add Stratum Relays',schema:'009',undo:['010','011','012'],backup:null,allowed:false,
            note:'Database changes 010, 011, 012 came after this version and no backup from before them is kept. It cannot be rolled back safely.'}],
        preferences:{check_hours:6,keep:5},
        database:{engine:'postgresql',bundled:true,location:'db:5432/stratum',key:'environment',migrations:12,schema:'012'}};
    }
    if (route === 'discovery/scans') {
      // A simulated, finished connector scan. Adopting needs the Stratum server.
      if (tenant!=='demo') return [];
      const base = {model:null,serial:null,release:null,hostname:null,reason:null,adopted:false,managed:false};
      return [{id:'sim-scan',site:'East DC',actor:'demo',networks:'10.20.0.0/24',platforms:['nxos','iosxe','eos'],
        created:end-900,expires:end+85500,finished:end-840,state:'complete',scanned:254,found:[
          {...base,address:'10.20.0.31',platform:'iosxe',status:'online',hostname:'east-idf-31',model:'C9300-48P',serial:'SIM-EAST31',release:'17.12.4'},
          {...base,address:'10.20.0.32',platform:'nxos',status:'partial',hostname:'east-leaf-32',model:'N9K-C93108TC-EX',release:'10.3(4)'},
          {...base,address:'10.20.0.40',platform:null,status:'error',reason:'Connection failed. Check reachability and the collector\u2019s trust settings.'}
        ]}];
    }
    if (route === 'connectors/overview') return {setup:{hub:'ready'},connectors:tenant!=='demo' ? [] : Object.keys(connectors).flatMap(site=>
      window.previewData('connectors?site='+encodeURIComponent(site),tenant).connectors.map(c=>({...c,site})))};
    if (route === 'connectors/box') {
      const site = new URLSearchParams(query).get('site');
      const facts = {encrypted:true,unlock:'tpm',recovery:true,tpm:true,secure_boot:true,firewall:true,ssh:false,accounts:0,case:'none',system:'Ubuntu 26.04 LTS',booted:end-86400*9};
      // Simulated: the Lab connector runs on a managed box that somebody plugged a stick into.
      return {plain_snmp:[],boxes:tenant==='demo' && site==='Lab' ? [{id:'sim-lab-connector-01',name:'lab-connector-01',managed:true,watched:true,reported:end-40,facts,held:[],recovery:end-86400*9,open:1,
        events:[{id:'sim-1',at:end-5400,kind:'usb',title:'A USB device was plugged into the relay',advice:'Ask who was at the relay. A keyboard is needed only when someone works on it.',detail:'Ultra Fit (0781:5583)',acknowledged:null,acknowledged_by:null},
          {id:'sim-2',at:end-86400*4,kind:'boot',title:'The relay lost power or was reset',advice:'',detail:'',acknowledged:end-86400*4+900,acknowledged_by:'admin'}]}] : []};
    }
    if (route === 'connectors') {
      const site = new URLSearchParams(query).get('site');
      const list = tenant==='demo' && connectors[site] || [];
      const up = list.filter(c=>c[1]==='connected').length;
      // Simulated redundancy: East DC runs active/standby with its preferred host down.
      const failover = site==='East DC' ? 'standby' : 'shared';
      return {remote:list.length>0,failover,updates:'auto',hub:{certificate_expires:end+200*86400,certificate:'valid'},
        release:{version:'5f1c0d9e2a7b'.padEnd(64,'0'),label:'5f1c0d9e2a7b',key:'SIMULATED-RELEASE-KEY',enabled:true},
        redundancy:!list.length?'none':!up?'down':list.length===1?'single':up>1?'redundant':'degraded',
        connectors:list.map(([name,state,age,days=290],i)=>({
        id:'sim-'+name,name,state,last_seen:end-age,expires:null,fingerprint:'SIMULATED-'+String(i+1).padStart(2,'0'),
        // Simulated certificates: the Lab connector's client certificate runs out in 12 days.
        certificate_expires:end+days*86400,certificate:days<=30?'expiring':'valid',
        preferred:i===0,role:state!=='connected'?null:failover==='shared'?'sharing':'active',
        connected_since:state==='connected'?end-86400:null,results:state==='connected'?1440-i*600:310,last_result:end-age-30,
        // Simulated versions: the offline host missed the latest release and updates when it returns.
        version:state==='connected'?'5f1c0d9e2a7b':'a03e77c41b90',runtime:i?'docker':'windows',
        update:state==='connected'?'current':'queued',update_note:state==='connected'?null:'Updates when it is connected and no other Stratum Relay here is updating.'
      }))};
    }
    if (route === 'activity') {
      const params = new URLSearchParams(query);
      const site = params.get('site');
      const width = Number(params.get('hours'))*150;
      const buckets = Array.from({length:24},(_,i) => {
        const start = end - (24-i)*width;
        const bucket = {start,online:0,partial:0,error:0};
        fixtures.forEach(([,location,,status],idx) => {
          if (!visible(idx) || (site && location !== site)) return;
          for (let time = end - (status === 'stale' ? 900 : (idx*11+12)%120); time >= start; time-=120) {
            if (time >= start+width) continue;
            const recent = end-time < 18*60;
            bucket[recent && status !== 'stale' ? status : 'online']++;
          }
        });
        return bucket;
      });
      return {buckets};
    }
    if (route.startsWith('devices/') && route.split('/')[1].includes('-')) {
      const member = window.previewData('inventory',tenant).devices.find(d=>d.id===route.split('/')[1]);
      if (!member) throw Error('Device unavailable.');
      return route.endsWith('/history') ? [member.latest] : [];
    }
    if (route.startsWith('devices/')) {
      const idx = Number(route.split('/')[1]);
      if (route.includes('/clients/')) {
        const id = route.split('/').at(-1);
        const index = Number(id.split('-')[1]);
        const controller = window.previewData('inventory',tenant).devices.find(d=>d.id===String(idx));
        const points = controller.latest.access_points;
        const ap = points[index];
        const report = window.previewData('devices/'+idx+'/access-points/'+ap.id,tenant);
        const station = report.clients.find(c=>c.id===id);
        if (!station) throw Error('Client unavailable.');
        const observations = Array.from({length:721},(_,i)=>{
          const age = 720-i;
          const point = points[(index+(age>24 ? 2 : age>10 ? 1 : 0))%7];
          const drift = age ? Math.round(2.3*Math.sin(age*1.7)+1.9*Math.cos(age*3.4)) : 0;
          const loss = age>24 ? 11 : age>10 ? 7+(24-age)*1.35 : (10-age)*.5;
          const rssi = station.rssi===null || (age>86 && age<95) ? null :
            Math.max(-93,Math.round(station.rssi+drift-(age?loss:0)));
          return {stamp:report.stamp-age*120,ap_id:point.id,ap_name:point.name,rssi};
        });
        const mobility = index%2 ? null : [680,696,710].map(i=>({
          stamp:observations[i].stamp-30,ap_name:observations[i].ap_name
        }));
        return {...station,stamp:report.stamp,controller:controller.name,ap_id:ap.id,ap_name:ap.name,
          observations,mobility,interval:120};
      }
      if (route.includes('/access-points/')) {
        const id = route.split('/').at(-1);
        const controller = window.previewData('inventory',tenant).devices.find(d=>d.id===String(idx));
        const report = controller?.latest;
        const index = report?.access_points?.findIndex(p=>p.id===id && p.joined);
        if (!(index>=0)) throw Error('AP report unavailable.');
        const count = Math.floor(report.clients/report.joined_aps) + (index<report.clients%report.joined_aps ? 1 : 0);
        const ssids = idx===13 ? ['Lab'] : ['Staff','Guest','IoT'];
        const radios = [
          {slot:0,band:'2.4 GHz',channel:[1,6,11][index%3],utilization:36+index*4},
          {slot:1,band:'5 GHz',channel:[44,149,36,48][index%4],utilization:54-index*6},
          {slot:2,band:'6 GHz',channel:37,utilization:idx===13 ? null : 12+index*2}
        ];
        const octet = n=>n.toString(16).padStart(2,'0').toUpperCase();
        const clients = Array.from({length:count},(_,i)=>{
          const radio = radios[[1,1,0,2,1][i%5]];
          return {
            id:'client-'+index+'-'+i,
            hostname:i===10 ? null : ['Studio-MacBook','Guest-Phone','Lobby-Sensor','Design-iPad','Ops-Laptop'][i%5]+'-'+String(index*20+i+1).padStart(2,'0'),
            ip:i===10 ? null : '192.0.2.'+(100+index*20+i),
            mac:'••:••:••:'+octet(16+index)+':'+octet(35+i*7)+':'+octet(70+i*9),
            slot:radio.slot,channel:radio.channel,ssid:ssids[[0,1,2,0,0][i%5]],
            rssi:i===10 ? null : -46-((i*13+index*5)%37)
          };
        });
        // UniFi's Network API gives each client's AP, name and address only.
        if (controller.platform==='unifi') return {stamp:report.stamp,ssids:null,
          radios:radios.map(r=>({...r,utilization:null})),
          clients:clients.map(c=>({...c,slot:null,channel:null,ssid:null,rssi:null}))};
        return {stamp:report.stamp,ssids,radios,clients};
      }
      return visible(idx) ? history(idx,end,20) : [];
    }
    throw Error('This view is unavailable in the demo.');
  };
})();
