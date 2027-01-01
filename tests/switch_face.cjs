// Run with Node. Checks the vendor-agnostic switch face layout without a browser.
// Each case is a sanitized, simulated interface list; no device is contacted.
const fs = require('node:fs'), vm = require('node:vm'), path = require('node:path');
const assert = require('node:assert/strict');
const ctx = {Intl,
  escapeText:s=>String(s??'').replace(/[&<>"]/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;'}[c])),
  connected:p=>p.state==='connected', linkName:s=>s};
ctx.collator = new Intl.Collator(undefined,{numeric:true});
vm.createContext(ctx);
vm.runInContext(fs.readFileSync(path.join(__dirname,'..','switch_models.js'),'utf8')+fs.readFileSync(path.join(__dirname,'..','visuals.js'),'utf8')+';this.face=switchFace;this.switchModels=switchModels',ctx);
const {face} = ctx;
const R = (a,b) => Array.from({length:b-a+1},(_,i)=>a+i);
const up = names => names.map(port=>({port,state:'connected',speed:'10G'}));
// Each unit as "[title] first-last media | ..." so a whole face reads in one line.
function describe(platform,model,ports) {
  return face.layout({platform,latest:{model,ports}}).map(u=>(u.title?`[${u.title}] `:'')+u.banks.map(b=>{
    const first = b.slots[0], last = b.slots.at(-1);
    const absent = b.slots.filter(s=>!s.p).length;
    return `${b.caption?b.caption+' ':''}${first.label??first.number}-${last.label??last.number} ${b.media}${absent?` (${absent} unreported)`:''}`.replace(/ +$/,'');
  }).join(' | ')).join(' || ');
}
const cases = [
  ['nxos','N9K-C93108TC-EX',up(R(1,54).map(n=>'Ethernet1/'+n)),'1-48 10GBASE-T | 49-54 QSFP28'],
  ['nxos','Nexus 3172PQ',up(R(1,48).map(n=>'Ethernet1/'+n)),'1-48 SFP+ | 49-54 QSFP+ (6 unreported)'],
  ['nxos','N9K-C93180YC-FX',up([...R(1,50).map(n=>'Ethernet1/'+n),...R(1,4).map(l=>'Ethernet1/51/'+l)]),
    '1-48 SFP28 | 49-54 QSFP28 (4 unreported) | 51/1-51/4 Breakout'],
  ['nxos','N9K-C9508',up([...R(1,36).map(n=>'Ethernet1/'+n),...R(1,48).map(n=>'Ethernet3/'+n)]),'[Slot 1] 1-36 || [Slot 3] 1-48'],
  ['nxos','N9K-C93180YC-EX',up([...R(1,54).map(n=>'Ethernet1/'+n),...R(1,48).map(n=>'Ethernet101/1/'+n)]),
    '1-48 SFP28 | 49-54 QSFP28 || [FEX 101] 1-48'],
  ['iosxe','C9300-48P',up([...R(1,48).map(n=>'GigabitEthernet1/0/'+n),...R(1,8).map(n=>'Te1/1/'+n),...R(1,24).map(n=>'Gi2/0/'+n),'GigabitEthernet0/0','Vlan1','Port-channel1']),
    '[Member 1] 1-48 1000BASE-T | Module 1 1-8 SFP+ || [Member 2] 1-24 1000BASE-T'],
  ['iosxe','C9500-48Y4C',up([...R(1,48).map(n=>'TwentyFiveGigE1/0/'+n),...R(49,52).map(n=>'HundredGigE1/0/'+n)]),'1-48 SFP28 | 49-52 QSFP28'],
  ['ios','WS-C2960-24TT-L',up([...R(1,24).map(n=>'Fa0/'+n),'Gi0/1','Gi0/2']),'1-24 10/100BASE-TX | Gi 1-2 1000BASE-T'],
  ['eos','DCS-7050SX3-48YC8-F',up([...R(1,48).map(n=>'Ethernet'+n),...R(49,56).map(n=>'Ethernet'+n+'/1')]),'1-48 SFP28 | 49-56 QSFP28'],
  ['eos','DCS-7050',up(R(1,48).map(n=>'Ethernet'+n)),'1-48'],
  ['eos','DCS-7504R3',up(R(3,4).flatMap(s=>R(1,36).map(n=>`Ethernet${s}/${n}/1`))),'[Slot 3] 1-36 || [Slot 4] 1-36'],
  ['junos','EX4300-48P',up([...R(0,47).map(n=>'ge-0/0/'+n),...R(0,3).map(n=>'xe-0/2/'+n),...R(0,3).map(n=>'et-0/1/'+n),...R(0,47).map(n=>'ge-1/0/'+n)]),
    '[FPC 0] 0-47 1000BASE-T | PIC 1 0-3 QSFP+ | PIC 2 0-3 SFP || [FPC 1] 0-47 1000BASE-T | PIC 1 0-3 QSFP+ (4 unreported)'],
  ['junos','QFX5120-48Y-AFO',up([...R(0,47).map(n=>'xe-0/0/'+n),...R(48,49).map(n=>'et-0/0/'+n),...R(0,3).map(l=>'xe-0/0/50:'+l)]),
    '0-47 SFP28 | 48-55 QSFP28 (6 unreported) | 50/0-50/3 Breakout'],
  ['os10','S5248F-ON',up(R(1,52).map(n=>'ethernet1/1/'+n)),'1-48 SFP28 | 49-56 QSFP28 (4 unreported)'],
  // A Catalyst uplink module lists Gi1/1/n and Te1/1/n for the same four cages.
  ['iosxe','C9200-48P',[...up(R(1,48).map(n=>'GigabitEthernet1/0/'+n)),...R(1,4).map(n=>({port:'GigabitEthernet1/1/'+n,state:'notconnect'})),
    ...up(['TenGigabitEthernet1/1/1','TenGigabitEthernet1/1/2']),...R(3,4).map(n=>({port:'TenGigabitEthernet1/1/'+n,state:'notconnect'}))],
    '1-48 1000BASE-T | Module 1 1-4 SFP+'],
  ['aoscx','6300M 48G CL4 PoE 4SFP56 Swch',up(R(1,52).map(n=>'1/1/'+n)),'1-48 1000BASE-T | 49-52 SFP56'],
  ['nxos','N9K-C93240YC-FX2',up(R(1,60).map(n=>'Ethernet1/'+n)),'1-48 SFP28 | 49-60 QSFP28'],
  ['aoscx','6300M 48G CL4 PoE 4SFP56 Switch',up(R(1,52).map(n=>'1/1/'+n)),'1-48 1000BASE-T | 49-52 SFP56'],
  ['aoscx','6300F 24G 4SFP56',up([...R(1,28).map(n=>'1/1/'+n),...R(1,28).map(n=>'2/1/'+n)]),
    '[Member 1] 1-24 1000BASE-T | 25-28 SFP56 || [Member 2] 1-24 1000BASE-T | 25-28 SFP56'],
  ['aoss','Aruba 2930F-48G-PoE+-4SFP+ Switch',up(R(1,52).map(String)),'1-48 1000BASE-T | 49-52 SFP+'],
  ['aoss','Aruba 5406R zl2',up([...R(1,24).map(n=>'A'+n),...R(1,8).map(n=>'B'+n)]),'Module A 1-24 | Module B 1-8'],
  ['sonic','SONiC-LAB-48',up([...R(0,47).map(n=>'Ethernet'+n),...R(0,7).map(n=>'Ethernet'+(48+n*4))]),'1-56'],
  ['fortiswitch','FortiSwitch 124E-FPOE',up([...R(1,28).map(n=>'port'+n),'servers']),'1-24 1000BASE-T | 25-28 SFP'],
  ['unifi-device','USW Pro 24 PoE',[...R(1,24).map(n=>({port:'Port '+n,state:'connected',connector:'RJ45'})),
    ...R(25,26).map(n=>({port:'Port '+n,state:'notconnect',connector:'SFP+'}))],'1-24 RJ45 | 25-26 SFP+'],
  ['cbs','CBS350-24P-4G',up([...R(1,28).map(n=>'gi1/0/'+n),'Po1']),'1-24 1000BASE-T | 25-28 SFP'],
  ['cbs','CBS250-48T-4G',up(R(1,52).map(n=>'gi'+n)),'1-48 1000BASE-T | 49-52 SFP'],
  // The 10G uplinks count from 1 again beside gi1, on each stack member.
  ['cbs','CBS350-24T-4X',up([...R(1,24).map(n=>'gi1/0/'+n),...R(1,4).map(n=>'te1/0/'+n),...R(1,24).map(n=>'gi2/0/'+n),...R(1,4).map(n=>'te2/0/'+n)]),
    '[Member 1] 1-24 1000BASE-T | 10G uplinks 1-4 SFP+ || [Member 2] 1-24 1000BASE-T | 10G uplinks 1-4 SFP+'],
  ['cbs','CBS250-48T-4X',up([...R(1,48).map(n=>'gi'+n),...R(1,4).map(n=>'te'+n)]),'1-48 1000BASE-T | 10G uplinks 1-4 SFP+'],
  // Not in the library: the name states the ports.
  ['cbs','CBS350-48T-4X',up([...R(1,48).map(n=>'gi1/0/'+n),...R(1,4).map(n=>'te1/0/'+n)]),'1-48 1000BASE-T | 10G uplinks 1-4 SFP+'],
  ['snmp','CBS220-24P-4G',up(R(1,28).map(n=>'gi'+n)),'1-24 1000BASE-T | 25-28 SFP'],
  ['cbs','CBS350-8P-E-2G',up(R(1,10).map(n=>'gi'+n)),'1-8 1000BASE-T | 9-10 SFP'],
  ['cbs','CBS350-8MGP-2X',up([...R(1,6).map(n=>'gi1/0/'+n),...R(7,8).map(n=>'tw1/0/'+n),...R(1,2).map(n=>'te1/0/'+n)]),
    '1-8 RJ45 | 10G uplinks 1-2 SFP+'],
  // A Firebox numbers from 0 and its interface module goes on from 8.
  ['watchguard','M470',up([...R(0,15).map(n=>'eth'+n),'vlan10']),'0-7 RJ45 | Module A 8-15'],
  ['watchguard','M670',up(R(0,11).map(n=>'eth'+n)),'0-7 RJ45 | Module A 8-11 SFP+'],
  ['watchguard','M470',up(R(0,7).map(n=>'eth'+n)),'0-7 RJ45'],
  ['watchguard','Firebox M370',up(R(0,7).map(n=>'eth'+n)),'0-7 RJ45'],
  ['watchguard','M690',up(R(0,19).map(n=>'eth'+n)),'0-7 RJ45 | 8-9 SFP+ | 10-11 RJ45 | Module A 12-19'],
  ['watchguard','M9999',up(R(0,3).map(n=>'eth'+n)),'0-3'],
  // FortiGate and Palo Alto sockets go by name; tunnels, VLANs and hardware switches have none.
  ['fortigate','FGT_60F',up(['wan1','wan2','dmz','a','b',...R(1,5).map(n=>'internal'+n),'internal','ssl.root','vlan20','modem']),'1-5 RJ45 | WAN2-A RJ45'],
  ['fortigate','FortiGate-100F',up(['dmz','mgmt','wan1','wan2','ha1','ha2',...R(1,20).map(n=>'port'+n),'x1','x2']),'1-12 RJ45 | 13-20 SFP | DMZ-HA2 RJ45 | X1-X2 SFP+'],
  ['fortigate','FGT_100F',up(['port1']),'1-12 RJ45 (11 unreported) | 13-20 SFP (8 unreported) | DMZ-HA2 RJ45 (6 unreported) | X1-X2 SFP+ (2 unreported)'],
  ['fortigate','FGT_VM64',up(['port1','port2','ssl.root']),'1-2'],
  ['fortigate','FGT_9999Z',up(['wan1','mgmt','port1','port2']),'MGMT-WAN1 | 1-2'],
  ['panos','PA-440',up(['mgmt',...R(1,8).map(n=>'ethernet1/'+n),'loopback','tunnel.1','ae1']),'1-8 RJ45 | MGT-MGT RJ45'],
  ['panos','PA-7080',up(R(1,4).flatMap(s=>['ethernet'+s+'/1','ethernet'+s+'/2'])),null],
  // An MX read over SNMP; the small models restart LAN numbers after the WAN port.
  ['firewall','MX67C-NA',up(['wan1',...R(1,4).map(n=>'lan'+n)]),'1-5 RJ45'],
  ['firewall','MX85',up(['wan1','wan2',...R(3,14).map(n=>'port'+n)]),'1-2 SFP | 3-12 RJ45 | 13-14 SFP'],
  ['meraki-ms','MS250-48FP',up(R(1,52).map(n=>'Port '+n)),'1-48 RJ45 | 49-52 SFP+'],
  ['meraki-ms','MS220_8P',up(R(1,10).map(n=>'Port '+n)),'1-8 RJ45 | 9-10 SFP'],
  // A Juniper MX is not a Meraki MX.
  ['junos','MX204',up(R(0,7).map(n=>'xe-0/1/'+n)),null]
];
for (const [platform,model,ports,expected] of cases)
  if (expected===null) assert(face.layout({platform,latest:{model,ports}}).length,model);
  else assert.equal(describe(platform,model,ports),expected,`${platform} ${model}`);

// Port states, including security locks, map to the five legend tones.
assert.equal(face.state({state:'connected',speed:'100M'}),'slow');
assert.equal(face.state({state:'connected',speed:'a-10'}),'slow');
assert.equal(face.state({state:'connected',speed:'1G'}),'live');
assert.equal(face.state({state:'notconnect'}),'down');
assert.equal(face.state({state:'disabled'}),'disabled');
assert.equal(face.state({state:'err-disabled'}),'fault');
assert.equal(face.state({state:'connected',security_locked:true}),'fault');
// Rendering follows the real panel: N9K-C93108TC-EX has three blocks of 16 and
// three columns of QSFP28 cages.
const html = face.render({platform:'nxos',latest:{model:'N9K-C93108TC-EX',ports:up(R(1,54).map(n=>'Ethernet1/'+n))}});
assert.equal((html.match(/<button class="jack/g)||[]).length,54);
assert.equal((html.match(/class="socket-bank rows-2" /g)||[]).length,3);
assert.equal((html.match(/class="socket-bank rows-2 optic wide"/g)||[]).length,3);
assert.match(html,/1–48 10GBASE-T   ·   49–54 QSFP28/);
assert.match(html,/class="chassis skin-silver/);
assert.match(html,/<b>CISCO<\/b><span>Nexus 93108TC-EX<\/span>/);
// Arista 48-port leaves carry the QSFP cages between ports 24 and 25.
const order = html2 => [...html2.matchAll(/data-port="(\d+)"/g)].map(m=>+m[1]);
const arista = face.render({platform:'eos',latest:{model:'DCS-7050SX3-48YC8-F',ports:up([...R(1,48).map(n=>'Ethernet'+n),...R(49,56).map(n=>'Ethernet'+n+'/1')])}});
assert.deepEqual(order(arista).slice(22,28),[22,23,48,49,50,51]);
// The C9200 uplink module is one plate of four SFP cages, showing the interface in use.
const c9200 = face.render({platform:'iosxe',latest:{model:'C9200-48P',ports:[...up(R(1,48).map(n=>'GigabitEthernet1/0/'+n)),
  ...R(1,4).map(n=>({port:'GigabitEthernet1/1/'+n,state:'notconnect'})),...up(['TenGigabitEthernet1/1/1'])]}});
assert.match(c9200,/<div class="face-plate" title="Network module">\s*<div class="socket-bank rows-1 optic"/);
assert.equal((c9200.match(/<button class="jack/g)||[]).length,52);
assert.match(c9200,/aria-label="TenGigabitEthernet1\/1\/1/);
// Three-row 2U panel: the middle row keeps its number in the tooltip only.
const fx2 = face.render({platform:'nxos',latest:{model:'N9K-C93240YC-FX2',ports:up(R(1,60).map(n=>'Ethernet1/'+n))}});
assert.equal((fx2.match(/class="jack middle/g)||[]).length,20);
// Junos EX4300 draws the QSFP+ PIC on a rear panel.
assert.match(face.render({platform:'junos',latest:{model:'EX4300-48P',ports:up(R(0,47).map(n=>'ge-0/0/'+n))}}),/Rear panel/);
// Model lookup: exact, shortened, licence suffix; ambiguous names match nothing.
assert.equal(face.modelData('Nexus 3172PQ').id,'N3KC3172PQ10GE');
assert.equal(face.modelData('QFX5120-48Y-AFO').id.startsWith('QFX512048Y'),true);
assert.equal(face.modelData('C9200-48P-A').name,'Catalyst 9200-48P');
assert.equal(face.modelData('DCS-7050'),null);
// Every hand-drawn panel is found from the reported model and names only
// built-in sockets that model has (checked against switch_models.js).
for (const model of ['C9200-48P','C9200L-48P-4X','C9300-48P','C9300-48S','C9300X-48HX','WS-C2960X-48FPS-L','WS-C2960X-24PS-L','C9500-48Y4C','C9500-24Y4C',
  'C9500-16X','C9500-32C','N9K-C93180YC-FX','N9K-C93108TC-FX','N9K-C9336C-FX2','N9K-C9348GC-FXP','N9K-C93240YC-FX2','N3K-C3172PQ-10GE',
  'DCS-7050SX3-48YC8-F','DCS-7280SR3-48YC8-F','DCS-7050TX3-48C8-F','DCS-7050CX3-32S-F','CCS-720XP-48ZC2-F','CCS-720XP-24ZY4-F','DCS-7010T-48-F',
  'EX2300-48P','EX3400-48P','EX4300-48P','EX4400-48F','QFX5120-48Y-AFO2','QFX5110-48S-AFO','QFX5100-48S-6Q','S5248F-ON','S5232F-ON',
  'N3248TE-ON','JL661A 6300M 48G CL4 PoE 4SFP56 Swch','JL668A 6300F 24G 4SFP56 Swch','JL675A 6100 48G CL4 4SFP+ Swch',
  'CBS220-24T-4G','CBS250-16T-2G','CBS250-8T-E-2G','CBS350-24P-4G','CBS350-24FP-4X','CBS350-48P-4X','CBS350-48T-4G',
  'Aruba 2930F-48G-PoE+-4SFP+ Switch','JL627A 8325-32C','JL624A 8325-48Y8C','JL704C 8360-48Y6C v2']) {
  const panel = face.panelFor(model), map = face.hardware(model);
  assert(panel,'panel for '+model);
  assert(face.modelData(model),'model data for '+model);
  for (const [,first,last] of panel.matchAll(/(?:^|\s)(\d+)-(\d+)(?=[:\s]|$)/g))
    for (let n=+first;n<=+last;n++) assert(map.some(([a,b])=>n>=a && n<=b),`${model} has no port ${n}`);
}
for (const label of ['Connected','10 / 100 Mbps','Disconnected','Disabled','Error / security lock']) assert(html.includes(label),label);
assert.equal(face.optical('N9K-C93108TC-EX','Ethernet1/49'),true);
assert.equal(face.optical('N9K-C93108TC-EX','Ethernet1/2'),false);
assert.equal(face.optical('C9300-48P','Te1/1/1'),true);
// A Cisco Business face is white, with four cages in one row beside 24 ports.
const cbs = face.render({platform:'cbs',latest:{model:'CBS350-24T-4X',ports:up([...R(1,24).map(n=>'gi1/0/'+n),...R(1,4).map(n=>'te1/0/'+n)])}});
assert.match(cbs,/class="chassis skin-white/);
assert.match(cbs,/class="socket-bank rows-1 optic"/);
assert.equal((cbs.match(/<button class="jack/g)||[]).length,28);
// A Firebox M470 is red: 0 to 7 in one row, then the module slot with 8 above 9.
const firebox = last => face.render({platform:'watchguard',latest:{model:'M470',ports:up(R(0,last).map(n=>'eth'+n))}});
const m470 = firebox(15);
assert.match(m470,/class="chassis skin-red/);
assert.deepEqual([...m470.matchAll(/class="socket-bank (rows-\d)/g)].map(m=>m[1]),['rows-1','rows-2']);
assert.match(m470,/title="Module A">\s*<div class="socket-bank rows-2"/);
assert.match(m470,/class="jack top" data-port="8"[\s\S]*class="jack bottom" data-port="9"/);
assert.equal((m470.match(/<button class="jack/g)||[]).length,16);
assert.match(firebox(7),/title="Slot A, no module reported"><i class="face-gap"/);
// Firewalls and Meraki follow the printed order, top then bottom in each column.
const socketOrder = (platform,model,ports) => [...face.render({platform,latest:{model,ports:up(ports)}})
  .matchAll(/class="jack [^>]*>\s*<span[^>]*>([^<]+)</g)].map(m=>m[1]).join(' ');
for (const [platform,model,port,expected] of [
  ['fortigate','FGT_60F','wan1','WAN2 WAN1 DMZ B A 5 4 3 2 1'],
  ['fortigate','FWF_40F','wan','WAN A 3 2 1'],
  ['fortigate','FGT_80E','wan1','11 12 9 10 7 8 5 6 3 4 1 2 DMZ HA WAN1 WAN2 SFP1 SFP2'],
  ['fortigate','FGT_80F','wan1','SFP1 SFP2 WAN1 WAN2 1 2 3 4 5 6 A B'],
  ['fortigate','FGT_200E','ha','HA MGMT WAN1 WAN2 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18'],
  ['fortigate','FGT_1000D','portA','MGMT1 MGMT2 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 B A 17 18 19 20 21 22 23 24 25 26 27 28 29 30 31 32'],
  ['panos','PA-220','mgmt','1 2 3 4 5 6 7 8 MGT CON'],
  ['panos','PA-850','ha1','1 2 3 4 5 6 7 8 9 10 11 12 HA1 HA2 MGT CON'],
  ['watchguard','M390','eth15','0 1 2 3 4 5 6 7 8 12 9 13 10 14 11 15'],
  ['firewall','MX84','port1','1 2 3 4 5 6 7 8 9 10 11 12']
]) assert.equal(socketOrder(platform,model,[port]),expected,model);
// Switch panels: sockets in the order they sit on the device, column by column.
for (const [platform,model,port,expected] of [
  ['ios','WS-C2960-24TC-L','Fa0/24',/^1 2 3 .* 23 24 1 1 2 2$/],
  ['iosxe','C9200CX-12P-2X2G','Gi1/0/12',/^1 2 .* 12 1 2 3 4$/],
  ['cbs','C1300-12XS','Te1/0/12',/^1 2 .* 10 11 12 11 12$/],
  ['eos','DCS-7050SX3-48YC12-F','Ethernet48',/^1 2 33 3 4 34 5 6 35 .* 15 16 40 49 50 .* 60 17 18 41 .* 31 32 48$/],
  ['eos','CCS-720XP-96ZC2-F','Ethernet96',/ 47 48 97 99 100 49 50 .* 95 96 98 101 102$/],
  ['nxos','N9K-C9364C','Ethernet1/64',/^1 2 5 6 9 10 .* 61 62 65 66 3 4 7 8 .* 63 64$/],
  ['junos','EX4100-24P','ge-0/0/23',/^0 1 .* 23 0 1 2 3 0 1 2 3$/],
  ['aoss','Aruba 2530-48','48',/ 47 48 49 51 50 52$/],
  ['aoscx','6100 48G 4SFP+','1/1/48',/^49 50 51 52 1 2 /],
  ['fortiswitch','FortiSwitch 3032G','port32',/^33 34 1 2 .* 32$/],
  ['unifi-device','USW Pro Max 24','Port 24',/^1 2 3 .* 24 25 26$/]
]) assert.match(socketOrder(platform,model,[port]),expected,model);
// Two-unit panels have two lines. A 10G cage shows the name in use.
assert.equal((face.render({platform:'nxos',latest:{model:'N9K-C93216TC-FX2',ports:up(R(1,108).map(n=>'Ethernet1/'+n))}}).match(/class="face-line"/g)||[]).length,2);
const cage = face.render({platform:'ios',latest:{model:'WS-C2960X-48FPD-L',ports:[...up(R(1,48).map(n=>'Gi1/0/'+n)),
  ...R(49,50).map(n=>({port:'Gi1/0/'+n,state:'notconnect'})),...up(['Te1/0/1','Te1/0/2'])]}});
assert.match(cage,/aria-label="Te1\/0\/1/);
assert.doesNotMatch(cage,/aria-label="Gi1\/0\/49/);
// Every known model with every port reported: no port twice, and none lost
// unless another name of the same cage is drawn.
let drawn = 0;
for (const [id,[name,runs,platform]] of Object.entries(ctx.switchModels)) {
  const model = platform==='iosxe' ? name.replace(/^Catalyst\s+/i,'').replace(/^(?=2960|3650|3850)/,'WS-C').replace(/^(?=1[03]00|9\d)/,'C') : name;
  if (!face.panelFor(model)) continue;
  drawn++;
  const ports = runs.split(';').flatMap(run=>{
    const m = /^(.*)\{(\d+)-(\d+)\}(.*)$/.exec(run.split('=')[0]);
    return m ? R(+m[2],+m[3]).map(n=>m[1]+n+m[4]) : [run.split('=')[0]];
  });
  const shown = face.layout({platform,latest:{model,ports:up(ports)}}).flatMap(u=>[...u.items,...u.rear]).flatMap(i=>i.slots||[]).filter(x=>x.p).map(x=>x.p.port);
  assert.equal(new Set(shown).size,shown.length,id+' draws a port twice');
  const lost = ports.filter(p=>!shown.includes(p) && !/^(?:ge-0\/[01]\/|(?:Gi|Te|Hu)1\/0\/)/.test(p));
  assert.deepEqual(lost,[],id);
}
assert(drawn>600,drawn+' models with a panel');
// No panel lists a socket twice, and every entry names its cage.
for (const [make,names] of Object.entries({
  watchguard:['M270','M470','M290','M590','M690','M295','M395','M495','M595','M695','M4800','M5800','M4850','M5850','M6850','NV5','T115-W','T40','T145','T175','T185','T85'],
  fortigate:['30E','30G','40F','50G-SFP','50G-SFP-POE','50E','60D','60E','60E-DSL','60E-POE','60F','70G','80D','80E','80F','90D','90G','100D','100E','100EF','100F','120G','140E-POE','200D','240D','200E','200F','200G','300C','300D',
    '400E','400F','500D','600D','500E','600F','700G','800D','900G','1000D','1000F','1100E','1200D','1500DT','1500D','1800F','2200E','2600F','3000D','3000F','3200D','3300E','3400E','3600E','3700D','3700F'],
  panos:['200','220','410','415','440','455','500','850','1410','1510','1520-POE','3020','3060','3220','3250','3260','3410','3430','5050','5220','5410'].map(n=>'PA-'+n),
  mx:['MX64','MX67','MX68','MX75','MX84','MX85','MX95','MX100','MX250'],
  ms:['MS120-8','MS130-12X','MS125-24','MS150-24MP','MS150-48MP','MS220-24P','MS250-48','MS355-24X2','MS355-24X','MS355-48X','MS390-24','MS410-16','MS410-32','MS425-16','MS425-32']
})) {
  const matched = new Set();
  for (const name of names) {
    matched.add(face.namedPanels[make].findIndex(([match])=>match.test(name)));
    const keys = face.panelSockets({make,name}).filter(x=>x.key!=='con').map(x=>x.key);
    assert(keys.length,name);
    assert.equal(new Set(keys).size,keys.length,name);
  }
  assert.equal(matched.size,face.namedPanels[make].length,make+' panel without a test model');
}
const skinOf = (platform,model,port) => /chassis skin-(\w+)/.exec(face.render({platform,latest:{model,ports:up([port])}}))[1];
assert.deepEqual([skinOf('fortigate','FGT_60F','wan1'),skinOf('panos','PA-820','mgmt'),skinOf('panos','PA-440','mgmt'),skinOf('meraki-ms','MS120-8','Port 1')],['white','blue','graphite','silver']);
assert.match(face.render({platform:'fortigate',latest:{model:'FGT_60F',ports:up(['wan1'])}}),/<b>FORTINET<\/b><span>FortiGate 60F<\/span>/);
assert.equal(face.optical('PA-3220','ethernet1/13'),true);
assert.equal(face.optical('FGT_100F','wan1'),false);
assert.equal(face.optical('FGT_100F','x1'),true);
console.log('Switch face checks passed ('+cases.length+' layouts)');
