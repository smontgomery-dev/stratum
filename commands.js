// Command helper: common switching tasks with the exact CLI for each supported platform.
// Commands are reference text only. Nothing here talks to a device; the console types a line
// into an open SSH session only when the user presses Type, and never presses Enter.
const commandHelper=(()=>{
  const esc=escapeText;
  // Fill-in values. A command shows <label> until the user enters a value.
  const fields={
    interface:{label:'Interface',hint:'Port to inspect or change'},
    vlan:{label:'VLAN ID',example:'120'},
    name:{label:'VLAN name',example:'users'},
    allowed:{label:'Allowed VLANs',example:'110,120,130'},
    native:{label:'Native VLAN',example:'1'},
    description:{label:'Description',example:'desk-2041'},
    ip:{label:'IP address',example:'10.20.30.1'},
    prefix:{label:'Prefix length',example:'24'},
    target:{label:'Target IP',example:'10.20.30.254'},
    mac:{label:'MAC address'},
    lag:{label:'Port-channel',example:'10'},
    member1:{label:'Member port 1'},
    member2:{label:'Member port 2'},
    filter:{label:'Log filter',example:'LINK'}
  };
  // {mask} is worked out from {prefix} for platforms that want a dotted mask.
  const derived={mask:values=>{
    const bits=Number(values.prefix);
    if(!/^\d{1,2}$/.test(values.prefix||'')||bits>32)return '';
    const n=bits?(0xffffffff<<(32-bits))>>>0:0;
    return [24,16,8,0].map(s=>(n>>>s)&255).join('.')
  }};
  const categories={inspect:'Inspect',layer2:'Layer 2',ports:'Configure ports',layer3:'Layer 3',system:'Save and system'};
  // Tasks are shared across platforms so the same card means the same job everywhere.
  const tasks=[
    {id:'version',cat:'inspect',title:'Version, model and uptime',words:'software release firmware serial uptime'},
    {id:'interfaces',cat:'inspect',title:'Interface status summary',words:'ports up down speed duplex brief link'},
    {id:'interface',cat:'inspect',title:'One interface in detail',words:'counters errors crc drops utilization port'},
    {id:'running',cat:'inspect',title:'Configuration of one interface',words:'running config show run port'},
    {id:'logs',cat:'inspect',title:'Recent log messages',words:'syslog events logging errors flap'},
    {id:'environment',cat:'inspect',title:'Fans, power and temperature',words:'environment psu power supply fan temperature hardware health'},
    {id:'transceiver',cat:'inspect',title:'Optics and transceiver levels',words:'sfp qsfp optic dom light levels rx tx dbm'},
    {id:'poe',cat:'inspect',title:'PoE power per port',words:'poe power over ethernet inline phone ap camera'},
    {id:'vlans',cat:'layer2',title:'List VLANs and their ports',words:'vlan list brief members'},
    {id:'mac',cat:'layer2',title:'Find a MAC address',words:'mac address table cam where is client locate endpoint'},
    {id:'lldp',cat:'layer2',title:'LLDP neighbors',words:'lldp cdp neighbor what is connected uplink'},
    {id:'trunks',cat:'layer2',title:'Trunk ports and allowed VLANs',words:'trunk tagged allowed native 802.1q'},
    {id:'lagstatus',cat:'layer2',title:'Port-channel and LACP status',words:'lag lacp port-channel etherchannel bond aggregate trk ae'},
    {id:'stp',cat:'layer2',title:'Spanning tree for a VLAN',words:'stp spanning tree root blocking rstp mst pvst loop'},
    {id:'addvlan',cat:'layer2',title:'Create a VLAN',words:'add vlan new create name',change:true},
    {id:'access',cat:'ports',title:'Make an access port',words:'access untagged edge portfast desk user port vlan assign',change:true},
    {id:'trunk',cat:'ports',title:'Make a trunk port',words:'trunk tagged uplink allowed native',change:true},
    {id:'trunkadd',cat:'ports',title:'Add a VLAN to an existing trunk',words:'trunk allowed add vlan append tagged',change:true},
    {id:'describe',cat:'ports',title:'Set a port description',words:'description name label alias',change:true},
    {id:'disable',cat:'ports',title:'Shut down a port',words:'shutdown disable admin down',change:true},
    {id:'enable',cat:'ports',title:'Enable a port',words:'no shutdown enable admin up bounce',change:true},
    {id:'lag',cat:'ports',title:'Build an LACP port-channel',words:'lag lacp port-channel etherchannel bond aggregate trk ae create',change:true},
    {id:'clear',cat:'ports',title:'Clear interface counters',words:'clear counters statistics reset errors'},
    {id:'arp',cat:'layer3',title:'ARP table',words:'arp ip to mac neighbor'},
    {id:'routes',cat:'layer3',title:'Routing table',words:'route rib fib gateway default'},
    {id:'svi',cat:'layer3',title:'Add a VLAN interface (SVI)',words:'svi irb vlan interface gateway ip address routed',change:true},
    {id:'evpn',cat:'layer3',title:'VXLAN and EVPN status',words:'vxlan evpn vni vtep nve overlay fabric l2vpn bgp remote peers'},
    {id:'ping',cat:'layer3',title:'Ping and traceroute',words:'ping traceroute reachability test path'},
    {id:'save',cat:'system',title:'Save the configuration',words:'save write memory copy run start commit persist',save:true},
    {id:'firmware',cat:'system',title:'Images and boot settings',words:'firmware image boot upgrade flash storage'}
  ];

  const ciscoBase={
    version:{lines:['show version']},
    interfaces:{lines:['show interfaces status','show ip interface brief']},
    interface:{lines:['show interfaces {interface}','show interfaces {interface} counters errors']},
    running:{lines:['show running-config interface {interface}']},
    logs:{lines:['show logging | include {filter}'],note:'Leave the filter empty and drop the pipe to see the whole buffer.'},
    environment:{lines:['show environment all']},
    transceiver:{lines:['show interfaces {interface} transceiver detail']},
    poe:{lines:['show power inline','show power inline {interface} detail']},
    vlans:{lines:['show vlan brief']},
    mac:{lines:['show mac address-table address {mac}','show mac address-table interface {interface}'],note:'Cisco writes MAC addresses as 0050.56ab.cdef.'},
    lldp:{lines:['show lldp neighbors','show cdp neighbors detail'],note:'LLDP may be off by default. Turn it on with lldp run in configuration mode.'},
    trunks:{lines:['show interfaces trunk']},
    lagstatus:{lines:['show etherchannel summary','show lacp neighbor']},
    stp:{lines:['show spanning-tree vlan {vlan}','show spanning-tree summary']},
    addvlan:{lines:['configure terminal','vlan {vlan}',' name {name}','end']},
    access:{lines:['configure terminal','interface {interface}',' description {description}',' switchport mode access',' switchport access vlan {vlan}',' spanning-tree portfast',' no shutdown','end'],note:'The VLAN must already exist. Use portfast only on ports facing end hosts.'},
    trunk:{lines:['configure terminal','interface {interface}',' switchport mode trunk',' switchport trunk native vlan {native}',' switchport trunk allowed vlan {allowed}',' no shutdown','end'],note:'Older Catalyst models need switchport trunk encapsulation dot1q first.'},
    trunkadd:{lines:['configure terminal','interface {interface}',' switchport trunk allowed vlan add {vlan}','end'],note:'Keep the word add. Without it the command replaces the whole allowed list and can cut off every other VLAN on the trunk.',warn:true},
    describe:{lines:['configure terminal','interface {interface}',' description {description}','end']},
    disable:{lines:['configure terminal','interface {interface}',' shutdown','end'],warn:true,note:'Check this is not your management path first.'},
    enable:{lines:['configure terminal','interface {interface}',' no shutdown','end']},
    lag:{lines:['configure terminal','interface {member1}',' channel-group {lag} mode active','interface {member2}',' channel-group {lag} mode active','interface Port-channel{lag}',' switchport mode trunk',' switchport trunk allowed vlan {allowed}','end'],note:'Member ports must match in speed and switchport settings. mode active runs LACP.'},
    clear:{lines:['clear counters {interface}'],note:'Asks for confirmation.'},
    arp:{lines:['show ip arp','show ip arp {ip}']},
    routes:{lines:['show ip route','show ip route {target}']},
    svi:{lines:['configure terminal','interface Vlan{vlan}',' ip address {ip} {mask}',' no shutdown','end'],note:'Routing between VLANs also needs ip routing in global configuration.'},
    ping:{lines:['ping {target}','traceroute {target}']},
    save:{lines:['copy running-config startup-config'],note:'write memory does the same.'},
    firmware:{lines:['show version','show install summary','show boot','dir flash:'],note:'Plan upgrades from the Firmware page so they run as reviewed rehearsals.'}
  };

  const library={
    iosxe:{
      examples:{interface:'GigabitEthernet1/0/10',member1:'TenGigabitEthernet1/1/1',member2:'TenGigabitEthernet1/1/2',mac:'0050.56ab.cdef',lag:'10'},
      mode:'Configuration commands start in privileged EXEC (#). configure terminal enters configuration mode and end leaves it.',
      docs:['Catalyst 9300 command references','https://www.cisco.com/c/en/us/support/switches/catalyst-9300-series-switches/products-command-reference-list.html'],
      tasks:{...ciscoBase,evpn:{lines:['show nve peers','show nve vni','show l2vpn evpn evi detail','show bgp l2vpn evpn summary'],note:'Catalyst 9000 switches run BGP EVPN VXLAN on Network Advantage licensing.'}}
    },
    ios:{
      examples:{interface:'GigabitEthernet1/0/10',member1:'GigabitEthernet1/0/47',member2:'GigabitEthernet1/0/48',mac:'0050.56ab.cdef',lag:'10'},
      mode:'Same command set as IOS XE for these tasks. configure terminal enters configuration mode and end leaves it.',
      docs:['Cisco IOS command references','https://www.cisco.com/c/en/us/support/switches/catalyst-9300-series-switches/products-command-reference-list.html'],
      tasks:{...ciscoBase,
        environment:{lines:['show environment all'],note:'Some older models only accept show env all or show environment.'},
        interface:{lines:['show interfaces {interface}','show interfaces {interface} counters errors']},
        firmware:{lines:['show version','show boot','dir flash:'],note:'Classic IOS boots a .bin image named in show boot.'},
        evpn:{none:'Classic IOS does not run VXLAN EVPN.'}}
    },
    nxos:{
      examples:{interface:'Ethernet1/10',member1:'Ethernet1/47',member2:'Ethernet1/48',mac:'0050.56ab.cdef',lag:'10'},
      mode:'configure terminal enters configuration mode and end leaves it. Some features must be turned on first with feature.',
      docs:['Nexus 9000 configuration guides','https://www.cisco.com/c/en/us/support/switches/nexus-9000-series-switches/products-installation-and-configuration-guides-list.html'],
      tasks:{
        version:{lines:['show version']},
        interfaces:{lines:['show interface status','show ip interface brief vrf all']},
        interface:{lines:['show interface {interface}','show interface {interface} counters errors']},
        running:{lines:['show running-config interface {interface}']},
        logs:{lines:['show logging last 50','show logging logfile | include {filter}']},
        environment:{lines:['show environment']},
        transceiver:{lines:['show interface {interface} transceiver details']},
        poe:{none:'Nexus data center switches do not supply PoE.'},
        vlans:{lines:['show vlan brief']},
        mac:{lines:['show mac address-table address {mac}','show mac address-table interface {interface}'],note:'NX-OS writes MAC addresses as 0050.56ab.cdef.'},
        lldp:{lines:['show lldp neighbors','show cdp neighbors'],note:'LLDP needs feature lldp.'},
        trunks:{lines:['show interface trunk']},
        lagstatus:{lines:['show port-channel summary','show lacp neighbor']},
        stp:{lines:['show spanning-tree vlan {vlan}','show spanning-tree summary']},
        addvlan:{lines:['configure terminal','vlan {vlan}',' name {name}','end']},
        access:{lines:['configure terminal','interface {interface}',' description {description}',' switchport',' switchport mode access',' switchport access vlan {vlan}',' spanning-tree port type edge',' no shutdown','end'],note:'Nexus 9000 ports default to Layer 3. The switchport line turns the port into a Layer 2 port.'},
        trunk:{lines:['configure terminal','interface {interface}',' switchport',' switchport mode trunk',' switchport trunk native vlan {native}',' switchport trunk allowed vlan {allowed}',' no shutdown','end']},
        trunkadd:{lines:['configure terminal','interface {interface}',' switchport trunk allowed vlan add {vlan}','end'],note:'Keep the word add. Without it the command replaces the whole allowed list.',warn:true},
        describe:{lines:['configure terminal','interface {interface}',' description {description}','end']},
        disable:{lines:['configure terminal','interface {interface}',' shutdown','end'],warn:true,note:'Check this is not a vPC peer link or your management path first.'},
        enable:{lines:['configure terminal','interface {interface}',' no shutdown','end']},
        lag:{lines:['configure terminal','feature lacp','interface {member1}',' channel-group {lag} mode active','interface {member2}',' channel-group {lag} mode active','interface port-channel{lag}',' switchport',' switchport mode trunk',' switchport trunk allowed vlan {allowed}','end'],note:'For a vPC pair use the vPC setup wizard instead.'},
        clear:{lines:['clear counters interface {interface}']},
        arp:{lines:['show ip arp vrf all','show ip arp {ip}']},
        routes:{lines:['show ip route vrf all','show ip route {target}']},
        svi:{lines:['configure terminal','feature interface-vlan','interface Vlan{vlan}',' ip address {ip}/{prefix}',' no shutdown','end']},
        ping:{lines:['ping {target}','traceroute {target}'],note:'Add vrf management to test from the management port.'},
        evpn:{lines:['show nve peers','show nve vni','show bgp l2vpn evpn summary','show l2route evpn mac all'],note:'A VNI in state Down usually means the VLAN or nve member is missing on this switch.'},
        save:{lines:['copy running-config startup-config']},
        firmware:{lines:['show version','show boot','dir bootflash:'],note:'Plan upgrades from the Firmware page so they run as reviewed rehearsals.'}
      }
    },
    eos:{
      examples:{interface:'Ethernet10',member1:'Ethernet47',member2:'Ethernet48',mac:'0050.56ab.cdef',lag:'10'},
      mode:'enable, then configure enters configuration mode and end leaves it.',
      docs:['Arista EOS user manual','https://www.arista.com/en/um-eos'],
      tasks:{
        version:{lines:['show version']},
        interfaces:{lines:['show interfaces status','show ip interface brief']},
        interface:{lines:['show interfaces {interface}','show interfaces {interface} counters errors']},
        running:{lines:['show running-config interfaces {interface}']},
        logs:{lines:['show logging | include {filter}']},
        environment:{lines:['show system environment all']},
        transceiver:{lines:['show interfaces {interface} transceiver']},
        poe:{lines:['show poe'],note:'Only on PoE models such as the 720XP series.'},
        vlans:{lines:['show vlan']},
        mac:{lines:['show mac address-table address {mac}','show mac address-table interface {interface}'],note:'EOS writes MAC addresses as 0050.56ab.cdef.'},
        lldp:{lines:['show lldp neighbors','show lldp neighbors {interface} detail']},
        trunks:{lines:['show interfaces trunk']},
        lagstatus:{lines:['show port-channel summary','show lacp neighbor']},
        stp:{lines:['show spanning-tree vlan {vlan}','show spanning-tree root']},
        addvlan:{lines:['configure','vlan {vlan}','   name {name}','end']},
        access:{lines:['configure','interface {interface}','   description {description}','   switchport mode access','   switchport access vlan {vlan}','   spanning-tree portfast','   no shutdown','end']},
        trunk:{lines:['configure','interface {interface}','   switchport mode trunk','   switchport trunk native vlan {native}','   switchport trunk allowed vlan {allowed}','   no shutdown','end']},
        trunkadd:{lines:['configure','interface {interface}','   switchport trunk allowed vlan add {vlan}','end'],note:'Keep the word add. Without it the command replaces the whole allowed list.',warn:true},
        describe:{lines:['configure','interface {interface}','   description {description}','end']},
        disable:{lines:['configure','interface {interface}','   shutdown','end'],warn:true,note:'Check this is not an MLAG peer link or your management path first.'},
        enable:{lines:['configure','interface {interface}','   no shutdown','end']},
        lag:{lines:['configure','interface {member1}','   channel-group {lag} mode active','interface {member2}','   channel-group {lag} mode active','interface Port-Channel{lag}','   switchport mode trunk','   switchport trunk allowed vlan {allowed}','end']},
        clear:{lines:['clear counters {interface}']},
        arp:{lines:['show ip arp','show ip arp {ip}']},
        routes:{lines:['show ip route','show ip route {target}']},
        svi:{lines:['configure','interface Vlan{vlan}','   ip address {ip}/{prefix}','   no shutdown','end'],note:'Routing between VLANs also needs ip routing in global configuration.'},
        ping:{lines:['ping {target}','traceroute {target}'],note:'Add vrf MGMT, or the VRF your management port uses, to test from that VRF.'},
        evpn:{lines:['show vxlan vtep','show vxlan vni','show bgp evpn summary','show vxlan address-table']},
        save:{lines:['copy running-config startup-config'],note:'write memory does the same.'},
        firmware:{lines:['show version','show boot-config','dir flash:']}
      }
    },
    junos:{
      examples:{interface:'ge-0/0/10',member1:'xe-0/2/0',member2:'xe-0/2/1',mac:'00:50:56:ab:cd:ef',lag:'0',name:'users'},
      mode:'configure enters configuration mode. Nothing takes effect until commit. Run commit check first, and commit confirmed to roll back automatically if you lose access.',
      docs:['Junos CLI reference','https://www.juniper.net/documentation/'],
      tasks:{
        version:{lines:['show version','show system uptime']},
        interfaces:{lines:['show interfaces terse']},
        interface:{lines:['show interfaces {interface} extensive']},
        running:{lines:['show configuration interfaces {interface}']},
        logs:{lines:['show log messages | match {filter} | last 50']},
        environment:{lines:['show chassis environment','show chassis alarms']},
        transceiver:{lines:['show interfaces diagnostics optics {interface}']},
        poe:{lines:['show poe interface','show poe controller']},
        vlans:{lines:['show vlans']},
        mac:{lines:['show ethernet-switching table | match {mac}','show ethernet-switching table interface {interface}'],note:'Junos writes MAC addresses as 00:50:56:ab:cd:ef. These are the ELS commands used on EX2300, EX3400, EX4300 and newer.'},
        lldp:{lines:['show lldp neighbors','show lldp neighbors interface {interface}']},
        trunks:{lines:['show ethernet-switching interface {interface}']},
        lagstatus:{lines:['show lacp interfaces','show interfaces terse ae*']},
        stp:{lines:['show spanning-tree bridge','show spanning-tree interface']},
        addvlan:{lines:['configure','set vlans {name} vlan-id {vlan}','commit check','commit'],note:'Junos VLANs need a name.'},
        access:{lines:['configure','set interfaces {interface} description "{description}"','set interfaces {interface} unit 0 family ethernet-switching interface-mode access','set interfaces {interface} unit 0 family ethernet-switching vlan members {vlan}','commit check','commit'],note:'vlan members accepts the VLAN name or its ID. Edge ports are set under protocols rstp interface {interface} edge.'},
        trunk:{lines:['configure','set interfaces {interface} unit 0 family ethernet-switching interface-mode trunk','set interfaces {interface} unit 0 family ethernet-switching vlan members [ {allowed} ]','set interfaces {interface} native-vlan-id {native}','commit check','commit'],note:'Separate VLANs with spaces inside the brackets. The native VLAN must also be in vlan members.'},
        trunkadd:{lines:['configure','set interfaces {interface} unit 0 family ethernet-switching vlan members {vlan}','commit check','commit'],note:'set adds to the member list. delete removes one entry.'},
        describe:{lines:['configure','set interfaces {interface} description "{description}"','commit']},
        disable:{lines:['configure','set interfaces {interface} disable','commit confirmed 5','commit'],warn:true,note:'commit confirmed rolls back after 5 minutes unless you commit again.'},
        enable:{lines:['configure','delete interfaces {interface} disable','commit']},
        lag:{lines:['configure','set chassis aggregated-devices ethernet device-count 4','set interfaces {member1} ether-options 802.3ad ae{lag}','set interfaces {member2} ether-options 802.3ad ae{lag}','set interfaces ae{lag} aggregated-ether-options lacp active','set interfaces ae{lag} unit 0 family ethernet-switching interface-mode trunk','set interfaces ae{lag} unit 0 family ethernet-switching vlan members [ {allowed} ]','commit check','commit'],note:'device-count must be higher than the highest ae number in use. Member ports must have no unit configuration of their own.'},
        clear:{lines:['clear interfaces statistics {interface}']},
        arp:{lines:['show arp no-resolve','show arp no-resolve hostname {ip}']},
        routes:{lines:['show route','show route {target}']},
        svi:{lines:['configure','set interfaces irb unit {vlan} family inet address {ip}/{prefix}','set vlans {name} l3-interface irb.{vlan}','commit check','commit'],note:'Using the VLAN ID as the irb unit number keeps them easy to match.'},
        ping:{lines:['ping {target} count 5','traceroute {target}'],note:'Add routing-instance mgmt_junos to test from the management port.'},
        evpn:{lines:['show ethernet-switching vxlan-tunnel-end-point remote','show evpn database','show bgp summary'],note:'Remote VTEPs appear once EVPN routes arrive from the overlay peers.'},
        save:{lines:['commit check','commit confirmed 5','commit','rollback 1'],note:'commit saves and applies. commit confirmed rolls back after 5 minutes unless confirmed. rollback 1 loads the previous commit and needs another commit to apply it.'},
        firmware:{lines:['show version','show system storage','show system snapshot media internal'],note:'Plan upgrades from the Firmware page so they run as reviewed rehearsals.'}
      }
    },
    os10:{
      examples:{interface:'ethernet1/1/10',member1:'ethernet1/1/47',member2:'ethernet1/1/48',mac:'00:50:56:ab:cd:ef',lag:'10'},
      mode:'configure terminal enters configuration mode and end leaves it. OS10 creates a VLAN with interface vlan.',
      docs:['SmartFabric OS10 user guide','https://www.dell.com/support/manuals/en-us/smartfabric-os10-emp-partner/smartfabric-os-user-guide-10-5-4'],
      tasks:{
        version:{lines:['show version']},
        interfaces:{lines:['show interface status','show ip interface brief']},
        interface:{lines:['show interface {interface}']},
        running:{lines:['show running-configuration interface {interface}']},
        logs:{lines:['show logging log-file | grep {filter}']},
        environment:{lines:['show environment']},
        transceiver:{lines:['show inventory media']},
        poe:{none:'OS10 data center switches do not supply PoE.'},
        vlans:{lines:['show vlan']},
        mac:{lines:['show mac address-table address {mac}','show mac address-table interface {interface}'],note:'OS10 writes MAC addresses as 00:50:56:ab:cd:ef.'},
        lldp:{lines:['show lldp neighbors','show lldp neighbors interface {interface} detail']},
        trunks:{lines:['show interface status','show vlan'],note:'Mode T in show interface status marks a trunk. show vlan lists tagged (T) and untagged (A) members.'},
        lagstatus:{lines:['show port-channel summary','show lacp port-channel']},
        stp:{lines:['show spanning-tree vlan {vlan}','show spanning-tree active']},
        addvlan:{lines:['configure terminal','interface vlan {vlan}',' description {name}','end'],note:'OS10 does not name VLANs. The description holds the name.'},
        access:{lines:['configure terminal','interface {interface}',' description {description}',' switchport mode access',' switchport access vlan {vlan}',' spanning-tree port type edge',' no shutdown','end']},
        trunk:{lines:['configure terminal','interface {interface}',' switchport mode trunk',' switchport access vlan {native}',' switchport trunk allowed vlan {allowed}',' no shutdown','end'],note:'OS10 has no native VLAN keyword. switchport access vlan sets the untagged VLAN on a trunk.'},
        trunkadd:{lines:['configure terminal','interface {interface}',' switchport trunk allowed vlan {vlan}','end'],note:'Adds to the tagged list. no switchport trunk allowed vlan removes one VLAN.'},
        describe:{lines:['configure terminal','interface {interface}',' description {description}','end']},
        disable:{lines:['configure terminal','interface {interface}',' shutdown','end'],warn:true,note:'Check this is not a VLT interconnect or your management path first.'},
        enable:{lines:['configure terminal','interface {interface}',' no shutdown','end']},
        lag:{lines:['configure terminal','interface port-channel {lag}',' switchport mode trunk',' switchport trunk allowed vlan {allowed}',' no shutdown','interface {member1}',' channel-group {lag} mode active','interface {member2}',' channel-group {lag} mode active','end']},
        clear:{lines:['clear counters interface {interface}']},
        arp:{lines:['show ip arp','show ip arp {ip}']},
        routes:{lines:['show ip route','show ip route {target}']},
        svi:{lines:['configure terminal','interface vlan {vlan}',' ip address {ip}/{prefix}',' no shutdown','end']},
        ping:{lines:['ping {target}','traceroute {target}'],note:'Prefix with ip vrf management for the management port, for example ip vrf management ping {target}.'},
        evpn:{lines:['show nve vxlan-vni','show nve remote-vtep','show evpn evi','show ip bgp l2vpn evpn summary']},
        save:{lines:['write memory'],note:'copy running-configuration startup-configuration does the same.'},
        firmware:{lines:['show version','show boot detail','show image status']}
      }
    },
    sonic:{
      examples:{interface:'Ethernet40',member1:'Ethernet0',member2:'Ethernet4',mac:'00:50:56:ab:cd:ef',lag:'10'},
      mode:'Community SONiC runs show and config from the Linux shell. config changes need sudo and apply at once. config save writes them to config_db.json. Enterprise SONiC images use sonic-cli, which has its own industry-standard syntax.',
      docs:['SONiC command reference','https://github.com/sonic-net/sonic-utilities/blob/master/doc/Command-Reference.md'],
      tasks:{
        version:{lines:['show version']},
        interfaces:{lines:['show interfaces status','show ip interfaces']},
        interface:{lines:['show interfaces status {interface}','show interfaces counters errors']},
        running:{lines:['show runningconfiguration ports {interface}','show runningconfiguration interfaces']},
        logs:{lines:['show logging --lines 50','show logging | grep {filter}']},
        environment:{lines:['show environment','show platform psustatus','show platform fan']},
        transceiver:{lines:['show interfaces transceiver eeprom --dom {interface}','show interfaces transceiver presence']},
        poe:{none:'SONiC data center switches do not supply PoE.'},
        vlans:{lines:['show vlan brief']},
        mac:{lines:['show mac -a {mac}','show mac -p {interface}']},
        lldp:{lines:['show lldp table','show lldp neighbors {interface}']},
        trunks:{lines:['show vlan brief'],note:'Each member shows tagged or untagged.'},
        lagstatus:{lines:['show interfaces portchannel']},
        stp:{none:'Community SONiC builds usually ship without spanning tree. Check show spanning-tree only if your image includes it.'},
        addvlan:{lines:['sudo config vlan add {vlan}'],note:'Community SONiC VLANs have no name.'},
        access:{lines:['sudo config switchport mode access {interface}','sudo config vlan member add -u {vlan} {interface}'],note:'config switchport needs SONiC 202305 or newer. On older images skip that line. A port with an IP address must have it removed first.'},
        trunk:{lines:['sudo config switchport mode trunk {interface}','sudo config vlan member add -u {native} {interface}','sudo config vlan member add -m {allowed} {interface}'],note:'The VLANs must exist first. -m adds a comma list or range on newer images. On older images run one member add per VLAN.'},
        trunkadd:{lines:['sudo config vlan member add {vlan} {interface}'],note:'Adds the port as a tagged member. config vlan member del removes it.'},
        describe:{none:'Community SONiC has no config command for port descriptions. Set description under PORT in config_db.json, or use sonic-cli on enterprise images.'},
        disable:{lines:['sudo config interface shutdown {interface}'],warn:true,note:'Takes effect at once. Check this is not your management path first.'},
        enable:{lines:['sudo config interface startup {interface}']},
        lag:{lines:['sudo config portchannel add PortChannel{lag}','sudo config portchannel member add PortChannel{lag} {member1}','sudo config portchannel member add PortChannel{lag} {member2}','sudo config vlan member add -m {allowed} PortChannel{lag}'],note:'Names must be PortChannel followed by a number. Member ports must have no IP address or VLAN membership.'},
        clear:{lines:['sonic-clear counters'],note:'Clears counters for every port for your user.'},
        arp:{lines:['show arp','show arp {ip}']},
        routes:{lines:['show ip route','show ip route {target}']},
        svi:{lines:['sudo config interface ip add Vlan{vlan} {ip}/{prefix}']},
        ping:{lines:['ping -c 5 {target}','traceroute {target}']},
        evpn:{lines:['show vxlan tunnel','show vxlan vlanvnimap','show vxlan remotevtep','vtysh -c "show bgp l2vpn evpn summary"'],note:'The BGP view comes from FRR through vtysh.'},
        save:{lines:['sudo config save -y'],note:'Without it, changes are lost at the next reboot or config reload.'},
        firmware:{lines:['show version','sudo sonic-installer list']}
      }
    },
    aoscx:{
      examples:{interface:'1/1/10',member1:'1/1/49',member2:'1/1/50',mac:'00:50:56:ab:cd:ef',lag:'10'},
      mode:'configure terminal enters configuration mode and end leaves it.',
      docs:['AOS-CX CLI reference (VLAN commands)','https://arubanetworking.hpe.com/techdocs/AOS-CX/AOSCX-CLI-Bank/cli_6300-6400/Content/Chp_VLANs/VLAN_cmds/vla-tru-nat.htm'],
      tasks:{
        version:{lines:['show version','show system']},
        interfaces:{lines:['show interface brief','show ip interface brief']},
        interface:{lines:['show interface {interface}']},
        running:{lines:['show running-config interface {interface}']},
        logs:{lines:['show logging -r -n 50','show logging -r | include {filter}'],note:'-r shows newest first and -n limits the count.'},
        environment:{lines:['show environment fan','show environment power-supply','show environment temperature']},
        transceiver:{lines:['show interface transceiver detail']},
        poe:{lines:['show power-over-ethernet','show power-over-ethernet {interface}']},
        vlans:{lines:['show vlan']},
        mac:{lines:['show mac-address-table address {mac}','show mac-address-table port {interface}'],note:'AOS-CX writes MAC addresses as 00:50:56:ab:cd:ef.'},
        lldp:{lines:['show lldp neighbor-info','show lldp neighbor-info {interface}']},
        trunks:{lines:['show vlan port {interface}','show interface brief']},
        lagstatus:{lines:['show lacp aggregates','show lacp interfaces']},
        stp:{lines:['show spanning-tree','show spanning-tree detail']},
        addvlan:{lines:['configure terminal','vlan {vlan}',' name {name}','end']},
        access:{lines:['configure terminal','interface {interface}',' description {description}',' no routing',' vlan access {vlan}',' spanning-tree port-type admin-edge',' no shutdown','end'],note:'no routing makes the port Layer 2. It is the default on 6000 to 6400 series ports.'},
        trunk:{lines:['configure terminal','interface {interface}',' no routing',' vlan trunk native {native}',' vlan trunk allowed {allowed}',' no shutdown','end'],note:'Setting a native VLAN first allows all VLANs. vlan trunk allowed then narrows the list.'},
        trunkadd:{lines:['configure terminal','interface {interface}',' vlan trunk allowed {vlan}','end'],note:'Adds to the allowed list. no vlan trunk allowed removes one VLAN.'},
        describe:{lines:['configure terminal','interface {interface}',' description {description}','end']},
        disable:{lines:['configure terminal','interface {interface}',' shutdown','end'],warn:true,note:'Check this is not a VSX ISL or your management path first.'},
        enable:{lines:['configure terminal','interface {interface}',' no shutdown','end']},
        lag:{lines:['configure terminal','interface lag {lag}',' no shutdown',' no routing',' vlan trunk native {native}',' vlan trunk allowed {allowed}',' lacp mode active','interface {member1}',' no shutdown',' lag {lag}','interface {member2}',' no shutdown',' lag {lag}','end']},
        clear:{lines:['clear interface {interface} statistics'],note:'Clears the counters for your session only. clear interface statistics global clears them for everyone.'},
        arp:{lines:['show arp','show arp all-vrfs']},
        routes:{lines:['show ip route','show ip route {target}']},
        svi:{lines:['configure terminal','interface vlan {vlan}',' ip address {ip}/{prefix}',' no shutdown','end']},
        ping:{lines:['ping {target}','traceroute {target}'],note:'Add vrf mgmt to test from the management port.'},
        evpn:{lines:['show interface vxlan 1','show evpn evi','show bgp l2vpn evpn summary']},
        save:{lines:['write memory'],note:'copy running-config startup-config does the same.'},
        firmware:{lines:['show version','show images','show boot-history']}
      }
    },
    aoss:{
      examples:{interface:'10',member1:'47',member2:'48',mac:'005056-abcdef',lag:'1'},
      mode:'configure enters configuration mode. AOS-S assigns ports to VLANs from the VLAN, not the port.',
      docs:['ArubaOS-Switch management and configuration guides','https://www.arubanetworks.com/techdocs/'],
      tasks:{
        version:{lines:['show version','show system']},
        interfaces:{lines:['show interfaces brief']},
        interface:{lines:['show interfaces {interface}']},
        running:{lines:['show running-config interface {interface}']},
        logs:{lines:['show logging -r','show logging -r {filter}'],note:'-r shows newest first. A word after the options filters the log.'},
        environment:{lines:['show system temperature','show system fans','show system power-supply']},
        transceiver:{lines:['show interfaces transceiver detail']},
        poe:{lines:['show power-over-ethernet brief','show power-over-ethernet {interface}']},
        vlans:{lines:['show vlans','show vlans {vlan}']},
        mac:{lines:['show mac-address {mac}','show mac-address {interface}'],note:'AOS-S writes MAC addresses as 005056-abcdef.'},
        lldp:{lines:['show lldp info remote-device','show lldp info remote-device {interface}']},
        trunks:{lines:['show vlans ports {interface} detail'],note:'AOS-S calls tagged ports tagged, not trunk. A trunk in AOS-S means a link aggregation.'},
        lagstatus:{lines:['show trunks','show lacp']},
        stp:{lines:['show spanning-tree']},
        addvlan:{lines:['configure','vlan {vlan}',' name "{name}"',' exit','exit']},
        access:{lines:['configure','vlan {vlan} untagged {interface}','interface {interface} name "{description}"','spanning-tree {interface} admin-edge-port','interface {interface} enable','exit'],note:'Adding a port as untagged in one VLAN removes it as untagged from its old VLAN.'},
        trunk:{lines:['configure','vlan {native} untagged {interface}','vlan {vlan} tagged {interface}','interface {interface} enable','exit'],note:'Repeat the tagged line for each VLAN to carry.'},
        trunkadd:{lines:['configure','vlan {vlan} tagged {interface}','exit']},
        describe:{lines:['configure','interface {interface} name "{description}"','exit']},
        disable:{lines:['configure','interface {interface} disable','exit'],warn:true,note:'Check this is not your management path first.'},
        enable:{lines:['configure','interface {interface} enable','exit']},
        lag:{lines:['configure','trunk {member1},{member2} trk{lag} lacp','vlan {vlan} tagged trk{lag}','exit'],note:'In AOS-S a trunk is a link aggregation. After joining, assign VLANs to trk{lag}, not the member ports.'},
        clear:{lines:['clear statistics {interface}']},
        arp:{lines:['show arp']},
        routes:{lines:['show ip route']},
        svi:{lines:['configure','vlan {vlan} ip address {ip}/{prefix}','exit'],note:'Routing between VLANs also needs ip routing.'},
        ping:{lines:['ping {target}','traceroute {target}']},
        evpn:{none:'AOS-S does not run VXLAN EVPN. Carry the VLAN to it on a trunk from a VTEP.'},
        save:{lines:['write memory']},
        firmware:{lines:['show version','show flash']}
      }
    },
    unifi:{
      examples:{interface:'Port 10',mac:'00:50:56:ab:cd:ef'},
      mode:'UniFi switches are configured through their controller, not the CLI. Configure on a port and VLANs on the switch do that from Stratum. Changes made over SSH are lost at the next provision or restart. Labels below follow UniFi Network 9.',
      docs:['UniFi Help Center','https://help.ui.com/'],
      tasks:{
        version:{lines:['info'],ui:['UniFi Devices, select the switch, Overview shows model, firmware and uptime.'],note:'info runs in a device SSH session with the device SSH credentials from Settings, System.'},
        interfaces:{ui:['UniFi Devices, select the switch, Ports shows link state, speed and PoE for every port.']},
        interface:{ui:['UniFi Devices, select the switch, Ports, select the port for counters, errors and the connected client.']},
        running:{ui:['UniFi Devices, select the switch, Port Manager, select the port to see its profile and VLANs.']},
        logs:{ui:['Settings, System, Logs, or the switch Insights panel.']},
        environment:{ui:['UniFi Devices, select the switch, Overview shows temperature, fan and PoE budget.']},
        transceiver:{ui:['UniFi Devices, select the switch, Ports, select the SFP port for module and light levels.']},
        poe:{ui:['UniFi Devices, select the switch, Ports. The PoE column shows draw per port.']},
        vlans:{ui:['Settings, Networks lists every network and its VLAN ID.']},
        mac:{ui:['Client Devices, search for the MAC. The client panel names the switch and port.']},
        lldp:{ui:['UniFi Devices, select the switch, Ports. Uplinks and other UniFi devices are named on their port.']},
        trunks:{ui:['UniFi Devices, select the switch, Port Manager. Tagged VLAN Management shows which VLANs each port carries.']},
        lagstatus:{ui:['UniFi Devices, select the switch, Port Manager. Aggregated ports appear as one group.']},
        stp:{ui:['UniFi Devices, select the switch, Settings, Spanning Tree shows the mode and bridge priority.']},
        addvlan:{change:true,ui:['Settings, Networks, New Virtual Network.','Enter the name, set VLAN ID to {vlan}, and save.']},
        access:{ui:['UniFi Devices, select the switch, Port Manager, select {interface}.','Set Native VLAN / Network to the VLAN {vlan} network and Tagged VLAN Management to Block All.','Apply Changes.']},
        trunk:{ui:['UniFi Devices, select the switch, Port Manager, select {interface}.','Set Native VLAN / Network, then Tagged VLAN Management to Allow All or Custom with the networks to carry.','Apply Changes.']},
        trunkadd:{ui:['UniFi Devices, select the switch, Port Manager, select {interface}.','Under Tagged VLAN Management choose Custom and add the VLAN {vlan} network.','Apply Changes.']},
        describe:{ui:['UniFi Devices, select the switch, Port Manager, select {interface} and edit its name.']},
        disable:{ui:['UniFi Devices, select the switch, Port Manager, select {interface}.','Turn the port off (Disabled) and Apply Changes.']},
        enable:{ui:['UniFi Devices, select the switch, Port Manager, select {interface}.','Turn the port back on and Apply Changes.']},
        lag:{ui:['UniFi Devices, select the switch, Port Manager, select the first port.','Choose Link Aggregation, pick the neighbouring ports and Apply Changes.']},
        clear:{none:'UniFi Network does not offer a counter reset per port.'},
        arp:{ui:['ARP is held by the UniFi gateway. Client Devices shows IP and MAC pairs.']},
        routes:{ui:['Routing is on the UniFi gateway. Settings, Routing lists static routes.']},
        svi:{ui:['A Layer 3 UniFi switch: Settings, Networks, select the network, set Router to the switch and enter the gateway IP.']},
        ping:{ui:['UniFi Devices, select the device, Settings, Debug or Tools offers a ping test from that device.']},
        evpn:{none:'UniFi switches do not run VXLAN EVPN.'},
        save:{ui:['Changes save and provision automatically when you Apply Changes.']},
        firmware:{ui:['UniFi Devices, select the switch. An Update badge shows when new firmware is available.']}
      }
    }
  };
  // UniFi switches and consoles share one entry. Catalyst 9800 has no switching tasks.
  const alias={'unifi-device':'unifi'};
  const order=['iosxe','ios','nxos','eos','junos','os10','sonic','aoscx','aoss','unifi'];
  const label=key=>platforms[key]||key;
  const normalize=key=>{const k=alias[key]||key;return Object.hasOwn(library,k)?k:''};

  const valuesKey='stratum.commandValues';
  let values={};
  try{values=JSON.parse(sessionStorage.getItem(valuesKey)||'{}')||{}}catch{values={}}
  const state={platform:'',query:'',category:''};

  const placeholders=entry=>{
    const text=[...(entry.lines||[]),...(entry.ui||[]),entry.note||''].join('\n');
    return [...new Set([...text.matchAll(/\{(\w+)\}/g)].map(m=>m[1]))];
  };
  const slotValue=key=>derived[key]?derived[key](values):(values[key]||'').trim();
  const slotName=key=>key==='mask'?'mask':(fields[key]?.label||key).toLowerCase();
  // Escape first, then fill slots so typed values can never inject markup.
  const fillHtml=line=>esc(line).replace(/\{(\w+)\}/g,(_,key)=>{
    const value=slotValue(key);
    return value?`<span class="cmd-filled">${esc(value)}</span>`:`<mark>&lt;${esc(slotName(key))}&gt;</mark>`;
  });
  const fillText=line=>line.replace(/\{(\w+)\}/g,(_,key)=>slotValue(key)||`<${slotName(key)}>`);
  const missing=entry=>placeholders(entry).filter(key=>!slotValue(key));

  function defaultPlatform(){
    const counts=new Map();
    for(const d of scoped()){const k=normalize(d.platform);if(k)counts.set(k,(counts.get(k)||0)+1)}
    return [...counts].sort((a,b)=>b[1]-a[1])[0]?.[0]||'iosxe';
  }
  function siteCounts(){
    const counts=new Map();
    for(const d of scoped()){const k=normalize(d.platform);if(k)counts.set(k,(counts.get(k)||0)+1)}
    return counts;
  }
  function matches(task,entry){
    const q=state.query.trim().toLowerCase();
    if(state.category&&task.cat!==state.category)return false;
    if(!q)return true;
    const hay=[task.title,task.words,categories[task.cat],...(entry.lines||[]),...(entry.ui||[]),entry.note||''].join(' ').toLowerCase();
    return q.split(/\s+/).every(word=>hay.includes(word));
  }
  function kindBadge(task,entry){
    if(entry.none)return '<span class="cmd-kind none">Not available</span>';
    if(entry.ui&&!entry.lines)return '<span class="cmd-kind ui">In UniFi Network</span>';
    if(task.save)return '<span class="cmd-kind save">Saves</span>';
    if(task.change||entry.change)return `<span class="cmd-kind change">${task.id==='disable'?'Disruptive':entry.warn?'Use care':'Changes config'}</span>`;
    return '<span class="cmd-kind show">Read only</span>';
  }
  function taskHtml(task,entry,options){
    const lines=entry.lines||[];
    const typing=options.type?lines.map((line,i)=>`<li><code>${fillHtml(line)}</code><button class="cmd-type" data-line="${i}" aria-label="Type ${esc(fillText(line).trim())}">Type</button></li>`).join(''):'';
    const block=lines.length?(options.type?`<ol class="cmd-lines">${typing}</ol>`:
      `<div class="cmd-code"><pre>${lines.map(fillHtml).join('\n')}</pre><button class="cmd-copy" data-copy="${esc(task.id)}" aria-label="Copy ${esc(task.title)} commands">${icon('copy')}Copy</button></div>`):'';
    const steps=entry.ui?`<ol class="cmd-ui">${entry.ui.map(step=>`<li>${fillHtml(step)}</li>`).join('')}</ol>`:'';
    const gaps=lines.length?missing({lines}).length:0;
    return `<article class="cmd-task${entry.warn?' cmd-warn':''}" data-task="${esc(task.id)}">
      <div class="cmd-head"><b>${esc(task.title)}</b>${kindBadge(task,entry)}</div>
      ${entry.none?`<p>${esc(entry.none)}</p>`:block+steps}
      ${entry.note?`<p class="cmd-note">${fillHtml(entry.note)}</p>`:''}
      ${gaps&&!options.type?`<small class="cmd-gap">${gaps===1?'1 value':gaps+' values'} to fill in before running</small>`:''}
    </article>`;
  }
  function fieldsHtml(platform){
    const used=new Set();
    for(const entry of Object.values(library[platform].tasks))for(const key of placeholders(entry))if(fields[key])used.add(key);
    if(Object.values(library[platform].tasks).some(entry=>placeholders(entry).includes('mask')))used.add('prefix');
    const examples=library[platform].examples||{};
    return Object.entries(fields).filter(([key])=>used.has(key)).map(([key,f])=>
      `<label>${esc(f.label)}<input data-slot="${key}" value="${esc(values[key]||'')}" placeholder="${esc(examples[key]||f.example||'')}" autocomplete="off" spellcheck="false" maxlength="120"></label>`).join('');
  }
  function listHtml(platform,options){
    const entries=library[platform].tasks;
    const shown=tasks.filter(task=>entries[task.id]&&matches(task,entries[task.id]));
    if(!shown.length)return `<p class="cmd-empty">No ${esc(label(platform))} tasks match “${esc(state.query)}”.</p>`;
    if(options.type)return shown.map(task=>taskHtml(task,entries[task.id],options)).join('');
    return Object.entries(categories).map(([cat,name])=>{
      const group=shown.filter(task=>task.cat===cat);
      return group.length?`<h2>${esc(name)}</h2><div class="cmd-grid">${group.map(task=>taskHtml(task,entries[task.id],options)).join('')}</div>`:'';
    }).join('');
  }
  async function copy(button,text){
    const done=label=>{button.lastChild.textContent=label;setTimeout(()=>{if(button.isConnected)button.lastChild.textContent='Copy'},1600)};
    try{await navigator.clipboard.writeText(text);done('Copied')}
    catch{
      const pre=button.parentElement.querySelector('pre');
      getSelection().selectAllChildren(pre);
      done('Press Ctrl+C');
    }
  }
  function wire(root,platform,options,refresh){
    for(const input of root.querySelectorAll('[data-slot]'))input.oninput=()=>{
      values[input.dataset.slot]=input.value;
      try{sessionStorage.setItem(valuesKey,JSON.stringify(values))}catch{}
      refresh();
    };
    const list=root.querySelector('.cmd-list');
    list.onclick=event=>{
      const button=event.target.closest('button');
      if(!button)return;
      const id=button.closest('[data-task]')?.dataset.task;
      const entry=library[platform].tasks[id];
      if(!entry)return;
      if(button.dataset.copy)copy(button,entry.lines.map(fillText).join('\n'));
      const task=tasks.find(t=>t.id===id);
      if(button.dataset.line)options.type(fillText(entry.lines[Number(button.dataset.line)]).trim(),!!(task.change||task.save||entry.change));
    };
  }

  // Full page under Operations.
  // The route names the platform when the page opens from a link or history. Choices made
  // on the page, or from a device, set it directly and the route follows.
  let routeSkip=false;
  function page(root,force=false){
    const routed=normalize(readRoute().platform);
    if(routed&&!routeSkip&&!force)state.platform=routed;
    routeSkip=false;
    if(!state.platform)state.platform=defaultPlatform();
    const platform=state.platform, counts=siteCounts();
    // Polling re-renders operations pages every few seconds. Keep the page, and its focus, unless something it shows changed.
    const key=JSON.stringify([platform,[...counts]]);
    if(!force&&root.dataset.commands===key&&root.querySelector('.cmd-page'))return;
    root.dataset.commands=key;
    const option=key=>`<option value="${key}" ${key===platform?'selected':''}>${esc(label(key))}${counts.get(key)?' · '+counts.get(key)+' in scope':''}</option>`;
    const here=order.filter(k=>counts.has(k)), rest=order.filter(k=>!counts.has(k));
    const info=library[platform];
    root.innerHTML=`<div class="cmd-page">
      <div class="cmd-top">
        <label class="cmd-platform">Platform<select id="cmd-platform">${here.length?`<optgroup label="In this scope">${here.map(option).join('')}</optgroup><optgroup label="Other platforms">${rest.map(option).join('')}</optgroup>`:order.map(option).join('')}</select></label>
        <div class="field filter cmd-search">${icon('search')}<input type="search" id="cmd-search" aria-label="Search commands" placeholder="Search tasks, such as trunk, mac or save" value="${esc(state.query)}"></div>
      </div>
      <div class="cmd-cats" role="group" aria-label="Task categories">${[['','All'],...Object.entries(categories)].map(([key,name])=>`<button data-cat="${key}" aria-pressed="${state.category===key}">${esc(name)}</button>`).join('')}</div>
      <p class="cmd-mode">${icon('console')}<span>${esc(info.mode)} <a href="${esc(info.docs[1])}" target="_blank" rel="noopener noreferrer">${esc(info.docs[0])}</a></span></p>
      <details class="cmd-values" open><summary>Fill-in values <small>Every command below updates as you type. Values stay in this browser tab.</small></summary>
        <div class="cmd-fields">${fieldsHtml(platform)}</div>
        <button id="cmd-reset" type="button">Clear values</button>
      </details>
      <p class="cmd-safety">${icon('shield')}<span>Reference only. Stratum never runs these commands. Review each change and use Wizards for planned, reversible changes.</span></p>
      <div class="cmd-list" aria-live="polite">${listHtml(platform,{})}</div>
    </div>`;
        const list=root.querySelector('.cmd-list');
    const refresh=()=>{list.innerHTML=listHtml(platform,{});};
    wire(root,platform,{},refresh);
    $('cmd-platform').onchange=event=>{state.platform=event.target.value;page(root,true);writeRoute()};
    $('cmd-search').oninput=event=>{state.query=event.target.value;refresh()};
    for(const b of root.querySelectorAll('[data-cat]'))b.onclick=()=>{
      state.category=b.dataset.cat;
      for(const other of root.querySelectorAll('[data-cat]'))other.setAttribute('aria-pressed',String(other===b));
      refresh();
    };
    $('cmd-reset').onclick=()=>{values={};try{sessionStorage.removeItem(valuesKey)}catch{};page(root,true)};
  }
  // Compact list inside the SSH terminal. Type pastes one line without Enter.
  function terminal(root,devicePlatform,options){
    const platform=normalize(devicePlatform)||'iosxe';
    const draw=()=>{
      root.innerHTML=`<div class="cmd-term-head"><b>${esc(label(platform))} commands</b>
        <div class="field filter">${icon('search')}<input type="search" aria-label="Search commands" placeholder="Search tasks" value="${esc(state.query)}"></div>
        <a href="#/commands?platform=${encodeURIComponent(platform)}" data-open>Open full guide</a></div>
        <details class="cmd-values"><summary>Fill-in values</summary><div class="cmd-fields">${fieldsHtml(platform)}</div></details>
        <p class="cmd-note">Type pastes one line into the session without pressing Enter. Read it on the prompt, then press Enter yourself.</p>
        <div class="cmd-list">${listHtml(platform,options)}</div>`;
            const list=root.querySelector('.cmd-list');
      const refresh=()=>{list.innerHTML=listHtml(platform,options);};
      wire(root,platform,options,refresh);
      root.querySelector('input[type=search]').oninput=event=>{state.query=event.target.value;refresh()};
      root.querySelector('[data-open]').onclick=event=>{event.preventDefault();open(platform)};
    };
    draw();
  }
  function open(platform){
    const key=normalize(platform);
    if(key)state.platform=key;
    state.category='';
    routeSkip=true;
    if($('detail').open)$('detail').close();
    const root=$('operations-view');
    delete root.dataset.commands;
    navigate('commands');
  }
  return {page,terminal,open,current:()=>state.platform,supports:key=>!!normalize(key),library,tasks};
})();

operationsPages.commands=async root=>commandHelper.page(root);
