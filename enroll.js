'use strict';

// One wizard for every device: choose what it is, its vendor and platform, then the
// connection. The platform key is also the poller's driver key.
const enroll = (() => {
  const SNMP_SWITCH='Any switch that answers SNMP: Stratum reads its name, model, serial, software version, ports with link state, speed, traffic and VLAN, trunks, LLDP neighbors and learned MACs from standard MIBs. Create a read-only SNMPv3 user (authentication and AES privacy) and allow SNMP from the Stratum Relay. Backups, ACLs, routing and Stratum ChangeGuard need the vendor API, so prefer that platform when the switch has one.';
  const UPS_CARD='The UPS needs a network management card. Stratum reads its battery state, charge, runtime, load, input and output power, temperature, self-test result and alarms over SNMP every poll. It never switches the UPS, its outlets or a self-test. Create a read-only SNMPv3 user (SHA authentication and AES privacy), or use SNMPv2c with a read-only community on cards that offer nothing else.';
  const profiles={
    nxos:{vendor:'cisco',name:'Cisco Nexus',os:'NX-OS',protocol:'NX-API',example:'dc1-leaf-01',
      requirement:'Enable NX-API over HTTPS with read access to version and interface status.'},
    iosxe:{vendor:'cisco',name:'Cisco Catalyst',os:'IOS XE',protocol:'RESTCONF',example:'campus-sw-01',
      requirement:'Enable RESTCONF with read access to the IOS XE inventory and interface models.'},
    ios:{vendor:'cisco',name:'Cisco Catalyst',os:'Classic IOS',protocol:'SSH',example:'access-sw-01',
      requirement:'Pin the switch host key on the worker. Use an account that supports read-only SSH exec without paging.'},
    cbs:{vendor:'cisco',name:'Cisco Business',os:'CBS250 and CBS350',protocol:'SSH',example:'office-sw-01',
      requirement:'On the switch, turn on SSH with ip ssh server and, for sign-in within SSH, ip ssh password-auth. Use an account with privilege level 15: a lower level still shows ports, neighbors and learned MACs, but not VLANs, descriptions or configuration backups, and it cannot change ports. Test connection shows the SSH key to confirm. For traffic charts, or for a Cisco Business 220, choose the SNMP entry.'},
    eos:{vendor:'arista',name:'Arista Networks',os:'EOS',protocol:'eAPI',example:'dc1-spine-01',
      requirement:'Enable eAPI over HTTPS. Allow read-only JSON requests for version and interface status.'},
    sonic:{vendor:'sonic',name:'SONiC',os:'OpenConfig',protocol:'RESTCONF',example:'rack-sw-01',
      requirement:'Use a distribution with OpenConfig system and interface models over RESTCONF and HTTP Basic authentication.'},
    junos:{vendor:'juniper',name:'Juniper Networks',os:'Junos OS',protocol:'REST API',port:3443,example:'campus-ex-01',
      requirement:'Enable the Junos REST API over HTTPS on port 3443 with a trusted certificate. Use a read-only login class.'},
    os10:{vendor:'dell',name:'Dell PowerSwitch',os:'SmartFabric OS10',protocol:'RESTCONF',example:'dc1-leaf-dell-01',
      requirement:'Enable RESTCONF with rest api restconf and a trusted HTTPS certificate. Use a sysadmin or netoperator account.'},
    aoscx:{vendor:'aruba',name:'HPE Aruba Networking',os:'AOS-CX',protocol:'REST API',example:'campus-cx-01',
      requirement:'Enable the REST API on the management VRF with https-server vrf mgmt. Keep the default read-only access mode and use an operator account.'},
    aoss:{vendor:'aruba',name:'HPE Aruba Networking',os:'AOS-S (ProCurve)',protocol:'REST API',example:'access-ps-01',
      requirement:'Enable web-management ssl and rest-interface. An operator account reads status, ports, LLDP and MACs. ARP and config backups need a manager account.'},
    unifi:{vendor:'ubiquiti',kind:'both',name:'Ubiquiti UniFi',os:'UniFi Network',protocol:'Network API',example:'lake-house',
      requirement:'Use the UniFi OS console\'s management IP (UniFi Network 9.0 or later; 10.0 or later for SSIDs, WAN names and backups). '+
        'Create an API key in UniFi Network under Settings, Control Plane, Integrations. Enter the UniFi site name, default for a single-site console, or all. '+
        'Test connection shows the console certificate to confirm. Stratum reads, and only restarts or power-cycles PoE from approved plans when device writes are on.'},
    // Opens its own walkthrough (unifi_hosted.js): sign in, then match UniFi sites to Stratum sites.
    unifihosted:{vendor:'ubiquiti',kind:'both',guided:true,name:'UniFi hosted or cloud controller',os:'unifi.ui.com, a hosting provider or your own server',protocol:'Guided setup',example:'',
      requirement:''},
    aos8:{vendor:'aruba',kind:'controller',name:'Aruba Mobility',os:'ArubaOS 8',protocol:'JSON API',port:4343,example:'campus-mc-01',
      requirement:'Allow read-only SSID profile access on the local controller node. AP and client telemetry are unavailable.'},
    // Opens its own walkthrough (fortigate_setup.js): one API key, and Stratum sets up the rest.
    fortigateauto:{vendor:'fortinet',kind:'firewall',guided:true,sites:true,name:'FortiGate, set up by Stratum',os:'recommended',protocol:'Guided setup',steps:'One API key. Stratum turns on SNMP, logs and blocking',example:'',
      requirement:''},
    fortigate:{vendor:'fortinet',kind:'firewall',name:'FortiGate, set up by hand',os:'FortiOS',protocol:'SNMP',port:161,example:'edge-fw-01',
      requirement:'Create a read-only SNMPv3 user on the FortiGate (System, SNMP: security level Authentication and Private, SHA-256 and AES, queries enabled) and tick SNMP under Administrative Access on the interface that faces the Stratum Relay. Create the API key under System, Administrators, REST API Admin. The last step has the syslog commands.'},
    asa:{vendor:'cisco',kind:'firewall',name:'Cisco Secure Firewall ASA',os:'ASA',protocol:'SNMP',port:161,example:'edge-asa-01',
      requirement:'On the ASA: snmp-server group stratum v3 priv, snmp-server user stratum stratum v3 auth sha256 (authentication password) priv aes 128 (privacy password), and snmp-server host (interface) (Stratum Relay address) poll version 3 stratum. Use the address of the interface that faces the Stratum Relay. Stratum only reads: CPU, memory, connections, failover state, interfaces and every site-to-site VPN tunnel.'},
    ftd:{vendor:'cisco',kind:'firewall',name:'Cisco Secure Firewall Threat Defense',os:'FTD (Firepower)',protocol:'SNMP',port:161,example:'edge-ftd-01',
      requirement:'In the management center: Devices, Platform Settings, SNMP: enable SNMP servers, add an SNMPv3 user (security level Priv, SHA-256 and AES-128) and a host entry for the Stratum Relay with Poll ticked, on the interface that faces it. Stratum only reads: CPU, memory, connections, failover state, interfaces and site-to-site VPN tunnels.'},
    panos:{vendor:'paloalto',kind:'firewall',name:'Palo Alto Networks',os:'PAN-OS',protocol:'SNMP',port:161,example:'edge-pa-01',
      requirement:'Device, Setup, Operations, SNMP Setup: version V3 with a view on .1 (or .1.3.6.1) and a user with SHA-256 authentication and AES-128 privacy. Add SNMP to the interface management profile on the interface that faces the Stratum Relay, and permit the Stratum Relay address. Stratum only reads: data-plane CPU, sessions, GlobalProtect users, HA state, interfaces and tunnel.N interfaces as VPN tunnels.'},
    // Opens its own walkthrough (watchguard_setup.js): the admin sign-in once, and Stratum does the rest.
    watchguardauto:{vendor:'watchguard',kind:'firewall',guided:true,sites:true,name:'WatchGuard Firebox, set up by Stratum',os:'recommended',protocol:'Guided setup',steps:'The admin sign-in once, Stratum does the rest',example:'',
      requirement:''},
    watchguard:{vendor:'watchguard',kind:'firewall',name:'WatchGuard Firebox, set up by hand',os:'Fireware',protocol:'SNMP',port:161,example:'edge-firebox-01',
      requirement:'System, SNMP: version v3 with authentication protocol SHA1 and privacy protocol DES, the strongest a Firebox offers. Add an SNMP packet filter policy from the Stratum Relay to Firebox. Stratum only reads: CPU, connections, interfaces and every active branch office VPN tunnel.'},
    sonicwall:{vendor:'sonicwall',kind:'firewall',name:'SonicWall',os:'SonicOS',protocol:'SNMP',port:161,example:'edge-sonicwall-01',
      requirement:'Device, Settings, SNMP: enable SNMP, then Configure, User/Group: add an SNMPv3 user with SHA authentication and AES privacy (choose SHA-1 under Authentication protocol in the next step if SonicOS offers no SHA-256). Tick SNMP under the management services of the interface that faces the Stratum Relay. Stratum only reads: CPU, memory, connections, interfaces, routes and active VPN tunnels.'},
    sophos:{vendor:'sophos',kind:'firewall',name:'Sophos Firewall',os:'SFOS (XG and XGS)',protocol:'SNMP',port:161,example:'edge-sophos-01',
      requirement:'Administration, SNMP: enable the agent and add an SNMPv3 user with SHA-256 (or SHA-512) authentication and AES privacy, with the Stratum Relay as an accepted host. Tick SNMP for the zone that faces the Stratum Relay under Administration, Device access. Stratum only reads: memory, disk, interfaces, routes and each IPsec connection as up or down.'},
    checkpoint:{vendor:'checkpoint',kind:'firewall',name:'Check Point Quantum',os:'Gaia',protocol:'SNMP',port:161,example:'edge-cp-01',
      requirement:'Gaia Portal, System Management, SNMP: enable the SNMP agent, version v3-Only, and add a USM user with SHA-256 authentication and AES privacy (read-only). Allow SNMP from the Stratum Relay in the security policy. Stratum only reads: CPU, memory, connections, interfaces, routes and the VPN tunnel table.'},
    srx:{vendor:'juniper',kind:'firewall',name:'Juniper SRX',os:'Junos OS',protocol:'SNMP',port:161,example:'edge-srx-01',
      requirement:'Configure an SNMPv3 USM user with authentication-sha256 and privacy-aes128, a VACM group with a read view, and allow snmp under host-inbound-traffic system-services on the zone or interface that faces the Stratum Relay. Stratum only reads: CPU, memory, flow sessions, interfaces, routes, BGP and OSPF neighbors, and st0 tunnel interfaces as VPN tunnels.'},
    pfsense:{vendor:'netgate',kind:'firewall',name:'Netgate pfSense',os:'pfSense CE and Plus',protocol:'SNMP',port:161,example:'edge-pfsense-01',
      requirement:'For SNMPv3 install the NET-SNMP package (Services, SNMP (NET-SNMP)): add a read-only user with SHA authentication and AES privacy, and allow UDP 161 from the Stratum Relay. The built-in SNMP service only speaks v2c: choose SNMPv2c in the next step for it. Stratum only reads: processor load, firewall states, interfaces and routes.'},
    opnsense:{vendor:'opnsense',kind:'firewall',name:'OPNsense',os:'OPNsense',protocol:'SNMP',port:161,example:'edge-opnsense-01',
      requirement:'Install the os-net-snmp plugin (Services, Net-SNMP): enable it and add an SNMPv3 user with SHA authentication and AES privacy, then allow UDP 161 from the Stratum Relay in the firewall rules. Stratum only reads: processor load, interfaces and routes.'},
    mikrotik:{vendor:'mikrotik',kind:'firewall',name:'MikroTik',os:'RouterOS',protocol:'SNMP',port:161,example:'edge-mikrotik-01',
      requirement:'IP, SNMP: enable it and add a community with security private, SHA1 authentication and AES encryption (RouterOS names an SNMPv3 user a community; choose SHA-1 under Authentication protocol in the next step), restricted to the Stratum Relay address. Stratum only reads: RouterOS version, processor load, interfaces, routes and BGP and OSPF neighbors where RouterOS publishes them.'},
    barracuda:{vendor:'barracuda',kind:'firewall',name:'Barracuda CloudGen Firewall',os:'CloudGen',protocol:'SNMP',port:161,example:'edge-barracuda-01',
      requirement:'Enable the SNMP service on the box (Infrastructure Services, SNMP Settings) with an SNMPv3 user, authentication and AES privacy, and add the Stratum Relay as a peer. Stratum reads the name, uptime, processor load, interfaces and routes; Barracuda\'s own counters are not read yet.'},
    firewall:{vendor:'other',kind:'firewall',name:'Other firewall',os:'Any vendor',protocol:'SNMP',port:161,example:'edge-fw-01',
      requirement:'Allow read-only SNMP from the Stratum Relay. SNMPv3 with authentication and AES privacy is recommended. Stratum reads the name, uptime, processor load and interfaces.'},
    // A UPS read through its network management card. Every vendor shares the ups driver,
    // which reads UPS-MIB (RFC 1628) and, for APC cards, PowerNet-MIB.
    'ups-apc':{vendor:'apc',kind:'ups',platform:'ups',name:'APC Smart-UPS and Symmetra',os:'Network Management Card 2 or 3',protocol:'SNMP',port:161,example:'rack1-ups-01',requirement:UPS_CARD+' On the card: Configuration, Network, SNMPv3, Access and User Profiles (SHA and AES), and allow the Stratum Relay under Access Control.'},
    'ups-eaton':{vendor:'eaton',kind:'ups',platform:'ups',name:'Eaton UPS',os:'Network-M2, Network-M3 or Gigabit card',protocol:'SNMP',port:161,example:'rack1-ups-01',requirement:UPS_CARD+' On the card: Settings, SNMP, enable SNMPv3 with a read-only user and allow the Stratum Relay.'},
    'ups-cyberpower':{vendor:'cyberpower',kind:'ups',platform:'ups',name:'CyberPower UPS',os:'RMCARD205, 305 or later',protocol:'SNMP',port:161,example:'rack1-ups-01',requirement:UPS_CARD+' On the card: Network Service, SNMPv3 Service, add a read-only user with SHA and AES.'},
    'ups-vertiv':{vendor:'vertiv',kind:'ups',platform:'ups',name:'Vertiv Liebert UPS',os:'IntelliSlot RDU101 or IS-UNITY',protocol:'SNMP',port:161,example:'rack1-ups-01',requirement:UPS_CARD+' Enable SNMP with the RFC 1628 UPS-MIB on the card and allow the Stratum Relay.'},
    'ups-tripplite':{vendor:'tripplite',kind:'ups',platform:'ups',name:'Tripp Lite UPS',os:'WEBCARDLX or SNMPWEBCARD',protocol:'SNMP',port:161,example:'rack1-ups-01',requirement:UPS_CARD},
    ups:{vendor:'other',kind:'ups',name:'Any UPS',os:'UPS-MIB (RFC 1628)',protocol:'SNMP',port:161,example:'rack1-ups-01',requirement:UPS_CARD},
    // A virtualization host, read over its own API. title and carries name it in the last
    // steps; user, secret and sample relabel the login fields. A vCenter Server is not needed.
    esxi:{vendor:'vmware',kind:'host',name:'VMware ESXi',os:'6.5 or later',protocol:'vSphere API',example:'esx-01',
      title:'VMware ESXi host',carries:'virtual switches and virtual machines',
      requirement:'Enter the address of the ESXi host itself, not of vCenter. Create a local user on the host (Manage, Security & users, Users) and give it the Read-only role (Host, Actions, Permissions). Do not use root: ESXi locks an account for 15 minutes after 5 wrong passwords. A host in lockdown mode needs the user on its exception list. The free ESXi license works. Stratum only reads: virtual switches, port groups, virtual machines and the traffic of every virtual adapter.'},
    proxmox:{vendor:'proxmox',kind:'host',name:'Proxmox VE',os:'7 or later',protocol:'REST API',port:8006,example:'pve-01',
      title:'Proxmox VE host',carries:'bridges, VLANs, virtual machines and containers',user:'API token ID',secret:'API token secret',sample:'stratum@pve!monitor',
      requirement:'In Proxmox VE, open Datacenter, Permissions. Add a user such as stratum@pve, then an API token for it, and give both the role PVEAuditor on the path /. Enter the full token ID, user@realm!name, and the secret that Proxmox VE shows once. Add every node of a cluster by its own address: the same token works for all of them. Stratum only reads: bridges, VLANs, SDN, virtual machines, containers and the traffic of each of their adapters.'},
    hyperv:{vendor:'microsoft',kind:'host',name:'Microsoft Hyper-V',os:'Windows Server 2016 or later',protocol:'WinRM',port:5986,example:'hv-01',
      title:'Hyper-V host',carries:'virtual switches and virtual machines',user:'Windows account',sample:'stratum or DOMAIN\\stratum',guide:'hyper-v.md',
      requirement:'The host needs a WinRM listener on HTTPS 5986 and an account in the groups Remote Management Users, Hyper-V Administrators and Performance Monitor Users, with read access to three WMI namespaces. The guide has the commands to paste. Use a separate account, not Administrator. Add each cluster node by its own address. Nothing is installed on the host and Stratum runs no command there. It only reads: virtual switches, VLANs, virtual machines and the traffic of every virtual adapter.'},
    // SNMP for switches, offered under each vendor next to its API. The driver key is platform.
    'snmp-cisco':{vendor:'cisco',platform:'snmp',name:'Cisco switch',os:'Any IOS or NX-OS release',protocol:'SNMP',port:161,example:'access-sw-01',requirement:SNMP_SWITCH},
    'snmp-cbs':{vendor:'cisco',platform:'snmp',name:'Cisco Business',os:'CBS220, or any CBS over SNMP',protocol:'SNMP',port:161,example:'office-sw-01',requirement:SNMP_SWITCH},
    'snmp-arista':{vendor:'arista',platform:'snmp',name:'Arista switch',os:'Any EOS release',protocol:'SNMP',port:161,example:'dc1-leaf-01',requirement:SNMP_SWITCH},
    'snmp-dell':{vendor:'dell',platform:'snmp',name:'Dell switch',os:'OS10, OS9 or N-Series',protocol:'SNMP',port:161,example:'access-sw-01',requirement:SNMP_SWITCH},
    'snmp-aruba':{vendor:'aruba',platform:'snmp',name:'HPE Aruba switch',os:'AOS-CX, AOS-S or Instant On',protocol:'SNMP',port:161,example:'access-sw-01',requirement:SNMP_SWITCH},
    'snmp-juniper':{vendor:'juniper',platform:'snmp',name:'Juniper switch',os:'Any Junos release',protocol:'SNMP',port:161,example:'campus-ex-01',requirement:SNMP_SWITCH},
    snmp:{vendor:'other',name:'Any switch',os:'Standard MIBs',protocol:'SNMP',port:161,example:'access-sw-01',requirement:SNMP_SWITCH},
    // Opens its own walkthrough (meraki_networks.js): one API key, then match networks to sites.
    merakinetworks:{vendor:'meraki',kind:['switch','firewall','controller'],guided:true,name:'Cisco Meraki',os:'Only a firewall, or the whole stack',protocol:'Guided setup',example:'',steps:'One API key',
      requirement:''},
    // A whole Meraki organization as one entry, from before the guided setup. Offered only to
    // administrators of one site, who cannot run the guided setup. Existing entries keep working.
    meraki:{vendor:'meraki',kind:['switch','firewall'],scoped:true,name:'One whole organization',os:'MS and MX only, all at one site',protocol:'Dashboard API',example:'meraki-hq',
      requirement:'Create an API key in the Meraki dashboard under Organization, API & Webhooks, API keys and access. A read-only organization administrator is enough. '+
        'Stratum reads the organization from its own server over HTTPS (allow outbound access to the API host); a Stratum Relay is not needed. Every MS switch and MX appliance appears on Devices. Nothing is changed in the dashboard.'},
    c9800:{vendor:'cisco',kind:'controller',name:'Cisco Catalyst 9800',os:'IOS XE',protocol:'RESTCONF',example:'campus-wlc-01',
      requirement:'Enable read-only access to the controller inventory, WLAN configuration, AP and client statistics.'}
  };
  const dialog=$('modal'),wizard=$('enroll'),fields=wizard.elements;
  const demo=location.protocol==='file:';
  const e=escapeText;
  const platform=()=>$('platform').value;
  const profile=()=>profiles[platform()];
  // The poller's driver key. SNMP entries under a vendor share the snmp driver.
  const driver=()=>profile()?.platform||platform();
  // Read over SNMP: firewalls and switches without a vendor API.
  const snmp=()=>profile()?.protocol==='SNMP';
  // What is being added: a switch or a wireless controller. A UniFi console is both.
  let kind='switch';
  const fits=p=>(p.kind==='both'&&kind!=='ups'&&kind!=='host')||(Array.isArray(p.kind)?p.kind.includes(kind):(p.kind||'switch')===kind);
  // Guided setups need Stratum Core, and administrators of every site unless they say sites.
  // Profiles marked scoped are only for administrators of one site.
  const offered=p=>p.guided?!demo&&(p.sites||!currentUser.scope):!p.scoped||!!currentUser.scope;
  // Dedicated wireless controllers: they open under Wireless.
  const controller=()=>profile()?.kind==='controller';
  const firewall=()=>profile()?.kind==='firewall';
  const ups=()=>profile()?.kind==='ups';
  const host=()=>profile()?.kind==='host';
  // No Test connection for these controllers: the first poll reports what is wrong.
  const untested=()=>controller();
  // A FortiGate set up by hand needs its API key too, unless the administrator leaves it out.
  const forti=()=>platform()==='fortigate' && !demo;
  const community=()=>snmp() && $('snmp-version').value==='2c';
  const noun=()=>host()?'host':ups()?'UPS':firewall()?'firewall':controller()?'controller':unifi()?'console':meraki()?'Meraki organization':'switch';
  // A Meraki organization: Dashboard API host, organization and API key, read by the hub.
  const meraki=()=>platform()==='meraki';
  const merakiHosts=['api.meraki.com','api.meraki.ca','api.meraki.cn','api.meraki.in','api.gov-meraki.com'];
  // A UniFi console is read with an API key and a UniFi site name.
  const unifi=()=>platform()==='unifi';
  const portOf=(id,p)=>p.protocol==='SSH'?22:p.port||443;
  const endpoint=()=>meraki()?'Dashboard API · HTTPS 443 · read-only':snmp()?'SNMP · UDP 161 · read-only':profile().protocol==='SSH'?'SSH · Port 22':profile().protocol+' · HTTPS '+portOf(platform(),profile());
  const fullName=()=>profile().name+' · '+profile().os;
  const currentSite=()=>fields.site.value.trim();
  const knownSite=()=>locations.some(s=>s.name===currentSite());
  let step=0,busy=false,testing=null,tested=false;
  // The UniFi site field carries the confirmed certificate pin and a non-default port.
  const pinText=p=>platform()==='cbs'?sshFingerprint(p):p.match(/../g).join(':').toUpperCase();
  // Cisco Business is read over SSH: the pin is its host key, not a certificate.
  const sshKey=()=>platform()==='cbs';
  function account(data) {
    delete data.unifi_port;
    data.platform=driver();
    if (snmp()) {
      // SNMPv3: the user, then both passwords on two lines. v2c: the community.
      const auth=$('snmp-auth').value;
      if (community()) data.username='v2c';
      else {
        // A Firebox has SHA-1 and DES, whatever the list says.
        data.username=(data.username||'').split(';')[0].trim()+(platform()==='watchguard'?';auth=sha;priv=des':auth==='sha256'?'':';auth='+auth);
        data.password=data.password+'\n'+($('snmp-priv').value||data.password);
      }
      if (forti() && !$('forti-none').checked) {
        // The third line of the password, as Edit stores it (drivers.api_login).
        const port=Number($('forti-port').value)||443,pin=$('unifi-pin').dataset.pin;
        data.password+=(community()?'\n\n':'\n')+$('forti-token').value.trim();
        data.username+=(port===443?'':';https='+port)+(pin?';pin='+pin:'');
      }
      return data;
    }
    if (meraki()) {
      data.username=(data.username||'').trim()||'default';
      return data;
    }
    if (!unifi()) {
      // A switch certificate confirmed in Test connection is stored after the login.
      const pin=$('unifi-pin').dataset.pin;
      data.username=(data.username||'').replace(/;pin=[0-9a-f]{64}$/,'')+(pin&&platform()!=='ios'?';pin='+pin:'');
      return data;
    }
    const port=Number($('unifi-port').value)||443,pin=$('unifi-pin').dataset.pin;
    data.username=(data.username||'').split(';')[0].trim()+(pin?';pin='+pin:'')+(port!==443?';port='+port:'');
    return data;
  }
  function showPin(pin) {
    $('unifi-pin').dataset.pin=pin||'';
    $('unifi-pin').value=pin?pinText(pin):'';
  }

  function checkState(kind,label) {
    $('connection-test').dataset.state=kind;
    $('test-state').innerHTML=icon(({online:'check',partial:'warning',error:'warning',working:'sync'})[kind]||'shield')+e(label);
    $('test-connection').textContent=kind==='working'?'Cancel test':kind?'Test again':'Test connection';
  }
  function clearTest() {
    testing?.abort();
    testing=null;
    tested=false;
    $('test-result').replaceChildren();
    $('test-result').hidden=true;
    $('enroll-back').disabled=$('save').disabled=busy;
    checkState('',demo?'Preview a simulated device':'Check access before adding');
  }
  function showTest(result) {
    const box=$('test-result');
    tested=true;
    box.hidden=false;
    if (!result.steps && result.status==='error' && result.fingerprint && !$('unifi-pin').dataset.pin) {
      // First contact with a self-signed certificate: confirm it. No key or password was sent.
      const port=unifi()?Number($('unifi-port').value):portOf(platform(),profile());
      checkState('partial',unifi()?'Confirm the console certificate':host()?'Confirm the host certificate':sshKey()?'Confirm the switch SSH key':'Confirm the switch certificate');
      box.innerHTML=`<p>${e(result.reason)}</p><p>SHA-256 fingerprint</p><code class="fingerprint">${e(pinText(result.fingerprint))}</code>`+
        (sshKey()?sshCompare(fields.address.value):`<p>Open https://${e(fields.address.value)}${port===443?'':':'+e(port)} in a browser on the same network and compare the certificate's SHA-256 fingerprint.</p>`)+
        '<button type="button" class="primary" id="unifi-trust">Trust this '+(sshKey()?'key':'certificate')+' and test again</button>';
      $('unifi-trust').onclick=()=>{showPin(result.fingerprint);$('test-connection').click()};
    } else if (result.steps) {
      checkState(result.status,result.status==='online'?'Connection verified':result.status==='partial'?'Connected, with a problem':'Connection not verified');
      box.innerHTML=testSteps(result);
      if (forti() && result.fingerprint) {
        box.insertAdjacentHTML('beforeend',`<p>Certificate of the FortiGate, SHA-256. Compare it with the one your browser shows on its web page.</p><code class="fingerprint">${e(pinText(result.fingerprint))}</code><button type="button" class="primary" id="forti-trust">Trust this certificate and test again</button>`);
        $('forti-trust').onclick=()=>{showPin(result.fingerprint);$('test-connection').click()};
      }
    } else if (result.status==='error') {
      checkState('error','Connection not verified');
      box.textContent=result.reason;
    } else {
      const partial=result.status==='partial';
      checkState(result.status,demo?'Simulated identity':partial?'Connected · Partial identity':'Connection verified');
      if (result.fingerprint) showPin(result.fingerprint);
      box.innerHTML='<dl>'+(meraki()?[['Organization',result.hostname],['Organization ID',result.serial],
        ['MS switches',result.meraki?.switches==null?null:String(result.meraki.switches)],['MX appliances',result.meraki?.appliances==null?null:String(result.meraki.appliances)]]:unifi()?[['Console',result.hostname],['UniFi Network',result.release],['Certificate',result.fingerprint&&pinText(result.fingerprint)]]:
        [['Model',result.model],['Serial number',result.serial],['Software version',result.release]])
        .map(([k,v])=>`<div><dt>${k}</dt><dd>${e(v||'Unavailable')}</dd></div>`).join('')+'</dl>';
      if (partial && !demo) box.insertAdjacentHTML('beforeend','<p>The '+noun()+' returned only part of its identity. Check inventory permissions and platform support.</p>');
    }
    $('connection-test').scrollIntoView({block:'nearest'});
  }
  $('test-connection').onclick=async()=>{
    if (busy || untested() || step!==1) return;
    if (testing) return clearTest();
    clearTest();
    message('enroll-error');
    if (!validate(true)) return;
    mask();
    const request=new AbortController();
    testing=request;
    $('enroll-back').disabled=$('save').disabled=true;
    checkState('working',demo?'Loading sample…':'Checking credentials and identity…');
    const {platform,address,site,username,password}=account(form('enroll'));
    try {
      const result=demo?window.demoTest(platform):await api('devices/test-connection',
        {platform,address,site,username,password},AbortSignal.any([request.signal,AbortSignal.timeout(28000)]));
      if (testing===request && result) showTest(result);
    } catch(error) {
      if (testing===request) showTest({status:'error',reason:error.message});
    } finally {
      if (testing===request) {
        testing=null;
        $('enroll-back').disabled=$('save').disabled=false;
      }
    }
  };

  function mask(reveal=false) {
    fields.password.type=reveal?'text':'password';
    $('enroll-reveal').innerHTML=icon(reveal?'hidden':'eye');
    $('enroll-reveal').setAttribute('aria-label',reveal?'Hide device password':'Show device password');
  }
  function updateSite() {
    const known=locations.find(s=>s.name===currentSite());
    const hint=known?.networks?'Assigned networks · '+known.networks:
      currentUser.scope?'Your account is assigned to this site.':
      !currentSite()?'Choose an existing site or enter a new site name.':
      known?'Existing site in '+activeOrganization().name:'A new site will be created in '+activeOrganization().name+'.';
    message('enroll-site-help',hint);
  }
  // Vendor tiles: the vendor's mark, then its name. Drawn once, when the marks have loaded.
  let decorated=false;
  function decorate() {
    if (decorated || typeof firewallVendors==='undefined') return;
    decorated=true;
    for (const b of $('enroll-vendors').querySelectorAll('button'))
      b.innerHTML=firewallVendors.vendor(b.dataset.vendor)+`<span>${e(b.textContent)}</span>`;
  }
  // Ubiquiti: one question first. How the UniFi equipment is managed decides the setup.
  let unifiWay='';
  const unifiAsks=()=>!demo && !currentUser.scope;
  const UNIFI_WAYS=[
    ['cloud','unifihosted','wifi','Through Ubiquiti\'s cloud','You open it at unifi.ui.com or in the UniFi app, signed in with a UI account. Also for a controller hosted by another company: no port has to be open to the internet.','An API key from unifi.ui.com'],
    ['hosted','unifihosted','topology','By a controller hosted somewhere else','A hosting provider or your own server runs the controller, at an address like unifi.example.com:8443.','The address, and a user name and password or an API key'],
    ['local','unifi','switch','By a console or controller on this site\'s network','A Dream Machine, Cloud Gateway, Cloud Key or UniFi OS Server that Stratum or the Stratum Relay reaches by its IP address.','The console\'s IP address and an API key'],
    ['other','unifi','guide','Something else, or I am not sure','For example a switch that was never adopted, or a site you have not seen yet.','']];
  function unifiQuestion(firewall) {
    const card=([way,,glyph,title,text,needs])=>`<button type="button" class="enroll-way" aria-pressed="${unifiWay===way}" data-way="${way}">
        ${icon(glyph)}<span><b>${title}</b><small>${text}</small>${needs?`<em>You will need: ${needs}</em>`:''}</span></button>`;
    const help=unifiWay!=='other'?'':`<div class="enroll-way-help" id="enroll-way-help">
        <b>How to tell</b>
        <ul>
          <li><b>How do you open UniFi today?</b> At <b>unifi.ui.com</b> or in the UniFi app: choose Ubiquiti's cloud. At a web address from a provider or your own server: choose hosted somewhere else. At an IP address on the site's own network, such as https://192.168.1.1: choose on this site's network.</li>
          <li><b>A console at the site, but Stratum has no Stratum Relay there.</b> Choose Ubiquiti's cloud. The console must be linked to your UI account (Remote Access on). Nothing is installed at the site.</li>
          <li><b>A UniFi switch or access point with no controller.</b> Stratum reads UniFi equipment through its controller. Adopt the device into a console, a hosted controller or the free UniFi OS Server first, then come back here.</li>
          <li><b>Not sure a controller exists.</b> Open the UniFi app on a phone at the site, or ask whoever installed the network.</li>
          <li><b>EdgeSwitch, EdgeRouter or UISP equipment</b> is not UniFi and is not read by this setup.</li>
        </ul>
        <p>Pick one of the three choices above once you know.</p>
      </div>`;
    return `<p class="enroll-way-ask">How is ${firewall?'this UniFi gateway':'this UniFi equipment'} managed?</p>`+UNIFI_WAYS.map(card).join('')+help;
  }
  function selectPlatform(key) {
    if (key!==platform()) {
      clearTest();
      fields.username.value=fields.password.value='';
      $('unifi-port').value='443';
      showPin('');
      mask();
    }
    $('platform').value=key;
    const item=profile();
    if (step===0) $('save').innerHTML=(item.guided?'Start guided setup':'Continue')+icon('right');
    if (item.vendor!=='ubiquiti') unifiWay='';
    if (!fits(item)) kind=item.kind||'switch';
    for (const b of $('enroll-kinds').querySelectorAll('button')) {
      b.setAttribute('aria-pressed',String(b.dataset.kind===kind));
      // The offline demo simulates switches only.
      b.hidden=demo && b.dataset.kind!=='switch';
    }
    for (const b of $('enroll-vendors').querySelectorAll('button')) {
      b.setAttribute('aria-pressed',String(b.dataset.vendor===item.vendor));
      b.hidden=!Object.values(profiles).some(p=>p.vendor===b.dataset.vendor && fits(p)) || (demo && b.dataset.vendor==='meraki');
    }
    decorate();
    const options=Object.entries(profiles).filter(([,p])=>p.vendor===item.vendor && fits(p) && offered(p));
    // Under Firewall, a UniFi console brings its gateway.
    const shown=(id,p)=>kind!=='firewall'?p:id==='unifi'?{...p,name:'UniFi gateway',os:'Cloud Gateway, Dream Machine or UXG, through its UniFi console'}:
      p;
    if (item.vendor==='ubiquiti' && unifiAsks()) $('enroll-profiles').innerHTML=unifiQuestion(kind==='firewall');
    else $('enroll-profiles').innerHTML=options.map(([id,raw])=>[id,shown(id,raw)]).map(([id,p])=>
      `<button type="button" aria-pressed="${id===key}" data-profile="${id}">
        <span class="enroll-radio"></span><span>${e(p.name)} <b>${e(p.os)}</b></span>
        <small>${p.guided?p.steps||'Sign in, then match sites':e(p.protocol)+' · '+portOf(id,p)}</small>
      </button>`).join('');
    fields.name.placeholder=item.example;
    snmpFields();
    $('enroll-user-label').textContent=item.user?item.user:snmp()?'SNMPv3 user':unifi()?'UniFi site':meraki()?'Organization ID or name':'Read-only username';
    $('enroll-address-label').textContent=meraki()?'Dashboard API host':'Management IPv4';
    fields.address.setAttribute('list',meraki()?'meraki-hosts':'');
    fields.address.maxLength=meraki()?40:15;
    fields.address.inputMode=meraki()?'url':'decimal';
    fields.address.placeholder=meraki()?'api.meraki.com':'192.0.2.10';
    if (meraki() && !merakiHosts.includes(fields.address.value)) fields.address.value='api.meraki.com';
    else if (!meraki() && merakiHosts.includes(fields.address.value)) fields.address.value='';
    $('enroll-unifi').hidden=!unifi()||demo;
    $('enroll-secret-label').textContent=item.secret?item.secret:community()?'Community':snmp()?'Authentication password':unifi()||meraki()?'API key':'Device password';
    fields.username.placeholder=item.sample?item.sample:snmp()?'stratum':unifi()||meraki()?'default':'Monitoring account';
    if ((unifi()||meraki()) && !fields.username.value) fields.username.value='default';
    $('enroll-name').textContent=host()?'Host name in Stratum':ups()?'UPS name':firewall()?'Firewall name':controller()?'Controller name':unifi()?'Console name':meraki()?'Organization name in Stratum':'Switch name';
    fields.name.setAttribute('aria-label',$('enroll-name').textContent);
    $('enroll-profile').innerHTML=icon(meraki()?'topology':host()?'topology':ups()?'power':firewall()?'shield':controller()||unifi()?'wifi':'switch')+`<strong>${e(fullName())}</strong><span>${e(endpoint())}</span>`;
    $('protocol').textContent=demo?'Simulation only. No credentials or device connection are needed.':item.requirement;
    if (item.guide && !demo) $('protocol').insertAdjacentHTML('beforeend',` <a href="https://github.com/smontgomery-dev/stratum/blob/main/docs/${item.guide}" target="_blank" rel="noopener">Open the guide</a>`);
    message('enroll-error');
  }
  function snmpFields() {
    $('enroll-forti').hidden=!forti();
    $('forti-token').disabled=$('forti-port').disabled=$('forti-none').checked;
    $('enroll-snmp').hidden=!snmp()||demo;
    const v2=community();
    $('snmp-auth-row').hidden=v2||platform()==='watchguard';
    $('snmp-priv-row').hidden=v2;
    fields.username.closest('label').hidden=v2;
    fields.username.required=!v2;
    if (snmp()) $('enroll-secret-label').textContent=v2?'Community':'Authentication password';
  }
  $('snmp-version').onchange=snmpFields;
  $('forti-none').onchange=()=>{clearTest();snmpFields()};
  function review() {
    const rows=[[host()?profile().title:ups()?'UPS':firewall()?'Firewall':controller()?'Controller':unifi()?'Console':meraki()?'Meraki organization':'Switch',fields.name.value],[meraki()?'Dashboard API host':'Management IP',fields.address.value],
      ['Platform',fullName()],['Connection',endpoint()],['Organization',activeOrganization().name],
      ['Site',currentSite()+(knownSite()?'':' (new)')]];
    if (!demo) rows.push(community()?['SNMP','v2c community (sent in plain text)']:[snmp()?'SNMPv3 user':unifi()?'UniFi site':meraki()?'Meraki organization':'Read-only account',fields.username.value]);
    if (forti()) rows.push(['REST API key',$('forti-none').checked?'Not given. No firewall rules, FortiSwitches, FortiAPs or blocking.':'Given']);
    if (unifi() && !demo) rows.push(['Console certificate',$('unifi-pin').value||'Not confirmed. Run Test connection.']);
    else if (!demo && $('unifi-pin').value) rows.push([sshKey()?'SSH key':'Device certificate',$('unifi-pin').value]);
    $('enroll-summary').innerHTML=`<dl>${rows.map(([label,value])=>`<div><dt>${e(label)}</dt><dd>${e(value)}</dd></div>`).join('')}</dl>`;
    $('enroll-result').textContent=demo?'This simulated '+noun()+' will be available until the page reloads.':
      'Stratum will save the '+noun()+' and queue its first read-only poll.'+(host()?' It appears under Network → Virtual hosts with its '+profile().carries+'.':ups()?' It appears under Network → UPS power with its battery, runtime and load.':firewall()?' It appears on Devices with its health and interfaces, and its syslog is accepted under Security → Firewall logs.':controller()?' It appears under Wireless with its access points and SSIDs.':meraki()?' Its MS switches and MX appliances appear on Devices after the first poll.':unifi()?'':snmp()?' It appears on Devices with its ports, VLANs, neighbors and learned MACs.':' Administrators can open its remote console from the device page.');
  }
  // A firewall's syslog goes to the site's connector: its port and the firewall's
  // commands belong to the last step (firewall.js logSetup).
  const logFormat={panos:'paloalto',ftd:'asa',srx:'juniper',barracuda:'other',firewall:'other'};
  let logs=null, logBox=null;
  function endLogs() {
    logs?.stop();
    logs=null;
    logBox?.remove();
    logBox=null;
  }
  function show(next,focus=true) {
    step=next;
    endLogs();
    if (step===2 && !demo && firewall() && knownSite()) {
      logBox=document.createElement('div');
      logBox.id='enroll-logs';
      $('enroll-result').after(logBox);
      logs=firewallView.logSetup(logBox,currentSite(),logFormat[platform()]||platform());
    }
    mask();
    message('enroll-error');
    message('enroll-success');
    $('enroll-choice').hidden=step!==0;
    $('enroll-connection').hidden=step!==1;
    $('enroll-review').hidden=step!==2;
    $('enroll-back').hidden=step===0;
    $('enroll-title').textContent=step===0?'Add device':host()?'Add '+profile().title:ups()?'Add UPS':firewall()?'Add firewall':controller()?'Add wireless controller':unifi()?'Add UniFi console':meraki()?'Add Meraki organization':'Add switch';
    $('enroll-org').textContent=activeOrganization().name+(demo?' · Simulation':' · Read-only monitoring');
    $('enroll-steps').querySelectorAll('li').forEach((li,i)=>{
      if (i===step) li.setAttribute('aria-current','step');
      else li.removeAttribute('aria-current');
      li.classList.toggle('done',i<step);
      li.firstElementChild.innerHTML=i<step?icon('check'):String(i+1);
    });
    $('save').innerHTML=step===2?(demo?'Add simulated '+noun():'Add '+noun()+' and poll'):
      (step===0?(profile().guided?'Start guided setup':'Continue'):'Review')+icon('right');
    if (step===1) updateSite();
    if (step!==2) $('enroll-summary').replaceChildren();
    $('connection-test').hidden=untested()||step===0||(step===2&&!tested);
    $('test-connection').hidden=untested()||step!==1;
    if (step===2) review();
    dialog.scrollTop=0;
    if (focus) {
      const target=step===0?$('enroll-kinds').querySelector('[aria-pressed=true]'):step===1?fields.name:$('save');
      target.focus({preventScroll:true});
    }
  }
  function validate(testOnly=false) {
    const invalid=(field,why)=>{
      message('enroll-error',why);
      field.setAttribute('aria-invalid','true');
      field.focus();
      return false;
    };
    for (const el of wizard.querySelectorAll('[aria-invalid]')) el.removeAttribute('aria-invalid');
    for (const name of ['name','address','site','username']) fields[name].value=fields[name].value.trim();
    if (!testOnly && !/^[a-zA-Z0-9_.-]{1,64}$/.test(fields.name.value))
      return invalid(fields.name,'Use 1–64 letters, digits, dots, underscores or dashes for the device name.');
    if (!testOnly && devices.some(d=>d.name===fields.name.value))
      return invalid(fields.name,'This name is already in the organization. Choose a unique name.');
    const ip=fields.address.value;
    const first=Number(ip.split('.')[0]);
    if (meraki()) {
      fields.address.value=ip.toLowerCase().replace(/^https?:\/\//,'').replace(/\/.*$/,'');
      if (!merakiHosts.includes(fields.address.value))
        return invalid(fields.address,'Choose a Meraki Dashboard API host, such as api.meraki.com.');
      const org=fields.username.value||'default';
      if (devices.some(d=>d.address===fields.address.value+'/'+org))
        return invalid(fields.username,'This Meraki organization is already added.');
    } else if (ipNumber(ip)?.bits!==32 || !first || first===127 || first>=224 || ip.startsWith('169.254.'))
      return invalid(fields.address,'Enter a valid unicast management IPv4 address.');
    if (devices.some(d=>d.address===ip))
      return invalid(fields.address,'This management address is already registered.');
    if (!currentSite()) return invalid(fields.site,'Select or enter a site for this device.');
    if (currentUser.scope && currentSite()!==currentUser.scope)
      return invalid(fields.site,'Use your assigned site.');
    if (!demo) {
      if (community()) fields.username.value='v2c';
      if (snmp() && !community() && fields.password.value.length<8) return invalid(fields.password,'SNMPv3 passwords have at least 8 characters.');
      if (forti() && !$('forti-none').checked) {
        if (!/^[A-Za-z0-9]{16,200}$/.test($('forti-token').value.trim())) return invalid($('forti-token'),'Paste the REST API key of the FortiGate, or tick Add it without an API key.');
        if (!(Number($('forti-port').value)>=1 && Number($('forti-port').value)<=65535)) return invalid($('forti-port'),'Enter the HTTPS port of the FortiGate, usually 443.');
      }
      if (!fields.username.value) return invalid(fields.username,snmp()?'Enter the SNMPv3 user name.':unifi()?'Enter the UniFi site name, or default.':meraki()?'Enter the organization ID or name, or default.':'Enter a read-only monitoring username.');
      if (platform()==='proxmox' && !/^[^\s:\/!=;]+@[^\s!]+![^\s!=;]+$/.test(fields.username.value.replace(/;pin=[0-9a-f]{64}$/,'')))
        return invalid(fields.username,'Enter the full token ID, such as stratum@pve!monitor.');
      if (!fields.password.value) return invalid(fields.password,host()&&profile().secret?'Enter the '+profile().secret+'.':unifi()?'Enter the UniFi API key.':meraki()?'Enter the Meraki Dashboard API key.':'Enter the password for this monitoring account.');
      if (meraki() && !/^[\w .&()'@,+-]{1,64}$/.test(fields.username.value)) return invalid(fields.username,'Enter the organization ID or name as shown in the dashboard.');
      if (unifi() && fields.username.value.includes(';')) return invalid(fields.username,'Enter only the UniFi site name. Port and certificate have their own fields.');
      if (unifi() && !(Number($('unifi-port').value)>=1 && Number($('unifi-port').value)<=65535)) return invalid($('unifi-port'),'Enter the console HTTPS port, usually 443.');
    }
    return true;
  }
  $('enroll-kinds').onclick=event=>{
    const b=event.target.closest('[data-kind]');
    if (!b || b.dataset.kind===kind) return;
    kind=b.dataset.kind;
    // Keep the vendor when it makes this kind of device, else start at the first one that does.
    const keys=Object.keys(profiles).filter(k=>fits(profiles[k]));
    const ours=keys.filter(k=>profiles[k].vendor===profile().vendor);
    selectPlatform(ours.find(k=>offered(profiles[k])) || ours[0] || keys[0]);
    $('enroll-kinds').querySelector('[aria-pressed=true]').focus({preventScroll:true});
  };
  $('enroll-vendors').onclick=event=>{
    const b=event.target.closest('[data-vendor]');
    if (b && profile().vendor!==b.dataset.vendor)
      selectPlatform(Object.keys(profiles).find(k=>profiles[k].vendor===b.dataset.vendor && fits(profiles[k]) && offered(profiles[k])) ||
        Object.keys(profiles).find(k=>profiles[k].vendor===b.dataset.vendor && fits(profiles[k])));
  };
  $('enroll-profiles').onclick=event=>{
    const way=event.target.closest('[data-way]');
    if (way) {
      unifiWay=way.dataset.way;
      message('enroll-error');
      selectPlatform(UNIFI_WAYS.find(w=>w[0]===unifiWay)[1]);
      const pressed=$('enroll-profiles').querySelector('[aria-pressed=true]');
      pressed.focus({preventScroll:true});
      if (unifiWay==='other') $('enroll-way-help').scrollIntoView({block:'nearest'});
      return;
    }
    const b=event.target.closest('[data-profile]');
    if (!b) return;
    selectPlatform(b.dataset.profile);
    $('enroll-profiles').querySelector('[aria-pressed=true]').focus({preventScroll:true});
  };
  $('enroll-reveal').onclick=()=>mask(fields.password.type==='password');
  $('enroll-back').onclick=()=>show(step-1);
  fields.site.oninput=updateSite;
  wizard.oninput=event=>{
    if (['site','address','username','password'].includes(event.target.name)) clearTest();
    if (['forti-token','forti-port'].includes(event.target.id)) clearTest();
    if (['address'].includes(event.target.name) || ['unifi-port','forti-port'].includes(event.target.id)) showPin('');
    event.target.removeAttribute('aria-invalid');
    message('enroll-error');
  };
  function lock(value) {
    busy=value;
    for (const b of wizard.querySelectorAll('button')) b.disabled=value;
    $('enroll-another').disabled=value;
    if (value) $('save').textContent='Adding…';
  }
  dialog.oncancel=event=>{if (busy) event.preventDefault()};
  dialog.onclose=()=>{
    endLogs();
    clearTest();
    wizard.reset();
    showPin('');
    fields.password.value='';
    mask();
    $('enroll-summary').replaceChildren();
  };
  wizard.onsubmit=async event=>{
    event.preventDefault();
    if (busy || testing) return;
    if (step===0 && profile().vendor==='ubiquiti' && unifiAsks() && (!unifiWay || unifiWay==='other'))
      return message('enroll-error',unifiWay?'Choose one of the first three once you know how the equipment is managed.':'Choose how this UniFi equipment is managed.');
    if (step===0 && profile().guided) {
      const site=currentSite(), where=unifiWay==='cloud'?'cloud':unifiWay==='hosted'?'address':'';
      dialog.close();
      if (platform()==='fortigateauto') return fortigateSetup.open(site);
      if (platform()==='watchguardauto') return watchguardSetup.open(site);
      return platform()==='merakinetworks'?merakiNetworks.open(site):unifiHosted.open(site,where);
    }
    if (step===0) return show(1);
    if (step===1) {
      if (!validate()) return;
      return show(2);
    }
    const data=account(form('enroll')),another=$('enroll-another').checked,wireless=controller(),power=ups(),virtual=host();
    lock(true);
    try { await logs?.store() }
    catch(error) { lock(false); return message('enroll-error',error.message) }
    try {
      const result=demo?window.demoEnroll(data,tenant):await api('devices',data);
      if (!result) return;
      fields.password.value='';
      fields.username.value='';
      $('site').value='';
      navigate(wireless?'wireless':power?'ups':virtual?'esxi':'devices');
      await sync();
      if (another) {
        clearTest();
        fields.name.value=fields.address.value='';
        show(1);
        message('enroll-success',data.name+' added. Enter the next device or go back to change its type.');
      } else {
        dialog.close();
        if (devices.some(d=>d.id===result.id)) await inspect(result.id);
      }
    } catch(error) {
      show(1);
      message('enroll-error',error.message);
    } finally {
      lock(false);
    }
  };
  // A discovered device fills in what it advertised. The operator still picks the
  // platform first, then confirms the address and tests access before anything is saved.
  return function openEnrollment(wireless=false,found=null) {
    if (busy || (!demo && (!admin||!enrollmentEnabled))) return;
    wizard.reset();
    kind=wireless && !demo?'controller':'switch';
    clearTest();
    for (const el of wizard.querySelectorAll('[aria-invalid]')) el.removeAttribute('aria-invalid');
    fields.site.value=currentUser.scope || found?.site || $('site').value || '';
    fields.site.readOnly=!!currentUser.scope;
    $('enroll-auth').hidden=fields.username.disabled=fields.password.disabled=demo;
    unifiWay=found?.platform==='unifi'?'local':'';
    selectPlatform(kind==='controller'?'c9800':profiles[found?.platform]?.vendor?found.platform:'nxos');
    if (found) {
      fields.name.value=found.name || '';
      fields.address.value=found.address || '';
    }
    show(0,false);
    if (found) message('enroll-success',found.note || 'From discovery: '+[found.name,found.address||'address not confirmed'].join(' · ')+'. Choose the platform and check each field.');
    dialog.showModal();
  };
})();
