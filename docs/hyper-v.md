# Microsoft Hyper-V hosts

**Infrastructure › Virtual hosts** shows what is inside each Hyper-V host: its virtual switches, the VLANs and virtual machines on them, the physical adapters they leave by, and the traffic of every virtual network adapter (vNIC). It is the same page as for [VMware ESXi](esxi.md).

Stratum only reads. It asks Windows for fixed WMI classes over WinRM (WS-Management). Nothing is installed on the host and no command or PowerShell runs there.

## Requirements

- Windows Server 2016 or later with the Hyper-V role.
- The Stratum Sensor (or the central worker) reaches the host's management address on **TCP 5986** (WinRM over HTTPS).
- An account for Stratum. Local and domain accounts both work. Stratum signs in with NTLMv2 inside TLS, so a domain that blocks NTLM, or a member of *Protected Users*, does not work.

## Prepare the host

Run these in PowerShell as Administrator, on each host. In a cluster, prepare and add every node.

1. Turn on WinRM over HTTPS with a certificate for this host. Skip this when an HTTPS listener exists (`winrm enumerate winrm/config/listener`). Put the address of your Stratum Sensor in the last line.

   ```powershell
   $cert = New-SelfSignedCertificate -DnsName $env:COMPUTERNAME -CertStoreLocation Cert:\LocalMachine\My -NotAfter (Get-Date).AddYears(5)
   New-Item -Path WSMan:\localhost\Listener -Transport HTTPS -Address * -CertificateThumbPrint $cert.Thumbprint -Force
   New-NetFirewallRule -DisplayName 'WinRM HTTPS for Stratum' -Direction Inbound -Protocol TCP -LocalPort 5986 -RemoteAddress 10.0.0.5 -Action Allow
   ```

2. Create the account and add it to three local groups. For a domain account, skip the first two lines and use `DOMAIN\stratum` as the member.

   ```powershell
   $password = Read-Host -AsSecureString 'Password for stratum'
   New-LocalUser -Name stratum -Password $password -PasswordNeverExpires
   'Remote Management Users', 'Hyper-V Administrators', 'Performance Monitor Users' | ForEach-Object { Add-LocalGroupMember -Group $_ -Member stratum }
   ```

3. Let the account read WMI from the network. Run `wmimgmt.msc`, open the properties of **WMI Control (Local)**, then **Security**. For each of these three namespaces choose **Security**, add the account and allow **Enable Account** and **Remote Enable**:

   - `Root\CIMV2`
   - `Root\StandardCimv2`
   - `Root\virtualization\v2`

Hyper-V has no read-only role. **Hyper-V Administrators** is the smallest group that may see virtual machines, and it may also change them. Stratum never does, but keep this account for Stratum alone and give it a long password.

## Add the host

**Add device → Virtualization host → Microsoft**, or **Add host** on the page. Enter the host's own address and the account: `stratum` for a local one, `DOMAIN\stratum` for a domain one. Run **Test connection**. A self-signed certificate is shown with its fingerprint, and you accept it once. The password is only used after that, and one sign-in is tried per poll, so a wrong password does not lock the account at once.

## What the page shows

- **Virtual switches**: external, internal and private. Hyper-V has no port groups, so each switch lists its machines by VLAN: "VLAN 20", "Untagged", or the VLANs of a trunk. The host's own adapters (`vEthernet`) are listed too. Uplinks are physical adapters with link and speed, also the members of switch embedded teaming (SET). An older Windows team (LBFO) shows as one uplink, the team.
- **Virtual machines**: state, guest system, IP addresses, traffic, processor and memory. Guest system and addresses come from integration services in the machine. Memory in use is what the host has assigned to it.
- **One machine**: a chart per vNIC over 1 hour, 24 hours, 7, 30 or 90 days or a year.

An uplink of a virtual switch that loses its link opens the same **link down** issue as a switch port.

## Where traffic comes from

Windows counts the bytes of every adapter. Stratum stores the average between two polls, so traffic appears from the second poll on, and a short burst shows as part of that average, not as a peak. **Out** is what the machine sends.

## Data

Migration 095 adds `hyperv` to `device_platforms`. Reports and traffic use the tables, result contract (`remote_results.Esxi`, with `counters`) and API of [ESXi hosts](esxi.md#data). The driver is `drivers.HypervHost`, with its own small NTLMv2 client (`drivers.NtlmAuth`) because Stratum Sensors take no new packages in an update.

## Limits

- Not run against a real Hyper-V host yet. It was tested with a simulated host built from Microsoft's class reference, and its sign-in against an independent NTLM implementation (pyspnego) over TLS.
- Neighbors (LLDP) of the uplinks are not read: Windows does not report them here.
- Live migration starts a new chart on the other host. Failover clusters, storage, replicas and checkpoints are not shown.
- An adapter connected through a resource pool may show no switch.
