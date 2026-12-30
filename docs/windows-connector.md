# Stratum Site Connector for Windows

The x64 MSI is a **separate installation on a Windows computer at the remote site**. It includes the monitoring runtime, a Windows service, a tray icon and a Start menu configuration tool. It runs independently of the signed-in user. No local Python installation, Docker engine, database or inbound Stratum Relay port is required.

## Guided setup (recommended)

From an administrator session, select **Relays › All relays › Download** and, under Windows, **Installer (MSI)**. Transfer the installer to the site computer. From MSI 0.5.0 it works with a direct TLS hub and with a hub published through [Cloudflare Tunnel](cloudflare-tunnel.md#windows-app-through-the-tunnel).

The bundled x64 MSI 0.4.0 came from [Windows build 50418116671](https://github.com/smontgomery-dev/stratum/actions/runs/50418116671) at `12510c0`. Its SHA-256 is `4b8af0e0134e0e4d7aeb4d92111e36b34233fe924f8f303ba412a7aec874d66e`.

Version 0.3.0 and later pair with a setup code, so there are no certificate files to prepare. This needs a hub with [built-in certificates](connectors.md#one-line-site-install).

1. In Stratum, open **Sites → Stratum Relays** for the site, choose **Windows**, enter a Stratum Relay name and choose **Create setup code**. Choose **Copy** next to the code. It holds the hub address and a one-time code, and works for one hour.
2. On the site computer, download the installer (**Download the installer**, or open the link from **Copy link**) and run it: **Welcome**, then **Install**. On the last page keep **Open the guided setup now** ticked and choose **Finish**. Approve administrator access.
3. The setup asks for one thing:
   - **Setup code**: paste the code from step 1 and choose **Connect**. A code copied on the same computer is filled in already. The code names the hub, so there is no address to type.
   - **Connect** pairs, tests the secure connection, saves the settings, starts the service and waits for the hub to confirm, showing each step as it goes. If something fails it says why and offers **Try again**, or **Back** to paste another code. A failed hub identity check never sends the code.
   - **Finish** shows the live status, the Stratum Relay name, the hub and the networks it monitors.

The site makes its own private key and only sends a certificate request, after it has checked the hub's CA against the fingerprint in the setup code. The networks come from the site's settings in Stratum. If the site has none yet, the setup asks for them. To run it again, open **Stratum Site Connector** from Start and choose **Guided setup**. **Use my own certificates** on the first page, or **Advanced settings** at the end, opens the certificate-folder settings described below.

![Guided setup finish page with simulated pairing](windows-setup.png)

How a site pairs lives in `windows/site_pairing.py`. The setup only calls a method's `pair(host, secret, folder, transport=...)`, so another method can be added there without changing the pages.

On a tunnel hub the setup code starts with `https://`, for example `https://stratum.example.net CODE.FINGERPRINT`. That tells the app to pair, test and run through the tunnel (`"transport": "tunnel"` in `Site\connection.json`), where the hub proves its key inside the connection. Without it the app uses direct mutual TLS, as before.

## Where the private key is kept

After pairing, the service moves its key into the computer's TPM (Microsoft Platform Crypto Provider) at its first check-in, usually within a minute. From then on `Site\updates\identity` holds a reference to the key, not the key, and the key cannot be copied off the computer. Without a usable TPM the key goes to Windows key storage with export blocked, which is software protection. **Sites → Stratum Relays** in Stratum shows which one each Stratum Relay uses. The `key.pem` left in the `Site` folder is the pairing key: its certificate stops working an hour after the move. A key in the TPM is tied to this computer, so a replaced motherboard or a cleared TPM needs a new setup code. See [connector-security.md](connector-security.md#key-protection).

## Advanced settings with your own certificates

![Stratum Site Connector configuration window](windows-connector.png)

## Tray icon

Version 0.2.0 adds a status icon for each signed-in Windows session. It starts at sign-in or when you open **Stratum Site Connector** from Start. If it is hidden, expand the notification area on the taskbar. The service continues running when nobody is signed in.

![Connected, standby, connecting, error and stopped tray icons](windows-tray-states.png)

- Hover to read the status. Green means connected, blue means standby, yellow indicates a transition or retry, red requires attention, and gray indicates a stopped service or unavailable link status.
- Click to see connection details and open **Stratum Relay settings**. Settings require administrator access. The icon refreshes every two seconds. Press Escape to dismiss the panel.
- Right-click for settings, refresh or **Exit tray icon**. Exiting closes the helper until you relaunch it or sign in again. To stop monitoring, use **Stop service** in the administrator settings.

![Connected status panel with a shortcut to Stratum Relay settings](windows-tray.png)

The tray checks Windows service state and reads a single status word. It does not open the profile, contact the hub or read credentials. After upgrading from 0.1.0, use **Save & connect** once to grant interactive users read access to the status file alone. Monitoring resumes without it. Existing secret files retain their restricted permissions.

## Before installing

1. Use a dedicated x64 Windows host with a graphical desktop for configuration and local administrator access. Use a trusted build of `Stratum-Site-Connector-x64.msi`. Preview builds are unsigned. Verify the checksum with the trusted release source before installation.
2. Upgrade the full install and start the [central hub](connectors.md#2-start-the-hub). The site always opens a WebSocket over mutual TLS to **TCP 443**. Each request for work and each result travels on this outbound connection. The central server never dials a site listener.
3. Configure DNS and your central firewall. For `stratum.mydomain.com`, the selected hostname on 443 must reach the **Stratum Relay hub** with TLS intact. If that name already fronts the web dashboard, use a different name such as `connector.mydomain.com`, with SNI passthrough or a separate address. Point that name at the external listener and forward to the hub on 8443. A dashboard URL alone cannot accept site connections.
4. Prepare the [certificate folder](connectors.md#1-prepare-the-installation) for this specific site. It must contain `ca.pem` for the hub CA, `cert.pem` for the client certificate chain and `key.pem` for its matching private key. The unattended service requires an unencrypted PEM key protected by file permissions. Include `devices.pem` for private device HTTPS trust and `known_hosts` for verified fixed SSH reads if needed. For [remote Stratum ChangeGuard](changeguard.md#remote-sites), install the updated MSI and include the separate grant file, host keys and pinned public key before saving. Protect the original folder. Never copy central server keys or another Stratum Relay's key.
5. Allow the site host outbound DNS, TCP 443 to the hub and the approved management protocols to its local devices. A firewall rule opening inbound TCP 443 at the site is unnecessary.
6. From MSI 0.4.0 the Stratum Relay also receives [syslog and SNMPv3 traps](syslog.md) from the site's devices on UDP 514, TCP 6514 (syslog over TLS) and UDP 162. The installer adds inbound Windows Firewall rules for those ports, limited to the Stratum Relay program and (from 0.9.0) to [private sources and the site's networks](syslog.md#host-firewall), and removes them on uninstall. The Stratum Relay still drops anything from outside the site's management networks. If another program already uses one of the ports, such as the Windows **SNMP Trap** service on UDP 162, that listener is reported on the Syslog page with the program's name and the others keep working. From 0.9.0 you can [choose another port](syslog.md#another-port-when-514-or-162-is-taken). The syslog TLS certificate is kept in `Site\updates\intake\syslog-tls`. The ports can be changed [in the console](syslog.md#in-the-console); MSI 0.9.1 opens UDP 5140, 5162, 5514, 10162 and 10514 too, so that works without a visit.

## Connect

1. Run the MSI. Open **Stratum Site Connector** in the Windows Start menu and approve administrative access. If the guided setup opens, choose **Use my own certificates**.
2. Enter a bare hub hostname, such as `stratum.mydomain.com`. The port is fixed. Enter the smallest approved IPv4 ranges under **Site management networks**. The hub independently checks the organization and site ranges.
3. Browse to the prepared certificate folder. Choose **Test hub** to verify server identity, client certificate trust and the Stratum Relay protocol. This does not register the Stratum Relay, claim work or consume a code.
4. As a platform administrator or an administrator with Full access to the organization, choose **Sites → Stratum Relays** in the dashboard. Check the site, choose a name, and select **Create pairing code**. Creating the first code switches that site to remote polling immediately.
5. Paste the single-use code into the masked field and choose **Save & connect** within one hour. The service confirms pairing, removes its stored code and reconnects later using the certificate. Confirm **Connected** in the dashboard and compare the certificate fingerprint. Close the menu or sign out. Windows starts the service automatically on subsequent boots.

Use **Stop service** and **Start service** in the menu for maintenance. To change a hostname, update the field and save again. Leave the code blank when resuming an already paired certificate. For a replacement certificate, pair a new registration and revoke the old one. The routing option enables only supported read operations and also requires routing enabled on the hub. Interactive terminals remain unavailable over this channel. [Remote Stratum ChangeGuard](changeguard.md#remote-sites) requires separate authorization.

## Administration

- The computer can also run the [DHCP/DNS agent](dhcp-dns-agent.md#on-the-same-computer-as-the-stratum-relay), as a second service named `StratumDhcpDnsAgent` (from 0.10.0). Choose **DHCP/DNS agent** in the settings window.
- The service name is `StratumSiteConnector` and its display name is `Stratum Site Connector`. It runs as `LocalService` with its own service SID. Inspect with `Get-Service -Name StratumSiteConnector`.
- The configuration tool copies the selected material into the protected `Site` directory beneath the installation folder, normally `C:\Program Files\Stratum Site Connector\Site`. Administrators and SYSTEM manage the files. The service can read its configuration, write the status file and delete the used code. The configuration tool never displays the saved private key or pairing code.
- **Test hub** failures usually indicate DNS, trust, clock, TCP routing or TLS termination problems. If the service reconnects but pairing is rejected, verify the registration has not been revoked and the code is still valid. A pairing code cannot be reused with another certificate.
- The Stratum Relay keeps its own code on the central version by itself. See [automatic Stratum Relay updates](connectors.md#automatic-stratum-relay-updates). While it switches, the menu shows **Installing a Stratum Relay update from the hub**. The app around it [updates itself too](connectors.md#automatic-updates-of-the-install-itself), through the service **Stratum Updater**. An MSI is only needed when the console says **Installer needed once** or **Needs reinstall**.
- To upgrade, close the menu, exit any running tray icons and install the newer MSI. From 0.2.1 the installer keeps the saved profile, certificates and `updates` folder, restores the service SID that a reinstall would drop, and starts the service, so a paired site reconnects by itself. With no saved profile the service stops again at once and waits for **Save & connect**. To decommission, exit the tray icon, revoke the Stratum Relay centrally and uninstall it through Windows **Installed apps**. The protected site settings survive removal for upgrades. Securely retire the remaining `Site` directory and source credentials when decommissioning the host.
- The site keeps completed monitoring results only in memory within the job lifetime. A WAN failure pauses new reads. For redundancy, install the MSI on a second Windows computer at the site with its own certificate folder and pair it as a backup. See [redundant Stratum Relays](connectors.md#redundant-stratum-relays-at-one-site). In active/standby mode the waiting host's menu shows **Standby**.

## Rebuild and verify

Use x64 CPython 3.12 on Windows with Tcl/Tk, `msilib` and a clean build environment. Run these commands from the repository root.

```powershell
python -m venv .ui_cache\win-release
& .\.ui_cache\win-release\Scripts\python.exe -m pip install -r windows\requirements-build.txt
& .\.ui_cache\win-release\Scripts\python.exe windows\build.py
```

The result is `dist\Stratum-Site-Connector-x64.msi`. The Windows Stratum Relay workflow builds the MSI separately from the full installation. Its disposable Windows job installs the MSI, exercises the real service against loopback port 443, checks restart and revocation behavior, then uninstalls the product. It uses temporary credentials and no physical devices. For local validation without registering a service, point `STRATUM_TEST_WINDOWS` at a fresh administrative extraction's directory containing `StratumConnector.exe` and run `python tests/connector_install.py` in the full development environment.
