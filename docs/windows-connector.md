# Stratum Site Connector for Windows

The x64 MSI is a **separate installation on a Windows computer at the remote site**. It includes the monitoring runtime, a Windows service, a tray icon and a Start menu configuration tool. It runs independently of the signed-in user. No local Python installation, Docker engine, database or inbound connector port is required.

![Stratum Site Connector configuration window](windows-connector.png)

## Tray icon

Version 0.2.0 adds a status icon for each signed-in Windows session. It starts at sign-in or when you open **Stratum Site Connector** from Start. If it is hidden, expand the notification area on the taskbar. The service continues running when nobody is signed in.

![Connected, standby, connecting, error and stopped tray icons](windows-tray-states.png)

- Hover to read the status. Green means connected, blue means standby, yellow indicates a transition or retry, red requires attention, and gray indicates a stopped service or unavailable link status.
- Click to see connection details and open **Connector settings**. Settings require administrator access. The icon refreshes every two seconds. Press Escape to dismiss the panel.
- Right-click for settings, refresh or **Exit tray icon**. Exiting closes the helper until you relaunch it or sign in again. To stop monitoring, use **Stop service** in the administrator settings.

![Connected status panel with a shortcut to connector settings](windows-tray.png)

The tray checks Windows service state and reads a single status word. It does not open the profile, contact the hub or read credentials. From MSI 0.2.1 an upgrade grants interactive users read access to the status file alone, without opening settings. Existing secret files retain their restricted permissions.

## Before installing

1. Use a dedicated x64 Windows host with a graphical desktop for configuration and local administrator access. Use a trusted build of `Stratum-Site-Connector-x64.msi`. Preview builds are unsigned. Verify the checksum with the trusted release source before installation.
2. Upgrade the full install and start the [central hub](connectors.md#2-start-the-hub). The site always opens a WebSocket over mutual TLS to **TCP 443**. Each request for work and each result travels on this outbound connection. The central server never dials a site listener.
3. Configure DNS and your central firewall. For `stratum.mydomain.com`, the selected hostname on 443 must reach the **connector hub** with TLS intact. If that name already fronts the web dashboard, use a different name such as `connector.mydomain.com`, with SNI passthrough or a separate address. Point that name at the external listener and forward to the hub on 8443. A dashboard URL alone cannot accept site connections.
4. Prepare the [certificate folder](connectors.md#1-prepare-the-installation) for this specific site. It must contain `ca.pem` for the hub CA, `cert.pem` for the client certificate chain and `key.pem` for its matching private key. The unattended service requires an unencrypted PEM key protected by file permissions. Include `devices.pem` for private device HTTPS trust and `known_hosts` for verified fixed SSH reads if needed. For [remote ChangeGuard](changeguard.md#remote-sites), install the updated MSI and include the separate grant file, host keys and pinned public key before saving. Protect the original folder. Never copy central server keys or another connector's key.
5. Allow the site host outbound DNS, TCP 443 to the hub and the approved management protocols to its local devices. A firewall rule opening inbound TCP 443 at the site is unnecessary.

## Connect

1. Run the MSI. Open **Stratum Site Connector** in the Windows Start menu and approve administrative access.
2. Enter a bare hub hostname, such as `stratum.mydomain.com`. The port is fixed. Enter the smallest approved IPv4 ranges under **Site management networks**. The hub independently checks the organization and site ranges.
3. Browse to the prepared certificate folder. Choose **Test hub** to verify server identity, client certificate trust and the connector protocol. This does not register the connector, claim work or consume a code.
4. As a platform administrator, choose **Sites → Connectors** in the dashboard. Check the site, choose a name, and select **Create pairing code**. Creating the first code switches that site to remote polling immediately.
5. Paste the single-use code into the masked field and choose **Save & connect** within ten minutes. The service confirms pairing, removes its stored code and reconnects later using the certificate. Confirm **Connected** in the dashboard and compare the certificate fingerprint. Close the menu or sign out. Windows starts the service automatically on subsequent boots.

Use **Stop service** and **Start service** in the menu for maintenance. To change a hostname, update the field and save again. Leave the code blank when resuming an already paired certificate. For a replacement certificate, pair a new registration and revoke the old one. The routing option enables only supported read operations and also requires routing enabled on the hub. Interactive terminals remain unavailable over this channel. [Remote ChangeGuard](changeguard.md#remote-sites) requires separate authorization.

## Administration

- The service name is `StratumSiteConnector` and its display name is `Stratum Site Connector`. It runs as `LocalService` with its own service SID. Inspect with `Get-Service -Name StratumSiteConnector`.
- The configuration tool copies the selected material into the protected `Site` directory beneath the installation folder, normally `C:\Program Files\Stratum Site Connector\Site`. Administrators and SYSTEM manage the files. The service can read its configuration, write the status file and delete the used code. The configuration tool never displays the saved private key or pairing code.
- **Test hub** failures usually indicate DNS, trust, clock, TCP routing or TLS termination problems. If the service reconnects but pairing is rejected, verify the registration has not been revoked and the code is still valid. A pairing code cannot be reused with another certificate.
- The connector keeps its own code on the central version by itself. See [automatic connector updates](connectors.md#automatic-connector-updates). While it switches, the menu shows **Installing a connector update from the hub**. An MSI is only needed when the console says **Needs reinstall**.
- To upgrade, close the menu, exit any running tray icons and install the newer MSI. From 0.2.1 the installer restores the paired site by itself: it keeps the saved profile and certificates, restores the service SID, the protected `updates` folder and the status permission, and starts the service again. A new install with no saved profile still waits for **Save & connect**. Before 0.2.1, choose **Save & connect** once after upgrading. To decommission, exit the tray icon, revoke the site connector centrally and uninstall it through Windows **Installed apps**. The protected site settings survive removal for upgrades. Securely retire the remaining `Site` directory and source credentials when decommissioning the host.
- The site keeps completed monitoring results only in memory within the job lifetime. A WAN failure pauses new reads. For redundancy, install the MSI on a second Windows computer at the site with its own certificate folder and pair it as a backup. See [redundant connectors](connectors.md#redundant-connectors-at-one-site). In active/standby mode the waiting host's menu shows **Standby**.

## Rebuild and verify

Use x64 CPython 3.12 on Windows with Tcl/Tk, `msilib` and a clean build environment. Run these commands from the repository root.

```powershell
python -m venv .ui_cache\win-release
& .\.ui_cache\win-release\Scripts\python.exe -m pip install -r windows\requirements-build.txt
& .\.ui_cache\win-release\Scripts\python.exe windows\build.py
```

The result is `dist\Stratum-Site-Connector-x64.msi`. The Windows site connector workflow builds the MSI separately from the full installation. Its disposable Windows job installs the MSI, exercises the real service against loopback port 443, checks restart and revocation behavior, then uninstalls the product. It uses temporary credentials and no physical devices. For local validation without registering a service, point `STRATUM_TEST_WINDOWS` at a fresh administrative extraction's directory containing `StratumConnector.exe` and run `python tests/connector_install.py` in the full development environment.
