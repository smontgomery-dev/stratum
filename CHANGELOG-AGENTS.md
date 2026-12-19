# Stratum agent change log

Shared log for every agent (Codex, ChatGPT, Claude). Rules and pickup steps are in [AGENTS.md](AGENTS.md); the current work queue is [docs/agents/NEXT.md](docs/agents/NEXT.md). Run `python handoff.py --since <commit>` to see the newest entry on each branch. Older entries including the 2026-12-17 shared base handoff are in [docs/agents/CHANGELOG-AGENTS-archive.md](docs/agents/CHANGELOG-AGENTS-archive.md) (search it, do not read it in full).

- Entry heading `## YYYY-MM-DD · <Claude|Codex> · <title>`, newest on top. Fields: branch with base and tip, `API and data`, `Migrations`, `Checks`, `- Next —`, `- Watch —`, plus public `- Feature —` / `- Fix —` lines for release notes.
- Migration numbers in use: 001–044 (030 `claude/issues-dashboard`, 031 and 033 `claude/syslog-logging`, 032 `claude/vxlan-evpn-wizards`, 034 `claude/switch-offboarding`, 035 `claude/meraki-orgs-sites`, 036 `claude/network-recommendations`, 037 `codex/features-next` release acknowledgement, 038 `codex/features-next` configured SSIDs, 039 `claude/unifi-api` UniFi actions, 040 `claude/sso-duo-entra` single sign-on, 041 `codex/release-candidate` fleet queue indexes, 042 `codex/release-candidate` HA coordination, 043 `claude/deployment-hardening` cluster health, 044 `claude/deployment-hardening` sample status and dashboard indexes, 045 `claude/console-in-app` console access). 045 `claude/console-in-app` console access. Next free 046. Check every branch before claiming the next one.

## 2026-12-19 · Claude · Add and remove port security MACs, and read Catalyst IOS XE 26.x tables

- Branch `claude/port-security-macs` · base `fa74ce7` (`codex/one-command` after PR #10) · tip is the commit adding this entry. Sam asked to add MACs to a switch port's port security from the port panel and to list the allowed MACs. His C9200-48P on IOS XE 26.2 showed "Secure MAC table unavailable" and "No current MAC table for this switch".
- Cause — `drivers.XE_TABLES` allowed only 16.12 and 17.3–17.18, so `Catalyst.supplement` skipped every optional table (MAC, LLDP, CDP, ARP, psecure) on 26.x. YangModels `vendor/cisco/xe/2611` and `2621` carry the same six oper models as 17.18.1 with only added leaves, so XE_TABLES now includes `26.[12]` (this also widens `config_reader.RELEASES["iosxe"]`). New `XE_SECURE` (17.6+ and 26.1/26.2): a RESTCONF 404 on psecure-oper is an empty table (`_secure=[]`), so ports read "No secure addresses on this port" instead of unavailable.
- ChangeGuard intent `port_security` (workflows.py `port_security_plan`, wizard_commands.py `secure_mac`/`port_security_lines`, site_guard.py) — fields `action` add/remove, `mac`, optional `voice=yes`, `source` static/sticky. Admin only. One IOS XE or NX-OS access port. Plans read the newest `wired_reports` secure list to refuse duplicates and require removals to match a static/sticky entry (and its voice/source) from the last poll. Lines compile from fields only, so connectors reproduce them. Deploys on the usual `supported()` targets (C9300 17.12, N9K 10.3); otherwise, and for Nexus removals, the plan carries `reference` lines and a note, `lines=[]`, so `apply_blocked` and a rehearsal.
- Console — app.js port-security box: **Add MAC** and per-row **Remove** for admins (IOS XE/NX-OS access ports, fresh poll); workflows.js `editPortSecurity` dialog; non-reference plans now show device notes. style.css for the buttons.
- Feature — Add or remove allowed MAC addresses on a switch port's port security from the port panel, reviewed and applied through ChangeGuard or given as lines to paste.
- Fix — Catalyst switches on IOS XE 26.1 and 26.2 now show their MAC table, neighbors and port security addresses.
- Fix — Network › Clients no longer tells an administrator they need an administrator account when no switch has reported a MAC table yet.
- API and data — `POST /change-plans` and `/changeguard` accept kind `port_security`. No new routes. Migrations — None. Next free 046 (045 is `console_access`; the save-to-startup branch also asked for 045, so re-check with handoff.py).
- Checks — full pytest 704 passed / 18 skipped before the last two small edits; test_changeguard (new: ChangeGuard apply, validation refusals, connector recompile, by-hand plan for C9200 26.2), test_wired (26.x tables, 404 empty secure table; two older assertions updated for the empty-table rule) rerun after them. Ruff check, ruff format on touched files, `node --check` on every root JS file. Playwright on the offline demo (dc1-spine-01 Ethernet1/36): Add MAC and Remove buttons and both dialogs; added the same steps to `tests/browser.cjs` (not run end to end: it stops at the Sites connector step on this base). Not run: a real switch.
- Next — Sam's switch is a C9200 on 26.2, outside `supported()`, so it gets lines to paste. Qualifying ChangeGuard (archive rollback timer, `configure confirm`) on C9200/C9300 26.x would let these and description/VLAN edits deploy there; it needs a lab switch first.
- Watch — Sam's switch is polled by a site connector, so the 26.x read fix reaches it only once that connector runs this release (drivers.py ships in the connector bundle). siteclients.js note: `readWired` is false for viewers and when no switch reports a MAC table; the note now tells them apart.
- Watch — The site clients list branch (Claude, in progress) also reads MAC tables; it was told XE_TABLES changes here. `routing.py` keeps its own 17.18 cap.

## 2026-12-19 · Claude · Draw each switch face after the real model

- Branch `claude/real-switch-faces` · base `fa74ce7` (`codex/one-command` after PR #10), merged with `78f11ec` (after PRs #12 and #13) · tip is the commit adding this entry. Sam asked for the switch face to match each device's actual front panel; their C9200-48P showed its uplink module as four RJ45 jacks plus a separate Te row.
- Data — New generated `switch_models.js` (79 KB, 907 models: Catalyst 9000/2960-X/3650/3850/1000/1300, Nexus 3000/9300, Arista 7000/720, Juniper EX/QFX5000, Dell S4/S5/N3/Z9, Aruba CX and AOS-S) from the NetBox device-type library (CC0 1.0, commit in the file header) by new `switch_models.py`. It lists built-in front-panel ports and media per model; management, console, stacking and module-bay ports are left out. `hardware()` prefers it over the old hand catalog (kept as fallback).
- visuals.js — `panels`: about 35 model families drawn from a small layout notation (blocks, rows, uplink plates, `nm` network module, rear panel, management/console, vendor label), each checked by hand against the library's front drawings. Unknown models keep the generic blocks of 12. Vendor finishes (`skin-silver`, `graphite`, `slate`, `black`, `white`) replace the Stratum orange rails; the left grille is now the vendor and model label. Catalyst module cages (Gi/Te/Twe/Fo on one cage) collapse to one socket showing the interface in use; module `Gi` is SFP. Jack rows use `top`/`middle`/`bottom` classes instead of nth-child. `switchFace` also exports `modelData` and `panelFor`.
- Fix — The Catalyst 9200 and 9300 uplink module shows one row of SFP cages instead of RJ45 jacks plus a second row of 10G ports.
- Feature — Switch faces now look like the real switch: port blocks, uplink modules, rear ports and console placed where the model has them, in the vendor's colours, for about 35 Cisco, Arista, Juniper, Dell and Aruba families, and with each model's full port list for 900 models.
- API and data — `GET /switch_models.js` (static asset, added to the Dockerfile and `.dockerignore`). No route changes otherwise. Migrations — None. Next free 045.
- Checks — `node tests/switch_face.cjs` (23 layouts plus new checks: Catalyst shared cages, Arista middle cages, 3-row 2U panel, rear panel, model lookup, and every layout names only ports its model has), `node --check`, Ruff on `switch_models.py`, pytest `test_app.py test_deploy.py`. Offline demo in Chrome: seven devices at 1376 px (faces fit the detail view without scrolling) and 390 px. `tests/browser.cjs` still stops at the Sites connector step (`#connector-name`) on this base before reaching the face section, as on the base; its face assertions (54 jacks, 6 wide, labels) were checked with a separate demo script. Not run: full pytest, PostgreSQL, hardware.
- Next — Codex: when `browser.cjs` passes the connector step again, confirm the Central DC face section passes and refresh the switch-face screenshots. Refresh the model table with `python switch_models.py <library clone>` (see docs/switch-face.md).
- Watch — Touches `visuals.js`, `style.css` (switch face block), `index.html` script list and the Dockerfile `COPY` list. Layouts are checked against drawings, not hardware (NEXT.md item 9 "switch face port maps per model").

## 2026-12-19 · Claude · Clients at a site, wired and wireless, with IP and MAC

- Branch `claude/site-clients` · base `fa74ce7` (`codex/one-command` after PR #10), merged with `880c093` (after PR #12) · tip is the commit adding this entry. Sam asked for a "Clients" section at a site that lists every wired and wireless client with its IP and MAC.
- Console — new `siteclients.js` and **Network → Clients** (`#/site-clients`, title "Clients"; also **Clients** on each Sites row and in Site settings). Reads `GET /wired?site=` (administrators) and `GET /wireless/clients?site=` in parallel and merges them in the browser: one row per MAC; a station a controller reports wins over its switch-learned MAC; a wired MAC on several ports keeps the lowest `monitor.explain` rank. Columns Client, IP address, MAC address, Type, Connected to (switch · port with VLAN, or AP with SSID and band), Site (no site chosen), Last poll. Tiles Clients / Wired / Wireless / No IP reported act as filters; search, wired/wireless filter, sort by name, IP (numeric), MAC or connection, paging by 50. Rows open the switch port, the client panel or the AP drawer. `monitor.js` exports `tag` and `valid`; `ap.js` opens the client panel from the new view too. New nav icon `clients` (vector). Dockerfile `COPY`, `.dockerignore` and `index.html` list the new script.
- Feature — Network › Clients lists every wired and wireless client at a site with its IP address and MAC address, and what it connects to.
- API and data — Only a static route, `GET /siteclients.js` in `api.py` (with `test_app.py` asset lists). Viewers get wireless rows only (with shortened MACs), like the existing pages; `monitor_only` accounts cannot open it.
- Migrations — None. Next free 045.
- Checks — `node --check` on changed scripts; offline demo in Chrome (Playwright) at 1440×900 and 390×844: Sites → Clients, wired/wireless filters, unique MACs, search, station panel and port detail open. New `tests/browser.cjs` step after Wireless clients (not run end to end here: the suite stops at the Sites connector step on this base, see the entry below). pytest test_deploy, test_app, test_wired, test_wireless (72 passed, 2 skipped); Ruff on api.py. Not run: real switches or controllers, PostgreSQL (no server change).
- Next — Check on Sam's lab that a C9800 or UniFi station's MAC collapses with the switch-learned one (MAC formats are compared as bare hex). A server-side `GET /sites/clients` would be the next step if a site lists thousands of clients.
- Watch — Touches `app.js` (titles, render, accessible, site actions), `index.html` nav, `ap.js`, `monitor.js` exports, `style.css`, `Dockerfile`, `.dockerignore`. Coordinate with PR 12 (terminal) and the Microsoft 365 sign-in work if they edit the same nav or `app.js` blocks.

## 2026-12-19 · Claude · Set up the remote console from the device page

- Branch `claude/console-in-app` · base `cc647a4` (`codex/one-command` after PR #11) · tip is the commit adding this entry. Sam wants the Terminal to work for every switch from the app, with no per-device server commands or grant files.
- Migrations — **045** `console_access(device PK → devices ON DELETE CASCADE, host_key known_hosts line, secret encrypted [user, password] or NULL = monitoring login, access observe|configure, actor, stamp)`. Next free 046.
- API and data — `GET /devices/{uid}/access` adds `setup` (why setup is unavailable, or null), `configured`, `monitoring_login`. New admin routes: `POST /devices/{uid}/console-setup/key` (reads the SSH host key with no login; returns `fingerprint`, `algorithm`), `POST /devices/{uid}/console-setup {fingerprint, access, username?, password?}` (re-reads the key, 409 if it changed), `POST /devices/{uid}/console-setup/remove`. Audited.
- Gateway — `grant(user, row, c)`: operator file grants first, then `stored_grant()` for any admin in scope (expires `FOREVER`). `unavailable()` gives fixed reasons (`STRATUM_CONSOLE=off`, connector site, outside management networks). DB entries carry `host_key` and connect with `asyncssh.import_known_hosts`. The monitoring login is used without its `;pin=`. `host_key()`/`known_hosts_line()` moved here; `console_grants.py` reuses them. Offboard purge and Replace delete `console_access`.
- Console — Terminal panel: **Read SSH key** → fingerprint → monitoring login or another → Configure/Observe → **Trust this key and turn on console**; **Change SSH login or key** when configured.
- Feature — Turn on a switch's Terminal from its device page: confirm its SSH key and use the monitoring login or another login. No server commands.
- Checks — pytest: new `test_console_setup.py` (monitoring login opens a session with the bare login and the pinned key only, another login stored encrypted, remove, wrong fingerprint, connector site, viewer, `STRATUM_CONSOLE=off`, offboard), updated `test_network.py`, `test_console_grants.py`, and the full root suite. Not run: browser check of the panel, Sam's switch.
- Next — Console for connector sites would need SSH carried over the connector link (connector code, coordinate with that work).
- Watch — The browser must use the HTTPS origin Stratum knows (`STRATUM_CONSOLE_ORIGIN` or the public URL); a LAN `http://` address cannot open the console.

## 2026-12-19 · Claude · Simplify the Settings update tab and make in-app updates dependable

- Branch `claude/simple-updates-tab` · base `8003a76` (`codex/one-command` after PR #9) · tip is the commit adding this entry. Sam asked for a simpler Updates tab that works every time.
- Problems found — During a build (minutes) the updater wrote no heartbeat, so the page said "updater not running" mid-update and refused requests. Services were stopped for the whole build. A failed fetch kept offering a stale update, and a failed update hid itself ("up to date"). Git errors reached the page raw. The updater never ran its own new code after an update. "Check now" looked like it did nothing until the next slow refresh.
- updater.py — Background heartbeat thread writes `/state/update/heartbeat` every 5 s (updates.py takes the newer of it and status.json). Update order is now check → download → build (old version keeps running) → stop → backup → start → health → verify; a failed build resets the code, rebuilds the old images and stops nothing. Rollbacks follow the same order. `explain()` turns token, missing-branch and offline Git errors into one sentence with the fix; a failed check clears `available`. `checking` flag while fetching. After any outcome the updater checks again. When an update changes `updater.py`, `system_backup.py` or `Dockerfile.updater`, a short-lived `<project>-updater-restart` helper container recreates the updater on its new image (never fails the update). On start the updater keeps the last run and checks once. Status adds `folder`.
- Console (settings.js, style.css) — Updates tab is one status card (up to date / available / updating with live steps / could not check / off with a copyable `stratumctl updates on` command), the last run folded to one line (opens by itself on failure, with a plain-words outcome), two auto-saving selects, and rollback folded into "Roll back to an earlier version". "How your data is kept" panel and Save button removed. The page reloads itself when the running commit changes. Failed state label is "Failed, nothing changed".
- Feature — Settings › Updates is now one simple card that says whether Stratum is up to date and offers the one button to press, with the last update and rollback folded away.
- Fix — Updates no longer report the updater as stopped during a long build, keep monitoring running while the new version builds, and explain GitHub token problems in plain words.
- Fix — A failed update is offered again instead of showing "up to date", and the updater restarts on its own new code after an update that changes it.
- API and data — `GET /system/update` adds `checking` and `folder`; `enabled` also reads the heartbeat file. No new routes.
- Migrations — None. Next free 045.
- Checks — pytest (test_updater.py: build-first order, failed build changes nothing, refused fetch explained, heartbeat, updater restart, restart keeps last run), full pytest, Ruff. Real Docker Compose lab (SQLite, local Git origin, lab-only updater image because the sandbox cannot reach the Alpine mirror): installed, `stratumctl updates on`, three updates through the page in a browser (about 55 s each, including one that restarted the updater), a failed build (nothing stopped), and a release failing `update_check.py` that restored the backup and previous version by itself. Not run: PostgreSQL, a real GitHub token, the Alpine updater image. `tests/browser.cjs` stops at the Sites connector step (`#connector-name`) on this base before reaching Settings, before and after this change; its Settings section passes when run alone.
- Next — Codex: please run `tests/browser.cjs` end to end once the connector thread lands, and check the Alpine `Dockerfile.updater` image on the release-candidate CI. The first upgrade onto this branch must use `sudo ./stratumctl upgrade` so the updater image is rebuilt; after that the updater refreshes itself.
- Watch — Touches `updater.py` and `settings.js` (coordination files). No connector files changed. CHANGELOG-AGENTS entries from 2026-12-17 moved to the archive (log was over 25 KB).
## 2026-12-19 · Claude · One command to turn on the remote console for a switch

- Branch `claude/console-grant` · base `8003a76` (`codex/one-command` after PR #9) · tip is the commit adding this entry. Sam's Catalyst came online and the Terminal said an administrator must grant SSH access, which needed a hand-written grant file.
- stratumctl — `console-grant SWITCH [--days N] [--for USER] [--observe] [--remove]`: runs new `console_grants.py` in a one-off `api` container as root with `./console-secrets` at `/grant-out`; reads the host key with `asyncssh.get_server_host_key` under the gateway's kex and host key policy (no login), asks to confirm the SHA-256 fingerprint and for the console login, writes `grants.json` and `known_hosts` (0600, uid 10001), replacing this switch's earlier entries. Sets `STRATUM_CONSOLE_GRANTS=/console-secrets/grants.json` and recreates `api` when it was unset. Refuses connector-polled sites, controllers, UniFi and HA nodes.
- Console — the Terminal notice names the command.
- Feature — `./stratumctl console-grant SWITCH` turns on the remote console for a switch after you confirm its SSH key.
- API and data — None. Migrations — None. Next free 045.
- Checks — pytest: new `test_console_grants.py` (grant and key files, replace and remove, refusal paths, the API's `/access` accepts the grant, host key from a real asyncssh server), test_deploy, test_hardening. Not run: the command on a Docker host, Sam's switch.
- Next — Console through site connectors is not supported (the gateway requires the server's own collector).
- Watch — The browser must use the origin in `STRATUM_CONSOLE_ORIGIN` or the public URL, so a LAN `http://` address cannot open the console.

## 2026-12-19 · Claude · Quick Delete button and a clearer RESTCONF error

- Branch `claude/device-delete` · base `f887d2d` (`codex/one-command` after PR #8) · tip is the commit adding this entry. Sam asked for an easy delete with a 10-second confirm timer, and the trusted 9800 then failed with the generic "Check credentials, platform and API support".
- Console — Device page **Delete** (admins, not UniFi members): one dialog, the Delete button unlocks after a 10-second countdown (Sam asked for it), then calls the existing `POST /devices/{uid}/offboard` with `history=delete`, `snmp=keep` and the device name. No API change. Offboard stays for archives and removal lines.
- Drivers — `observe()` on IOS XE and Catalyst 9800 now says `RESTCONF_EMPTY` ("RESTCONF returned no data. Enable restconf … privilege 15 account.") instead of the generic reason when the reads return nothing usable.
- Feature — Device pages have a Delete button that removes a device and its history after a 10-second countdown.
- Fix — Catalyst and Catalyst 9800 polls that get no RESTCONF data now say to enable restconf and use a privilege 15 account.
- Migrations — None. Next free 045.
- Checks — pytest: test_device_pins, test_offboard, test_compat_matrix, test_wireless, test_wireless_matrix, test_app, test_connection (260 passed). Not run: browser check of the dialog.
- Next — Classic IOS polls need `DEVICE_KNOWN_HOSTS`; an SSH host-key "trust on confirm" like the HTTPS pin would remove that step. Not started.
- Watch — None.

## 2026-12-19 · Claude · Trust self-signed switch certificates by fingerprint

- Branch `claude/switch-cert-pin` · base `b0b15e5` (`codex/one-command` after PR #7) · tip is the commit adding this entry. Sam's Catalyst (IOS XE, RESTCONF) showed "Connection or TLS failure": its built-in self-signed certificate cannot be verified by any `DEVICE_CA` bundle, so every poll stopped at the handshake.
- API and data — `POST /devices/{uid}/certificate {fingerprint}` (admin, scoped, audited `trust certificate`): accepts only the fingerprint the latest sample reported, stores the account as `<login>;pin=<sha256>` (replacing an earlier pin) and sets `due=0`. `remote_results.Identity` gains optional `fingerprint`, so connector poll results may carry it (Check already did).
- Drivers — `drivers.account()` splits login and pin; `device_trust()` picks `pinned_transport` (the UniFi pinning code) when a pin is set. Used by `HttpsMonitor.client`, `ArubaMobility`, `ArubaSession` login, and `ssh_connect` strips the pin, so SSH paths (terminal, guard, vPC, routing, config reads) never send it. `PINNABLE` lists the HTTPS platforms; UniFi keeps `site;pin=;port=`. `certificate_problem()` gives fixed reasons: untrusted or changed certificate plus the fingerprint (read again without sending anything), or "Connection refused on port N". `pin_context()` now allows `SECLEVEL=1` for 1024-bit built-in certificates; the pin compares the exact certificate.
- Console — Switch and wireless controller pages (Catalyst 9800, Aruba Mobility) show the fingerprint and **Trust this certificate and poll again** when a poll reports one. Add switch: Test connection offers **Trust this certificate and test again** for every HTTPS platform, not only UniFi.
- Fix — Switches and wireless controllers with a self-signed HTTPS certificate, such as the built-in one on Cisco Catalyst and Catalyst 9800, can be trusted by their SHA-256 fingerprint from the device page or while adding them.
- Fix — A switch that refuses the connection now says which port was refused instead of "Connection or TLS failure".
- Migrations — None. Next free 045.
- Checks — pytest: new `test_device_pins.py` (real TLS on loopback: untrusted fingerprint with no request sent, pinned poll carrying the bare login, changed certificate refused, refused port, SSH login, Catalyst 9800 fingerprint and pinned login, API trust flow and permissions) and the full root suite. Not run: Sam's switch, browser screenshots.
- Next — Sam trusts the certificate on the device page after upgrading. If the poll then says "HTTP 401/403", the RESTCONF account needs privilege 15.
- Watch — Connector-polled sites need the connector code update that ships this `drivers.py` (it is in `connector_runtime.MODULES`) before pins work there; an older connector would send `login;pin=…` as the username and get 401.

## 2026-12-19 · Claude · Windows site connector through Cloudflare Tunnel

- Branch `claude/windows-tunnel` · base `8003a76` (`codex/one-command` after PR #9) · tip is the commit adding this entry. Sam publishes Stratum at a Cloudflare-proxied name, which ends TLS at Cloudflare, so the Windows app (direct mutual TLS only) could not pair. Docker sites already had tunnel mode.
- API and data — In tunnel mode `site_install.commands()` now returns `app` = `https://HOST CODE.PIN` and `apps` with that one entry. `/connectors/downloads` and the MSI download no longer hide the MSI in tunnel mode.
- Windows app (MSI 0.5.0) — `site_pairing.read_code` reads an optional `https://` as transport `tunnel` (`Code.transport`); `transport_env()` sets `CONNECTOR_TRANSPORT` for one pairing or probe. `Setup.run(..., transport=)` pairs, probes and saves with it; `site_service.save(..., transport=None)` stores `"transport"` in `connection.json` (None keeps the current one) and `work()` exports it for the service. `site_menu.apply` takes `transport=` after `settings`, so existing positional callers are unchanged. The bare-code error now says to paste the whole setup code.
- Feature — The Windows site connector pairs and runs through Cloudflare Tunnel: paste the setup code that starts with https://.
- Feature — `./stratumctl set-tunnel HOST --own-cloudflared` switches connectors to the tunnel when your own cloudflared already publishes Stratum.
- Migrations — None. Next free 045.
- stratumctl — `set-tunnel HOST --own-cloudflared` (`tunnel_own`): no token, no `tunnel` profile; sets the connector tunnel settings and probes `/stratum/connector/v1` (any 4xx means it reached Stratum). Sam runs cloudflared on another machine.
- Checks — pytest: new `test_tunnel_with_own_cloudflared`, `test_windows_app_pairs_and_connects_through_tunnel` (guided setup through a TLS-terminating front end on loopback, then the connector reaches "connected"), setup-code parsing, downloads in tunnel mode. MSI build: see the `windows-connector.yml` run on this branch in the PR. Not run: a live Cloudflare account or the Windows GUI.
- Next — After the Windows run passes, commit its MSI at the repo root and update the SHA-256 in `test_connectors.py` and `docs/windows-connector.md`. The app cannot send a Cloudflare Access service token yet; docs ask for a Bypass on `/stratum/`.
- Watch — Cloudflare WAF or Bot Fight Mode on `/stratum/` blocks both the app and Docker sites.

## 2026-12-19 · Claude · Reach the connector hub at a public name as well as the LAN address

- Branch `claude/connector-public-hub` · base `0469cac` (`codex/one-command` after PR #5) · tip is the commit adding this entry. Sam's hub was set to the server's LAN IP (10.10.10.254), the Windows app was given the public name and the bare one-time code, and it refused the code.
- API and data — `CONNECTOR_ALIASES` (comma-separated, Compose passes it to every service): `connector_pki.aliases()`; the hub certificate SAN is `CONNECTOR_HOST` plus the aliases and is reissued when they change. `site_install.commands()` adds `apps` [{host, code}] for each name; `app` is unchanged.
- Console — Windows app tab: "Where is the site computer?" picks the name when there are several; a private-only hub says so. The bare one-time code is hidden behind "Manual install with your own certificates" whenever a setup code exists.
- stratumctl — `set-hub ADDRESS [ALSO...]` writes the aliases, reverts both on failure and warns when a name resolves to Cloudflare's published ranges or does not resolve. `setup` asks for a public name when the hub only has a private address.
- Feature — Connectors can reach the hub at a public name and at the server's LAN address, and the Windows app tab shows the right setup code for each.
- Fix — The Connectors dialog no longer shows the bare one-time code next to the Windows app setup code.
- Migrations — None. Next free 045.
- Checks — pytest (new alias, set-hub and Cloudflare-range tests). Docker lab: `set-hub hub.example.net 192.0.2.2` issued a SAN with both, and `windows/site_pairing` paired over the real hub at both names; the bare code was refused as expected. Browser check of the dialog. Not run: Sam's router, DNS or the Windows app GUI.
- Next — Codex: the Windows app could explain "paste the whole setup code" more plainly than "older pairing code" in the next MSI build. Chart and HA compose files do not pass `CONNECTOR_ALIASES` yet.
- Watch — A Cloudflare-proxied name cannot carry the hub's mutual TLS; the docs and `set-hub` say so.

## 2026-12-19 · Claude · Pair connectors, add networks and update without editing the server

- Branch `claude/connector-setup-updates` (PR #5) · base `aa2cbc8` · tip is the commit adding this entry. Reproduced on a Docker lab install built from `aa2cbc8`: the dialog hands out a raw code (which the Windows app rejects as "an older pairing code") whenever the hub is not ready, and `stratumctl upgrade` fails at "could not read Username" for the private repo without a terminal prompt.
- API and data — `drivers.server_networks()` = `MANAGEMENT_CIDRS` ∪ `/state/management-networks` (cached by mtime); `drivers.permitted()` uses it on central services, so API, worker and hub agree. Connectors never have the file. `tenancy.check_networks(..., user)` lets a platform administrator's organization or site network outside the server list through and appends it (`allow_networks`, audited); others get the plain-words message. Refuses /0–/7, loopback, link-local, multicast and reserved. The hub updates `hub_status.updated` every 30 s; `setup.hub` is now ready, manual (operator certs), starting (tunnel), down (no beat for 90 s) or off.
- Console — Site › Connectors: two steps (site network with inline save, hub) and the name/code form only when both are done.
- stratumctl — `upgrade` asks for a read-only token when `git ls-remote` fails (terminal) or says to run `updates on`, then fetches with prompts off. `set-hub` refuses a busy TCP 443, reverts `CONNECTOR_HOST` when the hub fails to start, and waits for `site_install.enabled()`. `setup` restarts a stopped hub, and its network question is optional. `doctor` only warns about an empty `MANAGEMENT_CIDRS` outside HA and fleet.
- Feature — Add a site's management network in Stratum without editing the server; it is allowed on the server as you save it.
- Feature — The site Connectors dialog says when the connector hub is not running and only offers a setup code the Windows app accepts.
- Fix — Upgrades from a private repository ask once for a read-only token instead of failing on a username prompt.
- Migrations — None. Next free 045.
- Checks — Full pytest; new tests in test_connector_setup.py and test_deploy.py. Real Docker lab (lab compose, bundled PostgreSQL): hub ready, down after stop, `set-hub` restarts it to ready; a site network saved with empty `MANAGEMENT_CIDRS` is allowed and seen by worker and hub; `/connectors` returns the Windows app token. Not run: the updater image (sandbox cannot reach the Alpine mirror), a real GitHub token, the Windows app itself.
- Next — Codex: HA and fleet installs still read only `MANAGEMENT_CIDRS` on hosts that do not share `/state`; consider moving console-added networks to a table if HA needs them. A Settings view to remove console-added networks is not built (remove lines from the file today).
- Watch — The first `upgrade` onto this branch runs the old script, so run `./stratumctl setup` once afterwards.

## 2026-12-19 · Claude · Guide the first site connector and turn on in-app updates from the server

- Branch `claude/connector-setup-updates` · base `aa2cbc8` (`codex/one-command`, what sam's server runs) · tip is the commit adding this entry.
- API and data — GET `/connectors?site=` adds `setup` {server_networks, organization_networks, hub: ready|starting|off}. Saving a site as a platform administrator with a network inside `MANAGEMENT_CIDRS` but outside the organization's ranges now extends the organization's networks (same `check_networks` rules, audited "extend organization networks") instead of a 422. "Network outside MANAGEMENT_CIDRS" now names the network, the server's ranges and the `stratumctl set-networks` command. Console: Site › Connectors shows a three-step readiness list (server networks, site network with inline Save, hub) instead of the dead-end "Edit this site" text; the button reads "Create setup code" when the hub runs its CA. Settings › Updates no longer says "up to date" when the updater is off and explains GitHub credential failures.
- stratumctl — New `set-networks CIDRS`, `updates on|off|forget-token` and `setup`. `updates on` asks once for a read-only fine-grained token when `git ls-remote` fails, verifies it and stores it in `.git/stratum-credentials` (0600) via a repo-local `credential.helper store`, so both the updater container and `upgrade` fetch without prompts. Works on `--lab` installs. `upgrade` runs `setup` at the end in a terminal (skipped with `--yes`, HA and fleet).
- Feature — Site connectors list what pairing still needs and let you set the site's network right in the dialog, then create the setup code for the Windows app.
- Feature — Turn on the in-app Update now button for a private repository with one server command, and finish missing setup at the end of an upgrade.
- Fix — Saving a network the server does not allow now says so in plain words, with the networks it allows and the command to allow it, instead of "Network outside MANAGEMENT_CIDRS".
- Migrations — None. Next free 045.
- Checks — New test_connector_setup.py (3) and two stratumctl sandbox tests in test_deploy.py. Full pytest, Ruff and node --check listed in the PR. Not run on a real Ubuntu host or with a real GitHub token.
- Next — Codex: please check `store_git_token` against the HA/fleet paths (they are refused today) and consider the same credential for `install.sh` clones.
- Watch — The token sits on the server inside `.git`, readable by the checkout owner (root for /opt/stratum). Use a read-only, single-repository token.

## 2026-12-18 · Codex · Check connector links separately from public console assets

- Branch `codex/one-command` · base `d557d13` · tip is the commit adding this entry (see `git log -1 --first-parent -S "Check connector links separately from public console assets" -- CHANGELOG-AGENTS.md`).
- API and data — No runtime changes. The asset test checks both download URLs under `/console/` and requires HTTP 401 without a session.
- Migrations — None. Next free 045.
- Checks — Local asset and connector download tests passed, Ruff clean. On d557d13 the [Linux SQLite job](https://github.com/smontgomery-dev/stratum/actions/runs/50418922113) passed the POSIX mode check and failed only the public asset assertion corrected here. All three images, the Ubuntu upgrade and both recovery jobs passed. Full suites rerun on push.
- Next — Check PR #4 for the new Linux results. Keep protected links separate from the public asset list.
- Watch — This follow-up changes tests and release records only. The Windows MSI is unchanged.

## 2026-12-18 · Codex · Download Windows and Docker connectors from Sites

- Branch `codex/one-command` · base `12510c0` · tip is the commit adding this entry (see `git log -1 --first-parent -S "Download Windows and Docker connectors from Sites" -- CHANGELOG-AGENTS.md`).
- API and data — Platform-admin GET `/connectors/downloads` and `/connectors/download/{filename}` serve SHA-256 values and two fixed packages. Direct TLS gets the bundled x64 MSI. Docker ZIP uses the CLI allowlist. No pairing, auth or DB changes.
- Feature — Download the Windows service installer or Docker connector package from Sites and verify its checksum before pairing.
- Migrations — None. Next free 045.
- Checks — Windows service and in-place upgrade [passed](https://github.com/smontgomery-dev/stratum/actions/runs/50418116671). Local connector tests 17 passed, 1 skipped. Browser downloads, 20 switch layouts, loopback install, 97 route smoke, Ruff, mypy, Compose and Helm passed. Local deployment suite hit a Unix mode assertion on Windows. Linux, PostgreSQL, container and HA checks deferred to PR #4.
- Next — Verify Linux CI and plan MSI code signing. See docs/agents/NEXT.md for MSI refresh.
- Watch — The checked-in 0.4.0 MSI adds 24 MB. Tunnel hubs use Docker only. No GUI password reset was added.

## 2026-12-18 · Codex · Publish the lab console on all IPv4 interfaces after an upgrade

- Branch `codex/one-command` · base `ad473a1` · tip is the commit adding this entry (see `git log -1 --first-parent -S "Publish the lab console on all IPv4 interfaces after an upgrade" -- CHANGELOG-AGENTS.md`).
- API and data — Standalone and lab CLI only. set-listen all|local stages the API binding, verifies it and saves STRATUM_LISTEN to .env. No database, authentication or monitoring changes.
- Feature — Allow network access to an installed console after an upgrade and switch back to localhost without reinstalling.
- Migrations — None. Next free 045.
- Checks — Bash syntax, Ruff, Compose and Helm passed. Ubuntu VM upgrades the parent, tests outside HTTP and reboots in CI on push. Live server not modified.
- Next — See README and docs/install.md. Pull with sudo ./stratumctl upgrade then run sudo ./stratumctl set-listen all. Check the PR #4 VM result.
- Watch — All IPv4 interfaces serve cleartext HTTP. Use only on a trusted lab network. Other installations keep their saved binding.

## 2026-12-18 · Codex · Match the browser login request in the Ubuntu reboot check

- Branch `codex/one-command` · base `df44e2d` · tip is the commit adding this entry (see `git log -1 --first-parent -S "Match the browser login request in the Ubuntu reboot check" -- CHANGELOG-AGENTS.md`).
- API and data — CI only. Send the existing X-Stratum header with the same-origin VM login request. Application authentication unchanged.
- Migrations — None. Next free 045.
- Checks — Job 155537848943 passed Docker setup, limits, database and reboot checksum on 4 GB. Idle snapshot API 87 MiB, worker 83 MiB, DB 43 MiB. Missing request header correctly returned 403. Repeat the whole VM on push.
- Next — Verify login on the new run and retain the private Git mirror for CI.
- Watch — Idle numbers exclude user device load and build peaks. One-liner in README, lab branch codex/one-command.

## 2026-12-18 · Codex · Run every lab assertion before and after reboot

- Branch `codex/one-command` · base `510d3f3` · tip is the commit adding this entry (see `git log -1 --first-parent -S "Run every lab assertion before and after reboot" -- CHANGELOG-AGENTS.md`).
- API and data — CI only. Consume the SSH script before running Compose so a child process cannot swallow the remaining checks. No API or data changes.
- Migrations — None. Next free 045.
- Checks — Shell syntax, mypy (18 files) and Edge passed. VM job 155535813125 installed Docker 29.10.2 and started three healthy services but skipped saving the settings checksum. Rerun on push.
- Next — Check ubuntu-lab in PR #4 for the checksum, login and memory measurements.
- Watch — Do not record credentials in CI. The deployment branch remains codex/one-command.

## 2026-12-18 · Codex · Install a local PostgreSQL lab on a 4 GB Ubuntu test host

- Branch `codex/one-command` · base `7a01984` · tip is the commit adding this entry (see `git log -1 --first-parent -S "Install a local PostgreSQL lab on a 4 GB Ubuntu test host" -- CHANGELOG-AGENTS.md`).
- API and data — New install.sh --lab, compose.lab.yaml, doctor checks and isolated Ubuntu boot test. No application or schema changes. Includes Claude 64cf9e5.
- Feature — Install a 4 GB Ubuntu lab from one command with PostgreSQL, two polling slots, memory limits and rotated logs.
- Fix — SSH access hints now use the original sudo user.
- Migrations — None. Next free 045.
- Checks — Ruff, shell syntax, both Compose configs, Helm lint and templates, switch layouts passed. VM, database and failover CI run on push.
- Next — See PR #4 ubuntu-lab job for install, reboot and login evidence.
- Watch — CI mirrors the private checkout. Test real GitHub access separately. This preset is for a small inventory.

