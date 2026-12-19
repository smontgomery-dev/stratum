# Stratum agent change log

Shared log for every agent (Codex, ChatGPT, Claude). Rules and pickup steps are in [AGENTS.md](AGENTS.md); the current work queue is [docs/agents/NEXT.md](docs/agents/NEXT.md). Run `python handoff.py --since <commit>` to see the newest entry on each branch. Older entries including the 2026-12-17 shared base handoff are in [docs/agents/CHANGELOG-AGENTS-archive.md](docs/agents/CHANGELOG-AGENTS-archive.md) (search it, do not read it in full).

- Entry heading `## YYYY-MM-DD · <Claude|Codex> · <title>`, newest on top. Fields: branch with base and tip, `API and data`, `Migrations`, `Checks`, `- Next —`, `- Watch —`, plus public `- Feature —` / `- Fix —` lines for release notes.
- Migration numbers in use: 001–044 (030 `claude/issues-dashboard`, 031 and 033 `claude/syslog-logging`, 032 `claude/vxlan-evpn-wizards`, 034 `claude/switch-offboarding`, 035 `claude/meraki-orgs-sites`, 036 `claude/network-recommendations`, 037 `codex/features-next` release acknowledgement, 038 `codex/features-next` configured SSIDs, 039 `claude/unifi-api` UniFi actions, 040 `claude/sso-duo-entra` single sign-on, 041 `codex/release-candidate` fleet queue indexes, 042 `codex/release-candidate` HA coordination, 043 `claude/deployment-hardening` cluster health, 044 `claude/deployment-hardening` sample status and dashboard indexes, 045 `claude/console-in-app` console access). 045 `claude/console-in-app` console access. Next free 046. Check every branch before claiming the next one.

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

- Branch `claude/windows-tunnel` · base `21f4b9e` (`codex/one-command` after PR #6) · tip is the commit adding this entry. Sam publishes Stratum at a Cloudflare-proxied name, which ends TLS at Cloudflare, so the Windows app (direct mutual TLS only) could not pair. Docker sites already had tunnel mode.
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

## 2026-12-17 · Codex · Replay the confirmed sign-in code across clock boundaries in tests

- Branch `codex/one-command` · base `71c726c` · tip is the commit adding this entry (see `git log -1 --first-parent -S "Replay the confirmed sign-in code across clock boundaries in tests" -- CHANGELOG-AGENTS.md`).
- API and data — Test only, no authentication changes. Archived three older handoff entries unchanged. No API or data changes.
- Migrations — None. Next free 045.
- Checks — Run 50196171805 passed all 11 deployment jobs including the direct Ubuntu install, private .env at setup and edit, and SQLite. PostgreSQL regenerated a code during its replay test. Corrected test and Ruff passed locally, full CI reruns on push.
- Next — See PR #4 for final results. Use the README Ubuntu command from codex/one-command.
- Watch — Existing 30-second TOTP window and replay protections remain unchanged.

## 2026-12-17 · Codex · Keep installer settings private under inherited directory permissions

- Branch `codex/one-command` · base `9ad644d` · tip is the commit adding this entry (see `git log -1 --first-parent -S "Keep installer settings private under inherited directory permissions" -- CHANGELOG-AGENTS.md`).
- API and data — install.sh and stratumctl create private temporary files before writing. No schema or API changes.
- Fix — Protect new settings and profile edits when the install directory grants broad access by default.
- Migrations — None. Next free 045.
- Checks — Shell syntax passed. Ubuntu CI at 9ad644d installed dependencies but stopped on mode 666. New CI asserts 600 on startup and after a profile edit. Both database suites run on push.
- Next — See PR #4 for fresh Ubuntu evidence. The previous test-only commit generated maintenance notes 2026.12.18.4.
- Watch — Use a local Linux filesystem with hard links. Existing .env permissions are still checked.

## 2026-12-17 · Codex · Align the disposable Ubuntu clone mirror with the installer user

- Branch `codex/one-command` · base `6f64257` · tip is the commit adding this entry (see `git log -1 --first-parent -S "Align the disposable Ubuntu clone mirror with the installer user" -- CHANGELOG-AGENTS.md`).
- API and data — CI only. Ubuntu bootstrap runs against an isolated root-owned Git mirror. No product, API or data changes.
- Migrations — None. Next free 045.
- Checks — Bash syntax passed. Previous Ubuntu CI failed before setup because upload-pack rejected the mounted mirror owner. Run the full matrix again on push.
- Next — Check ubuntu-install in the latest PR #4 run. Release notes unchanged for this test-only correction.
- Watch — Keep the disposable mirror separate from the checkout with --no-hardlinks.

## 2026-12-17 · Codex · Install directly from the private repository on fresh Ubuntu servers

- Branch `codex/one-command` · base `03e169b` · tip is the commit adding this entry (see `git log -1 --first-parent -S "Install directly from the private repository on fresh Ubuntu servers" -- CHANGELOG-AGENTS.md`).
- API and data — Documentation and isolated Ubuntu CI only. Existing installer, data and monitoring defaults unchanged.
- Feature — Paste a single command on Ubuntu Server to install Git, download Stratum and start setup. Enter your read-only token at the hidden GitHub prompt.
- Migrations — None. Next free 045.
- Checks — GitHub branch lookup, Bash syntax, Ruff, mypy, switch layouts, Compose and Helm passed. Previous 03e169b CI 12/12. New Ubuntu bootstrap, Docker and both databases run on push.
- Next — See PR #4 and tests/ubuntu_install.sh. Keep the README and install guide command identical. Test an interactive token prompt on staging.
- Watch — Uses codex/one-command until promotion. CI mirrors the checked-out SHA without private credentials and checks clean Ubuntu dependencies separately from Docker startup.

## 2026-12-17 · Codex · Explain the Docker Compose version needed for each installation

- Branch `codex/one-command` · base `9792025` · tip is the commit adding this entry (see `git log -1 --first-parent -S "Explain the Docker Compose version needed for each installation" -- CHANGELOG-AGENTS.md`).
- API and data — Installer diagnostics and isolated host fixtures only. No API or data changes.
- Fix — When automatic updates require elevated privileges, show the current Docker Compose version and the minimum for standalone or HA setup.
- Migrations — None. Next free 045.
- Checks — Shell syntax and Ruff passed. Run 50190082578 passed installer, Docker image, recovery and failover jobs. The old Compose message failed the SQLite suite. Both suites rerun on push.
- Next — Check the latest Release candidate checks on PR #4 and use its stratum-linux artifact.
- Watch — The clean Ubuntu dependency test runs separately from the two full Docker starts.

## 2026-12-17 · Codex · Install Stratum and its Linux dependencies from a single release file

- Branch `codex/one-command` · base `64cf9e5` · tip is the commit adding this entry (see `git log -1 --first-parent -S "Install Stratum and its Linux dependencies from a single release file" -- CHANGELOG-AGENTS.md`).
- API and data — Installer only, based on Claude 64cf9e5. No API or schema changes. Reviewed the separate animation branch 6e76843 without merging it.
- Feature — Install Stratum from one Linux release file without GitHub access on the host, including Docker, Git, Compose and Buildx.
- Feature — Use the same installer for a standalone server or a routed HA host with its assigned bundle.
- Migrations — None. Next free 045.
- Checks — Shell syntax, Ruff, mypy (18), JS syntax, 20 switch layouts, Edge HA wizard, Compose, Helm lint/templates passed. Clean Ubuntu bootstrap, image starts, both databases and failover run in CI after push.
- Next — Rehearse on the target Linux distribution and use the same artifact on all HA machines.
- Watch — Fresh installations only. Existing deployments use stratumctl upgrade.

## 2026-12-17 · Claude · Verify a clean deployment end to end and fix the first upgrade

- Branch `claude/deploy-verify` · base `e23b68e` (`codex/redundant-ha`, which stacks PR #1 → #2 → #3; no conflicts between Codex and Claude) · tip is the commit adding this entry.
- API and data — `system_backup.py applied` and `restore --allow-older` (upgrade rollback only). stratumctl and install.sh only; no HTTP or schema change.
- Fix — `./stratumctl upgrade` works after a `git pull` and on installs from before it existed: it upgrades from the release the database runs and rolls back there.
- Fix — A failed upgrade restores the previous images instead of rebuilding them on hosts with Docker's containerd image store.
- Fix — The first backup on a new install reports its name correctly, and upgrades no longer stop on it.
- Fix — The installer stops with clear steps when volumes from an earlier installation would reject its new password and key.
- Fix — Doctor checks ports on minimal Linux hosts without ss or netstat.
- Migrations — None. Next free 045.
- Checks — Docker 29.9 lab (containerd store, Compose 5.7): fresh `install.sh` (PostgreSQL+hub, SQLite), 44 migrations on first start, admin, site connector paired via the console's command, backup/verify/restore/`--with-code`, 29c6d93 → tip after `git pull` (success and injected rollback; data, key, sessions and connector kept; connector auto-updated), normal upgrade rollback, SQLite upgrade, API image smoke (95 routes), connector and updater images, `tests/ha_failover.py` passed. Full SQLite suite, Ruff, shellcheck. Not run here: routed/redundant labs (sandbox blocks Debian/Alpine mirrors; Alpine base swapped for an Ubuntu stand-in locally), PostgreSQL suite; CI covers both.
- Next — Merge PR #1 → #2 → #3 in order, then this branch. Then NEXT.md item 2.
- Watch — Upgrades from `main` (abff8ed, 009 migrations, no stratumctl) follow the same path but were not exercised. CI runners use the classic image store, so they would not have caught the rollback image loss.

## 2026-12-17 · Codex · Support routed failover with two servers and a small witness

- Branch `codex/redundant-ha` · base `74da032` · tip is the commit adding this entry (see `git log -1 --first-parent -S "Support routed failover with two servers and a small witness" -- CHANGELOG-AGENTS.md`).
- API and data — POST /system/ha/plan accepts routed hosts with no VIP. Two DB/proxy hosts and an etcd-only voter. Direct connector retries DNS answers before session start. Archived older entries unchanged.
- Feature — Set up high availability across routed networks with two Docker hosts and a small voting VM. No floating address is required.
- Migrations — None. Next free 045.
- Checks — 12 tests each on SQLite and PostgreSQL, both setup paths in the browser, mypy, Ruff and Compose passed. Prior 10 CI jobs passed at 74da032. New routed Docker drill and full suites on push.
- Next — Rehearse routed host loss and endpoint failover on staging.
- Watch — Use health-checked DNS for clients that do not try multiple addresses. A lone writer runs without a synchronous copy until its peer returns.

## 2026-12-17 · Codex · Guide administrators through HA setup in Settings

- Branch `codex/redundant-ha` · base `1c216e7` · tip is the commit adding this entry (see `git log -1 --first-parent -S "Guide administrators through HA setup in Settings" -- CHANGELOG-AGENTS.md`).
- API and data — Platform-only POST /system/ha/plan validates public deployment inputs. No device access, persistent changes or credential generation in the console.
- Feature — Open Settings → HA setup to validate the three hosts, review roles and copy setup commands.
- Migrations — None. Next free 045.
- Checks — 11 focused tests on each engine, browser, Ruff, shell and Compose checks passed. First Docker lab passed VIP loss, DB promotion and rejoin. Added complete host outage check. Full CI on push.
- Next — Perform the staged LAN checks in docs/ha.md.
- Watch — Host reachability alone does not guarantee floating address support.

## 2026-12-17 · Codex · Add a redundant PostgreSQL and floating edge preset

- Branch `codex/redundant-ha` · base `8c1562a` · tip is the commit adding this entry (see `git log -1 --first-parent -S "Add a redundant PostgreSQL and floating edge preset" -- CHANGELOG-AGENTS.md`).
- API and data — New opt-in Linux Compose deployment. Existing single-host and edge installs remain unchanged.
- Feature — Set up redundant PostgreSQL and a floating console and connector address across three Docker hosts.
- Migrations — None. Next free 045.
- Checks — Generated fixture bundles and validated all three Compose configurations, Ruff and shell syntax. Docker failover and full suites on push.
- Next — Validate the deployment on the intended network. Keep private bundles off GitHub.
- Watch — Fresh installations only. Existing state requires a planned migration.

## 2026-12-17 · Codex · Exercise PostgreSQL partitions on Linux and Windows

- Branch `codex/production-polish` · base `56c8b9c` · tip is the commit adding this entry (see `git log -1 --first-parent -S "Exercise PostgreSQL partitions on Linux and Windows" -- CHANGELOG-AGENTS.md`).
- API and data — Test-only change. Route fixture traffic through a loopback relay to either the Linux pgserver socket or Windows TCP endpoint.
- Migrations — None. Next free 045.
- Checks — Ruff and all 15 PostgreSQL cluster/HA tests passed locally. On 56c8b9c SQLite 646 passed, all image, fleet, failover and both Docker rollback labs passed. Local pg_dump/psql passed writer fallback and active/locked lease refusal. Full Linux rerun on push.
- Next — Keep the two recovery jobs green and rehearse off-host restores on staging.
- Watch — The application pair still needs an independently redundant database and edge for full-site resilience.

## 2026-12-17 · Codex · Keep backup tools on the PostgreSQL writer and guard HA restores

- Branch `codex/production-polish` · base `e38f03a` · tip is the commit adding this entry (see `git log -1 --first-parent -S "Keep backup tools on the PostgreSQL writer and guard HA restores" -- CHANGELOG-AGENTS.md`).
- API and data — Docker maintenance commands, PostgreSQL recovery and browser coverage for fixes-only releases. No schema or HTTP API changes.
- Fix — Backup and restore tools follow the configured PostgreSQL host list and writer preference.
- Fix — HA admin and status commands use the node service. A failed standby upgrade keeps incompatible code stopped on a newer shared schema.
- Fix — A restore stops before replacing a shared database while a failover node holds its lease.
- Migrations — None. Next free 045.
- Checks — Ruff, mypy, JS, browser, switch layouts, shell and two isolated PostgreSQL tests passed. Prior run passed SQLite recovery, fleet, HA and images. Pinned Compose 2.40.3 for the fleet rehearsal after runner 2.38 failed doctor. Full Linux checks on push.
- Next — Rehearse restoring off-host and upgrading a staging pair.
- Watch — Keep both HA nodes stopped for a restore.

## 2026-12-17 · Codex · Protect restores and rehearse Docker upgrade rollback

- Branch `codex/production-polish` · base `4e13ea4` · tip is the commit adding this entry (see `git log -1 --first-parent -S "Protect restores and rehearse Docker upgrade rollback" -- CHANGELOG-AGENTS.md`).
- API and data — Compose recovery and release checks only. No device, API or schema changes.
- Fix — Restoring the latest backup keeps your selection when the safety copy is created. Damaged backups and mismatched installation keys are checked before shutdown.
- Fix — PostgreSQL backup verification refuses a populated target instead of clearing it.
- Migrations — None. Next free 045.
- Checks — Ruff, shell syntax, Compose config and Helm lint/templates passed. Windows pytest hit Linux-only fcntl, permissions and pruning errors. Both Linux suites, images and Docker labs run on push.
- Next — Check the recovery job on this branch before merging.
- Watch — Stacked on the open handoff PR. No live systems involved.
