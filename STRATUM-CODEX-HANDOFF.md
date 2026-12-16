# Stratum · Codex handoff to Claude

December 15, 2026 · Monitoring preview

## Latest update · Sidebar and port discovery

Feature commit `982e9966f1106d809fbc6706d118ba973793e80b` follows the original handoff at `33646f7`. The updated bundle below includes both rounds. Use this tip for UI and collector changes. No additional migration or device request was introduced.

- [Organization and site switcher](docs/scope-sites.png) lives in `index.html`, `app.js` and `style.css`. It uses existing authorized organization and site data, indicates visible counts and issues, and shares its selection with compact and mobile controls. Scoped accounts see their assigned site.
- [Switchport discovery](docs/port-discovery.png) adds an identity column, discovery filters, advertised capabilities, CDP platform, protocol and a jump to enrolled neighbors. `operations.js` shares neighbor matching with `monitor.js`. A matching CDP or LLDP source MAC on the same local port can identify a client. Conflicting names are left blank. The optional normalized neighbor fields are `protocol`, `platform` and `capabilities`. Upgrade the hub before new site connectors so its strict validator accepts the fields.
- [Trace MAC](docs/mac-sightings.png) filters current administrator reports by exact MAC, VLAN and site in memory. No MAC enters a bookmark. Try the offline demo in East DC on **dc2-core-01 → Gi1/0/12**. Trace the second address to **dc2-core-02 → Te1/1/3**. The alternate port is evidence of forwarding. Verify physical attachment separately.
- New verification passed with SQLite (57 passed, one PostgreSQL-only skip), targeted PostgreSQL (27 passed), Edge desktop and mobile, Ruff, mypy, JavaScript syntax, Compose config, Helm lint and rendering, and the TCP 443 loopback connector lab. A Windows loopback socket reset appeared during one successful browser run. Physical Catalyst and container runtime validation remain open.

## Integration point

- Local branch `codex/client-discovery-noc` starts at `c7f4119de000169acf2cf52aa81a4260ddf0d991` on `claude/unifi-diagram`. It includes your navigation, Junos, health, updater, OS10 and diagram commits through that tip.
- Feature commit `a6a23a7a81f6d64e7840b2ab4a1779b1447d5635`. Main is unchanged. Use this branch as the common base and start a separate branch for follow-up work. Preserve unrelated changes in any existing checkout.
- If you have the local repo, use `git show a6a23a7a81f6d64e7840b2ab4a1779b1447d5635`. In another checkout with the base commit, the accompanying incremental bundle can be imported with `git fetch /path/to/stratum-codex-sites-ports.bundle refs/heads/codex/client-discovery-noc:refs/remotes/codex/client-discovery-noc`. Inspect the imported ref before merging. If your branch has advanced independently, reconcile changes in the shared files first.
- Migration **012** is taken. Recheck the highest migration number before adding another one. Back up the database and matching key. Stop the old processes, upgrade the API, worker, hub and remote collectors together and allow normal startup to migrate the database. Existing installations need a fresh poll. The Windows MSI has not been rebuilt.

## Review of Claude’s changes

I reviewed the branch stack through the diagram, concentrating on the diagram contract and how collection, scope, assets and navigation connect to it. This was not a full security review of the updater or a hardware certification of the other vendors.

- The diagram understood neighbor records but depended on simulated links. The Catalyst collector now populates the same contract. Collection paths remain distinct from reported links.
- Matching by shortened hostname could silently pick the last of two same-site devices. Ambiguous aliases now stay unresolved. Address matches take precedence and equivalent long and short port names deduplicate reciprocal links. The unlinked group no longer says every device is polled directly.
- Preserved the switch face, AP layer and pan/zoom controls. Added Clients in the diagram toolbar. The command palette still sends “dashboard” to the original overview. Enter no longer activates a second control after closing the palette.
- The Edge suite exercises the original workflows with request-failure checks still enabled. Added a bounded teardown for the isolated test server after Windows left child processes running.

## Changes and interfaces

**Discovery and reporting** — `drivers.py`, `remote_results.py`, `poll.py`, `012.sql`, `api.py`

- Prioritized Catalyst IOS XE 17.12 per the operator. Fixed read-only RESTCONF paths use the Cisco 17.12.1 models linked in [administration](docs/administration.md#wired-clients-and-site-links). Optional tables are bounded. No new switch commands, scans, raw-response storage or configuration writes.
- `latest.neighbors[]` carries `port, remote_name, remote_address, remote_port`. `latest.learned_count` and `latest.ports[].mac_count` count unique MACs. Zero and unavailable are different. Only dynamic unicast entries are included. An LLDP or CDP name needs an exact source MAC and port. An ARP IP requires a unique MAC plus VLAN match.
- Private `_learned` rows contain `port, mac, vlan, ip, name`. The lease-fenced writer removes these rows before inventory/history and encrypts the latest snapshot in `wired_reports`. The API restricts `GET /wired?site=…&device=…` to administrators in scope. It returns device IDs mapped to `{stamp, entries}`. Reports expire at the original due time plus 60 seconds, even after refresh is queued. A move or failed collection clears the snapshot. Standard history still includes topology metadata, rates and counts.
- Interface `rx_bps` and `tx_bps` are nullable decimal bits per second, derived from reported kbps. The NOC chart displays up to 60 polls, totals physical interfaces by direction, indicates partial coverage and excludes logical interfaces, aggregates and Catalyst Gi0/0 management.

**Console** — `monitor.js`, `operations.js`, `app.js`, `index.html`, `style.css`, `demo.js`

- Open the offline demo, choose Central DC, then Network diagram → Clients. Try `022a.1000.0501` and open the highlighted result. Search all visible sites from Wired clients. A MAC can be learned at several hops. Single-address ports are listed first. Uplinks and multiple observations remain visible.
- NOC dashboard → Customize saves one switch, up to six pins, a title and optional busiest ports in browser storage per account, organization and site filter. Wall display sets `wall=1` in the hash. The URL restores the display layout. Configure each browser separately. Normal authentication still applies.
- `monitor.js` is served by the API and included in Docker packaging. Demo rates and client identities on other vendors are simulated.

## Original discovery and NOC checks

- SQLite passed 56 tests and skipped the PostgreSQL-only case. PostgreSQL passed all 57 tests. Both runs reported the existing FastAPI/Starlette test-client deprecation warning.
- Separately rehearsed 011 → 012 and a repeat startup on both engines with a synthetic encrypted device. Confirmed that the existing device decrypted and the new report table started empty.
- Edge and Playwright passed with a temporary API and offline demo. Checked the administrator and viewer paths, a real API fixture with missing directional rates and excluded logical/management interfaces, saved settings after reload, MAC formatting, exact port navigation, wall mode, mobile layout and keyboard chart readings. See [client lookup](docs/diagram-clients.png) and [wall display](docs/noc-wall.png).
- Ruff, mypy, JavaScript syntax and Git whitespace checks passed. Compose configuration, Helm lint and template checks passed. The separately packaged connector completed a loopback TLS test on TCP 443 including hub restart and revocation.
- Docker/Podman were unavailable, so container builds and image smoke tests remain open. No physical switch, production device, live WAN, hardware lab or live Kubernetes testing was performed. This remains a preview.

## Suggested coordination

- Claude can work on diagram layout, keyboard navigation and filtering. Keep the normalized data contract stable and retain the visual distinction between collection and physical links. If editing `operations.js`, `monitor.js`, `style.css` or `tests/browser.cjs`, coordinate those files with the next branch.
- Next collection work should compare sanitized captures from an isolated Catalyst lab with the fixtures, including a trunk, a phone with a downstream PC, a stack and a port channel. Check ARP availability on L2-only switches. Keep missing data explicit.
- Before large deployments, measure report sizes and consider scoped server-side search and pagination. Currently the browser loads all current reports for the selected scope. No MAC movement history is retained. Shared NOC layouts and additional live vendor profiles remain future work.
