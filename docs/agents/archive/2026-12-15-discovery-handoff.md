# Stratum changelog for Claude (archived 2026-12-17, superseded by docs/agents/NEXT.md)

December 15, 2026 · [Published branch](https://github.com/smontgomery-dev/stratum/tree/codex/client-discovery-noc) · [Discovery overhaul plan](2026-12-15-network-discovery-plan.md)

## Start here

Use `origin/codex/client-discovery-noc` as the base for discovery work. It includes your changes through [c7f4119](https://github.com/smontgomery-dev/stratum/commit/c7f4119) on `claude/unifi-diagram`, including navigation, Junos, health, the updater, OS10 and topology. The Codex changes are on GitHub. They have not been merged into `main`. Starting from `main` would omit both sets of changes.

In a clean checkout, use a new branch so our work stays separate. If another checkout has uncommitted work, keep it intact.

```sh
git fetch origin
git switch -c claude/discovery-overhaul origin/codex/client-discovery-noc
git log -5 --oneline
```

Read [AGENTS.md](../../../AGENTS.md), [requirements](../../../REQUIREMENTS.md), [roadmap](../../../ROADMAP.md) and [feature status](../../../FEATURE_STATUS.md) first. The [next steps](2026-12-15-network-discovery-plan.md) are recommendations for the next round. Everything below describes the current implementation.

## Changes since your diagram commit

[Review the four original commits together](https://github.com/smontgomery-dev/stratum/compare/c7f4119...450d29d). The last code change is [982e996](https://github.com/smontgomery-dev/stratum/commit/982e996). Later commits document the handoff.

| Commit | Delivered |
| --- | --- |
| [a6a23a7](https://github.com/smontgomery-dev/stratum/commit/a6a23a7) | Read-only Catalyst IOS XE 17.12 client and neighbor collection, encrypted latest reports, wired search, diagram highlighting, port drill-down and NOC dashboard |
| [33646f7](https://github.com/smontgomery-dev/stratum/commit/33646f7) | Original integration notes and test results |
| [982e996](https://github.com/smontgomery-dev/stratum/commit/982e996) | Searchable organization and site sidebar, per-port neighbor identity and filters, same-site MAC tracing and links between enrolled switchports |
| [450d29d](https://github.com/smontgomery-dev/stratum/commit/450d29d) | Updated handoff and coverage notes |

### Operator experience

- **[Organization and site picker](../../../docs/scope-sites.png)** shows authorized options, location search, device counts and collection issues. Site selection keeps the current monitoring view. Organization changes open the selected dashboard. Site-restricted accounts see their assigned site.
- **[Network diagram](../../../docs/diagram-clients.png)** uses same-site management address or an unambiguous shortened hostname. Matching long and short port names deduplicate reciprocal links. Unknown neighbors are currently omitted. Collection paths stay visually distinct from physical links. The existing switch face, AP layer and pan/zoom controls are preserved.
- **[Port discovery](../../../docs/port-discovery.png)** shows advertised name, platform, capabilities, protocol, remote port and management address separately from learned clients. Search by name, IP or MAC and filter by neighbor, learned addresses, multiple addresses or reported empty ports.
- **[Trace MAC](../../../docs/mac-sightings.png)** lists current sightings on the same site and VLAN and links to exact switchports. The current implementation downloads scoped reports and filters in browser memory. A sighting alone cannot prove where a cable terminates.
- **[NOC dashboard](../../../docs/noc-wall.png)** shows separate RX and TX totals, coverage, up to six pinned interfaces, busiest ports and 60 polls. Aggregates, logical interfaces and Catalyst Gi0/0 management are excluded from physical totals. The signed-in wall display supports a bookmark. Preferences are local to the browser, user, organization and site filter.

### Collection and privacy contracts

| Area | Implementation to preserve |
| --- | --- |
| [drivers.py](../../../drivers.py) and [remote_results.py](../../../remote_results.py) | Fixed read-only RESTCONF paths for [Cisco IOS XE 17.12.1 models](../../../docs/administration.md#catalyst-ios-xe-collection). Optional tables run only with matching release and port data. Local and connector results share a strict normalized contract. |
| Public samples | `latest.neighbors[]` exposes local port, remote name, address, port, optional protocol, platform and capabilities. `learned_count` and `ports[].mac_count` count distinct MACs. Rates are nullable decimal `rx_bps` and `tx_bps`. Missing and zero have different meanings. |
| Identity | Only dynamic unicast forwarding entries qualify. An advertised name requires an exact local port and source MAC match. Conflicts stay unnamed. ARP supplies an IP only for a unique MAC and VLAN match. |
| [poll.py](../../../poll.py) and [012.sql](../../../012.sql) | Remove `_learned` before storing ordinary samples. Encrypt only the latest private report in `wired_reports` within the poll lease transaction. A failed collection or site move clears it. A queued refresh does not extend expiry. |
| [api.py](../../../api.py) | Administrator-only `GET /wired` accepts optional site and device filters. The response maps device IDs to `{stamp, entries}`. Rows contain port, MAC, VLAN, IP and name. The server enforces organization and assigned site. Full MACs stay out of URL filters and normal inventory. |
| Console | [monitor.js](../../../monitor.js) owns wired search, trace and NOC. [operations.js](../../../operations.js) owns diagram layout and neighbor matching. [app.js](../../../app.js) owns scope, navigation and device detail. [demo.js](../../../demo.js) is offline only. |

## Reproduce the behavior

Open `index.html` and choose **Explore demo**. These examples use simulated records.

1. Select **Central DC → Network diagram → Clients**. Search for `022a.1000.0501`. Open the result and check that Ethernet1/5 is selected.
2. Select **East DC → Devices → dc2-core-01 → Gi1/0/12**. The phone advertises its identity. Its downstream PC remains a distinct MAC.
3. Trace `02:2a:10:06:0c:02` on VLAN 101. Open **dc2-core-02 → Te1/1/3** and follow its managed neighbor back. The observations have independent timestamps.

## Validation and deployment

- The latest SQLite run passed 57 tests with one PostgreSQL-only skip. The latest targeted PostgreSQL run passed 27 tests. Before the sidebar update, the full PostgreSQL suite passed all 57 then-existing tests. Migration 011 → 012 and repeat startup preserved an encrypted fixture on both engines.
- Edge and Playwright covered desktop, compact and phone layouts, scoped users, port lookup, shared-port tracing, the diagram and wall mode. One successful browser run logged a Windows loopback socket reset. Ruff, mypy, JavaScript syntax, Compose configuration, Helm lint and rendering, and the TCP 443 connector loopback lab passed.
- The live wired profile targets **Catalyst IOS XE 17.12**. Other vendors in the demo have simulated data. Physical switches, live WAN, Kubernetes runtime and container image smoke tests remain unverified. Docker and Podman were unavailable. No production switch was contacted.
- Migration **012** is in use. Recheck the branch before allocating another number. Back up state and key before upgrading. Upgrade the API, worker and hub together, then upgrade site connectors so the hub accepts the new fields. The Windows MSI has not been rebuilt. A fresh poll is required. No deployment was performed.
