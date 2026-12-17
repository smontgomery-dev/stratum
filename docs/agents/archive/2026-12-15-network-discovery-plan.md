# Network and device discovery overhaul (archived 2026-12-17)

Recommended work for Claude · December 15, 2026 · [Changelog and starting branch](2026-12-15-discovery-handoff.md)

The operator’s first question is **“Which device is on this port, and how do we know?”** The second is **“Which network devices are visible here but missing from inventory?”** Build the first answer into the existing switch face and the second into a site-level review queue. Keep the present dashboard, sidebar, NOC and switch face recognizable.

## 1. First pull request — explain each port observation

Start with the existing **East DC → dc2-core-01 → Gi1/0/12** demo. Today the same PC address appears at the phone port and an uplink. The operator must work out why. Make that distinction explicit before adding more device profiles.

- In [monitor.js](../../../monitor.js), derive one explanation per observation. Reuse it in the port panel, Wired clients, Trace MAC and diagram search. Keep the device advertised on the local port separate from clients learned through it.
- Show the switch, local port, VLAN, source, poll time and a short reason. Use an explicit unknown state for absent or contradictory evidence. Preserve the raw distinction between a successful empty poll and an unavailable table.
- Show coverage for the site. When a downstream switch is stale, unavailable or unmanaged, say where the evidence ends. Do not infer a complete path from the order of table entries.
- Add sanitized regression cases in [test_wired.py](../../../test_wired.py) and [tests/browser.cjs](../../../tests/browser.cjs) before changing the UI. This first change can use existing data and needs no new device commands.

| Evidence | Expected result |
| --- | --- |
| Same local port and exact LLDP/CDP source MAC | Show the advertised peer and the evidence that matched it. |
| Phone plus a second learned MAC | Label the phone only. Show the second client separately, with its own IP if known. |
| Same MAC at an access port and a known switch uplink | Keep both sightings. Explain the uplink observation and link to its managed peer. |
| One MAC on an unclassified port | Show “Learned here”. Leave direct attachment unconfirmed. |
| Same MAC on another VLAN, site or tenant | Exclude it from this trace. Never use it for identity enrichment. |
| Missing, expired or conflicting evidence | Explain the gap. Suppress stale identity and ambiguous IP or hostname matches. |

**Done when** the two demo sightings have distinct explanations, both ports open correctly, and a scoped viewer cannot retrieve full wired MACs.

## 2. Build a site-level device review queue

Use existing authorized LLDP/CDP observations to surface unmanaged infrastructure. [operations.js](../../../operations.js) currently skips peers it cannot match to enrolled devices.

- Add a **Discovered devices** view within Devices and an optional unmanaged-neighbor layer on the diagram. Keep the default map readable. Show reporting switches and ports, advertised platform, protocol, last observation and a reason for the proposed match.
- Separate known, unmanaged, ambiguous and expired observations. Keep possible infrastructure separate from phones and workstations. A name collision must never silently merge different devices. Start with a read-only list derived from current reports.
- Give authorized administrators **Review → Add switch** through the existing wizard. Require explicit site, platform, address and connection-test review. Revalidate scope and assigned collector on the server. Do not contact or enroll a device based solely on an advertisement.

**Done when** two switches reporting the same peer produce one reviewable candidate when identity is unambiguous. A reused hostname, overlapping customer IP or unauthorized site cannot select the wrong device.

## 3. Improve topology accuracy

- Normalize interface aliases once across local and connector results. Preserve original display names. Use stable chassis and remote port identifiers where available and allowed by the privacy model.
- Pair reciprocal observations. Show one-sided links as unconfirmed. Model port channels and members separately so parallel uplinks survive deduplication. Keep polling paths, AP associations and physical links distinct.
- Test a switch stack, paired uplinks, a one-sided report, a disconnected peer and an LLDP/CDP disagreement. Show the last observation and missing evidence when the topology changes.

**Done when** the diagram, client trace and port detail agree for the same poll, and losing a report cannot create a fictional cable or duplicate link.

## 4. Make lookup scale, then add movement history

- Measure the number of decrypted reports, response bytes and lookup times for a synthetic large site. Today the browser receives whole scoped reports. Move exact lookup and pagination behind server-side authorization as inventory grows. Keep MACs out of URLs, logs, bookmarks and analytics.
- If an index is needed, use a scoped keyed identifier and retain encrypted details. Review key rotation, expiry, site moves and deletion before introducing persistence. Keep the existing API compatible during rollout.
- Treat movement history as a separate opt-in feature. Define retention with the operator. Distinguish an observed port change from MAC aging, a missed poll, an uplink observation or a member change within an aggregate.

**Done when** a large-site lookup returns bounded results, preserves all eligible sightings and passes cross-tenant, site-move, stale-report and viewer-access tests on both databases.

## 5. Expand hardware coverage one profile at a time

First compare sanitized Catalyst IOS XE 17.12 lab data with current fixtures. Then prioritize Nexus NX-OS, Arista EOS, SONiC, Junos and Dell OS10 according to the installed fleet. For each profile, publish a matrix for MAC/VLAN learning, neighbors, address correlation, aggregation and rates. Keep unsupported fields unavailable.

Follow [AGENTS.md](../../../AGENTS.md). Use release-verified, fixed read-only operations, isolated databases and mocked transports. Update [drivers.py](../../../drivers.py), [remote_results.py](../../../remote_results.py) and the collector tests together. Test the outbound site connector and direct worker against the same sanitized observations. Use only an authorized lab for hardware validation. Preserve monitoring-only defaults.

## Working together

Start from `origin/codex/client-discovery-noc`. Deliver each numbered area in a reviewable branch or pull request. Coordinate schema and shared file changes before overlapping edits. For each handoff include the base and tip commits, changed contracts, screenshots, tests run, unresolved cases and any migration or connector upgrade requirements. Use the [README checks](../../../README.md#development) and report any remaining release gates explicitly.
