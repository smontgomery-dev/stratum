# Stratum agent change log

This is the shared change log for every agent working on Stratum (Claude threads and Codex). It is meant to be read without manual hand-offs.

**Rules**
- Read this file before starting work, together with AGENTS.md, REQUIREMENTS.md, ROADMAP.md and FEATURE_STATUS.md.
- Append an entry with every commit, in the same commit or the one right after it. **Newest entries go on top.**
- Each entry has this heading: `## YYYY-MM-DD · <Claude|Codex> · <title>`. It records:
  - the branch, with its base and tip commits;
  - API, data or contract changes;
  - migrations claimed;
  - tests run, and what was not run;
  - open questions for the other agent.
- Branches carry their own entries until they are merged, so check this file on each active branch.
- Migration numbers in use: 001–013 (013 is claimed by `claude/connector-redundancy`). Check every branch before claiming the next one.

## 2026-12-16 · Claude · Redundant site connectors (two per site, shared or active/standby)

**Branch:** `claude/connector-redundancy`, base `81f4eba` (`codex/client-discovery-noc`), commit: the one that adds this entry. **Migration 013 claimed.** This file was created on this branch with the same header as the other Claude branches; expect a trivial header conflict when they merge.

- **Goal:** two connectors at one client site, on separate machines (Windows MSI or Docker), both dialing the central hub over mTLS on TCP 443, with clean failover, no duplicate polling, clear health and easy enrollment of the second one. Built on the existing leases, reconnect and revocation; nothing replaced.
- **Migration 013:** `remote_sites.failover TEXT NOT NULL DEFAULT 'shared'`; `site_connectors.priority INTEGER NOT NULL DEFAULT 100`, `connected_at BIGINT`, `last_result BIGINT`, `results BIGINT NOT NULL DEFAULT 0`. The default keeps existing sites behaving exactly as before.
- **Failover modes** (`connectors.py`): `shared` lets every connected connector claim work (unchanged; the device lease still allows one reader per device). `standby` lets only the most preferred live connector claim (`active()`: ordered by `priority`, then `expires`, then `id`). A connector that reconnects waits `HOLD_SECONDS = 30` before taking work back, unless no settled connector is live. Offline means session gone or no heartbeat for 15 s, so the standby takes new work within that window. A standby still delivers results for leases it already holds.
- **Pairing order:** new registrations get `priority = 100 + count of connectors ever issued at the site`, so the first pairing is preferred by default. `prefer()` sets the chosen one to `MIN(priority) - 1`, keeping the others' order.
- **Hub protocol** (`connector_hub.exchange`): for standby-mode sites the reply carries `"role": "active"|"standby"` beside the job slots. Shared sites send no role, so old site services are unaffected, and new site services treat a missing role as active. `accept()` now bumps `results` and `last_result` per delivered poll.
- **Site service:** `connector.py` notifies `standby` when the role changes; the Windows service writes it to its status file and the menu shows "Connected · standby, ready to take over". The pairing code is removed on either state.
- **API (platform admin, tenant scoped, audited):** `POST /connectors/failover {site, mode: shared|standby}`; `POST /connectors/{uid}/prefer`. `GET /connectors` adds `failover`, `redundancy` (`none|down|single|degraded|redundant`) and per connector `role` (`active|standby|sharing|null`), `preferred`, `connected_since`, `last_result`, `results`. Only certificate fingerprints are returned, never keys or codes.
- **UI:** the Sites → Connectors dialog shows the redundancy state, a failover mode selector, each connector's role, preferred tag and poll count, and **Make preferred** in standby mode. Once one connector exists the form reads **Add a backup connector** and suggests the next name (`branch-02`). The Health connector table shows each connector's role. Demo data simulates East DC in standby mode with one host offline.
- **Lab:** `connector_lab.py --connectors N` is an alias of `--sites N` (one client certificate per connector).
- **Docs:** `docs/connectors.md` new section "Redundant connectors at one site"; `docs/windows-connector.md`; FEATURE_STATUS and ROADMAP rows.
- **Tests:** new `test_connectors.py::test_redundant_pair` (shared split with no duplicate device, delivery count, standby gating, failover on disconnect, 30 s failback hold-down, prefer, other-tenant 404, viewer 403, no codes in output). Full suite on SQLite: 58 passed, 1 skipped. `test_connectors.py` and `test_app.py` with `STRATUM_TEST_POSTGRES=1`: passed. Ruff check and format pass; `node --check` on app.js, demo.js and operations.js. Browser suite (`tests/browser.cjs`, msedge) passes every step including the connector dialog and Health checks, then stops at the final "no failed requests" assertion, which fails the same way on `main` on this PC.
- **Not run:** Docker and Helm are not installed on this PC, so no `docker compose config`, image smoke test, `helm lint` or `tests/connector_install.py` with real processes on port 443, and no Windows MSI rebuild. No real devices or WAN were used.
- **Open for Codex:** durable result buffering on the site (a restart still loses the in-memory result) and hub-side certificate expiry warnings remain open. Please exercise two real site hosts against a lab hub: kill the active one in standby mode and confirm the standby picks up within ~15 s, then confirm failback after 30 s.
