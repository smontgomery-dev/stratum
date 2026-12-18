# Stratum agent change log

Shared log for every agent (Codex, ChatGPT, Claude). Rules and pickup steps are in [AGENTS.md](AGENTS.md); the current work queue is [docs/agents/NEXT.md](docs/agents/NEXT.md). Run `python handoff.py --since <commit>` to see the newest entry on each branch. Entries before 2026-12-17 deployment hardening are in [docs/agents/CHANGELOG-AGENTS-archive.md](docs/agents/CHANGELOG-AGENTS-archive.md) (search it, do not read it in full).

- Entry heading `## YYYY-MM-DD · <Claude|Codex> · <title>`, newest on top. Fields: branch with base and tip, `API and data`, `Migrations`, `Checks`, `- Next —`, `- Watch —`, plus public `- Feature —` / `- Fix —` lines for release notes.
- Migration numbers in use: 001–044 (030 `claude/issues-dashboard`, 031 and 033 `claude/syslog-logging`, 032 `claude/vxlan-evpn-wizards`, 034 `claude/switch-offboarding`, 035 `claude/meraki-orgs-sites`, 036 `claude/network-recommendations`, 037 `codex/features-next` release acknowledgement, 038 `codex/features-next` configured SSIDs, 039 `claude/unifi-api` UniFi actions, 040 `claude/sso-duo-entra` single sign-on, 041 `codex/release-candidate` fleet queue indexes, 042 `codex/release-candidate` HA coordination, 043 `claude/deployment-hardening` cluster health, 044 `claude/deployment-hardening` sample status and dashboard indexes). Next free 045. Check every branch before claiming the next one.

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

## 2026-12-17 · Claude · Make codex/release-candidate the shared base for both agents

- Branch `claude/agent-handoff-tidy` · base `3daa89b` · tip is the commit adding this entry. Opened as a pull request into `codex/release-candidate`; not merged.
- API and data — None. AGENTS.md and docs/agents/NEXT.md now send both agents to `codex/release-candidate` once this branch is merged, and to this branch only while the pull request is open.
- Migrations — None. Next free 045.
- Checks — Docs only since 3daa89b, where SQLite (638 passed, 18 skipped) and PostgreSQL (649 passed, 7 skipped) were run. `python release_notes.py --check` after the commit.
- Next — After Sam merges the pull request, branch from `codex/release-candidate` and start at docs/agents/NEXT.md work queue item 2.
- Watch — Until the pull request merges, `codex/release-candidate` lacks deployment hardening and migrations 043–044.

## 2026-12-17 · Claude · Organize agent docs for low-token handoff

- Branch `claude/agent-handoff-tidy` · base `8097d26` (origin/claude/deployment-hardening) · tip is the commit adding this entry. Not merged.
- API and data — None. Documentation and file moves only; no code, image, migration or path changes. AGENTS.md rewritten as the single entry point (pickup steps, reading budget, repository map, rules). New docs/agents/NEXT.md (current state, ordered work queue, checks, coordination files) and docs/README.md (docs index). CLAUDE.md now points to AGENTS.md. Log entries older than the deployment-hardening line (216 KB) moved unchanged to docs/agents/CHANGELOG-AGENTS-archive.md; STRATUM-CODEX-HANDOFF.md and docs/NETWORK-DISCOVERY-PLAN.md moved to docs/agents/archive/ with links fixed.
- Migrations — None. Next free 045.
- Checks — Full suites on this tree (Python 3.13, PostgreSQL 16 system binaries through a local pgserver shim): SQLite 638 passed, 18 skipped; PostgreSQL 649 passed, 7 skipped, identical to 8097d26. Ruff clean. Moved log entries verified byte-identical to the originals; every relative link in the new and moved docs resolves. Not run: Docker, Helm and browser checks (no code or packaged file changed; .dockerignore excludes all .md).
- Next — Read docs/agents/NEXT.md and start at work queue item 1 (merge this branch into codex/release-candidate). Keep NEXT.md current whenever the queue changes.
- Watch — handoff.py and release_notes.py read only the top of CHANGELOG-AGENTS.md, so the archive does not affect them. When the live log passes about 25 KB, move older entries to the top of the archive unchanged.

## 2026-12-17 · Claude · Hand off deployment hardening to Codex

- Branch `claude/deployment-hardening` · base `29c6d93` (origin/codex/release-candidate, release 2026.12.17.20) · previous tip `63ee6e0` · tip is the commit adding this entry. Not merged into codex/release-candidate or main.
- API and data — None in this commit. Documentation of the handoff only.
- Migrations — This branch claims 043 (`ha_nodes`, `ha_events`) and 044 (`samples.status` and dashboard indexes). Next free 045. Check every branch before claiming it.
- Checks — Final full runs on 63ee6e0 code: SQLite 638 passed, 18 skipped; PostgreSQL 16 649 passed, 7 skipped. Docker HA lab (tests/ha_failover.py) passed freeze, kill and full network isolation of the leader. Ruff, README mypy, node --check and `python release_notes.py --check` passed.
- Next — Follow "Start here", then pick from "Remaining work".
- Watch — Files listed under "Files requiring coordination".

### Start here (cold pickup)

```sh
git fetch origin
git switch -c codex/<your-branch> origin/claude/deployment-hardening   # or merge it into codex/release-candidate
git config --local core.hooksPath .githooks
python handoff.py --since 29c6d93        # changes on this branch since the Codex base
git log --oneline 29c6d93..HEAD          # 2754105 perf, 2bff990 deploy, ba9081f cluster/HA, b9b9088 security, 63ee6e0 log
```

Read, in order: this entry, the three Claude entries below it (performance and deployment, cluster health, security), docs/ha.md (partitions, cluster health, single points of failure), docs/fleet.md (sizing, retention, sustained load) and README "Upgrading" for the new `./stratumctl` commands.

Run the checks the same way (Python 3.12, repository root, `pip install -r requirements-dev.txt`):

```sh
python -m pytest -q                                   # SQLite, about 5 minutes
STRATUM_TEST_POSTGRES=1 python -m pytest -q           # needs pgserver 0.1.4 (see README), isolated clusters only
STRATUM_TEST_POSTGRES=1 python -m pytest -q test_cluster.py test_ha.py   # HA partition, failback and fencing
STRATUM_TEST_POSTGRES=1 STRATUM_FLEET_TEST=1 STRATUM_FLEET_SUSTAINED=1 python -m pytest -q -s test_fleet.py::test_fleet_sustained
ruff check .
mypy --ignore-missing-imports --check-untyped-defs <file list from README>
node --check settings.js
python release_notes.py --check
# Docker HA lab, disposable project only (the GitHub workflow "failover" job runs the same):
COMPOSE_FILE=compose.ha-test.yaml STRATUM_HA_LAB=1 ... docker compose up -d --build --wait && python3 tests/ha_failover.py
```

The Docker lab needs the environment values that `.github/workflows/release-candidate.yml` sets for the failover job (generated POSTGRES_PASSWORD, DATABASE_URL, STRATUM_KEY, HA_NODE_A/B, HA_BIND, CONNECTOR_HOST, MANAGEMENT_CIDRS). Never point tests or the lab at a real deployment or real switches.

What this branch added, in one line each:
- `GET /inventory/devices` paged, filtered device summaries (device_pages.py); bounded `/audit` and `/wired`; faster activity, talkers, overview; `STRATUM_SAMPLE_DAYS` retention with batched pruning (poll.py).
- `./stratumctl install | doctor | upgrade | backup [list|verify|prune|schedule] | restore | ha-setup`; system_backup.py runs in the updater image; restores require an exact migration match unless `--with-code`.
- Settings → Cluster and `GET /system/cluster` (cluster.py); heartbeats and role-change history (migration 043); events 1900–1905 to the System log and log forwarding; supervisor stand-down on renewal timeout; refusal of read-only replicas; libpq multi-host URLs work.
- Security fixes: contained identity restore, key check for older backups, ChangeGuard `reverting` timeout to `uncertain`, paging bounds, Cluster page escaping, no `eval` in stratumctl, test that shipped defaults keep device writes off, test that every imported module is in the API image.

### Next steps for Codex

**Remaining work**
1. Load balancer and database redundancy are documented (docs/ha.md "Removing the remaining single points of failure") but not packaged: add a second-edge preset (keepalived/VRRP or cloud LB) and a Patroni or managed-PostgreSQL rehearsal with `target_session_attrs=read-write`. The app side (multi-host URL, read-only replica refusal, replication checks via `STRATUM_DB_REPLICAS`) is done and tested.
2. A partition between the active node and the load balancer while the database is reachable is not detected. Options: have the edge expose a witness the node checks, or have the standby probe the edge.
3. Console pages still load the full `/inventory` (about 1 s p50 at 4,000 devices under load). Moving the device table to `/inventory/devices` needs server-side attention filter and numeric sorts.
4. 168 h activity (1.0 s) and 24 h talkers (1.6 s) scale with table size; add hourly rollup tables. Talker rows can reach ~90M on a full fleet.
5. `./stratumctl upgrade` rollback and the backup service image were tested with fake docker only; run them once on a staging host. Console-updater backups (state volume) and stratumctl backups (./backups) are separate lists; unify them.
6. Platform-level alerts go to the System log and log forwarding (events 1900–1905), not to the per-site email/webhook rules. Add a platform alert route if operators need email/Teams for failover.
7. `/audit?before=` pages by second and can skip same-second rows at a page boundary; switch to an id cursor.

**Architectural decisions**
- The PostgreSQL lease stays the single source of truth; heartbeats (043 `ha_nodes`) are display only and the lease overrides them for the active role.
- Cluster checks run inside the active polling worker (`cluster.watch`), so exactly one evaluator exists per installation and a failover re-reports open problems once.
- Pagination is additive (`/inventory/devices`); existing endpoints keep their defaults.
- Restores require an exact migration match unless `--with-code` rolls the code back too.

**Measured performance** (isolated PostgreSQL, 4 shared cores) — /activity 24 h 55 s → 0.30 s; /talkers 24 h 8.1 s → 1.6 s; /inventory 499 → 182 ms; paged list 21 ms; prune batch 3.2 s → 13 ms. Sustained 4,000 devices × 3 sweeps with two dashboard sessions: 69–79 reports/s, p95 exchange 253 ms. Docker HA lab: isolated leader withdrew in 5.4 s, standby served 12.8 s later, site re-authenticated in 2.5 s.

**Known limitations** — Real image builds of the updater/backup service and real Docker upgrade rollback untested; Docker builds here needed a local CA workaround outside the repo. No real WAN, real switches or sustained multi-day growth measured. Doctor fails on a world-readable .env (existing installs must `chmod 600 .env`).

**Files requiring coordination** — ha.py, cluster.py, db.py fence, poll.py `main()` task list, api.py (inventory, audit, wired, system routes), device_pages.py, settings.js tab list, events.py catalog with docs/logging.md, stratumctl, install.sh, updater.py, system_backup.py, Dockerfile COPY lists (test_deploy checks imports), compose*.yaml, migrations 043–044.
