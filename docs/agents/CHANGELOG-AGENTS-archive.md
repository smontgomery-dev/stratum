# Stratum agent change log — archive

Older entries moved unchanged from CHANGELOG-AGENTS.md, newest first. Do not read in full: `grep -n` for the file, migration, branch or feature you touch. New archive moves go at the top, below this note.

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

## 2026-12-17 · Claude · Harden backups, ChangeGuard recovery and paging bounds; handoff

- Branch `claude/deployment-hardening` · base `ba9081f` · includes b9b9088 (security review) · tip is the commit adding this entry.
- API and data — Restore of connector identity only clears and writes connector-pki and connector-release and rejects `..` members (a tampered backup could previously delete the state volume). Restores of backups older than manifest format 2 fingerprint the key file and refuse a different key. ChangeGuard: a change stuck in `reverting` with no worker for 300 s becomes `uncertain`, keeps its devices reserved, and a retry only re-checks switches. Paging: oversized `offset`, `before` and cursor values return 422 instead of 500. Settings → Cluster renders heartbeat numbers as numbers only. Backups folder is created 0700. stratumctl reads settings with `printenv` (no `eval`) and quotes the install folder in printed ha-setup steps. New test fails if any shipped default (Compose, Helm, k8s.yaml, install.sh, ha_setup.py) turns on device writes.
- Fix — Restoring a backup can no longer remove files outside the connector identity folders.
- Fix — A restore refuses a mismatched encryption key for older backups too.
- Fix — A rollback that no worker can confirm is shown as needing attention instead of staying in progress forever.
- Fix — Out-of-range paging values are rejected cleanly.
- Migrations — None. Next free 045.
- Checks — Security subagent: SQLite 160 passed, 8 skipped across app, cluster, device pages, changeguard, delegation, organizations, hardening, updater, deploy, remote guard, unifi api; PostgreSQL 91 passed. Ruff, README mypy, node --check, sh -n passed. Full suites on this code: SQLite 638 passed, 18 skipped; PostgreSQL 16 649 passed, 7 skipped.
- Next — See "Next steps for Codex" in the entry above.
- Watch — updater.py restore_identity, system_backup.py, changeguard.py reverting timeout, device_pages.py bounds.

## 2026-12-17 · Claude · Show cluster health and alert on failover, replication and degraded service

- Branch `claude/deployment-hardening` · base `d75180c` · tip is the commit adding this entry.
- API and data — `GET /system/cluster` (platform administrators of the default organization) returns lease holder, node roles and heartbeats, database role/size/connections/longest transaction/replicas, polling backlog, connector health, host resources, recent role changes and current problems. New `cluster.py`; **Settings → Cluster** tab in settings.js using existing panel, facts, table and badge styles. ha.py: lease functions take an optional engine, the supervisor writes a heartbeat every two seconds, records failover/promotion/demotion with a reason, refuses a read-only replica, and turns renewal timeouts into an immediate stand-down. The polling worker runs `cluster.watch()` every 30 s. Events 1900–1905 (`cluster.failover`, `cluster.demoted`, `cluster.standby.unavailable`, `cluster.standby.recovered`, `cluster.degraded`, `cluster.recovered`) go to the System log and log forwarding. Env: `STRATUM_DB_REPLICAS`, `STRATUM_DB_LAG_SECONDS`. Dockerfile copies cluster.py.
- Feature — Settings has a Cluster page with active and standby roles, database and replication health, polling backlog, site connector health and host resources.
- Feature — Failover, replication problems and degraded service are recorded as System log events that can be forwarded to monitoring.
- Fix — A failover node refuses to start on a read-only database replica.
- Migrations — 043 adds `ha_nodes` and `ha_events`. Next free 045.
- Checks — Docker HA lab (compose.ha-test.yaml, local daemon, images built from this tree): freeze, kill and full network isolation of the leader all recovered with the same session, inventory and connector certificate; the isolated leader withdrew from /ready in 5.4 s, the standby served 12.8 s later, the site re-authenticated in 2.5 s, and the Cluster API showed both roles and the failover. PostgreSQL 16: test_cluster (partition through a TCP relay with fencing after heal, failback, supervisor stand-down under 13 s, multi-host URL with a dead first host), test_ha, test_events, test_log_destinations passed. SQLite suite subsets passed. Ruff, README mypy, node --check passed.
- Next — Route event IDs 1900–1905 to paging. Decide on the database (managed HA PostgreSQL or Patroni) and a second edge with a floating address; see docs/ha.md.
- Watch — ha.py, cluster.py, poll.py `main()`, settings.js tabs, events.py catalog and docs/logging.md. A partition between the active host and the load balancer, with the database still reachable, is not detected automatically.

## 2026-12-17 · Claude · Speed up fleet dashboards and add one-command upgrades with verified backups

- Branch `claude/deployment-hardening` · base `29c6d93` (origin/codex/release-candidate) · tip is the commit adding this entry. Merges local work branches for performance (2754105) and deployment (2bff990).
- API and data — New `GET /inventory/devices` (limit ≤500, offset or cursor, q, site, platform, status, sort) returns compact device summaries with the same tenant and site scope as `/inventory`. `/audit` accepts `limit` and `before`, `/wired` accepts `limit` and `after`; existing calls unchanged. `STRATUM_SAMPLE_DAYS` (default 7, 1–400) bounds poll history; the worker prunes oldest-first in ten-minute slices and backfills `samples.status`. New `system_backup.py` (backup service in the updater image) and `./stratumctl install | doctor | upgrade | backup [list|verify|prune|schedule] | restore | ha-setup`. Backup manifests record release, image, migrations and row counts; restore is refused when migrations differ unless `--with-code` rolls the code back too, and when the key differs. Dockerfile now copies device_pages.py (the merged API imported it but the image lacked it) and a new test checks every imported module is in the image.
- Feature — Large device lists can be loaded a page at a time with search and filters.
- Feature — Activity charts, top talkers, the audit log and the organization overview load much faster on large fleets.
- Feature — Poll history retention is configurable and old history is removed in small batches.
- Feature — One command installs or upgrades Stratum, checks prerequisites first and rolls back automatically if the upgrade fails.
- Feature — Scheduled backups of the database, key and connector identity, with restore verification in a throwaway database.
- Feature — Guided setup for a two-host failover pair.
- Migrations — 044 adds `samples.status` and indexes `samples_activity`, `samples_unlabelled` (partial), `audit_recent`, `talker_usage_recent`. 043 is claimed on this branch for cluster health (next commit). Next free 045.
- Checks — Full SQLite suite after merge 625 passed, 14 skipped. PostgreSQL 16 (isolated, system binaries): app, fleet, device pages, issues, recommendations, offboard, unifi, organizations, connectors, wired, wireless, deploy, updater, backups, ha passed. Profiling on 120 sites / 3,000 devices / 8.6M samples: /activity 24h 55.0 s → 0.30 s, 1h 3.2 s → 26 ms; /talkers 24h 8.1 s → 1.6 s; /inventory 499 → 182 ms; paged list 21 ms; prune batch 3.2 s → 13 ms. Sustained 4,000 devices × 3 sweeps with two dashboard sessions: 69–79 reports/s, p95 exchange 253 ms, paged list p50 174 ms, full inventory p50 1.05 s. Ruff and README mypy clean. Not run: real image build of the backup service, real Docker upgrade rollback (fake docker only).
- Next — The console still loads the full inventory; moving each page to `/inventory/devices` needs the attention filter and numeric sorts on the server. 168 h activity and 24 h talkers need rollup tables. Run `./stratumctl upgrade` once on a staging host before relying on it.
- Watch — stratumctl, install.sh, updater.py, system_backup.py, api.py (inventory and audit), poll.py (history worker), docs/fleet.md. Doctor fails on a world-readable .env; existing installs must `chmod 600 .env`. Console-updater backups (state volume) and stratumctl backups (./backups) are separate lists.

## 2026-12-17 · Codex · Check standby readiness and verify connector recovery

- Branch `codex/release-candidate` · base `e228776` · tip is the commit adding this entry (see `git log -1 --first-parent -S "Check standby readiness and verify connector recovery" -- CHANGELOG-AGENTS.md`).
- API and data — Standby identity preflight, health reporting and connector continuity checks in the Docker lab. No new commands or device writes.
- Fix — A standby with a mismatched key or connector hostname reports unhealthy before a takeover.
- Migrations — None. Next free 043.
- Checks — GitHub 50064793732, e228776. A frozen leader was replaced in 19.3 seconds and a killed leader in 19.1 seconds. Session, inventory and connector certificate survived. Standalone loopback 443, Helm, Compose, all three generated env files, 20 switch layouts and release verification passed. Six PostgreSQL HA tests passed including standby preflight with an invalid vault key and mismatched hostname. Ruff and README mypy passed. The failover job now pairs a real outbound agent with a disposable site and requires a fresh authenticated session on each takeover. Check Actions on this commit for the final result.
- Next — Use docs/ha.md. Choose an independently redundant database and load balancer for full infrastructure redundancy. Keep main and tags unchanged.

## 2026-12-17 · Codex · Add automatic failover for two Docker application hosts

- Branch `codex/release-candidate` · base `a8fa6e0` · tip is the commit adding this entry (see `git log -1 --first-parent -S "Add automatic failover for two Docker application hosts" -- CHANGELOG-AGENTS.md`).
- API and data — See docs/ha.md and ha_setup.py. Opt-in active and standby application pair coordinated by independent PostgreSQL. Shared encrypted connector identity and database transaction fencing. No new device commands.
- Feature — Two Docker hosts can take turns serving the same console and remote connectors automatically after a host outage.
- Migrations — 042 adds HA lease and identity records. Next free 043.
- Checks — Compose rendered all three HA manifests. Four isolated PostgreSQL coordination tests passed plus SQLite defaults and generated-file isolation. Ruff and README mypy passed. GitHub job failover on push runs a frozen leader, rejoin and abrupt termination with session and certificate checks. Full results pending on push. No live switches or existing deployment touched.
- Next — Use a single writable PostgreSQL endpoint outside both application hosts. Never run standalone workers against the same HA database.

## 2026-12-17 · Codex · Reduce large inventory refresh transfers

- Branch `codex/release-candidate` · base `7ec4842` · tip is the commit adding this entry (see `git log -1 --first-parent -S "Reduce large inventory refresh transfers" -- CHANGELOG-AGENTS.md`).
- API and data — Inventory transfer optimization. Preserve the scoped response and use gzip only for large inventories when the client requests it. No device or database changes.
- Feature — Large inventory refreshes use less bandwidth on connections that support compression.
- Migrations — None. Next free 042.
- Checks — A site-only user saw identical data for gzip, identity and gzip;q=0. Isolated SQLite inventory (3,000 devices, 48 repeated port records each) changed from 18,159,659 bytes and 1.16s to 312,094 wire bytes and 0.31s locally. Real payloads will differ. Ruff and README mypy passed. On 7ec4842 local PostgreSQL fleet, connector, tunnel and remote ChangeGuard fixtures passed (33 passed, 1 optional skip), loopback 443 lifecycle, 20 switch layouts, JS syntax, Helm and standard Compose checks passed. 197d7ba GitHub full suites passed.
- Next — Confirm on representative production-size inventory with realistic descriptions. Use lab and fixtures only.

## 2026-12-17 · Codex · Exercise 120 concurrent outbound connector sessions

- Branch `codex/release-candidate` · base `197d7ba` · tip is the commit adding this entry (see `git log -1 --first-parent -S "Exercise 120 concurrent outbound connector sessions" -- CHANGELOG-AGENTS.md`).
- API and data — Opt-in loopback test with individual client keys and simulated 48-port observations. No device-facing changes or new credentials for real sites.
- Feature — The connector lab can generate identities for up to 128 sites.
- Migrations — None. Next free 042.
- Checks — Passed loopback mutual TLS with 120 authenticated connectors. 3,000 distinct 48-port switch observations in 43.16s at a simulated 2s device delay. No duplicates and no disconnected sites at completion. Ruff passed. GitHub 50058998728 on 197d7ba passed Docker startup, 84.0 reports/s in the isolated PostgreSQL burst, 3,000 retained across container recreation and all three image builds. Windows build and upgrade passed (50058998659). See docs/fleet.md. Real WAN, sustained load, actual switches and tenant SSO remain untested.
- Next — Keep the actual deployment inside the private network until site-level pilots pass.

## 2026-12-17 · Codex · Scale Docker polling for 120 outbound sites

- Branch `codex/release-candidate` · base `0e7e725` · tip is the commit adding this entry (see `git log -1 --first-parent -S "Scale Docker polling for 120 outbound sites" -- CHANGELOG-AGENTS.md`).
- API and data — Bounded local polling, optional poll_ready on the connector channel, per-connector lease cap, PostgreSQL SKIP LOCKED and queue indexes. Legacy connectors keep one slot. See docs/fleet.md for the isolated fresh-install preset and poll.py --capacity. Design target 120 sites with 25 devices each over outbound connections. No device commands or additional write grants.
- Feature — Outbound connectors can monitor several devices concurrently while keeping the same outbound connection. A Docker Compose preset provisions PostgreSQL for larger deployments.
- Migrations — 041 adds site_poll_queue and active_connector_polls. Next free 042.
- Checks — Ruff, mypy, Compose config, SQLite scheduling and isolated PostgreSQL 16 scheduling passed. Synthetic 120-site burst, 25 devices per site, 48 ports per device, 3,000 distinct reports in 11.87s, p95 exchange 72.9ms. This excludes device latency, WAN and TLS. GitHub workflow on push covers packaged startup, database fixture and persistent volumes. No live hardware.
- Next — Confirm before main or tagging. On 0e7e725 the full GitHub release checks and Windows verify and upgrade passed (50054400683, 50054400573).

## 2026-12-17 · Codex · Resolve type checks across the combined release candidate

- Branch `codex/release-candidate` · base `2bbf5b9` · tip is the commit adding this entry (see `git log -1 --first-parent -S "Resolve type checks across the combined release candidate" -- CHANGELOG-AGENTS.md`).
- API and data — Type annotations, explicit optional values, clear separation of parsed and bound ACLs. No new commands, database changes or write privileges. Updater backup folders now include fractional seconds before the commit hash for sorting and retention. Existing backups remain readable.
- Fix — The connector rejects incomplete enrollment requests. The AI connection test reports malformed model lists.
- Fix — Backups made in the same second now sort by creation time so rollback and retention select the correct snapshot.
- Migrations — None. Next free 041.
- Checks — README mypy (Windows and Linux target) and Ruff passed. 65 ACL, SSO, site and connector fixtures passed, plus 3 negative enrollment and AI cases and 3 rollback, ordering and pruning tests. Edge and loopback TCP 443 enrollment, restart and revocation passed on 2bbf5b9. That build passed all images and Windows installer verification and upgrade (50053063064). SQLite CI exposed a same-second rollback ordering bug, fixed here. Recheck the latest release candidate and Windows workflows for full results.
- Next — Keep release promotion on hold until Sam authorizes main. Real identity providers, tunnel routing and hardware validation remain external lab tasks.

## 2026-12-17 · Codex · Configure Kubernetes logging and persistent connector tunnels

- Branch `codex/release-candidate` · base `ffc1aaf` · tip is the commit adding this entry (see `git log -1 --first-parent -S "Configure Kubernetes logging and persistent connector tunnels" -- CHANGELOG-AGENTS.md`).
- API and data — Helm and plain Kubernetes deployment settings only. No new API, schema, device commands or grants.
- Feature — Kubernetes installations can configure log forwarding and use the console address for remote connectors.
- Migrations — None. Next free 041.
- Checks — Helm 3.19 lint, templates, 3 manifest cases, app specs, Compose and Ruff passed. API image smoke now uses a read-only root. On 26a9491 Linux SQLite passed and PostgreSQL had a socket URL failure (592 passed). Fixed test_deploy to preserve the host query and passed the isolated PostgreSQL migration locally. Windows SQLite initially 585 passed, 6 failed, 3 skipped. Five reruns passed after fixes for subprocess paths, Git Bash, UTF-8 and POSIX modes. System32 snmptrap is a service, so sender interop runs with Net-SNMP on Linux CI. Full rerun on push.
- Next — Validate on a disposable cluster with a dedicated PostgreSQL database. Keep live hardware and the main branch gated.

## 2026-12-17 · Codex · Respect UniFi site settings and release support in backups

- Branch `codex/release-candidate` · base `26a9491` · tip is the commit adding this entry (see `git log -1 --first-parent -S "Respect UniFi site settings and release support in backups" -- CHANGELOG-AGENTS.md`).
- API and data — config_reader.py uses existing UniFiTarget and unifi_version for settings snapshots. No new device commands or API fields.
- Fix — Scheduled UniFi backups use the selected console port and certificate pin and skip unsupported ACL and firewall reads.
- Migrations — None. Next free 041.
- Checks — UniFi and SSO fixtures passed (45 tests plus successful rerun of recovery test and four version cases). Pass through the current dependency path for the SSO recovery subprocess. Ruff passed. Candidate 26a9491 CI passed all three image builds and Windows verify/upgrade (50051040612). Full DB suites running. README mypy reports 68 errors on integration.
- Next — Track the release candidate verification jobs and keep real hardware follow-ups separate.

## 2026-12-17 · Codex · Verify the combined release candidate in isolation

- Branch `codex/release-candidate` · base `8306b44` · tip is the commit adding this entry (see `git log -1 --first-parent -S "Verify the combined release candidate in isolation" -- CHANGELOG-AGENTS.md`).
- API and data — New fixture and container workflow on codex/release-candidate. tests/image_smoke.py exercises all registered GET routes in an isolated database. SSO uses Python 3.12 native ISO timestamp parsing for UTC. No schema or device commands.
- Fix — Release checks now verify that packaged console assets are available.
- Migrations — None. Next free 041.
- Checks — Edge passed. 20 switch face layouts passed. 93 local API GET probes and Ruff passed. Full SQLite and CI pending. No production devices, no local Docker engine.
- Next — Watch release candidate workflow and test results. No live device changes.

## 2026-12-17 · Codex · Combine deployment fixes and Windows connector intake

- Branch `codex/release-candidate` · base `7c222c4` · tip is the commit adding this entry (see `git log -1 --first-parent -S "Combine deployment fixes and Windows connector intake" -- CHANGELOG-AGENTS.md`).
- API and data — Merge claude/deploy-test-fixes 6cbacce into the SSO merge. Claude entries retained, including Windows service upgrade checks. Installer, updater and tunnel fixes, Windows connector 0.4.0. SSO dependencies retained.
- Feature — Windows connectors can receive syslog and SNMPv3 traps. The installer now explains how to remove the connector.
- Fix — Fresh installs avoid a database startup error. Failed updater startup and tunnel setup now report their actual state, and disabling the tunnel restores direct access.
- Migrations — None. 040 is SSO. Next free 041.
- Checks — API imports with both pinned SSO packages. Full combined checks follow in the next handoff.
- Next — Exercise both database engines, both browser scripts and deployment checks. Keep main and release tags unchanged.

## 2026-12-17 · Codex · Integrate Duo and Entra with the combined console

- Branch `codex/release-candidate` · base `9154227` · tip is the commit adding this entry (see `git log -1 --first-parent -S "Integrate Duo and Entra with the combined console" -- CHANGELOG-AGENTS.md`).
- API and data — Merge claude/sso-duo-entra 74df573. Keep integration release history and regenerate this merge from the SSO features. Authentication routes, settings, encrypted secrets and break-glass CLI are described in the original Claude entry below.
- Feature — Platform administrators can set up Duo SAML and Microsoft Entra ID sign-in, map groups or roles to scoped access, and retain local recovery accounts.
- Migrations — 040 SSO accounts, settings and flows. Next free 041.
- Checks — Resolved generated conflicts. Combined verification follows the deployment merge.
- Next — Merge claude/deploy-test-fixes. Watch SSO dependencies and shared release files.

## 2026-12-17 · Claude · Single sign-on with Duo SAML and Microsoft Entra ID

- Branch `claude/sso-duo-entra` · base `0c35777` (`claude/integration-acl-unifi-face`) · tip is the commit adding this entry. Not merged to main.
- Feature — Sign in with Duo (SAML) or Microsoft Entra ID, set up by platform administrators on Settings → Authentication.
- Feature — Map Duo groups, Entra groups or Entra app roles to platform, organization, site or site tag access with Full, Read-only or Monitor-only privileges. Access follows the groups at every sign-in.
- Feature — Local accounts stay available as a break-glass sign-in, optionally limited to platform administrators, and single sign-on can be turned off from the host.
- API — `GET /auth/providers` (public: enabled providers and local policy). Flow: `GET /auth/sso/{duo|entra}/start` → IdP → `POST /auth/saml/duo/acs` (exempt from the x-stratum/origin check, signed assertion bound to a stored flow) or `GET /auth/oidc/entra/callback` → interstitial page (`sso.js`) → `GET /auth/sso/finish` (SameSite=Strict browser binding, single use) → normal session. `GET /auth/saml/duo/metadata` (SP metadata). Platform admin only: `GET|POST /settings/authentication`, `POST /settings/authentication/test/{provider}`. `/account` gains `sso`.
- Data — migration 040: `users.sso_provider`, `users.sso_subject` (unique pair), `sso_settings` (config JSON, Entra client secret encrypted with the installation key), `sso_flows` (10-minute flows, hashed handles). SSO accounts get an unusable digest; password sign-in refuses them.
- Login — `/login` now refuses SSO accounts, and non-admins when the local policy is `admins` and a provider is on. `python db.py --sso-off` turns SSO off, resets the policy and ends SSO sessions.
- Events — 1208 `auth.sso.failed` (catalog and docs/logging.md).
- Dependencies — `signxml==5.4.0` and `lxml==6.1.3` in requirements.txt (XML signature verification). Dockerfile and .dockerignore: `sso.py`, `sso.js` added to the API image copy line only.
- Checks — `test_sso.py` (6 tests: settings validation, Duo end to end with signed responses, forged/misdirected/replayed responses, Entra with groups, overage via Graph and app roles, wrong tokens, break-glass and `--sso-off`). Full suite SQLite 592 passed, 4 skipped. test_sso, test_hardening, test_delegation, test_organizations, test_updater on PostgreSQL 16 passed. tests/browser.cjs passed. Chromium end to end over HTTPS with a simulated Duo: configure through the form, Sign in with Duo, monitor-only site access, refused when no group matches. Ruff and `node --check` clean (one pre-existing ruff import-order note in snmp_trap.py). Not run: a real Duo or Entra tenant, docker image build (no daemon here), helm lint.
- **Next** — Configure against the real Duo application and Entra tenant using docs/sso.md, with `STRATUM_PUBLIC_URL` set to the tunnel address; confirm group attribute names from Duo and the groups claim from Entra.
- **Watch** — Migration 040 is claimed here. Dockerfile and requirements.txt changed (one COPY line, two pins); the deployment thread on the same base should take these when merging. Helm/k8s need no new variables. Duo assertion encryption and IdP-initiated responses without a request are refused by design (the Duo tile uses the Service Provider Login URL).

## 2026-12-17 · Claude · Handoff to Codex: next steps across the project

- Branch `claude/integration-acl-unifi-face` · base `0558139` · tip is the commit adding this entry. Not merged to main. Log only, no code changes.
- API, data, migrations — None. Migrations in use 001–040 (040 `claude/sso-duo-entra`). Next free 041.
- Checks — None needed (change log only). Branch tips read on 2026-12-17: main `abff8ed` (2026-12-15), `claude/integration-acl-unifi-face` `0558139`, `claude/sso-duo-entra` `74df573`, `claude/deploy-test-fixes` `6cbacce`. Every other `claude/*` and `codex/*` branch is already recorded in this log as merged into the integration branch through `codex/features-next`.

### Next steps for Codex (in order)

1. **Combine the three open branches.** Main is two days behind and has none of the work since `codex/features-next`. Create `codex/release-candidate` from `claude/integration-acl-unifi-face` (this tip), then merge `claude/sso-duo-entra` and `claude/deploy-test-fixes`. Both branched from `0c35777`, so the only expected conflicts are the generated `CHANGELOG.md` and `releases.js` (all three made a release numbered 2026.12.17.8) and this file. Keep every entry here, newest first. Take sso's Dockerfile, .dockerignore and requirements.txt changes (`sso.py`, `sso.js`, `signxml==5.4.0`, `lxml==6.1.3`); deploy-test-fixes does not touch them. Then regenerate with the release hook and run `python release_notes.py --check`.
2. **Test the combined branch.** Full pytest on SQLite and PostgreSQL 16 (`STRATUM_TEST_POSTGRES=1`), `node tests/browser.cjs`, `node tests/switch_face.cjs`, ruff, `node --check` on every script, Docker image build of api, connector and updater, and `helm lint`. The deploy thread found a merged image of sso + deploy-test-fixes answered all 72 GET routes; repeat that on the combined tip.
3. **Merge to main** once step 2 is green, and tag the release. Sam approves the merge.
4. **Single sign-on on real tenants.** Configure Duo SAML and Microsoft Entra ID with docs/sso.md, `STRATUM_PUBLIC_URL` set to the tunnel address. Confirm Duo's group attribute name and Entra's groups claim (and the Graph overage path). Only simulated IdPs have been tested.
5. **Deployment gaps.** Not yet tested: the updater image (the sandbox could not reach the Alpine mirror), a real Cloudflare tunnel with one Linux site (also the Cloudflare Access + Duo setup for connectors), and the site installer on Raspberry Pi arm64 and armv7. Re-run the Windows site connector workflow on the combined tip; both `verify` and `upgrade` jobs should pass.
6. **Windows connector.** MSI 0.4.0 with syslog, TLS syslog and SNMPv3 trap intake is done and installed cleanly on a real Windows 11 PC. Still open: a paired MSI receiving syslog and a trap from a real switch, MSI pairing with the install token instead of operator certificates, the tunnel transport in the MSI, code signing, and client certificate renewal before 825 days.
7. **Lab validation on real hardware** (never production switches): UniFi OS console (API key, certificate pinning, one restart and one PoE cycle on a lab port); NX-OS 9.3 MAC/LLDP JSON and IOS XE 16.12 RESTCONF tables (docs/compatibility-matrix.md, "What still needs a lab"); rendered ACLs per vendor starting with NX-OS 10.3 and IOS XE 17.12; switch face port maps against `show interface` per model (Dell S5248F-ON uplinks 49–56, SONiC media); offboarding undo lines on IOS XE, NX-OS, Junos and AOS-CX; VXLAN wizard output on OS10, AOS-CX and IOS XE; one syslog message end to end into `/issues`.
8. **After the lab passes, smaller follow-ups:** gate UniFi `acl-rules` (Network 10.0+) and `firewall/policies` (10.1+) reads on `UniFi.unifi_version()` instead of relying on 404; `syslog` and `issue` alert rule kinds; Helm/k8s values for `STRATUM_LOG_*`, the tunnel variables and a read-only root filesystem; a real rollback across a migration on a Compose host; the AI review against Sam's Ollama + Open WebUI server.

- **Next** — Start at step 1. Run `python handoff.py` after fetching (it needs full history: fetch with `--depth=200` or more, a depth-1 clone makes it fail on `git diff base...ref`).
- **Watch** — The sidebar now uses 28 px rows, 12 px labels and 18 px illustrated icons (22 px in the icon-only rail); keep new nav items on those sizes and add a `navigationIcons` entry for each new page. Do not test against production switches. Keep writes off by default.

## 2026-12-17 · Claude · Compact sidebar navigation

- Branch `claude/integration-acl-unifi-face` · base `0c35777` · tip is the commit adding this entry. Not merged to main.
- Feature — The sidebar menu is denser, with smaller rows, text and icons, so every section fits on screen without scrolling.
- Changes: appearance.css and style.css only. Menu rows 34–37 px → 28 px, labels 13 → 12 px, illustrated icons 23 → 18 px (22 px kept in the icon-only rail), section headings 32 → 24 px, rail width 232 → 212 px (218 → 200 px under 1200 px). Mobile drawer keeps 40 px touch rows. No API, data or migration changes.
- Tests: `node tests/browser.cjs` with Chrome passed. Visual check of the demo in Stratum dark, Navy & gold and the compact rail at 1440×900: all 22 menu items now fit (17 before). Python tests not run (CSS only).
- **Next** — None outstanding for this change.
- **Watch** — appearance.css nav rules are shared with the switch-face and sidebar branches; later sidebar edits should keep the 28 px row height.

## 2026-12-17 · Claude · Windows connector checks after the upgrade, and on-device MSI results

- Branch `claude/deploy-test-fixes` · base e996660 · tip is the commit adding this entry. Not merged to main.
- API and data — None. Test harness only: `Installed.intake()` in windows/verify_install.py is skipped while the 0.1.0 release is installed and runs after the upgrade to this build.
- Migrations — None.
- Checks — Windows site connector workflow run 50041750978 on e996660: `verify` passed, including the paired service listening on UDP 514, TCP 6514 and UDP 162, both firewall rules present, and no rules left after uninstall. `upgrade` failed only because the new check ran before the upgrade, then (run 50042846155) because it ran while the harness's Save & connect was restarting the service; the check now runs after the upgrade and waits up to 30 s for the ports. On a real Windows 11 PC: MSI 0.4.0 built with CPython 3.12.10 x64, installed (status 0), both program-scoped firewall rules present on all profiles, FwDel returned 1 as expected on a first install, receiver bound 514/6514/162 with nothing failed, uninstall (status 0) removed both rules, the service and the folder. Not run: a paired MSI receiving syslog from a real switch.
- Next — Re-run the Windows site connector workflow on this tip; both jobs should pass.
- Watch — The Windows SNMP Trap service (SNMPTRAP) is Manual by default; if something starts it, it takes UDP 162 and the connector reports that listener as failed (documented in docs/windows-connector.md). Merging with `claude/sso-duo-entra`: only the generated CHANGELOG.md and releases.js conflict (both made release 2026.12.17.8); a merged image built and answered all 72 GET routes.

## 2026-12-17 · Claude · Deployment test of the main install and site connectors, with fixes and Windows syslog intake

- Branch `claude/deploy-test-fixes` · base `claude/integration-acl-unifi-face` (0c35777) · tip is the commit adding this entry. Not merged to main.
- Fix — A new installation no longer logs a database error on its first start.
- Fix — Turning on the in-app updater, by install option or ./stratumctl, now leaves it off if it cannot start, so Stratum keeps starting normally.
- Fix — Publishing through Cloudflare Tunnel now reports a tunnel that keeps stopping, such as one with a wrong token, instead of saying it is published.
- Fix — Turning Cloudflare Tunnel off restores sign-in on the local console and direct connections from remote sites.
- Feature — The Windows site connector (0.4.0) receives syslog and SNMPv3 traps from site devices and opens their ports in Windows Firewall.
- Feature — The site installer and the connectors guide show how to remove a site connector from its host.
- API and data — None. No new routes or tables. `site_receiver.configured_ports()` reads `CONNECTOR_INTAKE_PORTS` (`udp=514,tls=6514,snmp=162`); unset under Docker, so container ports are unchanged. The Windows service sets `CONNECTOR_INTAKE`, `CONNECTOR_INTAKE_PORTS` and `CONNECTOR_STATE=<Site>\updates\intake` (the only folder the LocalService account may write). MSI 0.4.0 adds deferred LocalSystem `netsh advfirewall` custom actions (type 3170) that delete and re-add two program-scoped inbound rules on install, repair and upgrade, and delete them on removal. api.py, poll.py and connector_hub.py now run migrations before `events.setup`. stratumctl: `set-profile ... on` reverts COMPOSE_PROFILES if `up` fails; `set-tunnel` saves `BEFORE_TUNNEL_*` and `tunnel off` restores them; new `tunnel check` (used by set-tunnel and install.sh --tunnel). install.sh starts the updater after the core services.
- Migrations — None. Next free 040 (claimed by `claude/sso-duo-entra`), so 041.
- Checks — Real Docker 29 in the sandbox (the cloud sandbox has a working daemon now). Built the API and connector images from the real Dockerfiles (sandbox CA added only to a local python:3.12-slim base). `curl | sh` install.sh with bundled PostgreSQL and hub: all services healthy; admin via stratumctl; all 66 parameter-free GET routes answer without 5xx as admin on PostgreSQL and on a SQLite install. Paired a Linux connector by running the console's own install command: mutual TLS, release current. Syslog UDP and TLS from a device address on a lab bridge reached Monitor → Syslog with kinds classified; unknown senders logged and dropped; net-snmp `snmptrap` SNMPv3 authPriv SHA-256/AES reached the app as linkDown, wrong secret refused. Hub restart, installer re-run (.env byte-identical), stratumctl status, tunnel with a bad token, tunnel off, console Uninstall and `down -v` removal all exercised. Full pytest 584 passed, 3 skipped before the Windows change; test_syslog, test_deploy, test_site_install, test_tunnel, test_connectors pass after it. PyInstaller analysis of windows/site_service.py on Linux confirms events, site_receiver and snmp_trap are bundled. Not run here: the updater image (the sandbox cannot reach the Alpine package mirror), a real Cloudflare tunnel, Raspberry Pi/arm64, the MSI build itself (Windows only).
- Next — Run the Windows site connector workflow on this branch and a real MSI install on a Windows host: firewall rules present after install and gone after uninstall; syslog and a trap from a device reach the console.
- Watch — The SNMP trap user reaches a connector with its status report, every 40 exchanges (about a minute); traps in that window are refused (the console now says so). Compose builds api, worker, hub and changeguard as separate images from one Dockerfile; harmless with the build cache but three times the image tags. The connector's self-made syslog TLS certificate names the container ID, so devices must trust it by certificate, not hostname. `claude/sso-duo-entra` changes requirements.txt, Dockerfile and .dockerignore; this branch does not touch them.

## 2026-12-17 · Claude · Combine OS release tests, vendor-neutral ACLs, UniFi console API and the switch face redesign

- Branch `claude/integration-acl-unifi-face` · base `de8e7ad` (`codex/features-next`) · tip is the commit adding this entry. Not merged to main.
- Merges — `claude/vendor-os-wireless-tests` 1704d4a (fast-forward), `claude/vendor-agnostic-acls` 6b66b38, `claude/unifi-api` da2763e, `claude/switch-face-redesign` 3e4d029. Conflicts only in Dockerfile (COPY lines now include unifi_actions.py, platforms.py, acl.py, platforms.js and wizards.png) and the change logs. CHANGELOG.md and releases.js are regenerated by the release hook for this commit, so this one release carries every branch's lines.
- Feature — Add UniFi consoles with an API key, confirm the console certificate once, and use port 11443 for UniFi OS Server.
- Feature — See UniFi WAN links, ISP, latency and speed test results on the console report.
- Feature — Administrators can send approved UniFi restart and PoE power-cycle plans to the console when device changes are enabled.
- Feature — Neighbor, client and routing views now work on more software releases, including NX-OS 9.3, IOS XE 16.12 to 17.15 and EOS 4.2x.
- Feature — Read access lists from saved configurations on Cisco, Arista, Juniper, Dell, SONiC, HPE Aruba and UniFi in one rule format, with the interfaces each list is attached to.
- Feature — Create or edit an ACL once in the Access control list wizard and get each switch's own configuration, or UniFi API requests, to apply in a maintenance window.
- Feature — The switch face now looks like a rack-mounted switch and lays out every vendor's ports from its model, including stacks, line cards, fabric extenders and breakout cables.
- Feature — Step through ports with the previous and next buttons beside the port search.
- Feature — Port states use the same socket picture on every page.
- Feature — New organization, site, alert and wizard artwork.
- Fix — UniFi clients now show their switch port and VLAN, and gateways are recognized on every console model.
- Fix — Clearer messages when a UniFi key is rejected, the console is too old, or the app is a standalone install without API keys.
- Fix — Nexus switches now show LLDP neighbors and learned client addresses.
- Fix — Arista switches now show learned client addresses with their IP addresses.
- Fix — Juniper EX and QFX switches now show learned client addresses.
- Fix — Catalyst switches polled over SSH now show their software release on IOS XE 16 and later, and port tables with private VLANs or long status text are read.
- Fix — Catalyst 9800 controllers on IOS XE 17.3 to 17.9 now list access points, clients and counts.
- Fix — UniFi restart and PoE actions no longer fail to complete on PostgreSQL (`unifi_actions.finish` casts the optional owner parameter).
- Lint — test_compat_matrix.py: removed a no-op conditional and a dict() call flagged by ruff.
- Migrations — 039 (`claude/unifi-api`). Next free 040.
- Checks — SQLite 581 passed, 3 skipped. PostgreSQL 16 581 passed, 1 skipped, after the fix (3 UniFi action tests failed before it). Browser suite passed. tests/switch_face.cjs passed (20 layouts). Ruff check clean, `node --check` on every script. Every-vendor wizard sweep in Chrome: 115 of 116 OK; the one refusal is New site rejecting an overlapping network, as intended (the sweep does not yet drive the new ACL wizard, test_acl.py covers it). Not run: real switches or UniFi consoles, Docker image build, Helm.
- Next — Lab items from the four source entries below still apply: UniFi console validation, NX-OS 9.3 and IOS XE 16.12 tables, ACL plans on real switches.
- Watch — Release patterns still live in config_reader.RELEASES and are checked by test_registry against platforms.py; the widened patterns from the OS release tests pass as merged. Connector images need rebuilding for the UniFi action slot. Source branch entries are kept below for detail.

## 2026-12-17 · Claude · Make UniFi management work through the console API

- Branch `claude/unifi-api` · base `de8e7ad` · tip is the commit adding this entry (see `git log -1 --first-parent -S "Make UniFi management work through the console API" -- CHANGELOG-AGENTS.md`).
- API and data — UniFi driver checked against the official Network API 9.0–11.1 definitions: version-aware reads (wifi/broadcasts and wans from 10.0), numeric or string radio bands, gateway detection by model, paging to 200 with budgeted detail reads, 429 keeps partial data, clear 401/403/404 text and standalone-app detection. Optional legacy stat/health and stat/sta reads add WAN health, client switch port, VLAN, SSID and signal. Console certificate pinning (SHA-256, checked before any request) lives in drivers.py; the account field carries `site;pin=…;port=…` (username limit 180). Check results may include `fingerprint`; UniFi sites may include `version`, `wan`, `legacy`; wired clients may include `port`, `vlan` (all optional, older connectors unaffected). New connector job slot `action` (older connectors default to busy). POST/GET /change-plans/{id}/unifi run approved Restart and PoE power-cycle plans through the console API for admins only when STRATUM_CHANGEGUARD=1; VLAN and SSID plans stay review-only. unifi_lab.py simulates consoles for tests.
- Feature — Add UniFi consoles with an API key, confirm the console certificate once, and use port 11443 for UniFi OS Server.
- Feature — See UniFi WAN links, ISP, latency and speed test results on the console report.
- Feature — Administrators can send approved UniFi restart and PoE power-cycle plans to the console when device changes are enabled.
- Fix — UniFi clients now show their switch port and VLAN, and gateways are recognized on every console model.
- Fix — Clearer messages when a UniFi key is rejected, the console is too old, or the app is a standalone install without API keys.
- Migrations — 039 `unifi_actions`. Next free 040.
- Checks — Full SQLite pytest (336 passed, 4 skipped) before final formatting; UniFi, connector, app and workflow tests (60) after it. Browser suite, JS syntax and Ruff passed. test_e2e_setup SNMPv3 test was flaky on the base too (buffer read before the connector cleared it); it now waits. Real UniFi Network Application 10.0.162 in Docker confirmed standalone behaviour, legacy errors and pin capture. Not run: PostgreSQL, Compose, Helm, image builds, a UniFi OS console, a real restart or PoE cycle.
- Next — One validation pass on a real UniFi OS console (API key, pinning, a restart and a PoE cycle on a lab port). ACL branch may read acl-rules (10.0+) and firewall/policies (10.1+): gate by /v1/info version. Connector images need rebuilding for the action slot.
- Watch — drivers.py UniFi section, connector_hub.py claim loop, remote_results.py, enroll.js, workflows.js and docs/unifi.md. Connector updates must keep the exact module set, so pinning stays in drivers.py.

## 2026-12-17 · Claude · Test switches and wireless controllers across OS releases

- Branch `claude/vendor-os-wireless-tests` · base `de8e7ad` (`codex/features-next`) · tip is the commit adding this entry. Not merged.
- API and data — No API or schema changes. Parser fixes in drivers.py and wireless.py. Shared release gates `XE_TABLES`, `NXOS_TABLES`, `EOS_TABLES`, `OS10_TABLES` and `SONIC_TABLES` in drivers.py are now used by DiscoveryMonitor, Catalyst.supplement and config_reader.RELEASES. routing.profile widened to match. Gates now qualify NX-OS 9.3 and 10.1–10.5, IOS XE 16.12 and 17.3–17.18, EOS 4.20–4.35, OS10 10.4–10.6, SONiC 2023–2025 and C9800 config 17.9+. Write paths (wizard_commands.supported, vpc.py) unchanged.
- Fix — Nexus switches now show LLDP neighbors and learned client addresses.
- Fix — Arista switches now show learned client addresses with their IP addresses.
- Fix — Juniper EX and QFX switches now show learned client addresses.
- Fix — Catalyst switches polled over SSH now show their software release on IOS XE 16 and later, and port tables with private VLANs or long status text are read.
- Fix — Catalyst 9800 controllers on IOS XE 17.3 to 17.9 now list access points, clients and counts.
- Feature — Neighbor, client and routing views now work on more software releases, including NX-OS 9.3, IOS XE 16.12 to 17.15 and EOS 4.2x.
- Migrations — None. Next free 039.
- Checks — Full SQLite suite 513 passed, 4 skipped (Linux). New test_compat_matrix.py (184 tests): 41 switch releases across NX-OS, EOS, IOS XE, Junos, OS10, SONiC, AOS-CX and AOS-S through observe, connection check, release gates, config capture, a full poll per vendor and reference wizards per platform, plus recorded classic IOS. New test_wireless_matrix.py (21 tests): C9800 17.3/17.6/17.9/17.12/17.15 and ArubaOS 8.3–8.12. Ruff check and format on touched files. Not run: PostgreSQL, mypy, browser suite, Docker, Helm. **No real or virtual devices.** DevNet sandboxes are blocked by the sandbox proxy, and there is no Docker engine. Recorded fixtures come from NAPALM and ntc-templates (Apache 2.0), see tests/compat/README.md. Results and sources per release are in docs/compatibility-matrix.md.
- Next — Lab-verify the items under "What still needs a lab" in docs/compatibility-matrix.md, NX-OS 9.3 MAC/LLDP JSON and IOS XE 16.12 RESTCONF tables first. Consider keeping the shared model for same-model stacks and 9800 HA pairs (ios_xe_identity).
- Watch — `claude/vendor-agnostic-acls` adds a platforms.py registry with test_registry.py checking config_reader.RELEASES against it. When merging, move the widened release patterns into platforms.py and regenerate platforms.js and docs/drivers.md. drivers.py DiscoveryMonitor.normalize and the IOS parsers changed heavily. test_app.py test_poll now uses a 9.2 release, because 9.3 polls tables.

## 2026-12-17 · Claude · Vendor-neutral ACLs for every platform and a platform registry

- Branch `claude/vendor-agnostic-acls` · base `de8e7ad` (`codex/features-next`) · tip is the commit adding this entry. Not merged.
- API and data — New `acl.py`: one model (`AccessList` of `Rule`s, families ipv4/ipv6/mac, attachments) with a parser and a renderer per dialect: NX-OS, IOS, IOS XE (CLI and native RESTCONF JSON), EOS, Junos firewall filters, OS10 (CLI, OpenConfig/IETF JSON), SONiC (OpenConfig and sonic-acl), AOS-CX, AOS-S and UniFi Integration API ACL rules plus firewall policies (read only). GET /devices/{uid}/backups/{vid}/acls now returns `{platform, dialect, lists:[{name, family, kind, bindings[{interface,direction}], rules[{seq, action, protocol, sources, destinations, source_ports, destination_ports, established, log, count, remark, raw, partial, text}], entries, family_label, partial}]}`; `entries` keeps the stored text. New wizard kind `acl` in /change-plans (fields name, family, rules up to 12000 chars with newlines, direction; members = ports to attach). Reference plan only: no ChangeGuard lines, nothing pushed. Administrators' plans read the newest backup (audited "Read config version") and edit an existing list in place by sequence number. UniFi switches get request bodies for POST/PUT/DELETE /v1/sites/{siteId}/acl-rules with enforcingDeviceFilter from devices.member. `config_reader.unifi_settings` also saves acl-rules and firewall/policies (404 → None).
- Architecture — New `platforms.py` registry (role, backup format, ACL dialect, qualified release, port, capabilities, console label and API name). `workflows.eligible`, api.py Device/SwitchCheck literals, discovery_scans.PLATFORMS, offboard.PLATFORMS, wizard_reference.NAMES and poll.py controller checks now read it. Generated /platforms.js (served, in Dockerfile and index.html before app.js) replaces the hard-coded `platforms`, `apiNames` and `isController` in app.js and adds `can(platform, capability)`. Connector modules (drivers.py, config_reader.py, routing.py, wireless.py) deliberately do not import it because over-the-air connector releases ship the fixed `connector_runtime.MODULES`; test_registry.py checks their copies. docs/drivers.md documents the driver contract, how to add a vendor and the generated capability matrix; docs/acls.md covers ACL support per platform and syntax references.
- Feature — Read access lists from saved configurations on Cisco, Arista, Juniper, Dell, SONiC, HPE Aruba and UniFi in one rule format, with the interfaces each list is attached to.
- Feature — Create or edit an ACL once in the Access control list wizard and get each switch's own configuration, or UniFi API requests, to apply in a maintenance window.
- Migrations — None. Next free 039.
- Checks — SQLite full suite 347 passed, 4 skipped. New test_acl.py (34: sanitized fixtures for all ten dialects in tests/fixtures/acl, CLI round trips render→parse for 7 dialects and 3 families, SONiC acl-loader file, UniFi bodies, in-place edits, wizard validation, plan API with viewer and admin) and test_registry.py (5). Browser suite passed with new ACL tab and ACL wizard steps (Chrome). Ruff clean on changed files (one pre-existing finding in snmp_trap.py). Not run: PostgreSQL, Docker image builds, helm, any real switch or console.
- Next — Validate rendered ACLs on lab hardware per vendor, starting with NX-OS 10.3 and IOS XE 17.12, then consider ChangeGuard apply for those two. UniFi acl-rules arrive in Network 10.0 and firewall/policies in 10.1 (per the UniFi thread). After merging claude/unifi-api (migration 039, next free 040), gate these two reads on UniFi.unifi_version() instead of relying on 404, and confirm the firewall policy zone fields; then fill the UniFi site and rule IDs in plans instead of placeholders. Get a real OS10 10.5 RESTCONF ACL sample (its native model is not public; the parser reads CLI, OpenConfig and IETF forms).
- Watch — app.js lines 86–90 and index.html script list changed (switch face thread confirmed no overlap). workflows.js ACL page and wizard catalog, workflows.py `eligible`/`MANUAL`. When adding a platform, update platforms.py, regenerate platforms.js and the docs/drivers.md matrix, or test_registry fails. Qualified release patterns stay in config_reader.RELEASES only (the registry reads them), so claude/vendor-os-wireless-tests merges without touching platforms.py.

## 2026-12-17 · Claude · Redesign the switch face from vendor port maps, new organization, site, alert and wizard art

- Branch `claude/switch-face-redesign` · base `de8e7ad` (`codex/features-next`) · tip is the commit adding this entry. Not merged to main.
- Handoff review — Codex's last pushed work is `de8e7ad` (Security, ACLs from backups, port security), five commits past `a9f43f6`, all on `claude/integration-test` `3552ea1`. This branch builds on it unchanged.
- Switch face (visuals.js `switchFace`, app.js `showPorts`/`switchReport`, style.css) — One vendor-agnostic pipeline: `parse(name, platform, model)` turns every reported interface into unit (stack member, Junos FPC, OS10 unit, NX-OS/EOS line-card slot, NX-OS FEX), module (built-in, uplink module, PIC, AOS-S letter), front-panel number and breakout lane. Naming covered: IOS/IOS XE `Gi1/0/1`, old IOS `Fa0/1`, NX-OS `Ethernet1/1`, `Ethernet1/49/1`, `Ethernet101/1/1`, EOS `Ethernet1`, `Ethernet49/1`, modular `Ethernet3/1/1`, Junos `ge|xe|et|mge-0/0/0[:n]`, OS10 `ethernet1/1/1[:n]`, AOS-CX `1/1/1`, AOS-S `1`, `A1`, `2/A1`, SONiC `Ethernet0/4/8` (ranked into front-panel order) and `Eth1/1`, UniFi `Port N` with the reported connector. Management, VLAN and aggregate interfaces are skipped. A hardware catalog lists built-in banks per model (Nexus 93108TC/93180YC/93240YC/9336C/9348GC/3172PQ/3172TQ/3048, Catalyst 9300/9300L/9300X/9200/9500/2960X/3650/3850, Arista 7050SX3/7050TX3/7050CX3/7280SR3/720XP/7010T/7048T, Juniper EX2300/3400/4300/4400 and QFX5100/5110/5120, Dell S52xxF/S5232F/N3248TE, Aruba 8325, plus the Aruba name parser). The map fills unreported sockets only on the main module, only when reported ports reach the end of the first bank (a smaller stack member keeps its own count) and never on a FEX. Media comes from the reported connector, then the map, then the interface family; unknown media is left out of the summary instead of guessed. Uplinks past a data-center map are drawn as cages. Broken-out cages show as a separate breakout block and the parent socket says so.
- Face design — rack ears with screws, orange accent stripes, Stratum logo and grille, odd-top/even-bottom pairs in blocks of 12 on a silver bezel, cages in their own block after a divider, a summary line per unit (`1–48 10GBASE-T · 49–54 QSFP28`, unit titles for stacks, slots and FEX), a fixed five-entry legend (Connected, 10/100 Mbps, Disconnected, Disabled, Error / security lock; others only when present), and previous/next buttons that step through matching ports in front-panel order. Security-locked ports now read as Error. Column width follows the panel (container query) so a 48+6 face fits the detail view; larger faces pan.
- Port glyph everywhere — `switchFace.glyph(tone, optic)` draws the same socket at list size. Used by `linkBadge` (Interfaces, port details, Security), the legend and the UniFi console port strips.
- Artwork — navigation.png cells for Organizations and Sites replaced with sam's building and map-pin art; the org and site selectors (sidebar, desktop header switcher, picker tabs) use them. New `wizards.png` (5×3, served at GET /wizards.png, in Dockerfile and .dockerignore) cut from sam's wizard mockup for all 14 wizard cards; New site uses the pin. `alertArt()` multi-colour icons for the port-security banner, the connection warning and Monitoring issues.
- API and data — Only the new static GET /wizards.png. No device access, polling or migration changes.
- Feature — The switch face now looks like a rack-mounted switch and lays out every vendor's ports from its model, including stacks, line cards, fabric extenders and breakout cables.
- Feature — Step through ports with the previous and next buttons beside the port search.
- Feature — Port states use the same socket picture on every page.
- Feature — New organization, site, alert and wizard artwork.
- Migrations — None. Next free 039.
- Checks — New `node tests/switch_face.cjs` (20 layouts across Cisco NX-OS/IOS/IOS XE, Arista, Juniper, Dell, Aruba CX/AOS-S, SONiC, UniFi; stacks, modular, FEX, breakout; state tones; render; optical). Full browser suite (`tests/browser.cjs`, Chrome) passed with new face assertions (summary line, legend, previous/next). pytest test_app, test_issues, test_workflows, test_unifi: 59 passed (SQLite). Ruff clean on changed Python. `node --check` on every .js. Screenshots in demo mode, dark and Navy & gold. Not run: full pytest, PostgreSQL, mypy, Docker image builds, Helm, real hardware.
- Next — Port maps are written from vendor data sheets for the built-in banks only; validate them against real `show interface` output per model before adding more. Dell S5248F-ON uplink numbering (49–56) and SONiC media need hardware SKUs. Consider reporting connector or transceiver type from more drivers (`connector` field) so media never falls back to the interface family.
- Screenshots — docs/switch-face.png, docs/switch-face-layouts.png (Juniper VC, QFX breakout, Dell, Aruba CX and VSF) and docs/wizard-art.png.
- Watch — visuals.js, style.css switch-face block, app.js `showPorts`, appearance.css tail, navigation.png and wizards.png. The ACL, multi-vendor testing and UniFi threads should rebase onto this branch or merge it; the face only reads `d.platform`, `d.latest.model` and `d.latest.ports`.

## 2026-12-16 · Codex · Add Security with ACLs and port security

- Branch `codex/features-next` · base `2a5b279` · tip is the commit adding this entry (see `git log -1 --first-parent -S "Add Security with ACLs and port security" -- CHANGELOG-AGENTS.md`).
- API and data — Security navigation with the supplied /security.png shield. GET /devices/{uid}/backups/{vid}/acls projects recognized CLI and IOS XE native ACL entries from an explicitly selected, authorized, audited backup. Port security uses live scoped counts and opens the existing protected detail. Dashboard and switch-face warnings remain. No device writes.
- Feature — Open Security to inspect port locks and secure MACs across switches at your site.
- Feature — Review access lists from saved configurations in the ACLs tab.
- Migrations — None. Next free 039.
- Checks — 10 SQLite tests and PostgreSQL ACL projection passed. Final Edge browser suite, both 360px views, JS syntax, Ruff, Compose, Helm lint/templates and isolated TCP 443 connector lab passed. No live hardware. Docker engine unavailable. Full pytest and mypy not repeated.
- Next — ACLs are read-only from saved versions, not live hit counters or policy enforcement. Expand ACL format fixtures before adding vendor coverage. Keep backup access administrator-only. Watch backups.py, workflows.js and navigation assets.

## 2026-12-16 · Codex · Use the supplied Stratum navigation artwork

- Branch `codex/features-next` · base `7234914` · tip is the commit adding this entry (see `git log -1 --first-parent -S "Use the supplied Stratum navigation artwork" -- CHANGELOG-AGENTS.md`).
- API and data — Local GET /navigation.png, Dockerfile and build context include a 6×6 sprite of 36 original icon crops. Expanded sidebar uses 23 icons including account security, read-only polling and release notes. Compact view uses 13 alternate designs. Unpictured admin tools retain vectors. No DB or device changes.
- Feature — New illustrated navigation icons help distinguish network, operations and administration tools.
- Migrations — None. Next free 039.
- Checks — 14 SQLite tests plus 3 final asset checks and VLAN preflight passed. Edge suite passed with 23 distinct illustrated buttons and status icons. Verified compact, dark and Navy & gold layouts. JS syntax, Ruff, Compose, Helm lint/templates passed. README mypy back to baseline (36 existing errors) after annotating guard_device.vlan_set. Docker image smoke unavailable without an engine. No full pytest rerun or live devices.
- Next — Rebuild server images for the new asset. Watch appearance.css, navigation.png, .dockerignore and Dockerfile. No source screenshots or browser/account data are included.

## 2026-12-16 · Codex · Redesign Interfaces and configure native VLANs and VXLAN attachments

- Branch `codex/features-next` · base `9044b04` · tip is the commit adding this entry (see `git log -1 --first-parent -S "Redesign Interfaces and configure native VLANs and VXLAN attachments" -- CHANGELOG-AGENTS.md`).
- API and data — New port_vlan and port_vxlan intents in /change-plans, /changeguard and connector jobs. Native/additive tagged VLANs, explicit new trunks and existing Nexus EVPN VNI attachments. Existing per-workflow grants, candidate verification, approval and 60-second rollback still required.
- Feature — Filter Interfaces by switch and port state, inspect learned MAC counts and open configuration directly from a port.
- Feature — Set an untagged access VLAN or a native trunk VLAN and add tagged VLANs separately.
- Feature — Map a port VLAN to a VXLAN segment on an existing Nexus EVPN fabric.
- Migrations — None. Next free 039.
- Checks — 34 SQLite and 3 PostgreSQL ChangeGuard and workflow tests passed. Ruff clean. Edge browser suite, additional trunk preservation check, Compose, Helm lint/templates and outbound loopback connector lab passed. Docker image smoke unavailable (no engine). Full pytest and mypy not repeated. Simulated data only.
- Next — Deploy matching workers and site connectors. VXLAN requires an existing nve1 L2 VNI on Nexus 10.3. The separate fabric wizard stays manual. Watch switch.js, workflows.py, wizard_commands.py and site_guard.py.

## 2026-12-16 · Codex · Poll configured SSIDs across wireless controllers

- Branch `codex/features-next` · base `eae663a` · tip is the commit adding this entry (see `git log -1 --first-parent -S "Poll configured SSIDs across wireless controllers" -- CHANGELOG-AGENTS.md`).
- API and data — Controller-wide GET /wireless/ssids and encrypted _wlans snapshots for Cisco, UniFi and ArubaOS 8.
- Feature — Open Wireless → SSIDs to review configured networks on Cisco Catalyst 9800, Ubiquiti UniFi and Aruba Mobility controllers.
- Fix — Networks with no connected clients can appear in the configuration list.
- Migrations — 038 reserves aos8 and wlan_reports.
- Checks — 74 SQLite and 6 PostgreSQL tests passed, including migration, isolation, expiry, optional data and remote ingestion. Edge browser suite, Ruff, Compose, Helm lint/templates and connector loopback TCP 443 passed. No production controllers. Docker engine unavailable for image smoke. Full pytest and mypy not repeated.
- Next — Upgrade workers and connectors for SSID collection. ArubaOS 8.10 local node only, no Conductor traversal or AP/client support. Watch drivers.py, remote_results.py and app.js.

## 2026-12-16 · Codex · Monitor port security, edit port descriptions and announce installed releases

- Branch `codex/features-next` · base `a9f43f6` · tip is the commit adding this entry (see `git log -1 --first-parent -S "Monitor port security, edit port descriptions and announce installed releases" -- CHANGELOG-AGENTS.md`).
- API and data — Release 2026.12.17.1 (UTC build date, local handoff dated Dec 16). New GET /releases.js, /inventory.release_seen and POST /account/release-seen (account-local, compare-and-set). Pre-commit and pre-merge hooks produce CHANGELOG.md and releases.js with a date, build counter and fingerprint. Private handoff content stays out of the UI. Direct and connector polling use _secure and security_locked on IOS XE 17.12 and NX-OS 10.3. Only counts/lock flags enter public inventory and samples. /wired?device=ID returns secure rows to authorized admins from the current encrypted wired_reports snapshot, including when forwarding data is unavailable. Old list payloads still read. New description intent in /change-plans and /changeguard uses single-port commands, existing grants, approval and timed rollback. Offline edits are temporary.
- Feature — Select a port in Interfaces or Devices to see its secure MACs, VLANs and address types on supported Cisco switches. Address details require administrator access.
- Feature — Open a locked port from the dashboard. The affected socket pulses red, or stays red when reduced motion is on.
- Feature — Edit an interface description without changing its VLAN or link settings. ChangeGuard reverts unconfirmed changes after 60 seconds.
- Feature — Review features and fixes after an update. Open What's new in the sidebar to browse previous versions.
- Fix — Catalyst interfaces disabled by a port-security violation now show as locked instead of an ordinary down link.
- Fix — The site connector ZIP now includes the event, site receiver and SNMP trap modules required to build its container.
- Migrations — 037.sql adds users.release_seen. Next free 038, refresh branches before claiming.
- Checks — SQLite targeted suite 89 passed with one PostgreSQL-only skip, plus 3 tests for release generation/privacy, remote description approval/confirmation and Nexus candidate matching. Direct simulated timeout rollback passed. Five targeted PostgreSQL tests passed, including migration 037. Edge browser suite passed including sign-in acknowledgement, reopening, a second account, device and Interfaces selection, reduced motion, demo edits and mobile layout. Connector ZIP installation and loopback TCP 443 enrollment, restart and revocation passed. Ruff lint, JS syntax, Compose configs and Helm lint/templates passed. README mypy still reports 36 errors in 11 files, matching the previous baseline. Docker image smoke unavailable (no engine). Full suites and hardware were not run.
- Next — Claude, enable the tracked release hooks in each clone and put one public Feature or Fix line per change in the newest entry. See README. Regenerate before publishing if hooks were skipped.
- Watch — Upgrade API, workers and connectors together before enabling description grants. Validate real firmware output in a lab before rollout. The site connector ZIP now includes the three modules required by the container COPY list. The demo opens the alert for dc1-spine-01 Ethernet1/36 on the Central DC dashboard. This release also adds the lock filter, authenticated secure-address search in switch details, reduced-motion fallback, scoped role checks, missed-version summaries and version browsing. Kiosk wall mode and file demo skip automatic notices. Acknowledgements follow the personal account across browsers. Tracked release hooks enabled locally. Hook configuration does not travel with a clone. The four earlier Windows baseline failures were outside this targeted test run. Docs and screenshots in docs/port-security.md and docs/whats-new.png.

## 2026-12-16 · Codex · Add console themes, compact color icons and a searchable header switcher

- Branch `codex/features-next` · base `3552ea1` · tip is the commit adding this entry (see `git log -1 --first-parent -S "Add console themes, compact color icons and a searchable header switcher" -- CHANGELOG-AGENTS.md`).
- API and data — Fast-forwarded from `bf9680a` through `claude/integration-test` at `3552ea1`. New static GETs `/appearance.js` and `/appearance.css` also ship in the API image. Seven themes including Light and Navy & gold plus Match system. `stratum.theme` is browser-local, defaults to Stratum dark and syncs across tabs. Desktop organization / site buttons open the existing picker. Compact and mobile keep the drawer picker. Collapsible navigation keeps permission checks and existing routes. No changes to device access or server preferences.
- Migrations — None. 001–036 integrated. Next free 037, recheck before claiming.
- Checks — Edge browser suite passed with theme, persistence, scope and navigation checks. Checked widths 320–1440. PostgreSQL web asset checks, Ruff lint, JS syntax, Compose configs, Helm lint and templates passed. SQLite full suite 293 passed, 3 skipped, 4 failed. Reproduced all four (SNMP setup, trap interop, journal rotation and site install stubs) and 36 mypy errors on unchanged `3552ea1` on Windows. Existing Ruff formatting difference in `test_deploy.py`. No Docker engine for image smoke. PostgreSQL testing limited to the UI assets. Simulations only.
- Next — Claude, use the variables in `appearance.css` for new UI. Preserve the desktop header switcher and add a `navigationIcons` symbol for each new page in `app.js`.
- Watch — `package_connector.py` omits `events.py`, `site_receiver.py` and `snmp_trap.py` required by `Dockerfile.connector` on the integration branch. `tests/connector_install.py` fails its ZIP check. A temporary bundle including those files passed enrollment, hub restart and revocation over loopback 443. Follow up in the connector branch.

## 2026-12-16 · Claude · Integration branch and end-to-end test of every feature and wizard

- Branch `claude/integration-test` · base `origin/claude/syslog-logging` (f3655b4) · tip is the commit adding this entry. Not merged to main. Every pushed `claude/*` and `codex/*` branch is now an ancestor of this branch. Merged here: `claude/issues-dashboard` (Monitoring, issues, top talkers, 030), `claude/vxlan-evpn-wizards` (VXLAN/EVPN, edge, static, NTP/syslog and Switch setup wizards, command helper, 032), `claude/easy-deploy` (one-line installs, Windows MSI 0.3.0 guided setup), `claude/syslog-logging` to 032297f (structured logging, syslog and SNMPv3 trap intake through site connectors, numeric event IDs, Settings → Logging, 031 and 033; includes `claude/cloudflare-tunnel-security` with Duo/Cloudflare Access), `claude/version-rollback` (roll back from Settings → Updates; connectors follow), `claude/network-recommendations` (rules engine and optional AI review, 036), `claude/switch-offboarding` (offboard/replace switches, connector Uninstall/Forget, 034) and `claude/meraki-orgs-sites` (organization → site structure, per-site admins, tags, 035). Their own entries are kept below.
- Merge decisions — Conflicts resolved by keeping both sides (imports, Dockerfile COPY lines, asset lists, nav titles, CSS). Offboarding's two connector events got catalog IDs 1611/1612 (documented in docs/logging.md). `tenancy.save_site` keeps the site tags from the Meraki rework and validates through the new `check_site`. The Offboarded switches page sits in Operations → More next to the moved Change log. The Windows app setup code is omitted in tunnel mode (the MSI pairs over direct mTLS only) and the console hides that tab.
- Fixes from testing — SONiC static route in a VRF used `nexthop vrf` (route leaked into the default table); now `prefix vrf`. OS10 syslog adds `severity log-info` (default log-notice) and `vrf management`. AOS-CX Switch setup adds the SNMPv3 trap host and keeps syslog/NTP on the same VRF as the API and SNMP (mgmt when none is entered). Plan summaries say LLDP, not "LLDP and CDP", for non-Cisco switches. Catalyst 9300 LACP refuses port channels above 128. New site validates subnets at preview instead of failing at Create site. Browser suite: ignores net::ERR_ABORTED from its own reloads (the long-standing final assertion, failing on every source branch) and cancels a pending code with the new Cancel code button. test_loopback waits for the connector to drop delivered syslog (race).
- Tests added — `test_e2e_setup.py`: real hub and connector over mutual TLS, connector LAN address, Switch setup, real `syslog_intake.ensure_snmp`, credential delivery over the live channel, a net-snmp `snmptrap` v3 authPriv trap decoded at the connector, trap and syslog stored for the switch, err-disable opening a Monitoring issue. Wizard assertions in test_workflows.py.
- Checks — SQLite full suite 297 passed / 3 skipped. PostgreSQL 16 full suite 299 passed / 1 skipped (local cluster via a pgserver shim). Browser suite passed. Ruff, node --check on every .js. Real-browser sweep (Playwright, Chrome) of every wizard on a loopback server with one polled switch per vendor (IOS XE, IOS, NX-OS, EOS, Junos, OS10, AOS-CX, AOS-S, SONiC) plus C9800 and UniFi: 123 runs pass, rehearsals approved for Switch setup, VXLAN, LACP, BGP pair, VLAN and New site; SNMPv3 secrets filled in for admins. Every console page and Settings tab rendered with syslog from 7 vendors, no console errors. install.sh against this branch (before the last two merges): clone, .env, PostgreSQL profile, api/worker/db healthy, sign-in and pages in a browser; connector image built and imports checked read-only. The sandbox proxy needed its CA added to the Dockerfiles for pip (not committed); the updater image could not be built here because Alpine's package mirror is blocked.
- Not tested (needs hardware or accounts) — Any real switch accepting the generated lines, SNMP polling (Stratum does not poll SNMP yet), OS10 trap enablement (`snmp-server enable traps` may be needed), AOS-S and SONiC trap hosts (left as notes), Cloudflare Access with Duo, the MSI on Windows, Raspberry Pi installs, the in-app updater and rollback against a real Docker host.
- Next — Rerun the wizard sweep and the Docker install on this tip. Hardware spot checks per vendor of Switch setup and the offboarding undo lines.
- Watch — Migrations apply by file name; 001–036 are all in use here, next free 037.
## 2026-12-16 · Claude · Network recommendations (rules engine) and optional AI review by the organization's own AI server

- Branch `claude/network-recommendations` · base `8323cbe` (`claude/integration-test`) · tip is the commit adding this entry.
- Recommendations — New `recommendations.py`: deterministic rules engine over stored data only (latest poll, 24 h samples for busy links, `issues`, classified `syslog_messages` counts, connectors, backups, change plans, alert rules, firmware targets, `compliance.report`). 38 rules in 9 categories, each finding `{id (stable hash), rule, category, severity critical|high|medium|low, title, criterion, site, device, subject, evidence[{label,value}], action, page}`. Score per site and organization: 100 − 20/8/3/1 per critical/high/medium/low. `CRITERIA_VERSION` "1"; every rule is listed in docs/recommendations.md (test enforces it). Admin-only rules (backups, alerts, compliance) skipped for viewers. New `lifecycle.py`: vendor release-train milestones (maintenance, security, support) copied from cited Cisco NX-OS 9.3, IOS XE 17.9/17.12, Junos 21.2–24.4, Arista EOS 4.30 notices, `REVIEWED` 2026-12-16; unlisted trains raise nothing except ones older than every listed train.
- AI review (sam's answers, 2026-12-16) — New `ai_review.py`: org connection (Open WebUI `/api/chat/completions` + `/api/models`, or OpenAI-compatible `/v1/...` for Ollama/vLLM/LM Studio), key Fernet-encrypted, optional PEM CA, timeout 10–1800 s (default 300). http only to private/loopback hosts (re-checked before each request), verified TLS, no redirects, `trust_env=False`. Per-site opt-in (off by default), schedule off/daily/weekly at a UTC hour, `configs` flag. Sends full site detail with real names/addresses (sam's choice) and, only with `configs`, the newest backups re-masked (config_reader.SENSITIVE + hashes/base64). Advice only: stored encrypted, `<think>` stripped, 40k cap, rendered as escaped text; never becomes a plan. Admin-only reports, 50 kept per site, one running per site, audit rows for every save/run/result. On-demand runs in an API background thread; scheduled runs from `poll.ai_worker()` every 60 s.
- API — `GET /recommendations?site=`, `GET /recommendations/criteria`, `GET /recommendations/ai`, `POST /recommendations/ai/connection`, `.../connection/remove`, `.../connection/test`, `POST /recommendations/ai/sites`, `GET /recommendations/ai/preview?site=`, `POST /recommendations/ai/reviews` (202), `GET /recommendations/ai/reviews`, `GET /recommendations/ai/reviews/{id}`, `GET /recommendations.js`. Console: Monitor → **Recommendations** (operations page; Findings tab, AI review tab for admins). Demo data in demo.js.
- Migrations — 036 (`ai_connections`, `ai_sites`, `ai_reports`). 033 syslog-logging, 034 switch offboarding, 035 Meraki rework (per the integration thread). Next free 037.
- Packaging — Dockerfile copies recommendations.py, lifecycle.py, ai_review.py, recommendations.js; .dockerignore allows recommendations.js.
- Checks — SQLite full suite 267 passed / 4 skipped after rebasing on `8323cbe`. PostgreSQL 16 (local cluster through a pgserver shim) for test_recommendations, test_issues, test_app: 56 passed. New test_recommendations.py (lifecycle states, speed parsing, criteria documented, findings from polls/issues/syslog, unreachable + redundant uplinks + utilization history, scope/site filter, AI URL rules, key encryption, on-demand run through MockTransport incl. no secrets sent, failure stored, viewer refusal, config masking, preview, schedule math and worker). Ruff, node --check. Headless Chrome screenshots of both tabs in demo mode. Not run: a real Ollama/Open WebUI server, image build, helm lint, the browser suite.
- Next — Try against sam's Ubuntu Ollama + Open WebUI server (model choice, timeout for large sites). Deliver scheduled reports by email/Teams through the alert channels. Extend `lifecycle.py` (Dell OS10, AOS-CX, SONiC, IOS 15.2) from vendor notices. Consider a token budget per model (context length) for very large sites.
- Watch — No new `events.CATALOG` entries (avoids ID clashes with the numbered catalog); AI runs log through the audit log and stored reports. `issues.infrastructure` and `UP_PORT` are reused; keep their behavior. Scheduled hour is UTC.

## 2026-12-16 · Claude · Organizations and sites restructured like a cloud dashboard (organization → site)

- Branch `claude/meraki-orgs-sites` · base `c0ed7a3` (`claude/integration-test`) · tip is the commit adding this entry.
- Why — sam asked for organizations and sites to work the way the Meraki dashboard does. Structure and flow follow it; names, styling and assets stay Stratum's. sam chose to keep the word **Sites** (not Networks).
- Console — Sidebar: organization picker, then site picker, then an **Organization** menu (All organizations, Overview, Health, Inventory, Firmware, Administrators, Change log, Settings), a **Site** group (Site settings) and the existing Monitor / Network / Operations groups, which are now always scoped to one site. The "All sites" option is gone; organization pages use a hidden organization-wide value of `#site` so existing page code keeps reading `$('site').value`. `orgPages` in app.js lists organization pages; `chooseSite`/`pickSite` remember the site per organization (sessionStorage `stratum.site.<org>`) and send it as `X-Stratum-Site`. New pages: **All organizations** (`GET /organizations/overview`, landing page with more than one organization), **Overview** (site table with health, tags, connector, search, Create site), **Inventory** (records table, organization-wide), **Site settings**. Health and Firmware moved to the organization menu; Audit log is **Change log** there; People is **Administrators**. Choosing an organization opens its Overview. Menu items show only when `accessible()` allows them; empty groups hide.
- Access model — `memberships.access` full / read / none. With none, privileges come from `site_access(username,tenant,site,privilege)` and `tag_access(username,tenant,tag,privilege)`, privilege full / read / monitor, highest wins, tag grants follow sites tagged later. `tenancy.context(c, account, org, site)` returns `access`, `privilege`, `monitor_only`, `sites` (granted list or null) and keeps `role`/`scope` so all existing `:scope` SQL is unchanged: site-only accounts get `scope` = the chosen granted site, so they see one site per request. `require_clients` blocks wired/wireless clients, client detail and top talkers for monitor-only. `POST /members` takes `{access, sites, tags}` and still accepts `{role, site}`; `GET /members` returns both shapes. Site admins (Full at their current site) grant read/monitor there only. `memberships.role` is still written (admin when any Full grant) because MFA enforcement reads it. Sites gain `tags` (validated words, ≤10) and `copy_alerts` on create. `/sites/remove` refuses (409) while anyone has site access to the site. `connection_checks.check_scope` passes the site through.
- Migrations — 035: `memberships.access` (admin without site → full, viewer without site → read, with site → none), `sites.tags`, `site_access` (filled from site-scoped memberships, then `memberships.site` cleared), `tag_access`. No rows deleted. Next free 036.
- Checks — SQLite full suite 259 passed / 4 skipped. New `test_organizations.py` (migration of every membership kind, multi-site privileges and switching, tag grants following new and retagged sites, monitor-only, invalid grants, copied alert rules, removal rules, organization overview scoping). PostgreSQL 16 (local server through a test shim for `pgserver`): test_organizations, test_delegation, test_app and the two tenancy tests in test_platforms passed; 035 applied by script to a 034 database with data, and a site rename cascaded to `site_access`. Browser suite (`tests/browser.cjs`, Chromium) passes end to end; it was updated for site-scoped pages (counts now per site, organization list landing, Create site with tags, Administrators with site grants, a new `add-administrator`, `organizations-list`, `organization-overview`, `inventory` screenshots). Ruff, `node --check`. Not run: image builds, helm, a real multi-organization install.
- Next — Consider an organization-level map of sites, saved site-tag filters on the Overview, and "Combined" style multi-site views only if asked (they were removed on purpose). Add `site_access`/`tag_access` to `updater.DURABLE` once every installation is past 035.
- Watch — `app.js` (navigation, scope picker, directory pages, People) and `index.html` sidebar changed a lot; `claude/switch-offboarding` also edits api.py and app.js. Anything that relied on `$('site').value===''` meaning "all sites" on a site page now only sees that on organization pages. Browser tests that assumed all-sites counts were updated; new tests should pick a site first.


## 2026-12-16 · Claude · Numeric event IDs and Settings → Logging (journal folder, external PostgreSQL over TLS)

- Branch `claude/syslog-logging` · base `f3655b4` · tip is the commit adding this entry.
- API and data — Every `events.CATALOG` entry now has a permanent numeric ID (`Event(id, category, level, summary)`; 1000 system, 1100 API, 1200 sign-in, 1300 audit, 1400 polling, 1500 alerts, 1600 connectors, 1700 syslog, 1800 log delivery, 9000 uncatalogued). Records carry `event_id`; text format shows it; `app_events.event_id`; System log searches by ID and lists the catalog. New events 1801–1804 (`log.destination.*`). New `log_destinations.py`: per-service `Manager` handler (added by `events.setup` when `database=True`) reloads `log_settings` every 30 s and writes to a journal folder (`stratum-<service>.jsonl`, size rotation, files 0640, folder must be inside the state root or `STRATUM_LOG_ROOTS`) and/or external PostgreSQL (TLS only: sslmode require/verify-ca/verify-full, host names only, `pg_stat_ssl` check on every connection, password and CA vault-encrypted, table created if missing, 20k records held and retried). `GET/POST /settings/logging`, `POST /settings/logging/test` (platform admins, audited as "Log destinations"). Settings page gains a **Logging** tab. compose passes `STRATUM_LOG_ROOTS`. SIEM forwarding (`STRATUM_LOG_FORWARD`) unchanged and shown read-only.
- Migrations — 033: `app_events.event_id`, `log_settings`. Next free 034.
- Checks — SQLite full suite 207 passed / 3 skipped. PostgreSQL 16 for test_log_destinations, test_events, test_syslog, test_app: 60 passed. New test_log_destinations.py: unique IDs within ranges and listed in docs/logging.md, folder confinement, rotation, settings API/validation/RBAC, a live service journaling events with IDs, and a real PostgreSQL 16 server with `ssl=on` and `hostssl` only: wrong CA refused, wrong password refused without echo, verify-full write and read back. Headless Chrome check of the Logging tab (test, save, service status). Not run: image build, helm.
- Next — Helm/k8s: pass STRATUM_LOG_* and mount a log folder. Consider client-certificate auth for the PostgreSQL destination.
- Watch — Never renumber an event ID; add new ones in the area's range. The connector has no database, so journal/PostgreSQL destinations apply to api, worker and hub only (connectors log to their container output).

## 2026-12-16 · Claude · Roll Stratum back to an earlier version from Settings → Updates

- Branch `claude/version-rollback` · base `8065862` (`claude/integration-test`) · tip is the commit adding this entry.
- Updater (`updater.py`) — `check()` and startup now publish `versions`: the last 25 first-parent commits before HEAD, each with `schema`, `undo` (migrations applied now that the version lacks), `backup`/`backup_stamp` (newest backup whose schema is exactly that version's), `allowed` and a plain-language `note`. Versions without `update_check.py` are refused (predate in-app updates). New action `rollback` (`rollback_to`): preflight reads applied migrations from the database itself (SQLite read-only or `psql`), refuses without `restore: true` when migrations must be undone, refuses when no matching backup exists, verifies its checksums; then stop → safety backup (always) → restore the matching backup (only on schema change) → `git reset --keep` → build → start → health checks → verify rows (against the restored backup's counts) → **Bring site connectors to this version**. Any failure after the safety backup restores it and the running version (UI: **Kept current version**). Backup manifests now record `migrations`; older backups fall back to `git ls-tree` of their commit. `stop()` became a method shared with `apply`.
- Connectors — After a rollback the updater runs a fixed `FOLLOW` script with `python -c` inside the rolled-back API container: it sets `update_requested` on every paired connector whose `code_version` differs from `connector_release.version()`, so connectors switch to central's code at the next check-in, one per site, including manual sites. Versions without `connector_release` make the step report that connectors need a manual update; it never fails the rollback.
- API — `POST /system/update/rollback {commit, restore}` (platform admins in the platform organization). 409 when the commit is not offered, not allowed (note returned as detail), or needs a restore that was not confirmed. Audited as `request rollback` (+ "with backup restore").
- Console — `settings.js`: **Roll back…** button beside Update now, a **Roll back** panel (Kept as is / Restores a backup / Not possible, with the note), double confirmation for restores, **Last rollback** labels. Demo data in `demo.js`. `button.link:disabled` style.
- Migrations — None. Next free stays 033.
- Checks — Full SQLite suite 246 passed / 4 skipped. New test_updater cases: version list, rollback keeping data and moving connectors, rollback past a migration (confirmation required, backup restored, safety backup keeps newer rows), refusal without a matching backup (nothing stopped), failed rollback returning to the running version, API queue rules. test_connector_updates: `FOLLOW` run as a subprocess against a real app database moves a manual-site connector and leaves a current one alone. PostgreSQL 16 local cluster: `applied()`, manifest `migrations`, `matching_backup` and restore checked by script (not a committed test). Browser suite passed (new rollback panel assertions and `settings-rollback` screenshot). Not run: a real Docker host, image builds, helm lint.
- Next — Try a real rollback on a Compose host across a migration, then update forward again. Consider letting administrators pin a backup so pruning (`keep`) cannot remove the only backup at an older schema.
- Watch — `rollback_to` uses `git reset --keep`, so the branch pointer moves back; the newer commits are then offered as a normal update. Restoring a backup drops everything after it; the newer data lives only in the safety backup.

## 2026-12-16 · Claude · Offboard and replace switches, uninstall site connectors

- Branch `claude/switch-offboarding` · base `8065862` (`claude/integration-test`) · tip is the commit adding this entry.
- Offboard — New `offboard.py`. `GET /devices/{uid}/offboard?vrf=&api=off` (admins) returns the device, counts and per-vendor undo lines for what Switch setup added: SNMPv3 user/group/ACL, trap and syslog hosts for every LAN address any connector at the site ever reported, optionally the management API. No secrets in them. `POST /devices/{uid}/offboard {history: archive|delete, snmp: keep|rotate, confirm: <name>}` refuses while a poll, console, vPC or ChangeGuard lock is active (409), clears the device's keys from `alert_rules.snapshot`, optionally archives, then `offboard.purge` deletes the device, its UniFi members and every row that names it (samples, syslog_messages, backups, issues, talkers, reports; discovery_found.device set NULL). Stored credentials go with the row. `snmp: rotate` calls `syslog_intake.rotate_snmp`. Syslog from the old address becomes an unknown sender once the hub's 30 s device directory reloads.
- Replace — `POST /devices/{uid}/replace {address, username, password, platform? | device: <uid at same site>, rename: [{old,new}], confirm}` keeps id, name, site, config versions and closed issues; archives the old unit (reason `replaced`, with port description lines and the latest backup id); closes open issues; clears wired/routing/AP/client/talker-counter state and UniFi members; resets latest/due/lease; queues a backup if one was scheduled. With `device`, that entry is purged and its address, platform and credentials move over. UniFi ↔ switch swaps refused.
- Archives — `device_archives` rows hold a non-secret summary plus one vault-encrypted JSON blob (latest identity and ports, ≤50 config versions with text, ≤2000 issues, ≤5000 newest syslog messages). `GET /archives?site=`, `GET /archives/{id}` (config text stripped), `GET /archives/{id}/versions/{vid}` (audited), `POST /archives/{id}/delete`. Admins only, scoped.
- Connectors — `POST /connectors/{uid}/uninstall` sets `uninstall_requested`; that connector leaves standby election and claims no new work; the hub sends `{"uninstall": true}` each exchange. The connector (connector.py, reaches existing sites through signed updates) holds, sends `"uninstall": "pending"` until its jobs finish, then `"done"`; the hub revokes it (`uninstalled` stamp, audit `connector uninstalled`) and replies `{"uninstalled": true}`. The connector marks `<runtime state>/uninstalled`, deletes key.pem, cert.pem and pairing-code where writable (Windows yes, Docker mount is read-only), confirms its running release so the launcher never rolls back, then stops: Docker idles (restart policy), Windows and native return, and every later start returns at once. `POST /connectors/{uid}/forget` revokes at once for gone or offline hosts (and cancels unpaired codes). `GET /connectors` adds per connector `address` and `uninstall` (`waiting`, or `unsupported` when it keeps checking in 90 s after the request), and `uninstalled` (last 24 h, for host cleanup instructions). Old connectors ignore the key; the dialog then says to update or Forget. Windows tray: new `uninstalling`/`uninstalled` states, and `uninstalled` shows even while the service is stopped. events.py gains `connector.uninstall` and `connector.uninstalled`; connector.note() falls back to plain logging when an older events.py lacks a name.
- Console — Device page: **Replace** and **Offboard** (admins, not UniFi members). New `offboard.js` (served at `/offboard.js`, Dockerfile, .dockerignore, test_app assets): three-step offboard wizard with copyable undo config, replace dialog with connection test and port prefix rename, Operations › More › **Offboarded switches** (`#/offboarded`). Sites › Connectors: **Uninstall** and **Forget** replace Revoke, with a last-connector warning, uninstall progress, and host cleanup commands for Docker (Linux/Pi, Windows) and the MSI.
- Migrations — 034: `device_archives`, `site_connectors.uninstall_requested`, `site_connectors.uninstalled`. Next free 035.
- Checks — New test_offboard.py (21: undo lines for 9 platforms, descriptions and rename, archive/delete/busy/scope/SNMP rotation, replace with new and existing hardware, hub uninstall and forget, connector-side decommission and the real channel loop). SQLite full suite 260 passed / 4 skipped. PostgreSQL 16 (local cluster) for test_offboard, test_connectors, test_app, test_syslog: 76 passed / 1 skipped. Ruff, node --check. Headless Chrome screenshots of every screen (`/mnt/project-files/offboarding/`). Not run: a real switch, Docker image builds, the Windows MSI workflow (verify_tray.py updated), helm lint, the browser suite.
- Next — Try the undo lines on lab IOS XE, NX-OS and Junos; confirm the AOS-CX `no snmpv3 user` form on the target release. Add the offboard and replace screens to the demo (they hide under file://). Consider pushing undo lines through ChangeGuard for reachable switches.
- Watch — Shared files with `claude/syslog-logging` (events.py catalog, connector.py exchange keys) and the connector dialog in app.js. test_connectors::test_loopback was flaky once on the base commit (passed on rerun).


## 2026-12-16 · Claude · Structured logging with event types, and syslog and SNMPv3 trap intake through site connectors

- Branch `claude/syslog-logging` · base `3a7c090` (`claude/cloudflare-tunnel-security`) · tip is the commit adding this entry.
- Logging — New `events.py`: fixed `CATALOG` of event types (`<category>.<subject>[.<outcome>]`, 47 types), `events.emit(name, **fields)`, redaction of secret-like keys, 512-char field cap, JSON (default) or text via `STRATUM_LOG_FORMAT`, `STRATUM_LOG_LEVEL`. Warnings, errors and stored events go to the new `app_events` table from a background thread (`STRATUM_EVENT_STORE`, `STRATUM_EVENT_DAYS`). Optional `STRATUM_LOG_FORWARD=tls://host:6514` (RFC 5424 over RFC 5425, verified, optional client cert); tcp/udp log a warning. `db.engine` now uses `hide_parameters=True`. API: middleware adds `X-Request-ID`, one `http.request` event per request (reads at debug), `http.slow`, `http.rejected`, and unhandled errors answer 500 `{detail: "... Reference <id>."}` with an `http.error` record. `tenancy.log` mirrors every audit row as `auth.*`/`audit.change`. Worker logs `poll.failed`/`poll.recovered` on state changes only; alerts log delivery; hub logs connector connect/disconnect/reject; connector logs link events. Every service calls `events.setup(service)`; connectors try-import it.
- Syslog and traps (contract) — Devices send to the site connector only; the main install opens no syslog/SNMP ports (sam's request). New `site_receiver.py` (connector side): syslog UDP 5514, TLS 6514 (RFC 5425, TLS 1.2+, AEAD, self-signed cert in `<state>/syslog-tls` unless `/syslog-tls/cert.pem`; `client-ca.pem` → mutual TLS), optional plain TCP 5515, SNMPv3 traps UDP 5162; only senders inside MANAGEMENT_CIDRS, 200/s per sender, 20k buffer. New `snmp_trap.py`: SNMPv3 USM decoder, authPriv only, SHA-1 and SHA-2 auth, AES-128 privacy, keys localized from the trap's engine ID, 150 s replay window; v1/v2c/MD5/DES/informs refused. Exchange message gains `syslog` (≤1000 records `{source, raw|trap, transport, received}`, dropped from the buffer only after the hub replies), `intake` (listener status, every 40 exchanges) and `snmp_digest`; the hub replies `snmp` (credentials + digest) when the digest differs. Old hubs ignore the keys; old connectors send none. compose.connector.yaml publishes `INTAKE_UDP/TLS/SNMP_PUBLISH` (default loopback, `install-site.sh`/`.ps1` set 514/6514/162 when free).
- Hub side — New `syslog_intake.py`: RFC 5424/3164 parser with Cisco, NX-OS, EOS, Junos, OS10, AOS-CX/AOS-S variants, classification into kinds (link_down/up, neighbor_down/up, err_disabled, mac_flap, duplex_mismatch, hardware, stp_change, auth_failure, config_change, resource, duplicate_address, redundancy, device_restart, other_error, info), trap OID mapping, sanitizing, storage matched to devices at the connector's site, unknown senders counted without text, findings (port_flap, route_flap, log_spike, …) with hints. Feeds `issues.port_event/neighbor_event/open_issue` from `claude/issues-dashboard` when that module exists (guarded, savepoint per call). `ensure_snmp(c, tenant, site)` / `rotate_snmp` are used by the switch setup wizard on `claude/vxlan-evpn-wizards`.
- API — `GET /syslog/messages`, `GET /syslog/summary`, `GET /syslog/status` (admins), `POST /syslog/snmp` (admins, audited), `GET /events` (platform admins), `GET /syslog.js`. Console: Monitor → **Syslog and traps**, Operations → More → **System log** (platform admins).
- Migrations — 031: `app_events`, `syslog_messages`, `syslog_senders`, `syslog_receivers`, `snmp_credentials`. Next free 033 (032 is `claude/vxlan-evpn-wizards`).
- Packaging — Dockerfile copies events.py, syslog_intake.py, syslog.js, site_receiver.py, snmp_trap.py; Dockerfile.connector and the site bundle add events.py, site_receiver.py, snmp_trap.py. These are new module names, so they are **not** in `connector_runtime.MODULES`: existing sites get them only by reinstalling (a signed update cannot add files without breaking older launchers).
- Checks — SQLite full suite 202 passed / 3 skipped. PostgreSQL 16 (local cluster through a pgserver shim) for test_syslog, test_events, test_connectors, test_app, test_hardening: 71 passed. New test_syslog.py (22 vendor formats, RFC 3414 key vector, trap round trip for every auth protocol, refusals incl. tamper/replay/v2c, **net-snmp `snmptrap` v3 authPriv interop**, UDP and TLS listeners, limits, hub storage/findings/scoping/masking, credential delivery) and test_events.py (catalog, redaction, System log, request ids, 500 reference, TLS forwarding). test_connectors loopback now also delivers a syslog message through a live mutual-TLS connector session. Ruff, node --check, shellcheck (one pre-existing SC2015 note in install-site.sh), docker compose config for both files. Headless Chrome screenshots of both pages. Not run: image builds (no Docker daemon), helm lint, the browser suite, a physical switch, PowerShell parser.
- Next — Run a real switch (IOS XE, NX-OS, Junos) against a Pi connector over UDP, TLS and SNMPv3; confirm the example configuration lines. Add `syslog` as an alert rule kind (critical findings by email/Teams). Windows MSI sites have no listeners yet (`CONNECTOR_INTAKE` defaults off outside Docker).
- Watch — Merge overlap with `claude/vxlan-evpn-wizards` in `connector.channel()` and `connector_hub.exchange()` (their `lan` key next to `intake`/`snmp_digest`) and in compose.yaml/README. `claude/issues-dashboard` dropped its central UDP listener; keep it that way. Helm/k8s do not pass the new STRATUM_LOG_* variables yet.

## 2026-12-16 · Claude · Keep site connectors working behind Duo SSO (Cloudflare Access)

- Branch `claude/cloudflare-tunnel-security` · base `d0235b3` · tip is the commit adding this entry.
- API and data — Optional `STRATUM_ACCESS_TEAM` + `STRATUM_ACCESS_AUD`: the API middleware then requires a valid `Cf-Access-Jwt-Assertion` (RS256 against the team's `/cdn-cgi/access/certs`, issuer, audience, exp/nbf) on requests arriving from a trusted proxy (the tunnel). Exempt: `/stratum/` (connector channel and site downloads), `/health`, and direct local requests (healthchecks, updater). With Access configured, `STRATUM_REQUIRE_MFA` defaults to off (Duo is the second factor). `set-tunnel` and install.ps1 no longer write `STRATUM_REQUIRE_MFA`; the code default (all on https) applies. New `stratumctl set-sso TEAM AUD | off` and `set-mfa all|admins|off`. Compose passes the two variables to the api.
- Docs — `docs/cloudflare-tunnel.md` "Single sign-on with Duo": Duo as SAML/OIDC login method, an Access app for the hostname, a more specific app for path `stratum/` with Bypass or Service Auth (service token via `CF_ACCESS_CLIENT_ID/SECRET` on sites), then `set-sso`.
- Migrations — None. Next free 030.
- Checks — test_hardening (new Access gate test: missing, malformed, wrong audience/issuer, expired, valid token; connector path and health exempt; direct local requests not gated), test_tunnel, test_app, test_deploy, test_site_install passed. shellcheck stratumctl, PowerShell parser on install.ps1. Not run: a real Cloudflare Access + Duo tenant.
- Next — Try it against a real Access application with Duo; confirm the AUD and team values in the doc screenshots.
- Watch — The console WebSocket (SSH terminal) is not Access-checked by Stratum itself; it still needs a Stratum session and a single-use ticket, and Access applies at the edge.

## 2026-12-16 · Claude · Match syslog intake port names in issues.port_event

- Branch `claude/issues-dashboard` · base `abdfe79` · tip is the commit adding this entry.
- API and data — `issues.port_event(..., infra=None)` is now the default: when the caller passes no `infra` (the `claude/syslog-logging` intake), the short port name is mapped to the device's polled name (`syslog_events.port_name`) and infrastructure is judged from its last neighbors, so uplink down raises `link_down` and syslog changes dedupe with poll changes. Poll and `syslog_events.apply` still pass `infra` explicitly. `Ethernet` prefix added to the name map.
- Migrations — None. 030 stays; next free 032.
- Checks — test_issues.py 33 passed (new short-name intake case). Ruff.
- Next — After both branches merge, run one end-to-end syslog message through `syslog_intake._feed_issues` into `/issues`.
- Watch — `claude/syslog-logging` (f3655b4, migration 031) calls `port_event`, `neighbor_event`, `open_issue` guarded by `import issues`; keep those signatures.

## 2026-12-16 · Claude · Monitoring landing page: switch issues and top talkers

- Branch `claude/issues-dashboard` · base `d0235b3` (`claude/cloudflare-tunnel-security`) · tip is the commit adding this entry. Does not include the three Windows guided-setup commits on `claude/easy-deploy` after `a54044f`.
- API and data — New `issues.py`: `poll.record` (and `unifi_members.sync` for UniFi switches) compares each sample with the previous one inside a savepoint and opens/closes issues: `device_down`, `link_down` (only ports with a non-station LLDP/CDP neighbor or aggregates), `port_flap`, `err_disabled`, `neighbor_down`, `route_flap` (routing tables both read; an unread table is unknown), plus syslog-only `hardware` and `mac_flap`. A change is stored only when it differs from the last stored state (poll and syslog never double count). Flap = `STRATUM_FLAP_CHANGES` (4) changes in `STRATUM_FLAP_WINDOW` (1800 s); flaps and MAC flaps end after the window, hardware after 24 h or a recovery message. New `syslog_events.py`: `parse(bytes)` for IOS/XE, NX-OS, EOS, Junos, OS10 and AOS-S link, err-disable, BGP/OSPF, MAC flap and fan/PSU/temperature/module messages, `apply`, `ingest`; it opens no port and stores no raw text. New `talkers.py`: IOS XE port rates credited to the one learned client (2–4 MACs = shared port, infrastructure ports skipped) and Catalyst 9800 `traffic-stats` `bytes-rx`/`bytes-tx` deltas (`wireless.counter`, new station fields `bytes_rx`/`bytes_tx`, also optional in `remote_results.Station`; stripped from the AP report API). Clients keyed by HMAC(org, MAC), identity Fernet-encrypted, 25 h retention. Routes `GET /issues?site=&hours=1|24|168`, `GET /issues/{id}`, `GET /talkers?site=&hours=1|24` (viewers: shortened MAC, no IP). Console: new `issues.js` (served at `/issues.js`, Dockerfile, .dockerignore, test_app assets), **Monitoring** nav item and `#/monitoring` page, default landing route once a device exists (empty inventories still land on the dashboard). Demo data for both endpoints in demo.js.
- Migrations — 030 (`issues`, `issue_changes`, `talker_usage`, `talker_counters`). Next free 032 (031 is the syslog thread's).
- Checks — SQLite full suite 191 passed / 3 skipped (new test_issues.py: 32 cases incl. 23 syslog formats, flap/quiet end, admin shutdown, err-disable, routing flap, syslog+poll dedupe, scope, wired and wireless talkers, encryption at rest, viewer masking). PostgreSQL 16 (local cluster) for test_issues, test_wireless, test_unifi, test_connectors: 50 passed. Browser suite passed (demo now lands on Monitoring; new block covers filters, change history and the 24 h talkers toggle). Ruff check/format, node --check. Not run: hardware, a real syslog source, docker compose config, image build, helm lint.
- Next — Wire `claude/syslog-logging`'s connector-forwarded intake into `syslog_events.apply` or the `issues.port_event`/`neighbor_event`/`open_issue` entry points (agreed with that thread). Poll per-port rates on NX-OS and EOS so wired talkers cover more than IOS XE. Poll environment (fans, PSUs, temperature) so hardware faults do not depend on syslog. Add an `issue` alert rule kind.
- Watch — `remote_results.Station` gained optional `bytes_rx`/`bytes_tx`: upgrade central before connectors, since an older hub rejects unknown station keys. Monitoring view is emptied when hidden so its `.health-*` markup never duplicates Health's in the DOM. Syslog OSPF names the router ID; polls may name the interface address.

## 2026-12-16 · Claude · Security hardening and Cloudflare Tunnel (console and site connectors on one https hostname)

- Branch `claude/cloudflare-tunnel-security` · base `a54044f` (`claude/easy-deploy`) · tip is the commit adding this entry.
- Security review — Tenant scoping, route RBAC, vault use, console grants, updater and pairing were sound. Fixed: global-only login limit (lockout DoS and guessing), no second factor, no idle expiry, `Secure` cookie off under the Compose default `LOCAL_HTTP=1`, public `/openapi.json`, proxy hiding client IPs, thin headers, console WebSocket refused behind a TLS proxy, SHA-1 SSH algorithms to devices, non-AEAD TLS 1.2 suites on the connector link, `escapeText` not escaping quotes. Full write-up in `docs/security.md`. pip-audit (PyPI DB) and Bandit clean.
- API and data — New `security.py` (client IP from `STRATUM_TRUSTED_PROXIES` only, origin and `Sec-Fetch-Site` checks on non-GET, headers incl. HSTS, DB-backed sign-in limits per IP / account+IP / account, scrypt concurrency 4, TOTP, recovery codes, QR via new dependency `segno==1.6.6`). `POST /login` accepts `code`; returns 401 `{detail, mfa:true}` when a code is needed and `{mfa_setup:true}` plus a `stratum_setup` cookie when `STRATUM_REQUIRE_MFA` (all/admins/off; default all when `STRATUM_PUBLIC_URL` is https) needs enrolment. New `GET /account`, `POST /account/mfa/{start,confirm,disable}`, `/account/password`, `/account/sessions/revoke`. `/openapi.json` needs a session. Sessions idle out after `STRATUM_SESSION_IDLE` (1800 s). `python db.py --reset-mfa NAME` / `./stratumctl reset-mfa NAME`.
- Tunnel (contract) — With `CONNECTOR_TUNNEL=1` the API serves `wss://HOST/stratum/connector/v1` and `GET /stratum/site/*` itself (one Cloudflare public hostname → `http://api:8000`). Protocol in `connector_link.py`: site hello {v,mode,nonce,X25519}; hub replies with its X25519, nonce, leaf, CA and ECDSA signature over the transcript; HKDF-SHA256 → AES-256-GCM per direction with counters; site then proves its cert key inside the channel. Enrolment sends `{code,csr}` only after the hub proves its key against the token pin. Paired downloads use `X-Stratum-Cert/Time/Signature` (5 min). Sites select it with `CONNECTOR_TRANSPORT=tunnel` (install scripts get `@TRANSPORT@`), optional `CF_ACCESS_CLIENT_ID/SECRET`, `CONNECTOR_PUBLIC_CA` for private edge CAs. Install commands drop `-k --pinnedpubkey` in tunnel mode (script SHA-256 still decides) and add `install.transport`. Direct mTLS hub unchanged; `connector_hub.handle` now delegates to `converse`.
- Deploy — compose: `cloudflared` service (profile `tunnel`, `cloudflare/cloudflared:2026.12.1`, `CLOUDFLARE_TUNNEL_TOKEN`), api gets `STRATUM_PUBLIC_URL`, `STRATUM_TRUSTED_PROXIES` (default `cloudflared`), `STRATUM_REQUIRE_MFA`, `STRATUM_SESSION_IDLE`, `STRATUM_ROUTING`; `CONNECTOR_TUNNEL` in common; api/worker/hub/changeguard read-only with tmpfs, `cap_drop: ALL`, `no-new-privileges`. Dockerfile copies `security.py`, `--ws-max-size`, `--no-server-header`. `install.sh --tunnel HOST` / `--no-tunnel` and prompt (set-tunnel originally also wrote `STRATUM_REQUIRE_MFA=all`; see the entry above), `install.ps1 $env:STRATUM_TUNNEL`, `stratumctl set-tunnel HOST [--no-start]`, `tunnel off`. Console: verification-code step on sign-in and an Account security dialog (shield button by Sign out). `connector_pki` creation is file-locked (API and hub may both create).
- Migrations — 029 (users mfa columns, sessions created/seen, `setup_sessions`, `auth_failures`). Next free 030. Positional `INSERT INTO users VALUES` replaced with named columns everywhere.
- Checks — SQLite full suite 159 passed / 3 skipped (new test_hardening.py, test_tunnel.py: channel tamper/replay/MITM/foreign-cert cases, and pairing, signed fetch, console page and a live connector session through uvicorn+wsproto behind a TLS front end with an unrelated CA). PostgreSQL 17 (container) for test_hardening, test_tunnel, test_site_install, test_connectors, test_delegation, test_app: 40 passed. Browser suite passed (Health count fixed to 5, the Next item from the command-helper entry) plus a Playwright run of setup → QR → recovery codes → code sign-in → password change. Image built and run read-only (api, worker, hub). Ruff, shellcheck, PowerShell parser (7.7.1) on install.ps1 and install-site.ps1, node --check, docker compose config. Not run: a live Cloudflare account, helm lint, a real site host.
- Next — Run against a real Cloudflare tunnel and one Linux site. Add the new env vars and read-only root FS to Helm/k8s. Teach the Windows MSI the tunnel transport.
- Watch — `STRATUM_SSH_LEGACY=1` is needed for switches that only offer SHA-1 SSH (classic IOS 15). Tunnel mode always uses the built-in CA. `escapeText` now also escapes quotes; don't pass its output to `textContent`. `site_guard`, `guard_worker` and `vpc_worker` keep `import asyncssh` only so tests can patch it; connections go through `drivers.ssh_connect`.

## 2026-12-16 · Claude · Guided setup for the Windows site connector MSI

- Branch `claude/easy-deploy` · base `a54044f` · tip is the commit adding this entry.
- API and data — `POST /connectors` `install` gains `app`: `"<host> <code>.<ca sha256>"`, the setup code the Windows app takes. The console's install box has a **Windows app** tab (default on Windows browsers); the Docker tab is now **Windows · Docker**. No database or hub protocol change.
- Windows — MSI 0.3.0. New `windows/site_setup.py`: a five-page wizard (Welcome, Hub with a TCP 443 check, Setup code, Connect, Finish with live status, name and networks). Its work is a window-free `Setup` class: pair into an admin-only staging folder, probe over mTLS, `site_menu.apply` with no code, then wait up to 60 s for `connected`/`standby`; reruns skip finished steps, and it asks for networks if the site has none. New `windows/site_pairing.py`: pluggable methods (`METHODS`, `pair(host, secret, folder) -> Paired(name, networks)`); the only one today is `InstallCode` over `connector_enroll`. `read_code` takes the token, `HOST TOKEN` or a whole pasted install command. `site_service` opens the wizard when there is no profile, otherwise the old settings; each can hand over to the other (**Guided setup** button, **Use my own certificates** / **Advanced settings**). MSI dialogs: Welcome, a modeless Progress page with a bar and cancel prompt, and Complete with **Open the guided setup now** (custom action `LaunchSetup`, type 210, runs the installed exe as the user, which elevates only the settings process).
- Migrations — None. Next free 029.
- Checks — Full pytest 151 passed / 2 skipped on SQLite. New tests: setup-code parsing, the wizard's `Setup` against a loopback auto-CA hub (wrong fingerprint sends nothing, then pair, real mTLS probe, save, confirm, no double pairing), and the missing-networks path. Wizard pages rendered with simulated pairing via tkinter on this PC. MSI built from a stub payload and its Dialog, ControlEvent, CustomAction and CheckBox tables checked; `verify_tray.py` now checks the launch action. Ruff, ruff format, mypy (ignoring win32 stubs), node --check. Windows workflow run 49890651453 on this branch: `verify` (PyInstaller build, tray and MSI checks including the launch action, service install and loopback mTLS) and `upgrade` (paired 0.1.0 upgraded in place to 0.3.0, reconnects unattended) both passed; the first run failed only because verify_tray.py could not import the repository root, fixed in the next commit. Not run: the MSI dialogs clicked through by a person, the wizard against a real hub.
- Next — Click through the MSI UI and the guided setup once on a test VM against a real hub.
- Watch — The coordinator says a security thread may move connectors behind a Cloudflare Tunnel with token auth. Add that as a new `site_pairing` method; the pages call only `pair()` and expect cert.pem, key.pem and ca.pem in the folder for the service, so a token method also needs the service side changed. A TLS-terminating tunnel breaks the CA pin check and mTLS, by design.

## 2026-12-16 · Claude · One-line installs for the main instance and for remote sites (Linux, Raspberry Pi, Windows)

- Branch `claude/easy-deploy` · base `0f11687` (`claude/command-helper`) · tip is the commit adding this entry.
- API and data — `POST /connectors` adds `install: {host, pin, linux, windows}` when the hub runs its own CA (omitted otherwise, so existing clients are unaffected). Pairing codes now last one hour (`PAIR_SECONDS` 600 → 3600). New `connector_pki.py`: when `CONNECTOR_TLS` has no `cert.pem`, the hub creates an ECDSA CA under `<STATE>/connector-pki`, a server certificate for `CONNECTOR_HOST`, and writes an `enrollment` marker the API reads. `compose.yaml` passes `CONNECTOR_HOST` to every service. New `connectors.waiting`, `known` and `enroll` (code spent in the same transaction that binds the certificate).
- Hub protocol (contract) — Only in auto-CA mode the hub uses CERT_OPTIONAL. A connection without a client certificate may only (a) send `ca`, get the CA PEM, then send `{code, csr}` and get `{cert, networks, name}`, or (b) GET `/stratum/site/{install.sh, install.ps1, bundle.tar.gz}` with `X-Stratum-Pair: <pending code>`. A paired client certificate may also download. Everything else still needs mutual TLS. Operator-certificate hubs are unchanged (CERT_REQUIRED, no downloads).
- Site side — New `connector_enroll.py` (checks the CA SHA-256 from the token `<code>.<ca sha256>` and that the hub leaf was issued by it before sending the code; key generated on the site), `site_install.py` (reproducible bundle and scripts with embedded SHA-256s and the hub SPKI pin) and `install-site.sh` / `install-site.ps1` (install Docker, build, pair, write `.env`, start; rerun fetches updates over mTLS). Dockerfile.connector copies connector_enroll.py; compose.connector.yaml names the image.
- Main install — `install.sh` installs Git (apt/dnf/yum/apk/zypper/pacman) and Docker (get.docker.com) when run as root, adds `--hub ADDRESS` / `--no-hub` and a prompt. `install.ps1` installs Git and Docker Desktop with winget, starts Docker Desktop, adds `$env:STRATUM_HUB`. `stratumctl set-hub ADDRESS`.
- Fixes — `.dockerignore` was missing `commands.js`, which the Dockerfile copies (image builds would fail on `claude/command-helper`).
- Migrations — None. Next free 029.
- Checks — Full pytest on SQLite 148 passed / 2 skipped. PostgreSQL (pgserver) for test_site_install and test_connectors: 12 passed. New test_site_install.py: CA and hub certificate renewal, sign rules, single-use enrollment, bundle determinism and Dockerfile coverage, generated commands, a loopback hub with gated downloads, wrong-pin refusal before the code is sent, enrollment, mTLS fetch and a real connector session with the issued certificate, and install-site.sh end to end with stub Docker/curl. test_deploy.py covers `--hub`, `set-hub` and missing Docker. Ruff, ruff format, mypy on the new modules, shellcheck (install.sh, stratumctl, install-site.sh), PowerShell parser on both .ps1, node --check app.js. Not run: docker compose config, image builds, helm lint, browser suite, a real Docker host, Raspberry Pi or Windows site.
- Next — Teach the Windows MSI (site_menu) to pair with the install token instead of operator certificates. Add client certificate renewal over the paired channel before the 825 days run out. Run the site command on a Pi (arm64 and armv7) and a Windows host.
- Watch — Helm still needs `connectorHubSecret` (no auto-CA there). `connector_hub.handle` now accepts certificate-less connections only in auto-CA mode; keep that gate if you touch the listener. A hub address change re-issues the server key, which changes the pin in new commands (old commands stop working, by design).

## 2026-12-16 · Claude · Automate Switch setup's SNMPv3 user and connector address

- Branch `claude/vxlan-evpn-wizards` · base `aa3fc2e` · tip is the commit adding this entry. Depends on `claude/syslog-logging` (migration 031, `syslog_intake`) for credential storage and delivery; works without it but leaves placeholders.
- API and data — The connector heartbeat adds `lan` (local IPv4 of its socket to the hub, or `CONNECTOR_LAN_ADDRESS`, new optional variable in compose.connector.yaml for bridge networking). New `connector_address.record` keeps it in `site_connectors.lan_address` only when it falls inside the site's networks. Switch setup drops the typed `collector` field; it uses the preferred connector's reported address (standbys listed in a note) and refuses with 422 until one is reported. With SNMP chosen, preview calls `syslog_intake.ensure_snmp(c, tenant, site)` (guarded import) so the syslog intake creates the site's SHA/AES-128 user `stratum` and delivers it at the connector's next check-in over `jobs["snmp"]` (that thread's contract: in memory only on the connector). Plans and history keep `<AUTH-SECRET>`/`<PRIV-SECRET>`; new admin-only `GET /sites/{site}/snmp` returns the credential and connector addresses for the review step to fill in, and audits each read as "SNMP credential viewed". Dockerfile copies `connector_address.py`.
- Migrations — 032 adds `site_connectors.lan_address` (030 issues dashboard, 031 syslog intake). Next free 033.
- Checks — Ruff. SQLite full suite 141 passed / 2 skipped; `test_switch_setup` covers no connector, a typed target, paired without an address, an address outside the site networks, credential issue through a stub intake, no secrets in the plan, the admin read and audit, and viewer 403. Browser suite unchanged apart from the removed field; same pre-existing end assertion. PostgreSQL not run (one ALTER TABLE ADD COLUMN TEXT). `docker compose -f compose.connector.yaml config` passes.
- Next — After merging `claude/syslog-logging`, run test_switch_setup without the stub and check the review fills real secrets. Offer a rotate button (`syslog_intake.rotate_snmp`) in Switch setup.
- Verified against `claude/syslog-logging` f3655b4: `ensure_snmp` returns `username auth priv auth_password priv_password` as used here. A site whose SNMP user was entered by hand with another name or algorithm (sha224–sha512) is refused with 422 when SNMP is chosen, since the generated switch lines are fixed to `stratum`, SHA and AES-128.
- Watch — A connector behind NAT or on a Docker bridge reports an address outside the site networks and is ignored until `CONNECTOR_LAN_ADDRESS` is set. Viewing the secrets is admin-only and audited; the plan digest never includes them.

## 2026-12-16 · Claude · Keep Switch setup's syslog and SNMP on the site connector

- Branch `claude/vxlan-evpn-wizards` · base `d1a9986` · tip is the commit adding this entry.
- API and data — `setup` plans now return 422 unless the site has a `remote_sites` row (a connector site), so syslog, SNMP polling and traps always target the site connector's LAN address and the hub needs no extra open ports. SNMPv3 is authPriv with SHA-1 auth and AES-128 privacy on every vendor (user `stratum`, group `STRATUM`, IOS ACL `STRATUM-SNMP`). Trap host lines to the connector on UDP 162 are added for IOS/IOS XE (link, cold and warm start traps), NX-OS, EOS, Junos (target-address/notify) and OS10; AOS-CX, AOS-S and SONiC get a note instead. Agreed with the syslog thread (`claude/syslog-logging`), which adds SNMPv3 trap reception on the connector.
- Migrations — None.
- Checks — Ruff; `test_workflows.py` 4 passed (connector-less site rejected, trap host line). Browser suite: the Switch setup block now asserts the connector requirement on Test lab (no connector) and passes; the suite ends at the same pre-existing failed-request assertion.
- Next — Prefill the connector LAN address once the hub records it. SNMPv3 traps (not informs) need the switch's engine ID on the receiver; the syslog thread owns that.
- Watch — The connector address is typed by the operator; nothing yet checks that it belongs to the site's connector.

## 2026-12-16 · Claude · Replace the LLDP wizard with Switch setup for Stratum

- Branch `claude/vxlan-evpn-wizards` · base `a982b86` · tip is the commit adding this entry.
- API and data — New reference kind `setup` (fields `collector ntp vrf protocols snmp`) in `wizard_reference.setup`. Per vendor it turns on the API Stratum polls (IOS XE RESTCONF, classic IOS SSH, NX-API, eAPI, Junos REST 3443, OS10 RESTCONF, AOS-CX `https-server` read-only, AOS-S `rest-interface`), LLDP (CDP on Cisco when chosen, LLDP-MED on Junos), syslog at informational to the connector address, optional NTP, and optional SNMPv3 read-only with `<AUTH-SECRET>`/`<PRIV-SECRET>` placeholders (IOS adds an ACL for the connector). UniFi devices get a note to adopt the console. `management()` no longer emits NTP enable lines on AOS-CX/AOS-S without servers. The **Enable LLDP / CDP** card is hidden (`neighbors` stays in the catalog and backend so earlier approvals and its ChangeGuard path still work); Switch setup takes its place in the grid. Plans carry no ChangeGuard lines, so nothing is pushed.
- Migrations — None. Next free 029 on this branch (030 and 031 are claimed by the issues-dashboard and syslog threads).
- Checks — Ruff. SQLite full suite 141 passed / 2 skipped (new `test_workflows.py::test_switch_setup`). Browser suite: the neighbors block is now a Switch setup block (asserts the old card is gone, NX-OS output, screenshot `wizard-setup`) and passes; the suite ends at the same pre-existing Health count and failed-request assertions. API enable lines follow docs/administration.md, docs/aruba.md and docs/operations.md; SNMP from Dell `os10_snmp`, SONiC Command-Reference.md and CIS AOS-CX/AOS-S guidance. Not run on hardware.
- Next — Stratum does not poll SNMP yet; the SNMPv3 user is ready for it. Hardware checks of the AOS-S `snmpv3 enable` prompts and Junos REST certificate step. Switch setup could prefill the connector address once the hub records each connector's LAN address.
- Watch — Stratum never stores SNMP secrets; the placeholders must be replaced on the switch. The `vrf` field drives AOS-CX `https-server vrf` and `snmp-server vrf` (default `mgmt`).

## 2026-12-16 · Claude · Add VXLAN/EVPN, edge-port protection, static route and NTP/syslog wizards

- Branch `claude/vxlan-evpn-wizards` · base `0f11687` (`claude/command-helper`) · tip is the commit adding this entry. Does not include `claude/easy-deploy` (`35c431f`), which branched from the same base.
- API and data — `workflows.Intent.kind` adds `vxlan`, `edge`, `static` and `management`; `fields` max rises from 10 to 12 keys. New `wizard_reference.py` validates these intents and returns per-vendor reference configuration. Device plans for these kinds carry `reference` (list of lines) and `notes`, and always keep `lines` empty, so `changeguard.eligibility` refuses to apply them and `site_guard.compile_devices` never sees them. Stratum does not push this configuration; the wizard shows it with a Copy button and saves an approved rehearsal as the record. VXLAN covers NX-OS, EOS, IOS XE, Junos, OS10, AOS-CX and SONiC (Layer 2 only), with New fabric (loopback, NVE/VTEP, iBGP EVPN to route reflectors) or Add segment (VLAN↔VNI, EVPN instance, optional tenant VRF/L3 VNI and anycast gateway). Catalyst IOS, AOS-S and UniFi get a reason instead of config. Command helper adds a **VXLAN and EVPN status** task. Dockerfile copies `wizard_reference.py`. No database, wire protocol, connector or ChangeGuard apply changes.
- Migrations — None. Next free 029.
- Checks — Ruff check and format. SQLite full suite 140 passed / 2 skipped (new `test_workflows.py::test_reference_wizards`). Browser suite in headless Chrome: new VXLAN block passes (two VTEPs, two Copy buttons, no Rehearse/Apply, screenshot `wizard-vxlan`). The suite still stops at the known Health count assertion (5 vs 4), and with it skipped ends at the final failed-request assertion, which lists the same aborted `inventory`/`stratum.png` requests on `0f11687` without these changes. PostgreSQL not run (no schema change). Syntax checked against Cisco (Nexus EVPN multi-site doc, Catalyst 9300 BGP EVPN doc), Arista EOS Configuring EVPN, Juniper edge-routed overlay guide, HPE AOS-CX 10.06 VXLAN guide, Dell's `dellemc.os10` Ansible templates (os10_vxlan, os10_bgp, os10_xstp, os10_ntp) and SONiC Command-Reference.md. Not run on hardware.
- Next — Hardware or lab-image spot checks of the VXLAN output, especially OS10 (`interface vlan` → `virtual-network`), AOS-CX L3 VNI ordering and IOS XE ingress replication. Possible follow-ups: per-switch VTEP addresses instead of a range, an underlay (OSPF/eBGP) wizard, and spine route-reflector config.
- Watch — EOS RDs are `loopback:vlan`, and RTs on every vendor are `ASN:VNI`, so a 4-byte AS limits VNIs to 65535 (validated). Add segment assumes the VTEP loopback range matches the switches' existing loopbacks in name order. The anycast MAC is fixed at `02:00:00:00:01:01`; Add segment leaves the fabric's MAC alone on NX-OS and EOS. Fields named `gateway` and `vrf` mean different things per kind. NTP and syslog sends UDP 514 at severity informational (IOS/IOS XE and EOS `logging trap informational`, NX-OS severity 6 and `logging origin-id hostname`, Junos `any info`, IOS adds msec timestamps with time zone) to match the syslog intake on `claude/syslog-logging`. TLS 6514 is left to a follow-up because each platform needs a device certificate and trustpoint.

## 2026-12-16 · Claude · Add a vendor-specific command helper for common switching tasks

- Branch `claude/command-helper` · base `48732d3` (`claude/codex-continue`) · tip is the commit adding this entry.
- API and data — New browser-only `commands.js` (served by a new `GET /commands.js` route, copied in the Dockerfile, listed in test_app's asset set). Operations → **Command helper** (`#/commands`, new `platform` route key) shows 29 tasks for IOS XE, IOS, NX-OS, EOS, Junos, OS10, SONiC, AOS-CX and AOS-S, plus UniFi Network UI steps. Fill-in values live in sessionStorage. Device panel gains **Commands**; the terminal gains a **Commands** drawer whose Type button pastes one line without Enter and refuses configuration lines without a configure grant. Nothing is sent by Stratum. New `copy` and `guide` icons. No database, wire protocol or device command changes.
- Migrations — None. Next free 029.
- Checks — node --check, Ruff on api.py, pytest test_app.py (13 passed). Browser suite in headless Chrome: new command-helper block passes; the suite then stops at the existing Health assertion `.health-issues li` count 4 (got 5), which fails identically on `48732d3` without these changes (the expiring Lab connector certificate adds an issue). With that one assertion skipped the whole suite passed. Commands checked against vendor references (SONiC Command-Reference.md, Arista environment commands, AOS-CX CLI bank, Dell OS10 KBs, Cisco references); not run on hardware.
- Next — Update the Health issue count in tests/browser.cjs to 5 (or exclude the certificate issue) on `claude/codex-continue`. Hardware spot checks of the OS10, AOS-S and AOS-CX entries.
- Watch — Commands are reference text in commands.js; keep the vendor notes there in step with release changes. EOS log filtering uses `| include` because a line-count option was not confirmed in Arista docs.

## 2026-12-16 · Claude · Fix MSI upgrades that left the site service unable to start, and warn on hub certificate expiry

- Branch `claude/codex-continue` · base `d754361` · covers `440ec7f`, `3cd04cb`, `92c19bf`, `4292d5c`, `78cb21a`, `28bb5b3` and the commit adding this entry. Windows workflow run on `28bb5b3`: `verify` and `upgrade` both passed.
- Found on the runner — Upgrading a paired 0.1.0 install in place left a service that never started: costing ran before RemoveExistingProducts, so equal-version files (`python312.dll`) were skipped and then deleted with the old product, and the PyInstaller bootloader blocked on an invisible "Failed to load Python DLL" dialog. The re-registered service also lost its unrestricted SID, so it could not read its own `Site` files.
- API and data — MSI 0.2.1. `REINSTALLMODE=amus` always copies the private payload. `MsiServiceConfig` sets SERVICE_SID_TYPE_UNRESTRICTED on install and repair (`MsiConfigureServices` at 5850, skipped on removal where it fails with 1939). A second ServiceControl row starts the service after install without waiting; with no profile it exits at once, so fresh installs still wait for Save & connect. The earlier `--resume` custom action is gone: a frozen exe cannot be relied on inside the install script. RemoveExistingProducts stays at 1510. `site_menu.stop` tolerates a service that already stopped (1062). Hub: `connector_hub.record_certificate` stores its server certificate notAfter at startup; `GET /connectors` adds `hub.certificate_expires` and `hub.certificate`, and Health warns 30 days ahead or when expired.
- Migrations — 028 adds `hub_status`. Next free 029.
- Checks — Windows workflow: clean install with standard-user check (reads `status`, denied `connection.json`, `key.pem`, `cert.pem`), and 0.1.0 (`c88a5c2`) paired, upgraded to 0.2.1, kept profile, unrestricted SID, service running, reconnected to the loopback hub, Startup tray shortcut present, then revocation and uninstall. SQLite full suite 139 passed / 2 skipped. PostgreSQL 16 for test_certificates and test_connectors passed. Ruff, node --check.
- Next — Physical site rollout and code signing for the MSI. Durable result buffering on the connector is the remaining gap from the earlier handoff.
- Watch — A 0.1.0 profile keeps its status ACL until an administrator chooses Save & connect once; monitoring resumes without it. `REINSTALLMODE` must stay because component GUIDs are stable per path.

## 2026-12-16 · Claude · Warn before connector client certificates expire

- Branch `claude/codex-continue` · base `1301f63` · tip is the commit adding this entry.
- API and data — The hub passes each client certificate's notAfter to `connectors.authenticate(certificate, code, expires=None)` at every handshake. `GET /connectors?site=` adds `certificate_expires` (epoch seconds or null) and `certificate` (`valid`, `expiring` within 30 days, `expired`, or null until a pre-027 connector reconnects). The connector dialog shows a badge and the validity date, Health lists expiring and expired certificates under Needs attention, and the existing `connector` alert rule sends one message when a certificate starts expiring and another when it expires. The demo's Lab connector expires in 12 days. Windows workflow now flushes and prints the MSI log on a timeout.
- Migrations — 027 adds `site_connectors.certificate_expires`. Next free 028.
- Checks — SQLite full suite 138 passed / 2 skipped. PostgreSQL 16 for test_certificates, test_connectors, test_alerts and test_connector_updates, 15 passed. Ruff, node --check, offline demo Health page checked in headless Chrome. First runner try of the 0.1.0 upgrade timed out inside msiexec with no log captured; it confirmed 0.1.0 does not let a standard user read `status`. Clean-install job passed including the standard-user check.
- Next — Read the upgrade job's printed MSI log and fix whatever action waits. Hub server certificate expiry and durable result buffering on the connector are still open from the earlier handoff.
- Watch — Renewal is still pair-a-replacement-then-revoke, so the alert's "valid" recovery only follows a clock or data fix.

## 2026-12-16 · Claude · Resume a paired Windows site after an MSI upgrade and test 0.1.0 → 0.2.1 on a runner

- Branch `claude/codex-continue` · base `bf9680a` (Codex `codex/features-next`) · tip is the commit adding this entry.
- API and data — MSI 0.2.1. First attempt at resuming a paired site after an upgrade with a `--resume` custom action; replaced in the entry above. No API, database, wire protocol or device command changes.
- Migrations — None. Next free 027.
- Checks — Ruff check and format. New `upgrade` job in the Windows workflow builds MSI 0.1.0 from `c88a5c2` and this MSI, pairs 0.1.0 with its own code against a loopback hub, upgrades in place, then checks profile kept, SID type unrestricted, service running, status reaches connected, Startup tray shortcut present, and a freshly created standard user can read `status` but not `connection.json`, `key.pem` or `cert.pem`. The `verify` job now runs the same standard-user check after a clean install. Runner results are in the entries above.
- Next — Codex's tray items are covered by the runner. Physical site rollout and code signing remain.
- Watch — `windows/verify_install.py` creates and deletes a local user, so it still refuses to run outside a GitHub-hosted runner. Tray helpers left running during an upgrade hold the exe open and can force a reboot.

## 2026-12-16 · Codex · Polish Windows connector settings and add a live Stratum tray icon

- Branch `codex/features-next` · base `c88a5c2` · tip is the commit adding this entry (see `git log -1 --first-parent -S "Polish Windows connector settings and add a live Stratum tray icon" -- CHANGELOG-AGENTS.md`).
- API and data — Windows MSI 0.2.0 adds a per-session --tray helper, five status badges, a flyout and separate admin settings. Interactive users can read the sanitized status token only. No API, database, wire protocol or device command changes.
- Migrations — None. Next free 027.
- Checks — Packaged Windows icon registration, single instance, flyout, right-click and Exit verified. MSI tables, resources, status ACL construction, Ruff, site ZIP, Compose, Helm and signed foreground mTLS loopback passed. No local service installation, physical devices or Docker image tests.
- Next — Claude, use windows/verify_tray.py with the MSI. On a disposable Windows runner check a 0.1.0 upgrade, logon shortcut, service SID and standard-user status after Save & connect.
- Watch — Tray updates require the MSI. The tray helper must stay separate from the service and administrator settings. Local MSI is unsigned and includes the build runtime TLS resource.

## 2026-12-16 · Codex · Apply remote wizard changes through site connectors with timed ChangeGuard recovery

- Branch `codex/features-next` · base `d4215be` · tip is the commit adding this entry (see `git log -1 --first-parent -S "Apply remote wizard changes through site connectors with timed ChangeGuard recovery" -- CHANGELOG-AGENTS.md`).
- API and data — Existing change-plans and changeguard endpoints now bind remote plans to one connector. Optional guard slots carry structured intent and hash receipts. Site grants stay local. A replacement can verify recovery only. Both write flags default off.
- Migrations — 026 adds site_connectors.guard_targets, guard_runs.connector and dispatch plus an index. Next free 027. See docs/changeguard.md for the required site bundle upgrade and consent flow.
- Checks — SQLite full 135 passed / 2 skipped. PostgreSQL 39 affected passed. Expanded remote suite 14 passed on both engines. Edge, Ruff, mypy, JS, Compose, Helm and ZIP/MSI foreground mTLS checks passed. No Docker engine, SCM install or hardware tests.
- Next — Claude, start from this commit. Exercise Windows service ACLs and WAN interruption on isolated lab hosts. Verify archive expiry, partial confirmation and replacement connector recovery before deployment.
- Watch — This supersedes the earlier read-only connector note for explicit ChangeGuard grants only. Keep polling read-only. guard_device.py, site_guard.py and wizard_commands.py ship with the installed bundle outside automatic code updates.

## 2026-12-16 · Codex · Merge Claude connector updates and require healthy trials before site rollout

- Branch `codex/features-next` · base `9641488` · tip is the commit adding this entry (see `git log -1 --first-parent -S "Merge Claude connector updates and require healthy trials before site rollout" -- CHANGELOG-AGENTS.md`).
- API and data — Merged `claude/connector-updates` at `7b8a380` including sidebar, UniFi, Aruba and signed updates. Trials stay updating until healthy. Early exit restores prior code. BGP and opt-in ChangeGuard from `9641488` coexist with all three new workflows.
- Migrations — Claude 021–024, Codex 025. Next free 026 at merge. No schema changes during conflict resolution.
- Checks — Full merged SQLite 121 passed / 2 skipped, PostgreSQL 123 passed. After fixes 19 affected tests passed on both engines plus two handoff tests. Edge, Ruff, mypy, JS, Compose, Helm, MSI build and foreground signed update on loopback TCP 443 passed.
- Lab — Local MSI test build included the custom Python runtime TLS resource. No Docker engine, installed Windows service, service ACL or hardware tests. No deployment.
- Next — Claude, branch from this merge. Test Windows service permissions and two-connector failover on isolated runners. Decide on offline release signing before production. Run `python handoff.py --since 7b8a380` for the delta.
- Watch — Keep connector jobs read-only. See `docs/changeguard.md` before touching write paths. Validate native timers in an isolated lab before enabling. Independent confirmations can partially succeed.

## 2026-12-16 · Codex · Add BGP peering and native timed ChangeGuard deployments with shared handoff

- Branch `codex/features-next` · base `af71f2a` · tip `9641488`.
- API and data — POST /changeguard queues an approved switch plan. GET /changeguard and /{id} resume jobs. POST /{id}/confirm, rollback or verify controls the 60-second native timer workflow. BGP pairs or upstream peers. Worker is opt-in.
- Migrations — 025 guard_runs, guard_locks and reserved_devices. 021–024 reserved for Claude. This preview used 021 locally before the SQL file was renamed to 025.
- Checks — SQLite 98 passed and 2 PG-only skips. 35 PostgreSQL checks. Nine isolated guard tests plus handoff, Edge, Compose, Helm, loopback connector. No hardware, Docker image or MSI tests.
- Next — Both agents run `python handoff.py` after fetching. Merge Claude 7b8a380 before release.
- Watch — Never send device writes from connector updates. Upstream firewall policy is managed separately.

## 2026-12-16 · Claude · Handoff to Codex: review and merge `claude/connector-updates`

**Start here.** `claude/connector-updates` (tip `452843a` before this entry's commit, then the commit that adds this entry) contains every Claude branch below and Codex's `codex/features-next`. Review and merge this one branch; the others are its ancestors and need no separate merge. Nothing is merged to `main` and no PRs are open.

**Branch chain (each contains the one before):**
1. `codex/client-discovery-noc` → `claude/discovery-overhaul` (`b896247`): Discovered devices queue, wireless clients page, delegated access, LLDP/CDP settings plans. No migration.
2. `claude/connector-redundancy` (`fbd0520`): two connectors per site, shared or active/standby failover with a 30 s failback hold-down, preferred connector, redundancy state (013). Connector scans of a site's ranges and **Adopt selected** on Discovered (014). Contains discovery-overhaul.
3. `codex/features-next` → `claude/sidebar-unifi` (`d063fe8`): grouped sidebar; read-only UniFi Network consoles (021), UniFi switches and gateways as member devices, multi-site consoles, wired clients, wizards, snapshot backups, connection test (022).
4. `claude/aruba-switching` (`c7a6d28`): read-only HPE Aruba AOS-CX and AOS-S (023).
5. `claude/connector-updates` (this branch): signed automatic connector updates with trial and rollback, one connector per site at a time and standby first (024); Health **Connector versions** panel with **Patch now**, **Patch site** and **Retry update**.

**Migrations on this branch:** 001–024. Claude's: 013 failover and connector stats, 014 discovery scans, 021 `unifi` platform, 022 UniFi members (`devices.parent`, `devices.member`), 023 `aoscx`/`aoss`, 024 connector versions and update policy. 015–020 are Codex's from `codex/features-next`. **Next free: 025.** Each one is plain `ALTER TABLE ... ADD COLUMN`, `CREATE TABLE` or `INSERT`; all ran under SQLite in the full suite and, for 013/014/024, under PostgreSQL (pgserver) in the connector tests.

**Tested on this PC:** full pytest on SQLite (111 passed, 2 PostgreSQL-only skips); `STRATUM_TEST_POSTGRES=1` for `test_connectors.py`, `test_discovery_scans.py` and `test_connector_updates.py`; ruff check and format; mypy on the new connector modules; `node --check`; the Edge browser suite passes every step up to its final "no failed requests" assertion, which fails the same way on `main` on this PC. One test runs a full connector update over loopback mTLS against a real hub process.

**Not tested anywhere yet (Docker, Helm and an MSI toolchain are not installed here):**
- `docker compose config`, building both images, image smoke tests, `helm lint` and template rendering (the hub template gained `connectorSigningSecret`).
- `python tests/connector_install.py` and the Windows workflow: PyInstaller build, the service running through `connector_runtime`, loading release modules through the `MetaPathFinder` inside a frozen build, and the `Site\updates` ACL.
- The full PostgreSQL suite (only the three connector test files ran on PostgreSQL).
- Any real hardware or WAN: UniFi console fields (Integration API v1), Aruba AOS-CX 10.13 and AOS-S 16.11 reply shapes, a real two-host connector pair, a /24 scan, and a real update and rollback.

**Recommended next steps for Codex, in order:**
1. Run the full suite with `STRATUM_TEST_POSTGRES=1`, then `docker compose config`, build `Dockerfile` and `Dockerfile.connector`, and `helm lint` plus `helm template` with and without `connectorSigningSecret`.
2. Run `tests/connector_install.py`, then on a lab Docker site: pair two connectors, switch to active/standby and kill the active one (standby should take over within about 15 s), then change a connector module centrally and watch one connector update, then the other. Force a rollback with a release whose `connector.run` raises, and use **Retry update** from Health.
3. Build the MSI and confirm the frozen service loads a release from `Site\updates` and that only the service SID can write there.
4. Lab-check the UniFi, Aruba and scan open questions in the entries below.
5. Decide whether production release signing should use an offline key with pre-signed bundles (today the hub signs with a key in the state volume or `CONNECTOR_SIGNING_KEY`).
6. Known gaps to schedule: durable buffering of results on the connector, certificate expiry warnings, scans for sites polled by the central worker.

**Contracts to keep in mind when merging:** the connector protocol gained optional `scan`, `version` and `hold` fields from the site and `role`, `scan`, `update` (with optional `retry`) from the hub; all are ignored by older peers. `requirements-connector.txt` pins are now part of the update compatibility contract: changing them means sites need a reinstall. `connector_runtime.API = 1` is the launcher contract; bump it only with a launcher change.

## 2026-12-16 · Claude · Connector versions and manual patching on Health

**Branch:** `claude/connector-updates`, base `6793d1c`. Commit: the one that adds this entry. **No migration** (uses 024).

- **Health page (`operations.js`):** new **Connector versions** panel (a `div.panel.versions` region, so `#health-view > section.panel` selectors still find the Sites table first) with central's release label and, per connector, site, name, version, runtime, update state and note. Platform administrators get **Patch now** (available, queued), **Retry update** (rolled back) and **Patch site** (two or more fixable at a site). The connectors tile adds "N of M on the central version". Data comes from the existing per-site `GET /connectors`; nothing new is polled.
- **API:** `POST /connectors/patch {site}` (platform admin, tenant scoped, audited "patch connectors") sets `update_requested` on every paired connector at the site that reports a version different from central. `GET /connectors` connector `update` gains `requested`.
- **Offer rules (`connector_updates`):** a request newer than the last offer (`requested()`) bypasses the manual policy, the 120 s re-offer wait, the connector's rolled-back list and the earlier incompatible refusal, but not "cannot write" or an old launcher. One-connector-per-site and standby-first still apply. When the target is in the connector's rolled-back list the offer carries `"retry": true`.
- **Site launcher (`connector_runtime.stage`):** a rolled-back version is staged again only with `retry: true`, and its entry is removed from `rejected.json` only after the signature, key and files verify. Runtime `API` stays 1; older launchers ignore `retry`.
- **Connector dialog:** shows **Patch requested**; the Update button also appears for queued and rolled-back connectors (**Retry update**).
- **Tests:** `test_connector_updates.py::test_patch_site_and_retry_from_health` (patch site requests both, retry flag, one at a time, audit, site-side retry only after verification, other-tenant 404, viewer 403). Browser suite checks the versions panel in the demo. Full suite on SQLite: 111 passed, 2 skipped. `test_connector_updates.py` and `test_connectors.py` with `STRATUM_TEST_POSTGRES=1`: 12 passed. Ruff clean. Browser suite passes up to the known final "no failed requests" check that also fails on `main` on this PC.
- **Not run:** Docker, Helm, Windows build; no real site.

## 2026-12-16 · Claude · Automatic connector updates from the central install

**Branch:** `claude/connector-updates`, base `c7a6d28` (`claude/aruba-switching`, which holds UniFi, Aruba, connector redundancy and scans). Commit: the one that adds this entry. **Migration 024 claimed.**

- **Goal:** connectors keep calling home; when central is updated they receive its connector code, install it, and stay on exactly the central version, with rollback and no simultaneous updates at a redundant site.
- **Migration 024:** `remote_sites.updates TEXT NOT NULL DEFAULT 'auto'`; `site_connectors.code_version`, `code_mode`, `runtime_kind`, `runtime_api`, `can_update`, `update_problem`, `rejected` (JSON list), `offered`, `offered_at`, `update_requested`.
- **New stable launcher `connector_runtime.py` (ships with the install, never replaced by an update):** `Runtime(state, kind, pinned)`. `serve()` chooses installed code, the confirmed release (`current.json`) or a staged trial (`trial.json`), loads release modules through a `MetaPathFinder` ahead of installed or frozen (PyInstaller) modules, and runs `connector.run(..., runtime=self)`. `stage(offer)` checks the Ed25519 signature over the canonical manifest, the pinned key (operator `release.pub` beside the certs, else trust on first use, pinned only after a valid signature), file SHA-256s, module names, 4 MiB cap, `runtime_api`, Python major.minor and exact package versions. Trial: one start; `healthy()` after 3 exchanges commits; a crash, no confirmation within 180 s, or a restart before confirming rolls back and records the version in `rejected.json` (last 5). `API = 1`. Bump it only with a launcher change; bundles needing more are refused with "Incompatible".
- **Version:** SHA-256 over sorted `name:sha256` lines of the six connector modules (`connector_runtime.MODULES`). Same digest on both ends means identical code. Label is `STRATUM_VERSION` when set, else the first 12 hex digits.
- **Central `connector_release.py`:** builds and caches the signed offer from central's own module files: manifest `format`, `version`, `label`, `files`, `runtime_api`, `python`, `requires` (from `requirements-connector.txt`), plus `signature`, `key` (public, raw b64) and zlib+b64 file contents. Key: `CONNECTOR_SIGNING_KEY` PEM or `$STATE/connector-release/signing.key` (0600, created by the hub at start); `signing.pub` is written for the API's fingerprint. `CONNECTOR_UPDATES=0` turns offers off.
- **Protocol (backward compatible):** connector messages may add `version` (`code`, `mode`, `api`, `kind`, `updates`, `problem`, `rejected`) and `hold: true`. Hub replies may add `update` (the offer). Older connectors send no `version` and are never offered; older hubs never send `update`. While offered or holding, the hub claims no new jobs for that connector. The connector's max reply size rose from 32 KiB to 2 MiB (offer is about 100 KiB).
- **Offer rules (`connector_updates.offer`, serialized per site by locking the `remote_sites` row):** reported, writable, launcher API high enough, version differs, not in its rejected list, not already refused as incompatible for this version, not offered in the last 120 s; policy `auto` or an administrator's request; no other connector at the site offered this version in the last 300 s and still behind; the active connector in standby mode waits for any live eligible standby.
- **API (platform admin, tenant scoped, audited):** `POST /connectors/updates {site, mode: auto|manual}`, `POST /connectors/{uid}/update`. `GET /connectors` adds `updates`, `release` (`version`, `label`, `key` fingerprint, `enabled`) and per connector `version`, `runtime`, `update` (`current|updating|queued|available|rolled_back|incompatible|blocked|unknown`), `update_note`.
- **Deploy:** central `Dockerfile` copies `connector.py`, `connector_runtime.py`, `connector_release.py`, `connector_updates.py`. `Dockerfile.connector` runs `connector_runtime.py`, adds `/state` owned by 10001 and `CONNECTOR_STATE`, `CONNECTOR_KIND=docker`; `compose.connector.yaml` mounts a named `updates` volume. Helm: `connectorSigningSecret`; without it the hub gets `CONNECTOR_UPDATES=0`. Windows: the service runs through the launcher with `Site\updates` (protected DACL, service SID full control, created by the menu's save), optional `release.pub`, menu state "updating". `package_connector.py` includes the launcher.
- **UI:** Sites → Connectors shows the central release, signing-key fingerprint, the per-site policy and each connector's version, runtime and update state, with **Update** in manual mode. Health lists connectors stuck off the central version (rolled back, needs reinstall, cannot update, version unknown). Demo data simulates one current and one queued connector.
- **Tests:** new `test_connector_updates.py` (5): offers one connector at a time, hold, rollback and incompatible not re-offered, blocked, malformed report, hub switch-off; standby first, manual policy, request, tenant and viewer isolation; runtime signature, tamper, other key, package mismatch, no pin on refusal, trial and rollback, confirm, on-disk tamper; serve falls back from a crashing or silent release; full loopback update over mTLS with a real hub, where the connector stages central's newer code, restarts into it and confirms. Full suite on SQLite: 110 passed, 2 skipped. Connector, scan and update tests with `STRATUM_TEST_POSTGRES=1`: 14 passed. Ruff check and format clean; mypy clean on the three new modules. Browser suite passes up to the known final "no failed requests" check that fails on `main` on this PC too.
- **Not run:** Docker, Helm and an MSI rebuild are not available on this PC: no image build or smoke test, no `helm lint`, no Windows service update or PyInstaller check of the release loader. No real WAN or switches.
- **Open for Codex:** (1) please verify the PyInstaller build loads release modules through the `MetaPathFinder` and that `Site\updates` is writable by the service SID only; (2) build both images and run one update and one forced rollback (for example a release whose `connector.run` raises) on a Docker site; (3) decide whether release signing should move to an offline key with pre-signed bundles for production; (4) `requirements-connector.txt` pins are now part of the compatibility contract, so changing them means sites need a reinstall.

## 2026-12-16 · Claude · HPE Aruba AOS-CX and AOS-S switches (read-only)

**Branch:** `claude/aruba-switching`, base `d063fe8` (`claude/sidebar-unifi`, rebased from `3d5d3ee`), commit: the one that adds this entry.

Sam asked for HPE Aruba switching supported like every other platform. See `docs/aruba.md`.

- **Drivers** (`drivers.py`): `ArubaCX` (`aoscx`, AOS-CX REST v10.08, HTTPS 443) and `ArubaOS` (`aoss`, AOS-S/ProCurve REST v7, HTTPS 443), both on a shared `ArubaSession` that logs in once per read (form body for CX, JSON for AOS-S, never the URL), bounds each reply to 8 MiB and always logs out, because both families cap REST sessions. Identity, front-panel ports and LAGs/trunks with VLAN or `trunk`, and in the same session LLDP, dynamic MACs and ARP through `aruba_tables()`, which returns the shared `neighbors`/`_learned` contract. Tables run only on CX 10.08–10.16 and AOS-S 16.08–16.11 (`RELEASE`), otherwise they are `None`. AOS-S `show arp` and `show running-config` go through fixed `/cli` commands that need a manager account; a refusal leaves only those unknown. Added to `DRIVERS` and `ConnectionMonitor`. Not in `DiscoveryMonitor.PROFILES` (tables come from the driver).
- **Backups and compliance:** `config_reader.RELEASES` and `read()` handle both (`GET /configs/running-config` as text/plain on CX). The CLI text passes the existing NTP, logging and SSH templates.
- **API and contract:** `aoscx` and `aoss` added to the `Device` and `SwitchCheck` platform Literals, `connector.SCAN_PORTS` (443) and `discovery_scans.PLATFORMS`. Result contract unchanged. Firmware, Wizards, ChangeGuard and the SSH console pick them up through the existing generic paths.
- **Migration 023 claimed:** inserts both into `device_platforms`. 022 is UniFi's (`devices.parent`, `unifi-device`).
- **Front end:** platform and API names in `app.js`; an **HPE Aruba** vendor with both profiles in enrollment; `platformHint()` recognizes Aruba LLDP descriptions; discovery readiness explains Aruba release gating; `visuals.js` lays out `1/1/N` and AOS-S `N`/`A1`/`2/A1` ports and uses the port mix in Aruba model names (`48G ... 4SFP56`) for the face and SFP icons. Demo adds `north-cx-01` (6300M) and `north-ps-01` (2930F) cabled to `north-sw-01`.
- **Tests:** new `test_aruba.py` (5, MockTransport): both polls through the API including wired reports, session login/logout on every path, partial on denied interfaces, identity tests and 401, release gating, operator-only AOS-S, config capture with redaction. Full pytest on SQLite after the rebase onto `d063fe8`: 105 passed, 2 PostgreSQL-only skips. ruff and format clean; mypy unchanged (pre-existing errors only). node --check on all JS. Browser suite (Playwright, Chrome) with new Aruba face checks: all passed. **Not run:** PostgreSQL (pgserver not installable here), Docker, Helm, real Aruba hardware.
- **Open questions for Codex:** (1) the wildcard collection replies (`interfaces/*/lldp_neighbors`, `vlans/*/macs`, `vrfs/*/neighbors`) are parsed tolerantly, nested or flat; confirm the shape on a 10.13 lab switch. (2) AOS-S v7 field names come from HPE's API guide and community examples; confirm on 16.11. (3) VSX pairs and stacks are one device per member address.
## 2026-12-16 · Claude · UniFi on par with other platforms

**Branch:** `claude/sidebar-unifi`, base `3d5d3ee`, commits `6b247a1` (member devices), the wizards commit, `eb4add0` (backups), and the one that adds this entry. Sam approved all five parity steps.

- **Migration 022 claimed:** `device_platforms` gains `unifi-device`; `devices.parent TEXT REFERENCES devices(id)`, `devices.member TEXT`, unique index `device_members(parent,member)`. No table rebuild. `UNIQUE(collector,address)` is unchanged.
- **Member devices (`unifi_members.py`, called from `poll.record` for platform `unifi`, so local and connector polls behave the same):** one `unifi-device` row per UniFi switch and gateway, `secret='-'`, `due=2**62` (never claimed), switch-shaped `latest` and `samples` (ports `Port N` with `connected/notconnect`, speed, connector, PoE; `neighbors` with one `Uplink` entry naming the upstream UniFi device; `unifi_member` stats). A gateway on the console's own address is skipped (the console stands for it). Skipped members (range, duplicate address or name) are appended to the console's reason. Members the console stops reporting get `status: error`. `/devices/{id}/refresh` and `/devices/{id}/site` refuse members. `/inventory` returns `parent`. `DRIVERS["unifi-device"]` is `UniFiMember`, which raises if ever polled.
- **Several sites:** username `all` or `*` reads up to 10 UniFi sites. Devices carry `site`; members go to the Stratum site of the same name when one exists. A named site no longer falls back to the only site on the console.
- **Clients:** driver returns `_wired` `{uplinkDeviceId: [{mac,name,ip}]}`; `poll.record` pops it and `unifi_members.sync` writes encrypted `wired_reports` per member with `port: null, vlan: null`. `remote_results.UniFiConsole` accepts `_wired`. `monitor.js` labels null-port entries "Connected to this switch".
- **Wizards (`workflows.py`/`.js`):** UniFi console counts as a controller for `wireless`, members as switches for `vlan`, `profile`, `lacp`, `firmware`. New kinds `restart` and `poe` (any platform; `poe` needs ports with `poe.enabled`). UniFi wording in plan text. A `partial` UniFi console may plan. Still rehearsals only, no device writes.
- **Backups:** `config_reader.capture` for `unifi` saves a flattened, sanitized snapshot of `/networks`, `/wifi/broadcasts` and the device list per site. The backups page hides members.
- **Connection test:** `SwitchCheck.platform` accepts `unifi`; `ConnectionMonitor` reads `/v1/sites` and picks the site.
- **UI:** platform labels `UniFi console` / `Ubiquiti UniFi`; device drawer shows "Read through <console>", hides Move and Configure for members, and Poll now refreshes the console. Switch face reads `Port N` (fibre cages in an `SFP` bank). Diagram roots a linked UniFi console. New `power` icon. Demo: Lake house console at 192.168.1.1 with two member switches.
- **Remote console:** unchanged code. `gateway.device` already allows `unifi-device`, using the grants file like other switches.
- **Tests:** pytest 100 passed, 2 PostgreSQL-only skips (test_unifi.py now 8 tests: members through a poll, wired storage encrypted, wizards, snapshot redaction, connection test). ruff clean; mypy unchanged from base (12 pre-existing). Browser suite (Edge): all steps pass except the known final no-failed-requests assertion. **Not run:** PostgreSQL (the migration uses plain ADD COLUMN and CREATE UNIQUE INDEX), Docker, Helm, real UniFi hardware.
- **Open questions for Codex:** (1) members are skipped when their IP is already registered on the collector; (2) Aruba thread shares `ConnectionMonitor`, `api.py` Literals and `enroll.js`, so expect small merge conflicts there; (3) Integration API field names come from community references and need a lab console check.

## 2026-12-16 · Claude · UniFi wireless clients per AP, and a parity plan

**Branch:** `claude/sidebar-unifi`, base `e868dc6`, commit: the one that adds this entry. **No migration.**

- Sam wants UniFi supported the same as every other platform. First step inside the current design: the UniFi driver now returns `_ap_reports` per AP (clients with mac, hostname, ip; radios with slot, band, channel), like the Catalyst 9800. SSID, slot, channel and RSSI are not in the Integration API client list, so they are `null`. Wired clients are still counted only.
- `poll.py` stores AP reports and client observations for `unifi` as for `c9800`, and skips wired reports for it. `api.py` wireless client and AP report queries use `platform IN ('c9800','unifi')`. `remote_results.normalize` keeps the `_ap_reports` alias for unifi and checks report keys against its APs. `discovery.js` leaves unifi out of scan platforms. Demo lists the Lake house wireless clients.
- **Plan for Codex review** in `docs/unifi.md` ("Plan to bring UniFi up to the other platforms"): child devices for UniFi switches and gateways (migration 022 `devices.parent`), multi-site consoles, guided changes for networks, SSIDs, restarts and PoE power-cycles, JSON snapshot backups, uplink topology and wired clients, a connection test and the SSH console. Waiting for Sam's approval before any of it.
- **Tests:** pytest 96 passed, 2 PostgreSQL-only skips. ruff clean. Wireless clients page checked in the demo. **Not run:** browser suite again, PostgreSQL, Docker, Helm, real hardware.

## 2026-12-16 · Claude · Ubiquiti UniFi Network monitoring (read-only)

**Branch:** `claude/sidebar-unifi`, base `9c5e6e6` (sidebar commit, on `codex/features-next` `af71f2a`), commit: the one that adds this entry.

Sam asked for UniFi support for residential deployments, full stack, with no external connector. Sam confirmed consoles keep a normal management IP and will be polled by **site connectors**, so this uses the console's **local** UniFi Network Integration API v1, not api.ui.com. See `docs/unifi.md`.

- **Driver** (`drivers.py` `UniFi`, registered as `unifi`): fixed GETs only under `https://<ip>/proxy/network/integration`: `/v1/sites`, `/v1/sites/{id}/devices`, `/devices/{id}`, `/devices/{id}/statistics/latest`, `/v1/sites/{id}/clients`. The password field holds the API key (`X-API-Key`). The username picks the UniFi site by name or internalReference, or `default`/`-` for a single-site console. Address must pass `permitted()`. Details and statistics for at most 30 devices per poll, 22 s budget, to stay under the console's ~100 requests/min. Client MACs and names are counted per uplink device and never stored. Routing is skipped for `unifi`.
- **Result contract:** controller-shaped (`joined_aps`, `clients`, `access_points`, `ports: null`) plus `unifi: {site, devices[{id,name,model,address,role,state,firmware,updatable,uplink,uptime,cpu_pct,memory_pct,rx_bps,tx_bps,ports[],radios[],clients}], wired_clients, wireless_clients}`. `remote_results.py` gains strict `UniFiConsole` models, so connectors can return it and nothing extra crosses.
- **Migration 021 claimed:** `INSERT INTO device_platforms VALUES ('unifi')`. Next free number is 022.
- **API:** `unifi` added to the `Device.platform` Literal. `/devices/test-connection` is unchanged (UniFi has no identity test step yet).
- **Exclusions:** UniFi is excluded from guided workflows (`workflows.py`/`workflows.js`), the remote console (`gateway.py`), and config capture (`config_reader.capture` now returns when a platform has no release profile).
- **Front end:** `isController` includes unifi; `unifiReport()` in app.js shows WAN rates, devices online, client counts, a device table, port chips with PoE, and radios. Enrollment has a Ubiquiti vendor with UniFi site / API key fields and no connection test. Demo adds a **Residential** org with a simulated `lake-house` console.
- **Tests:** `test_unifi.py` (4, MockTransport). Full pytest on SQLite: 96 passed, 2 PostgreSQL-only skips. ruff and format clean; mypy unchanged from base (12 pre-existing errors, PIL and others). node --check on all JS. Browser suite (Edge) with new UniFi enrollment and Residential console checks: all steps pass except the known final no-failed-requests assertion. **Not run:** PostgreSQL, Docker, Helm, real UniFi hardware.
- **Open questions for Codex:** (1) one device per address means a multi-site console can be monitored for one site only; (2) a UniFi connection test endpoint would need `SwitchCheck` to accept `unifi`; (3) the field names follow the published v1 schema and need a lab console check.

## 2026-12-16 · Claude · Sidebar sections, colored icons and More lists

**Branch:** `claude/sidebar-unifi`, base `af71f2a` (`codex/features-next`), commit: the one that adds this entry. **Front end only. No API, database or migration changes.**

- `index.html`: the sidebar is now four `.nav-group` sections in this order: **Organization** (Sites, Organizations, People, Settings), **Monitor** (Dashboard, NOC dashboard, Health), **Network** (Network diagram, Devices, Wireless, Wired clients) and **Operations** (Wizards, Firmware). Sam asked for Sites and Organizations at the top, as on the Meraki dashboard. Less-used pages sit in `<details class="nav-more">` lists: Network → Interfaces and Routing; Operations → Config backups, Alerts, Compliance and Audit log. The **Wireless clients** nav button was removed, because it is already a tab inside Wireless, and the Wireless item stays highlighted on that tab. Every `data-page` button except clients is unchanged.
- `app.js`:
  - new icons: `plug`, `dots`, `wand`, `chip`, `archive`, `bell` and `list`;
  - `navigate()` opens the More list that holds the current page;
  - `showConsole()` hides a More list that has no page the user may open, and remembers open lists under `more-network` and `more-ops`.
- `style.css`: each section has a hue (`--hue`). Icons sit in tinted tiles in that hue, and the current page stays orange. Spacing is tighter, and the compact rail is supported.
- **Tests:** browser suite (Edge) with new checks: More is closed by default, opens on click and stays open on its page, and the Wireless clients tab keeps Wireless current. Every step passes. The final no-failed-requests assertion fails as it does on `main` on this PC.

## 2026-12-16 · Codex · Extend wired discovery across five switch platforms and isolate site history

- Branch `codex/features-next` · base `8924b2d` · tip is the commit adding this entry (see `git log -1 -S "Extend wired discovery across five switch platforms and isolate site history" -- CHANGELOG-AGENTS.md`).
- API and data — NX-OS 10.3, EOS 4.30–4.35, Junos 21–24 R, SONiC 202405 and OS10 10.5 feed existing neighbor and private /wired views. Nexus collects CDP too. Missing tables stay unknown. Device moves reset current data and capture schedules. See docs/operations.md for transports, fixed reads, command sources and limits.
- Migrations — 020 version_sites and site_versions bind backups and compliance to the capture site. Next free number is 021 on this branch.
- Checks — SQLite 91 passed, 2 PostgreSQL-only skips. PostgreSQL 38 passed including migration and updater. Both workflow tests passed separately including bootstrap and wireless. Ruff, mypy, JS syntax, Edge, Compose, Helm lint and renders, staged package lab and outbound mTLS enrollment, restart and revocation on loopback 443 passed.
- Follow-up — No container runtime available for image smoke tests. Simulated devices only. Verify exact release schema, SSH trust and IRB numbering in an isolated lab. New device plans remain rehearsals. No external alert deliveries.

## 2026-12-16 · Codex · Evaluate site compliance templates against encrypted history

- Branch `codex/features-next` · base `cd2bee1` · tip `8924b2d`.
- API and data — GET and POST /compliance expose scoped outcomes only for NTP, logging, SSH, LLDP and login banners. Tightened the private-key filter to preserve legitimate hostnames.
- Migrations — 019 config_policies.
- Checks — Compliance, missing backup, redaction, permissions and history tests passed.
- Follow-up — Presence tests operate on sanitized lines. Check inherited settings manually.

## 2026-12-16 · Codex · Track firmware inventory and platform target compliance

- Branch `codex/features-next` · base `dcbb2cd` · tip `cd2bee1`.
- API and data — GET /firmware groups scoped devices by model and version in the UI. POST sets an organization target for one platform. Mismatches open a preselected staged upgrade plan, including controllers.
- Migrations — 018 firmware_targets.
- Checks — Firmware target transitions, viewer permissions, wizard regression and JS syntax passed.
- Follow-up — Targets use exact matches. No image transfers or reboots.

## 2026-12-16 · Codex · Deliver scoped network and configuration alerts

- Branch `codex/features-next` · base `59d9c6f` · tip `dcbb2cd`.
- API and data — Admin GET and POST /alerts. Site rules cover device, port, connector and configuration transitions. Worker retries individual email, webhook and Teams deliveries.
- Migrations — 017 alert_rules and alert_events.
- Checks — SQLite and PostgreSQL alert tests with mock delivery passed. Existing browser checks passed.
- Follow-up — Set STRATUM_ALERT_ROUTES on the worker. No real destinations contacted.

## 2026-12-16 · Codex · Compare any two device snapshots side by side

- Branch `codex/features-next` · base `6f6c368` · tip `59d9c6f`.
- API and data — GET /devices/{uid}/comparison?left=&right= aligns numbered rows after scoped authorization. Changes-only mode hides identical rows.
- Migrations — None.
- Checks — Both backup tests passed, including missing versions and viewer rejection.
- Follow-up — No open questions.

## 2026-12-16 · Codex · Schedule encrypted configuration history on local and remote polls

- Branch `codex/features-next` · base `9627f33` · tip `6f6c368`.
- API and data — Admin GET and POST /devices/{uid}/backups and GET /devices/{uid}/backups/{vid}. Off by default. Version only normalized changes. Rebuild site bundles for the optional backup flag.
- Migrations — 016 backup_jobs and config_versions.
- Checks — Mocked IOS XE capture, encryption, deduplication, sample isolation, viewer denial and guard tests passed on SQLite.
- Follow-up — Verify release-specific model coverage in a disposable lab. Redacted history is unsuitable for credential recovery.

## 2026-12-16 · Codex · Guide scoped changes from Wizards through ChangeGuard

- Branch `codex/features-next` · base `c13d406` · tip `9627f33`.
- API and data — Moved vPC into Wizards. POST /change-plans validates seven workflows and rechecks the poll digest on admin approval. GET lists encrypted plans in scope. Bootstrap creates a site and links pairing, scan and adoption.
- Migrations — 015 change_plans.
- Checks — SQLite guard and PostgreSQL guard and asset tests passed. JS syntax passed.
- Follow-up — New device workflows rehearse only. Existing vPC lab gate and rollback remain. Use the server for validation.

## 2026-12-16 · Codex · Merge installer and Settings with discovery

- Branch `codex/features-next` · base `20baf92` · tip `c13d406`.
- API and data — Integrated ffdddc0, preserved discovery and delegated navigation, added Settings asset check and packaged discovery_scans.
- Migrations — Inherited through 014.
- Checks — SQLite baseline 72 passed, 8 skipped (PostgreSQL and POSIX).
- Follow-up — Installer and image validation pending.

## 2026-12-16 · Claude · Settings tab: in-app updates that keep your data

**Branch:** `claude/one-line-deploy`, base `81f4eba`, previous tip `2deaebd`, commit: the one that adds this entry. **No migration claimed.** One API addition and one response field, described below.

- **Console:** the **Updates** page is now **Settings** (gear icon, same platform-admin and platform-organization rule) with three tabs.
  - **Updates**: running version, check now and update now, available changes, last run steps, a "How your data is kept" panel, and **Preferences** (check interval of 0, 6, 24 or 168 hours, and 1–20 backups to keep). Nothing installs automatically.
  - **Backups**: the list from the updater.
  - **Database**: bundled PostgreSQL, external PostgreSQL or SQLite, the location without credentials, the schema version and the key source, with a pointer to `./stratumctl move-database`.

  The code moved from `operations.js` into the new `settings.js`. `#updates` links still open Settings. Page key `updates` became `settings` in `app.js` (titles, `accessible`, render). `index.html` changes the nav button and view id and adds the script. `style.css` replaces the old updates block in place. **Merge note:** `claude/discovery-overhaul` also edits `app.js`, `index.html`, `operations.js` and `style.css`. The hunks here are small and local.
- **API:**
  - `POST /system/update/settings` `{check_hours: 0|6|24|168, keep: 1..20}`. Platform admin in the platform organization only. Writes `/state/update/settings.json` atomically and audits `change update settings`.
  - `GET /system/update` now also returns `database: {engine, location, bundled, key, migrations, schema}`.
  - Route `/settings.js`. Added to the Dockerfile and `.dockerignore`.
- **Updater (`updater.py`):**
  - Reads `settings.json` every loop. Out-of-range values fall back to the environment defaults. The values are echoed as `status.preferences`.
  - **Integrity first:** SQLite `PRAGMA quick_check` runs before the copy. A PostgreSQL dump must end with pg_dump's completion line. A failure stops the update before any code or data changes.
  - **Row counts:** the durable tables (`users, organizations, sites, memberships, devices, site_connectors, remote_sites, audit`) are counted directly (sqlite3 read-only, or `psql`) after services stop. The counts are stored in `manifest.json` as `rows`.
  - **New final step `Verify data kept`:** any table with fewer rows triggers the normal rollback.
  - The updater never stops or rebuilds the bundled `db` service, so database data is never touched by a code update.
- **Tests:** `test_updater.py` now uses a real SQLite fixture. New tests: an update that loses rows is rolled back, a damaged database stops before any change, preferences override defaults and invalid values fall back, the settings endpoint (validation, audit, viewer 403), the database info has no password, and PostgreSQL row counts via `psql`.
  - Full suite on SQLite: 71 passed, 2 skipped. `test_updater.py`, `test_deploy.py` and `test_app.py` with `STRATUM_TEST_POSTGRES=1`: 36 passed.
  - Ruff, mypy (20 files) and `node --check` all pass.
  - Browser suite (Edge): every step passes, including the new Settings, Backups and Database checks and screenshots. The final no-failed-requests assertion fails as it does on `main` on this PC.
- **Not run:** a real update on a Docker host. The updater container still runs its own old code until it is restarted (`./stratumctl set-profile updater on`). Self-update was deliberately not added.

## 2026-12-16 · Claude · One-line Docker install and external database move

**Branch:** `claude/one-line-deploy`, base `81f4eba` (`codex/client-discovery-noc`), commit: the one that adds this entry. **No migration claimed. No API change.** This file was created on this branch with the same header as on `claude/discovery-overhaul`; expect a trivial conflict in the header when both merge.

- **`install.sh`** (POSIX sh, shellcheck clean) for `curl -fsSL .../install.sh | sh`. Checks Git, Docker and Compose 2.20.2+, clones the branch (or uses the checkout it runs from), writes `.env` once with mode 600, builds, runs `docker compose up -d --build --wait` and prompts for the first administrator through `/dev/tty` only when no account exists. Options: `--sqlite`, `--external-db` (hidden prompt or `STRATUM_DATABASE_URL`), `--networks`, `--updater`, `--dir`, `--branch`, `--no-admin`. Re-running keeps `.env` and data.
- **`.env` contract** written by the installer: `COMPOSE_PROJECT_NAME=stratum`, `COMPOSE_PROFILES` (`postgres` and/or `updater`), `STRATUM_DIR` (host checkout path), `STRATUM_UPDATE_BRANCH`, `MANAGEMENT_CIDRS`, `STRATUM_KEY` (always generated, so PostgreSQL works), `POSTGRES_PASSWORD` and `DATABASE_URL`. Secret values are single-quoted so Compose does not interpolate `$`. Nothing secret is printed.
- **`compose.yaml`**: new `db` service (profile `postgres`, `postgres:17-alpine`, volume `pgdata`, no host port, `pg_isready` health check). `api` depends on it with `required: false`, which needs Compose 2.20.2+. The API port is now `${STRATUM_LISTEN:-127.0.0.1}:${STRATUM_PORT:-8000}`; defaults are unchanged. The updater mount and `STRATUM_REPO` use `${STRATUM_DIR:-${PWD}}`, so the default without `.env` is unchanged.
- **Updater compatibility:** the updater runs Compose in the checkout, so it reads the same `.env` and profiles. It stops only api, worker and hub; the bundled database keeps running for `pg_dump` (client 17 matches the pinned server major). Keep the `db` image at major 17 or lower until `Dockerfile.updater` moves.
- **`stratumctl`**: `admin [NAME]`, `status` (runs `update_check.py`), `set-profile updater|connectors on|off`, `move-database`. `.env` is read with sed and never sourced; values are written through awk with the value in the environment.
- **`migrate_database.py`** (also copied into the image): copies `DATABASE_URL` (SQLite or PostgreSQL) into an empty PostgreSQL database from `TARGET_DATABASE_URL`. Refuses a non-empty target and a source whose applied migrations differ from the code. Creates the schema with `db.init()`, replaces seeded rows, copies tables in foreign-key order in 1000-row batches with SQLite type coercion, compares row counts, runs `update_check.verify()`, and drops everything it created on failure. Prints table names and counts only. `move-database` switches `.env` only after this succeeds and keeps `.env.before-move`.
- **`install.ps1`** for Docker Desktop: same `.env` without the updater, options from `$env:STRATUM_*`, UTF-8 without BOM and LF, file ACL limited to the user.
- `.gitattributes` keeps LF for `*.sh` and `stratumctl`. `.gitignore` adds `.env.before-move` and `.env.next`.
- **Docs:** `docs/install.md` (new), README install section, `docs/updates.md` step 3, FEATURE_STATUS row.
- **Tests:** `test_deploy.py` (12): copy with 2500 samples and key check, non-empty target refused, out-of-date source refused, failed verification leaves target empty, CLI hides URLs, SQLite and PostgreSQL to PostgreSQL with pgserver, and `install.sh`/`stratumctl` against stub `docker` and `git` (settings, rerun, SQLite plus updater, external URL, bad input, old Compose, profile toggling). Full suite on SQLite: 68 passed, 2 skipped. `test_deploy.py` with `STRATUM_TEST_POSTGRES=1`: 12 passed. Ruff, mypy, shellcheck and the PowerShell parser pass.
- **Not run:** Docker is not installed on this PC, so no real `docker compose config`, image build, `--wait`, bundled PostgreSQL start, `install.ps1` run or updater cycle. Helm is unchanged and was not linted. The `curl` one-liner needs the repository to be public or the script merged to `main`; until then, clone and run `sh install.sh`.
- **For Codex:** please run on a Docker host: `sh install.sh --dir /tmp/s1` (default PostgreSQL), check `docker compose config` resolves the optional `depends_on`, then `./stratumctl set-profile updater on` and one update cycle, then `./stratumctl move-database` to a second PostgreSQL.

## 2026-12-16 · Codex · Merge discovery and redundant site connectors

- Branch `codex/features-next` · base `b896247` · tip `20baf92`.
- API and data — Integrated b896247 with fbd0520 including discovery, site scans, connector roles and failover. Preserved both logs.
- Migrations — Inherited 013 and 014. No new schema.
- Checks — Checked migration sequence and conflicts. Combined suite follows installer merge.
- Follow-up — No open questions.

## 2026-12-16 · Claude · Connector scans: find switches and adopt them

**Branch:** `claude/connector-redundancy`, now also containing `claude/discovery-overhaul` up to `e3b9db0` (merged as `ffa87db`; only conflict was this file's header). Commit: the one that adds this entry. **Migration 014 claimed.**

- **Overlap with Discovered:** builds on Devices → Discovered from `claude/discovery-overhaul`. LLDP/CDP candidates and the Review → wizard flow are unchanged; a new **Scan with a site connector** panel sits on the same page. A later step could link the two (for example, offer a scan for an advertised address), not done yet.
- **Migration 014:** `discovery_scans` (tenant, site, actor, encrypted `secret`, `networks`, `platforms`, `created`, `expires`, `queued`, `attempts`, `remote_owner`, `lease_until`, `finished`, `outcome`, `scanned`) and `discovery_found` (scan, address, platform, status, reason, hostname, model, serial, release, device). Both cascade on site/scan delete.
- **API (`discovery_scans.py`; org/site admin, scope-checked, audited):** `GET /discovery/scans?site=`, `POST /discovery/scans {site, username, password, platforms[], networks?}` (only remote sites; ranges must sit inside the site and organization networks and `MANAGEMENT_CIDRS`; at most 1024 addresses; one running scan per site), `POST /discovery/scans/{id}/adopt {addresses[]}` (each goes through `tenancy.enrollment_target` in a savepoint; names come from the hostname, made unique; reuses the scan's encrypted account), `POST /discovery/scans/{id}/discard`. Scans and accounts are deleted 24 h after creation. The account is never returned.
- **Hub protocol:** new optional `scan` slot beside `poll` and `check`. Site services that send no `scan` key are never given a scan, so older connectors keep working. A scan is leased for 900 s, retried once if its connector vanishes, then marked `failed`. Standby connectors claim no scans. The hub validates the report strictly (`extra=forbid`) and drops entries outside the scan's ranges, outside the site/org ranges or for platforms not requested.
- **Site service (`connector.py`):** `sweep()` probes management ports (443, Junos 3443, SSH 22) with 32 in parallel and a 1.5 s connect timeout, then runs `ConnectionMonitor.collect` for up to three requested platforms per host, stopping at the first authentication or access rejection. Credentials reach only devices whose certificate or SSH host key the site already trusts (driver behaviour, unchanged). No vendor text leaves the site.
- **UI (`discovery.js`, `index.html`, `style.css`):** scan panel with state, results, checkboxes, **Adopt selected** and **Discard**; **New scan** dialog. The demo shows one simulated finished scan and cannot adopt.
- **Tests:** new `test_discovery_scans.py` (scan validation, old-connector compatibility, strict reports, range filtering, managed marking, adoption through enrollment checks with the scanned account, tenant and viewer isolation, discard, retry then fail, site sweep with MockTransport and no retry after a 401). Full suite on SQLite: 64 passed, 1 skipped. Scan and connector tests with `STRATUM_TEST_POSTGRES=1`: 9 passed. Ruff check and format clean. Browser suite passes through a new scan-panel assertion and stops only at the known final "no failed requests" check that also fails on `main` on this PC.
- **Not run:** no Docker, Helm, MSI rebuild, real network or real switches.
- **Open for Codex:** please sweep a lab /24 from a real site connector with a mix of trusted and untrusted switch certificates and confirm timing (a /24 should finish in about a minute) and that untrusted hosts never receive the account. Adoption for sites polled by the central worker is not built.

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

## 2026-12-16 · Claude · Update 7: discovery settings plan and deployment guide

**Branch:** `claude/discovery-overhaul`, base `81f4eba` (`codex/client-discovery-noc`), commits `f86544b` (Update 6) and `65fe67c`. **No API, database or migration changes.**

- **Discovery readiness** (`discovery.js`): the Discovered page lists switches that add nothing to discovery and says why:
  - no current report;
  - platform not read yet (only IOS XE reports neighbor tables today);
  - neighbor tables unavailable;
  - no neighbors reported.

  Administrators get a **Prepare settings** button for NX-OS 10.3 and IOS XE 17.12.
- **Neighbor discovery** plan (`switch.js`): a new Configure kind with fixed commands, for the whole switch or one reported interface.
  - NX-OS 10.3: `feature lldp`, optionally `cdp enable`, and per interface `lldp transmit`, `lldp receive`, `cdp enable`.
  - IOS XE 17.12: `lldp run`, optionally `cdp run`, with the same interface lines.

  Like every other plan, it is entered only through the grant-gated console. Stratum never sends it. The commands were checked against Cisco documentation summaries only, not hardware. Codex, please verify them against the 10.3(x) System Management guide and the 17.12 command reference.
- `docs/discovery.md`: the required switch settings and deployment recommendations: scoping LLDP away from untrusted ports, preferring LLDP over CDP, a read-only monitoring account, a staged rollout and expected gaps.
- **Suggested next step for Codex:** neighbor table collection for NX-OS, EOS, Junos, OS10 and SONiC, so more switches report their own neighbors (discovery plan area 5).
- **Tests:** browser suite (Edge). All steps pass, including the plan output check. The final no-failed-requests assertion fails as it does on `main` on this PC. Python unchanged since Update 6 (60 passed, 1 skipped on SQLite).

## 2026-12-16 · Claude · Update 6: discovery, wireless clients and delegated access

Branch `claude/discovery-overhaul` (commit `f86544b`, pushed), cut from `codex/client-discovery-noc` (`81f4eba`). No migration. Two API changes, both described below for review.

### Discovery (follows docs/NETWORK-DISCOVERY-PLAN.md areas 1 to 3, front end only)

- `monitor.js`: `pathType` is replaced by `explain(device, port, entry)`, which returns a kind, label, rank and reason. The kinds are advertised, learned, behind (phone, access point or unmanaged switch), shared, uplink, transit (aggregate or trunk) and unknown. The port panel, Wired clients, Trace MAC and the diagram client search all use it, so one sighting reads the same everywhere. Trace MAC sorts by rank, gives a one-line verdict, names switches with no current report, and links the managed peer behind an uplink.
- `discovery.js` (new): `candidates(site)` groups same-site LLDP/CDP neighbors that match no enrolled device. The key is the topology name, or the address when there is no name. Reports of one device from several switches merge into one candidate. States:
  - expired: no fresh reporter;
  - ambiguous: the name is used by an enrolled device, more than one address was advertised, or the name or address is used at another site;
  - unmanaged otherwise.
- **Devices → Discovered** tab with a review dialog. **Add switch** opens the existing wizard (`openEnrollment(false, {name, site, platform, address})`) at the platform step. The address is filled in only for an unambiguous candidate. Nothing is saved without the usual connection test.
- `operations.js`: `siteLinks` records which ends reported each link. A link that only one end reported is dashed and its title says so. An optional **Discovered** layer on the diagram draws unmanaged switches as dashed tiles, with dotted lines from the reporting ports. Tiles open the review, never a device.
- `demo.js`: simulated unmanaged neighbors for each case: a switch reported twice (once as an FQDN), a conflicting address, a reused name in Lab, an expired report and an AP endpoint.

### Wireless clients (API addition, please review)

- `GET /wireless/clients?site=` in `api.py` reads the latest encrypted `ap_reports` of every authorized C9800 and returns `{clients, total, limit, controllers}`.
  - Each client has id, hostname, ip, mac, ssid, band, channel, rssi, ap_id, ap_name, controller, controller_name, site and stamp.
  - Stale controllers are listed with `current:false` and their clients are left out, using the same staleness rule as `read_report`.
  - Tenant and site scope are the same as the other wireless endpoints. Viewers get the shortened MAC. Mobility and observations stay behind the per-client endpoint.
  - The response is capped at 5000 clients and `total` gives the full count.
- `clients.js` (new) adds the **Wireless clients** page: a nav entry and a third tab under Wireless. It has band and weak-signal counts, search by name, IP, MAC, AP or SSID, filters for SSID, band and signal, four sort orders and paging. Clicking a row opens the existing client panel (`ap.js` now opens it from either page).
- Tests: `test_c9800` covers the listing, the site filter, viewer masking, a restricted site, another organization and expiry.

### People and access (authorization change, please review)

- `tenancy.py`:
  - `delegation(user)` sets the rules. Platform and organization admins grant any role at any site in the organization. A site admin grants only viewer access at their own site.
  - `list_members` returns the members the caller may see. `assign` and `revoke` check the target's current membership against the caller's delegation.
  - Nobody can change their own access.
  - The requested site must exist in the organization (this was not checked before).
  - A delegated admin cannot link an existing account that has no membership in the organization, because usernames are installation-wide. That stays with platform administrators. The 409 confirms that the username exists, but not where.
  - Revoking deletes sessions only when the account has no organization left. Access is already read on every request through `context()`.
- `api.py`: `/members` and `/members/revoke` now call these instead of requiring a platform admin.
- `app.js`: the Access page is now **People** for every administrator. It shows three level cards and a searchable table with a site filter. Rows outside the caller's delegation show who manages them. Site cards get a **People** action. The viewer role is presented as "Dashboard access (read-only)".
- Tests: new `test_delegation.py`, and `test_tenant_boundaries` now expects an organization admin to list their own organization.

### Validation

- `pytest` on SQLite: 60 passed, 1 skipped. `ruff check` and `ruff format --check` are clean. `mypy` reports only missing third-party stubs (pywin32, PIL, yaml), which is unrelated. `node --check` passes on every changed script.
- Browser suite (Edge): every step passes, including the new discovered, diagram, wireless clients and people steps. The final no-failed-requests check still fails, as it does on main on this machine.
- PostgreSQL, Docker, Helm and lab verification were not run here.

## 2026-12-16 · Claude · Update 5: UniFi-style site topology (front end only, plus a proposed backend contract)

Branch `claude/unifi-diagram` (commit `c7f4119`, pushed), cut from `claude/dell-os10`. No API, database, migration or driver changes.

### What changed in the console

- `operations.js`: the per-site Network diagram is rebuilt as a pannable, zoomable topology tree. The old row and rail layout (`.topo`, `.topo-row`, `.node`, `.ap-cloud`) is gone; the new classes are `.topo-stage`, `.topo-world`, `.tnode`, `.tap`, `.twires`, `.tlink`, `.topo-tools` and `.topo-legend`.
  - Order from the top: the Stratum hub, then the collection path (the polling worker or the site connectors, with each connector's state), then switches layered by uplink, controllers, and access points under their controller (up to 9, then "+N more").
  - Layout: devices with neighbor links are layered breadth first from the best-connected switches, ordered to reduce crossings. Devices with no neighbor report sit in rows marked "No neighbor report · polled directly".
  - Links are drawn as rounded uplink lines, coloured by port state (up, degraded, down, unknown). Near-end port names are always shown; far-end ports and speed appear on hover.
  - Controls: drag or arrow keys to pan, wheel, pinch or +/- to zoom, Fit or 0 to refit, and an APs toggle. Hovering a device highlights its links. Clicking a device or access point opens its existing detail panel.
- `style.css`: the new topology block replaces the old diagram rules, with a phone layout.
- `demo.js`: offline preview devices now carry simulated `latest.neighbors` for Central DC, East DC and Lab, with matching port states (one spine to leaf link is down). The diagram note says the links are simulated.
- `tests/browser.cjs`: diagram assertions use the new selectors and also check zoom, Fit and the APs toggle.

### Proposed contract for Codex: neighbor collection

The diagram reads an optional list on each device's latest snapshot:

```json
"neighbors": [
  {"port": "Ethernet1/49", "remote_name": "dc1-spine-01", "remote_address": "192.0.2.1", "remote_port": "Ethernet1/1"}
]
```

- `port` is the local interface name in the same form as `ports[].port`. `remote_port` is the peer's interface. `remote_address` is optional.
- The console matches `remote_name` against enrolled device names and hostnames (case-insensitive, domain suffix ignored), or `remote_address` against device addresses. Unmatched neighbors are ignored for now.
- Leave `neighbors` absent or `null` when the platform does not collect it, and `[]` when it was collected and empty. The console treats both the same today.
- Suggested sources, all read-only and fixed: NX-OS `show lldp neighbors detail` and `show cdp neighbors detail` over NX-API; IOS-XE `Cisco-IOS-XE-lldp-oper` / `Cisco-IOS-XE-cdp-oper` over RESTCONF; EOS `show lldp neighbors detail` over eAPI; Junos `get-lldp-neighbors-information`; OS10 and SONiC through their LLDP state models. Each command needs checking against the vendor documentation for the release, as AGENTS.md asks.
- Per AGENTS.md this needs normalized results in `drivers.py`, sanitized fixtures and no stored raw replies. No migration should be needed if it lives in the existing snapshot JSON.

### Validation

- Checked in the browser at 1440x900 and 390x844 on all three demo sites: fit, zoom, pan, hover, APs toggle, and opening device and AP details.
- Browser suite diagram steps pass with the new assertions. `pytest` (54 passed, 1 skipped on SQLite) and `ruff check` are unchanged.
- With a real server today, no driver reports neighbors, so sites show devices in "polled directly" rows without cabling.

## 2026-12-16 · Claude · Recommended next steps for Codex (whole project)

These cover every active branch, in priority order. Branches: `claude/discovery-overhaul` (discovery, wireless clients, people and access, diagram); `claude/connector-redundancy` (migration 013, with auto-adopt and discovery scans in progress there, so expect 014); `claude/one-line-deploy` (installer, `stratumctl`, database move). Each was cut from `81f4eba`, and `connector-redundancy` has already merged `discovery-overhaul`.

1. **Merge order and checks.** Merge `discovery-overhaul` first (no migration), then `connector-redundancy` (013, and 014 if it lands), then `one-line-deploy`. All three create this file with the same header, so keep the union of entries. Reconfirm migration numbers after each merge. Then run the parts no Claude thread could run on this PC: `docker compose config`, image build and smoke test, `helm lint` and template, the TCP 443 connector lab, and the full PostgreSQL suite.
2. **Installer on a real Docker host.** Run `sh install.sh` with the bundled PostgreSQL, `--sqlite` and `--external-db`. Then do one updater cycle and `stratumctl move-database`. Check that the optional `depends_on` resolves on Compose 2.20.2. The curl one-liner needs the repository to be public, or the script on `main`.
3. **Connector failover on two real hosts.** In standby mode, kill the active connector, confirm the standby takes over within about 15 s, and confirm failback after 30 s. Still open there: durable result buffering on the site, and hub warnings for certificate expiry.
4. **Neighbor collection beyond IOS XE 17.12.** This is the biggest gap for discovery. The readiness list shows most demo switches as "Not collected yet". Add fixed, read-only LLDP and CDP neighbor collection to the Monitors for NX-OS 10.3 (NX-API `show lldp neighbors detail`), EOS, Junos, OS10 and SONiC. Use the same `latest.neighbors[]` contract and sanitized fixtures. Every new link on the diagram and every row on Discovered follows from this.
5. **Verify the Neighbor discovery plan commands** (`switch.js`, Update 7) against the NX-OS 10.3(x) System Management guide and the IOS XE 17.12 command reference. Then validate them on lab hardware.
6. **Server-side discovered list.** `discovery.js` builds candidates in the browser from scoped reports. At large sites, move this to an endpoint with the same rules: same site only, never across organizations, conflicts kept, addresses only for unmanaged candidates. Auto-adopt on `connector-redundancy` should reuse those rules rather than invent new ones.
7. **Wireless clients at scale.** `GET /wireless/clients` caps at 5000 and flattens the latest controller reports. Add server-side paging, search and sorting, and record per-client first and last seen when the controller supplies it.
8. **Tenant onboarding for dashboard access.** People and access delegates org and site roles. For multiple tenants, add invite links with expiry instead of shared passwords, an audit view of role changes, and optional SSO (OIDC) per organization.
9. **Diagram at large sites.** The layered layout suits up to roughly 40 switches per site. Beyond that, add grouping (stack, closet or VLAN), collapse access rows, and keep the current tile and link style.
10. **Release hygiene.** Rebuild the Windows MSI with the connector role changes. Refresh README screenshots after the merge. Keep FEATURE_STATUS honest: hardware validation is still pending for every vendor except the Catalyst IOS XE simulation.

## 2026-12-16 · Claude · Update 8: network diagram cleanup

**Branch:** `claude/discovery-overhaul`, commit: the one that adds this entry, on top of `e3b9db0`. **Front end only. No API, database or migration changes.**

- `operations.js`: links between rows are smooth S-curves (`curve()`) in place of shared orthogonal lanes, so each cable can be followed on its own. Rows are further apart (`rowGap` 104) and tiles wider (232). Tile load text is shorter (`39/54 up · 57 MACs`), so it no longer truncates.
- Layer toggles (Clients, APs, the new **Port labels**, Discovered) and zoom (−, %, +, Fit) moved into a `.topo-bar` above the canvas. The legend and source note moved into a `.topo-foot` below it, so nothing covers the drawing. Fit no longer reserves room for the overlays.
- Port names on links are hidden by default. They show for the hovered device's links, or for all links when `topoView.ports` is on. The far-end label drops the speed, which is still in each link's tooltip.
- `.topo-tools` still holds the zoom group, so existing selectors keep working. `data-topo=ports` is new.
- Docs: a Network diagram paragraph in `docs/administration.md`.
- **Tests:** browser suite (Edge) with new checks for hidden labels, the Port labels toggle, no overlays inside the stage, and curved link paths. All steps pass. The final no-failed-requests assertion fails as on `main` on this PC. Python unchanged.

## 2026-12-15 · Codex · Client discovery and NOC handoff

**Branch:** `codex/client-discovery-noc` (pushed, not in `main`), on top of Claude's `c7f4119`. Commits `a6a23a7`, `33646f7`, `982e996` (last code change), `450d29d`. **Migration claimed:** 012 (`wired_reports`).

- Read-only Catalyst IOS XE 17.12 client and neighbor collection over fixed RESTCONF paths. The latest private report is encrypted in `wired_reports` and cleared on failed collection or a site move.
- `latest.neighbors[]` carries port, remote name, address, port, protocol, platform and capabilities. `learned_count` and `ports[].mac_count` count distinct MACs, and `rx_bps`/`tx_bps` are nullable rates.
- Administrator-only `GET /wired?site=&device=` returns device ID → `{stamp, entries}`.
- Console: `monitor.js` (wired search, Trace MAC, NOC wall), a searchable organization and site sidebar, port neighbor identity and filters, and links between enrolled switchports.
- Plan for the next round: `docs/NETWORK-DISCOVERY-PLAN.md`.
- Tests: 57 passed on SQLite, targeted PostgreSQL runs, Edge/Playwright, ruff, mypy, Compose config, Helm lint and render. No hardware.

## 2026-12-15 · Claude · Update 4: Dell SmartFabric OS10

**Branch:** `claude/dell-os10`, branched from `claude/in-app-updates`. Pushed to origin. No PR. sam asked for "dell enterprise switches". I read that as Dell PowerSwitch running SmartFabric OS10, which is Dell's current enterprise data center and campus OS. OS9 and N-Series (OS6) are not covered.
**Scope:** one driver, migration **011**, and wizard, demo and docs entries. The tenancy, poller, connector and update changes are unchanged.

### Claimed numbers and names

- **Migration `011.sql`**: `INSERT INTO device_platforms VALUES ('os10');`
- **Platform code `os10`** is used in:
  - the `Device` and `SwitchCheck` `Literal`s;
  - `DRIVERS` and `ConnectionMonitor`;
  - `platforms`/`apiNames` (displayed as "Dell OS10" and "OS10 RESTCONF");
  - the enroll profile (vendor `dell`, "Dell PowerSwitch · SmartFabric OS10", RESTCONF · 443);
  - a new **Dell** vendor button (the vendor grid is now 5 columns on desktop and 3 on mobile).

### Driver (`DellOS10` in `drivers.py`)

- **Transport:** RESTCONF on HTTPS 443 with basic auth and `Accept: application/json`, as in Dell's examples. Replies are capped at 8 MiB. Trust, CIDR checks and transport injection come from `HttpsMonitor`.
- **Fixed GETs:**
  - `dell-system-software:system-sw-state/sw-version`, which is the request OS10's own `cli mode rest-translate` gives for `show version` in the 10.5.1 user guide.
  - `dell-system:system/hostname` (from the guide's System example). This read is optional.
  - `ietf-interfaces:interfaces-state`, falling back to `ietf-interfaces:interfaces` when the state tree is missing or has no `oper-status` (NMDA servers).
- **Normalization:**
  - Release comes from `sw-version` and model from `sw-platform`.
  - Serial is `None`: the service tag is not in that reply. The connection test therefore reports **partial**, and the demo does the same.
  - Only `ethernetN/N/N`, breakouts `ethernetN/N/N:N` and `port-channelN` are kept. Admin-down or `enabled: false` maps to `disabled`. Speed is the ietf bits-per-second value through the existing `speed()` (`25000000000` → `25G`).
- **Honesty note:** Dell's guide documents the URIs but not the reply leaf names. Those follow the YANG models and are tested only with synthetic fixtures. FEATURE_STATUS and the administration table say so. Please confirm them on a lab OS10 switch before calling this done.
- **Tests:** `test_os10_driver` (full poll, request assertions, both interface layouts, partial on 403) and `test_os10_identity` (partial without a service tag, missing hostname, 401, 404).
- **Front end:** `visuals.js` already reads `ethernet1/1/N` into one face. The demo has Dell port naming with 48×25G and 4×100G ports.

### Validation

- `pytest`: 54 passed and 1 skipped on SQLite, and 55 passed on PostgreSQL. This includes migration 011 through `test_upgrade`.
- `ruff check .` and `ruff format --check .` are clean, `mypy` passes on 20 files and `node --check` passes.
- In the demo, the Dell wizard path ran end to end: platform choice, connection test with partial identity, review, add, then the switch face and port list.
- Not run against hardware, Docker or Helm.

## 2026-12-15 · Claude · Update 3: In-app updates with backup and rollback

**Branch:** `claude/in-app-updates`, branched from `claude/juniper-health-diagram` (so it contains `80dbb0c` and `c30e970`). Pushed to origin as `15aa479`, plus `Run compose with the checkout as PWD` (the updater now sets `PWD` to the checkout when it calls Compose, because `compose.yaml` uses `${PWD}`). No PR. sam asked for this directly: an Update button that pulls code from GitHub, with a persistent database, a backup first, health checks after, and a rollback to the backup if the checks fail.
**Scope:** this is an **architecture and API change**. It adds three API routes, one new optional Compose service with its own image, and two new Python modules in the API image. There is no migration, no new table and no change to tenancy, polling, drivers or connectors.

### Design

- The API never runs Git, Docker or a shell. `updates.py` reads `/state/update/status.json` and writes one `/state/update/request.json` atomically. Requests are audited (`check for updates`, `request update`).
- `updater.py` runs in the new opt-in **`updater` Compose profile** (`Dockerfile.updater`: python:3.12-alpine with git, the docker CLI with the compose and buildx plugins, and PostgreSQL 17 client tools). It mounts the state volume, the checkout at the same host path (`${PWD}`) and `/var/run/docker.sock`. The docs say plainly that the socket gives control of the host. It is off by default.
- Every command is a fixed argument list. The only request value used is a commit SHA, and it must equal the `available` commit that the updater found itself by `git fetch origin <branch>`. Updates are fast-forward only, refuse a dirty checkout and run Git as the checkout's owner.
- Run order: check → stop api/worker(/hub) → back up → `git merge --ff-only` → `compose build` → `compose up -d --no-deps` → health checks.
- **Backup:** SQLite file plus `-wal`/`-shm`, copied while the services are stopped. PostgreSQL uses `pg_dump --no-owner --no-privileges`, with the connection passed as `PG*` environment variables so the password never appears in argv. The Fernet `key` is copied too, and each file gets a SHA-256 in `manifest.json`. Backups live in `/state/backups/<utc>-<sha12>` with mode 0700. The newest five are kept.
- **Health checks:** three consecutive `/health` ready replies within 240 s, the console page loads, `update_check.py` runs in the new API container (every `NNN.sql` applied, `devices`/`users` readable, the key decrypts a stored secret; it prints only booleans, missing file names and an exception type), and every service is still `running` 10 s later.
- **Rollback** (any failure after the backup): stop → verify checksums → restore. SQLite files are copied back. PostgreSQL runs `DROP SCHEMA public CASCADE; CREATE SCHEMA public;` plus the dump in one `psql --single-transaction`, which also removes tables added by the failed version's migrations. Then the key is restored, `git reset --keep <previous>`, rebuild, start, and the same health checks. Final states are `succeeded`, `rolled back`, `rollback failed`, `failed` (nothing changed) and `interrupted` (the updater restarted mid-run).

### API (new routes, platform admin in the `default` organization only)

- `GET /system/update` returns the status with `enabled` (heartbeat within 30 s) and `pending`.
- `POST /system/update/check` queues a fetch.
- `POST /system/update/apply {commit}`, where `commit` is a 40-hex SHA that must match `available`. It returns 409 if the updater is down, a run is busy or the offer changed.

### Console

- New **Updates** page (`#/updates`, in `operations.js`) and a nav entry shown only to platform admins in the platform organization. It shows the running version, source, last check, updater state, the commits in the available update, every step of the last run with its result, and the backups. "Update now" asks for confirmation that names the commit and explains the rollback. The page polls every 3 s while it is open and says "restarting" while the API is down mid-update.
- The demo returns a clearly labeled simulated status (a run that failed the database check and was rolled back). Buttons are disabled in the demo.

### Files

`updates.py`, `updater.py`, `update_check.py`, `Dockerfile.updater` and `docs/updates.md` are new. `test_updater.py` is new. Changed: `api.py` (3 routes), `Dockerfile` (copies `updates.py` and `update_check.py`), `compose.yaml` (`updater` service under its profile), `operations.js`, `app.js`, `index.html`, `style.css`, `demo.js`, `tests/browser.cjs`, `README.md` and `FEATURE_STATUS.md`.

### Validation

- `pytest`: 52 passed and 1 skipped on SQLite, and 53 passed on PostgreSQL. `test_updater.py` uses real temporary Git repositories (bare origin plus clones) and a simulated Docker host, covering:
  - a successful update and its backup contents;
  - failed checks that restore the database, key and code;
  - a rollback whose own checks pass;
  - a dirty checkout blocked before anything stops;
  - a commit other than the offered one refused;
  - pruning, redaction and `pg_env`;
  - the API queue, roles and audit.
- The PostgreSQL test runs the real `pg_dump` and `psql` from pgserver and confirms that rows are restored and that an added table is dropped.
- `ruff check .` and `ruff format --check .` are clean. `mypy` (README command plus the three new modules) finds no issues in 20 files. `node --check` passes.
- Updates page checked in the offline demo at 1440×900 and 390×844, with no horizontal overflow.
- **Not run:** a real Docker host, `docker compose config`, the image builds, helm lint and lab verification. Docker and Helm are not installed on this PC. Treat the Compose wiring as unverified until someone runs it on a lab host.

### Notes for Codex

- Helm/Kubernetes and the Windows connector are out of scope: the docs point them to `helm upgrade` and the MSI. A Kubernetes version would be a Job that patches the image tag, not this socket design.
- If you add a migration, `update_check.py` picks it up automatically because it compares against every `NNN.sql` in the image.
- Suggested follow-ups: signed tags or commit signature verification before applying, a "restore this backup" action, and a maintenance banner for other signed-in users.

---

## 2026-12-15 · Claude · Update 2: Juniper Junos, Health page and per-site Network diagram

**Branch:** `claude/juniper-health-diagram`, commit `c30e970`, branched from `claude/console-navigation-state` (so it contains `80dbb0c`). Pushed to `origin/claude/juniper-health-diagram` on 2026-12-15. No PR. sam asked for this work directly.
**Scope:** one new driver, one new migration (**010**), one new static script route, two new console pages. No changes to tenancy, connectors, the poller loop, the connector hub or remote result validation.

### Claimed numbers and names (please avoid collisions)

- **Migration `010.sql`**: `INSERT INTO device_platforms VALUES ('junos');`. If you have a 010 in flight, tell sam and I will renumber.
- **Platform code `junos`**: added to the `Device` and `SwitchCheck` `Literal`s in `api.py`, `DRIVERS` and the `ConnectionMonitor` table in `drivers.py`, `platforms`/`apiNames` in `app.js`, and the enrollment profiles in `enroll.js`.
- **Page keys `health` and `diagram`**: in `titles` (app.js) and the hash routes.
- **New file `operations.js`**: served by `GET /operations.js` in `api.py`, and listed in `Dockerfile`, `.dockerignore` and both asset lists in `test_app.py`.

### Juniper Junos driver (`drivers.py`)

- `Junos(StructuredMonitor)` uses the Junos REST API over HTTPS on **port 3443**, the Junos default. It sets the httpx `base_url` to `https://{address}:3443`. Trust (`DEVICE_CA`), `MANAGEMENT_CIDRS` checks and transport injection all come from `HttpsMonitor`.
- Only three fixed read-only RPCs, sent as GET with `Accept: application/json`: `get-software-information`, `get-chassis-inventory` and `get-interface-information`. Each reply is capped at 8 MiB while streaming. Raw replies are never stored.
- Normalization:
  - Junos `[{"data": …}]` leaves are read through `junos_value()`.
  - Identity: hostname, `junos-version` and `product-model` come from the software information. Serial and the chassis description come from inventory.
  - Virtual Chassis and dual routing engines (`multi-routing-engine-results`) keep a value only when every member agrees. Model and serial stay `None` when there is more than one member.
  - Only physical `ge`, `xe`, `et`, `mge`, `fe` and `ae` interfaces are kept. An admin-down port maps to `disabled`. Speed is `1000mbps` → `1G` and `10Gbps` → `10G`. VLAN is `None` because it is not collected.
  - A denied inventory RPC leaves the identity partial. A 401 or 429 is raised.
- `RoutingMonitor`, `routing.profile()` and the configuration plans have **no** Junos support. `remote_results.normalize()` already accepts Junos samples through the generic `Switch` model.
- Front end: Juniper vendor button and profile with "REST API · 3443". `visuals.js` reads `ge-0/0/0` style names into one face per FPC/PIC, keeps original numbers and never guesses the media type. Demo test and enroll data are in `demo.js`.
- Tests: `test_junos_driver` covers the full poll through `poll.once()` with `httpx.MockTransport` (port, method and header assertions, then a partial result when interfaces are denied). `test_junos_identity` covers the pre-enrollment check, the Virtual Chassis rule and a 401. Fixtures are sanitized and use 192.0.2.0/24.
- Docs: `docs/administration.md` has a profile row with links to Juniper's REST API guide. README and `FEATURE_STATUS.md` are updated.

### Health page (`#/health`, `operations.js`)

- Built only from existing data: `/inventory` (device `status()`, site `remote` and `connected`), plus `GET connectors?site=` for **platform admins only**, re-read at most every 15 s while the page is open. There is no new endpoint.
- Rules:
  - A site needs **action** when it is remote with no connected connector, or when every device is stale or failed.
  - Any device error, stale or partial result, or an offline connector at a site that still has another connector, makes the site **degraded**.
  - A failing console refresh or offline browser makes the overall state degraded.
  - The attention list puts interrupted sites first, then failed polls, missing reports and partial data. When a site is interrupted, its stale devices are folded into the site item.
- Viewers see "Visible to administrators" where the API omits connector data.
- The sidebar marker `#health-state` (amber or red dot) covers every site, whatever the site filter. `healthIndicator()` runs on every `render()` and after refresh failures.
- Platform admins get a "Manage" link that opens the existing `manageConnectors(site)` dialog.

### Network diagram (`#/diagram?site=`)

- One diagram per site, chosen with the header site selector or a site card. "All sites" shows a site picker. Site cards on the Sites page also have a new "Diagram" action.
- Layout: Stratum, then the collection path (polling worker, or site connectors with each connector's state), then every switch and controller. Each device shows its status, model, address and ports up. APs show under their controller, and joined APs open the existing AP panel.
- **No inferred links.** The page says that inter-switch cabling is not collected. When you add LLDP/CDP neighbor collection, the rows in `diagramPage()` are where real links would be drawn.
- Rows wrap to the panel width (`columns` is computed in JS and redrawn on resize). Mobile is a single indented column. `draw()` replaces markup only when it changed, so 15-second refreshes keep scroll and focus.

### Validation

- `pytest`: 45 passed on SQLite and 45 passed on PostgreSQL (`STRATUM_TEST_POSTGRES=1`, pgserver 0.1.4). This includes migration 010 on both engines through `test_upgrade`.
- `ruff check .` and `ruff format --check .` are clean. The README `mypy` command finds no issues in 17 files. `node --check` passes on every script.
- Browser suite (Edge): every functional step passes, including the new Health, diagram and Juniper wizard assertions. The final "no failed requests" check still fails on this PC for the same pre-existing reason as before (requests aborted when a page reloads).
- Manually checked the offline demo at 1440×900 and 375×812, with no console errors. Not run: docker compose config, image smoke test, helm lint, template validation and lab verification (Docker and Helm are not installed on this PC). No hardware was contacted.

### Notes for Codex

- The demo `locations` now carry `remote` and `connected`, and `previewData('connectors?site=')` returns simulated sessions for East DC (one of two offline) and Lab.
- A future `/sites/health` or connector fleet endpoint could replace the N per-site `connectors?site=` reads in `readConnectors()`.

---

## 2026-12-15 · Claude · Update 1: Console navigation and state

**Date:** 2026-12-15
**Branch:** `claude/console-navigation-state`, commit `80dbb0c`, based on `main` at `abff8ed`. Local only, on sam's PC. Not pushed.
**Scope:** browser console only. No API, database, migration, driver, worker or connector changes.

### Files touched

| File | Change |
|---|---|
| `app.js` | Hash routing, whole-row selection, refresh backoff and offline handling, remembered sidebar |
| `style.css` | Amber "behind" timestamp, connection warning layout, clickable row cursor and hover |
| `tests/browser.cjs` | New demo assertions: the hash tracks filters and the open device, and a reload restores the view |
| `README.md` | One paragraph under "Preview the console" |
| `FEATURE_STATUS.md` | One new row: console links, row selection, refresh backoff |

`index.html`, `ap.js`, `network.js`, `enroll.js`, `vpc.js`, `switch.js`, `visuals.js` and `demo.js` are unchanged. The switch face is unchanged.

### Behavior changes

1. **URL hash state.** The format is `#/<page>?org=&site=&q=&state=&sort=&dir=&device=&port=`. Only non-empty keys are written.
   - `navigate()` now takes an optional third argument, `view` = `{query, sort, ascending}`, and pushes a history entry. Filters, sorting, site, the open device and the selected port use `replaceState`.
   - New globals: `readRoute`, `setHash`, `routeHash`, `writeRoute(push)`, `applyRoute(route)`. `showConsole()` now calls `applyRoute()` instead of `navigate('dashboard')`. `popstate` re-applies the route.
   - Bad pages, sites, states and sort columns fall back to defaults. A page the user can't access goes to the dashboard.
   - **Organization:** the initial `tenant` is read from `#…org=` first, then from sessionStorage. A 403 on `inventory` removes `org` from the hash before reloading, so the reload can't loop. If a link names another permitted organization, `switchTenant(id, true)` follows it once and keeps the route. Choosing an organization in the selector still goes to that organization's dashboard, as before.
   - Sign-out clears the hash.
   - Tenant isolation is unchanged. The server still decides access, and a link only opens what the account can already see.
2. **Whole-row selection.** A delegated `click` listener on `document` clicks the first button in a `tbody tr`'s first cell. It skips clicks on buttons, links, form controls and summaries, and clicks made while text is selected. It applies to devices, controllers, APs, interfaces, AP clients and routing neighbors.
3. **Refresh scheduling.** `setInterval(sync, 15000)` is replaced by a 1-second heartbeat that calls `sync()` when `Date.now() >= nextRefresh`.
   - After a success, the next refresh is 15 s later. After a failure, it is 30, 60 and then 120 s (`failures` counter).
   - `#updated` now gets the class `live`, or `behind` with "Last updated HH:MM · N min ago".
   - Refresh failures show `#warning.connection` with a **Retry now** button.
   - `offline` and `online` events pause and resume refreshing. The offline demo (`file:`) ignores them.
   - The function `sync()` keeps its name and signature, because the tests call it directly.
4. **Sidebar.** The compact state is stored in `localStorage['stratum.rail']`.

### Validation

- `python -m pytest -q`: 43 passed.
- `ruff check .`: clean.
- `node --check` on all console scripts: clean.
- `node tests/browser.cjs` with `TEST_BROWSER=msedge` on Windows 11: all functional steps pass, including the new routing assertions. The final "no failed requests" assertion fails on this PC because in-flight `/console/inventory` requests are aborted by page reloads. Unmodified `main` fails the same way here, so this is pre-existing.
- Manual checks in the offline demo on desktop (1440×900) and mobile (375×812):
  - Back and Forward.
  - Cold reload with a device and port in the link.
  - Links naming another organization, and bad parameters.
  - Simulated refresh failure, offline and online.
  - Tapping a whole mobile card.

### Coordination notes for Codex

- If you add new pages or dialogs, add their state to `routeKeys` and `routeHash()` so they keep working with Back, Forward and shared links.
- Anything that calls `navigate()` now creates a history entry. Pass a filter as the second argument, as before.
- Anything that should clear the hash on an auth reset should call `setHash('')`.

### Next items Claude plans to take (front end only unless noted)

- Group 2: device details sections, previous/next device, copy buttons, a "Demo" badge in place of the title prefix, and a dashboard "Needs attention" list.
- Group 3: wider command palette search, interface filters, CSV export, and denser mobile cards.
- Needs Codex first (API or DB): config backups and history, then comparison and restore; MAC, ARP and DHCP visibility; topology (CDP/LLDP); alerting; compliance; a connector fleet-health endpoint; a global wireless client search; and firmware lifecycle beyond a read-only view.

---
