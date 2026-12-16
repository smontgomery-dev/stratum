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
- Migration numbers in use: 001–012. Check every branch before claiming the next one.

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
