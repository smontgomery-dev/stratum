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
