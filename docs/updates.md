# In-app updates

Platform administrators can update a Docker Compose installation from **Settings → Updates** in the console. Stratum checks the database, backs it up with the key, pulls new code from its Git branch, rebuilds, runs health checks and confirms that your data is still there. If any check fails, it restores the backup and the previous version.

Settings has three tabs:

- **Updates**: the running version, available changes, the last run step by step, and preferences for how often to check and how many backups to keep. Updates are never installed without an administrator choosing **Update now**.
- **Backups**: the backups in the state volume.
- **Database**: bundled PostgreSQL, external PostgreSQL or SQLite, its location without credentials, the schema version and where the key is kept.

## How it works

The API does not run Git, Docker or shell commands. It only reads a status file and queues one request in the state volume. The separate **updater** service does the work with fixed commands.

1. **Check the update.** The requested commit must be the one the updater offered, the checkout must have no local changes, and the update must be a fast-forward of the running version.
2. **Stop services.** API, worker and, if running, the connector hub. Monitoring pauses.
3. **Back up database and key.** The database must first pass an integrity check (`PRAGMA quick_check` for SQLite). The updater counts the rows of users, organizations, sites, memberships, devices, site connectors, remote sites and the audit log. SQLite files are copied from the state volume. PostgreSQL is dumped with `pg_dump`, and the dump must end with its completion line. The Fernet key file is copied if present. Each file gets a SHA-256 checksum in `manifest.json`. Backups stay in `/state/backups`, readable only by the owner. The newest five are kept unless you choose another number in Preferences.
4. **Download the new version.** `git merge --ff-only` to the fetched commit.
5. **Build** and **start services.** The new API applies any new numbered migrations at start.
6. **Health checks.** All must pass:
   - `/health` reports ready three times in a row within four minutes.
   - The console page loads.
   - `update_check.py` inside the new API confirms every migration file is applied, core tables are readable and the key decrypts stored credentials.
   - Every stopped service is running, and still running ten seconds later.
7. **Verify data kept.** The same tables are counted again. If any has fewer rows than before the update, the update is rolled back. Samples and observations are not compared, because retention prunes them.

If a step after the backup fails, the updater stops the new version, verifies the backup checksums, restores the database and key, resets the code to the previous commit, rebuilds, starts it and runs the same checks. **Settings → Updates** shows each step, and the final state: **Updated**, **Rolled back**, **Rollback failed** or **Not started**. A failure before the backup changes nothing and restarts the stopped services.

Each check and update request is written to the audit log with the administrator's name. Step results stay in **Settings → Updates**. Preference changes are audited too. Commit messages and the remote URL are shown without credentials.

## Enable it

The updater is off by default because it controls Docker on the host through the Docker socket. Anyone who can change the updater container or the checkout can run code on the host. Enable it only on a host dedicated to Stratum.

1. Install from a Git clone, not a copied folder, and keep it free of local edits.
2. Keep `DATABASE_URL` pointing into the `data` volume (the default) or at PostgreSQL. The database must persist outside the containers.
3. If you installed with the [one-line installer](install.md), run `./stratumctl set-profile updater on` (or install with `--updater`) and skip to step 4. Otherwise start the updater from the project directory, so `PWD` is the checkout:

        docker compose --profile updater up -d --build

4. Sign in as a platform administrator, open the platform organization and select **Settings**.

Settings for the `updater` service:

|Variable|Default|Purpose|
|---|---|---|
|`STRATUM_UPDATE_BRANCH`|`main`|Branch to follow on the `origin` remote|
|`STRATUM_UPDATE_CHECK_HOURS`|`6`|Default background check interval. `0` checks only on request|
|`STRATUM_UPDATE_KEEP`|`5`|Default number of backups to keep|

The check interval and backups to keep can also be changed in **Settings → Updates → Preferences**. Saved choices are written to `/state/update/settings.json`, are audited, and override these defaults. The data stays in the `data` and `pgdata` volumes or the external database, which an update never removes. `.env` is not part of the checkout, so updates leave it unchanged.

For a private repository, use a read-only deploy key and set `GIT_SSH_COMMAND` for the updater. Never put a token in the remote URL.

PostgreSQL backups need `pg_dump` at least as new as the server. The updater image ships PostgreSQL 17 client tools.

## Limits

- Only Docker Compose installations. Helm and Kubernetes installs should roll out a new image with `helm upgrade`. The Windows connector is updated with its MSI.
- Updates are forward-only along one branch. Moving to an older commit or another branch is a manual task.
- Rollback restores the database to the moment of the backup. Samples collected by the new version are discarded.
- Remote site connectors are not updated. Upgrade them as described in [connectors](connectors.md).
- If the updater itself stops during a run, the page reports **Interrupted**. Check `docker compose ps` and restore from `/state/backups` by hand if needed.
