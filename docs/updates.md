# In-app updates

Platform administrators can update a Docker Compose installation, or roll it back to an earlier version, from **Settings → Updates** in the console. Stratum checks the database, backs it up with the key, pulls new code from its Git branch, rebuilds, runs health checks and confirms that your data is still there. If any check fails, it restores the backup and the previous version.

Settings has three tabs:

- **Updates**: one card that says where things stand (**Stratum is up to date**, **An update is available**, **Updating Stratum**, **Could not check for updates** or **Updates are run by an operator**, which offers `sudo ./stratumctl upgrade` first) with the one button to press, and what is new. Below it, the last update on one line (a failed one opens by itself to show why), two choices that save as you change them (how often to check, how many backups to keep) and, folded away, **Roll back to an earlier version**. Updates are never installed without an administrator choosing **Update now**.
- **Backups**: the backups in the state volume.
- **Database**: bundled PostgreSQL, external PostgreSQL or SQLite, its location without credentials, the schema version and where the key is kept.

When the updater is off, the card shows the one server command that turns it on, with a Copy button. When GitHub refuses the download, the card says so in plain words with the same command, which saves a new read-only token. When the update finishes, the page reloads itself on the new version.

## How it works

The API does not run Git, Docker or shell commands. It only reads a status file and queues one request in the state volume. The separate **updater** service does the work with fixed commands. While it works, a background thread refreshes `/state/update/heartbeat` every five seconds, so the page knows the updater is alive during a long build or backup.

1. **Check the update.** The requested commit must be the one the updater offered, the checkout must have no local changes, and the update must be a fast-forward of the running version.
2. **Download the new version.** `git merge --ff-only` to the fetched commit.
3. **Build the new version.** The running services keep their images while the new ones build, so monitoring keeps running. If the build fails, the code goes back to the running commit, the images are rebuilt from it, and nothing is stopped or backed up: the page shows **Failed, nothing changed** and offers the update again.
4. **Stop services.** API, worker and, if running, the Stratum Sensor hub. Monitoring pauses from here until the health checks pass, usually a minute or two.
5. **Back up database and key.** The database must first pass an integrity check (`PRAGMA quick_check` for SQLite). The updater counts the rows of users, organizations, sites, memberships, devices, Stratum Sensors, remote sites and the audit log. SQLite files are copied from the state volume. PostgreSQL is dumped with `pg_dump`, and the dump must end with its completion line. The Fernet key file is copied if present. Each file gets a SHA-256 checksum in `manifest.json`. Backups stay in `/state/backups`, readable only by the owner. The newest five are kept unless you choose another number.
6. **Start the new version.** The new API applies any new numbered migrations at start.
7. **Health checks.** All must pass:
   - `/health` reports ready three times in a row within four minutes.
   - The console page loads.
   - `update_check.py` inside the new API confirms every migration file is applied, core tables are readable and the key decrypts stored credentials.
   - Every stopped service is running, and still running ten seconds later.
8. **Verify data kept.** The same tables are counted again. If any has fewer rows than before the update, the update is rolled back. Samples and observations are not compared, because retention prunes them.
9. **Restart the updater**, only when the update changed `updater.py`, `system_backup.py` or `Dockerfile.updater`. The updater builds its new image and a short-lived helper container (`<project>-updater-restart`) recreates the updater service, because a container cannot replace itself. This step never fails the update; if it cannot run, the updater keeps its earlier code until the next `./stratumctl upgrade`.

If a step after the backup fails, the updater stops the new version, verifies the backup checksums, restores the database and key, resets the code to the previous commit, rebuilds, starts it and runs the same checks. The page shows each step and the final state: **Updated**, **Rolled back** (with what failed), **Rollback failed** or **Failed, nothing changed**. After any outcome the updater checks again, so a failed update is offered again once the cause is fixed.

When a check cannot reach GitHub, the page says why in one sentence instead of Git's output: the token was refused (with the command to fix it), the branch does not exist, or GitHub could not be reached. It never keeps offering an update it could not confirm. The updater also checks once each time it starts.

Each check and update request is written to the audit log with the administrator's name. Step results stay in **Settings → Updates**. Preference changes are audited too. Commit messages and the remote URL are shown without credentials.

## Roll back to an earlier version

**Settings → Updates → Roll back to an earlier version** lists the last 25 versions of the update branch before the running one. Choose **Roll back** on a row to go back to it. Each row says what happens to the database:

- **Kept as is.** The earlier version uses the same database schema. Your data stays exactly as it is.
- **Restores a backup.** The earlier version came before one or more database migrations that are now applied. Older code cannot safely use a newer schema, so Stratum restores the newest backup taken at exactly that schema, usually the one taken just before the update that added the migrations. Everything changed after that backup is lost: devices, sites, people, settings, audit entries and history. The console asks twice before doing this.
- **Not possible.** The earlier version came before a migration and no backup with its schema is kept, or the version predates in-app updates. Stratum refuses before anything stops. Keep more backups (**Backups to keep**) if you expect to roll back further.

A rollback runs these steps, with the same safeguards as an update:

1. **Check the rollback.** The version must be one offered in the list, the checkout must be free of local edits, and the version must be an ancestor of the running one. The applied migrations are read from the database itself. If any are newer than the earlier version, the request must confirm the restore and a matching backup must pass its checksums.
2. **Switch to the earlier version** with `git reset --keep` and **build** it while the current version keeps running.
3. **Stop services**, then **back up database and key.** This safety backup of the current version is always taken, so you can return to it.
4. **Restore the earlier database**, only when the schema differs.
5. **Start the earlier version** and run the **health checks** and **verify data kept** (against the restored backup's row counts when one was restored).
6. **Bring Stratum Sensors to this version.** Every paired Stratum Sensor that does not run central's Stratum Sensor code is asked to switch at its next check-in, one Stratum Sensor per site at a time, including sites set to manual updates. Stratum Sensors that predate automatic updates, or a rolled-back version without them, must be updated by hand. The step says which.

If any step after the safety backup fails, the updater restores that backup and the version you were running, and the page shows **Kept current version**. A successful rollback shows **Rolled back**. To go forward again, the newer versions are offered as an update. Update installs them on the restored database, so data from the period after the backup is not brought back automatically. It stays in the safety backup under **Backups**.

Each rollback request is written to the audit log as **request rollback**, with "with backup restore" when a backup was restored.

From a shell, `./stratumctl upgrade` runs the same safeguards without the updater service: prerequisite checks, a verified backup in ./backups, the update, the post-update health check and an automatic rollback to the backup and the previous images. See [Upgrade, back up and restore](../README.md#upgrade-back-up-and-restore). Backups made by the updater stay in the state volume; backups made by stratumctl go to ./backups.

## Enable it

The updater is off by default because it controls Docker on the host through the Docker socket. Anyone who can change the updater container or the checkout can run code on the host. Enable it only on a host dedicated to Stratum.

1. Install from a Git clone, not a copied folder, and keep it free of local edits.
2. Keep `DATABASE_URL` pointing into the `data` volume (the default) or at PostgreSQL. The database must persist outside the containers.
3. If you installed with the [one-line installer](install.md), including `--lab`, run `cd /opt/stratum && sudo ./stratumctl updates on` (or install with `--updater`) and skip to step 4. When the repository is private, it asks once for a read-only GitHub token (fine-grained, this repository only, **Contents: Read-only**), checks it, and stores it in `.git/stratum-credentials`, readable only by the checkout owner. Both the updater and `./stratumctl upgrade` use it, so upgrades stop asking for credentials. `./stratumctl upgrade` also asks for the token itself the first time GitHub refuses the download, instead of prompting for a username and password that GitHub no longer accepts. `./stratumctl updates forget-token` removes it. `./stratumctl upgrade` offers to turn the updater on at the end when it runs in a terminal. Otherwise start the updater from the project directory, so `PWD` is the checkout:

        docker compose --profile updater up -d --build

4. Sign in as a platform administrator, open the platform organization and select **Settings**.

Settings for the `updater` service:

|Variable|Default|Purpose|
|---|---|---|
|`STRATUM_UPDATE_BRANCH`|`main`|Branch to follow on the `origin` remote|
|`STRATUM_UPDATE_CHECK_HOURS`|`6`|Default background check interval. `0` checks only on request|
|`STRATUM_UPDATE_KEEP`|`5`|Default number of backups to keep|

The check interval and backups to keep can also be changed in **Settings → Updates**. Saved choices are written to `/state/update/settings.json`, are audited, and override these defaults. The data stays in the `data` and `pgdata` volumes or the external database, which an update never removes. `.env` is not part of the checkout, so updates leave it unchanged.

For a private repository, use `./stratumctl updates on` as above, or a read-only deploy key with `GIT_SSH_COMMAND` for the updater. Never put a token in the remote URL. If **Settings → Updates** says it could not check because GitHub refused the download, the stored token expired or lost access: run `sudo ./stratumctl updates on` again.

PostgreSQL backups need `pg_dump` at least as new as the server. The updater image ships PostgreSQL 17 client tools.

## Limits

- Only Docker Compose installations. Helm and Kubernetes installs should roll out a new image with `helm upgrade`. The Windows Stratum Sensor is updated with its MSI.
- Updates and rollbacks stay on one branch. Moving to another branch is a manual task.
- Restoring a backup returns the database to the moment of the backup. Samples collected by the newer version are discarded.
- Stratum Sensors follow central's Stratum Sensor code automatically (see [Stratum Sensors](connectors.md)). Stratum Sensors that predate automatic updates need a reinstall.
- If the updater itself stops during a run, the page reports **Interrupted**. Check `docker compose ps` and restore from `/state/backups` by hand if needed.
