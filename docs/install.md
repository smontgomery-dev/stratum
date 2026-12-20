# Install with one command

### 4 GB test machine

On a fresh Ubuntu Server 24.04 host with sudo and internet access, paste this line for a small local lab. Plan for two virtual CPUs and a 24 GB disk.

```sh
sudo sh -ec 'apt-get update -qq; apt-get install -y --no-remove ca-certificates git; git -c credential.helper= -c credential.username=smontgomery-dev clone --depth 1 -b codex/one-command https://github.com/smontgomery-dev/stratum.git /opt/stratum; exec /opt/stratum/install.sh --lab'
```

Use a [short-lived GitHub token](https://github.com/settings/personal-access-tokens/new?name=Stratum+install&target_name=smontgomery-dev&contents=read&expires_in=1) limited to **smontgomery-dev/stratum → Contents → Read-only** at the hidden GitHub password prompt. Leave the network list blank to explore without polling. Set the first administrator password when prompted.

The lab keeps PostgreSQL 17, limits polling to two concurrent devices and rotates container logs. The default listener is loopback. See [lab access and recovery](#lab-access-and-recovery) for SSH, resource limits and restart checks.

### Update an installed lab and allow remote access

For a standalone or lab server on a trusted network, run this on the Ubuntu host. The upgrade fetches the configured branch, takes a backup, rebuilds and checks health before the last step publishes the console.

```sh
cd /opt/stratum && sudo ./stratumctl upgrade && sudo ./stratumctl set-listen all
```

Open `http://SERVER-IP:8000` from another computer. The final step briefly recreates the API and saves the binding in `.env`. To return to localhost, run `cd /opt/stratum && sudo ./stratumctl set-listen local`.

**Network exposure** — `all` listens on every IPv4 interface. HTTP traffic, including passwords and session cookies, is unencrypted. Restrict access upstream. [Docker port publishing can bypass UFW](https://docs.docker.com/engine/network/packet-filtering-firewalls/#docker-and-ufw). Use the HTTPS tunnel or a TLS proxy for internet access.

If GitHub asks for credentials, use your GitHub username and a read-only token at the password prompt. A failed upgrade stops the command before it can change the listener. Do not run `git pull` first. For an already updated server, run `sudo ./stratumctl set-listen all` in the installation folder. If binding fails the CLI attempts to restore the previous listener. Existing TLS or tunnel deployments should keep their configured endpoint.

Check the result with `sudo docker compose port api 8000` from the installation folder. Expect `0.0.0.0:8000` unless you previously selected a custom host port. Use the actual server address in the browser. This setting is independent of the connector service and `MANAGEMENT_CIDRS`.

### Standard installation

Paste this line into a fresh **Ubuntu Server 24.04** terminal with sudo and internet access. It installs from the private `codex/one-command` branch into `/opt/stratum`.

```sh
sudo sh -ec 'apt-get update -qq; apt-get install -y --no-remove ca-certificates git; git -c credential.helper= -c credential.username=smontgomery-dev clone --depth 1 -b codex/one-command https://github.com/smontgomery-dev/stratum.git /opt/stratum; exec /opt/stratum/install.sh'
```

At the GitHub password prompt, paste a [short-lived GitHub token](https://github.com/settings/personal-access-tokens/new?name=Stratum+install&target_name=smontgomery-dev&contents=read&expires_in=1) restricted to **smontgomery-dev/stratum → Contents → Read-only**. Git hides your input. Keep the token out of the command. You can revoke it after installation.

The installer sets up Docker Engine, Compose, Buildx, Git and bundled PostgreSQL, generates private settings, waits for healthy services and prompts for the first administrator. Open http://127.0.0.1:8000 on the host.

On a fresh folder the installer first asks how the server should run:

1. **Standalone**: one server with its own database (the default, as described here).
2. **High availability instance**: join an existing cluster. It asks for the private address of a running instance and a join code from **Settings › Cluster › Add instance**.
3. **First instance of a new high availability cluster**: it asks for the shared external PostgreSQL database.

Add `--standalone`, `--join ADDRESS` or `--cluster` to skip the question. A cluster runs two to five instances side by side behind a load balancer. See [the cluster guide](ha.md#scale-out-cluster).

## Lab access and recovery

The `--lab` option uses the same installer and database as a standalone deployment. It selects `compose.yaml:compose.lab.yaml` in `.env`. Docker caps each of the API, worker and database containers at 768 MiB. Their combined limit is 2,304 MiB. Each service keeps up to three 10 MiB local log files. Database history and image storage are separate. Keep at least 8 GiB free and monitor disk space during testing.

The installer uses one parallel Compose operation, skips tunnel and connector prompts, and leaves writes disabled. It does not enable HA or the updater. The limits target a small test inventory. Do a separate load test before sizing the full fleet.

- **Local browser** — Open http://127.0.0.1:8000 and sign in as `admin`.
- **Remote workstation** — Run `ssh -N -L 8000:127.0.0.1:8000 user@server` with your Ubuntu username and server address. Keep it open and use the same loopback URL on the workstation.
- **Resume after a failed install** — If the clone succeeded, run `sudo /opt/stratum/install.sh --lab`. It keeps the settings, database volumes and key. It refuses to convert an existing standard install.
- **Verify after reboot** — Run `cd /opt/stratum && sudo ./stratumctl status` and `sudo docker stats --no-stream`. The API, worker and database should be running. Keep an encrypted copy of `.env` with your backups.

## How it works

- Use your server password for sudo and the token for GitHub. Git supplies the repository owner as the username and disables saved credential helpers for this clone. [GitHub token guidance](https://docs.github.com/en/authentication/keeping-your-account-and-data-secure/managing-your-personal-access-tokens) and [Git credential options](https://git-scm.com/docs/gitcredentials) explain the prompts.
- The command installs Git and CA certificates, fetches the current branch tip over HTTPS, then runs its installer. Trust the branch maintainers before executing it as root. A failed clone stops the command. An existing nonempty folder is never executed by the line.
- If cloning succeeded and the installer stopped, fix the reported prerequisite and run `sudo /opt/stratum/install.sh`. Keep the original `.env`. For an existing deployment, use `cd /opt/stratum && sudo ./stratumctl upgrade` with fresh repository read access.
- For remote access during setup, forward port 8000 over SSH. Expose the console only through a TLS frontend. Use [Settings → HA setup](ha.md) for a new cluster.

## Alternative for servers without GitHub access

Download **stratum-linux** in [Release candidate checks](https://github.com/smontgomery-dev/stratum/actions/workflows/release-candidate.yml) from a successful run for your intended branch and commit. Extract it and check `sha256sum -c stratum.run.sha256` before running `sudo sh stratum.run` from that folder. The checksum detects corruption. Obtain both files from a trusted source. Keep the installer private because it includes the repository source for that commit. To build it yourself from a trusted branch, run `python3 package_install.py` with Git on your workstation and transfer the files from `dist/`.

The host needs internet access for packages, image registries and build dependencies. It needs no private Git credentials for the packaged installation. Future `./stratumctl upgrade` runs need read access to the private repository as the installing user. Keep the selected branch available or change `STRATUM_UPDATE_BRANCH` to the merged release branch before upgrading.

## Linux

On a clean Ubuntu or Debian server the installer uses Docker's signed apt repository. An existing engine is reused. Missing CLI plugins are installed with pinned checksums on x86-64 and ARM64. RHEL-family, Fedora and Alpine package paths are best effort. If a conflicting runtime prevents installation, reconcile it before retrying. The installer does not remove it. For macOS, set up Docker Desktop and Git first and run `sh install.sh` in a checkout.

For a server with remote connectors you can provide the management subnet and hub name up front.

    sudo sh stratum.run --networks 10.20.0.0/16 --hub stratum.example.net

|Option|What it does|
|---|---|
|*(none)*|Bundled PostgreSQL 17 in its own volume. Recommended|
|`--lab`|4 GB test host with local-only access, bundled PostgreSQL, two polling slots and bounded container logs|
|`--sqlite`|SQLite in the state volume. Smallest install|
|`--external-db`|Your own PostgreSQL. Prompts for the URL without showing it. Or set `STRATUM_DATABASE_URL` first|
|`--networks CIDRS`|Management networks Stratum may poll, comma-separated. Prompted for if left out. Leave empty to set later|
|`--updater`|Also start the [in-app updater](updates.md). It controls Docker on this host|
|`--hub ADDRESS`|Turn on the connector hub for [remote sites](connectors.md#one-line-site-install) at this DNS name or IP. Prompted for if left out|
|`--no-hub`|Do not ask about remote sites|
|`--tunnel HOSTNAME`|Publish Stratum at `https://HOSTNAME` through [Cloudflare Tunnel](cloudflare-tunnel.md), with no open ports. Remote sites use the same hostname. Reads `CLOUDFLARE_TUNNEL_TOKEN` or asks. Prompted for if left out|
|`--no-tunnel`|Do not ask about Cloudflare Tunnel|
|`--dir PATH`|Install folder. Default `/opt/stratum` as root, otherwise `~/stratum`|
|`--branch NAME`|Source installer only. Packaged releases follow the embedded branch|
|`--no-admin`|Skip the administrator prompt|
|`--dependencies-only`|Prepare host tools including HA utilities without installing Stratum or its database|
|`--ha-init …`|Create private bundles once using the command from Settings → HA setup|
|`--ha-bundle PATH`|Install just the services assigned to this host by its private bundle|

Run `sudo sh install.sh` inside a trusted Linux checkout to use that source directly. Rerun the same installer in place to resume after a failed dependency download. Keep the original `.env` backed up securely. Use the [upgrade procedure](../README.md#upgrade-back-up-and-restore) when changing versions.

## Windows

From a trusted checkout in PowerShell run

    .\install.ps1

It installs Git and Docker Desktop with winget if they are missing, and starts Docker Desktop. A fresh Docker Desktop install may need a restart and one launch to accept its terms. Then run the same line again. Set options first in the same window, for example `$env:STRATUM_DB = 'external'` or `'sqlite'`, `$env:STRATUM_NETWORKS = '10.20.0.0/16'`, `$env:STRATUM_HUB = 'stratum.example.net'`, `$env:STRATUM_TUNNEL = 'stratum.example.net'` (Cloudflare Tunnel) or `$env:STRATUM_DIR = 'D:\stratum'`. The in-app updater needs a Linux host and is not offered on Windows. Update with `git pull` and `docker compose up -d --build`.

## What you get

|Item|Where|
|---|---|
|Code (a Git clone, as the updater requires)|The install folder|
|Settings and secrets|`.env` in the install folder, readable only by the installing user|
|Database and state|Docker volumes `stratum_pgdata` (bundled PostgreSQL) and `stratum_data`|
|Console|http://127.0.0.1:8000 on the host|

`.env` holds a random 48-character database password and `STRATUM_KEY`, the key that encrypts stored device credentials. Nothing secret is printed. **Back up `.env` together with the database.** Without the key, every device password must be entered again.

The console defaults to the host's loopback address. From another computer, use an SSH tunnel (`ssh -L 8000:127.0.0.1:8000 user@host`). For shared access, put Stratum behind a TLS reverse proxy, set `LOCAL_HTTP=0` and, if the proxy runs elsewhere, `STRATUM_LISTEN` to the address it reaches. Then run `docker compose up -d`.

Run the installer again at any time. It keeps `.env` and the data and restarts the services. Database options are ignored once `.env` exists.

## Day-two commands

Run these from the install folder.

    ./stratumctl admin NAME              # create or reset an administrator
    ./stratumctl status                  # services, migrations, database and key check
    ./stratumctl set-profile updater on  # turn the in-app updater on or off
    ./stratumctl set-hub ADDRESS         # let remote sites connect on TCP 443
    ./stratumctl move-database           # move to an external PostgreSQL

To change other settings, edit `.env` and run `docker compose up -d`.

## Move to an external database later

For a Patroni cluster behind a FortiGate virtual server, with an onboard copy that keeps Stratum running when the cluster is down, follow [database.md](database.md): it prepares the cluster with one command and moves Stratum from **Settings › Database** without stopping monitoring. The steps below do the move from the command line instead.

Use this when the installation outgrows SQLite or the bundled PostgreSQL, or to use a managed service.

1. Create an empty PostgreSQL database (version 17 or earlier while you use the in-app updater, since its `pg_dump` is version 17) and a user that owns it. The server must be reachable from this host's containers, so not `localhost`. On Docker Desktop use `host.docker.internal` for a server on the same computer.
2. Run `./stratumctl move-database` and paste the URL when asked, for example `postgresql://stratum:PASSWORD@db.example.net:5432/stratum?sslmode=require`. Percent-encode special characters in the password.

The command:

1. reads the installation key (from `.env`, or the state volume for older SQLite installs);
2. stops the API, worker, hub and updater, leaving the current database running;
3. creates the schema on the new database with the normal migrations, copies every table in batches, compares row counts and checks that the key still decrypts stored credentials;
4. only then saves the old `.env` as `.env.before-move`, points `DATABASE_URL` at the new database, stops the bundled PostgreSQL, restarts and runs `./stratumctl status`.

If any copy step fails, nothing is switched. Stratum restarts on the current database and the new database is emptied again. The old data is never changed. It stays in the `stratum_pgdata` volume or the SQLite file until you remove it.

To go back: `cp .env.before-move .env && docker compose up -d`. Samples collected after the move stay only in the new database.

When everything works, remove the old bundled database:

    docker compose --profile postgres rm -s -f db
    docker volume rm stratum_pgdata

Moving needs the source to be at the same migration level as the code. If it reports different migrations, start the current version once and retry. The target must be empty. A target with any tables is refused.

## Validation scope

CI checks bootstrap on a clean Ubuntu 24.04 container, starts the stack on a Linux Docker runner and verifies that repeated installation keeps the original settings. Test your target host, network and recovery procedure before cutover. Windows setup still needs a separate host rehearsal. For Kubernetes, see the [Helm chart](../README.md#kubernetes-and-helm-preview).
