# Install with one command

The installer sets up Stratum with Docker Compose on one host. It installs Git and Docker if they are missing, clones the code, writes generated secrets to `.env`, builds the images, starts everything with persistent volumes and asks for the first administrator password. It can also turn on the hub that [remote sites](connectors.md#one-line-site-install) connect to.

## Linux or macOS

    curl -fsSL https://raw.githubusercontent.com/smontgomery-dev/stratum/main/install.sh | sudo sh

Run as root (with `sudo`), it installs what is missing: Git with the system package manager (apt, dnf, yum, apk, zypper or pacman), and Docker Engine with the Compose plugin from get.docker.com, then enables the Docker service. If Docker 2.20.2 or later and Git are already there, it also runs without `sudo` for a user in the `docker` group. On macOS install Docker Desktop first.

Options go after `sh -s --`:

    curl -fsSL https://raw.githubusercontent.com/smontgomery-dev/stratum/main/install.sh | sudo sh -s -- --networks 10.20.0.0/16 --hub stratum.example.net

|Option|What it does|
|---|---|
|*(none)*|Bundled PostgreSQL 17 in its own volume. Recommended|
|`--sqlite`|SQLite in the state volume. Smallest install|
|`--external-db`|Your own PostgreSQL. Prompts for the URL without showing it. Or set `STRATUM_DATABASE_URL` first|
|`--networks CIDRS`|Management networks Stratum may poll, comma-separated. Prompted for if left out. Leave empty to set later|
|`--updater`|Also start the [in-app updater](updates.md). It controls Docker on this host|
|`--hub ADDRESS`|Turn on the connector hub for [remote sites](connectors.md#one-line-site-install) at this DNS name or IP. Prompted for if left out|
|`--no-hub`|Do not ask about remote sites|
|`--tunnel HOSTNAME`|Publish Stratum at `https://HOSTNAME` through [Cloudflare Tunnel](cloudflare-tunnel.md), with no open ports. Remote sites use the same hostname. Reads `CLOUDFLARE_TUNNEL_TOKEN` or asks. Prompted for if left out|
|`--no-tunnel`|Do not ask about Cloudflare Tunnel|
|`--dir PATH`|Install folder. Default `/opt/stratum` as root, otherwise `~/stratum`|
|`--branch NAME`|Branch to install and follow for updates. Default `main`|
|`--no-admin`|Skip the administrator prompt|

**While the repository is private**, the `curl` line cannot download the script. Clone with your own Git access instead. The installer uses the checkout it runs from:

    git clone https://github.com/smontgomery-dev/stratum.git ~/stratum && sudo sh ~/stratum/install.sh

## Windows

In PowerShell:

    irm https://raw.githubusercontent.com/smontgomery-dev/stratum/main/install.ps1 | iex

It installs Git and Docker Desktop with winget if they are missing, and starts Docker Desktop. A fresh Docker Desktop install may need a restart and one launch to accept its terms. Then run the same line again. Set options first in the same window, for example `$env:STRATUM_DB = 'external'` or `'sqlite'`, `$env:STRATUM_NETWORKS = '10.20.0.0/16'`, `$env:STRATUM_HUB = 'stratum.example.net'`, `$env:STRATUM_TUNNEL = 'stratum.example.net'` (Cloudflare Tunnel) or `$env:STRATUM_DIR = 'D:\stratum'`. The in-app updater needs a Linux host and is not offered on Windows. Update with `git pull` and `docker compose up -d --build`.

## What you get

|Item|Where|
|---|---|
|Code (a Git clone, as the updater requires)|The install folder|
|Settings and secrets|`.env` in the install folder, readable only by the installing user|
|Database and state|Docker volumes `stratum_pgdata` (bundled PostgreSQL) and `stratum_data`|
|Console|http://127.0.0.1:8000 on the host|

`.env` holds a random 48-character database password and `STRATUM_KEY`, the key that encrypts stored device credentials. Nothing secret is printed. **Back up `.env` together with the database.** Without the key, every device password must be entered again.

The console listens only on the host's loopback address. From another computer, use an SSH tunnel (`ssh -L 8000:127.0.0.1:8000 user@host`). For shared access, put Stratum behind a TLS reverse proxy, set `LOCAL_HTTP=0` and, if the proxy runs elsewhere, `STRATUM_LISTEN` to the address it reaches. Then run `docker compose up -d`.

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

## Limits

- One host. For Kubernetes, use the [Helm chart](../README.md#kubernetes-and-helm-preview).
- The installer and `move-database` have been tested with stub Docker commands and real SQLite and PostgreSQL databases, not yet on a real Docker host. Installing Docker and Git, and the winget path on Windows, have not been run on a real machine yet.
