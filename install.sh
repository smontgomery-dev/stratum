#!/bin/sh
# Install Stratum with Docker Compose, including Docker and Git when missing.
#
#   sudo sh stratum.run        (private release artifact)
#   sudo sh install.sh         (from a trusted checkout)
#
# Examples:
#
#   sudo sh stratum.run --join 10.20.40.21
#   sudo sh stratum.run --ha-bundle /secure/ha-secrets/a
#   sudo sh stratum.run --dependencies-only
#
#   --join ADDRESS      High availability instance: join the cluster through the
#                       running instance at this private address. Asks for the join
#                       code from Settings > Cluster (or reads STRATUM_JOIN_CODE)
#   --cluster           First instance of a new high availability cluster. Asks for
#                       the shared external PostgreSQL URL (or STRATUM_DATABASE_URL)
#   --standalone        A single server. Do not ask about clusters
#   --lab               Small single-host PostgreSQL lab, no public endpoints
#   --sqlite            SQLite in the state volume instead of bundled PostgreSQL
#   --external-db       Use your own PostgreSQL. Prompts for its URL, or reads
#                       STRATUM_DATABASE_URL from the environment
#   --networks CIDRS    Management networks Stratum may poll, comma-separated
#   --updater           Also start the in-app updater (controls Docker on this host)
#   --hub ADDRESS       Let remote sites connect on TCP 443 at this DNS name or IP
#   --no-hub            Do not ask about remote sites
#   --tunnel HOSTNAME   Publish Stratum at https://HOSTNAME through Cloudflare Tunnel.
#                       Remote sites use the same hostname. Reads the tunnel token
#                       from CLOUDFLARE_TUNNEL_TOKEN, or asks for it
#   --no-tunnel         Do not ask about Cloudflare Tunnel
#   --dir PATH          Install folder. Default /opt/stratum as root, else ~/stratum
#   --branch NAME       Branch to install and follow for updates. Default main
#   --no-admin          Do not prompt for the first administrator
#
# Running it again keeps the existing settings and data and restarts Stratum.
# From an existing checkout: ./stratumctl install [OPTIONS]. To update an
# installation, use ./stratumctl upgrade (backup, migrations, health, rollback).
set -eu

REPO_URL=${STRATUM_REPO_URL:-https://github.com/smontgomery-dev/stratum.git}
BRANCH=main
BUNDLE_COMMIT=
BUNDLE_HASH=
DEPS_ONLY=
LAB=
HA=
HA_BUNDLE=
HA_INIT=
CLUSTER=
JOIN=
STANDALONE=
BRANCH_SET=
DATABASE=postgres
NETWORKS=
NETWORKS_SET=
UPDATER=
HUB=
HUB_SET=
TUNNEL=
TUNNEL_SET=
ADMIN=1
DIR=

say() { printf '%s\n' "$*"; }
step() { printf '\n==> %s\n' "$*"; }
fail() { printf 'Error: %s\n' "$*" >&2; exit 1; }
tty_ok() { (exec </dev/tty) 2>/dev/null; }
ask() { # ask VAR "Question" -- reads from the terminal even when piped
    printf '%s ' "$2" >/dev/tty
    IFS= read -r "$1" </dev/tty || true
}
ask_secret() {
    printf '%s ' "$2" >/dev/tty
    stty -echo </dev/tty 2>/dev/null || true
    IFS= read -r "$1" </dev/tty || true
    stty echo </dev/tty 2>/dev/null || true
    printf '\n' >/dev/tty
}

while [ $# -gt 0 ]; do
    case $1 in
        --dependencies-only) DEPS_ONLY=1; HA=1 ;;
        --ha-bundle) [ $# -ge 2 ] && [ -d "$2" ] || fail "--ha-bundle needs this machine's private bundle directory"
            HA_BUNDLE=$(cd "$2" && pwd); HA=1; shift ;;
        --ha-init) HA=1; HA_INIT=1; shift; break ;;
        --join) [ $# -ge 2 ] || fail "--join needs the private address of a running instance"
            CLUSTER=join; JOIN=$2; shift ;;
        --cluster) CLUSTER=create ;;
        --standalone) STANDALONE=1 ;;
        --lab) LAB=1 ;;
        --sqlite) DATABASE=sqlite ;;
        --external-db) DATABASE=external ;;
        --networks) [ $# -ge 2 ] || fail "--networks needs a value"; NETWORKS=$2; NETWORKS_SET=1; shift ;;
        --updater) UPDATER=1 ;;
        --hub) [ $# -ge 2 ] || fail "--hub needs a value"; HUB=$2; HUB_SET=1; shift ;;
        --no-hub) HUB=; HUB_SET=1 ;;
        --tunnel) [ $# -ge 2 ] || fail "--tunnel needs a hostname"; TUNNEL=$2; TUNNEL_SET=1; shift ;;
        --no-tunnel) TUNNEL=; TUNNEL_SET=1 ;;
        --dir) [ $# -ge 2 ] || fail "--dir needs a value"; DIR=$2; shift ;;
        --branch) [ $# -ge 2 ] || fail "--branch needs a value"; BRANCH=$2; BRANCH_SET=1; shift ;;
        --no-admin) ADMIN= ;;
        -h|--help) say "Usage: sudo sh stratum.run [OPTIONS]"
                   say "  --lab                        4 GB test host with a local-only console"
                   say "  --dependencies-only          Install/check host tools only"
                   say "  --ha-init --nodes A,B,C ...  Generate private bundles from Settings > HA setup"
                   say "  --ha-bundle PATH             Install this machine's assigned services"
                   say "  --join ADDRESS               High availability instance: join a running cluster"
                   say "  --cluster                    First instance of a new high availability cluster"
                   say "  --standalone                 A single server, without asking about clusters"
                   say "Options: --sqlite --external-db --networks CIDRS --updater --hub ADDRESS --no-hub --tunnel HOSTNAME --no-tunnel --dir PATH --branch NAME --no-admin"
                   say "Details: https://github.com/smontgomery-dev/stratum/blob/main/docs/install.md"; exit 0 ;;
        *) fail "Unknown option $1 (see --help)" ;;
    esac
    shift
done
[ -n "${STRATUM_DATABASE_URL:-}" ] && DATABASE=external

if [ -n "$LAB" ]; then
    [ "$DATABASE" = postgres ] && [ -z "$HA$UPDATER$TUNNEL$HUB" ] ||
        fail "--lab uses the bundled PostgreSQL database without HA, updater, tunnel or hub"
    HUB_SET=1
    TUNNEL_SET=1
fi

# Run from inside a checkout ("sh install.sh") and that checkout is used.
if [ -z "$DIR" ]; then
    here=
    case $0 in */install.sh|install.sh) here=$(cd "$(dirname "$0")" && pwd) ;; esac
    if [ -z "$BUNDLE_COMMIT" ] && [ -n "$here" ] && [ -f "$here/compose.yaml" ] && [ -d "$here/.git" ]; then
        DIR=$here
    elif [ "$(id -u)" = 0 ]; then
        DIR=/opt/stratum
    else
        DIR=$HOME/stratum
    fi
fi

# How this server runs: on its own, or as one instance of a high availability
# cluster (up to five instances sharing one external PostgreSQL database).
if [ -z "$CLUSTER$HA$LAB$STANDALONE$DEPS_ONLY" ] && [ ! -f "$DIR/.env" ] && tty_ok; then
    say ""
    say "How should this server run?"
    say "  1) Standalone: one server with its own database (default)"
    say "  2) High availability instance: join an existing cluster with a join code"
    say "  3) First instance of a new high availability cluster (external PostgreSQL)"
    ask choice "Choose 1, 2 or 3 [1]:"
    case $choice in
        ''|1) ;;
        2) CLUSTER=join
           ask JOIN "Private address of a running instance of the cluster, such as 10.20.40.21:" ;;
        3) CLUSTER=create ;;
        *) fail "Choose 1, 2 or 3" ;;
    esac
fi
if [ -n "$CLUSTER" ]; then
    [ "$(uname -s)" = Linux ] || fail "A cluster instance needs Linux"
    [ -z "$HA$LAB$UPDATER$HUB_SET$TUNNEL_SET$NETWORKS_SET$STANDALONE" ] && [ "$DATABASE" != sqlite ] ||
        fail "Do not combine --join or --cluster with other installation options"
    if [ "$CLUSTER" = join ]; then
        case $JOIN in ''|*[!0-9.]*) fail "--join takes the running instance's private IPv4 address" ;; esac
    fi
    HA_CLUSTER=1
else
    HA_CLUSTER=
fi

if [ -n "$HA" ]; then
    [ "$(uname -s)" = Linux ] || fail "HA requires Linux"
    [ "$DATABASE" = postgres ] && [ -z "$UPDATER$HUB_SET$TUNNEL_SET$NETWORKS_SET" ] ||
        fail "Do not combine standalone settings with HA or dependency-only mode"
    [ -z "$HA_INIT" ] || [ -z "$HA_BUNDLE$DEPS_ONLY" ] || fail "Choose either bundle generation or installation"
    if [ -n "$HA_BUNDLE" ]; then
        [ -z "$DEPS_ONLY" ] && [ -s "$HA_BUNDLE/.env" ] && [ -s "$HA_BUNDLE/cluster-ca.pem" ] &&
            grep -Eq '^COMPOSE_FILE=compose\.(redundant|witness)\.yaml$' "$HA_BUNDLE/.env" || fail "Use a complete HA bundle generated for this host"
    fi
fi
if [ -n "$BUNDLE_COMMIT" ] && [ -n "$BRANCH_SET" ]; then fail "A packaged release already selects its branch"; fi
case $HUB in *[!A-Za-z0-9.-]*) fail "--hub takes a DNS name or IPv4 address, without https:// or a port" ;; esac
TUNNEL=$(printf '%s' "$TUNNEL" | sed 's#^https://##; s#/.*$##')
case $TUNNEL in *[!A-Za-z0-9.-]*) fail "--tunnel takes a DNS name such as stratum.example.net" ;; esac
[ -n "${CLOUDFLARE_TUNNEL_TOKEN:-}" ] && [ -z "$TUNNEL" ] && [ -z "$TUNNEL_SET" ] && fail "CLOUDFLARE_TUNNEL_TOKEN is set. Add --tunnel HOSTNAME"

# Install what is missing: Git, curl and Docker with the Compose plugin.
packages() {
    [ "$(id -u)" = 0 ] || fail "Missing $*. Run the installer with sudo so it can install them"
    if command -v apt-get >/dev/null 2>&1; then
        apt-get update -q >/dev/null && DEBIAN_FRONTEND=noninteractive apt-get install --no-remove -y -q "$@" >/dev/null
    elif command -v dnf >/dev/null 2>&1; then dnf install -y -q "$@"
    elif command -v yum >/dev/null 2>&1; then yum install -y -q "$@"
    elif command -v apk >/dev/null 2>&1; then apk add --no-cache -q "$@"
    elif command -v zypper >/dev/null 2>&1; then zypper -q install -y "$@"
    elif command -v pacman >/dev/null 2>&1; then pacman -S --noconfirm --needed "$@"
    else fail "Install $* first"
    fi
}
# Docker's signed apt repository handles new Debian/Ubuntu installations.
# Reuse an existing engine. Never remove a distro's runtime or existing volumes.
install_engine() {
    [ "$(uname -s)" = Linux ] || fail "Install Docker Desktop first on this platform"
    [ "$(id -u)" = 0 ] || fail "Docker is missing. Run this installer with sudo"
    ID=; VERSION_CODENAME=; UBUNTU_CODENAME=
    [ ! -r /etc/os-release ] || . /etc/os-release
    case "$ID" in
        ubuntu|debian)
            packages ca-certificates curl
            suite=${UBUNTU_CODENAME:-$VERSION_CODENAME}
            [ -n "$suite" ] || fail "Cannot determine the OS release"
            if ! grep -qs 'download.docker.com/linux/' /etc/apt/sources.list /etc/apt/sources.list.d/*.list /etc/apt/sources.list.d/*.sources; then
                install -d -m 0755 /etc/apt/keyrings
                curl -fsSL --retry 3 "https://download.docker.com/linux/$ID/gpg" -o "$scratch/docker.asc"
                install -m 0644 "$scratch/docker.asc" /etc/apt/keyrings/stratum-docker.asc
                printf '%s\n' "Types: deb" "URIs: https://download.docker.com/linux/$ID" \
                    "Suites: $suite" "Components: stable" "Architectures: $(dpkg --print-architecture)" \
                    "Signed-By: /etc/apt/keyrings/stratum-docker.asc" > "$scratch/docker.sources"
                install -m 0644 "$scratch/docker.sources" /etc/apt/sources.list.d/stratum-docker.sources
            fi
            apt-get update -q >/dev/null
            DEBIAN_FRONTEND=noninteractive apt-get install -y -q --no-remove \
                docker-ce docker-ce-cli containerd.io docker-buildx-plugin docker-compose-plugin >/dev/null ;;
        alpine) packages docker docker-cli-compose docker-cli-buildx ;;
        rhel|centos|fedora|rocky|almalinux)
            distro=$ID
            case "$ID" in rocky|almalinux) distro=rhel ;; esac
            curl -fsSL --retry 3 "https://download.docker.com/linux/$distro/docker-ce.repo" -o "$scratch/docker-ce.repo"
            install -m 0644 "$scratch/docker-ce.repo" /etc/yum.repos.d/docker-ce.repo
            packages docker-ce docker-ce-cli containerd.io docker-buildx-plugin docker-compose-plugin ;;
        *) fail "Automatic engine setup supports Debian, Ubuntu, RHEL derivatives, Fedora and Alpine. Install Docker Engine on this distribution and retry." ;;
    esac
}

# A distro engine may be missing its CLI plugins. Verify pinned release files
# before installing in Docker's system-wide, non-package-managed plugin directory.
plugin() {
    [ "$(id -u)" = 0 ] && [ "$(uname -s)" = Linux ] ||
        fail "Docker $1 needs installation or an update. Run with sudo on Linux"
    case "$(uname -m)" in
        x86_64|amd64) arch=amd64; compose_arch=x86_64 ;;
        aarch64|arm64) arch=arm64; compose_arch=aarch64 ;;
        *) fail "Install Docker $1 for this architecture and retry" ;;
    esac
    case "$1-$arch" in
        compose-amd64) sum=cf2713394ca63900da5d00e0be12045634cea93a504e1ab2f2ae24eed7f2d359 ;;
        compose-arm64) sum=e169103deb35aa6633a78eca0a2a0658275d573dd689a33c839c71badfa00cce ;;
        buildx-amd64) sum=903090816da68f8bc1a2ff5346dd163a5adacfce4548d003c75df42cd47a9bf4 ;;
        buildx-arm64) sum=05c88e0f9152825e609a1cdb391faf14d5f94d23d071eaecb87bae69d98da8b8 ;;
    esac
    case "$1" in
        compose) asset="compose/releases/download/v5.8.1/docker-compose-linux-$compose_arch" ;;
        buildx) asset="buildx/releases/download/v0.39.1/buildx-v0.39.1.linux-$arch" ;;
    esac
    say "Installing verified Docker $1 plugin"
    curl -fsSL --retry 3 "https://github.com/docker/$asset" -o "$scratch/plugin"
    printf '%s  %s\n' "$sum" "$scratch/plugin" | sha256sum -c - >/dev/null || fail "Invalid $1 checksum"
    install -d -m 0755 /usr/local/lib/docker/cli-plugins
    install -m 0755 "$scratch/plugin" "/usr/local/lib/docker/cli-plugins/docker-$1"
}

compose_ok() {
    version=$(docker compose version --short 2>/dev/null | sed 's/^v//') || return 1
    printf '%s\n' "$version" | awk -F. -v ha="$HA$HA_CLUSTER" '
        !/^[0-9]+\.[0-9]+/ {exit 1}
        {exit !($1+0>2 || ($1+0==2 && (ha ? $2+0>=40 : ($2+0>20 || ($2+0==20 && $3+0>=2)))))}'
}

scratch=$(mktemp -d)
scratch=$(cd "$scratch" && pwd)
pending_env=
cleanup() {
    [ -z "$pending_env" ] || rm -f "$pending_env"
    rm -f "$scratch/docker.asc" "$scratch/docker.sources" "$scratch/docker-ce.repo" "$scratch/plugin" "$scratch/release.pack"
    rmdir "$scratch" 2>/dev/null || :
}
trap cleanup EXIT
trap 'exit 1' HUP INT TERM

if [ -n "$BUNDLE_COMMIT" ]; then
    sed '1,/^# STRATUM_PACK$/d' "$0" | base64 -d > "$scratch/release.pack" || fail "Incomplete release file"
    printf '%s  %s\n' "$BUNDLE_HASH" "$scratch/release.pack" | sha256sum -c - >/dev/null || fail "Damaged release file"
fi
step "Checking host dependencies"
if [ "$(uname -s)" = Linux ]; then
    if [ "$(id -u)" = 0 ] && { ! command -v curl >/dev/null 2>&1 || [ ! -d /etc/ssl/certs ]; }; then packages ca-certificates curl; fi
    if [ -n "$HA" ] && ! command -v cmp >/dev/null 2>&1; then packages diffutils; fi
    if [ -n "$HA$HA_CLUSTER" ] && ! command -v ip >/dev/null 2>&1; then
        if command -v apt-get >/dev/null 2>&1 || command -v apk >/dev/null 2>&1; then packages iproute2; else packages iproute; fi
    fi
fi
command -v git >/dev/null 2>&1 || packages git
command -v docker >/dev/null 2>&1 || install_engine
if ! compose_ok; then
    if [ -n "$version" ] && { [ "$(id -u)" != 0 ] || [ "$(uname -s)" != Linux ]; }; then
        minimum=2.20.2
        [ -z "$HA$HA_CLUSTER" ] || minimum=2.40.0
        fail "Docker Compose $version is too old. Install $minimum or later, or rerun with sudo on Linux"
    fi
    plugin compose
    compose_ok || fail "An old Docker Compose plugin is taking priority. Check your Docker CLI plugin paths"
fi
say "Docker Compose $version"
if ! docker buildx version >/dev/null 2>&1; then
    plugin buildx
    docker buildx version >/dev/null || fail "Docker Buildx is unavailable"
fi
if [ "$(id -u)" = 0 ] && ! docker info >/dev/null 2>&1; then
    if [ -d /run/systemd/system ] && command -v systemctl >/dev/null 2>&1; then
        systemctl enable --now docker >/dev/null
    elif command -v rc-update >/dev/null 2>&1 && [ -d /run/openrc ]; then
        rc-update add docker default >/dev/null
        service docker start >/dev/null
    fi
fi
if [ -n "$DEPS_ONLY" ]; then
    say "Host tools installed. The application and database were not started."
    exit 0
fi
docker info >/dev/null 2>&1 || fail "Cannot access Docker Engine. Check service status and permissions, or use sudo"

step "Getting Stratum into $DIR"
if [ -d "$DIR/.git" ]; then
    if [ -n "$BUNDLE_COMMIT" ]; then
        [ "$(git -C "$DIR" rev-parse HEAD)" = "$BUNDLE_COMMIT" ] ||
            fail "A different release is installed in $DIR. Use ./stratumctl upgrade there"
    elif [ -z "$BRANCH_SET" ]; then
        current=$(git -C "$DIR" branch --show-current 2>/dev/null || true)
        [ -z "$current" ] || BRANCH=$current
    fi
    say "Using the existing checkout"
elif [ -e "$DIR" ] && [ -n "$(ls -A "$DIR" 2>/dev/null)" ]; then
    fail "$DIR exists and is not a Stratum checkout. Choose another folder with --dir"
else
    mkdir -p "$(dirname "$DIR")"
    if [ -n "$BUNDLE_COMMIT" ]; then
        git init -q "$DIR"
        printf '%s\n' "$BUNDLE_COMMIT" > "$DIR/.git/shallow"
        git -C "$DIR" index-pack --stdin < "$scratch/release.pack" >/dev/null
        git -C "$DIR" checkout -q -b "$BRANCH" "$BUNDLE_COMMIT"
        git -C "$DIR" remote add origin https://github.com/smontgomery-dev/stratum.git
    else
        git clone --quiet --branch "$BRANCH" "$REPO_URL" "$DIR" ||
            fail "Could not clone the repository. Use the private stratum.run artifact or run sh install.sh inside a checkout"
    fi
fi
cd "$DIR"
if [ -n "$HA_INIT" ]; then
    [ ! -e .env ] || fail "Generate HA bundles in a fresh directory with --dir"
    ./stratumctl ha-init "$@"
    say "Keep $DIR/ha-secrets private. Run the same installer with --ha-bundle PATH on each host."
    exit 0
fi
if [ -n "$HA_BUNDLE" ]; then
    address=$(sed -n 's/^HA_BIND=//p' "$HA_BUNDLE/.env")
    ip -o -4 addr show | awk '{split($4,a,"/");print a[1]}' | grep -Fxq "$address" ||
        fail "This host does not own its assigned address. Check the bundle."
    for file in .env cluster-ca.pem; do
        if [ -e "$file" ] && ! cmp -s "$HA_BUNDLE/$file" "$file"; then
            fail "Existing $file differs. Use the original bundle or a fresh directory"
        fi
    done
    if [ ! -e .env ]; then
        for volume in stratum-pair_pg stratum-pair_votes stratum-witness_votes; do
            if docker volume inspect "$volume" >/dev/null 2>&1; then
                fail "Found a previous cluster volume. Recover its original settings before starting"
            fi
        done
    fi
    [ -e cluster-ca.pem ] || install -m 0644 "$HA_BUNDLE/cluster-ca.pem" cluster-ca.pem
    [ -e .env ] || install -m 0600 "$HA_BUNDLE/.env" .env
    ./stratumctl ha-start
    if [ -n "$ADMIN" ] && grep -q '^STRATUM_HA_NODE=node-a$' .env; then
        say "Once all hosts are running, create the first administrator on A with: cd $DIR && sudo ./stratumctl admin"
    fi
    exit 0
fi
if [ -n "$CLUSTER" ]; then
    if [ "$CLUSTER" = join ]; then
        ./stratumctl cluster join "$JOIN"
    else
        ./stratumctl cluster create
        if [ -n "$ADMIN" ] && tty_ok && ! docker compose exec -T node python -c "import db, sys; c = db.engine.connect(); sys.exit(0 if db.run(c, 'SELECT 1 FROM users LIMIT 1').first() else 1)" >/dev/null 2>&1; then
            step "Creating the first administrator, admin"
            docker compose exec node python db.py admin admin </dev/tty
        fi
    fi
    step "This instance is running"
    say "Health for the load balancer: http://$(sed -n 's/^HA_BIND=//p' .env):8090/ready"
    say "Cluster: ./stratumctl cluster status    Add an instance: ./stratumctl cluster add"
    say "Load balancer, firewall and Cloudflare settings: docs/ha.md"
    exit 0
fi
if [ -f .env ] && grep -Eq '^COMPOSE_FILE=.*compose\.(ha|ha-edge|redundant|witness|fleet|cluster)\.yaml' .env; then
    fail "This checkout uses a different deployment preset. Use its original installation command"
fi

random_hex() { od -An -tx1 -N"$1" /dev/urandom | tr -d ' \n'; }
# A Fernet key is 32 random bytes in URL-safe base64.
fernet_key() { head -c 32 /dev/urandom | base64 | tr -d '\n' | tr '+/' '-_'; }

if [ -f .env ] && grep -Fxq 'COMPOSE_FILE=compose.yaml:compose.lab.yaml' .env; then
    LAB=1
elif [ -f .env ] && [ -n "$LAB" ]; then
    fail "--lab is for a fresh installation. Existing settings have been left in place"
fi
if [ -n "$LAB" ]; then
    [ -f compose.lab.yaml ] || fail "The lab Compose file is missing from this checkout"
    export COMPOSE_PARALLEL_LIMIT=1
    say "Lab preset: local console, PostgreSQL, two concurrent polls and rotated logs"
fi

if [ -f .env ]; then
    step "Keeping the existing settings in .env"
    if [ "$DATABASE" = external ] || [ "$DATABASE" = sqlite ]; then
        say "The database option was ignored. To move the data later, run: ./stratumctl move-database"
    fi
    if [ -n "$HUB" ] && [ -z "$TUNNEL" ]; then
        ./stratumctl set-hub "$HUB"
    fi
else
    # A new .env has a new database password and key. Volumes left by an earlier
    # installation would make the database refuse it, or hide data that the key
    # can no longer decrypt.
    left=
    for volume in stratum_data stratum_pgdata; do
        docker volume inspect "$volume" >/dev/null 2>&1 && left="$left $volume"
    done
    if [ -n "$left" ]; then
        say "Docker volumes from an earlier Stratum installation exist:$left"
        say "To keep that data, copy its .env (with STRATUM_KEY and the database password) into $DIR and run this again."
        say "To start over and delete that data for good: docker volume rm$left"
        fail "Stopped before writing any settings"
    fi
    step "Writing settings and secrets to .env"
    url=
    if [ "$DATABASE" = external ]; then
        url=${STRATUM_DATABASE_URL:-}
        if [ -z "$url" ]; then
            tty_ok || fail "Set STRATUM_DATABASE_URL, or run the installer in a terminal"
            say "Enter the PostgreSQL URL, such as postgresql://stratum:PASSWORD@db.example.net:5432/stratum?sslmode=require"
            say "Use an empty database. The host must be reachable from containers, so not localhost."
            ask_secret url "PostgreSQL URL (hidden):"
        fi
        case $url in
            postgres://*|postgresql://*|postgresql+psycopg://*) ;;
            *) fail "The URL must start with postgresql://" ;;
        esac
        case $url in *"'"*|*'
'*) fail "Percent-encode quotes in the URL" ;; esac
        url=$(printf '%s' "$url" | sed 's#^postgres://#postgresql://#; s#^postgresql://#postgresql+psycopg://#')
    fi
    if [ -z "$NETWORKS_SET" ] && tty_ok; then
        ask NETWORKS "Management networks Stratum may poll, such as 10.20.0.0/16 (Enter to set later):"
    fi
    case $NETWORKS in *[!0-9./,\ ]*) fail "Networks must be IPv4 CIDRs separated by commas" ;; esac
    NETWORKS=$(printf '%s' "$NETWORKS" | tr -d ' ')
    if [ -z "$TUNNEL_SET" ] && tty_ok; then
        say "Stratum can be published on the internet at https://HOSTNAME through Cloudflare Tunnel,"
        say "without opening ports. Remote sites then connect to the same hostname."
        ask TUNNEL "Public hostname, such as stratum.example.net (Enter to skip):"
        TUNNEL=$(printf '%s' "$TUNNEL" | sed 's#^https://##; s#/.*$##')
        case $TUNNEL in *[!A-Za-z0-9.-]*) fail "Use a DNS name such as stratum.example.net" ;; esac
    fi
    if [ -n "$TUNNEL" ]; then
        HUB=$TUNNEL
    elif [ -z "$HUB_SET" ] && tty_ok; then
        say "Remote sites can run a small connector that dials this server on TCP 443."
        ask HUB "Address sites use to reach this server, such as stratum.example.net (Enter to skip):"
        case $HUB in *[!A-Za-z0-9.-]*) fail "Use a DNS name or IPv4 address, without https:// or a port" ;; esac
    fi

    profiles=
    [ "$DATABASE" = postgres ] && profiles=postgres
    [ -n "$HUB" ] && [ -z "$TUNNEL" ] && profiles=${profiles:+$profiles,}connectors
    password=$(random_hex 24)
    # A directory's default ACL can override umask. Create with mode 0600
    # before writing any secret and publish without replacing another install.
    pending_env=$(mktemp ./.env.tmp.XXXXXXXX)
    {
        say "# Stratum settings from install.sh, $(date -u +%Y-%m-%d)."
        say "# Keep this file private and back it up. It holds the database password"
        say "# and STRATUM_KEY, which decrypts stored device credentials. Losing the key"
        say "# means re-entering every device password."
        say "COMPOSE_PROJECT_NAME=stratum"
        say "COMPOSE_PROFILES=$profiles"
        if [ -n "$LAB" ]; then
            say "COMPOSE_FILE=compose.yaml:compose.lab.yaml"
            say "COMPOSE_PARALLEL_LIMIT=1"
            say "STRATUM_POLL_CONCURRENCY=2"
        fi
        say "STRATUM_DIR=$DIR"
        say "STRATUM_UPDATE_BRANCH=$BRANCH"
        say "MANAGEMENT_CIDRS=$NETWORKS"
        say "CONNECTOR_HOST=$HUB"
        say "STRATUM_KEY='$(fernet_key)'"
        case $DATABASE in
            postgres)
                say "POSTGRES_PASSWORD='$password'"
                say "DATABASE_URL='postgresql+psycopg://stratum:$password@db:5432/stratum'" ;;
            external) say "DATABASE_URL='$url'" ;;
            sqlite) say "DATABASE_URL=sqlite:////state/stratum.db" ;;
        esac
    } > "$pending_env"
    ln "$pending_env" .env || fail "Could not publish .env. Check for another installation"
    rm -f "$pending_env"
    pending_env=
    say "Saved $DIR/.env (readable only by you)"
fi

if [ -n "$TUNNEL" ]; then
    step "Publishing through Cloudflare Tunnel at https://$TUNNEL"
    if [ -z "${CLOUDFLARE_TUNNEL_TOKEN:-}" ] && ! grep -q '^CLOUDFLARE_TUNNEL_TOKEN=.' .env; then
        tty_ok || fail "Set CLOUDFLARE_TUNNEL_TOKEN, or run the installer in a terminal"
    fi
    ./stratumctl set-tunnel "$TUNNEL" --no-start
fi

step "Checking prerequisites"
./stratumctl doctor || fail "Fix the failed checks above, then run the installer again. Settings in .env are kept"

step "Building and starting Stratum (the first build takes a few minutes)"
docker compose up -d --build --wait --wait-timeout 300 ||
    fail "Stratum did not become healthy. See: cd $DIR && docker compose logs api"

# The updater starts after the core services, so a failed updater build cannot
# block Stratum itself. stratumctl leaves it off if it does not start.
if [ -n "$UPDATER" ] && ! grep -q '^COMPOSE_PROFILES=.*updater' .env; then
    step "Starting the in-app updater"
    if [ -n "$TUNNEL" ] || grep -q '^STRATUM_PUBLIC_URL=https://' .env; then
        say "Warning: the updater controls Docker (root on this host) and keeps running."
        say "On an internet-facing server prefer: sudo ./stratumctl upgrade, and ./stratumctl updates off"
    fi
    ./stratumctl set-profile updater on ||
        say "Stratum is running without the updater. Try again later with: ./stratumctl set-profile updater on"
fi

if [ -n "$ADMIN" ]; then
    if docker compose exec -T api python -c "import db, sys; c = db.engine.connect(); sys.exit(0 if db.run(c, 'SELECT 1 FROM users LIMIT 1').first() else 1)" >/dev/null 2>&1; then
        say "An account already exists. To add or reset one, run: ./stratumctl admin NAME"
    elif tty_ok; then
        step "Creating the first administrator, admin"
        docker compose exec api python db.py admin admin </dev/tty
    else
        say "Create the first administrator with: cd $DIR && ./stratumctl admin"
    fi
fi

if [ -n "$TUNNEL" ]; then
    step "Checking Cloudflare Tunnel"
    ./stratumctl tunnel check ||
        fail "Stratum runs on this machine, but Cloudflare Tunnel did not stay up. Fix the token, then run: cd $DIR && ./stratumctl set-tunnel $TUNNEL"
fi

step "Stratum is running"
public=$(sed -n 's/^STRATUM_PUBLIC_URL=//p' .env | tail -n 1)
if [ -n "$public" ] && grep -q '^COMPOSE_PROFILES=.*tunnel' .env; then
    say "Open $public and sign in. Accounts set up two-step sign-in (an authenticator app) first."
    say "Remote sites: copy the install command from Sites > Connectors. They connect to $public too."
    say "Cloudflare: the tunnel's public hostname must point to http://api:8000 (see docs/cloudflare-tunnel.md)."
elif grep -Fxq 'STRATUM_LISTEN=0.0.0.0' .env; then
    port=$(sed -n 's/^STRATUM_PORT=//p' .env | tail -n 1)
    say "Open http://$(hostname):${port:-8000} or use the server IP. HTTP is unencrypted."
else
    say "Open http://127.0.0.1:${STRATUM_PORT:-8000} on this machine and sign in."
    login=${SUDO_USER:-$(id -un)}
    say "From another computer, tunnel first: ssh -N -L 8000:127.0.0.1:${STRATUM_PORT:-8000} $login@$(hostname)"
    say "Trusted lab network only: cd $DIR && sudo ./stratumctl set-listen all"
    say "Before wider access, use --tunnel HOSTNAME (Cloudflare Tunnel) or a TLS reverse proxy (see README)."
fi
if grep -q '^CONNECTOR_HOST=.' .env && ! grep -q '^CONNECTOR_TUNNEL=1' .env; then
    say "Remote sites: allow TCP 443 to this server, then copy the install command from Sites > Connectors."
fi
grep -q '^MANAGEMENT_CIDRS=.' .env || say "Set MANAGEMENT_CIDRS in $DIR/.env before adding switches, then run: docker compose up -d"
say "Backups: ./stratumctl backup schedule on    Upgrades: ./stratumctl upgrade"
say "Folder: $DIR    Help: ./stratumctl help"
