#!/bin/sh
# Install Stratum with Docker Compose, including Docker and Git when missing.
#
#   curl -fsSL https://raw.githubusercontent.com/smontgomery-dev/stratum/main/install.sh | sudo sh
#
# Pass options after "sh -s --", for example:
#
#   curl -fsSL .../install.sh | sh -s -- --external-db --networks 10.20.0.0/16
#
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
        --sqlite) DATABASE=sqlite ;;
        --external-db) DATABASE=external ;;
        --networks) [ $# -ge 2 ] || fail "--networks needs a value"; NETWORKS=$2; NETWORKS_SET=1; shift ;;
        --updater) UPDATER=1 ;;
        --hub) [ $# -ge 2 ] || fail "--hub needs a value"; HUB=$2; HUB_SET=1; shift ;;
        --no-hub) HUB=; HUB_SET=1 ;;
        --tunnel) [ $# -ge 2 ] || fail "--tunnel needs a hostname"; TUNNEL=$2; TUNNEL_SET=1; shift ;;
        --no-tunnel) TUNNEL=; TUNNEL_SET=1 ;;
        --dir) [ $# -ge 2 ] || fail "--dir needs a value"; DIR=$2; shift ;;
        --branch) [ $# -ge 2 ] || fail "--branch needs a value"; BRANCH=$2; shift ;;
        --no-admin) ADMIN= ;;
        -h|--help) say "Options: --sqlite --external-db --networks CIDRS --updater --hub ADDRESS --no-hub --tunnel HOSTNAME --no-tunnel --dir PATH --branch NAME --no-admin"
                   say "Details: https://github.com/smontgomery-dev/stratum/blob/main/docs/install.md"; exit 0 ;;
        *) fail "Unknown option $1 (see --help)" ;;
    esac
    shift
done
[ -n "${STRATUM_DATABASE_URL:-}" ] && DATABASE=external

# Run from inside a checkout ("sh install.sh") and that checkout is used.
if [ -z "$DIR" ]; then
    here=
    case $0 in */install.sh|install.sh) here=$(cd "$(dirname "$0")" && pwd) ;; esac
    if [ -n "$here" ] && [ -f "$here/compose.yaml" ] && [ -d "$here/.git" ]; then
        DIR=$here
    elif [ "$(id -u)" = 0 ]; then
        DIR=/opt/stratum
    else
        DIR=$HOME/stratum
    fi
fi

case $HUB in *[!A-Za-z0-9.-]*) fail "--hub takes a DNS name or IPv4 address, without https:// or a port" ;; esac
TUNNEL=$(printf '%s' "$TUNNEL" | sed 's#^https://##; s#/.*$##')
case $TUNNEL in *[!A-Za-z0-9.-]*) fail "--tunnel takes a DNS name such as stratum.example.net" ;; esac
[ -n "${CLOUDFLARE_TUNNEL_TOKEN:-}" ] && [ -z "$TUNNEL" ] && [ -z "$TUNNEL_SET" ] && fail "CLOUDFLARE_TUNNEL_TOKEN is set. Add --tunnel HOSTNAME"

# Install what is missing: Git, curl and Docker with the Compose plugin.
packages() {
    [ "$(id -u)" = 0 ] || fail "Missing $*. Run the installer with sudo so it can install them"
    if command -v apt-get >/dev/null 2>&1; then
        apt-get update -q >/dev/null && DEBIAN_FRONTEND=noninteractive apt-get install -y -q "$@" >/dev/null
    elif command -v dnf >/dev/null 2>&1; then dnf install -y -q "$@"
    elif command -v yum >/dev/null 2>&1; then yum install -y -q "$@"
    elif command -v apk >/dev/null 2>&1; then apk add --no-cache -q "$@"
    elif command -v zypper >/dev/null 2>&1; then zypper -q install -y "$@"
    elif command -v pacman >/dev/null 2>&1; then pacman -S --noconfirm --needed "$@"
    else fail "Install $* first"
    fi
}
step "Checking Git and Docker"
command -v git >/dev/null 2>&1 || { say "Installing Git"; packages git; }
if ! command -v docker >/dev/null 2>&1; then
    [ "$(uname -s)" = Linux ] || fail "Install Docker Desktop first: https://docs.docker.com/desktop/"
    command -v curl >/dev/null 2>&1 || packages curl
    [ "$(id -u)" = 0 ] || fail "Docker is missing. Run the installer with sudo so it can install it"
    say "Installing Docker Engine (get.docker.com)"
    if command -v apk >/dev/null 2>&1; then
        packages docker docker-cli-compose && rc-update add docker default >/dev/null 2>&1 && service docker start >/dev/null 2>&1
    else
        curl -fsSL https://get.docker.com | sh >/dev/null || fail "Could not install Docker. Install it, then run this again"
    fi
fi
if command -v systemctl >/dev/null 2>&1 && [ "$(id -u)" = 0 ]; then
    systemctl enable --now docker >/dev/null 2>&1 || true
fi
docker info >/dev/null 2>&1 || fail "Docker is not running, or this user cannot use it. Start Docker, or run with sudo"
version=$(docker compose version --short 2>/dev/null | sed 's/^v//') || true
[ -n "$version" ] || fail "Install the Docker Compose plugin (docker compose)"
# Optional depends_on needs Compose 2.20.2 or later.
major=$(echo "$version" | cut -d. -f1); minor=$(echo "$version" | cut -d. -f2); patch=$(echo "$version" | cut -d. -f3 | sed 's/[^0-9].*//')
if [ "${major:-0}" -lt 2 ] || { [ "$major" -eq 2 ] && { [ "${minor:-0}" -lt 20 ] || { [ "$minor" -eq 20 ] && [ "${patch:-0}" -lt 2 ]; }; }; }; then
    fail "Docker Compose $version is too old. Update to 2.20.2 or later"
fi
say "Docker Compose $version"

step "Getting Stratum into $DIR"
if [ -d "$DIR/.git" ]; then
    say "Using the existing checkout"
elif [ -e "$DIR" ] && [ -n "$(ls -A "$DIR" 2>/dev/null)" ]; then
    fail "$DIR exists and is not a Stratum checkout. Choose another folder with --dir"
else
    mkdir -p "$(dirname "$DIR")"
    git clone --quiet --branch "$BRANCH" "$REPO_URL" "$DIR" ||
        fail "Could not clone $REPO_URL. For a private repository, clone it yourself and run: sh install.sh"
fi
cd "$DIR"

random_hex() { od -An -tx1 -N"$1" /dev/urandom | tr -d ' \n'; }
# A Fernet key is 32 random bytes in URL-safe base64.
fernet_key() { head -c 32 /dev/urandom | base64 | tr -d '\n' | tr '+/' '-_'; }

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
    old=$(umask); umask 077
    {
        say "# Stratum settings from install.sh, $(date -u +%Y-%m-%d)."
        say "# Keep this file private and back it up. It holds the database password"
        say "# and STRATUM_KEY, which decrypts stored device credentials. Losing the key"
        say "# means re-entering every device password."
        say "COMPOSE_PROJECT_NAME=stratum"
        say "COMPOSE_PROFILES=$profiles"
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
    } > .env
    umask "$old"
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
else
    say "Open http://127.0.0.1:${STRATUM_PORT:-8000} on this machine and sign in."
    say "From another computer, tunnel first: ssh -L 8000:127.0.0.1:8000 $(id -un)@$(hostname)"
    say "Before wider access, use --tunnel HOSTNAME (Cloudflare Tunnel) or a TLS reverse proxy (see README)."
fi
if grep -q '^CONNECTOR_HOST=.' .env && ! grep -q '^CONNECTOR_TUNNEL=1' .env; then
    say "Remote sites: allow TCP 443 to this server, then copy the install command from Sites > Connectors."
fi
grep -q '^MANAGEMENT_CIDRS=.' .env || say "Set MANAGEMENT_CIDRS in $DIR/.env before adding switches, then run: docker compose up -d"
say "Backups: ./stratumctl backup schedule on    Upgrades: ./stratumctl upgrade"
say "Folder: $DIR    Help: ./stratumctl help"
