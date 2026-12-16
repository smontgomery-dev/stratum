#!/bin/sh
# Install Stratum with Docker Compose.
#
#   curl -fsSL https://raw.githubusercontent.com/smontgomery-dev/stratum/main/install.sh | sh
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
#   --dir PATH          Install folder. Default /opt/stratum as root, else ~/stratum
#   --branch NAME       Branch to install and follow for updates. Default main
#   --no-admin          Do not prompt for the first administrator
#
# Running it again keeps the existing settings and data and restarts Stratum.
set -eu

REPO_URL=${STRATUM_REPO_URL:-https://github.com/smontgomery-dev/stratum.git}
BRANCH=main
DATABASE=postgres
NETWORKS=
NETWORKS_SET=
UPDATER=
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
        --dir) [ $# -ge 2 ] || fail "--dir needs a value"; DIR=$2; shift ;;
        --branch) [ $# -ge 2 ] || fail "--branch needs a value"; BRANCH=$2; shift ;;
        --no-admin) ADMIN= ;;
        -h|--help) say "Options: --sqlite --external-db --networks CIDRS --updater --dir PATH --branch NAME --no-admin"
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

step "Checking Docker"
command -v git >/dev/null 2>&1 || fail "Install git first"
command -v docker >/dev/null 2>&1 || fail "Install Docker Engine or Docker Desktop first: https://docs.docker.com/engine/install/"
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
    if [ -n "$UPDATER" ] && ! grep -q '^COMPOSE_PROFILES=.*updater' .env; then
        ./stratumctl set-profile updater on
    fi
else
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

    profiles=
    [ "$DATABASE" = postgres ] && profiles=postgres
    [ -n "$UPDATER" ] && profiles=${profiles:+$profiles,}updater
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

step "Building and starting Stratum (the first build takes a few minutes)"
docker compose up -d --build --wait --wait-timeout 300 ||
    fail "Stratum did not become healthy. See: cd $DIR && docker compose logs api"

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

step "Stratum is running"
say "Open http://127.0.0.1:${STRATUM_PORT:-8000} on this machine and sign in."
say "From another computer, tunnel first: ssh -L 8000:127.0.0.1:8000 $(id -un)@$(hostname)"
say "Before wider access, put it behind a TLS reverse proxy (see README)."
grep -q '^MANAGEMENT_CIDRS=.' .env || say "Set MANAGEMENT_CIDRS in $DIR/.env before adding switches, then run: docker compose up -d"
say "Folder: $DIR    Help: ./stratumctl help"
