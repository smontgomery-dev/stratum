#!/bin/sh
# Stratum site connector for Linux and Raspberry Pi.
#
# Your Stratum hub serves this script. In Sites > Connectors create a setup code,
# then paste one line on the site computer. It asks for the code and does the rest.
#
#   Directly on Linux, as a system service (x86-64 and arm64, needs systemd):
#     wget -qO- https://HUB/stratum/site/linux.sh | sudo sh
#   In Docker (x86-64, arm64 and armv7; Docker is installed if it is missing):
#     wget -qO- https://HUB/stratum/site/docker.sh | sudo sh
#
# No wget? "curl -fsSL URL | sudo sh" does the same. install.sh at the same address
# is this script without a choice made: it keeps the kind of install this computer
# has, and takes --linux or --docker for a new one (Docker when neither is given).
#
#   sudo sh install.sh [--linux|--docker]         asks for the setup code
#   sudo sh install.sh [--linux|--docker] HUB TOKEN    the one-line command with the code in it
#   sudo sh /opt/stratum-site/install.sh          rebuild with the hub's current version
#   sudo sh install.sh --help
#
# Afterwards the command "stratum-site" on this computer shows the status and the
# logs, checks the connection, updates and uninstalls. Everything this script does
# is written with times to /var/log/stratum-site-install.log (STRATUM_SITE_LOG).
#
# The setup code is read from the terminal, so it is not in the shell history, the
# process list or the log. STRATUM_SETUP_CODE=... gives it to an unattended install.
#
# What it installs. Both kinds: curl, tar, iproute2 when missing. Linux service:
# its own Python 3.12 and the pinned packages in /opt/stratum-site (through uv,
# checked by SHA-256), a system user "stratum-site" and the service "stratum-site".
# Docker: Docker Engine and Compose when missing, and the image it builds here.
# It pairs with a key made on this host, starts the connector and waits for it to
# connect. It dials out to the hub on TCP 443. If ufw or firewalld is active, it
# allows syslog (UDP 514) from this site's management networks only
# (site-firewall.sh). STRATUM_SYSLOG_FROM=10.1.0.0/16,... chooses other networks.
# STRATUM_SYSLOG_PORT=5514 and STRATUM_TRAP_PORT=5162 choose other UDP ports, for
# a host where another program holds 514 or 162. Devices must send to them.
#
# STRATUM_CAPTURE=1 lets Stratum administrators capture packets on this host's network
# cards (Troubleshooting > Packet capture). In Docker it starts a second, small
# container that may read network traffic; the Linux service gets that one right
# itself. STRATUM_CAPTURE=0 takes it back. The choice is kept for later runs.
#
# Behind a Cloudflare Access policy, pass a service token:
#   sudo CF_ACCESS_CLIENT_ID=... CF_ACCESS_CLIENT_SECRET=... sh install.sh
set -eu
umask 022

# Everything runs inside main, called on the last line: a download that stops
# half way runs nothing.
main() {
# useradd, runuser and ss live in sbin, which "su" without a login leaves out.
PATH=$PATH:/usr/local/sbin:/usr/sbin:/sbin
export PATH
BUNDLE_SHA256=@BUNDLE_SHA256@
HUB_PIN='@HUB_PIN@'
# This hub's name and the SHA-256 of its certificate authority, for a run that
# asks for the setup code. Both are public. Empty in a copy the hub did not serve.
HUB_DEFAULT='@HUB@'
CA_PIN='@CA_PIN@'
case $HUB_DEFAULT in @*) HUB_DEFAULT= ;; esac
case $CA_PIN in @*) CA_PIN= ;; esac
# linux or docker in the copies the hub serves as linux.sh and docker.sh.
MODE_DEFAULT='@MODE@'
case $MODE_DEFAULT in linux|docker) ;; *) MODE_DEFAULT= ;; esac
# The public key this Stratum server signs updates with.
RELEASE_KEY='@RELEASE_KEY@'
# tls: the hub answers on TCP 443 itself. tunnel: through Cloudflare Tunnel.
TRANSPORT=@TRANSPORT@
DIR=${STRATUM_SITE_DIR:-/opt/stratum-site}
IMAGE=stratum-site-connector
SECRETS=connector-secrets/site
# The Linux service: its name, its user and what it may write.
SERVICE=stratum-site
RUN_USER=${STRATUM_SITE_USER:-stratum-site}
STATE=${STRATUM_SITE_STATE:-/var/lib/stratum-site}
UNITS=${STRATUM_SITE_UNITS:-/etc/systemd/system}
HELPER=${STRATUM_SITE_HELPER:-/usr/local/bin/stratum-site}
# uv builds the service's Python. One pinned release, checked before it runs.
UV_VERSION=0.14.0
UV_X86_64=faea6f7a44be208b108a0356a889cad02491e558920276c8622cf8c9d2caca08
UV_AARCH64=b2e6fd5c9810c7a510850c23d53b673c46c38cbdf88c20c20a4e2f2fcc6c699c
PYTHON_VERSION=3.12

# ---------------------------------------------------------------- what is said
# Every line goes to the screen and, with the time, to the log. Output of the
# programs this script runs goes to the log only, and its end is shown when one fails.
LOG=${STRATUM_SITE_LOG:-/var/log/stratum-site-install.log}
{ : >> "$LOG"; } 2>/dev/null || LOG=/dev/null
[ "$LOG" = /dev/null ] || chmod 600 "$LOG" 2>/dev/null || true
LOGGED=1
[ "$LOG" != /dev/null ] || LOGGED=
STEP=0
STEPS=6
NOW=starting
stamp() { date '+%Y-%m-%d %H:%M:%S' 2>/dev/null || true; }
note() { printf '%s  %s\n' "$(stamp)" "$*" >> "$LOG" 2>/dev/null || true; }
say() { printf '%s\n' "$*"; note "$*"; }
# For lines written to a file: never to the log, which may not hold settings.
line() { printf '%s\n' "$*"; }
step() {
    STEP=$((STEP + 1))
    NOW=$*
    printf '\n[%s/%s] %s\n' "$STEP" "$STEPS" "$*"
    note "[$STEP/$STEPS] $*"
}
FAILED=
fail() {
    FAILED=1
    printf '\nError: %s\n' "$*" >&2
    note "Error: $*"
    [ "$LOG" = /dev/null ] || printf 'Details are in %s\n' "$LOG" >&2
    exit 1
}
# Run a program with its output in the log. quiet NAME... returns its result.
quiet() {
    note "+ $1"
    shift
    "$@" >> "$LOG" 2>&1
}
# The last lines a failed program wrote, for the screen.
tail_log() {
    [ "$LOG" != /dev/null ] || return 0
    printf '%s\n' "--- last lines of $LOG ---" >&2
    tail -n 15 "$LOG" >&2 || true
    printf '%s\n' "---" >&2
}
have() { command -v "$1" >/dev/null 2>&1; }

usage() {
    cat <<'USAGE'
Stratum site connector for Linux.

  sudo sh install.sh [--linux|--docker]             asks for the setup code
  sudo sh install.sh [--linux|--docker] HUB TOKEN   with the code on the command line
  sudo sh /opt/stratum-site/install.sh              rebuild with the hub's current version

  --linux    a system service on this computer (x86-64 or arm64 with systemd)
  --docker   a Docker container (Docker is installed if it is missing)

Create the setup code in Stratum under Sites > Connectors. Afterwards:
  stratum-site status | logs | doctor | update | uninstall
USAGE
}

MODE=${STRATUM_SITE_MODE:-}
while [ $# -gt 0 ]; do
    case $1 in
        --linux|--native|--service) MODE=linux ;;
        --docker) MODE=docker ;;
        -h|--help|help) usage; exit 0 ;;
        --) shift; break ;;
        -*) usage >&2; fail "Unknown option $1" ;;
        *) break ;;
    esac
    shift
done
case $MODE in ''|linux|docker) ;; native|service) MODE=linux ;; *) fail "STRATUM_SITE_MODE must be linux or docker" ;; esac

[ "$(id -u)" = 0 ] || fail "Run this as root or with sudo"
note "---- install.sh started (asked for: ${MODE:-nothing}, served as: ${MODE_DEFAULT:-install.sh}) on $(uname -srm 2>/dev/null || true)"
# Kept in $DIR below. $0 may be relative, and the script changes folder. Piped
# into sh there is no file: the script is then fetched from the hub again.
SELF=$(readlink -f "$0" 2>/dev/null || printf '%s' "$0")
if [ ! -f "$SELF" ] || ! grep -q '^# Stratum site connector for Linux' "$SELF" 2>/dev/null; then SELF=; fi

# The kind of install: what this computer already has wins, then what was asked for.
saved=
if [ -f "$DIR/.env" ]; then
    saved=$(sed -n 's/^SITE_MODE=//p' "$DIR/.env" | tail -n 1)
    # An install from before there was a choice is a Docker one.
    [ -n "$saved" ] || [ ! -f "$DIR/compose.connector.yaml" ] || saved=docker
fi
if [ -n "$saved" ]; then
    if [ -n "$MODE" ] && [ "$MODE" != "$saved" ]; then
        fail "This computer already runs the connector as a $saved install. Remove it first (sudo stratum-site uninstall), then run this again"
    fi
    MODE=$saved
fi
MODE=${MODE:-${MODE_DEFAULT:-docker}}

if [ -f "$DIR/.env" ]; then
    CF_ACCESS_CLIENT_ID=${CF_ACCESS_CLIENT_ID:-$(sed -n 's/^CF_ACCESS_CLIENT_ID=//p' "$DIR/.env" | tail -n 1)}
    CF_ACCESS_CLIENT_SECRET=${CF_ACCESS_CLIENT_SECRET:-$(sed -n 's/^CF_ACCESS_CLIENT_SECRET=//p' "$DIR/.env" | tail -n 1)}
fi
CF_ACCESS_CLIENT_ID=${CF_ACCESS_CLIENT_ID:-}
CF_ACCESS_CLIENT_SECRET=${CF_ACCESS_CLIENT_SECRET:-}
case $CF_ACCESS_CLIENT_ID$CF_ACCESS_CLIENT_SECRET in *[!A-Za-z0-9._-]*) fail "The Cloudflare Access token has unexpected characters" ;; esac
export CF_ACCESS_CLIENT_ID CF_ACCESS_CLIENT_SECRET
HUB=${1:-}
TOKEN=${2:-}
if [ -z "$HUB" ] && [ -f "$DIR/.env" ]; then
    HUB=$(sed -n 's/^CONNECTOR_HOST=//p' "$DIR/.env" | tail -n 1)
fi
is_paired() { [ -f "$DIR/$SECRETS/cert.pem" ] && [ -f "$DIR/$SECRETS/key.pem" ]; }

# A Linux service needs systemd and a processor uv has a Python for. Say so
# before the code is asked for, so nobody wastes one.
if [ "$MODE" = linux ]; then
    case $(uname -m) in
        x86_64|amd64) UV_TARGET=x86_64-unknown-linux-musl UV_SHA256=$UV_X86_64 ;;
        aarch64|arm64) UV_TARGET=aarch64-unknown-linux-musl UV_SHA256=$UV_AARCH64 ;;
        *) fail "The Linux service runs on 64-bit Intel, AMD and ARM computers, and this one is $(uname -m). Use the Docker install instead: copy the Docker line in Sites > Connectors" ;;
    esac
    if [ -z "${STRATUM_SITE_NO_SYSTEMD:-}" ] && { ! have systemctl || [ ! -d /run/systemd/system ]; }; then
        fail "The Linux service needs systemd, which this computer does not run. Use the Docker install instead: copy the Docker line in Sites > Connectors"
    fi
fi

prompted=
if [ -z "$TOKEN" ] && [ -z "${STRATUM_SITE_FRESH:-}" ] && ! is_paired; then
    # Not paired yet and no code on the command line: ask for it, before anything
    # is installed. /dev/tty, so it also works when this script itself is piped in.
    answer=${STRATUM_SETUP_CODE:-}
    if [ -z "$answer" ]; then
        { : </dev/tty; } 2>/dev/null ||
            fail "No terminal to ask for the setup code. Set STRATUM_SETUP_CODE, or use the one-line command from Sites > Connectors"
        {
            printf '\nStratum site connector\n'
            if [ "$MODE" = linux ]; then printf 'This installs it as a system service on this computer.\n'
            else printf 'This installs it in Docker on this computer.\n'; fi
            printf 'In Stratum, open Sites > Connectors and choose Create setup code.\n'
            printf 'Paste the setup code here, then press Enter: '
        } >/dev/tty
        read -r answer </dev/tty || answer=
    fi
    # "[https://]HUB CODE.PIN" as the console shows it, or the code alone.
    answer=$(printf '%s' "$answer" | tr -d '\r' | tr -s ' \t' '  ' | sed 's/^ //; s/ $//')
    [ -n "$answer" ] || fail "No setup code was entered. Nothing was changed"
    case $answer in
        *' '*' '*) fail "That is not a setup code. Copy it again in Sites > Connectors" ;;
        *' '*)
            named=${answer%% *}; named=${named#https://}; named=${named%/}
            [ -n "$HUB" ] || HUB=$(printf '%s' "$named" | tr 'A-Z' 'a-z')
            TOKEN=${answer#* }
            ;;
        *) TOKEN=$answer ;;
    esac
    case $TOKEN in *.*) ;; *) [ -z "$CA_PIN" ] || TOKEN=$TOKEN.$CA_PIN ;; esac
    case $TOKEN in
        *[!A-Za-z0-9._-]*|.*|*.) fail "That is not a setup code. Copy it again in Sites > Connectors" ;;
        *.*) ;;
        *) fail "Paste the whole setup code from Sites > Connectors, which starts with the hub's name" ;;
    esac
    prompted=1
fi
[ -n "$HUB" ] || HUB=$HUB_DEFAULT
[ -n "$HUB" ] || fail "Download this script from your Stratum hub (see Sites > Connectors), or run: sudo sh install.sh HUB TOKEN"
case $HUB in *[!A-Za-z0-9.-]*) fail "The hub address looks wrong: $HUB" ;; esac
[ -z "$prompted" ] || say "Setting up this site with $HUB."
if [ "$MODE" = linux ]; then kind="a system service"; else kind="a Docker container"; fi
if [ -n "${STRATUM_SITE_FRESH:-}" ]; then
    # The second half of an update: the first half said what is happening.
    note "Continuing with the hub's current install.sh"
elif is_paired && [ -z "$TOKEN" ]; then
    say "Updating the Stratum site connector ($kind) from $HUB."
else
    say "Installing the Stratum site connector as $kind. This takes a few minutes."
fi
[ "$LOG" = /dev/null ] || [ -n "${STRATUM_SITE_FRESH:-}" ] || say "A full log is written to $LOG"
scratch=$(mktemp -d)
finish() {
    result=$?
    rm -rf "$scratch"
    if [ "$result" != 0 ] && [ -z "$FAILED" ]; then
        printf '\nError: the install stopped while: %s\n' "$NOW" >&2
        note "Stopped with result $result while: $NOW"
        tail_log
        [ "$LOG" = /dev/null ] || printf 'Details are in %s. It is safe to run the same command again.\n' "$LOG" >&2
    fi
}
trap finish EXIT
# How curl may trust the hub: its own pinned key, or the tunnel's public certificate.
hub_curl() {
    if [ "$TRANSPORT" = tunnel ]; then
        if [ -n "$CF_ACCESS_CLIENT_ID" ]; then
            curl -fsS -H "CF-Access-Client-Id: $CF_ACCESS_CLIENT_ID" -H "CF-Access-Client-Secret: $CF_ACCESS_CLIENT_SECRET" "$@"
        else
            curl -fsS "$@"
        fi
    else
        curl -fsSk --pinnedpubkey "$HUB_PIN" "$@"
    fi
}

# ------------------------------------------------------------- this computer
# Ubuntu, Debian and Raspberry Pi OS. A new machine often runs its first updates
# in the background, so wait for those instead of failing.
apt_update() {
    tries=0
    while ! out=$(LC_ALL=C apt-get update -q 2>&1); do
        case $out in *"get lock"*) ;; *) say "$out"; return 1 ;; esac
        tries=$((tries + 1))
        [ "$tries" -le 60 ] || { say "$out"; return 1; }
        [ "$tries" -gt 1 ] || say "Waiting for this computer's own updates to finish"
        sleep 5
    done
}
apt_install() {
    DEBIAN_FRONTEND=noninteractive apt-get -o DPkg::Lock::Timeout=300 install -y -q "$@" </dev/null
}
# Everything this script and the updater call that a small install can lack, and
# the package each comes in. apt (Ubuntu, Debian, Raspberry Pi OS), dnf, yum, zypper.
PKG=
for manager in apt-get dnf yum zypper; do
    if have "$manager"; then PKG=$manager; break; fi
done
pkg_install() {
    case $PKG in
        apt-get) apt_install "$@" ;;
        dnf|yum) "$PKG" install -y -q "$@" </dev/null ;;
        zypper) zypper --non-interactive --quiet install "$@" </dev/null ;;
        *) return 1 ;;
    esac
}
package_of() {
    case $1 in
        sha256sum) echo coreutils ;;
        flock|runuser) echo util-linux ;;
        ss) case $PKG in apt-get|zypper) echo iproute2 ;; *) echo iproute ;; esac ;;
        *) echo "$1" ;;
    esac
}
compose_ready() { docker compose version >/dev/null 2>&1 || have docker-compose; }

REFETCH=
if is_paired && [ -z "$TOKEN" ] && [ -z "${STRATUM_SITE_FRESH:-}" ]; then
    # An update first gets the hub's current script, which then counts the steps.
    REFETCH=1
    NOW="getting the current version from $HUB"
else
    step "Checking what this computer needs"
fi
# curl downloads, tar and gzip unpack, sha256sum checks the download, ss finds ports
# other programs hold, flock keeps this script and the updater apart.
missing=
for tool in curl tar gzip sha256sum ss flock; do
    have "$tool" || missing="$missing $tool"
done
if [ -n "$missing" ] || { [ "$MODE" = docker ] && { ! have docker || ! compose_ready; }; }; then
    [ "$PKG" != apt-get ] || apt_update || say "Continuing with the package lists this computer already has"
fi
if [ -n "$missing" ]; then
    packages=
    for tool in $missing; do packages="$packages $(package_of "$tool")"; done
    have curl || packages="$packages ca-certificates"
    say "Installing:$packages"
    # shellcheck disable=SC2086 # a list of package names
    if ! quiet "install$packages" pkg_install $packages; then
        # One of them has another name here: take the others.
        for package in $packages; do quiet "install $package" pkg_install "$package" || true; done
    fi
fi
for tool in curl tar gzip sha256sum; do
    have "$tool" || fail "This computer has no $tool and it could not be installed. Install $tool, then run this again"
done
have ss || say "Without ss (package iproute2) ports that other programs hold are not noticed."

# A TPM 2.0 on this host: the connector keeps its private key inside it, where
# it cannot be copied. STRATUM_SITE_TPM=0 leaves the key in a file.
# The choice is kept in .env below, so a later start keeps the TPM.
TPM_GROUP= TPM_RUN=
if [ -c /dev/tpmrm0 ] && [ "${STRATUM_SITE_TPM:-1}" != 0 ]; then
    TPM_GROUP=$(stat -c %g /dev/tpmrm0 2>/dev/null || echo "")
    case $TPM_GROUP in ''|*[!0-9]*) TPM_GROUP= ;; esac
    [ -z "$TPM_GROUP" ] || TPM_RUN="--device /dev/tpmrm0 --group-add $TPM_GROUP"
fi

if [ "$MODE" = docker ]; then
    if ! have docker; then
        say "Installing Docker Engine (get.docker.com)"
        if ! { curl -fsSL https://get.docker.com -o "$scratch/docker.sh" && quiet "get.docker.com" sh "$scratch/docker.sh" </dev/null; }; then
            # 32-bit Raspberry Pi OS may be past Docker's own packages. Use the distribution's.
            say "Using this computer's own Docker packages instead"
            case $PKG in apt-get) package=docker.io ;; *) package=docker ;; esac
            { quiet "install $package" pkg_install "$package" && have docker; } ||
                { tail_log; fail "Could not install Docker. Install it, then run this again"; }
        fi
    fi
    if ! compose_ready; then
        say "Installing Docker Compose"
        # docker-compose-plugin from Docker, docker-compose-v2 on Ubuntu, docker-compose
        # elsewhere. Take the first that this computer offers.
        for package in docker-compose-plugin docker-compose-v2 docker-compose; do
            if quiet "install $package" pkg_install "$package" && compose_ready; then break; fi
        done
    fi
    have systemctl && systemctl enable --now docker >/dev/null 2>&1 || true
    if docker compose version >/dev/null 2>&1; then
        compose() { docker compose -f compose.connector.yaml "$@"; }
    elif command -v docker-compose >/dev/null 2>&1; then
        compose() { docker-compose -f compose.connector.yaml "$@"; }
    else
        fail "Install the Docker Compose plugin, then run this again"
    fi
    tries=0
    until docker info >/dev/null 2>&1; do
        tries=$((tries + 1))
        [ "$tries" -le 30 ] || fail "Docker is installed but not running. Start it (systemctl start docker), then run this again"
        sleep 1
    done
    [ -n "$REFETCH" ] || say "Docker $(docker version --format '{{.Server.Version}}' 2>/dev/null) on $(uname -m)"
else
    # The service's user. It owns nothing but its state folder and the site key.
    if ! id "$RUN_USER" >/dev/null 2>&1; then
        have useradd || fail "This computer has no useradd to make the service's user. Use the Docker install instead"
        nologin=$(command -v nologin 2>/dev/null || echo /usr/sbin/nologin)
        quiet "useradd $RUN_USER" useradd --system --user-group --home-dir "$STATE" --no-create-home --shell "$nologin" "$RUN_USER" ||
            { tail_log; fail "Could not make the user $RUN_USER"; }
        say "Made the system user $RUN_USER. The connector runs as it, never as root."
    fi
    if have runuser; then
        as_service() { runuser -u "$RUN_USER" -- "$@"; }
    elif have setpriv; then
        as_service() { setpriv --reuid "$RUN_USER" --regid "$RUN_USER" --init-groups -- "$@"; }
    else
        quiet "install util-linux" pkg_install util-linux || true
        have runuser || fail "This computer has no runuser (package util-linux). Install it, then run this again"
        as_service() { runuser -u "$RUN_USER" -- "$@"; }
    fi
    if [ -n "$TPM_GROUP" ]; then
        # The tools the connector signs with in the TPM. Without them the key stays in a file.
        have tpm2_createprimary || quiet "install tpm2-tools" pkg_install tpm2-tools || true
        have tpm2_createprimary || { TPM_GROUP=; say "No tpm2-tools on this computer: the site key stays in a file."; }
    fi
    [ -n "$REFETCH" ] || say "$(sed -n 's/^PRETTY_NAME="\{0,1\}\([^"]*\)"\{0,1\}$/\1/p' /etc/os-release 2>/dev/null | head -n 1) on $(uname -m), systemd service \"$SERVICE\""
fi

mkdir -p "$DIR/$SECRETS" "$DIR/trust"
cd "$DIR"
paired() { [ -f "$SECRETS/cert.pem" ] && [ -f "$SECRETS/key.pem" ]; }
if paired && [ -z "$TOKEN" ] && [ -z "${STRATUM_SITE_FRESH:-}" ]; then
    # Already paired: fetch the current files over mutual TLS, then run the newest script.
    # The state holds the key the connector rotated to (connector_link.py).
    say "Getting the current version from $HUB"
    if [ "$MODE" = docker ]; then
        docker image inspect "$IMAGE" >/dev/null 2>&1 || fail "The connector image is missing. Create a new setup code in Sites > Connectors"
        chown 10001 "$scratch"
        # The rotated key may be in the TPM: the request is then signed there.
        # shellcheck disable=SC2086 # TPM_RUN is words by design
        docker run --rm --tmpfs /tmp $TPM_RUN -e CONNECTOR_HOST="$HUB" -e CONNECTOR_TLS=/site-tls \
            -e CONNECTOR_TRANSPORT="$TRANSPORT" -e CF_ACCESS_CLIENT_ID -e CF_ACCESS_CLIENT_SECRET \
            -v "$DIR/$SECRETS:/site-tls:ro" -v stratum-site_updates:/state:ro -v "$scratch:/out" "$IMAGE" \
            python connector_enroll.py fetch /out install.sh bundle.tar.gz
    else
        [ -x "$DIR/venv/bin/python" ] || fail "The connector's Python is missing. Create a new setup code in Sites > Connectors"
        mkdir "$scratch/out" && chown "$RUN_USER" "$scratch" "$scratch/out"
        (
            export CONNECTOR_HOST="$HUB" CONNECTOR_TLS="$DIR/$SECRETS" CONNECTOR_STATE="$STATE" CONNECTOR_TRANSPORT="$TRANSPORT"
            as_service "$DIR/venv/bin/python" "$DIR/connector_enroll.py" fetch "$scratch/out" install.sh bundle.tar.gz
        ) ||
            fail "Could not get the current version from $HUB. Check the connection with: stratum-site doctor"
        mv "$scratch/out/install.sh" "$scratch/out/bundle.tar.gz" "$scratch/"
    fi
    cp "$scratch/install.sh" "$DIR/install.sh"
    cp "$scratch/bundle.tar.gz" "$DIR/.bundle.tar.gz"
    note "Running the hub's current install.sh"
    STRATUM_SITE_FRESH=1 STRATUM_SITE_MODE=$MODE exec sh "$DIR/install.sh" "$HUB"
fi

if [ "$MODE" = docker ]; then
    # The updater and this script must not work at the same time. This run also clears
    # what the updater remembers of an update that went back.
    UPDATER=${STRATUM_UPDATER_STATE:-/var/lib/stratum-site-updater}
    mkdir -p "$UPDATER" "$DIR/updater"
    chmod 700 "$UPDATER"
    if have flock; then
        exec 9>>"$UPDATER/lock"
        flock -n 9 || { say "Waiting for an update that is being installed"; flock -w 3600 9; } ||
            fail "An update is still being installed. Try again later"
    fi
    rm -f "$UPDATER/journal" "$UPDATER/runner.sh"
    if [ -f "$UPDATER/state" ]; then
        grep '^issued=' "$UPDATER/state" > "$UPDATER/state.new" || true
        mv "$UPDATER/state.new" "$UPDATER/state"
    fi
    [ -z "$RELEASE_KEY" ] || printf '%s\n' "$RELEASE_KEY" > "$UPDATER/server.pub"
elif have flock; then
    # Two runs of this script at once would build over each other.
    exec 9>>"$DIR/.install-lock"
    flock -n 9 || fail "Another install is running on this computer. Wait for it to finish"
fi

step "Downloading the connector from $HUB"
if [ -f "$DIR/.bundle.tar.gz" ] && [ -n "${STRATUM_SITE_FRESH:-}" ]; then
    mv "$DIR/.bundle.tar.gz" "$scratch/bundle.tar.gz"
else
    [ -n "$TOKEN" ] || fail "Create a new setup code in Sites > Connectors"
    code=${TOKEN%.*}
    # From a file: the code stays out of the process list.
    (umask 077; printf 'X-Stratum-Pair: %s\n' "$code" > "$scratch/pair")
    hub_curl -H "@$scratch/pair" \
        -o "$scratch/bundle.tar.gz" "https://$HUB/stratum/site/bundle.tar.gz" 2>>"$LOG" ||
        fail "Could not download from $HUB. A setup code works once, for one hour: create a new one in Sites > Connectors. Otherwise check that this computer can reach $HUB on TCP 443"
    rm -f "$scratch/pair"
fi
echo "$BUNDLE_SHA256  $scratch/bundle.tar.gz" | sha256sum -c - >/dev/null 2>&1 ||
    fail "The download did not match. Nothing was changed"
# -m: today's time on every file. The archive has none, and Docker does not read a
# file again when its size and time are the ones it saw in the build before.
tar -xmzf "$scratch/bundle.tar.gz" -C "$DIR"
if [ -n "$SELF" ]; then
    case $SELF in "$DIR/install.sh") ;; *) cp "$SELF" "$DIR/install.sh" ;; esac
elif [ ! -f "$DIR/install.sh" ] || [ -z "${STRATUM_SITE_FRESH:-}" ]; then
    # This script was piped in: keep the hub's copy for later rebuilds.
    hub_curl -o "$scratch/install.sh" "https://$HUB/stratum/site/install.sh" 2>>"$LOG" &&
        grep -q '^# Stratum site connector for Linux' "$scratch/install.sh" &&
        cp "$scratch/install.sh" "$DIR/install.sh" ||
        say "The install script could not be kept in $DIR. To rebuild later, paste the line from Sites > Connectors again."
fi
say "Downloaded and checked (SHA-256 ${BUNDLE_SHA256%"${BUNDLE_SHA256#????????????}"}…)."

if [ "$MODE" = docker ]; then
    step "Building the connector image (a few minutes on a Raspberry Pi)"
    quiet "docker build" docker build -t "$IMAGE" -f Dockerfile.connector . ||
        { tail_log; fail "The image did not build. Check this computer's internet connection (Docker Hub and pypi.org), then run this again"; }
else
    step "Building the connector's Python $PYTHON_VERSION (about 150 MB)"
    mkdir -p "$DIR/runtime"
    UV=${STRATUM_UV:-$DIR/runtime/uv}
    if [ -z "${STRATUM_UV:-}" ] && ! "$UV" --version 2>/dev/null | grep -q "^uv $UV_VERSION "; then
        url=https://github.com/astral-sh/uv/releases/download/$UV_VERSION/uv-$UV_TARGET.tar.gz
        curl -fsSL -o "$scratch/uv.tar.gz" "$url" 2>>"$LOG" ||
            fail "Could not download uv from github.com. Allow this computer to reach github.com and pypi.org on TCP 443, or use the Docker install"
        echo "$UV_SHA256  $scratch/uv.tar.gz" | sha256sum -c - >/dev/null 2>&1 ||
            fail "The download of uv did not match its SHA-256. Nothing was installed"
        tar -xzf "$scratch/uv.tar.gz" -C "$scratch"
        install -m 755 "$scratch/uv-$UV_TARGET/uv" "$DIR/runtime/uv"
    fi
    # Its own Python, in this folder: the computer's Python is not touched.
    export UV_PYTHON_INSTALL_DIR="$DIR/runtime/python" UV_CACHE_DIR="$scratch/uv-cache" UV_NO_CONFIG=1
    export UV_PYTHON_PREFERENCE=only-managed UV_NO_PROGRESS=1 UV_LINK_MODE=copy
    quiet "uv python install" "$UV" python install --no-bin "$PYTHON_VERSION" ||
        { tail_log; fail "Could not download Python $PYTHON_VERSION. Allow this computer to reach github.com on TCP 443, or use the Docker install"; }
    rm -rf "$DIR/venv.next"
    quiet "uv venv" "$UV" venv --python "$PYTHON_VERSION" "$DIR/venv.next" ||
        { tail_log; fail "Could not make the Python environment in $DIR"; }
    # Exactly the pinned packages, each checked against its SHA-256.
    quiet "uv pip install" "$UV" pip install --python "$DIR/venv.next/bin/python" --require-hashes -r "$DIR/requirements-connector.lock" ||
        { tail_log; fail "Could not install the Python packages. Allow this computer to reach pypi.org and files.pythonhosted.org on TCP 443, then run this again"; }
    "$DIR/venv.next/bin/python" -c 'import cryptography, websockets, httpx, asyncssh' >>"$LOG" 2>&1 ||
        { tail_log; fail "The Python environment does not work on this computer. Use the Docker install instead"; }
    # Swap it in. The running service keeps its old files until it restarts below.
    rm -rf "$DIR/venv.old"
    [ ! -d "$DIR/venv" ] || mv "$DIR/venv" "$DIR/venv.old"
    mv "$DIR/venv.next" "$DIR/venv"
    # uv wrote the old path into the environment: say where it is now.
    sed -i "s|$DIR/venv.next|$DIR/venv|g" "$DIR/venv/pyvenv.cfg" 2>/dev/null || true
    rm -rf "$DIR/venv.old"
    say "$("$DIR/venv/bin/python" -V 2>&1) with the pinned packages, in $DIR/venv"
fi

if ! paired; then
    step "Pairing with $HUB"
    [ -n "$TOKEN" ] || fail "Create a new setup code in Sites > Connectors"
    if [ "$MODE" = docker ]; then
        chown 10001 "$SECRETS" && chmod 700 "$SECRETS"
        STRATUM_TOKEN=$TOKEN docker run --rm -e STRATUM_TOKEN -e CONNECTOR_HOST="$HUB" \
            -e CONNECTOR_TRANSPORT="$TRANSPORT" -e CF_ACCESS_CLIENT_ID -e CF_ACCESS_CLIENT_SECRET \
            -e CONNECTOR_TLS=/site-tls -v "$DIR/$SECRETS:/site-tls" "$IMAGE" python connector_enroll.py ||
            fail "Pairing did not work. The lines above say why. A setup code works once, for one hour"
    else
        chown "$RUN_USER" "$SECRETS" && chmod 700 "$SECRETS"
        (
            # In the environment, as for Docker: never on a command line.
            export STRATUM_TOKEN="$TOKEN" CONNECTOR_HOST="$HUB" CONNECTOR_TRANSPORT="$TRANSPORT" CONNECTOR_TLS="$DIR/$SECRETS"
            as_service "$DIR/venv/bin/python" "$DIR/connector_enroll.py"
        ) ||
            fail "Pairing did not work. The lines above say why. A setup code works once, for one hour"
    fi
    note "Paired with $HUB"
else
    step "Pairing with $HUB"
    say "Already paired. The pairing is kept."
fi

step "Setting up ports and the firewall"
if [ ! -f .env ]; then
    networks=$(tr -d ' \n' < "$SECRETS/networks" 2>/dev/null || true)
    [ -n "$networks" ] || fail "The hub sent no management networks for this site"
    old=$(umask); umask 077
    {
        line "# Stratum site connector, written by install.sh."
        line "CONNECTOR_HOST=$HUB"
        line "CONNECTOR_TRANSPORT=$TRANSPORT"
        line "MANAGEMENT_CIDRS=$networks"
        if [ -n "$CF_ACCESS_CLIENT_ID" ]; then
            line "CF_ACCESS_CLIENT_ID=$CF_ACCESS_CLIENT_ID"
            line "CF_ACCESS_CLIENT_SECRET=$CF_ACCESS_CLIENT_SECRET"
        fi
    } > .env
    umask "$old"
fi

# Follow the hub's transport when it changes (for example after moving behind a tunnel).
if ! grep -qx "CONNECTOR_TRANSPORT=$TRANSPORT" .env; then
    old=$(umask); umask 077
    grep -v '^CONNECTOR_TRANSPORT=' .env > .env.next || true
    line "CONNECTOR_TRANSPORT=$TRANSPORT" >> .env.next
    mv .env.next .env
    umask "$old"
fi

# Syslog (UDP 514, TLS 6514) and SNMPv3 traps (UDP 162) from this site's devices.
# The connector forwards them to Stratum inside its encrypted hub link, so the
# main install opens no ports for them. A port another program holds stays
# unpublished, because Docker would not start the connector at all with it. Every
# run checks again. The other program is never stopped or changed. The Linux
# service uses the same settings: there a "published" port is the one it listens on.
setting() { sed -n "s/^$1=//p" .env | tail -n 1; }
store() {
    old=$(umask); umask 077
    grep -v "^$1=" .env > .env.next || true
    line "$1=$2" >> .env.next
    mv .env.next .env
    umask "$old"
}
# The program that holds PORT ($2: u or t), "unknown", or nothing when it is free.
holder() {
    command -v ss >/dev/null 2>&1 || return 0
    line=$(ss -Hl"$2"np "sport = :$1" 2>/dev/null | head -n 1)
    [ -n "$line" ] || return 0
    line=$(printf '%s' "$line" | sed -n 's/.*users:(("\([^"]*\)".*/\1/p' | tr -cd 'A-Za-z0-9._-' | cut -c1-64)
    printf '%s' "${line:-unknown}"
}
good_port() {
    case $1 in ''|*[!0-9]*|??????*) return 1 ;; 6514|6516) return 1 ;; esac
    [ "$1" -ge 1 ] && [ "$1" -le 65535 ]
}
for asked in "${STRATUM_SYSLOG_PORT:-514}" "${STRATUM_TRAP_PORT:-162}"; do
    good_port "$asked" || fail "Port $asked cannot be used. Choose 1 to 65535, but not 6514 or 6516, which the connector uses"
done
busy=
for item in "INTAKE_UDP udp 514 u 5514" "INTAKE_TLS tls 6514 t -" "INTAKE_SNMP snmp 162 u 5162"; do
    # shellcheck disable=SC2086 # five words by design
    set -- $item
    case $2 in
        udp) asked=${STRATUM_SYSLOG_PORT:-}; what="UDP"; choose=STRATUM_SYSLOG_PORT ;;
        snmp) asked=${STRATUM_TRAP_PORT:-}; what="UDP"; choose=STRATUM_TRAP_PORT ;;
        *) asked=; what="TCP"; choose= ;;
    esac
    current=$(setting "$1_PUBLISH")
    case $current in
        ''|127.0.0.1:) port=$(setting "$1_PORT"); port=${port:-$3} ;;
        0.0.0.0:*) port=${current##*:} ;;
        *) [ -n "$asked" ] || continue ;; # an address chosen by hand
    esac
    port=${asked:-$port}
    by=$(holder "$port" "$4")
    if [ "$current" = "0.0.0.0:$port" ]; then
        # Already published: the running connector itself holds it.
        case $by in docker-proxy|unknown|python*|stratum*) by= ;; esac
    fi
    if [ -n "$by" ]; then
        say "$what $port is in use by $by on this host."
        if [ "$5" != - ] && [ "$port" != "$5" ] && [ -t 0 ] && [ -z "$(holder "$5" "$4")" ]; then
            printf 'Use %s %s instead? You must then set that port on your devices. [y/N] ' "$what" "$5"
            read -r answer || answer=
            case $answer in y|Y|yes) port=$5; by= ;; esac
        fi
    fi
    if [ -n "$by" ]; then
        busy="$busy,$2:$port:$by"
        store "$1_PORT" "$port"
        store "$1_PUBLISH" 127.0.0.1:
        say "The connector starts without it. Free the port and run: sudo sh $DIR/install.sh"
        [ -z "$choose" ] || say "Or use another port, and set it on your devices: sudo $choose=$5 sh $DIR/install.sh"
    elif [ "$current" != "0.0.0.0:$port" ]; then
        store "$1_PUBLISH" "0.0.0.0:$port"
    fi
done
store INTAKE_BUSY "${busy#,}"
syslog_at=$(setting INTAKE_UDP_PUBLISH); syslog_at=${syslog_at##*:}
traps_at=$(setting INTAKE_SNMP_PUBLISH); traps_at=${traps_at##*:}
if [ -n "$syslog_at" ] && [ "$syslog_at" = "$traps_at" ]; then
    fail "Syslog and SNMP traps need different ports. Set STRATUM_SYSLOG_PORT and STRATUM_TRAP_PORT"
fi

# NetFlow, sFlow and RADIUS accounting. The connector ignores them until Flow analysis
# or Authentication is on in Stratum.
for item in "FLOW_NETFLOW 2055 NetFlow" "FLOW_SFLOW 6343 sFlow" "RADIUS_ACCT 1813 RADIUS accounting"; do
    # shellcheck disable=SC2086 # words by design
    set -- $item
    current=$(setting "$1_PUBLISH")
    case $current in ''|127.0.0.1:) ;; *) continue ;; esac
    by=$(holder "$2" u)
    if [ -n "$by" ]; then
        store "$1_PUBLISH" 127.0.0.1:
        say "UDP $2 is in use by $by on this host, so $3${4:+ $4} cannot arrive."
        say "Free it and run: sudo sh $DIR/install.sh   or set $1_PUBLISH=0.0.0.0:PORT in $DIR/.env"
    else
        store "$1_PUBLISH" "0.0.0.0:$2"
    fi
done

# DHCP/DNS agents on this site's Windows servers push to TCP 6516 (TLS).
if ! grep -q '^AGENT_PUBLISH=' .env; then
    old=$(umask); umask 077
    if command -v ss >/dev/null 2>&1 && [ -n "$(ss -Hltn "sport = :6516" 2>/dev/null)" ]; then
        say "Port 6516 is in use on this host. Free it, then set AGENT_PUBLISH=0.0.0.0:6516 in $DIR/.env"
        line "AGENT_PUBLISH=127.0.0.1:" >> .env
    else
        line "AGENT_PUBLISH=0.0.0.0:6516" >> .env
    fi
    umask "$old"
fi

# The TPM, when this host has one (see the top of this script).
if [ "$MODE" != docker ]; then
    [ -z "$TPM_GROUP" ] || say "This host has a TPM 2.0: the connector keeps its private key inside it."
elif [ -n "$TPM_GROUP" ]; then
    if [ "$(setting TPM_DEVICE)" != /dev/tpmrm0 ] || [ "$(setting TPM_GID)" != "$TPM_GROUP" ]; then
        store TPM_DEVICE /dev/tpmrm0
        store TPM_TARGET /dev/tpmrm0
        store TPM_GID "$TPM_GROUP"
    fi
    say "This host has a TPM 2.0: the connector keeps its private key inside it."
elif [ -n "$(setting TPM_DEVICE)" ]; then
    # Switched off, or the device is gone. A key already in the TPM cannot be
    # used without it: the site then needs a new setup code.
    grep -v '^TPM_' .env > .env.next || true
    mv .env.next .env
fi

# Packet captures on this host's network cards: off until someone asks for them here.
case ${STRATUM_CAPTURE:-} in
    '') ;;
    1) store COMPOSE_PROFILES capture ;;
    0)
        old=$(umask); umask 077
        grep -v '^COMPOSE_PROFILES=' .env > .env.next || true
        mv .env.next .env
        umask "$old"
        [ "$MODE" != docker ] || compose --profile capture rm -sf capture >/dev/null 2>&1 || true
        ;;
    *) fail "STRATUM_CAPTURE must be 1 or 0" ;;
esac
[ "$(setting COMPOSE_PROFILES)" != capture ] || say "Packet capture is on: Stratum administrators can capture traffic this host sees."

# Syslog senders other than the site's management networks, kept for later runs.
if [ -n "${STRATUM_SYSLOG_FROM:-}" ]; then
    case $STRATUM_SYSLOG_FROM in none) ;; */0*|*[!0-9./,]*) fail "STRATUM_SYSLOG_FROM must be IPv4 networks separated by commas, or none" ;; esac
    old=$(umask); umask 077
    grep -v '^SYSLOG_FROM=' .env > .env.next || true
    line "SYSLOG_FROM=$STRATUM_SYSLOG_FROM" >> .env.next
    mv .env.next .env
    umask "$old"
fi

# The kind of install, for later runs of this script and for stratum-site.
[ "$(setting SITE_MODE)" = "$MODE" ] || store SITE_MODE "$MODE"

if [ "$MODE" = linux ] && [ -f "$STATE/site-config.json" ]; then
    # The networks Stratum last sent the connector, for the firewall rules below.
    sent=$("$DIR/venv/bin/python" -c 'import json,sys; print(json.load(open(sys.argv[1]))["networks"])' "$STATE/site-config.json" 2>/dev/null || true)
    case $sent in ''|*[!0-9./,]*) ;; *) [ "$sent" = "$(setting MANAGEMENT_CIDRS)" ] || store MANAGEMENT_CIDRS "$sent" ;; esac
fi

# The host firewall, only when ufw or firewalld is active (site-firewall.sh).
if sh "$DIR/site-firewall.sh" apply > "$scratch/firewall" 2>&1; then firewall=ok; else firewall=; fi
cat "$scratch/firewall" >> "$LOG" 2>/dev/null || true
sed 's/^/  /' "$scratch/firewall"
[ -n "$firewall" ] || say "The connector still starts. Check the firewall for UDP ${syslog_at:-514}, then run: sudo sh $DIR/site-firewall.sh apply"

# ----------------------------------------------------- the stratum-site command
# One command for both kinds of install: status, logs, checks, update, uninstall.
write_helper() {
    mkdir -p "$(dirname "$HELPER")"
    cat > "$HELPER.next" <<'HELPER_FILE'
#!/bin/sh
# Stratum site connector: status, logs, checks, update and uninstall.
# Written by install.sh. Run "stratum-site help".
set -u
DIR=@DIR@
STATE=@STATE@
SERVICE=@SERVICE@
RUN_USER=@RUN_USER@
UNITS=@UNITS@
LOG=@LOG@
SELF=@HELPER@
setting() { [ ! -r "$DIR/.env" ] || sed -n "s/^$1=//p" "$DIR/.env" | tail -n 1; }
have() { command -v "$1" >/dev/null 2>&1; }
say() { printf '%s\n' "$*"; }
root() { [ "$(id -u)" = 0 ] || { say "Run this with sudo: sudo stratum-site $1" >&2; exit 1; }; }
[ -d "$DIR" ] || { say "The Stratum site connector is not installed on this computer ($DIR is missing)." >&2; exit 1; }
if [ ! -r "$DIR/.env" ] && [ "$(id -u)" != 0 ]; then
    case ${1:-status} in help|-h|--help) ;; *) say "Run this with sudo: sudo stratum-site ${1:-status}" >&2; exit 1 ;; esac
fi
MODE=$(setting SITE_MODE); MODE=${MODE:-docker}
HUB=$(setting CONNECTOR_HOST)
compose() {
    if docker compose version >/dev/null 2>&1; then (cd "$DIR" && docker compose -f compose.connector.yaml "$@")
    else (cd "$DIR" && docker-compose -f compose.connector.yaml "$@"); fi
}
running() {
    if [ "$MODE" = linux ]; then systemctl is-active --quiet "$SERVICE" 2>/dev/null
    else compose ps --status running --services 2>/dev/null | grep -qx connector; fi
}
recent() {
    if [ "$MODE" = linux ]; then journalctl -u "$SERVICE" -n "${1:-200}" --no-pager -o cat 2>/dev/null
    else compose logs --tail "${1:-200}" --no-log-prefix connector 2>/dev/null; fi
}
# The last thing the connector said about its link to Stratum.
link() {
    recent 400 | grep -oE 'connector\.(connected|disconnected|rejected|unreachable|uninstalled)' | tail -n 1 | sed 's/^connector\.//'
}
port_of() { p=$(setting "$1"); case $p in ''|127.*) echo "" ;; *) echo "${p##*:}" ;; esac; }

status() {
    say "Stratum site connector"
    if [ "$MODE" = linux ]; then say "  Kind         Linux service \"$SERVICE\" (systemd)"
    else say "  Kind         Docker container (project stratum-site)"; fi
    say "  Hub          ${HUB:-unknown}, outbound TCP 443"
    if running; then
        case $(link) in
            connected) say "  State        Running and connected to Stratum" ;;
            rejected) say "  State        Running, but Stratum does not accept it. Was it removed in Sites > Connectors?" ;;
            uninstalled) say "  State        Uninstalled from Stratum. Remove it here: sudo stratum-site uninstall" ;;
            disconnected|unreachable) say "  State        Running, not connected right now. It keeps trying. See: stratum-site doctor" ;;
            *) say "  State        Running. Sites > Connectors in Stratum shows whether it is connected" ;;
        esac
    else
        say "  State        NOT running. Start it: sudo stratum-site start    Why: stratum-site logs"
    fi
    if [ -f "$DIR/connector-secrets/site/cert.pem" ]; then say "  Paired       yes"
    else say "  Paired       no. Paste the install line from Sites > Connectors again"; fi
    syslog=$(port_of INTAKE_UDP_PUBLISH); traps=$(port_of INTAKE_SNMP_PUBLISH)
    say "  Syslog       ${syslog:+UDP $syslog and }TLS 6514"
    if [ -n "$traps" ]; then say "  SNMP traps   UDP $traps"; else say "  SNMP traps   not open (the port is taken)"; fi
    busy=$(setting INTAKE_BUSY)
    [ -z "$busy" ] || say "  Taken ports  $busy (held by another program)"
    say "  Networks     $(setting MANAGEMENT_CIDRS)"
    say "  Folder       $DIR"
    say "  Install log  $LOG"
    running
}

logs() {
    if [ "$MODE" = linux ]; then
        case ${1:-} in -f|--follow) exec journalctl -u "$SERVICE" -f -n 50 -o cat ;; esac
        journalctl -u "$SERVICE" -n "${1:-100}" --no-pager -o cat
    else
        case ${1:-} in -f|--follow) compose logs -f --tail 50 connector; return ;; esac
        compose logs --tail "${1:-100}" connector
    fi
}

# check "what" result "what to do"
check() {
    if [ "$2" = 0 ]; then
        say "  ok    $1"
    else
        say "  FAIL  $1"
        [ -z "${3:-}" ] || say "        $3"
        PROBLEMS=$((PROBLEMS + 1))
    fi
}
doctor() {
    PROBLEMS=0
    say "Checking the Stratum site connector"
    [ -n "$HUB" ]
    check "The hub address is known (${HUB:-none})" $? "Paste the install line from Sites > Connectors again."
    if have getent; then
        getent hosts "$HUB" >/dev/null 2>&1
        check "This computer finds $HUB (DNS)" $? "Check this computer's DNS servers."
    fi
    if have curl; then
        curl -ksS -o /dev/null --connect-timeout 8 "https://$HUB/" 2>/dev/null
        case $? in 5|6|7|28|35) reach=1 ;; *) reach=0 ;; esac
        check "$HUB answers on TCP 443" "$reach" "Allow outbound HTTPS (TCP 443) from this computer to $HUB."
    fi
    if have timedatectl; then
        [ "$(timedatectl show -p NTPSynchronized --value 2>/dev/null)" != no ]
        check "The clock is synchronized" $? "A wrong clock breaks certificates. Turn it on: sudo timedatectl set-ntp true"
    fi
    [ -f "$DIR/connector-secrets/site/cert.pem" ]
    check "This computer is paired" $? "Create a setup code in Sites > Connectors and paste the install line again."
    if [ "$MODE" = linux ]; then
        [ -x "$DIR/venv/bin/python" ] && "$DIR/venv/bin/python" -c 'import cryptography, websockets' 2>/dev/null
        check "The connector's Python works" $? "Rebuild it: sudo stratum-site update"
    else
        docker info >/dev/null 2>&1
        check "Docker is running" $? "Start Docker: sudo systemctl start docker"
        docker image inspect stratum-site-connector >/dev/null 2>&1
        check "The connector image is there" $? "Rebuild it: sudo stratum-site update"
    fi
    running
    check "The connector is running" $? "Start it: sudo stratum-site start. If it stops again, read: stratum-site logs"
    case $(link) in
        connected) check "Stratum accepted the connector" 0 ;;
        rejected) check "Stratum accepted the connector" 1 "It was removed or revoked in Sites > Connectors. Uninstall here, then install again with a new setup code." ;;
        uninstalled) check "The connector is still wanted in Stratum" 1 "It was uninstalled in Stratum. Remove it here: sudo stratum-site uninstall" ;;
        disconnected|unreachable) check "The connector is connected to Stratum" 1 "It keeps trying. Check the lines about $HUB above." ;;
        *) ;;
    esac
    free=$(df -Pk "$DIR" 2>/dev/null | awk 'NR==2 {print $4}')
    case $free in
        ''|*[!0-9]*) ;;
        *)
            [ "$free" -gt 204800 ]
            check "There is disk space in $DIR" $? "Less than 200 MB is free."
            ;;
    esac
    busy=$(setting INTAKE_BUSY)
    [ -z "$busy" ]
    check "No other program holds the syslog and trap ports" $? "Taken: $busy. Free the port, then run: sudo stratum-site update"
    last=$(recent 400 | grep -E ' (WARNING|ERROR) |"level":"(warning|error)"' | tail -n 3)
    if [ -n "$last" ]; then
        say ""
        say "Last warnings from the connector:"
        printf '%s\n' "$last" | cut -c1-300 | sed 's/^/  /'
    fi
    say ""
    if [ "$PROBLEMS" = 0 ]; then say "Everything looks right."; else say "$PROBLEMS to fix. Each has its next step above."; fi
    [ "$PROBLEMS" = 0 ]
}

control() {
    root "$1"
    if [ "$MODE" = linux ]; then
        systemctl "$1" "$SERVICE"
    else
        case $1 in start) compose up -d ;; stop) compose stop ;; restart) compose restart ;; esac
    fi
    say "Done: $1."
}

uninstall() {
    root uninstall
    if [ "${1:-}" != --yes ]; then
        say "This removes the Stratum site connector from this computer: the service or"
        say "container, its pairing, $DIR and the firewall rules it added."
        say "Uninstall it in Stratum too (Sites > Connectors), or it shows as offline there."
        printf 'Remove it now? [y/N] '
        read -r answer || answer=
        case $answer in y|Y|yes|YES) ;; *) say "Nothing was changed."; exit 0 ;; esac
    fi
    [ ! -f "$DIR/site-firewall.sh" ] || sh "$DIR/site-firewall.sh" remove || true
    if [ "$MODE" = linux ]; then
        systemctl disable --now "$SERVICE" >/dev/null 2>&1 || true
        rm -f "${UNITS:?}/${SERVICE:?}.service"
        systemctl daemon-reload >/dev/null 2>&1 || true
        case $STATE in /var/lib/?*) rm -rf "${STATE:?}" ;; *) say "Left $STATE in place." ;; esac
        if id "$RUN_USER" >/dev/null 2>&1 && have userdel; then userdel "$RUN_USER" >/dev/null 2>&1 || true; fi
    else
        [ ! -f "$DIR/site-update.sh" ] || sh "$DIR/site-update.sh" remove >/dev/null 2>&1 || true
        compose --profile capture down -v --rmi local >/dev/null 2>&1 || compose down -v >/dev/null 2>&1 || true
    fi
    # Only a folder this installer made: it holds the connector's compose file.
    if [ -f "$DIR/compose.connector.yaml" ] && [ -f "$DIR/install.sh" ]; then
        cd / && rm -rf "${DIR:?}"
    else
        say "Left $DIR in place: it does not look like a connector folder."
    fi
    rm -f "${SELF:?}"
    say "The Stratum site connector is removed from this computer."
    say "The install log ($LOG) was left in place, and so was Docker if it is installed."
}

case ${1:-status} in
    status) status ;;
    logs|log) shift; logs "$@" ;;
    doctor|check) doctor ;;
    start|stop|restart) control "$1" ;;
    update|upgrade|rebuild) root update; exec sh "$DIR/install.sh" ;;
    uninstall|remove) shift; uninstall "$@" ;;
    install-log) cat "$LOG" ;;
    help|-h|--help)
        cat <<'HELP'
stratum-site: the Stratum site connector on this computer

  stratum-site status        is it running and connected (the default)
  stratum-site logs [-f]     what the connector is doing; -f follows
  stratum-site doctor        check the connection to Stratum and say what to fix
  stratum-site install-log   what the installer did
  sudo stratum-site restart  also: start, stop
  sudo stratum-site update   rebuild with the current version from Stratum
  sudo stratum-site uninstall
HELP
        ;;
    *) say "Unknown command: $1. Try: stratum-site help" >&2; exit 2 ;;
esac
HELPER_FILE
    sed -e "s|@DIR@|$DIR|" -e "s|@STATE@|$STATE|" -e "s|@SERVICE@|$SERVICE|" -e "s|@RUN_USER@|$RUN_USER|" \
        -e "s|@UNITS@|$UNITS|" -e "s|@LOG@|$LOG|" -e "s|@HELPER@|$HELPER|" "$HELPER.next" > "$HELPER.new"
    rm -f "$HELPER.next"
    chmod 755 "$HELPER.new"
    mv "$HELPER.new" "$HELPER"
}
write_helper 2>>"$LOG" || say "The stratum-site command could not be written to $HELPER."

# What the summary shows either way.
summary() {
    say ""
    if [ "$MODE" = linux ]; then say "It runs as the service \"$SERVICE\" (user $RUN_USER), starts with this computer and dials $HUB on TCP 443."
    else say "It runs in Docker, starts with this computer and dials $HUB on TCP 443."; fi
    say "Point device syslog at this host on ${syslog_at:+UDP $syslog_at or }TLS 6514."
    [ -z "$traps_at" ] || say "Point SNMPv3 traps at this host on UDP $traps_at."
    [ -z "$busy" ] || say "Not open because the port is taken: ${busy#,}"
    say ""
    if [ -x "$HELPER" ]; then
        say "From now on, on this computer:"
        say "  stratum-site status           is it running and connected"
        say "  stratum-site logs -f          what it is doing"
        say "  stratum-site doctor           check the connection to Stratum"
        say "  sudo stratum-site update      rebuild with the current version"
        say "  sudo stratum-site uninstall   remove it (uninstall it in Stratum first)"
    else
        say "To rebuild it later: sudo sh $DIR/install.sh"
    fi
    say "Folder: $DIR${LOGGED:+    Install log: $LOG}"
}
connected_note() {
    if [ "$1" = yes ]; then
        say "Connected to Stratum."
        say ""
        say "Done. The site connector is installed and connected."
    else
        say "Not connected to Stratum yet. The connector keeps trying. Allow outbound TCP 443 to $HUB."
        say "If this computer was paired before and that connector was removed in Stratum,"
        say "remove it here too (sudo stratum-site uninstall), then paste a new install line."
        say ""
        say "Installed, but not connected yet. To see why: stratum-site doctor"
    fi
    say "In Stratum, Sites > Connectors shows it as Connected within a minute."
}

step "Starting the connector"
if [ "$MODE" = docker ]; then
    quiet "compose up" compose up -d --force-recreate ||
        { tail_log; fail "The connector did not start. See: cd $DIR && docker compose -f compose.connector.yaml logs connector"; }
    sleep 5
    if compose ps --status running --services 2>/dev/null | grep -qx connector; then
        # The connector logs this event once the hub accepts it.
        tries=0
        until compose logs connector 2>/dev/null | grep -q 'connector\.connected'; do
            tries=$((tries + 1))
            [ "$tries" -le 30 ] || break
            [ "$tries" -gt 1 ] || say "Waiting for Stratum to accept it"
            sleep 2
        done
        if [ "$tries" -le 30 ]; then connected_note yes; else connected_note no; fi
        summary
        if quiet "site-update.sh install" sh "$DIR/site-update.sh" install; then
            say ""
            say "Its image updates itself with Stratum. To turn that off: sudo sh $DIR/site-update.sh off"
        fi
    else
        compose logs --tail 30 connector >> "$LOG" 2>&1 || true
        tail_log
        fail "The connector did not start. See: cd $DIR && docker compose -f compose.connector.yaml logs connector"
    fi
else
    # What the service may write: its state (signed code updates, the rotated key).
    mkdir -p "$STATE"
    chown -R "$RUN_USER" "$STATE" && chmod 700 "$STATE"
    chown -R "$RUN_USER" "$SECRETS" 2>/dev/null || true
    # The ports it listens on: the published ones above, else the standard ones.
    listen() {
        value=$(setting "$1_PUBLISH")
        case $value in
            0.0.0.0:*) printf '%s' "${value##*:}" ;;
            *) value=$(setting "$1_PORT"); printf '%s' "${value:-$2}" ;;
        esac
    }
    intake=$(setting CONNECTOR_INTAKE)
    old=$(umask); umask 077
    {
        line "# Written by install.sh from .env on every run. Change .env, then run: sudo stratum-site update"
        line "CONNECTOR_KIND=native"
        line "CONNECTOR_HOST=$HUB"
        line "CONNECTOR_TRANSPORT=$TRANSPORT"
        line "CONNECTOR_TLS=$DIR/$SECRETS"
        line "CONNECTOR_STATE=$STATE"
        line "MANAGEMENT_CIDRS=$(setting MANAGEMENT_CIDRS)"
        line "DEVICE_KNOWN_HOSTS=$DIR/trust/known_hosts"
        line "CONNECTOR_SYSLOG_TLS=$DIR/syslog-tls"
        line "CONNECTOR_INTAKE=${intake:-udp,tls,snmp}"
        line "CONNECTOR_INTAKE_PORTS=udp=$(listen INTAKE_UDP 514),tls=6514,snmp=$(listen INTAKE_SNMP 162)"
        line "CONNECTOR_BUSY=$(setting INTAKE_BUSY)"
        line "PYTHONDONTWRITEBYTECODE=1"
        line "PYTHONUNBUFFERED=1"
        value=$(setting STRATUM_LOG_FORMAT); line "STRATUM_LOG_FORMAT=${value:-text}"
        value=$(setting STRATUM_LOG_LEVEL); line "STRATUM_LOG_LEVEL=${value:-info}"
        value=$(setting STRATUM_ROUTING); line "STRATUM_ROUTING=${value:-1}"
        for name in CF_ACCESS_CLIENT_ID CF_ACCESS_CLIENT_SECRET CONNECTOR_LAN_ADDRESS DEVICE_CA CONNECTOR_PROXY \
            CONNECTOR_SYSLOG_NAME CONNECTOR_SYSLOG_ADDRESSES; do
            value=$(setting "$name")
            [ -z "$value" ] || line "$name=$value"
        done
        [ -n "$TPM_GROUP" ] || line "CONNECTOR_KEY_STORE=file"
    } > "$DIR/service.env"
    umask "$old"
    # Low ports (514, 162) without being root. Raw sockets only for packet capture,
    # or where this computer does not let the service's group send pings.
    rights=CAP_NET_BIND_SERVICE
    raw=
    [ "$(setting COMPOSE_PROFILES)" != capture ] || raw=1
    group=$(id -g "$RUN_USER" 2>/dev/null || echo 0)
    range=$(cat /proc/sys/net/ipv4/ping_group_range 2>/dev/null || echo "0 2147483647")
    # shellcheck disable=SC2086 # two numbers
    set -- $range
    if [ "${1:-1}" -gt "$group" ] 2>/dev/null || [ "${2:-0}" -lt "$group" ] 2>/dev/null; then raw=1; fi
    [ -z "$raw" ] || rights="$rights CAP_NET_RAW"
    families="AF_INET AF_INET6 AF_UNIX AF_NETLINK"
    [ -z "$raw" ] || families="$families AF_PACKET"
    mkdir -p "$UNITS"
    {
        line "# Stratum site connector. Written by install.sh: changes here are replaced."
        line "[Unit]"
        line "Description=Stratum site connector"
        line "Documentation=https://$HUB/"
        line "After=network-online.target"
        line "Wants=network-online.target"
        line ""
        line "[Service]"
        line "Type=simple"
        line "User=$RUN_USER"
        line "Group=$(id -gn "$RUN_USER" 2>/dev/null || echo "$RUN_USER")"
        [ -z "$TPM_GROUP" ] || line "SupplementaryGroups=$TPM_GROUP"
        line "WorkingDirectory=$DIR"
        line "EnvironmentFile=$DIR/service.env"
        line "ExecStart=$DIR/venv/bin/python $DIR/connector_runtime.py"
        line "Restart=on-failure"
        line "RestartSec=10"
        line "SyslogIdentifier=$SERVICE"
        line "AmbientCapabilities=$rights"
        line "CapabilityBoundingSet=$rights"
        line "NoNewPrivileges=true"
        line "ProtectSystem=strict"
        line "ReadWritePaths=$STATE"
        line "ProtectHome=true"
        line "PrivateTmp=true"
        line "ProtectKernelTunables=true"
        line "ProtectKernelModules=true"
        line "ProtectControlGroups=true"
        line "RestrictAddressFamilies=$families"
        line "RestrictSUIDSGID=true"
        line "LockPersonality=true"
        line ""
        line "[Install]"
        line "WantedBy=multi-user.target"
    } > "$UNITS/$SERVICE.service"
    [ -z "$raw" ] || note "The service may open raw sockets (packet capture, or pings on this computer need it)"
    if [ -n "${STRATUM_SITE_NO_SYSTEMD:-}" ]; then
        say "The service file is written to $UNITS/$SERVICE.service and was not started (STRATUM_SITE_NO_SYSTEMD)."
        summary
    else
        started=$(date +%s)
        quiet "systemctl daemon-reload" systemctl daemon-reload
        quiet "systemctl enable" systemctl enable "$SERVICE" || true
        quiet "systemctl restart" systemctl restart "$SERVICE" ||
            { journalctl -u "$SERVICE" -n 30 --no-pager -o cat >> "$LOG" 2>&1 || true; tail_log; fail "The service did not start. See: stratum-site logs"; }
        sleep 3
        if systemctl is-active --quiet "$SERVICE"; then
            # The connector logs this event once the hub accepts it.
            tries=0
            until journalctl -u "$SERVICE" --since "@$started" --no-pager -o cat 2>/dev/null | grep -q 'connector\.connected'; do
                tries=$((tries + 1))
                [ "$tries" -le 30 ] || break
                [ "$tries" -gt 1 ] || say "Waiting for Stratum to accept it"
                systemctl is-active --quiet "$SERVICE" || break
                sleep 2
            done
            if ! systemctl is-active --quiet "$SERVICE"; then
                journalctl -u "$SERVICE" -n 30 --no-pager -o cat >> "$LOG" 2>&1 || true
                tail_log
                fail "The service stopped right after it started. See: stratum-site logs"
            fi
            if [ "$tries" -le 30 ]; then connected_note yes; else connected_note no; fi
            summary
            say ""
            say "It takes connector updates from Stratum by itself. For a new Python or"
            say "packages, Stratum says when to run: sudo stratum-site update"
        else
            journalctl -u "$SERVICE" -n 30 --no-pager -o cat >> "$LOG" 2>&1 || true
            tail_log
            fail "The service did not start. See: stratum-site logs"
        fi
    fi
fi
note "---- install.sh finished"
}

main "$@"
