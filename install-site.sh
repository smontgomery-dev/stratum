#!/bin/sh
# Stratum site connector for Linux and Raspberry Pi (x86-64, arm64, armv7).
#
# Your Stratum hub serves this script. In Sites > Connectors create a setup code,
# then on the site computer:
#
#   wget -O install.sh https://HUB/stratum/site/install.sh
#   sudo sh install.sh                      asks for the setup code, installs and pairs
#
# The code is read from the terminal, so it is not in the shell history or the
# process list. STRATUM_SETUP_CODE=... gives it to an unattended install instead.
# The one-line command from Sites > Connectors still works: it carries the code,
# installs curl if it is missing and checks this file's SHA-256 before running it.
#
#   sudo sh stratum-site.sh HUB TOKEN       install and pair
#   sudo sh /opt/stratum-site/install.sh    rebuild with the hub's current version
#   sudo sh /opt/stratum-site/site-update.sh off    no automatic updates of the image
#   sudo sh /opt/stratum-site/site-firewall.sh remove    take back the syslog firewall rules
#
# Installs what is missing (curl, tar, iproute2, Docker and Compose), pairs with a key made on this
# host, starts the connector and waits for it to connect. It dials out to the hub on TCP 443. If ufw or firewalld is
# active, it allows syslog (UDP 514) from this site's management networks only
# (site-firewall.sh). STRATUM_SYSLOG_FROM=10.1.0.0/16,... chooses other networks.
# STRATUM_SYSLOG_PORT=5514 and STRATUM_TRAP_PORT=5162 choose other UDP ports, for
# a host where another program holds 514 or 162. Devices must send to them.
#
# STRATUM_CAPTURE=1 lets Stratum administrators capture packets on this host's network
# cards (Troubleshooting > Packet capture). It starts a second, small container that may
# read network traffic. STRATUM_CAPTURE=0 removes it. The choice is kept for later runs.
#
# Behind a Cloudflare Access policy, pass a service token:
#   sudo CF_ACCESS_CLIENT_ID=... CF_ACCESS_CLIENT_SECRET=... sh stratum-site.sh HUB TOKEN
set -eu
umask 022

BUNDLE_SHA256=@BUNDLE_SHA256@
HUB_PIN='@HUB_PIN@'
# This hub's name and the SHA-256 of its certificate authority, for a run that
# asks for the setup code. Both are public. Empty in a copy the hub did not serve.
HUB_DEFAULT='@HUB@'
CA_PIN='@CA_PIN@'
case $HUB_DEFAULT in @*) HUB_DEFAULT= ;; esac
case $CA_PIN in @*) CA_PIN= ;; esac
# The public key this Stratum server signs updates with.
RELEASE_KEY='@RELEASE_KEY@'
# tls: the hub answers on TCP 443 itself. tunnel: through Cloudflare Tunnel.
TRANSPORT=@TRANSPORT@
DIR=${STRATUM_SITE_DIR:-/opt/stratum-site}
IMAGE=stratum-site-connector
SECRETS=connector-secrets/site

say() { printf '%s\n' "$*"; }
step() { printf '\n==> %s\n' "$*"; }
fail() { printf 'Error: %s\n' "$*" >&2; exit 1; }

[ "$(id -u)" = 0 ] || fail "Run this as root or with sudo"
# Kept in $DIR below. $0 may be relative, and the script changes folder.
SELF=$(readlink -f "$0" 2>/dev/null || printf '%s' "$0")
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
prompted=
if [ -z "$TOKEN" ] && [ -z "${STRATUM_SITE_FRESH:-}" ] &&
    ! { [ -f "$DIR/$SECRETS/cert.pem" ] && [ -f "$DIR/$SECRETS/key.pem" ]; }; then
    # Not paired yet and no code on the command line: ask for it, before anything
    # is installed. /dev/tty, so it also works when this script itself is piped in.
    answer=${STRATUM_SETUP_CODE:-}
    if [ -z "$answer" ]; then
        { : </dev/tty; } 2>/dev/null ||
            fail "No terminal to ask for the setup code. Set STRATUM_SETUP_CODE, or use the one-line command from Sites > Connectors"
        say "In Stratum, open Sites > Connectors and choose Create setup code."
        printf 'Paste the setup code here, then press Enter: ' >/dev/tty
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
[ -n "$HUB" ] || fail "Download this script from your Stratum hub (see Sites > Connectors), or run: sudo sh stratum-site.sh HUB TOKEN"
case $HUB in *[!A-Za-z0-9.-]*) fail "The hub address looks wrong: $HUB" ;; esac
[ -z "$prompted" ] || say "Setting up this site with $HUB."
scratch=$(mktemp -d)
trap 'rm -rf "$scratch"' EXIT

have() { command -v "$1" >/dev/null 2>&1; }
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
        flock) echo util-linux ;;
        ss) case $PKG in apt-get|zypper) echo iproute2 ;; *) echo iproute ;; esac ;;
        *) echo "$1" ;;
    esac
}
compose_ready() { docker compose version >/dev/null 2>&1 || have docker-compose; }

step "Checking what this computer needs"
# curl downloads, tar and gzip unpack, sha256sum checks the download, ss finds ports
# other programs hold, flock keeps this script and the updater apart.
missing=
for tool in curl tar gzip sha256sum ss flock; do
    have "$tool" || missing="$missing $tool"
done
if [ -n "$missing" ] || ! have docker || ! compose_ready; then
    [ "$PKG" != apt-get ] || apt_update || say "Continuing with the package lists this computer already has"
fi
if [ -n "$missing" ]; then
    packages=
    for tool in $missing; do packages="$packages $(package_of "$tool")"; done
    have curl || packages="$packages ca-certificates"
    say "Installing:$packages"
    # shellcheck disable=SC2086 # a list of package names
    if ! pkg_install $packages >/dev/null 2>&1; then
        # One of them has another name here: take the others.
        for package in $packages; do pkg_install "$package" >/dev/null 2>&1 || true; done
    fi
fi
for tool in curl tar gzip sha256sum; do
    have "$tool" || fail "This computer has no $tool and it could not be installed. Install $tool, then run this again"
done
have ss || say "Without ss (package iproute2) ports that other programs hold are not noticed."
if ! have docker; then
    say "Installing Docker Engine (get.docker.com)"
    if ! { curl -fsSL https://get.docker.com -o "$scratch/docker.sh" && sh "$scratch/docker.sh" </dev/null; }; then
        # 32-bit Raspberry Pi OS may be past Docker's own packages. Use the distribution's.
        say "Using this computer's own Docker packages instead"
        case $PKG in apt-get) package=docker.io ;; *) package=docker ;; esac
        { pkg_install "$package" && have docker; } || fail "Could not install Docker. Install it, then run this again"
    fi
fi
if ! compose_ready; then
    say "Installing Docker Compose"
    # docker-compose-plugin from Docker, docker-compose-v2 on Ubuntu, docker-compose
    # elsewhere. Take the first that this computer offers.
    for package in docker-compose-plugin docker-compose-v2 docker-compose; do
        if pkg_install "$package" >/dev/null 2>&1 && compose_ready; then break; fi
    done
fi
have systemctl && systemctl enable --now docker >/dev/null 2>&1 || true
# A TPM 2.0 on this host: the connector keeps its private key inside it, where
# it cannot be copied. STRATUM_SITE_TPM=0 leaves the key in a file.
# The choice is kept in .env below, so a later "docker compose up" keeps the TPM.
TPM_GROUP= TPM_RUN=
if [ -c /dev/tpmrm0 ] && [ "${STRATUM_SITE_TPM:-1}" != 0 ]; then
    TPM_GROUP=$(stat -c %g /dev/tpmrm0 2>/dev/null || echo "")
    case $TPM_GROUP in ''|*[!0-9]*) TPM_GROUP= ;; esac
    [ -z "$TPM_GROUP" ] || TPM_RUN="--device /dev/tpmrm0 --group-add $TPM_GROUP"
fi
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
say "Docker $(docker version --format '{{.Server.Version}}' 2>/dev/null) on $(uname -m)"

mkdir -p "$DIR/$SECRETS" "$DIR/trust"
cd "$DIR"
paired() { [ -f "$SECRETS/cert.pem" ] && [ -f "$SECRETS/key.pem" ]; }
if paired && [ -z "$TOKEN" ] && [ -z "${STRATUM_SITE_FRESH:-}" ]; then
    # Already paired: fetch the current files over mutual TLS, then run the newest script.
    # The state volume holds the key the connector rotated to (connector_link.py).
    step "Getting the current version from $HUB"
    docker image inspect "$IMAGE" >/dev/null 2>&1 || fail "The connector image is missing. Create a new command in Sites > Connectors"
    chown 10001 "$scratch"
    # The rotated key may be in the TPM: the request is then signed there.
    docker run --rm --tmpfs /tmp $TPM_RUN -e CONNECTOR_HOST="$HUB" -e CONNECTOR_TLS=/site-tls \
        -e CONNECTOR_TRANSPORT="$TRANSPORT" -e CF_ACCESS_CLIENT_ID -e CF_ACCESS_CLIENT_SECRET \
        -v "$DIR/$SECRETS:/site-tls:ro" -v stratum-site_updates:/state:ro -v "$scratch:/out" "$IMAGE" \
        python connector_enroll.py fetch /out install.sh bundle.tar.gz
    cp "$scratch/install.sh" "$DIR/install.sh"
    cp "$scratch/bundle.tar.gz" "$DIR/.bundle.tar.gz"
    STRATUM_SITE_FRESH=1 exec sh "$DIR/install.sh" "$HUB"
fi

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

step "Downloading the connector"
if [ -f "$DIR/.bundle.tar.gz" ] && [ -n "${STRATUM_SITE_FRESH:-}" ]; then
    mv "$DIR/.bundle.tar.gz" "$scratch/bundle.tar.gz"
else
    [ -n "$TOKEN" ] || fail "Create a new install command in Sites > Connectors"
    code=${TOKEN%.*}
    if [ "$TRANSPORT" = tunnel ]; then
        # Public certificate of the tunnel. The SHA-256 check below decides.
        set -- -fsS
        if [ -n "$CF_ACCESS_CLIENT_ID" ]; then
            set -- "$@" -H "CF-Access-Client-Id: $CF_ACCESS_CLIENT_ID" -H "CF-Access-Client-Secret: $CF_ACCESS_CLIENT_SECRET"
        fi
    else
        set -- -fsSk --pinnedpubkey "$HUB_PIN"
    fi
    # From a file: the code stays out of the process list.
    (umask 077; printf 'X-Stratum-Pair: %s\n' "$code" > "$scratch/pair")
    curl "$@" -H "@$scratch/pair" \
        -o "$scratch/bundle.tar.gz" "https://$HUB/stratum/site/bundle.tar.gz" ||
        fail "Could not download from $HUB. A setup code works once, for one hour: create a new one in Sites > Connectors. Otherwise check that this computer can reach $HUB on TCP 443"
    rm -f "$scratch/pair"
fi
echo "$BUNDLE_SHA256  $scratch/bundle.tar.gz" | sha256sum -c - >/dev/null 2>&1 ||
    fail "The download did not match. Nothing was changed"
# -m: today's time on every file. The archive has none, and Docker does not read a
# file again when its size and time are the ones it saw in the build before.
tar -xmzf "$scratch/bundle.tar.gz" -C "$DIR"
case $SELF in "$DIR/install.sh") ;; *) cp "$SELF" "$DIR/install.sh" ;; esac

step "Building the connector image (a few minutes on a Raspberry Pi)"
docker build -q -t "$IMAGE" -f Dockerfile.connector . >/dev/null

if ! paired; then
    step "Pairing with $HUB"
    [ -n "$TOKEN" ] || fail "Create a new install command in Sites > Connectors"
    chown 10001 "$SECRETS" && chmod 700 "$SECRETS"
    STRATUM_TOKEN=$TOKEN docker run --rm -e STRATUM_TOKEN -e CONNECTOR_HOST="$HUB" \
        -e CONNECTOR_TRANSPORT="$TRANSPORT" -e CF_ACCESS_CLIENT_ID -e CF_ACCESS_CLIENT_SECRET \
        -e CONNECTOR_TLS=/site-tls -v "$DIR/$SECRETS:/site-tls" "$IMAGE" python connector_enroll.py
fi

if [ ! -f .env ]; then
    networks=$(tr -d ' \n' < "$SECRETS/networks" 2>/dev/null || true)
    [ -n "$networks" ] || fail "The hub sent no management networks for this site"
    old=$(umask); umask 077
    {
        say "# Stratum site connector, written by install.sh."
        say "CONNECTOR_HOST=$HUB"
        say "CONNECTOR_TRANSPORT=$TRANSPORT"
        say "MANAGEMENT_CIDRS=$networks"
        if [ -n "$CF_ACCESS_CLIENT_ID" ]; then
            say "CF_ACCESS_CLIENT_ID=$CF_ACCESS_CLIENT_ID"
            say "CF_ACCESS_CLIENT_SECRET=$CF_ACCESS_CLIENT_SECRET"
        fi
    } > .env
    umask "$old"
fi

# Follow the hub's transport when it changes (for example after moving behind a tunnel).
if ! grep -qx "CONNECTOR_TRANSPORT=$TRANSPORT" .env; then
    old=$(umask); umask 077
    grep -v '^CONNECTOR_TRANSPORT=' .env > .env.next || true
    say "CONNECTOR_TRANSPORT=$TRANSPORT" >> .env.next
    mv .env.next .env
    umask "$old"
fi

# Syslog (UDP 514, TLS 6514) and SNMPv3 traps (UDP 162) from this site's devices.
# The connector forwards them to Stratum inside its encrypted hub link, so the
# main install opens no ports for them. A port another program holds stays
# unpublished, because Docker would not start the connector at all with it. Every
# run checks again. The other program is never stopped or changed.
setting() { sed -n "s/^$1=//p" .env | tail -n 1; }
store() {
    old=$(umask); umask 077
    grep -v "^$1=" .env > .env.next || true
    say "$1=$2" >> .env.next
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
        case $by in docker-proxy|unknown) by= ;; esac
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
        say "AGENT_PUBLISH=127.0.0.1:" >> .env
    else
        say "AGENT_PUBLISH=0.0.0.0:6516" >> .env
    fi
    umask "$old"
fi

# The TPM, when this host has one (see the top of this script).
if [ -n "$TPM_GROUP" ]; then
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
        compose --profile capture rm -sf capture >/dev/null 2>&1 || true
        ;;
    *) fail "STRATUM_CAPTURE must be 1 or 0" ;;
esac
[ "$(setting COMPOSE_PROFILES)" != capture ] || say "Packet capture is on: Stratum administrators can capture traffic this host sees."

# Syslog senders other than the site's management networks, kept for later runs.
if [ -n "${STRATUM_SYSLOG_FROM:-}" ]; then
    case $STRATUM_SYSLOG_FROM in none) ;; */0*|*[!0-9./,]*) fail "STRATUM_SYSLOG_FROM must be IPv4 networks separated by commas, or none" ;; esac
    old=$(umask); umask 077
    grep -v '^SYSLOG_FROM=' .env > .env.next || true
    say "SYSLOG_FROM=$STRATUM_SYSLOG_FROM" >> .env.next
    mv .env.next .env
    umask "$old"
fi

step "Checking the host firewall for syslog"
sh "$DIR/site-firewall.sh" apply || say "The connector still starts. Check the firewall for UDP 514, then run: sudo sh $DIR/site-firewall.sh apply"

step "Starting the connector"
compose up -d --force-recreate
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
    if [ "$tries" -le 30 ]; then
        say "Connected to Stratum."
    else
        say "Not connected to Stratum yet. The connector keeps trying. Allow outbound TCP 443 to $HUB."
        say "If this computer was paired before and that connector was removed in Stratum,"
        say "remove it here too (see below), then paste a new command."
    fi
    say ""
    say "The site connector is running and dials $HUB on TCP 443."
    say "Point device syslog at this host on ${syslog_at:+UDP $syslog_at or }TLS 6514."
    [ -z "$traps_at" ] || say "Point SNMPv3 traps at this host on UDP $traps_at."
    [ -z "$busy" ] || say "Not open because the port is taken: ${busy#,}"
    say "In Stratum, Sites > Connectors shows it as Connected within a minute."
    if sh "$DIR/site-update.sh" install; then
        say "Its image updates itself with Stratum. To turn that off: sudo sh $DIR/site-update.sh off"
    fi
    say "Folder: $DIR    Logs: cd $DIR && docker compose -f compose.connector.yaml logs connector"
    say "To remove it later, uninstall it in Stratum, then: cd $DIR && sudo sh site-firewall.sh remove && sudo sh site-update.sh remove && docker compose -f compose.connector.yaml down -v"
else
    fail "The connector did not start. See: cd $DIR && docker compose -f compose.connector.yaml logs connector"
fi
