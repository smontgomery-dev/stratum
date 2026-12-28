#!/bin/sh
# The Linux service of a site connector: its Python, its systemd unit, and the updates
# of both. install.sh calls "build", "swap", "unit" and "install"; a systemd timer runs
# "run" as root every minute. Docker installs have site-update.sh instead.
#
#   sudo sh /opt/stratum-site/site-service.sh status    what it is doing
#   sudo sh /opt/stratum-site/site-service.sh off       no automatic updates on this host
#   sudo sh /opt/stratum-site/site-service.sh on        automatic updates again
#   sudo sh /opt/stratum-site/site-service.sh remove    take the timer away
#
# The updater listens to nobody. It looks for an update the connector left in its state
# folder, copies it into a folder only root can open and lets outer_linux.py check two
# signatures there: the Stratum publisher's and this site's Stratum server's. It runs
# that check from the installed files, never from the update. Then it builds the new
# Python beside the one in use, swaps them, and goes back when the new version has not
# reached Stratum within ten minutes. .env, keys and pairing stay.
set -eu
umask 022
export LC_ALL=C

HERE=$(cd "$(dirname "$0")" && pwd)
DIR=${STRATUM_SITE_DIR:-/opt/stratum-site}
HOLDS=${STRATUM_SITE_STATE:-/var/lib/stratum-site} # what the connector may write
RUN_USER=${STRATUM_SITE_USER:-stratum-site}
UNITS=${STRATUM_SITE_UNITS:-/etc/systemd/system}
SERVICE=stratum-site
STATE=${STRATUM_UPDATER_STATE:-/var/lib/stratum-site-updater} # what only root may open
UNIT=stratum-site-update
CONFIRM=${STRATUM_UPDATER_CONFIRM:-600} # seconds the new version has to reach Stratum
EVERY=${STRATUM_UPDATER_EVERY:-20} # seconds between looks
LOOKS=3        # looks in a row that must be good
AGAIN=21600    # seconds before another try after a passing failure

# uv builds the Python. One pinned release, checked before it runs.
UV_VERSION=0.14.0
UV_X86_64=faea6f7a44be208b108a0356a889cad02491e558920276c8622cf8c9d2caca08
UV_AARCH64=b2e6fd5c9810c7a510850c23d53b673c46c38cbdf88c20c20a4e2f2fcc6c699c
PYTHON_VERSION=3.12

say() { printf '%s\n' "$*"; }
have() { command -v "$1" >/dev/null 2>&1; }

# Files of KEY=VALUE lines: "state" is kept, "journal" is the update under way.
get() { [ ! -f "$STATE/$1" ] || sed -n "s/^$2=//p" "$STATE/$1" | tail -n 1; }
# put FILE KEY VALUE [KEY VALUE ...], in one step that a power cut cannot halve.
put() {
    file=$1
    shift
    cp "$STATE/$file" "$STATE/$file.new" 2>/dev/null || : > "$STATE/$file.new"
    while [ $# -gt 1 ]; do
        grep -v "^$1=" "$STATE/$file.new" > "$STATE/$file.next" || true
        printf '%s=%s\n' "$1" "$2" >> "$STATE/$file.next"
        mv "$STATE/$file.next" "$STATE/$file.new"
        shift 2
    done
    sync "$STATE/$file.new" 2>/dev/null || sync
    mv "$STATE/$file.new" "$STATE/$file"
}

# What the connector reports to Stratum. It can read this folder and not write it.
status() {
    words=$(get state problem | tr -d '"\\' | tr -cd '[:print:]' | cut -c1-200)
    [ "$1" != off ] || words="Automatic updates are turned off on this computer."
    list=
    for old in $(get state rejected); do list="$list${list:+,}\"$old\""; done
    printf '{"at":%s,"state":"%s","problem":"%s","rejected":[%s]}\n' \
        "$(date +%s)" "$1" "$words" "$list" > "$DIR/updater/.status.tmp"
    chmod 644 "$DIR/updater/.status.tmp"
    mv "$DIR/updater/.status.tmp" "$DIR/updater/status.json"
}
resting() {
    if [ -f "$STATE/off" ]; then status off
    elif [ -n "$(get state problem)" ]; then status refused
    else status idle; fi
}

# ------------------------------------------------------------ Python and packages
# Each build has its own folder, runtime/NUMBER, and is never moved or changed after.
# venv is a link to the one in use, so a swap and the way back are one step.

wrong() { printf 'problem=%s\n' "$1"; exit 1; }
# Prints runtime=FOLDER, or problem=TEXT. What the programs say goes to stderr.
build() {
    case $(uname -m) in
        x86_64|amd64) target=x86_64-unknown-linux-musl sum=$UV_X86_64 ;;
        aarch64|arm64) target=aarch64-unknown-linux-musl sum=$UV_AARCH64 ;;
        *) wrong "The Linux service does not run on this processor ($(uname -m))." ;;
    esac
    mkdir -p "$DIR/runtime"
    scratch=$(mktemp -d "$DIR/runtime/.build.XXXXXX")
    trap 'rm -rf "$scratch"' EXIT
    uv=${STRATUM_UV:-$DIR/runtime/uv}
    if [ -z "${STRATUM_UV:-}" ] && ! "$uv" --version 2>/dev/null | grep -q "^uv $UV_VERSION "; then
        curl -fsSL -o "$scratch/uv.tar.gz" \
            "https://github.com/astral-sh/uv/releases/download/$UV_VERSION/uv-$target.tar.gz" >&2 ||
            wrong "Could not download uv from github.com. Allow this computer to reach github.com and pypi.org on TCP 443."
        echo "$sum  $scratch/uv.tar.gz" | sha256sum -c - >/dev/null 2>&1 ||
            wrong "The download of uv did not match its SHA-256."
        tar -xzf "$scratch/uv.tar.gz" -C "$scratch" --no-same-owner
        cp "$scratch/uv-$target/uv" "$uv.new"
        chmod 755 "$uv.new"
        mv "$uv.new" "$uv"
    fi
    number=$(date +%s)
    while [ -e "$DIR/runtime/$number" ]; do number=$((number + 1)); done
    made=$DIR/runtime/$number
    mkdir "$made"
    # Its own Python, in this folder: the computer's Python is not touched.
    export UV_PYTHON_INSTALL_DIR="$made/python" UV_CACHE_DIR="$scratch/cache" UV_NO_CONFIG=1
    export UV_PYTHON_PREFERENCE=only-managed UV_NO_PROGRESS=1 UV_LINK_MODE=copy
    undo() { rm -rf "$made"; wrong "$1"; }
    "$uv" python install --no-bin "$PYTHON_VERSION" >&2 ||
        undo "Could not download Python $PYTHON_VERSION. Allow this computer to reach github.com on TCP 443."
    "$uv" venv --python "$PYTHON_VERSION" "$made/venv" >&2 ||
        undo "Could not make the Python environment. Check the free space in $DIR."
    # Exactly the pinned packages, each checked against its SHA-256.
    "$uv" pip install --python "$made/venv/bin/python" --require-hashes -r "$HERE/requirements-connector.lock" >&2 ||
        undo "Could not install the Python packages. Allow this computer to reach pypi.org and files.pythonhosted.org on TCP 443."
    "$made/venv/bin/python" -c 'import cryptography, websockets, httpx, asyncssh' >&2 ||
        undo "The Python environment does not work on this computer."
    printf 'runtime=%s\n' "$made"
}

swap() {
    case $1 in "$DIR"/runtime/[0-9]*) ;; *) return 1 ;; esac
    [ -x "$1/venv/bin/python" ] || return 1
    [ -L "$DIR/venv" ] || rm -rf "$DIR/venv"
    rm -f "$DIR/.venv.new"
    ln -s "$1/venv" "$DIR/.venv.new"
    mv -T "$DIR/.venv.new" "$DIR/venv"
}
in_use() { used=$(readlink "$DIR/venv") && printf '%s' "${used%/venv}"; }
# Every build but the one in use.
tidy() {
    used=$(in_use) || return 0
    for old in "$DIR"/runtime/[0-9]* "$DIR"/runtime/.build.*; do
        [ ! -d "$old" ] || [ "$old" = "$used" ] || rm -rf "$old"
    done
}

# ------------------------------------------------------------------ the service
# service.env and the systemd unit, from .env. Nothing is started here.
line() { printf '%s\n' "$*"; }
setting() { sed -n "s/^$1=//p" "$DIR/.env" | tail -n 1; }
unit() {
    TPM_GROUP=$(setting SERVICE_TPM_GROUP)
    # The ports it listens on: the published ones, else the standard ones.
    listen() {
        value=$(setting "$1_PUBLISH")
        case $value in
            0.0.0.0:*) printf '%s' "${value##*:}" ;;
            *) value=$(setting "$1_PORT"); printf '%s' "${value:-$2}" ;;
        esac
    }
    intake=$(setting CONNECTOR_INTAKE)
    umask 077
    {
        line "# Written by site-service.sh from .env. Change .env, then run: sudo stratum-site update"
        line "CONNECTOR_KIND=native"
        line "CONNECTOR_HOST=$(setting CONNECTOR_HOST)"
        line "CONNECTOR_TRANSPORT=$(setting CONNECTOR_TRANSPORT)"
        line "CONNECTOR_TLS=$DIR/connector-secrets/site"
        line "OUTER_STATUS=$DIR/updater/status.json"
        line "CONNECTOR_STATE=$HOLDS"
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
    } > "$DIR/service.env.new"
    mv "$DIR/service.env.new" "$DIR/service.env"
    umask 022
    # Low ports (514, 162) without being root. Raw sockets only for packet capture,
    # or where this computer does not let the service's group send pings.
    rights=CAP_NET_BIND_SERVICE
    raw=
    case ,$(setting COMPOSE_PROFILES), in *,capture,*) raw=1 ;; esac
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
        line "# Stratum site connector. Written by site-service.sh: changes here are replaced."
        line "[Unit]"
        line "Description=Stratum Sensor"
        line "Documentation=https://$(setting CONNECTOR_HOST)/"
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
        line "ReadWritePaths=$HOLDS"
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
    } > "$UNITS/.$SERVICE.service.new"
    mv "$UNITS/.$SERVICE.service.new" "$UNITS/$SERVICE.service"
    decoys
    dns
}

# What a service beside the connector may not do or see.
locked() {
    line "NoNewPrivileges=true"
    line "ProtectSystem=strict"
    line "ProtectHome=true"
    line "InaccessiblePaths=-$HOLDS -$STATE -$DIR/connector-secrets -$DIR/syslog-tls -$DIR/trust -$DIR/.env -$DIR/service.env"
    line "PrivateTmp=true"
    line "PrivateDevices=true"
    line "ProtectProc=invisible"
    line "ProtectKernelTunables=true"
    line "ProtectKernelModules=true"
    line "ProtectKernelLogs=true"
    line "ProtectControlGroups=true"
    line "ProtectClock=true"
    line "ProtectHostname=true"
    line "RestrictNamespaces=true"
    line "RestrictRealtime=true"
    line "LockPersonality=true"
    line "MemoryDenyWriteExecute=true"
    line "SystemCallArchitectures=native"
    line "SystemCallFilter=@system-service"
    line "SystemCallFilter=~@privileged @resources"
}
# The decoys (decoy.py): two services apart from the connector and from each other, or
# none. Both run as users that exist only while they run, and see nothing of $DIR's
# secrets or of $HOLDS. "door" has the network and passes bytes on. "decoy" answers, and
# has no network but the socket of the door.
decoys() {
    if [ "$(setting DECOYS)" != 1 ]; then
        [ -f "$UNITS/$SERVICE-door.service" ] || return 0
        systemctl disable --now "$SERVICE-decoy" "$SERVICE-door" >/dev/null 2>&1 || true
        rm -f "$UNITS/$SERVICE-door.service" "$UNITS/$SERVICE-decoy.service"
        return 0
    fi
    for part in door decoy; do
        {
            line "# Written by site-service.sh: changes here are replaced."
            line "[Unit]"
            if [ "$part" = door ]; then
                line "Description=Stratum decoys: the ports"
                line "After=network-online.target"
                line "Wants=network-online.target"
            else
                line "Description=Stratum decoys: the fake services"
                line "After=$SERVICE-door.service"
                line "BindsTo=$SERVICE-door.service"
            fi
            line ""
            line "[Service]"
            line "DynamicUser=true"
            line "Restart=always"
            line "RestartSec=5"
            line "Environment=PYTHONDONTWRITEBYTECODE=1"
            if [ "$part" = door ]; then
                line "ExecStart=$DIR/venv/bin/python -I $DIR/decoy.py door"
                line "Environment=DECOY_CONNECTOR_UID=$(id -u "$RUN_USER" 2>/dev/null || echo 0)"
                line "RuntimeDirectory=stratum-decoy stratum-decoy/control stratum-decoy/stage"
                line "RuntimeDirectoryMode=0755"
                line "AmbientCapabilities=CAP_NET_BIND_SERVICE"
                line "CapabilityBoundingSet=CAP_NET_BIND_SERVICE"
                line "RestrictAddressFamilies=AF_INET AF_UNIX"
            else
                line "ExecStart=$DIR/venv/bin/python -I $DIR/decoy.py play"
                line "PrivateNetwork=true"
                line "CapabilityBoundingSet="
                line "PrivateUsers=true"
                line "RestrictAddressFamilies=AF_UNIX"
                line "InaccessiblePaths=-/run/stratum-decoy/control -/run/dbus"
            fi
            locked
            line "MemoryMax=96M"
            line "TasksMax=32"
            line "LimitCORE=0"
            line ""
            line "[Install]"
            line "WantedBy=multi-user.target"
        } > "$UNITS/.$SERVICE-$part.service.new"
        mv "$UNITS/.$SERVICE-$part.service.new" "$UNITS/$SERVICE-$part.service"
    done
}
# DNS for the site (dns_block.py), where it is allowed. Apart from the connector: the
# site's clients depend on it, so it goes on while the connector is stopped.
dns() {
    if [ "$(setting DNS)" != 1 ]; then
        [ -f "$UNITS/$SERVICE-dns.service" ] || return 0
        systemctl disable --now "$SERVICE-dns" >/dev/null 2>&1 || true
        rm -f "$UNITS/$SERVICE-dns.service"
        return 0
    fi
    {
        line "# Written by site-service.sh: changes here are replaced."
        line "[Unit]"
        line "Description=Stratum DNS blocking"
        line "After=network-online.target"
        line "Wants=network-online.target"
        line ""
        line "[Service]"
        line "DynamicUser=true"
        line "Restart=always"
        line "RestartSec=2"
        line "Environment=PYTHONDONTWRITEBYTECODE=1"
        line "ExecStart=$DIR/venv/bin/python -I $DIR/dns_block.py"
        line "Environment=DNS_CONNECTOR_UID=$(id -u "$RUN_USER" 2>/dev/null || echo 0)"
        line "RuntimeDirectory=stratum-dns"
        line "RuntimeDirectoryMode=0755"
        line "StateDirectory=stratum-dns"
        line "StateDirectoryMode=0700"
        line "AmbientCapabilities=CAP_NET_BIND_SERVICE"
        line "CapabilityBoundingSet=CAP_NET_BIND_SERVICE"
        line "RestrictAddressFamilies=AF_INET AF_UNIX"
        locked
        line "MemoryMax=256M"
        line "TasksMax=32"
        line "LimitCORE=0"
        line ""
        line "[Install]"
        line "WantedBy=multi-user.target"
    } > "$UNITS/.$SERVICE-dns.service.new"
    mv "$UNITS/.$SERVICE-dns.service.new" "$UNITS/$SERVICE-dns.service"
}
# Run the decoys and DNS of this version, where they are allowed.
decoys_on() {
    if [ -f "$UNITS/$SERVICE-dns.service" ]; then
        systemctl enable "$SERVICE-dns" >/dev/null 2>&1 || true
        systemctl restart "$SERVICE-dns" || say "The DNS service did not start. See: journalctl -u $SERVICE-dns"
    fi
    [ -f "$UNITS/$SERVICE-door.service" ] || return 0
    systemctl enable "$SERVICE-door" "$SERVICE-decoy" >/dev/null 2>&1 || true
    systemctl restart "$SERVICE-door" "$SERVICE-decoy" || say "The decoys did not start. The Stratum Sensor is not affected."
}

# ---------------------------------------------------------------------- updates

good_version() {
    case $1 in
        ''|*[!0-9.]*|.*|*.|*..*) return 1 ;;
        20[0-9][0-9].*.*.*) return 0 ;;
        *) return 1 ;;
    esac
}

is_rejected() { case " $(get state rejected) " in *" $1 "*) return 0 ;; *) return 1 ;; esac; }

# The end of an update. finish PROBLEM yes|no: yes waits for an administrator's retry.
finish() {
    version=$(get journal version)
    kept=
    for old in $(get state rejected); do [ "$old" = "$version" ] || kept="$kept $old"; done
    [ "$2" = no ] || kept="$kept $version"
    after=0
    if [ -n "$1" ] && [ "$2" = no ]; then after=$(($(date +%s) + AGAIN)); fi
    put state rejected "${kept# }" problem "$1" after "$after"
    put journal phase done
    [ -z "$1" ] && say "Update to $version: confirmed" || say "Update to $version: $1"
}

# Files of an update, from a folder into $DIR. Each is replaced in one step, so a
# script that runs keeps its own copy.
place() {
    for path in "$1"/* "$1"/.dockerignore; do
        [ -f "$path" ] || continue
        name=${path##*/}
        cp "$path" "$DIR/.$name.new"
        mv "$DIR/.$name.new" "$DIR/$name"
    done
}

# Whether the service runs and Stratum answered it, since this start, just now.
shown() { systemctl show "$SERVICE" -p "$1" 2>/dev/null | sed -n "s/^$1=//p"; }
works() {
    [ "$(shown ActiveState)" = active ] || return 1
    pid=$(shown MainPID)
    case $pid in ''|0|*[!0-9]*) return 1 ;; esac
    # Another start since the last look: it does not stay up.
    [ -z "$seen" ] || [ "$seen" = "$pid" ] || { seen=$pid; return 1; }
    seen=$pid
    began=$(shown ExecMainStartTimestampMonotonic)
    case $began in ''|0|*[!0-9]*) return 1 ;; esac
    up=$(cut -d. -f1 /proc/uptime)
    now=$(date +%s)
    began=$((now - up + began / 1000000))
    heard=$(stat -c %Y "$HOLDS/hub-contact" 2>/dev/null) || return 1
    [ "$heard" -ge "$began" ] && [ "$heard" -gt $((now - 90)) ]
}
confirmed() {
    good=0 waited=0 seen=
    while [ "$waited" -lt "$CONFIRM" ]; do
        if works; then
            good=$((good + 1))
            [ "$good" -lt "$LOOKS" ] || return 0
        else
            good=0
        fi
        sleep "$EVERY"
        waited=$((waited + EVERY))
        status "$1"
    done
    return 1
}


# The files and the Python of one version, its unit written by its own script. The last
# word of the version before is cleared, so that it does not count for this one.
start() {
    place "$1" && swap "$2" && sh "$DIR/site-service.sh" unit && sync &&
        systemctl daemon-reload && systemctl stop "$SERVICE" &&
        rm -f "$HOLDS/hub-contact" && systemctl start "$SERVICE" && decoys_on
}

switching() {
    status installing
    # The connector sees that word, takes no new work and finishes what it has.
    sleep "$EVERY"
    if start "$STATE/next" "$(get journal runtime)" >"$STATE/install.log" 2>&1; then
        put journal phase watching
    else
        put journal phase restoring reason "The new version could not be started."
    fi
}
watching() {
    status watching
    if confirmed watching; then
        finish "" no
        # Ports this version is the first to open. Only where a firewall is active.
        sh "$DIR/site-firewall.sh" apply >"$STATE/firewall.log" 2>&1 || true
        sh "$DIR/site-service.sh" install >/dev/null 2>&1 || true
    else
        put journal phase restoring reason "It did not reach Stratum within 10 minutes."
    fi
}
restoring() {
    status restoring
    tries=$(get journal tries)
    tries=$((${tries:-0} + 1))
    put journal tries "$tries"
    if start "$STATE/previous" "$(get journal before)" >"$STATE/back.log" 2>&1; then
        put journal phase checking
    elif [ "$tries" -ge 3 ]; then
        finish "$(get journal reason) The earlier version could not be started: run install.sh by hand." yes
    else
        sleep "$EVERY"
    fi
}
checking() {
    status restoring
    if confirmed restoring; then
        finish "$(get journal reason)" yes
    else
        # The old version does not get through either: the network, not the update.
        finish "Stratum could not be reached. The update is tried again." no
    fi
}
# From wherever the journal stands to the end.
go_on() {
    while :; do
        case $(get journal phase) in
            switching) switching ;;
            watching) watching ;;
            restoring) restoring ;;
            checking) checking ;;
            *) break ;;
        esac
    done
    rm -rf "$STATE/work" "$STATE/runner.sh"
    tidy
}

refuse() {
    put state problem "$1" after "${2:-0}"
    say "Update not taken: $1"
    resting
}

# Take an update that is waiting: check it, build it, then start the swap.
look() {
    after=$(get state after)
    [ "$(date +%s)" -ge "${after:-0}" ] || return 0
    mark=$(stat -c '%i.%Y.%s' "$HOLDS/outer/offer.json" 2>/dev/null) || return 0
    [ "$mark" != "$(get state seen)" ] || return 0
    put state seen "$mark"
    # install.sh writes the server's key. The connector's own copy is not relied on.
    [ -s "$STATE/server.pub" ] || { refuse "The Stratum server's key is not known. Run: sudo stratum-site update"; return 0; }
    status checking
    rm -rf "$STATE/work"
    mkdir -p "$STATE/work"
    issued=$(get state issued)
    said=$("$DIR/venv/bin/python" -I -B "$DIR/outer_linux.py" take "$HOLDS/outer" "$STATE/work" \
        --key "$STATE/server.pub" --issued "${issued:-0}" 2>/dev/null) || true
    answer() { printf '%s\n' "$said" | sed -n "s/^$1=//p" | tail -n 1; }
    version=$(answer version)
    given=$(answer issued)
    if ! good_version "$version" || [ ! -s "$STATE/work/linux.tar.gz" ]; then
        words=$(answer problem)
        refuse "${words:-The update could not be checked.}"
        return 0
    fi
    case $given in ''|*[!0-9]*) refuse "The update could not be checked."; return 0 ;; esac
    [ "$version" != "$(answer installed)" ] || { resting; return 0; }
    # Went back before: only again when an administrator asked, with a newer offer.
    if is_rejected "$version" && { [ "$(answer retry)" != 1 ] || [ "$given" -le "${issued:-0}" ]; }; then
        resting
        return 0
    fi
    seen=
    works || { refuse "The connector on this computer is not working yet."; return 0; }
    before=$(in_use) || { refuse "Run once on this computer: sudo stratum-site update"; return 0; }

    status building
    later=$(($(date +%s) + AGAIN))
    rm -rf "$STATE/next" "$STATE/previous.new"
    mkdir -p "$STATE/next" "$STATE/previous.new"
    tar -xmzf "$STATE/work/linux.tar.gz" -C "$STATE/next" --no-same-owner --no-same-permissions
    said=$(sh "$STATE/next/site-service.sh" build 2>"$STATE/build.log") || true
    made=$(answer runtime)
    if [ -z "$made" ]; then
        words=$(answer problem)
        refuse "${words:-The new version could not be built.}" "$later"
        return 0
    fi
    built=$("$made/venv/bin/python" -I -B -c 'import sys
sys.path.insert(0, sys.argv[1])
import connector_runtime, outer_linux
print(outer_linux.VERSION)' "$STATE/next" 2>>"$STATE/build.log") || built=
    put journal version "$version"
    if [ "$built" != "$version" ]; then
        finish "The new version does not start." yes
        tidy
        resting
        return 0
    fi
    # What is needed to go back, complete before anything changes.
    for path in "$STATE/next"/* "$STATE/next/.dockerignore"; do
        name=${path##*/}
        [ ! -f "$DIR/$name" ] || cp "$DIR/$name" "$STATE/previous.new/$name"
    done
    cp "$DIR/site-service.sh" "$STATE/runner.sh"
    rm -rf "$STATE/previous"
    mv "$STATE/previous.new" "$STATE/previous"
    put state issued "$given" problem ""
    put journal phase switching reason "" tries 0 runtime "$made" before "$before"
    say "Installing $version"
    go_on
}

run() {
    [ -f "$DIR/.env" ] && [ -e "$DIR/venv/bin/python" ] || [ -s "$STATE/journal" ] || exit 0
    if have flock; then
        exec 9>>"$STATE/lock"
        flock -n 9 || exit 0
    fi
    phase=$(get journal phase)
    case $phase in
        ''|done) ;;
        *)
            # After a restart: the old version's script goes on, not the new one's.
            if [ -f "$STATE/runner.sh" ] && [ -z "${STRATUM_RUNNER:-}" ]; then
                STRATUM_RUNNER=1 exec sh "$STATE/runner.sh" run
            fi
            go_on
            ;;
    esac
    [ -f "$STATE/off" ] || look
    resting
}

install() {
    script="$DIR/site-service.sh"
    if have systemctl && [ -d /run/systemd/system ]; then
        cat > "$UNITS/$UNIT.service" <<UNIT_FILE
[Unit]
Description=Update the Stratum Sensor
After=network-online.target
Wants=network-online.target

[Service]
Type=oneshot
TimeoutStartSec=infinity
Environment=STRATUM_SITE_DIR=$DIR STRATUM_SITE_STATE=$HOLDS STRATUM_SITE_USER=$RUN_USER
ExecStart=/bin/sh $script run
UNIT_FILE
        cat > "$UNITS/$UNIT.timer" <<UNIT_FILE
[Unit]
Description=Look for updates of the Stratum Sensor

[Timer]
OnBootSec=60
OnUnitInactiveSec=60

[Install]
WantedBy=timers.target
UNIT_FILE
        systemctl daemon-reload
        systemctl enable --now "$UNIT.timer" >/dev/null 2>&1
    else
        say "This host does not run systemd, so the Stratum Sensor's Python does not update itself."
        return 1
    fi
}

remove() {
    if have systemctl; then systemctl disable --now "$UNIT.timer" >/dev/null 2>&1 || true; fi
    rm -f "$UNITS/$UNIT.service" "$UNITS/$UNIT.timer"
    ! have systemctl || systemctl daemon-reload >/dev/null 2>&1 || true
    rm -rf "$STATE"
}

[ "$(id -u)" = 0 ] || { say "Run this as root or with sudo" >&2; exit 1; }
case ${1:-} in
    remove|build|swap|unit|decoys|tidy) ;;
    *)
        mkdir -p "$STATE" "$DIR/updater"
        chmod 700 "$STATE"
        chmod 755 "$DIR/updater"
        ;;
esac
# One line, read whole, because an update replaces this file while it runs.
case ${1:-} in
    build) build; exit ;;
    swap) swap "$2"; exit ;;
    unit) unit; exit ;;
    decoys) decoys_on; exit ;;
    tidy) tidy; exit ;;
    run) run; exit ;;
    install) install; exit ;;
    remove) remove; exit ;;
    off) : > "$STATE/off"; status off; say "Automatic updates are off on this host."; exit ;;
    on) rm -f "$STATE/off"; say "Automatic updates are on."; exit ;;
    status) cat "$DIR/updater/status.json" 2>/dev/null || say "It has not run yet."; exit ;;
    *) say "Usage: site-service.sh run | install | remove | off | on | status"; exit 1 ;;
esac
