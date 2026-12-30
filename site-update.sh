#!/bin/sh
# Keeps the outer part of a Linux site connector current: its image, Compose file and
# these scripts. install.sh sets it up; a systemd timer runs it as root every minute.
#
#   sudo sh /opt/stratum-site/site-update.sh status    what it is doing
#   sudo sh /opt/stratum-site/site-update.sh off       no automatic updates on this host
#   sudo sh /opt/stratum-site/site-update.sh on        automatic updates again
#   sudo sh /opt/stratum-site/site-update.sh remove    take the timer away
#
# It listens to nobody. It looks for an update the connector left in its own volume,
# copies it into a folder only root can open and lets outer_update.py check two
# signatures there: the Stratum publisher's and this site's Stratum server's. It runs
# that check from the installed image, never from the update. Then it builds the new
# image while the old connector keeps working, swaps them, and goes back when the new
# one has not reached Stratum within ten minutes. .env, keys and pairing stay.
set -eu
umask 022
export LC_ALL=C

DIR=${STRATUM_SITE_DIR:-/opt/stratum-site}
STATE=${STRATUM_UPDATER_STATE:-/var/lib/stratum-site-updater}
IMAGE=stratum-site-connector
VOLUME=stratum-site_updates
UNIT=stratum-site-update
CONFIRM=${STRATUM_UPDATER_CONFIRM:-600} # seconds the new version has to reach Stratum
EVERY=${STRATUM_UPDATER_EVERY:-20} # seconds between looks
LOOKS=3        # looks in a row that must be good
AGAIN=21600    # seconds before another try after a passing failure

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

compose() {
    if docker compose version >/dev/null 2>&1; then
        docker compose -f compose.connector.yaml "$@"
    else
        docker-compose -f compose.connector.yaml "$@"
    fi
}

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

# Whether the connector runs and Stratum answered it, since this start, just now.
works() {
    id=$(cd "$DIR" && compose ps -q connector 2>/dev/null | head -n 1)
    [ -n "$id" ] || return 1
    now=$(docker inspect -f '{{.State.Running}} {{.RestartCount}} {{.State.StartedAt}}' "$id" 2>/dev/null) || return 1
    case $now in "true "*) ;; *) return 1 ;; esac
    # Another start since the last look: it does not stay up.
    [ -z "$seen" ] || [ "$seen" = "$now" ] || { seen=$now; return 1; }
    seen=$now
    heard=$(stat -c %Y "$(docker volume inspect -f '{{.Mountpoint}}' "$VOLUME")/hub-contact" 2>/dev/null) || return 1
    began=$(date -d "${now##* }" +%s 2>/dev/null) || return 1
    [ "$heard" -ge "$began" ] && [ "$heard" -gt $(($(date +%s) - 90)) ]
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

# The last word of the version before is cleared, so that it does not count for this one.
start() {
    (
        cd "$DIR"
        compose stop connector || true
        rm -f "$(docker volume inspect -f '{{.Mountpoint}}' "$VOLUME")/hub-contact"
        compose up -d --force-recreate
    ) >"$STATE/$1" 2>&1
}

switching() {
    status installing
    # The connector sees that word, takes no new work and finishes what it has.
    sleep "$EVERY"
    if docker tag "$IMAGE:next" "$IMAGE" && place "$STATE/next" &&
        start install.log; then
        put journal phase watching
    else
        put journal phase restoring reason "The new version could not be started."
    fi
}
watching() {
    status watching
    if confirmed watching; then
        finish "" no
        sh "$DIR/site-update.sh" install >/dev/null 2>&1 || true
        docker rmi "$IMAGE:next" >/dev/null 2>&1 || true
    else
        put journal phase restoring reason "It did not reach Stratum within 10 minutes."
    fi
}
restoring() {
    status restoring
    tries=$(get journal tries)
    tries=$((${tries:-0} + 1))
    put journal tries "$tries"
    if docker tag "$IMAGE:previous" "$IMAGE" && place "$STATE/previous" &&
        start back.log; then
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
}

refuse() {
    put state problem "$1" after "${2:-0}"
    say "Update not taken: $1"
    resting
}

# This host's own copy of the server's public key. install.sh writes it; without that,
# the key the connector pinned is taken once.
server_key() {
    [ ! -s "$STATE/server.pub" ] || return 0
    docker run --rm --network none -v "$VOLUME:/state:ro" "$IMAGE" cat /state/release.pub 2>/dev/null |
        tr -cd 'A-Za-z0-9+/=' | cut -c1-100 > "$STATE/server.new" || true
    [ -s "$STATE/server.new" ] || return 1
    mv "$STATE/server.new" "$STATE/server.pub"
}

# Take an update that is waiting: check it, build it, then start the swap.
look() {
    after=$(get state after)
    [ "$(date +%s)" -ge "${after:-0}" ] || return 0
    mount=$(docker volume inspect -f '{{.Mountpoint}}' "$VOLUME" 2>/dev/null) || return 0
    [ -n "$mount" ] || return 0
    mark=$(stat -c '%i.%Y.%s' "$mount/outer/offer.json" 2>/dev/null) || return 0
    [ "$mark" != "$(get state seen)" ] || return 0
    put state seen "$mark"
    server_key || { refuse "The Stratum server's key is not known yet. It is tried again."; return 0; }
    status checking
    rm -rf "$STATE/work"
    mkdir -p "$STATE/work"
    issued=$(get state issued)
    said=$(docker run --rm --network none --read-only --cap-drop ALL --cap-add DAC_OVERRIDE \
        --user 0:0 -v "$VOLUME:/state:ro" -v "$STATE/work:/out" -v "$STATE/server.pub:/server.pub:ro" \
        "$IMAGE" python -I /srv/outer_update.py take /state/outer /out \
        --key /server.pub --issued "${issued:-0}" 2>/dev/null) || true
    answer() { printf '%s\n' "$said" | sed -n "s/^$1=//p" | tail -n 1; }
    version=$(answer version)
    given=$(answer issued)
    if ! good_version "$version" || [ ! -s "$STATE/work/outer.tar.gz" ]; then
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

    status building
    later=$(($(date +%s) + AGAIN))
    rm -rf "$STATE/next" "$STATE/previous.new"
    mkdir -p "$STATE/next" "$STATE/previous.new"
    # -m: today's time on every file. The archive has none, and Docker does not read a
    # file again when its size and time are the ones it saw in the build before.
    tar -xmzf "$STATE/work/outer.tar.gz" -C "$STATE/next" --no-same-owner --no-same-permissions
    if ! docker build -q -t "$IMAGE:next" -f "$STATE/next/Dockerfile.connector" "$STATE/next" >"$STATE/build.log" 2>&1; then
        refuse "The new image could not be built. Check that this host reaches Docker Hub and PyPI, and its free space." "$later"
        return 0
    fi
    built=$(docker run --rm --network none "$IMAGE:next" python -c \
        'import connector_runtime, outer_update, outer_version; print(outer_version.DOCKER)' 2>/dev/null) || built=
    put journal version "$version"
    if [ "$built" != "$version" ]; then
        finish "The new image does not start." yes
        resting
        return 0
    fi
    # What is needed to go back, complete before anything changes.
    for path in "$STATE/next"/* "$STATE/next/.dockerignore"; do
        name=${path##*/}
        [ ! -f "$DIR/$name" ] || cp "$DIR/$name" "$STATE/previous.new/$name"
    done
    cp "$DIR/site-update.sh" "$STATE/runner.sh"
    rm -rf "$STATE/previous"
    mv "$STATE/previous.new" "$STATE/previous"
    docker tag "$IMAGE" "$IMAGE:previous"
    put state issued "$given" problem ""
    put journal phase switching reason "" tries 0
    say "Installing $version"
    go_on
}

# An install from before the relay had its web page: publish TCP 447 once, when nothing
# else holds it. A choice that somebody wrote into .env stays.
web_port() {
    grep -q '^WEB_PUBLISH=' "$DIR/.env" && return 0
    grep -q 'WEB_PUBLISH' "$DIR/compose.connector.yaml" || return 0
    have ss || return 0
    [ -z "$(ss -Hltn 'sport = :447' 2>/dev/null)" ] || return 0
    (
        umask 077
        sed -e '$a\' "$DIR/.env" > "$DIR/.env.next" &&
            printf 'WEB_PUBLISH=0.0.0.0:447\n' >> "$DIR/.env.next" &&
            mv "$DIR/.env.next" "$DIR/.env"
    ) || return 0
    (cd "$DIR" && compose up -d connector) >/dev/null 2>&1 || true
    say "Published TCP 447 for the relay's web page"
}

run() {
    [ -f "$DIR/.env" ] && [ -f "$DIR/compose.connector.yaml" ] || exit 0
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
            until docker info >/dev/null 2>&1; do sleep "$EVERY"; done
            go_on
            ;;
    esac
    web_port
    [ -f "$STATE/off" ] || look
    resting
}

install() {
    script="$DIR/site-update.sh"
    if have systemctl && [ -d /run/systemd/system ]; then
        cat > "/etc/systemd/system/$UNIT.service" <<UNIT_FILE
[Unit]
Description=Update the Stratum Relay
After=docker.service network-online.target
Wants=network-online.target

[Service]
Type=oneshot
TimeoutStartSec=infinity
Environment=STRATUM_SITE_DIR=$DIR
ExecStart=/bin/sh $script run
UNIT_FILE
        cat > "/etc/systemd/system/$UNIT.timer" <<UNIT_FILE
[Unit]
Description=Look for updates of the Stratum Relay

[Timer]
OnBootSec=60
OnUnitInactiveSec=60

[Install]
WantedBy=timers.target
UNIT_FILE
        systemctl daemon-reload
        systemctl enable --now "$UNIT.timer" >/dev/null 2>&1
    elif [ -d /etc/cron.d ]; then
        printf 'PATH=/usr/sbin:/usr/bin:/sbin:/bin:/usr/local/bin\n* * * * * root STRATUM_SITE_DIR=%s sh %s run >/dev/null 2>&1\n' \
            "$DIR" "$script" > "/etc/cron.d/$UNIT"
    else
        say "This host has neither systemd nor cron, so the Stratum Relay's image does not update itself."
        return 1
    fi
}

remove() {
    if have systemctl; then systemctl disable --now "$UNIT.timer" >/dev/null 2>&1 || true; fi
    rm -f "/etc/systemd/system/$UNIT.service" "/etc/systemd/system/$UNIT.timer" "/etc/cron.d/$UNIT"
    ! have systemctl || systemctl daemon-reload >/dev/null 2>&1 || true
    rm -rf "$STATE"
    docker rmi "$IMAGE:previous" "$IMAGE:next" >/dev/null 2>&1 || true
}

[ "$(id -u)" = 0 ] || { say "Run this as root or with sudo" >&2; exit 1; }
if [ "${1:-}" != remove ]; then
    mkdir -p "$STATE" "$DIR/updater"
    chmod 700 "$STATE"
    chmod 755 "$DIR/updater"
fi
# One line, read whole, because an update replaces this file while it runs.
case ${1:-} in
    run) run; exit ;;
    install) install; exit ;;
    remove) remove; exit ;;
    off) : > "$STATE/off"; status off; say "Automatic updates are off on this host."; exit ;;
    on) rm -f "$STATE/off"; say "Automatic updates are on."; exit ;;
    status) cat "$DIR/updater/status.json" 2>/dev/null || say "It has not run yet."; exit ;;
    *) say "Usage: site-update.sh run | install | remove | off | on | status"; exit 1 ;;
esac
