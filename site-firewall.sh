#!/bin/sh
# Host firewall for what devices and DHCP/DNS agents send to a Linux site connector.
# install.sh runs this, and so does an update of the Linux service.
#
#   sudo sh /opt/stratum-site/site-firewall.sh apply    allow the ports it receives on
#   sudo sh /opt/stratum-site/site-firewall.sh remove   take back this script's rules
#
# Adds rules to ufw or firewalld only when that one is active. It never installs
# or turns on a firewall. Rules it added are listed in .firewall-rules, and only
# those are removed. Allowed senders are the site's management networks. To
# choose them yourself, set SYSLOG_FROM in .env (comma-separated IPv4 networks,
# or none for no rules) and run apply again. The port for DHCP/DNS agents (TCP 6516)
# and the relay's web page (TCP 447) are always for the site's own networks: SYSLOG_FROM
# is about device records.
set -eu

DIR=$(cd "$(dirname "$0")" && pwd)
LIST=$DIR/.firewall-rules
NOTE='Stratum site connector syslog'
export LC_ALL=C

say() { printf '%s\n' "$*"; }
setting() { [ ! -f "$DIR/.env" ] || sed -n "s/^$1=//p" "$DIR/.env" | tail -n 1 | tr -d ' \r'; }
have() { command -v "$1" >/dev/null 2>&1; }
ufw_active() { have ufw && ufw status 2>/dev/null | grep -q '^Status: active'; }
firewalld_active() { have firewall-cmd && firewall-cmd --state >/dev/null 2>&1; }
# A port is 514 for UDP or 6514/tcp for TCP.
kind() { case $1 in */tcp) printf tcp ;; *) printf udp ;; esac; }
words() { case $1 in */tcp) printf 'TCP %s' "${1%/tcp}" ;; *) printf 'UDP %s' "$1" ;; esac; }
rich() { printf 'rule family="ipv4" source address="%s" port port="%s" protocol="%s" accept' "$2" "${1%/tcp}" "$(kind "$1")"; }

# One rule is "ufw - PORT NETWORK" or "firewalld ZONE PORT NETWORK".
present() {
    if [ "$1" = ufw ]; then
        ufw show added 2>/dev/null | grep -Eq "^ufw allow from $4 to any port ${3%/tcp} proto $(kind "$3")( |\$)"
    else
        firewall-cmd --permanent --zone="$2" --query-rich-rule="$(rich "$3" "$4")" >/dev/null 2>&1
    fi
}
add() {
    if [ "$1" = ufw ]; then
        ufw allow from "$4" to any port "${3%/tcp}" proto "$(kind "$3")" comment "$NOTE" >/dev/null
    else
        firewall-cmd --permanent --zone="$2" --add-rich-rule="$(rich "$3" "$4")" >/dev/null &&
            firewall-cmd --zone="$2" --add-rich-rule="$(rich "$3" "$4")" >/dev/null
    fi
}
drop() {
    if [ "$1" = ufw ]; then
        have ufw || return 0
        ufw delete allow from "$4" to any port "${3%/tcp}" proto "$(kind "$3")" >/dev/null
    elif firewalld_active; then
        firewall-cmd --zone="$2" --remove-rich-rule="$(rich "$3" "$4")" >/dev/null 2>&1 || true
        firewall-cmd --permanent --zone="$2" --remove-rich-rule="$(rich "$3" "$4")" >/dev/null
    else
        have firewall-offline-cmd || return 0
        firewall-offline-cmd --zone="$2" --remove-rich-rule="$(rich "$3" "$4")" >/dev/null
    fi
}

# Remove the rules this script added, except those listed in the file $1.
clean() {
    [ -f "$LIST" ] || return 0
    : > "$LIST.next"
    while read -r tool_ zone_ port_ network_; do
        [ -n "$network_" ] || continue
        rule="$tool_ $zone_ $port_ $network_"
        if grep -qxF "$rule" "$1"; then
            say "$rule" >> "$LIST.next"
        elif ! present "$tool_" "$zone_" "$port_" "$network_" </dev/null && { [ "$tool_" = ufw ] || firewalld_active; }; then
            : # already removed by hand
        elif drop "$tool_" "$zone_" "$port_" "$network_" </dev/null; then
            say "Removed the $tool_ rule for $(words "$port_") from $network_"
        else
            say "Could not remove the $tool_ rule for $(words "$port_") from $network_"
            say "$rule" >> "$LIST.next"
        fi
    done < "$LIST"
    if [ -s "$LIST.next" ]; then mv "$LIST.next" "$LIST"; else rm -f "$LIST" "$LIST.next"; fi
}

# Who may send records: SYSLOG_FROM, else the site's networks, which are what Stratum
# last sent the connector, else what the site was installed with.
sources() {
    from=$(setting SYSLOG_FROM)
    [ -n "$from" ] || from=$(networks)
    printf '%s' "$from"
}
networks() {
    from=
    if have docker && docker volume inspect stratum-site_updates >/dev/null 2>&1; then
        from=$(docker run --rm --network none -v stratum-site_updates:/state:ro stratum-site-connector \
            python -c 'import json; print(json.load(open("/state/site-config.json"))["networks"])' 2>/dev/null || true)
        case $from in *[!0-9./,]*) from= ;; esac
    fi
    [ -n "$from" ] || from=$(setting MANAGEMENT_CIDRS)
    printf '%s' "$from"
}

# The rules that let NETWORKS ($2) reach a port, for every active firewall.
list() {
    for network in $(printf '%s' "$2" | tr ',' ' '); do
        for tool in $tools; do
            case $tool in ufw) say "ufw - $1 ${network%/32}" ;; *) say "firewalld $zone $1 $network" ;; esac
        done
    done
}

apply() {
    publish=$(setting INTAKE_UDP_PUBLISH)
    port=${publish##*:}
    case $publish in ''|127.*) port= ;; esac
    case $port in *[!0-9]*) port= ;; esac
    # NetFlow, sFlow and RADIUS accounting, where install.sh published them.
    ports=$port
    for name in FLOW_NETFLOW_PUBLISH FLOW_SFLOW_PUBLISH RADIUS_ACCT_PUBLISH; do
        publish=$(setting "$name")
        case $publish in ''|127.*) continue ;; esac
        case ${publish##*:} in ''|*[!0-9]*) ;; *) ports="$ports ${publish##*:}" ;; esac
    done
    # The Linux service listens on this computer itself. Docker opens the ports it
    # publishes past ufw and firewalld, so there these rules would change nothing.
    agents=
    if [ "$(setting SITE_MODE)" = linux ]; then
        publish=$(setting INTAKE_SNMP_PUBLISH) # traps
        case $publish in ''|127.*|*:|*:*[!0-9]*) ;; *) ports="$ports ${publish##*:}" ;; esac
        case $(setting INTAKE_TLS_PUBLISH) in ''|127.*) ;; *) ports="$ports 6514/tcp" ;; esac
        case $(setting AGENT_PUBLISH) in ''|127.*) ;; *) agents=6516/tcp ;; esac
        # The relay's web page, for the site's own networks like the agents' port.
        agents="$agents 447/tcp"
    fi
    # Decoys (decoy.py): open to every private address, because an intruder can be in any
    # network of the site. The door there answers only the site's own ones.
    decoys=
    [ "$(setting DECOYS)" != 1 ] || decoys="23/tcp 80/tcp 445/tcp"
    # DNS (dns_block.py): clients can be in any private network of the site, too. Closed
    # inside until it is turned on in Stratum.
    [ "$(setting DNS)" != 1 ] || decoys="$decoys 53 53/tcp"
    own=$(networks)
    case $own in */0*|*[!0-9./,]*) own= ;; esac
    from=$(sources)
    case $from in
        none) from= ;;
        */0*|*[!0-9./,]*)
            say "SYSLOG_FROM in $DIR/.env must list IPv4 networks (not every address). The firewall was not changed"
            return 1 ;;
    esac
    wanted=$(mktemp)
    trap 'rm -f "$wanted"' EXIT
    tools=
    zone=
    if ufw_active; then tools=ufw; fi
    if firewalld_active; then
        tools="$tools firewalld"
        # The zone of the interface with the default route, else the default zone.
        link=$(ip -4 route show default 2>/dev/null | sed -n 's/.* dev \([^ ]*\).*/\1/p' | head -n 1)
        [ -z "$link" ] || zone=$(firewall-cmd --get-zone-of-interface="$link" 2>/dev/null || true)
        [ -n "$zone" ] || zone=$(firewall-cmd --get-default-zone)
    fi
    {
        for open in $ports; do list "$open" "$from"; done
        for open in $agents; do list "$open" "$own"; done
        for open in $decoys; do list "$open" 10.0.0.0/8,172.16.0.0/12,192.168.0.0/16; done
    } > "$wanted"
    clean "$wanted"
    failed=0
    while read -r tool zone port_ network; do
        if present "$tool" "$zone" "$port_" "$network" </dev/null; then
            say "$tool already allows $(words "$port_") from $network"
        elif add "$tool" "$zone" "$port_" "$network" </dev/null; then
            grep -qsxF "$tool $zone $port_ $network" "$LIST" || say "$tool $zone $port_ $network" >> "$LIST"
            say "Allowed $(words "$port_") from $network in $tool"
        else
            say "Could not add the $tool rule for $(words "$port_") from $network"
            failed=1
        fi
    done < "$wanted"
    if [ -z "$port" ]; then
        say "Syslog over UDP is not published on this host, so it cannot arrive."
        say "Free the port if another program holds it (sudo ss -lunp 'sport = :514') and run:"
        say "sudo sh $DIR/install.sh   or use another port: sudo STRATUM_SYSLOG_PORT=5514 sh $DIR/install.sh"
    elif [ -z "$from" ]; then
        say "No firewall rule for syslog (SYSLOG_FROM is none)"
    elif [ -z "$tools" ]; then
        say "Neither ufw nor firewalld is active, so no firewall rule was added."
        say "If another firewall protects this host, allow UDP $port from $from"
        [ -z "$agents" ] || say "and TCP 6516 (DHCP/DNS agents) from $own"
    fi
    return "$failed"
}

[ "$(id -u)" = 0 ] || { say "Run this with sudo" >&2; exit 1; }
case ${1:-} in
    apply) apply ;;
    remove) clean /dev/null ;;
    *) say "Usage: sudo sh $0 apply|remove" >&2; exit 2 ;;
esac
