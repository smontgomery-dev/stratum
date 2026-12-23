#!/bin/sh
# Host firewall for syslog and flow records at a Linux site connector. install.sh runs this.
#
#   sudo sh /opt/stratum-site/site-firewall.sh apply    allow the syslog, NetFlow and sFlow ports
#   sudo sh /opt/stratum-site/site-firewall.sh remove   take back this script's rules
#
# Adds rules to ufw or firewalld only when that one is active. It never installs
# or turns on a firewall. Rules it added are listed in .firewall-rules, and only
# those are removed. Allowed senders are the site's management networks. To
# choose them yourself, set SYSLOG_FROM in .env (comma-separated IPv4 networks,
# or none for no rules) and run apply again.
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
rich() { printf 'rule family="ipv4" source address="%s" port port="%s" protocol="udp" accept' "$2" "$1"; }

# One rule is "ufw - PORT NETWORK" or "firewalld ZONE PORT NETWORK".
present() {
    if [ "$1" = ufw ]; then
        ufw show added 2>/dev/null | grep -Eq "^ufw allow from $4 to any port $3 proto udp( |\$)"
    else
        firewall-cmd --permanent --zone="$2" --query-rich-rule="$(rich "$3" "$4")" >/dev/null 2>&1
    fi
}
add() {
    if [ "$1" = ufw ]; then
        ufw allow from "$4" to any port "$3" proto udp comment "$NOTE" >/dev/null
    else
        firewall-cmd --permanent --zone="$2" --add-rich-rule="$(rich "$3" "$4")" >/dev/null &&
            firewall-cmd --zone="$2" --add-rich-rule="$(rich "$3" "$4")" >/dev/null
    fi
}
drop() {
    if [ "$1" = ufw ]; then
        have ufw || return 0
        ufw delete allow from "$4" to any port "$3" proto udp >/dev/null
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
            say "Removed the $tool_ rule for UDP $port_ from $network_"
        else
            say "Could not remove the $tool_ rule for UDP $port_ from $network_"
            say "$rule" >> "$LIST.next"
        fi
    done < "$LIST"
    if [ -s "$LIST.next" ]; then mv "$LIST.next" "$LIST"; else rm -f "$LIST" "$LIST.next"; fi
}

# The site's networks: SYSLOG_FROM, else what Stratum last sent the connector,
# else what the site was installed with.
sources() {
    from=$(setting SYSLOG_FROM)
    if [ -z "$from" ] && have docker && docker volume inspect stratum-site_updates >/dev/null 2>&1; then
        from=$(docker run --rm --network none -v stratum-site_updates:/state:ro stratum-site-connector \
            python -c 'import json; print(json.load(open("/state/site-config.json"))["networks"])' 2>/dev/null || true)
        case $from in *[!0-9./,]*) from= ;; esac
    fi
    [ -n "$from" ] || from=$(setting MANAGEMENT_CIDRS)
    printf '%s' "$from"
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
    for open in $ports; do
        for network in $(printf '%s' "$from" | tr ',' ' '); do
            for tool in $tools; do
                case $tool in ufw) say "ufw - $open ${network%/32}" ;; *) say "firewalld $zone $open $network" ;; esac
            done
        done
    done > "$wanted"
    clean "$wanted"
    failed=0
    while read -r tool zone port_ network; do
        if present "$tool" "$zone" "$port_" "$network" </dev/null; then
            say "$tool already allows UDP $port_ from $network"
        elif add "$tool" "$zone" "$port_" "$network" </dev/null; then
            grep -qsxF "$tool $zone $port_ $network" "$LIST" || say "$tool $zone $port_ $network" >> "$LIST"
            say "Allowed UDP $port_ from $network in $tool"
        else
            say "Could not add the $tool rule for UDP $port_ from $network"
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
    fi
    return "$failed"
}

[ "$(id -u)" = 0 ] || { say "Run this with sudo" >&2; exit 1; }
case ${1:-} in
    apply) apply ;;
    remove) clean /dev/null ;;
    *) say "Usage: sudo sh $0 apply|remove" >&2; exit 2 ;;
esac
