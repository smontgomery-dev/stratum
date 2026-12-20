#!/bin/sh
# Prepare a Patroni PostgreSQL cluster for Stratum: one command on a Patroni node.
#
#   sudo sh install-database.sh --vip pg.example.net --app-networks 10.20.0.0/24
#
# It creates the stratum role and database, checks TLS, replication and each
# node's Patroni /primary health check, and prints the pg_hba entry, the
# FortiGate virtual server and the settings to enter in Stratum. Stratum builds
# its own tables when it connects (Settings > Database > Prepare and switch).
#
#   --vip NAME           Address of the FortiGate virtual server (as Stratum uses it)
#   --vip-ip ADDRESS     Its IP address, for the FortiGate commands. Default: --vip
#   --app-networks CIDRS Networks of the Stratum servers, comma-separated
#   --database NAME      Default stratum
#   --user NAME          Default stratum
#   --reset-password     Give the existing role a new password
#   --patroni-config F   Default /etc/patroni/patroni.yml, then /etc/patroni.yml
#   --rest-port PORT     Patroni REST API port. Default 8008
#   --rest-scheme S      http or https. Default: read from the Patroni config
#   --interface NAME     FortiGate interface the virtual server listens on. Default port1
#
# Running it again changes nothing that is already right. The password is shown
# once, when it is set; it is never written to a file or a log by this script.
set -eu

VIP="" VIP_IP="" NETWORKS="" DATABASE="stratum" ROLE="stratum" RESET=0
CONFIG="" REST_PORT=8008 SCHEME="" INTERFACE="port1"
while [ $# -gt 0 ]; do
  case "$1" in
    --vip) VIP="$2"; shift 2 ;;
    --vip-ip) VIP_IP="$2"; shift 2 ;;
    --app-networks) NETWORKS="$2"; shift 2 ;;
    --database) DATABASE="$2"; shift 2 ;;
    --user) ROLE="$2"; shift 2 ;;
    --reset-password) RESET=1; shift ;;
    --patroni-config) CONFIG="$2"; shift 2 ;;
    --rest-port) REST_PORT="$2"; shift 2 ;;
    --rest-scheme) SCHEME="$2"; shift 2 ;;
    --interface) INTERFACE="$2"; shift 2 ;;
    -h|--help) sed -n '2,23p' "$0"; exit 0 ;;
    *) echo "Unknown option: $1 (see --help)" >&2; exit 2 ;;
  esac
done

ok() { printf '  \033[32mok\033[0m    %s\n' "$*"; }
warn() { printf '  \033[33mwarn\033[0m  %s\n' "$*"; WARNINGS=$((WARNINGS + 1)); }
fail() { printf '  \033[31mfail\033[0m  %s\n' "$*" >&2; exit 1; }
WARNINGS=0

name_ok() { printf '%s' "$1" | grep -Eq '^[a-z_][a-z0-9_]{0,62}$'; }
name_ok "$DATABASE" || fail "--database must be lower-case letters, digits and _"
name_ok "$ROLE" || fail "--user must be lower-case letters, digits and _"
[ -n "$VIP" ] || fail "--vip is required: the FortiGate virtual server's DNS name or IP"
printf '%s' "$VIP" | grep -Eq '^[A-Za-z0-9.:-]+$' || fail "--vip is not a host name or IP address"
[ -n "$VIP_IP" ] || VIP_IP="$VIP"
case "$REST_PORT" in *[!0-9]*|"") fail "--rest-port must be a number" ;; esac
if [ -n "$NETWORKS" ]; then
  for n in $(printf '%s' "$NETWORKS" | tr ',' ' '); do
    printf '%s' "$n" | grep -Eq '^[0-9A-Fa-f.:]+/[0-9]{1,3}$' || fail "--app-networks: $n is not a network such as 10.20.0.0/24"
  done
fi

echo "Stratum database setup"
echo

# 1. Patroni: who leads, and where each member's REST API is.
if [ -z "$CONFIG" ]; then
  for f in /etc/patroni/patroni.yml /etc/patroni.yml /etc/patroni/config.yml; do
    [ -r "$f" ] && { CONFIG="$f"; break; }
  done
fi
[ -n "$CONFIG" ] && [ -r "$CONFIG" ] || fail "Patroni configuration not found. Pass --patroni-config FILE."
command -v patronictl >/dev/null 2>&1 || fail "patronictl not found. Run this on a Patroni node."
command -v python3 >/dev/null 2>&1 || fail "python3 is needed to read patronictl's output."
MEMBERS=$(patronictl -c "$CONFIG" list -f json 2>/dev/null) || fail "patronictl list failed. Is Patroni running?"
LEADERS=$(printf '%s' "$MEMBERS" | python3 -c '
import json, sys
rows = json.load(sys.stdin)
print(sum(1 for r in rows if r.get("Role") in ("Leader", "Standby Leader")))')
[ "$LEADERS" = "1" ] || fail "Patroni shows $LEADERS leaders. Fix the cluster before going on."
printf '%s' "$MEMBERS" | python3 -c '
import json, sys
for r in json.load(sys.stdin):
    lag = r.get("Lag in MB", r.get("Receive Lag in MB", ""))
    print("  %-6s%-24s %-14s %-10s %s" % ("", r.get("Member", ""), r.get("Role", ""), r.get("State", ""), "" if lag in ("", None) else "lag %s MB" % lag))'
ok "One leader"
if [ -z "$SCHEME" ]; then
  # restapi.certfile turns on HTTPS for the REST API.
  if sed -n '/^restapi:/,/^[a-z]/p' "$CONFIG" | grep -q '^[[:space:]]*certfile:'; then SCHEME=https; else SCHEME=http; fi
fi

# 2. This node must be the leader: roles and databases are created there.
as_postgres() {
  if [ "$(id -un)" = "postgres" ]; then "$@"
  elif [ "$(id -u)" = "0" ] && command -v runuser >/dev/null 2>&1; then runuser -u postgres -- "$@"
  else sudo -u postgres -- "$@"; fi
}
cd /
PSQL="psql -X -q -v ON_ERROR_STOP=1 -d postgres"
RECOVERY=$(as_postgres $PSQL -tAc "SELECT pg_is_in_recovery()" 2>/dev/null) || fail "Cannot reach the local PostgreSQL as the postgres user."
if [ "$RECOVERY" != "f" ]; then
  LEADER=$(printf '%s' "$MEMBERS" | python3 -c '
import json, sys
print(next((r.get("Member", "") for r in json.load(sys.stdin) if r.get("Role") == "Leader"), ""))')
  fail "This node is a replica. Run the command on the leader, $LEADER."
fi
VERSION=$(as_postgres $PSQL -tAc "SHOW server_version_num")
[ "$VERSION" -ge 130000 ] && [ "$VERSION" -lt 180000 ] || fail "Stratum supports PostgreSQL 13 to 17; this is $VERSION."
ok "This node is the leader, PostgreSQL $(as_postgres $PSQL -tAc 'SHOW server_version')"

# 3. Role and database. The password travels on standard input only, so it is
#    never on a command line, and statement logging is off for the session.
EXISTS=$(as_postgres $PSQL -tAc "SELECT 1 FROM pg_roles WHERE rolname = '$ROLE'")
PASSWORD=""
if [ "$EXISTS" != "1" ] || [ "$RESET" = "1" ]; then
  PASSWORD=$(LC_ALL=C tr -dc 'A-Za-z0-9' </dev/urandom | head -c 32)
  [ ${#PASSWORD} -eq 32 ] || fail "Could not generate a password."
  if [ "$EXISTS" = "1" ]; then VERB=ALTER; else VERB=CREATE; fi
  as_postgres $PSQL >/dev/null <<SQL
SET log_statement = 'none';
SET log_min_duration_statement = -1;
SET password_encryption = 'scram-sha-256';
$VERB ROLE $ROLE LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION PASSWORD '$PASSWORD';
SQL
  if [ "$VERB" = CREATE ]; then ok "Created role $ROLE"; else ok "Gave role $ROLE a new password"; fi
else
  ok "Role $ROLE exists; its password is unchanged (--reset-password sets a new one)"
fi
as_postgres $PSQL >/dev/null <<SQL
SELECT 'CREATE DATABASE $DATABASE OWNER $ROLE ENCODING ''UTF8'' TEMPLATE template0'
  WHERE NOT EXISTS (SELECT 1 FROM pg_database WHERE datname = '$DATABASE') \gexec
ALTER DATABASE $DATABASE OWNER TO $ROLE;
REVOKE ALL ON DATABASE $DATABASE FROM PUBLIC;
GRANT CONNECT, TEMPORARY ON DATABASE $DATABASE TO $ROLE;
GRANT pg_monitor TO $ROLE;
\c $DATABASE
ALTER SCHEMA public OWNER TO $ROLE;
REVOKE CREATE ON SCHEMA public FROM PUBLIC;
SQL
ok "Database $DATABASE owned by $ROLE (pg_monitor lets Stratum show replication)"
TABLES=$(as_postgres psql -X -tA -d "$DATABASE" -c "SELECT count(*) FROM pg_tables WHERE schemaname = 'public'")
if [ "$TABLES" = "0" ]; then ok "Empty: Stratum builds its tables when it connects"
else ok "$TABLES tables already there: Stratum reconnects only if they are its own"; fi

# 4. TLS, password hashing and replication.
[ "$(as_postgres $PSQL -tAc 'SHOW ssl')" = "on" ] && ok "TLS is on" \
  || warn "TLS is off. Set ssl: 'on' with ssl_cert_file and ssl_key_file under postgresql.parameters (patronictl edit-config). The certificate must name $VIP on every node."
[ "$(as_postgres $PSQL -tAc 'SHOW password_encryption')" = "scram-sha-256" ] && ok "Passwords use SCRAM" \
  || warn "password_encryption is not scram-sha-256. Set it under postgresql.parameters."
DCS=$(patronictl -c "$CONFIG" show-config 2>/dev/null || true)
if printf '%s' "$DCS" | grep -Eq '^synchronous_mode:[[:space:]]*true'; then
  ok "Synchronous replication: a failover loses no committed data"
else
  warn "Asynchronous replication: a failover can lose the last seconds of writes. For none: patronictl edit-config, synchronous_mode: true"
fi

# 5. pg_hba: the Stratum servers, over TLS, with SCRAM.
HBA_OK=$(as_postgres $PSQL -tAc "SELECT count(*) FROM pg_hba_file_rules
  WHERE type = 'hostssl' AND auth_method = 'scram-sha-256'
  AND ('$DATABASE' = ANY(database) OR 'all' = ANY(database))
  AND ('$ROLE' = ANY(user_name) OR 'all' = ANY(user_name))" 2>/dev/null || echo 0)
HBA=""
for n in $(printf '%s' "${NETWORKS:-<stratum-network>/24}" | tr ',' ' '); do
  HBA="$HBA      - hostssl $DATABASE $ROLE $n scram-sha-256
"
done
if [ "$HBA_OK" -gt 0 ] 2>/dev/null; then ok "pg_hba has a hostssl scram-sha-256 entry for $ROLE"
else warn "pg_hba has no hostssl entry for $ROLE. Add it (below), on every node through Patroni."; fi

# 6. Each member's /primary: exactly one 200, and the body the FortiGate matches.
command -v curl >/dev/null 2>&1 || fail "curl is needed to check the Patroni health endpoints."
HOSTS=$(printf '%s' "$MEMBERS" | python3 -c '
import json, sys
for r in json.load(sys.stdin):
    print(r.get("Host", "").rsplit(":", 1)[0] if r.get("Host", "").count(":") == 1 else r.get("Host", ""))')
PRIMARIES=0 REAL="" BAD_MATCH=0
for h in $HOSTS; do
  BODY=$(curl -ks --max-time 3 -w '\n%{http_code}' "$SCHEME://$h:$REST_PORT/primary" || true)
  CODE=$(printf '%s' "$BODY" | tail -n 1)
  case "$CODE" in
    200) PRIMARIES=$((PRIMARIES + 1)); ok "$h /primary answers 200 (leader)"
         if ! printf '%s' "$BODY" | grep -q 'primary'; then BAD_MATCH=1; fi ;;
    503) ok "$h /primary answers 503 (replica)"
         if printf '%s' "$BODY" | sed '$d' | grep -q 'primary'; then BAD_MATCH=1; fi ;;
    *) warn "$h /primary did not answer on $SCHEME port $REST_PORT (got '${CODE:-nothing}'). The FortiGate must reach it." ;;
  esac
  REAL="$REAL $h"
done
[ "$PRIMARIES" = "1" ] || fail "$PRIMARIES members answer 200 on /primary; exactly one must."
[ "$BAD_MATCH" = "0" ] && ok "Only the leader's answer contains \"primary\", so the FortiGate can match it" \
  || warn "The word primary does not tell the leader apart here. Use a Patroni 3 or later REST API."

# 7. What to enter where.
cat <<EOF

1. Patroni (on any node: patronictl -c $CONFIG edit-config), under postgresql.pg_hba,
   before any broader host or hostssl line:

$HBA
2. FortiGate: the health check asks each node's Patroni whether it is the leader.
   Only the leader answers 200 with "role": "primary", so the virtual server
   always sends Stratum to the writable node, and moves within seconds after
   Patroni promotes the standby.

config firewall ldb-monitor
    edit "stratum-patroni-primary"
        set type $SCHEME
        set port $REST_PORT
        set http-get "/primary"
        set http-match "primary"
        set interval 3
        set timeout 2
        set retry 2
    next
end
config firewall vip
    edit "stratum-postgres"
        set type server-load-balance
        set extip $VIP_IP
        set extintf "$INTERFACE"
        set server-type tcp
        set ldb-method first-alive
        set extport 5432
        set monitor "stratum-patroni-primary"
        config realservers
EOF
i=1
for h in $REAL; do
  printf '            edit %s\n                set ip %s\n                set port 5432\n            next\n' "$i" "$h"
  i=$((i + 1))
done
cat <<EOF
        end
    next
end

   Add a firewall policy from the Stratum servers to the virtual server on TCP
   5432, and from the FortiGate to every node on TCP $REST_PORT for the check.
   Use IP addresses for the real servers (set ip takes an address).

3. Stratum: Settings > Database > Connect the external database
     Virtual server address  $VIP
     Port                    5432
     Database                $DATABASE
     User                    $ROLE
EOF
if [ -n "$PASSWORD" ]; then
  printf '     Password                %s\n' "$PASSWORD"
  echo "     (shown once: enter it now; run with --reset-password to set a new one)"
else
  echo "     Password                the one set when the role was created"
fi
cat <<EOF
     TLS                     Verify certificate and host name, with your CA certificate
   Test, then Prepare and switch. Stratum builds its tables, copies its data,
   and keeps an onboard copy to run on if the database cluster is ever down.
   In a cluster of Stratum servers, connect from one; the others follow.

EOF
if [ "$WARNINGS" -gt 0 ]; then echo "$WARNINGS warning(s) above."; else echo "All checks passed."; fi
