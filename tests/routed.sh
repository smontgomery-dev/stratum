#!/bin/bash
# Three network namespaces with separate addresses and persistent volumes.
set -euo pipefail
[[ ${GITHUB_ACTIONS:-} == true && ${RUNNER_ENVIRONMENT:-} == github-hosted ]]
./stratumctl ha-init --nodes 10.71.1.11,10.71.2.12,10.71.3.13 --host hub.example.invalid --networks 192.0.2.0/24
docker build -t stratum-ha-infra:local -f Dockerfile.ha .
docker build -t stratum-ha-node:lab .
# Each host lives on a separate bridge with an explicit route to the other two.
for n in 1 2 3; do docker network create --internal --subnet "10.71.$n.0/24" "lan$n"; done
docker run -d --name router --network lan1 --ip 10.71.1.254 --sysctl net.ipv4.ip_forward=1 stratum-ha-infra:local sleep 1800
for n in 2 3; do docker network connect --ip "10.71.$n.254" "lan$n" router; done
route() {
    docker run --rm --network "container:$1" --cap-add NET_ADMIN stratum-ha-infra:local \
        ip route replace 10.71.0.0/16 via "10.71.$2.254"
}
dc() {
    local label=$1
    local file=compose.redundant.yaml
    if [[ $label == c ]]; then file=compose.witness.yaml; fi
    shift
    docker compose --env-file "ha-secrets/$label/.env" -p "lab-$label" \
        -f "$file" -f "ha-secrets/$label/lab.yaml" "$@"
}
probe() { docker exec observer curl --max-time 2 -fsS "http://$1" 2>/dev/null; }
ready() { probe "10.71.2.12:8080/health" >/dev/null; }
writer() {
    for item in a:1.11 b:2.12; do
        if probe "10.71.${item#*:}:8008/primary" >/dev/null; then
            echo "${item%:*}"
            return 0
        fi
    done
    return 1
}
sql() { dc "$1" exec -T -u postgres database psql -AtqX -v ON_ERROR_STOP=1 -d stratum -c "$2"; }
wait_for() {
    for _ in {1..90}; do
        if "$@"; then return 0; fi
        sleep 2
    done
    echo "Timeout waiting for $1" >&2
    return 1
}
diagnose() {
    for i in a b c; do
        dc "$i" ps -a || true
        dc "$i" logs --no-log-prefix --tail 10 2>&1 |
            grep -Evi 'secret|pass(word)?|token|private|credential|key|postgres(ql)?://|HA_CERT|[A-Za-z0-9+/]{32}' || true
    done
}
trap 'if [[ $? != 0 ]]; then diagnose; fi' EXIT
cp ha-secrets/a/cluster-ca.pem .
docker run -d --name observer --network lan3 stratum-ha-infra:local sleep 1800
route observer 3
for item in a:1 b:2 c:3; do
    i=${item%:*}
    n=${item#*:}
    docker run -d --name "ns-$i" --network "lan$n" --ip "10.71.$n.1$n" stratum-ha-infra:local sleep 1800
    route "ns-$i" "$n"
    cat > "ha-secrets/$i/lab.yaml" <<EOF
services:
  quorum: {network_mode: "container:ns-$i"}
EOF
    if [[ $i == c ]]; then
        [[ $(dc c config --services) == quorum ]]
        dc c up -d --no-build quorum
        continue
    fi
    cat >> "ha-secrets/$i/lab.yaml" <<EOF
  database: {network_mode: "container:ns-$i"}
  proxy: {network_mode: "container:ns-$i"}
  node:
    image: stratum-ha-node:lab
    network_mode: "container:ns-$i"
    ports: !reset []
EOF
    dc "$i" up -d --no-build quorum database
done
replicas() {
    local leader
    leader=$(writer) && [[ $(sql "$leader" "SELECT count(*) FROM pg_stat_replication WHERE state='streaming' AND sync_state='sync'") == 1 ]]
}
wait_for replicas
echo "Two synchronous PostgreSQL members and one independent vote"
for i in a b; do dc "$i" up -d --no-build node proxy; done
wait_for ready
wait_for probe 10.71.1.11:8080/health
before=$(writer)
if [[ $before == a ]]; then first=10.71.1.11; second=10.71.2.12; peer=b
else first=10.71.2.12; second=10.71.1.11; peer=a; fi
docker run -d --name site --network lan3 --add-host "hub.example.invalid:$first" --add-host "hub.example.invalid:$second" \
    -e MANAGEMENT_CIDRS=192.0.2.0/25 stratum-ha-node:lab sleep 1800
route site 3
docker cp tests/ha_failover.py site:/srv/ha_failover.py
# Send a disposable API credential through stdin only.
password=$(openssl rand -hex 24)
printf %s "$password" | dc "$before" exec -T node python -c 'import db,sys
with db.engine.begin() as c:
    db.run(c, "INSERT INTO users(name,role,digest) VALUES(:n,:r,:p)",n="fixture",r="admin",p=db.digest(sys.stdin.read()))'
printf %s "$password" | docker exec -i site python -c 'import sys,connector_enroll,ha_failover as h
h.BASE="http://10.71.2.12:8080"
_, headers=h.request("/login", {"username":"fixture","password":sys.stdin.read()})
cookie=h.SimpleCookie(headers["Set-Cookie"])["session"].OutputString().split(";",1)[0]
h.request("/organizations/current", {"name":"Main","networks":"192.0.2.0/24"},cookie)
h.request("/sites", {"name":"lab-site","networks":"192.0.2.0/25"},cookie)
p=h.request("/connectors", {"name":"lab-agent","site":"lab-site"},cookie)[0]
connector_enroll.enroll("hub.example.invalid",p["code"]+"."+p["install"]["pin"],"/tmp/site",443)'
unset password
docker exec -d site python -c "import asyncio,connector,pathlib; asyncio.run(connector.run('hub.example.invalid',pathlib.Path('/tmp/site'),port=443))"
session() {
    local current
    current=$(sql "$1" "SELECT md5(session_id) FROM site_connectors WHERE site='lab-site' AND last_seen>EXTRACT(EPOCH FROM clock_timestamp())-5")
    [[ -n $current && $current != "${previous:-}" ]] && observed=$current
}
wait_for session "$before"
previous=$observed
sql "$before" "CREATE TABLE lab_sentinel(id int); INSERT INTO lab_sentinel VALUES(42)"
echo "Taking the writer, its proxy, application and vote offline together"
dc "$before" stop -t 4 proxy node database quorum
promoted() { [[ $(writer) == "$peer" ]] && probe "$second:8080/health" >/dev/null; }
wait_for promoted
wait_for session "$peer"
[[ $(sql "$peer" "UPDATE lab_sentinel SET id=43 WHERE id=42 RETURNING id") == 43 ]]
echo "Routed peer served the console, reauthenticated the site on 443 and committed a write"
dc "$before" start quorum database
wait_for replicas
dc "$before" start node proxy
[[ $(sql "$(writer)" "SELECT id FROM lab_sentinel") == 43 ]]
echo "Recovered synchronous replication across routed networks"
