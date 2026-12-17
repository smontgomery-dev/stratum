#!/bin/bash
# Three network namespaces with separate addresses and persistent volumes.
set -euo pipefail
[[ ${GITHUB_ACTIONS:-} == true && ${RUNNER_ENVIRONMENT:-} == github-hosted ]]
./stratumctl ha-init --nodes 10.71.0.11,10.71.0.12,10.71.0.13 --vip 10.71.0.20/24 --host hub.example.invalid --networks 192.0.2.0/24
docker build -t stratum-ha-infra:local -f Dockerfile.ha .
docker build -t stratum-ha-node:lab .
docker network create --subnet 10.71.0.0/24 rehearsal
dc() {
    local label=$1
    shift
    docker compose --env-file "ha-secrets/$label/.env" -p "lab-$label" \
        -f compose.redundant.yaml -f "ha-secrets/$label/lab.yaml" "$@"
}
probe() { docker exec observer curl --max-time 2 -fsS "http://$1" 2>/dev/null; }
ready() { probe "10.71.0.20:8080/health" >/dev/null; }
writer() {
    for item in a:11 b:12 c:13; do
        if probe "10.71.0.${item#*:}:8008/primary" >/dev/null; then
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
        dc "$i" logs --no-log-prefix --tail 14 quorum database proxy floating node 2>&1 |
            grep -Evi 'secret|pass(word)?|token|private|credential|key|postgres(ql)?://|HA_CERT|[A-Za-z0-9+/]{32}' || true
    done
}
trap 'if [[ $? != 0 ]]; then diagnose; fi' EXIT
cp ha-secrets/a/cluster-ca.pem .
docker run -d --name observer --network rehearsal stratum-ha-infra:local sleep 1800
for item in a:11 b:12 c:13; do
    i=${item%:*}
    docker run -d --name "ns-$i" --network rehearsal --ip "10.71.0.${item#*:}" stratum-ha-infra:local sleep 1800
    cat > "ha-secrets/$i/lab.yaml" <<EOF
services:
  quorum: {network_mode: "container:ns-$i"}
  database: {network_mode: "container:ns-$i"}
  proxy: {network_mode: "container:ns-$i"}
  floating: {network_mode: "container:ns-$i"}
  node:
    image: stratum-ha-node:lab
    network_mode: "container:ns-$i"
    ports: !reset []
EOF
    dc "$i" up -d --no-build quorum database
done
replicas() {
    local leader
    leader=$(writer) && [[ $(sql "$leader" "SELECT count(*) FROM pg_stat_replication WHERE state='streaming'") == 2 ]]
}
wait_for replicas
echo "Three PostgreSQL members streaming"
for i in a b; do dc "$i" up -d --no-build node proxy floating; done
wait_for ready
owner() {
    for i in a b; do
        if docker exec "ns-$i" ip -4 addr show | grep -q '10.71.0.20/32'; then echo "$i"; fi
    done
}
old=$(owner)
[[ $old == a || $old == b ]]
dc "$old" stop proxy
moved() { [[ $(owner) == "$1" ]] && ready; }
if [[ $old == a ]]; then wait_for moved b; else wait_for moved a; fi
echo "VIP moved and API responded through second proxy"
dc "$old" start proxy
before=$(writer)
sql "$before" "CREATE TABLE lab_sentinel(id int); INSERT INTO lab_sentinel VALUES(42)"
dc "$before" stop -t 1 database
recovered() {
    local active
    active=$(writer) && [[ $active != "$before" ]] &&
        [[ $(sql "$active" 'SELECT id FROM lab_sentinel') == 42 ]] && ready
}
wait_for recovered
echo "Writer failed over with sentinel and console intact"
dc "$before" start database
wait_for replicas
echo "Previous writer rejoined"

# Lose a whole host, including its vote, proxy, DB and application. A failed
# host cannot forward frames. Stop its VIP process too so no address lingers
# inside the shared network namespace used to emulate its NIC.
wait_for replicas
lost=$(owner)
[[ $lost == a || $lost == b ]]
dc "$lost" stop -t 6 floating proxy node database quorum
if [[ $lost == a ]]; then wait_for moved b; else wait_for moved a; fi
remaining=$(writer)
[[ $remaining != "$lost" ]]
[[ $(sql "$remaining" "UPDATE lab_sentinel SET id=43 WHERE id=42 RETURNING id") == 43 ]]
echo "One complete host offline, surviving majority served console and committed a write"
dc "$lost" start quorum database
wait_for replicas
dc "$lost" start node proxy floating
wait_for ready
[[ $(sql "$(writer)" "SELECT id FROM lab_sentinel") == 43 ]]
echo "All three hosts back with retained data"
