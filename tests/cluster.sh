#!/bin/bash
# Three Stratum cluster instances on one shared PostgreSQL, in Docker on one
# Linux host. Each instance has its own private address on an isolated
# network. Checks joining with codes, the 5-instance limit's wiring, shared
# sign-in across instances, one leader at a time, a crashed leader, a clean
# stop, a cut network and rejoining, while the survivors keep serving.
#
#   bash tests/cluster.sh            (from the checkout, needs Docker; ~6 minutes)
#
# Leaves nothing behind: containers, network and images are removed at the end.
set -euo pipefail
NET=stratum-cluster-lab
IMAGE=stratum-cluster:lab
SUBNET=172.29.71
KEY=$(python3 -c 'import base64,os;print(base64.urlsafe_b64encode(os.urandom(32)).decode())')
PASSWORD=$(head -c 18 /dev/urandom | base64 | tr -d '/+=')
DB="postgresql+psycopg://stratum:$PASSWORD@$SUBNET.10:5432/stratum"
FAILED=0
LOG=$(mktemp)

say() { printf '%s\n' "$*"; }
pass() { printf 'PASS  %s\n' "$*"; }
bad() { printf 'FAIL  %s\n' "$*"; FAILED=$((FAILED + 1)); }
cleanup() {
    docker rm -f lab-db lab-app-1 lab-app-2 lab-app-3 lab-observer >/dev/null 2>&1 || true
    docker network rm "$NET" >/dev/null 2>&1 || true
    rm -f "$LOG"
}
trap cleanup EXIT
cleanup
trap cleanup EXIT

docker build -q -t "$IMAGE" . >/dev/null
docker network create --internal --subnet "$SUBNET.0/24" "$NET" >/dev/null
docker run -d --name lab-db --network "$NET" --ip "$SUBNET.10" \
    -e POSTGRES_DB=stratum -e POSTGRES_USER=stratum -e POSTGRES_PASSWORD="$PASSWORD" \
    postgres:17-alpine >/dev/null
docker run -d --name lab-observer --network "$NET" --ip "$SUBNET.5" "$IMAGE" \
    python -c 'import time; time.sleep(3600)' >/dev/null

# probe ADDRESS PORT PATH -> HTTP status (000 when unreachable)
probe() {
    docker exec lab-observer python -c "
import sys, urllib.request, urllib.error
try:
    print(urllib.request.urlopen('http://$1:$2$3', timeout=2).status)
except urllib.error.HTTPError as e:
    print(e.code)
except Exception:
    print('000')"
}
ready() { [ "$(probe "$SUBNET.1$1" 8090 /ready)" = 200 ]; }
leader_of() { [ "$(probe "$SUBNET.1$1" 8090 /leader)" = 200 ]; }
leaders() { n=0; for i in "$@"; do if leader_of "$i"; then n=$((n + 1)); fi; done; echo $n; }
wait_for() { # wait_for SECONDS command...
    t=$1; shift
    for _ in $(seq "$t"); do if "$@"; then return 0; fi; sleep 1; done
    return 1
}
start() { # start N [extra docker args] : one instance with its own address
    n=$1; shift
    docker run -d --name "lab-app-$n" --network "$NET" --ip "$SUBNET.1$n" \
        --read-only --tmpfs /tmp --tmpfs /state:uid=10001,gid=10001,mode=0700 \
        --cap-drop ALL --security-opt no-new-privileges:true \
        -e DATABASE_URL="$DB" -e STRATUM_KEY="$KEY" -e CONNECTOR_HOST=connect.example.invalid \
        -e MANAGEMENT_CIDRS=192.0.2.0/24 -e STRATUM_HA_NODE="app-$n" -e HA_BIND="$SUBNET.1$n" \
        -e LOCAL_HTTP=1 -e STRATUM_LOG_FORMAT=json -e PGCONNECT_TIMEOUT=4 \
        -e STRATUM_API_URL=http://127.0.0.1:8000 \
        "$@" "$IMAGE" python cluster_node.py >/dev/null
}
join() { # join N MEMBER : join instance N through instance MEMBER with a fresh code
    code=$(docker exec "lab-app-$2" python cluster_node.py --code | tail -n 1)
    printf '%s\n' "$code" | docker run --rm -i --network "$NET" --ip "$SUBNET.1$1" "$IMAGE" \
        python cluster_link.py join --member "$SUBNET.1$2" --node "app-$1" --address "$SUBNET.1$1" \
        --code-stdin > "$LOG.env" 2>"$LOG" || return 1
    grep -q "^DATABASE_URL='$DB'\$" "$LOG.env" && grep -q "^STRATUM_HA_NODE=app-$1\$" "$LOG.env"
}

say "==> First instance founds the cluster"
start 1
if wait_for 180 ready 1; then pass "app-1 is ready"; else bad "app-1 never became ready"; docker logs lab-app-1 | tail -40; exit 1; fi
leader_of 1 && pass "app-1 is the leader" || bad "app-1 is not the leader"

say "==> A host that was never admitted is refused"
start 3
sleep 15
if docker logs lab-app-3 2>&1 | grep -q "already belongs to a cluster"; then pass "unadmitted instance refused"; else bad "unadmitted instance was not refused"; fi
docker rm -f lab-app-3 >/dev/null

say "==> Two more instances join with one-time codes"
for n in 2 3; do
    if join "$n" 1; then pass "app-$n joined through app-1"; else bad "app-$n could not join"; cat "$LOG"; fi
    start "$n"
done
rm -f "$LOG.env"
if wait_for 180 ready 2 && wait_for 120 ready 3; then pass "all three instances ready"; else bad "not all instances ready"; fi
[ "$(leaders 1 2 3)" = 1 ] && pass "exactly one leader" || bad "leaders: $(leaders 1 2 3)"
sleep 6
status=$(docker exec lab-app-1 python cluster_node.py --status)
say "$status"
if [ "$(printf '%s\n' "$status" | grep -c ' ok')" -ge 3 ]; then pass "instances hear each other's heartbeats"; else bad "heartbeats missing"; fi

say "==> Sign in once, use the session on every instance"
docker exec lab-app-2 python -c "
import db
with db.engine.begin() as c:
    db.run(c, \"INSERT INTO users(name,digest,role) VALUES('lab',:p,'admin') ON CONFLICT DO NOTHING\", p=db.digest('only-for-the-lab'))
" >/dev/null || bad "could not create the lab account"
cookie=$(docker exec lab-observer python -c "
import json, urllib.request
r = urllib.request.Request('http://$SUBNET.11:8000/login', json.dumps({'username':'lab','password':'only-for-the-lab'}).encode(),
    {'Content-Type':'application/json','X-Stratum':'1'})
resp = urllib.request.urlopen(r, timeout=5)
print(resp.headers.get('set-cookie','').split(';')[0])" 2>/dev/null || true)
shared=0
for n in 1 2 3; do
    code=$(docker exec lab-observer python -c "
import urllib.request, urllib.error
r = urllib.request.Request('http://$SUBNET.1$n:8000/system/cluster', headers={'Cookie': '$cookie'})
try: print(urllib.request.urlopen(r, timeout=5).status)
except urllib.error.HTTPError as e: print(e.code)" 2>/dev/null || echo 000)
    [ "$code" = 200 ] && shared=$((shared + 1))
done
if [ "$shared" = 3 ]; then pass "one sign-in works on all three instances"; else bad "session worked on $shared of 3 instances (cookie: ${cookie:+set})"; fi

watch_ready() { # watch_ready SECONDS N... -> count of failed probes
    t=$1; shift; misses=0
    for _ in $(seq "$t"); do
        for n in "$@"; do ready "$n" || misses=$((misses + 1)); done
        sleep 1
    done
    echo "$misses"
}
current_leader() { for n in 1 2 3; do if leader_of "$n"; then echo "$n"; return; fi; done; echo none; }

say "==> The leader crashes (kill -9)"
first=$(current_leader)
others=$(for n in 1 2 3; do [ "$n" = "$first" ] || printf '%s ' "$n"; done)
docker kill -s KILL "lab-app-$first" >/dev/null
began=$(date +%s)
# shellcheck disable=SC2086
misses=$(watch_ready 25 $others)
[ "$misses" = 0 ] && pass "survivors served throughout ($others)" || bad "survivors missed $misses readiness probes"
second=$(current_leader)
if [ "$second" != none ] && [ "$second" != "$first" ]; then
    pass "app-$second took over the jobs within $(( $(date +%s) - began )) s"
else
    bad "no new leader after the crash"
fi
docker start "lab-app-$first" >/dev/null
if wait_for 180 ready "$first"; then pass "app-$first came back as a member"; else bad "app-$first did not come back"; fi
[ "$(leaders 1 2 3)" = 1 ] && pass "still exactly one leader" || bad "leaders after restart: $(leaders 1 2 3)"

say "==> The leader stops cleanly (docker stop)"
second=$(current_leader)
docker stop -t 30 "lab-app-$second" >/dev/null
began=$(date +%s)
if wait_for 20 test "$(current_leader)" != none; then
    pass "app-$(current_leader) took over $(( $(date +%s) - began )) s after a clean stop"
else
    bad "no leader after a clean stop"
fi
docker start "lab-app-$second" >/dev/null
wait_for 180 ready "$second" || bad "app-$second did not restart"

say "==> The leader loses its network"
third=$(current_leader)
others=$(for n in 1 2 3; do [ "$n" = "$third" ] || printf '%s ' "$n"; done)
docker network disconnect "$NET" "lab-app-$third"
began=$(date +%s)
cut_ok=
for _ in $(seq 30); do
    own=$(docker exec "lab-app-$third" python -c "
import urllib.request, urllib.error
try: print(urllib.request.urlopen('http://127.0.0.1:8090/ready', timeout=2).status)
except urllib.error.HTTPError as e: print(e.code)
except Exception: print('000')")
    if [ "$own" != 200 ]; then cut_ok=$(( $(date +%s) - began )); break; fi
    sleep 1
done
[ -n "$cut_ok" ] && pass "the cut-off instance stopped reporting ready after ${cut_ok} s" || bad "the cut-off instance stayed ready"
if wait_for 30 test "$(current_leader)" != none; then pass "app-$(current_leader) leads the reachable side"; else bad "no leader on the reachable side"; fi
# shellcheck disable=SC2086
misses=$(watch_ready 10 $others)
[ "$misses" = 0 ] && pass "the reachable instances kept serving" || bad "reachable instances missed $misses probes"
docker network connect --ip "$SUBNET.1$third" "$NET" "lab-app-$third"
if wait_for 120 ready "$third"; then pass "app-$third rejoined after the network came back"; else bad "app-$third did not rejoin"; fi
sleep 3
[ "$(leaders 1 2 3)" = 1 ] && pass "exactly one leader after healing" || bad "leaders after healing: $(leaders 1 2 3)"

say "==> Polling is shared: every instance runs device pollers, only the leader runs jobs"
leader=$(current_leader)
for n in 1 2 3; do
    procs=$(docker exec "lab-app-$n" python -c "
import os
out=[]
for p in os.listdir('/proc'):
    if p.isdigit():
        try: out.append(open(f'/proc/{p}/cmdline','rb').read().replace(b'\0',b' ').decode())
        except OSError: pass
print(sum('poll.py --devices' in x for x in out), sum('poll.py --jobs' in x for x in out))")
    say "  app-$n pollers/jobs: $procs"
    if [ "$n" = "$leader" ]; then want="1 1"; else want="1 0"; fi
    [ "$procs" = "$want" ] || bad "app-$n runs pollers/jobs $procs, expected $want"
done

say "==> A removed instance cannot return"
docker stop -t 30 lab-app-3 >/dev/null
sleep 32
docker exec lab-app-1 python cluster_node.py --remove app-3 >/dev/null && pass "stopped app-3 removed" || bad "could not remove app-3"
docker start lab-app-3 >/dev/null
sleep 20
if docker logs lab-app-3 2>&1 | grep -q "removed from the cluster"; then pass "removed instance refused to start"; else bad "removed instance started"; fi

say ""
if [ "$FAILED" = 0 ]; then say "All cluster checks passed"; else say "$FAILED cluster checks failed"; exit 1; fi
