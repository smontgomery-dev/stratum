#!/bin/bash
# End-to-end check on a disposable two-vCPU, 4096 MiB Ubuntu VM.
# No runner credentials, Docker socket or existing engine inside the guest.
set -euo pipefail
[[ ${GITHUB_ACTIONS:-} == true && ${RUNNER_ENVIRONMENT:-} == github-hosted ]]
line=$(grep "^sudo sh -ec .*install.sh --lab'$" README.md)
grep -Fxq "$line" docs/install.md
body=${line#"sudo sh -ec '"}
body=${body%"'"}
branch=$(sed -n 's/.* -b \([A-Za-z0-9_./-]*\) https:.*/\1/p' <<< "$body")
git check-ref-format "refs/heads/$branch"
lab=$(mktemp -d "$RUNNER_TEMP/stratum-lab.XXXXXXXX")
git clone -q --bare --no-hardlinks . "$lab/source.git"
previous=$(git rev-parse "$GITHUB_SHA^")
git --git-dir="$lab/source.git" update-ref "refs/heads/$branch" "$previous"
cd "$lab"
sudo apt-get update -qq
sudo apt-get install -y -qq --no-install-recommends qemu-system-x86 qemu-utils cloud-image-utils genisoimage acl ipxe-qemu
base=https://cloud-images.ubuntu.com/minimal/releases/noble/release
img=ubuntu-24.04-minimal-cloudimg-amd64.img
curl -fsS --retry 3 "$base/SHA256SUMS" -o SHA256SUMS
curl -fsS --retry 3 "$base/$img" -o "$img"
awk -v f="$img" '$2 == "*" f || $2 == f' SHA256SUMS | sha256sum -c -
qemu-img resize "$img" 24G
ssh-keygen -q -t ed25519 -N '' -f lab-key
printf '#cloud-config\nssh_authorized_keys:\n  - %s\n' "$(cat lab-key.pub)" > user-data
cloud-localds seed.img user-data
accel=(-accel tcg,thread=multi -cpu max)
if [[ -c /dev/kvm ]]; then
    sudo setfacl -m "u:$(id -un):rw" /dev/kvm
    accel=(-accel kvm -cpu host)
fi
qemu-system-x86_64 "${accel[@]}" -m 4096 -smp 2 -display none -serial file:boot.log \
    -drive "file=$img,format=qcow2,if=virtio" -drive file=seed.img,format=raw,if=virtio \
    -nic user,model=virtio-net-pci,hostfwd=tcp:127.0.0.1:2222-:22,hostfwd=tcp:127.0.0.1:18000-:8000 &
vm=$!
trap 'kill "$vm" 2>/dev/null || true' EXIT
guest() {
    ssh -i lab-key -p 2222 -o BatchMode=yes -o ConnectTimeout=5 -o StrictHostKeyChecking=accept-new \
        -o UserKnownHostsFile="$lab/known_hosts" ubuntu@127.0.0.1 "$@"
}
wait_boot() {
    for _ in {1..120}; do
        kill -0 "$vm"
        boot=$(guest cat /proc/sys/kernel/random/boot_id 2>/dev/null || true)
        if [[ -n "$boot" && "$boot" != "${1:-}" ]]; then
            guest 'cloud-init status --wait'
            return
        fi
        sleep 3
    done
    echo 'Timed out waiting for Ubuntu'
    exit 1
}
wait_boot
guest 'set -e; if command -v docker; then exit 1; fi; nproc; free -m; df -h /'
tar -cf - source.git | guest 'sudo tar --no-same-owner -xf - -C /root'
# Only redirect the clone to the same private commit and skip interactive prompts.
guest "sudo env GIT_CONFIG_COUNT=1 GIT_CONFIG_KEY_0=url.file:///root/source.git.insteadOf GIT_CONFIG_VALUE_0=https://github.com/smontgomery-dev/stratum.git GIT_TERMINAL_PROMPT=0 sh -ec '$body --no-admin --networks 192.0.2.0/24'"
guest "test \"\$(sudo git -C /opt/stratum rev-parse HEAD)\" = '$previous'"
# Read the entire script first. Compose can consume an SSH session's stdin
# even with -T, which would otherwise silently skip subsequent assertions.
guest 'sudo bash -ec "$(cat)"' <<'CHECK'
cd /opt/stratum
systemctl is-enabled docker
docker --version
docker compose version
docker buildx version
test "$(stat -c %a .env)" = 600
test "$(docker compose ps --services --status running | sort | xargs)" = 'api db worker'
test "$(docker compose port api 8000)" = 127.0.0.1:8000
for svc in api worker db; do
    id=$(docker compose ps -q "$svc")
    test "$(docker inspect -f '{{.HostConfig.Memory}} {{.HostConfig.LogConfig.Type}}' "$id")" = '805306368 local'
done
docker compose exec -T worker python -c 'import poll; assert poll.concurrency() == 2'
docker compose exec -T api python update_check.py
umask 077
head -c 32 /dev/urandom | base64 > /root/lab-password
docker compose exec -T api python db.py admin admin < /root/lab-password
echo "Lab account created on the previous release"
docker stats --no-stream --format '{{.Name}} {{.MemUsage}}'
free -m
df -h /
CHECK
# Advance the private mirror and exercise the installed (previous) upgrader.
guest "sudo git --git-dir=/root/source.git update-ref refs/heads/$branch $GITHUB_SHA"
guest 'sudo bash -ec "$(cat)"' <<'UPGRADE'
cd /opt/stratum
export GIT_CONFIG_COUNT=1 GIT_CONFIG_KEY_0=url.file:///root/source.git.insteadOf
export GIT_CONFIG_VALUE_0=https://github.com/smontgomery-dev/stratum.git GIT_TERMINAL_PROMPT=0
./stratumctl upgrade
docker compose ps -q db worker | sort > /root/lab-background
./stratumctl set-listen all
test "$(docker compose port api 8000)" = 0.0.0.0:8000
test "$(stat -c %a .env)" = 600
test "$(docker compose ps -q db worker | sort)" = "$(cat /root/lab-background)"
sha256sum .env > /root/lab-settings
UPGRADE
guest "test \"\$(sudo git -C /opt/stratum rev-parse HEAD)\" = '$GITHUB_SHA'"
outside() { curl -fsS --max-time 8 http://127.0.0.1:18000/health -o /dev/null; }
outside
guest 'sudo systemctl reboot' || true
wait_boot "$boot"
guest 'sudo bash -ec "$(cat)"' <<'CHECK'
cd /opt/stratum
sha256sum -c /root/lab-settings
curl -fsS --retry 40 --retry-delay 3 --retry-all-errors http://127.0.0.1:8000/health -o /dev/null
python3 - <<'PY'
import json
from pathlib import Path
from urllib.request import Request, urlopen
host = "http://127.0.0.1:8000"
data = dict(username="admin", password=Path("/root/lab-password").read_text().strip())
# Match app.js, including the required same-origin request header.
headers = {"Content-Type": "application/json", "Origin": host, "X-Stratum": "1"}
req = Request(host + "/login", json.dumps(data).encode(), headers)
with urlopen(req, timeout=20) as response:
    assert response.status == 200 and response.getheader("Set-Cookie")
PY
docker compose exec -T api python update_check.py
docker compose ps --services --status running
test "$(docker compose ps --services --status running | sort | xargs)" = 'api db worker'
echo "Reboot preserved the admin login and all three services"
CHECK
outside
guest 'cd /opt/stratum && sudo ./stratumctl set-listen local'
if outside 2>/dev/null; then echo 'Console still reachable externally'; exit 1; fi
guest 'curl -fsS http://127.0.0.1:8000/health -o /dev/null'
echo "Remote access survived reboot and closed again on request"
