#!/bin/bash
# Disposable GitHub-hosted Linux runner only. Never mount the daemon socket in the clean OS.
set -euo pipefail
[[ ${GITHUB_ACTIONS:-} == true && ${RUNNER_ENVIRONMENT:-} == github-hosted ]]
python3 package_install.py
(cd dist && sha256sum -c stratum.run.sha256)
kit="$PWD/dist/stratum.run"
target="$RUNNER_TEMP/stratum"
head -n -2 "$kit" > "$RUNNER_TEMP/truncated.run"
if sh "$RUNNER_TEMP/truncated.run" --dependencies-only > "$RUNNER_TEMP/rejected.log" 2>&1; then
    echo "Incomplete release was accepted"
    exit 1
fi
grep -Eq '(Damaged|Incomplete) release' "$RUNNER_TEMP/rejected.log"

docker run --rm -v "$PWD/dist:/kit:ro" ubuntu:24.04 sh -ec '
    sh /kit/stratum.run --dependencies-only
    git --version
    ip -Version
    docker --version
    docker compose version
    docker buildx version
    test ! -e /opt/stratum
'

install_release() {
    sudo sh "$kit" --dir "$target" --no-admin --no-hub --no-tunnel --networks 192.0.2.0/24
}
install_release
cd "$target"
test "$(sudo git rev-parse HEAD)" = "$GITHUB_SHA"
sudo git fsck --no-progress
sudo git diff --exit-code --quiet HEAD
test "$(sudo stat -c %a .env)" = 600
before=$(sudo sha256sum .env)
install_release
test "$(sudo sha256sum .env)" = "$before"
sudo ./stratumctl status
sudo docker compose exec -T api python update_check.py
