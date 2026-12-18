#!/bin/bash
# Fresh Ubuntu plus a full install on the disposable Docker host. Keep the
# runner's GitHub credentials out of both by cloning a local mirror of this SHA.
set -euo pipefail
[[ ${GITHUB_ACTIONS:-} == true && ${RUNNER_ENVIRONMENT:-} == github-hosted ]]
line=$(grep '^sudo sh -ec .*git .*clone ' README.md)
grep -Fxq "$line" docs/install.md
[[ $line == "sudo sh -ec '"*"exec /opt/stratum/install.sh'" ]]
body=${line#"sudo sh -ec '"}
body=${body%"'"}
branch=$(sed -n 's/.* -b \([A-Za-z0-9_./-]*\) https:.*/\1/p' <<< "$body")
git check-ref-format "refs/heads/$branch"
mirror="$RUNNER_TEMP/ubuntu-source.git"
git clone -q --bare --no-hardlinks . "$mirror"
git --git-dir="$mirror" update-ref "refs/heads/$branch" "$GITHUB_SHA"
# upload-pack checks ownership separately from the client. Only the isolated
# copy changes owner. --no-hardlinks keeps the runner checkout untouched.
sudo chown -R root:root "$mirror"
url=https://github.com/smontgomery-dev/stratum.git
docker run --rm -v "$mirror:/source:ro" \
    -e GIT_CONFIG_COUNT=1 \
    -e GIT_CONFIG_KEY_0=url.file:///source.insteadOf -e GIT_CONFIG_VALUE_0="$url" \
    -e GIT_TERMINAL_PROMPT=0 ubuntu:24.04 sh -ec '
    if command -v git || command -v docker; then exit 1; fi
    sh -ec "$1 --dependencies-only"
    test "$(git -C /opt/stratum rev-parse HEAD)" = "$2"
    test ! -e /opt/stratum/.env
    docker --version
    docker compose version
    docker buildx version
' sh "$body" "$GITHUB_SHA"

# Only substitute the source URL and noninteractive answers for the live run.
test ! -e /opt/stratum
sudo env GIT_CONFIG_COUNT=1 \
    GIT_CONFIG_KEY_0="url.file://$mirror.insteadOf" GIT_CONFIG_VALUE_0="$url" \
    GIT_TERMINAL_PROMPT=0 sh -ec "$body --no-admin --no-hub --no-tunnel --networks 192.0.2.0/24"
cd /opt/stratum
test "$(sudo git rev-parse HEAD)" = "$GITHUB_SHA"
test "$(sudo git config --get remote.origin.url)" = "$url"
sudo grep -Fxq "STRATUM_UPDATE_BRANCH=$branch" .env
test "$(sudo stat -c %a .env)" = 600
sudo docker compose exec -T api python update_check.py
# An update must also stay private under the default ACL inherited from /opt.
sudo ./stratumctl set-profile updater off
test "$(sudo stat -c %a .env)" = 600
test -z "$(sudo find . -maxdepth 1 -name '.env.tmp.*' -print -quit)"
