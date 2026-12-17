#!/bin/bash
# Disposable GitHub runner only. Never inherit a developer's Compose project or DB.
set -euo pipefail
[[ ${GITHUB_ACTIONS:-} == true && ${RUNNER_ENVIRONMENT:-} == github-hosted ]]
if [[ ${1:-} != isolated ]]; then
    exec env -i PATH="$PATH" HOME="$HOME" GITHUB_ACTIONS=true RUNNER_ENVIRONMENT=github-hosted \
        RUNNER_TEMP="$RUNNER_TEMP" bash "$0" isolated "$1"
fi
case "$2" in
    fleet) preset=compose.fleet.yaml ;;
    sqlite) preset=compose.yaml ;;
    *) exit 2 ;;
esac
lab=$(mktemp -d "$RUNNER_TEMP/recovery-XXXXXXXX")
export COMPOSE_PROJECT_NAME="recovery-$(openssl rand -hex 6)"
git clone -q --no-local . "$lab/origin"
git -C "$lab/origin" switch -qc rehearsal
git clone -q --branch rehearsal "$lab/origin" "$lab/install"
cd "$lab/install"
(umask 077; cat > .env <<EOF
COMPOSE_FILE=$preset
STRATUM_UPDATE_BRANCH=rehearsal
CONNECTOR_HOST=hub.example.invalid
MANAGEMENT_CIDRS=192.0.2.0/24
STRATUM_PORT=18000
EOF
)
trap 'docker compose --profile backup --profile verify down --volumes --remove-orphans' EXIT
docker compose build backup
docker compose up -d --build --wait --wait-timeout 240
./stratumctl doctor
original=$(git rev-parse HEAD)
image() { docker inspect -f '{{.Image}}' "$(docker compose ps -q api)"; }
old_image=$(image)
fixture() {
    docker compose exec -T api python - "$1" <<'PY'
import sys
from pathlib import Path
import db

mode = sys.argv[1]
with db.engine.begin() as c:
    if mode == "seed":
        # Far future due time. No connection to this simulated device is needed.
        db.run(c, "INSERT INTO sites(tenant,name) VALUES('default','HQ')")
        db.run(c, "INSERT INTO devices(id,tenant,collector,site,name,address,platform,secret,due)"
               " VALUES('d1','default','local','HQ','original','192.0.2.10','nxos',:s,4102444800)",
               s=db.vault().encrypt(b"fixture").decode())
    elif mode == "change":
        db.run(c, "UPDATE devices SET name='changed'")
    else:
        name, secret = db.run(c, "SELECT name,secret FROM devices").one()
        assert name == "original" and db.vault().decrypt(secret.encode()) == b"fixture"
        assert not db.run(c, "SELECT 1 FROM migrations WHERE version='999.sql'").first()
        if mode == "rollback":
            assert Path("/state/rehearsal-migrated").is_file()
PY
}

fixture seed
./stratumctl backup
./stratumctl backup verify
fixture change
./stratumctl restore latest --yes
fixture restored

# Only the private, disposable origin gets this migration and failure injection.
cd "$lab/origin"
test ! -e 999.sql
echo "UPDATE devices SET name='migrated';" > 999.sql
cat >> update_check.py.tmp <<'PY'
import db
from pathlib import Path
with db.engine.connect() as c:
    assert db.run(c, "SELECT name FROM devices").scalar_one() == "migrated"
    assert db.run(c, "SELECT 1 FROM migrations WHERE version='999.sql'").first()
Path("/state/rehearsal-migrated").touch()
raise SystemExit(1)
PY
mv update_check.py.tmp update_check.py
git add 999.sql update_check.py
git -c user.name=Lab -c user.email=lab@example.invalid commit -qm "Simulate a failed post-migration check"
cd "$lab/install"
if ./stratumctl upgrade --verify-restore 2>&1 | tee "$lab/upgrade.log"; then
    echo "Expected the candidate to fail" >&2
    exit 1
fi
grep -F 'The upgrade was rolled back to' "$lab/upgrade.log"
test "$(git rev-parse HEAD)" = "$original"
test "$(image)" = "$old_image"
./stratumctl status
fixture rollback
echo "$2 restored the selected backup and recovered the original image, schema, row and key."
