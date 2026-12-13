<img src="stratum.png" width="92" alt="">

# Stratum
Read-only development preview for one operations team. No default accounts or simulated inventory. See [status](FEATURE_STATUS.md), [architecture](ARCHITECTURE.md), [roadmap](ROADMAP.md) and [original scope](REQUIREMENTS.md).

## Local Compose
Set MANAGEMENT_CIDRS in .env to a comma-separated list of approved IPv4 management networks in CIDR notation. An empty list blocks enrollment and polling. Start from this directory.

    docker compose up -d
    docker compose exec api python db.py operator admin

The second command prompts for at least 14 characters. It creates or resets the account, revoking existing sessions. Use viewer instead of admin for read-only console users. Sign in at http://127.0.0.1:8000. The initial build needs dependency access. Import prebuilt images for offline use.

Compose publishes only to loopback and permits HTTP cookies locally. Before remote access place behind a TLS reverse proxy, set LOCAL_HTTP=0 and recreate both services. Restrict ingress to operators. Enforce upstream login limits. The process-local limit is shared across users. Never expose the development service directly. Protect the state volume containing both SQLite and the generated Fernet key. Separate the key before sensitive use by injecting the same STRATUM_KEY into both services via a secret manager. Generate once with python -c "from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())" before enrollment. Changing keys without re-encryption prevents polling.

## Nexus onboarding
Have the switch administrator check release-specific NX-API availability and enable HTTPS using the matching [Cisco programmability guide](https://www.cisco.com/c/en/us/td/docs/switches/datacenter/nexus3000/sw/programmability/7_x/b_Cisco_Nexus_3000_Series_NX-OS_Programmability_Guide_7x.pdf). Verify that the account can only read required operational data. Allow worker egress to approved switch IPs on TCP 443. The switch certificate must include the management IP as a subject alternative name. For private PKI mount a PEM CA bundle read-only into the worker and set NX_CA to its container path. Do not disable verification.

Use Add switch with a unique name, IPv4, site and switch account. Select the name to inspect ports and the last 100 polls. Poll now queues a read. The worker runs four loops with a 120-second default interval and a 25-second collection deadline. Samples are retained for seven days during active polling. Browser refresh is every 15 seconds. Online means the read requests succeeded. Partial means version worked but structured port data was unavailable. A poll error does not establish physical failure.

For queued or stale devices check docker compose logs worker and verify both processes share the database, key and allowlist. For HTTP errors verify NX-API access and permissions. For TLS errors check the CA chain, certificate dates and IP. For partial results compare the response with [Cisco interface examples](https://developer.cisco.com/docs/nx-api-cli-reference-for-the-cisco-nexus-7000-series-platform/interface-commands/). Collect redacted fixtures before adding a parser variant.

## Kubernetes and Helm preview
Build and load stratum:local on the cluster nodes or set image to a private registry tag. In a dedicated namespace provision a Secret named stratum containing DATABASE_URL (postgresql+psycopg:// with TLS verification and a dedicated database), STRATUM_KEY and MANAGEMENT_CIDRS. Both containers require these values. Never use the local SQLite fallback in Kubernetes. Allow database egress and mount required CA files. Apply k8s.yaml or install the chart, using one installation per namespace.

    kubectl apply -f k8s.yaml
    helm upgrade --install stratum ./chart --set image=REGISTRY/stratum:VERSION

Choose one deployment method. Create the account with kubectl exec -it deployment/stratum -c api -- python db.py operator admin. Route the internal service through an HTTPS ingress. Keep one replica until PostgreSQL concurrency, secret distribution and failover are validated. No HA guarantee. The manifests require runtime validation.

## Recovery
Stop both services before copying the complete state volume for SQLite. With PostgreSQL take a consistent database dump and separately escrow the matching key. Encrypt backups. Restore into an isolated environment with polling egress blocked, verify migration versions, account access and sample counts, then verify decryption against an authorized lab device before resuming. Never start two independent restored schedulers against the same fleet.

## Development
Use Python 3.12 in a virtual environment. Install with python -m pip install -r requirements-dev.txt. Run python db.py operator admin, then python -m uvicorn api:app and python poll.py in separate shells sharing the same environment and working directory. Set LOCAL_HTTP=1 for loopback development only.

    python -m pytest -q
    ruff check .
    mypy --ignore-missing-imports --check-untyped-defs api.py db.py drivers.py poll.py
    node --check app.js

Use GET /openapi.json for the API specification. Send X-Stratum with value 1 on every POST. POST /login with username and password, preserve the session cookie, then GET /inventory and GET /devices/{uid}/history. Admins may POST /devices with name, address, site, username and password, POST /devices/{uid}/refresh and GET /audit. POST /logout revokes the session. Health and schema endpoints are public. The console loads all assets locally.
