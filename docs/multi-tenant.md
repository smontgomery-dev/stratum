# Multi-tenant administration

Stratum runs many independent companies in one installation and one database. Each company is an **organization**; each organization has **sites**; devices, wireless, Stratum Sensors, logs and history belong to exactly one organization and site. Cloudflare Access (with each company's own Microsoft 365) says who a person is. Stratum alone decides what that person may see and change.

## Roles

| Role | Where it is stored | Scope |
|---|---|---|
| Global administrator | `users.role = 'admin'` | Every current and future organization and site |
| Organization administrator | `memberships.access = 'full'` | One organization, including sites added later |
| Organization read-only | `memberships.access = 'read'` | One organization, read-only |
| Site administrator | `site_access.privilege = 'full'` (or by site tag in `tag_access`) | The assigned sites only |
| Read-only | `site_access` / `tag_access` privilege `read` | The assigned sites, read-only |
| Monitor-only | privilege `monitor` | Device health of the assigned sites, no client details |

A person can hold different roles in different organizations and sites. Effective access is computed for each request from the organization and site the request names (`tenancy.context`), never from what the browser shows, so a change applies to the next request and to open consoles.

Organizations and sites are identified internally by immutable ids (`organizations.id`, a random 24-character hex string; sites by organization id and name). IP ranges, site names, device hostnames and VLAN numbers may repeat across organizations.

## Permission matrix

| Action | Global admin | Org admin | Site admin | Read-only | Monitor-only |
|---|---|---|---|---|---|
| See organization | all | own | own (assigned sites only) | own (assigned) | own (assigned) |
| See devices, interfaces, topology, routing | all | org | assigned sites | assigned sites | assigned sites, health only |
| Client, MAC and DHCP details | all | org | assigned sites | assigned sites | no |
| Add, edit, delete devices | all | org | assigned sites | no | no |
| Remote console, wizards, ChangeGuard plans | all (device-write settings still apply) | org | assigned sites | no | no |
| Credentials and configuration backups | all | org | assigned sites | no | no |
| Create and edit sites | all | org | no | no | no |
| Stratum Sensors (create, manage, remove) | all | org | no | no | no |
| Add and remove organization administrators | all | own org | no | no | no |
| Grant site administrator | all | own org | no | no | no |
| Grant read-only / monitor-only | all | own org | own sites | no | no |
| Disable an account, end all its sessions | yes | no (revokes only their organization's access) | no | no | no |
| Create, suspend, archive organizations | yes | no | no | no | no |
| Authentication (Cloudflare Access, SSO) | yes | no | no | no | no |
| Platform settings, updates, cluster, logging | yes | no | no | no | no |
| Stratum Sensor traffic (what each Stratum Sensor sends the server) | yes | no | no | no | no |
| Assign Global administrator | yes | no | no | no | no |
| Audit log | all | own org | own sites | no | no |

The last active Global administrator can never be removed or disabled.

## Phase 1 review (December 20, 2026): what exists and what is missing

Already in place and kept: organizations with their own collector pools and networks, sites, per-request scope (`tenancy.context`, `scope()`), Full/Read-only organization access, per-site and per-tag Full/Read-only/Monitor-only grants, site administrators delegating read-only, Add organization with its first administrator, platform administrators adding administrators to any organization, the cross-organization sweep in `test_tenant_isolation.py` (every route called with another organization's identifiers), console grants rechecked while a session is open, Stratum Sensors bound to one organization and site, SAML/OIDC single sign-on with group mappings, and a header-only Cloudflare Access gate (`STRATUM_ACCESS_TEAM`/`AUD`).

Gaps, in the order they are being closed:

1. **Accounts** have no disabled state, email, display name or last sign-in, and nothing stops removing the last Global administrator. Global administrator can only be granted from the server console.
2. **Organizations** have no status (draft, active, suspended, archived), display name, customer identifier, time zone, primary contact or logo. A suspended customer cannot be switched off without deleting it.
3. **Single sign-on rewrites access at every sign-in** (`sso.provision`), which can silently overwrite permissions an administrator assigned by hand.
4. **Cloudflare Access** is only a gate: it verifies the token but still shows the Stratum password form, has one team and audience for the whole server, does not bind an identity to an account and cannot tell customers' hostnames apart. Nothing stops an external identity provider from asserting an internal administrator's email.
5. **Direct origin access**: the API listens on the server's port and accepts password sign-in there, bypassing Cloudflare.
6. **Administrators page** is per organization only: no platform-wide table, side panel, effective permissions, last sign-in, copy permissions, disable or end sessions.
7. **Organization and site switcher** has no search, favorites or recent organizations, and does not auto-select a single site for site-only accounts in every view.
8. **Onboarding** is one dialog (name, collector, first administrator); no authentication, first site, Stratum Sensor or readiness steps, and no drafts.
9. **Audit** records actor, action and subject but not before/after permissions; failed authorization is not recorded.
10. **Scale**: the All organizations overview reads every device row; the inventory endpoint loads a whole organization. Pagination is needed past a few thousand devices.

## Cloudflare Access design (phase 4)

Built in phase 4: `cf_access.py`, migration 072. Setup, Cloudflare and Entra steps, recovery: [cloudflare-access.md](cloudflare-access.md).

One Stratum installation, many Access applications, all in the team `stratumnetops.cloudflareaccess.com`:

| Hostname | Organization | Identity provider |
|---|---|---|
| `app.stratumnetops.com` | Internal management (Global administrators) | Havron Microsoft 365 only |
| `acme.stratumnetops.com` | ACME | ACME Microsoft 365 only |
| `contoso.stratumnetops.com` | Contoso | Contoso Microsoft 365 only |

Each hostname has an **authentication record** (`access_apps`): organization, hostname, team domain, AUD tag, expected Microsoft tenant ID, the Cloudflare identity provider it must use, status, last successful sign-in and optional group mappings. A request's `Host` selects the record, and the token must carry exactly that record's AUD: a token issued for ACME's application is refused on Contoso's hostname and on the internal one.

Cloudflare's `sub` is the same for the same email across every application in a team, so it cannot separate a real internal administrator from a customer identity provider that asserts the same email. Stratum therefore binds an identity to an account per **application** (`access_links.app`), and the binding is created only by an explicit approval. Cloudflare decides which identity provider may sign in to which application, so only the internal application's provider can produce tokens for the internal AUD, and only the internal application can carry Global administrator rights. Sessions started through a customer's hostname see only that customer's organization, even for an account that has access elsewhere.

## Onboarding (phase 7)

Organizations › Add organization is one form, and the organization is open at once. For a customer that signs in at its own address, **Use the guided setup** in that form opens the six-step wizard (`onboarding.py`, migration 073). There the organization exists from step 1 as a `draft`, which is closed to its own people. The wizard saves after every step, and any Global administrator can open it as it is, continue or discard a draft from Organizations › Onboarding drafts. It never asks for Cloudflare API credentials: the sign-in step shows the Entra and Cloudflare values that someone sets by hand.

## Stratum Sensor and data isolation review (phase 8)

Each way into Stratum, and what keeps it inside one organization:

| Path | How it authenticates | Isolation |
|---|---|---|
| Console (browser) | Session cookie, behind Cloudflare Access when the mode is on | `tenancy.context` admits only organizations the account is a member of. A session from a customer's address is limited to that address's organization (`app_tenant`). Draft, suspended and archived organizations are closed to their own people. |
| Device console WebSocket, gateway | Session cookie plus a single-use grant | `gateway.authorize` applies the same `app_tenant` limit. The Access token is checked again before the socket opens. |
| Connection checks | Session hash plus actor | Fixed in phase 8: the check now carries `app_tenant` and refuses disabled accounts. |
| Change guard worker | Plan actor | Fixed in phase 8: refuses disabled accounts. |
| `/api/v1` (Bearer API tokens) | Hashed token tied to one organization or site | Fixed in phase 8: a token of a suspended, archived or draft organization reads nothing. |
| `/stratum/connector/v1`, `/stratum/console-relay`, `/stratum/site/*` | Stratum Sensor certificate or channel proof, relay token, tunnel proof | Never sent to an interactive login (exempt from Access). Each Stratum Sensor belongs to one organization's site. |
| `/health` | none | Reports no organization data. |

The route sweep in `test_tenant_isolation.py` (every GET and every write, as another organization's administrator) still passes, and the new onboarding routes are Global-only.

Residual risks:
- Port 8000 is published on the dev server. Restrict it to cloudflared before enforcing, or anyone who reaches the origin skips Access. Stratum still checks the token on every request once the mode is `access`, but in `off` it does not.
- The `/stratum/` paths should be a Cloudflare Access bypass, or sit on a separate Stratum Sensor hostname.
