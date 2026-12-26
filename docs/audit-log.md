# Audit log

**Administration › Audit log** shows who signed in, who changed what, when and from which address. It was called Change log before.

## Find something

- **Search** looks for every word you type in the account, action, subject, site, address, request reference and the recorded values. A device's name also finds rows that recorded only its id.
- Filter by person, kind of activity, site and time. **Refused or failed** shows failed sign-ins, refused access and failed changes.
- Open an entry for the values before and after, the address, and the reference that the [System log](logging.md) uses for the same request.
- **Download CSV** saves the rows your filters match, up to 50,000. Each download is recorded.

## What is recorded

- Sign-ins with their method (password, or the name of the sign-in method), failed and blocked sign-ins, and why single sign-on refused someone after the identity provider confirmed them.
- Access: administrators, sites, tags, organization roles, two-step sign-in, sessions and API tokens. When someone's identity provider groups change, the next sign-in records their access before and after.
- Single sign-on settings, including every group mapping that was added or removed.
- Sites, devices, Stratum Sensors, port and VLAN changes, scheduled restarts and software, backups, automations and settings.
- Reads of sensitive data: site SNMP credentials and configuration versions.

Values before and after are kept for access, sites, devices, alert rules, organization status, Cloudflare Access and single sign-on. Other actions record what was done and to what. Passwords, keys and tokens are never recorded, only that they changed. A single sign-on answer that fails its signature or expiry check is in the System log (event 1208) and not here, because anyone can send one.

Entries made before migration 103 have no address, except sign-ins.

## Who sees what

| Account | Sees |
|---|---|
| Platform administrator | Everything in the active organization. The default organization also shows installation-wide entries: every sign-in and the server's settings |
| Organization administrator | Their organization, and sign-ins of accounts that belong to it (not platform administrators). An account in two organizations shows its sign-ins in both |
| Site administrator | Their site |
| Read-only and Monitor-only | Nothing |

## How long, and how safe

Entries are kept 5 years. **Settings › History › Audit log** changes that, from 1 to 10 years. Nothing in Stratum edits or deletes a single entry, but someone with access to the database can. To keep a copy they cannot change, forward events to a log server ([logging.md](logging.md)): every entry is also sent as an `auth.*` or `audit.change` event, without the values before and after.

## For developers

`tenancy.audit(c, user, action, subject, site, detail)` writes a row in the caller's transaction, with the address and request id of the request. Pass `detail=tenancy.changes(before, after)` for settings; it keeps what differs and hides fields named like secrets. `audit_log.CATEGORIES` sorts actions into kinds by their words, so check a new action there. API: `GET /audit/search` (`q`, `actor`, `kind`, `site`, `since`, `until`, `before`, `limit`), `GET /audit/options`, `POST /audit/export`. Code: `audit_log.py`, `audit_log.js`, migration 103.
