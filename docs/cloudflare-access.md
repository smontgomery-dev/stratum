# Sign-in through Cloudflare Access

Microsoft 365 (Entra ID) → Cloudflare Access → Stratum. Cloudflare Access does all interactive sign-in; Stratum verifies the token Cloudflare adds to every request and decides what the person may do (roles, organizations, sites). Code: `cf_access.py`. Design and roles: [multi-tenant.md](multi-tenant.md).

## How it fits together

- **One Access application per hostname.** `app.stratumnetops.com` is the internal management address for Global administrators. Each customer gets its own address, such as `acme.stratumnetops.com`, with its own Access application and its own Microsoft 365 identity provider.
- **One Stratum record per hostname** (Settings › Authentication › Cloudflare Access). It holds the organization (none for internal), the team domain, the application's AUD tag, the expected Microsoft 365 tenant ID, the identity provider ID for your records, a status (draft, operational, suspended), the last test and the last sign-in.
- **The address picks the record.** A token must carry that record's exact AUD and come from its team. If the record names a Microsoft 365 tenant, the token's tenant ID must match too. A token for ACME is refused on Contoso's address and on the internal one.
- **People are bound explicitly, per address.**
  1. An administrator invites a Stratum account with the email it signs in with.
  2. The person opens the address and signs in with Microsoft 365. Stratum records the verified identity as waiting.
  3. An administrator approves it.

  An email address alone never links an account or grants anything. After approval, the binding follows the Entra object ID when the token carries it.
- **Global administrator rights exist only through the internal address.** A session through a customer's address opens that organization only, with whatever access it granted that account. This holds even for an account that is a Global administrator elsewhere. A customer's identity provider can never act as an internal administrator.
- **Machine paths never ask for Access.** These are `/health`, the site connectors on `/stratum/` (their own certificates and secrets), and `/api/v1` with a bearer token. Stratum also refuses Access service tokens as people.

### Modes

| Mode | What happens |
|---|---|
| Off (default) | Stratum sign-in is unchanged. Addresses can be added, tested and people bound beforehand. |
| Access addresses | Operational addresses sign people in automatically, with no second Stratum sign-in. The password form is closed there. The server's own address (`http://<server>:8000`) still takes passwords during the move. |
| Enforced | Every dashboard and browser API request on every address needs a valid token for an operational address. There is no password sign-in. Turning it on requires three things: an operational internal address, a Global administrator bound to it, and the switch being made from a session that came through it. You must also type `ENFORCE`. |

**Turning on Enforced needs Sam's approval.** Nothing in Stratum switches it on by itself.

## Token checks

Every request on an Access address goes through these checks:

- **Signature:** RS256 only. Keys come from `https://<team>/cdn-cgi/access/certs`.
  - Keys are cached for an hour.
  - An unknown key ID refetches the keys, at most once a minute. This handles Cloudflare's six-week rotation, which keeps the old key for seven days.
  - If Cloudflare cannot be reached, the last keys are kept for up to a day.
- **Issuer:** must be exactly `https://<team>.cloudflareaccess.com`.
- **AUD:** must be exactly the address's tag.
- **Times:** `exp`, `nbf` and `iat` are all checked, allowing 30 seconds of clock skew.
- **Token type:** `type` must be `app`.
- **A real person:** the token needs a `sub` and an `email`. A service token (`common_name`, empty `sub`) is refused.
- **Tenant:** the Microsoft 365 tenant ID comes from the token's `custom` claim (see below). It is required when the record names a tenant.
- **Session binding:** a session is bound to the address and to the identity it started with. A request that arrives without the token, with another identity, or on another address does not continue it.
- **Refusals:** every refusal returns a fixed reason code. Tokens and cookies are never logged or stored. The audit log records the reason, the address and the client IP, at most once a minute for each reason and IP.

## Cloudflare configuration (Zero Trust dashboard)

Do these steps for the internal address first, then for each customer.

1. **Identity provider:** Settings › Authentication › Login methods › Add › SAML.
   - Name it after the customer, such as "ACME Microsoft 365".
   - Under **SAML attributes**, add these two:
     - `http://schemas.microsoft.com/identity/claims/tenantid`
     - `http://schemas.microsoft.com/identity/claims/objectidentifier`

     Entra sends both in every SAML response. Cloudflare passes them on in the token's `custom` claim. Stratum never assumes they are present: a record with a tenant ID refuses tokens without one.
   - Add `groups` too, only if you will use group mappings.
2. **Application:** Access › Applications › Add › Self-hosted.
   - Hostname: `acme.stratumnetops.com`.
   - Login methods: only that customer's identity provider. Turn on instant auth.
   - Policy: Allow. Include the people or groups who may use it. Require "Login Methods" set to that provider.
   - Copy the **Application Audience (AUD) tag** from the application's overview.
3. **Site connectors:** if connectors use the same hostname, add a second application for the path `/stratum/` with a Bypass or Service Auth policy. Better, give connectors their own hostname, such as `api.stratumnetops.com`, which needs no Access application. Stratum shows a warning when the connector host is also a sign-in address.
4. **Tunnel:** route the hostname to Stratum through Cloudflare Tunnel. See [cloudflare-tunnel.md](cloudflare-tunnel.md).

## Microsoft 365 (Entra) configuration, for each customer

The customer's administrator does these steps in their own tenant.

1. Entra admin center › Enterprise applications › New application › Create your own › "Cloudflare Access" (non-gallery).
2. Single sign-on › SAML:
   - Identifier (Entity ID): `https://stratumnetops.cloudflareaccess.com`
   - Reply URL: `https://stratumnetops.cloudflareaccess.com/cdn-cgi/access/callback`
   - Sign-on URL: the customer's Stratum address.
3. **Attributes & Claims:** keep the defaults. They include `tenantid` and `objectidentifier`. The email claim should be `user.mail` or `user.userprincipalname`.
4. Copy the **Login URL**, the **Microsoft Entra Identifier** and the **certificate (Base64)** into the Cloudflare SAML provider from step 1 above.
5. Users and groups: assign the people who may use Stratum.
6. Send the **Tenant ID** (Overview page) to the Stratum administrator. It goes in the address's record.

## Setting up an address in Stratum

1. Settings › Authentication › Cloudflare Access › **Add address**.
   - Choose the organization, or internal management.
   - Enter the hostname, team domain, AUD tag and tenant ID.
   - The address starts as a draft.
2. **Invite** the first administrator: their Stratum account and Microsoft 365 email.
3. They open the address and sign in with Microsoft 365. The sign-in page says they are waiting for approval. That verified sign-in also marks the address as tested.
4. **Approve** them, then **Make operational**.

   Operational requires three things: the AUD, a test within the last 7 days, and at least one approved, enabled account.

**From the server console (bootstrap or recovery),** in the install folder:

```
docker compose exec api python db.py --access-internal app.stratumnetops.com stratumnetops <AUD> <TENANT-ID>
docker compose exec api python db.py --access-invite smontgomery smontgomery@havrontechnology.com
#   open https://app.stratumnetops.com and sign in with Microsoft 365, then:
docker compose exec api python db.py --access-approve smontgomery
docker compose exec api python db.py --access-status
```

The console's own approval marks the address as tested. Make it operational in Settings, then choose **Access addresses**. Once you have signed in through `app.stratumnetops.com` and checked everything, you can choose **Enforced**. That last step is Sam's call.

Organization administrators see their own organization's address under Settings. They can invite, approve and remove people in their organization there. They cannot touch the internal address or Global administrators.

## Recovery

| Problem | Fix |
|---|---|
| Locked out while enforced | `docker compose exec api python db.py --access-mode off` → password sign-in works again on the server's own address. Existing Access sessions end. |
| Wrong AUD or tenant | Fix the record in Settings, or run `--access-internal` again. Changing the team, AUD or tenant returns the address to draft and ends its sessions. |
| A person's identity changed (new Entra object) | `--access-unlink USER [HOST]`, then invite and approve again. |
| An account must stop now | `--disable-account USER` (ends its sessions). `--enable-account USER` reverses it. |
| Roll back the release | Redeploy the previous image. Migration 072 only adds tables and two session columns, so older code ignores them. |

## Security notes

- **The origin must not be reachable around Cloudflare.**
  - In Access mode, the server's own address still takes passwords.
  - In enforced mode it answers nothing but machine paths.
  - Even so, a token copied from a browser could be replayed straight to an exposed origin until it expires. Before enforcing, publish the API only to cloudflared: set `STRATUM_LISTEN=127.0.0.1` or firewall port 8000.
- **Cloudflare decides which identity provider can reach which application.** If a customer's application allowed another provider, that provider could get tokens for its AUD. Keep one provider per application, and set the tenant ID on every customer record so Stratum checks it as well.
- **The old tunnel-wide gate:** `STRATUM_ACCESS_TEAM` and `STRATUM_ACCESS_AUD` still gate the tunnel while the mode is off. They are ignored once the mode is on.
- **Second factor:** Stratum's own two-step sign-in does not apply to Access sessions. Require MFA in Microsoft 365 Conditional Access instead.
