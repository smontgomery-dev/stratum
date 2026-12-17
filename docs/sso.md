# Single sign-on (Duo and Microsoft Entra ID)

Platform administrators set this up on **Settings → Authentication**. Two identity providers are supported and can be on at the same time:

| Provider | Protocol | Why |
|---|---|---|
| Duo | SAML 2.0 (Duo **Generic SAML Service Provider** application) | Duo SSO's standard way to protect a web application. Duo signs the response and the assertion. |
| Microsoft Entra ID | OpenID Connect, authorization code flow with PKCE and a client secret | Entra's native protocol for web apps. Signing keys are discovered and rotated automatically, so there is no certificate to replace by hand, and Conditional Access and MFA apply as usual. |

The sign-in page then shows **Sign in with Duo** and/or **Sign in with Microsoft** above the password form.

## Addresses behind Cloudflare Tunnel

Set `STRATUM_PUBLIC_URL` in the install folder's `.env` to the tunnel address, for example `https://stratum.example.net`. Every address below is built from it and shown on the Authentication tab with a copy button:

| Value | Address |
|---|---|
| Duo Entity ID (SP metadata) | `https://stratum.example.net/auth/saml/duo/metadata` |
| Duo ACS URL | `https://stratum.example.net/auth/saml/duo/acs` |
| Duo Service Provider Login URL | `https://stratum.example.net/auth/sso/duo/start` |
| Entra redirect URI (Web) | `https://stratum.example.net/auth/oidc/entra/callback` |

No inbound port is needed: the identity provider only redirects the browser, and Stratum makes outbound HTTPS calls to `login.microsoftonline.com` and `graph.microsoft.com` for Entra. If Cloudflare Access also protects the hostname, people pass Access first and then sign in to Stratum as usual.

## Duo

1. In the Duo Admin Panel, **Applications → Protect an Application → Generic SAML Service Provider** (Duo Single Sign-On).
2. Enter the Entity ID, ACS URL and Service Provider Login URL from Stratum. NameID format: email address; NameID attribute: email (or username).
3. Keep **Sign response** and **Sign assertion** on and SHA-256. Leave **assertion encryption off**.
4. Under **Map attributes** or **Role attributes**, send an attribute named `groups` with the Duo groups (or role values) you want to map. Another name works if you enter it under *Groups attribute* in Stratum.
5. Copy Duo's **SAML metadata** (or the Entity ID, Single Sign-On URL and certificate) into the Duo panel in Stratum.
6. Add at least one mapping, tick **Offer Sign in with Duo** and save.

Sign-ins started from the Duo portal tile go through the Service Provider Login URL, so they start a normal Stratum sign-in.

## Microsoft Entra ID

1. **App registrations → New registration**, *Accounts in this organizational directory only*. Redirect URI: platform **Web**, the address above.
2. **Certificates & secrets → New client secret**. Copy the secret's **Value**.
3. **Token configuration → Add groups claim** → Security groups, ID token: *Group ID*. For tenants with many groups, choose *Groups assigned to the application* (Entra ID P1) or use **App roles** instead.
4. **API permissions**: the default `User.Read` is enough. It is used only when someone is in more than 200 groups, to read their groups from Microsoft Graph.
5. In Stratum enter the directory (tenant) ID, application (client) ID and secret, add mappings using group object IDs or app role values, tick **Offer Sign in with Microsoft** and save. **Check settings** confirms Microsoft recognizes the tenant.

## Access by group

Each mapping gives a group one of:

- **Platform administrator**: every organization, Settings included.
- **Organization**: Full or Read-only for one organization.
- **Site** or **Site tag**: Full, Read-only or Monitor-only for one site, or every site with a tag (new sites with the tag are included at once).

These are the same privileges as **Administrators**. When several mappings match, the highest privilege wins. Access is rewritten from the groups at every SSO sign-in, so changes in Duo or Entra apply the next time the person signs in, and edits to an SSO account on the Administrators page last only until then. Someone with no matching group is refused, and an account that loses all its groups loses its access and sessions.

SSO accounts are created on first sign-in. Their username is the NameID (Duo) or the chosen claim (Entra, `preferred_username` by default), lower-cased. They have no Stratum password or authenticator: the identity provider handles both. An existing local account with the same name is never taken over; the person is refused until an administrator renames or removes the local account.

## Break-glass sign-in

Local accounts keep working. The password form always stays on the sign-in page.

- **Every local account** (default): anyone with a Stratum password can still use it.
- **Only platform administrators**: while SSO is on, only platform administrators may sign in with a password. Stratum refuses this setting unless at least one platform administrator has a local password.

Create a break-glass administrator with `docker compose exec api python db.py <name> admin`. If an identity provider is broken and nobody can sign in, turn single sign-on off from the host:

```
docker compose exec api python db.py --sso-off
```

This turns both providers off, allows every local account again and ends SSO sessions.

## Security notes

- The flow is bound to the browser that started it by a `SameSite=Strict` cookie, and each flow can be finished once, within 10 minutes. The identity provider's redirect lands on a short page that continues from Stratum's own origin, so the Strict cookie is sent.
- SAML: the signature is verified with the saved Duo certificate (RSA or ECDSA with SHA-256 or stronger) and only signed content is read. Issuer, audience, recipient, `InResponseTo` and validity times are checked with 3 minutes of clock skew. Encrypted assertions and IdP-initiated responses without a request are refused.
- OIDC: PKCE (S256), `state` and `nonce`; the ID token's RS256 signature, issuer, audience, tenant and expiry are checked.
- The Entra client secret is stored encrypted with the installation key and never returned by the API.
- Turning a provider off ends the sessions it started. Refusals are logged as event 1208 (`auth.sso.failed`) and in the change log.
