# Single sign-on (Microsoft 365, Duo, Okta, Google Workspace and others)

Platform administrators set this up on **Settings → Authentication**. Each identity provider you add is a **sign-in method**, and you can have several at once. **Add sign-in method** opens a guided setup in six steps. It shows every value to copy into the identity provider, reads the provider's metadata for you, maps groups to access, and puts a **Sign in with …** button above the password form.

| Identity provider | Protocols offered | Recommended |
|---|---|---|
| Microsoft 365 (Microsoft Entra ID) | SAML 2.0 as an **enterprise application**, or OpenID Connect as an **app registration** | Enterprise application (SAML) |
| Duo Single Sign-On | SAML 2.0 (Generic SAML Service Provider) | SAML |
| Okta | SAML 2.0 or OpenID Connect | SAML |
| Google Workspace | SAML 2.0 (custom SAML app) | SAML |
| Other (Ping, JumpCloud, Keycloak, AD FS, …) | SAML 2.0 or OpenID Connect | Either |

LDAP and RADIUS directories are not offered. Every provider above supports SAML, which also brings the provider's MFA and Conditional Access to Stratum.

## Addresses behind Cloudflare Tunnel

Set `STRATUM_PUBLIC_URL` in the install folder's `.env` to the tunnel address, for example `https://stratum.example.net`. Every address comes from it and is shown in the guided setup with a copy button. Each sign-in method has its own short id (for example `microsoft`), which appears in its addresses:

| Value | Address |
|---|---|
| SAML Identifier / Entity ID (also Stratum's SP metadata) | `https://stratum.example.net/auth/saml/<id>/metadata` |
| SAML Reply URL / ACS URL | `https://stratum.example.net/auth/saml/<id>/acs` |
| Sign on URL (starts a sign-in from the identity provider's portal) | `https://stratum.example.net/auth/sso/<id>/start` |
| OpenID Connect redirect URI (Web) | `https://stratum.example.net/auth/oidc/<id>/callback` |

Methods set up before this version keep the ids `duo` and `entra`, so their addresses did not change.

No inbound port is needed: the identity provider only redirects the browser. Stratum makes outbound HTTPS calls to read SAML metadata from its URL and, for OpenID Connect, to the provider's discovery, token and key endpoints (`login.microsoftonline.com` and `graph.microsoft.com` for Microsoft).

## Microsoft 365 as an enterprise application (SAML)

This is what the guided setup shows for **Microsoft 365 → Enterprise application (SAML)**.

1. In the [Microsoft Entra admin center](https://entra.microsoft.com), **Entra ID → Enterprise apps → New application → Create your own application**. Name it Stratum, choose *Integrate any other application you don't find in the gallery (Non-gallery)* and **Create**.
2. **Single sign-on → SAML → Basic SAML Configuration → Edit**. Enter Stratum's **Identifier (Entity ID)**, **Reply URL (Assertion Consumer Service URL)** and **Sign on URL**, then **Save**. (Or use **Upload metadata file** with Stratum's metadata, downloadable from the same step.)
3. **Attributes & Claims → Edit → Add a group claim**: *Groups assigned to the application*, source attribute *Group ID*. The Name ID stays `user.userprincipalname`, which becomes the Stratum username.
4. **Users and groups → Add user/group**: assign the groups that should use Stratum. Keep **Properties → Assignment required** on *Yes*.
5. From **SAML Certificates**, copy the **App Federation Metadata Url** and paste it into Stratum. Stratum reads the Microsoft Entra Identifier, Login URL and every signing certificate from it. The guided setup shows what it read before you continue. Pasting the metadata XML, or the Login URL, Identifier and Certificate (Base64) by hand, also works.
6. Map group **Object IDs** (from **Groups** in Entra) to access, name the button and turn it on.

Stratum reads Microsoft's group claim (`http://schemas.microsoft.com/ws/2008/06/identity/claims/groups`) and app role claim (`…/claims/role`), and the display name claim. If someone is in more groups than Microsoft puts in a token, Entra sends a link instead and Stratum tells the person to use *Groups assigned to the application*.

**Certificate rollover.** Microsoft lists the next certificate in the metadata before switching, and Stratum accepts any listed certificate. When a sign-in fails its signature check and the method has a metadata URL, Stratum reads the URL once, saves what changed and checks again. **Check** on the method also reads the URL and saves a new certificate.

## Microsoft 365 as an app registration (OpenID Connect)

1. **App registrations → New registration**, *Accounts in this organizational directory only*. Redirect URI: platform **Web**, the address from Stratum.
2. Choose how Stratum proves itself to Microsoft (step 4 of the guided setup):
   - **Certificate (recommended).** Select **Create certificate**, then **Download .cer** and upload it under **Certificates & secrets → Certificates → Upload certificate**. Stratum creates an RSA 3072 key that never leaves the server (encrypted with the installation key) and signs a short-lived client assertion (RFC 7523, PS256 with the `x5t#S256` thumbprint, 5 minutes) for each sign-in, so no shared secret is copied, pasted or sent to Microsoft. The certificate lasts one year. To renew, **Create the next certificate**, upload it next to the old one, then **switch to it**; sign-in keeps working throughout, and Settings warns 30 days before expiry.
   - **Client secret.** **Certificates & secrets → New client secret**, copy the secret's **Value**. Settings shows a reminder that a certificate is safer.
3. **Token configuration → Add groups claim** → Security groups, ID token: *Group ID*. For tenants with many groups, choose *Groups assigned to the application* (Entra ID P1) or use **App roles**.
4. **API permissions**: the default `User.Read` is enough. It is used only when someone is in more than 200 groups, to read their groups from Microsoft Graph.
5. In Stratum enter the directory (tenant) ID and application (client) ID (and the secret, if you chose one). **Check** confirms Microsoft recognizes the tenant.

## Duo, Okta, Google Workspace and other providers

The guided setup gives the steps for each. In short:

- **Duo**: *Generic SAML Service Provider*. Entity ID, ACS URL and Service Provider Login URL from Stratum. Keep response and assertion signing on, assertion encryption off. Send a `groups` attribute. Paste Duo's metadata URL or XML.
- **Okta SAML**: Single sign-on URL = ACS URL, Audience URI = Entity ID, Name ID EmailAddress, a `groups` group attribute statement (*Matches regex* `.*`). Paste the app's Metadata URL.
- **Okta OpenID Connect**: Web application with Stratum's redirect URI, a `groups` claim filter on the ID token, issuer = your Okta address. Stratum authenticates to the token endpoint with HTTP Basic (`client_secret_basic`).
- **Google Workspace**: custom SAML app, ACS URL and Entity ID from Stratum, Name ID *Primary email*, *Group membership* mapped to the app attribute `groups`. Paste the IdP metadata file.
- **Other SAML**: any provider that signs the response or assertion with SHA-256 or stronger and posts to the ACS URL. Attribute names for the username and groups can be changed under *Advanced*.
- **Other OpenID Connect**: any provider with discovery at `<issuer>/.well-known/openid-configuration` that signs ID tokens with RS256. The username claim, groups claim and scopes can be changed under *Advanced*.

## Access by group

Each mapping gives a group one of:

- **Platform administrator**: every organization, Settings included.
- **Organization**: Full or Read-only for one organization.
- **Site** or **Site tag**: Full, Read-only or Monitor-only for one site, or every site with a tag (new sites with the tag are included at once).

These are the same privileges as **Administrators**. When several mappings match, the highest privilege wins. Access is rewritten from the groups at every sign-in, so changes in the identity provider apply the next time the person signs in (on a device that [stays signed in](signing-in.md) that is at most the number of days set there), and edits to an SSO account on the Administrators page last only until then. Someone with no matching group is refused, and an account that loses all its groups loses its access and sessions.

SSO accounts are created on first sign-in. Their username is the NameID or username attribute (SAML) or the chosen claim (OpenID Connect, `preferred_username` by default), lower-cased. They have no Stratum password or authenticator: the identity provider handles both. An existing local account, or an account from another sign-in method, with the same name is never taken over; the person is refused until an administrator renames or removes it.

## Test, change and remove

- The guided setup saves at every step and keeps the button off until the last step, so the addresses are live while you work in the identity provider. Cancelling a new method before it is connected removes it.
- **Check** tests what can be tested without a person: the certificate's expiry (and a fresh read of the metadata URL) for SAML, the OpenID configuration for OpenID Connect.
- Test with the **Sign-in link** in a private window before signing out. Signing in through it in your own window would replace your session.
- **Edit** reopens the guided setup. **Remove this sign-in method** (last step) ends the sessions it started. The protocol of a method cannot change; add a new method instead.

## Break-glass sign-in

Local accounts keep working. The password form always stays on the sign-in page.

- **Every local account** (default): anyone with a Stratum password can still use it.
- **Only platform administrators**: while SSO is on, only platform administrators may sign in with a password. Stratum refuses this setting unless at least one platform administrator has a local password.

Create a break-glass administrator with `docker compose exec api python db.py <name> admin`. If an identity provider is broken and nobody can sign in, turn single sign-on off from the host:

```
docker compose exec api python db.py --sso-off
```

This turns every sign-in method off, allows every local account again and ends SSO sessions.

## Security notes

- The flow is bound to the browser that started it by a `SameSite=Strict` cookie, and each flow can be finished once, within 10 minutes. The identity provider's redirect lands on a short page that continues from Stratum's own origin, so the Strict cookie is sent.
- SAML: the signature is verified with a saved certificate (RSA or ECDSA with SHA-256 or stronger) and only signed content is read. Issuer, audience, recipient, `InResponseTo` and validity times are checked with 3 minutes of clock skew. Encrypted assertions and IdP-initiated responses without a request are refused (the Sign on URL makes portal tiles start a normal sign-in).
- Metadata URLs must be HTTPS. Stratum does not follow redirects and reads at most 1 MB. Only platform administrators can set one.
- OpenID Connect uses the authorization code flow only (no implicit or hybrid flow), with PKCE (S256), a random `state` (stored hashed) and `nonce`. The ID token must be RS256-signed by a key of at least 2048 bits from the provider's published keys, of type JWT with no critical headers; issuer, audience (and `azp` when there are several audiences), `exp`, `nbf` and `iat` are checked with 3 minutes of clock skew. For Microsoft the token's `tid` must be the configured tenant, also when the tenant was entered as a domain name, and multi-tenant endpoints (`common`, `organizations`, `consumers`) are refused. Accounts are linked by tenant and object ID (`oid`), never by name or email, so an existing local account cannot be taken over. A provider's discovery document must name the configured issuer. Unknown key ids re-read the provider's keys at most once a minute.
- Microsoft 365 can use a certificate instead of a client secret (above). Client secrets and certificate keys are stored encrypted with the installation key and never returned by the API; only the public certificate is shown.
- Turning a method off or removing it ends the sessions it started. Refusals are logged as event 1208 (`auth.sso.failed`) and in the audit log.
