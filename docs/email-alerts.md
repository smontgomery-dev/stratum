# Alert email

Alerts and automation email go out from each organization's own mailbox.

Set it up on **Alerts › Email delivery**:

1. Click **Sign in with Google** or **Sign in with Microsoft** and sign in to the
   mailbox that should send (for example alerts@yourcompany.com). That's it: Stratum
   sends a first email to confirm, and the card turns green (Working).
2. Add anyone else who should get alerts in **Alert email goes to**. The first mailbox
   you connect is on the list until you change it.

- **Organization administrators** set the organization mailbox and recipients. Every
  site uses them unless it sets its own.
- **Site administrators** (and organization administrators) can give a site its own
  mailbox (**Use a different mailbox for this site**), its own recipients, or both.
- **Send test** sends one email right away and shows the provider's reason if it fails.
- **More ways to connect** has the other options, including a plain **SMTP server with a
  user name and password** for mail servers that still use one.

Notification rules with the **email** channel send to the site's recipients. An
automation's email action sends to its destination's recipients, through the mailbox
of the site the run belongs to (or the organization's). [Weekly reports](reports.md) go
out through the organization's mailbox to their own list of people.

## One-time setup: sign-in apps (platform administrator)

The one-click buttons use one Google app and one Microsoft app registered for the whole
Stratum installation. A platform administrator sets them up once under **Alerts ›
Email delivery › Sign-in apps** (the setup panel shows the redirect address to use),
or on the server with `STRATUM_GOOGLE_CLIENT_ID` / `STRATUM_GOOGLE_CLIENT_SECRET` and
`STRATUM_MICROSOFT_CLIENT_ID` / `STRATUM_MICROSOFT_CLIENT_SECRET`
(`STRATUM_MICROSOFT_DIRECTORY`, default `organizations`). Environment variables win.

**Google:** in Google Cloud turn on the Gmail API; OAuth consent screen External (or
Internal if only your own Workspace uses Stratum) with the `gmail.send` scope, published;
then an OAuth client ID of type Web application with the redirect URI
`https://<your Stratum address>/mail/oauth/callback`. Gmail scopes need Google's app
verification before the "unverified app" notice goes away; an app left in Testing loses
its sign-ins after seven days.

**Microsoft, automatic (recommended):** press **Sign in with Microsoft** on a mailbox
card (or **Set up automatically with Microsoft** under Sign-in apps). Stratum shows a
code and opens `https://microsoft.com/devicelogin`; enter the code and sign in as a
Global Administrator, Application Administrator or Cloud Application Administrator.
Stratum then:

1. registers the app **Stratum email**: multitenant (any organizational directory),
   Web redirect URI `https://<your Stratum address>/mail/oauth/callback`, Microsoft
   Graph delegated permissions Mail.Send, User.Read, offline_access, openid and email;
2. adds a client secret (two years, or the longest your directory's app management
   policy allows: one year, 180 or 90 days);
3. approves those permissions for everyone in your own directory (other directories
   approve the app at their first sign-in);
4. saves the client ID and secret encrypted, like any other Stratum secret.

The administrator signs in through Microsoft's own public client **Microsoft Graph
Command Line Tools** (the one Microsoft Graph PowerShell uses), because Stratum has no
app of its own yet. It asks only for `Application.ReadWrite.All` and
`DelegatedPermissionGrant.ReadWrite.All`, gets no refresh token, and the access token
is used once and never saved. Stratum needs an `https://` address for this (or
`localhost`), because Microsoft accepts no other Web redirect URI.

Thirty days before the secret expires, the Alerts page tells platform administrators;
**Renew with Microsoft** under Sign-in apps adds a new secret to the same app and
removes the old one. Mailboxes stay signed in.

When it cannot finish, Stratum says why and offers the manual steps. Common causes: a
Conditional Access policy that blocks the device code flow (Microsoft's managed
policies can), a directory that does not allow Microsoft Graph Command Line Tools, or
an account without one of the roles above.

**Microsoft, by hand:** Entra › App registrations › New registration, multitenant (any
organizational directory), Web redirect URI as above; Microsoft Graph delegated
permissions Mail.Send, User.Read and offline_access; a client secret. Customers whose
tenant blocks user consent need their administrator to approve the app once.

Stratum asks only for permission to send mail and to read the mailbox's address.

## All ways to connect

| Provider | Method | Best for | What Stratum keeps (encrypted) |
|---|---|---|---|
| Google Workspace | Service account with domain-wide delegation | Workspace, no person signs in | The service account's private key |
| Google Workspace or Gmail | Sign in to the mailbox | Workspace without delegation, or a Gmail account | OAuth client secret, refresh token |
| Microsoft 365 | App registration with Mail.Send (recommended) | Any Microsoft 365 tenant | A certificate key Stratum creates, or a client secret |
| Microsoft 365 | Sign in to the mailbox | When application permissions are not allowed | Client secret, refresh token |
| Any mail server | SMTP with a user name and password (legacy) | Servers without OAuth | The password |
| Google or Microsoft | One-click sign-in (the installation's apps) | Everyone, the default | Refresh token |

### Google Workspace: service account

1. In Google Cloud, turn on the **Gmail API** and create a **service account**. Under
   Keys, add a JSON key.
2. In the Google Admin console: Security › Access and data control › API controls ›
   **Domain-wide delegation**. Add the service account's client ID with the scope
   `https://www.googleapis.com/auth/gmail.send` only.
3. In Stratum choose Google, Service account, paste the JSON key and enter the
   Workspace mailbox to send as (for example `alerts@yourdomain.com`).

Stratum signs a JWT as the service account with `sub` set to the mailbox
(RFC 7523) and sends with `users.messages.send`.

### Google: sign in to the mailbox

1. Turn on the Gmail API. On the OAuth consent screen choose **Internal** for
   Workspace. An External app left in Testing loses its sign-in after seven days.
2. Credentials › Create OAuth client ID › Web application, with the redirect URI that
   Stratum shows in the setup panel (`https://<your Stratum address>/mail/oauth/callback`).
3. Paste the client ID and secret, save, then **Sign in to mailbox** and sign in as the
   sending mailbox. Stratum asks for `gmail.send` only.

### Microsoft 365: app registration (recommended)

1. Microsoft Entra › App registrations › New registration (single tenant). Copy the
   Directory (tenant) ID and Application (client) ID into Stratum.
2. API permissions › Microsoft Graph › **Application** › **Mail.Send**, then **Grant
   admin consent**.
3. Keep the credential on **Certificate**: save, choose **Download certificate** and
   upload it under Certificates & secrets. Stratum keeps the private key; Microsoft
   never sends anything secret back. A client secret also works. The certificate lasts
   one year: tick **Create a new certificate** and upload the new one before then.
4. Limit the app to the sending mailbox. Without this, Mail.Send lets the app send as
   any mailbox. Use Exchange Online [RBAC for Applications](https://learn.microsoft.com/exchange/permissions-exo/application-rbac), for example:

   ```powershell
   New-ManagementScope -Name "Stratum alerts" -RecipientRestrictionFilter "PrimarySmtpAddress -eq 'alerts@contoso.com'"
   New-ServicePrincipal -AppId <client id> -ObjectId <enterprise app object id> -DisplayName "Stratum"
   New-ManagementRoleAssignment -App <client id> -Role "Application Mail.Send" -CustomResourceScope "Stratum alerts"
   ```

   With RBAC for Applications, remove the tenant-wide Mail.Send consent in Entra so the
   scoped assignment is the only grant.

Stratum uses the client credentials grant and `POST /users/{mailbox}/sendMail` with
`saveToSentItems: false`.

### Microsoft 365: sign in to the mailbox

1. App registrations › New registration with a **Web** redirect URI, the address
   Stratum shows.
2. Microsoft Graph **Delegated** permissions: Mail.Send, User.Read, offline_access.
3. Certificates & secrets › New client secret. Paste the client ID, secret value and
   directory (tenant) ID, save, and **Sign in to mailbox** as the sending mailbox.

Stratum refreshes signed-in mailboxes about once a day, so an unused sign-in does not
lapse and a revoked one shows as Failing before an alert needs it.

## Delivery and failures

- Alert email is queued in `alert_events` and retried with backoff (five attempts);
  automation email uses `automation_outbox` in the same way.
- A failure records a short reason for administrators (for example "The client secret
  has expired", "Microsoft denied sending as this mailbox") on the card, in the
  automation delivery list and in the System log (`alert.failed`, event 1501). Tokens,
  keys and provider responses are never logged.
- Without a mailbox, alert email falls back to the worker's `STRATUM_ALERT_ROUTES`
  SMTP route and automation email to the platform SMTP server (Automations ›
  Settings), if either is set.

## Network

The API and worker reach `oauth2.googleapis.com`, `gmail.googleapis.com`,
`accounts.google.com` (browser only), `login.microsoftonline.com` and
`graph.microsoft.com` over HTTPS 443.

## Data

Migrations 080 and 087 (087 allows the `smtp` provider): `mail_settings` (tenant, site; site `''` is the organization) and
`mail_oauth_flows` (one-time sign-in state, hashed, ten minutes). API:
`GET /mail`, `POST /mail/sender`, `/mail/recipients`, `/mail/test`, `/mail/connect`, `/mail/signin`, `GET`/`POST /mail/apps`,
`POST /mail/apps/microsoft/setup` and `/mail/apps/microsoft/setup/check {id}` (platform administrators),
and `GET /mail/oauth/callback`.
