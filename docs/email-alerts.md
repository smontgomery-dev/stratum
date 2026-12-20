# Alert email with Google Workspace and Microsoft 365

Alerts and automation email go out from each organization's own mailbox, signed in
with OAuth 2.0. Stratum stores no mailbox password and needs no SMTP relay.

Set it up on **Alerts › Email delivery**.

- **Organization administrators** set the organization mailbox and the alert
  recipients. Every site uses them unless it sets its own.
- **Site administrators** (and organization administrators) can give a site its own
  mailbox, its own recipients, or both. Anything a site leaves unset comes from the
  organization.
- **Send test** sends one email right away and shows the provider's reason if it
  fails. The card turns green (Working) after the first successful send.

Notification rules with the **email** channel send to the site's recipients. An
automation's email action sends to its destination's recipients, through the mailbox
of the site the run belongs to (or the organization's).

## Ways to connect

| Provider | Method | Best for | What Stratum keeps (encrypted) |
|---|---|---|---|
| Google Workspace | Service account with domain-wide delegation | Workspace, no person signs in | The service account's private key |
| Google Workspace or Gmail | Sign in to the mailbox | Workspace without delegation, or a Gmail account | OAuth client secret, refresh token |
| Microsoft 365 | App registration with Mail.Send (recommended) | Any Microsoft 365 tenant | A certificate key Stratum creates, or a client secret |
| Microsoft 365 | Sign in to the mailbox | When application permissions are not allowed | Client secret, refresh token |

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

Migration 080: `mail_settings` (tenant, site; site `''` is the organization) and
`mail_oauth_flows` (one-time sign-in state, hashed, ten minutes). API:
`GET /mail`, `POST /mail/sender`, `/mail/recipients`, `/mail/test`, `/mail/connect`,
and `GET /mail/oauth/callback`.
