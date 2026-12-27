# Phone app

Stratum has an app for phones at **`/app`** on the same address as the console. It shows
what is down, sends alerts to the phone, and offers the few actions that are useful away
from a desk. It is a web app that installs from the browser, so there is no app store and
nothing extra to run.

## Set it up

1. Open Stratum over `https://` with a certificate the phone trusts. Browsers allow
   notifications only then. Set `STRATUM_PUBLIC_URL` to that address.
2. In the console, open **Account › Phone app** and scan the QR code, or open the address
   on the phone.
3. Install it. On an iPhone or iPad this is required for alerts (iOS 16.4 or later):
   Share › **Add to Home Screen**, then open Stratum from the new icon. On Android, use
   the browser's **Install app** or **Add to Home screen**.
4. Sign in, open **Settings** in the app and choose **Turn on** under Alerts. **Send a test**
   shows whether they arrive.
5. In the console, open **Configuration › Alerts** and tick **Phones (Stratum app)** in the
   rules that should reach phones. An organization administrator can also add the rules
   from the app.

Each phone chooses **Every alert** or **Only devices and Stratum Sensors that go down**, and
one organization or every organization the account can see. An account can have ten phones.

## What you can do

| Action | Who | Notes |
|---|---|---|
| Acknowledge an alert | Everyone who can open the site, except monitor-only accounts | From the app or from the notification. Others then see who is on it. It does not stop later alerts |
| Quarantine a client, release it, or dismiss the threat | Administrators | For clients that [Stratum recommends](auto-quarantine.md). Shows why, then the exact change, before it is sent |
| Mute a device for 1 or 4 hours | Administrators who can add maintenance windows | Adds a [maintenance window](alert-channels.md) |
| Bounce a port | Accounts that can change ports at the site | See below |

## Bounce a port

A bounce turns a port off, waits 5 seconds and turns it on again, for example to restart a
phone or access point. It follows the same rules as [port changes](port-config.md): port
changes must be on in Settings › Device writes, the platform must be supported, and it waits
for a second administrator when [approvals](approvals.md) are required.

- Uplinks, port channels and links to another switch or router are refused, because a
  bounce there can cut the site off.
- If the connection drops while the port is off, Stratum connects again and keeps trying
  to turn the port on. If that fails, the app says that the port may still be off.
- The running configuration ends as it was, and nothing is saved to startup.
- At a site with a Stratum Sensor, the server signs in to the switch through it. The Stratum Sensor
  must be connected and must have updated itself since 2026.12.25.4, or the port is not
  bounced.

## How alerts reach the phone

The hub sends each alert over HTTPS to the push service of the phone's browser, which
delivers it. The hub therefore needs outbound port 443 to the ones you use:

| Browser | Host |
|---|---|
| Chrome, Edge on Android, Samsung Internet | `fcm.googleapis.com` |
| iPhone, iPad and Safari | `*.push.apple.com` |
| Firefox | `*.push.services.mozilla.com` |
| Edge on Windows | `*.notify.windows.com` |

- The text is encrypted for that phone (RFC 8291), so the push service cannot read it. It
  does see that a message was sent, when, and its size.
- The hub signs its requests with its own key (VAPID), made on first use and stored
  encrypted. It sends to push services only, never to another address a browser may give.
- Access is checked for every alert. A phone gets nothing for a site its account can no
  longer see, or once the account is disabled.
- **Acknowledge** on a notification works without signing in. Its one-time token is good
  for that alert and account only, and the hub keeps just a digest of it.
- Signing out in the app turns off alerts on that phone. A session that ends by itself
  does not, so alerts keep coming overnight. When somebody else signs in on that phone,
  alerts for the first account stop there.
- To stay signed in, or to open the app with Face ID or a fingerprint, see
  [Staying signed in, and passkeys](signing-in.md). It also says what to do about a lost phone.
- **Account › Log out other sessions** also stops the alerts on
  all your phones, and so do a new password, turning on two-step sign-in, and an
  administrator who signs the account out everywhere or disables it. Turn alerts on again
  in the app on the phones you still have.
- Blocking somebody only at Microsoft, Google or another sign-in provider does not stop
  the alerts on their phone until they try to sign in again. Disable the account under
  **Administration › Administrators** too.
- A notification can show device, client and site names, and for some alerts an IP or MAC
  address, on a locked phone. To hide the text, set the phone to show notification
  contents only when unlocked.
- The app does not store network data on the phone. Without a connection it says so.

## When no alert arrives

1. **Send a test** in the app. An error there names the cause.
2. Check that a rule on the Alerts page has **Phones (Stratum app)** ticked.
3. Look at the delivery history on the Alerts page.
4. Open the app. If it asks to set up alerts, they were turned off, for example by a new
   password, or the browser changed its address. Turn them on again.
5. Check that the phone allows notifications from Stratum, and its focus or battery mode.
