# Staying signed in, and passkeys

By default a sign-in ends after 30 minutes without use and after 8 hours. There are two ways around typing a password each time. They work together.

## Stay signed in on a device

Tick **Keep me signed in on this device** on the sign-in page. In the phone app it is ticked the first time, and each device remembers the last choice.

| | |
|---|---|
| How long | 14 days after signing in. A Global administrator sets 1, 7, 14, 30 or 90 days, or turns it off, under **Settings › Authentication › Stay signed in**. A shorter time applies at once to devices that are signed in now |
| Not used | A device that is not used for 7 days is signed out |
| Looking | Always possible while the device is signed in |
| Changing something | After 30 minutes without use, or 8 hours after the last check, Stratum asks **Is that you?** before the first change. Answer with a passkey or your password and the change goes on |

Searching, acknowledging an alert, signing a device out and other requests that change nothing on the network do not ask.

## Passkeys

A passkey signs you in with Face ID, a fingerprint, Windows Hello or the screen lock, instead of a password and code. Add one in the phone app under **Settings › Passkeys**, or in the console under **Account › Passkeys**. Right after signing in it takes one step. Later, Stratum first asks for your password or another passkey.

- Stratum must be open at an `https://` address with a name and a certificate the device trusts. An IP address does not work.
- A passkey belongs to the address where it was added. If Stratum moves to another address, add it again there.
- The device must check who holds it. That is why no second code is asked.
- The server stores the public key only. An account can have ten passkeys.
- The password, and two-step sign-in, stay as they are and remain the other way in.

## A lost phone

1. On another device open **Account › Sessions** and choose **Sign out** next to the lost phone. This also stops the alerts of the phone app on it.
2. Under **Account › Passkeys**, remove the phone's passkey.

An administrator can use **Sign out everywhere** on the Administrators page. It ends every sign-in, stops the alerts and removes all passkeys of that account. Disabling an account does the same.

A new password ends the other sign-ins and the alerts. Passkeys stay, so remove one you no longer trust.

## Microsoft, Google, Duo and other providers

The provider decides who may enter and with what access, and Stratum hears of a change only when the person signs in there. So accounts from single sign-on return to their provider at least once in the number of days above, also when they use a passkey (once a day when staying signed in is off). To answer **Is that you?** they use a passkey or sign in with the provider again.

Until then, somebody who was blocked only at the provider can still open Stratum on a device that stayed signed in. Disable the account in Stratum too when somebody leaves, or choose a shorter time.

At a [Cloudflare Access](sso.md) address, Cloudflare signs people in and decides for how long. Set the session duration there. Passkeys and **Keep me signed in** are not offered.

## Not tried yet

Tested with Chromium's simulated authenticator. A real iPhone and a real Android phone still have to be tried.
