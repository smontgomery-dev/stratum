# Stratum's own accounts

Stratum signs in to a device once with the login you give it, makes an administrator account for itself, and uses that one from then on. Every 15 days it gets a new random password. You see this under **Configuration › Device logins**.

Tested with simulated devices only. Try one spare device of each make first.

## Which devices

| Device | What happens |
|---|---|
| Cisco IOS, IOS XE, NX-OS, Catalyst 9800, Cisco Business 250 and 350, Arista EOS, Aruba CX, Juniper Junos switches, Dell OS10 | A new account `stratum-` and four characters each time. The earlier one is removed. |
| WatchGuard Firebox [set up by Stratum](firewall.md) | The one account there gets a new password, and so does the SNMP user. |
| Other firewalls, UPS, SNMP switches | Nothing to do: Stratum keeps an API key or an SNMP user and forgets the sign-in used for the setup. |
| UniFi, Meraki, Proxmox | They use an API key or token. |
| SONiC, ArubaOS-Switch, ArubaOS 8, ESXi, Hyper-V | Not possible from here. The page says why. They keep the login you typed. |

- **A device you add:** **Let Stratum make its own account** is ticked in Add device. The account is made after the first good poll. The login needs administrator rights; untick it for a read-only one.
- **A device already in Stratum:** nothing changes by itself. Choose **Create on all** once, or **Create** on one.
- **Juniper and Dell OS10:** confirm the SSH key in the Terminal setup on the device page first. Stratum waits for it.

Your own accounts are never changed or removed. Stratum no longer keeps the login you typed once its own account works.

## Why this cannot lock Stratum out

1. Stratum adds the new account, next to the one in use.
2. It signs in with the new one and checks that it is an administrator.
3. It saves the configuration, so that the account is there after a restart. This also saves other changes nobody had saved.
4. Only then it uses the new one, and removes the one it made before.

If a step fails, the new account is removed and the one in use stays. If contact is lost, Stratum finds out later which one works. It only ever removes accounts it made itself.

A Firebox cannot delete accounts, so there the password is changed. Stratum keeps the old and the new one until it has seen which works.

## When a change fails

- For 30 minutes after Stratum starts, it changes no password by itself. An upgrade that fails goes back to the database from before it, which would not know a newer password. What an administrator asks for after the start is done at once.
- When neither the new account nor the one before signs in, you are told at once. Stratum keeps both passwords for 90 days and tries the new account again each time. An administrator can see both with **Show password**.
- Stratum tries again after an hour, after six hours, then daily. A first account is tried three times, then it waits for **Try again**.
- After the second failure the site's alert rule for devices sends a message, and another one when it works again. The recommendations list it, and the page says why.
- A device that does not answer its polls is left alone until it is back.

## Good to know

- **How often:** 7, 15, 30, 60 or 90 days, or never, for the whole organization. **Change now** does it at once.
- **Turn it off:** Settings › Device writes, **Stratum's own accounts**. It is on by default, because each account is asked for by an administrator.
- **Change approvals:** a second administrator approves making the accounts. The regular changes afterwards need no approval.
- **RADIUS or TACACS+:** a switch that only asks such a server does not let the new account in. Stratum removes it and keeps the login you gave.
- **Another login typed with Edit** ends it for that device, until you choose **Create** again.
- **SNMP on a Firebox:** a Firebox has one SNMP sign-in. Another system that reads it with Stratum's passwords stops at each change. If somebody set other SNMP passwords there, Stratum leaves them alone and says so.
- **A restored Stratum backup** has the passwords of that day. Devices changed since then refuse them: enter a working login with Edit, then **Create**.
- **Where the passwords are:** encrypted in the server's database. A Stratum Relay never gets one, see [connectors.md](connectors.md#passwords-stay-on-the-server).

## For developers

`service_accounts.py` decides when, `credential_rotation.py` carries it out on switches (a rotation with `service=1`), `drivers._account_job` does one switch, and `watchguard_setup.scheduled` one Firebox through `connection_checks.run_own`. Tables: `service_accounts`, `service_account_rules`, `credential_rotations.service` (migration 200). To add a make, give `drivers._login_door` a class with `entry`, `add` and `remove`, and name it in `drivers.ACCOUNT_PLATFORMS` and in `OWN` in `enroll.js`. `GET` and `POST /service-accounts`, `POST /service-accounts/interval`. Another job on a Firebox gets the account from `watchguard_setup.account`. Tests: `test_service_accounts.py`, `tests/service_accounts_app.py`.
