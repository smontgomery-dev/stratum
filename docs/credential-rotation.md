# Switch passwords by hand

Stratum can also have [an account of its own](service-accounts.md) on a switch and change that one by itself. This page is about changing a login yourself.

**Configuration › Device logins** changes the password Stratum signs in with, or the SNMP user of a site, on many switches at once. It is off until a platform administrator turns it on there or in **Settings › Device writes** (Password changes on switches). Only administrators see the page.

Tested with simulated switches only. Start with one spare switch of each platform.

## Change the login password

1. Choose the switches. A switch that cannot be changed from here says why.
2. Take a different random password for each switch, or type one for all of them.
3. The first switch goes alone. When it works, the others follow, five at a time.

On every switch Stratum changes the password, opens a new session with it, and only then saves the configuration to startup and stores the new password. A console login stored for the same account follows. Saving to startup also saves other changes on that switch that nobody had saved.

Only the account Stratum signs in with is changed. Other accounts, the enable password and RADIUS or TACACS+ passwords stay as they are.

### How you are kept from being locked out

| Platform | The way back while the new password is tried |
|---|---|
| IOS XE, NX-OS, Aruba CX | A temporary administrator account (`stratum-tmp-` and six characters, random password) is added and signed in with before anything else. It puts the old password back when needed and is removed at the end. |
| Arista EOS | The change is made with a two minute commit timer. It is confirmed only from a session opened with the new password; otherwise the switch goes back by itself. |
| IOS | The session that made the change stays open until a second one has signed in with the new password. |

If the temporary account cannot sign in, sign-ins probably go to RADIUS or TACACS+, and nothing is changed.

### Results

| Result | Meaning |
|---|---|
| Changed | The new password opened a session. |
| Not changed, the others go on | Nothing was changed on this switch, for example because it could not be reached or its account is not a local one. |
| Not changed, paused | The switch refused the new password or did not accept a sign-in with it, and has its old one. Nothing else starts until you choose **Go on with the others** or **Stop here**. |
| Checking | Stratum lost contact during the change. It tries the new password, then the old one, then the temporary account, with growing pauses so the switch does not lock the account. |
| Locked out | None of them worked. **Show password** has the new one, the old one and the temporary account. Try them on the console port. |

While a switch is being changed, it is not polled, its login cannot be edited, and no port change is sent to it.

**Show password** shows a random password later on, and the old one when the switch did not confirm that it saved. Old passwords are kept encrypted for 90 days. Every look is in the audit log. Passwords are never written to a log, an approval request or a job.

## Change the SNMP user

Each site has one SNMPv3 user. Stratum makes the new secrets, and accepts the old and the new ones until every switch has changed. A switch must answer SNMP with the old secrets before, and with the new ones after; otherwise the old ones are put back.

When some switches could not be changed, choose **Try again**, or **Finish without them**: the new secrets become the only ones, and traps from the rest are refused until you set their SNMP user by hand. When no switch was changed, the old secrets stay.

- Not on Aruba CX.
- On a Nexus where this user is also the login, change the login instead: NX-OS keeps one password for both.
- Devices Stratum polls with the same SNMP user are listed before you start. Change them by hand.
- Do not run Switch setup at the site while a rotation is open. It hands out the old secrets.

## Good to know

- Not supported: Cisco Business (it asks for the current password in a dialog), Junos, Dell, SONiC, ArubaOS-Switch and switches managed by a controller or cloud.
- On IOS and IOS XE, `archive` with `log config` and without `hidekeys` writes typed passwords to the switch's own log. Turn `hidekeys` on.
- With [change approvals](approvals.md) on, a second administrator approves a rotation before it starts.
- A Stratum Relay must run this version. An older one answers that it cannot do this, and nothing changes.

## For developers

`credential_rotation.py` keeps rotations and hands out work, `drivers.login_job` does one switch, on the server (through the Stratum Relay's relay for a site), as a `port_jobs` row with the port `(Login)` and no secret in it. `outcome` receives only a code. Tables: `credential_rotations`, `credential_items` and `snmp_credentials.pending` (migration 128). Tests: `test_credential_rotation.py`.
