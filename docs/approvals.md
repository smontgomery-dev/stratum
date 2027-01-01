# Change approvals

**Configuration › Approvals** makes port and configuration changes wait until a second administrator approves them. It is off until you turn it on, and it applies to one organization with all its sites.

## Turn it on

1. Make sure the organization has a second administrator with Full organization access (**Administrators**). Stratum refuses to turn approvals on without one.
2. Open **Configuration › Approvals** and select **Require approvals**.

Turning it off again is itself a request that a second administrator approves. If nobody is left to approve, run this on the server:

```sh
sudo ./stratumctl approvals-off "Organization name"
```

## What waits

| Change | After the approval |
|---|---|
| **Configure port** | Sent at once. |
| Several ports at once ([bulk change](port-config.md#several-ports-at-once)) | One request for all of them, approved or rejected together. Sent at once, one port after another on each switch. |
| Putting back the VLANs and ports of a [replaced switch](replace-switch.md) | One request for the whole switch. Starts at once, one port after another. |
| A new VLAN on a FortiSwitch's FortiGate | Sent at once. |
| A new [VRF](vrfs.md) | Sent at once. |
| A change to the [Wi-Fi of a Catalyst 9800](wireless-config.md), and restarting one of its access points | Sent at once. The request never shows a Wi-Fi password. |
| A [client quarantine](client-quarantine.md), and releasing it before its timer | Sent at once. The timer is approved with the quarantine. |
| Making [Stratum's own accounts](service-accounts.md) | They are made at once. Later password changes need no approval. |
| A [password rotation](credential-rotation.md) | Started at once. The request names the switches, never the passwords. |
| **Apply with Stratum ChangeGuard**, and a vPC deployment | The requester selects **Start change** within 24 hours, because somebody has to confirm it before the 60 second rollback timer ends. |
| A **firmware rollout** of a site, and a software update of one switch | Scheduled at once, as the requester. Every pre-check runs again; when the start time has passed by then, or a switch no longer qualifies, nothing is scheduled and the request shows why. Until the approval, no image is copied to a switch. |
| A console in configure mode, including **Apply to switch** in Wizards | The requester can open it on that switch for 1, 2, 4 or 8 hours, counted from the approval. |

These do not wait: reading a port, a console in Observe mode, **Save to startup**, scheduled restarts, UniFi restarts and PoE power-cycles, and approving a rehearsal (nothing is sent). Pausing, cancelling and rolling back a firmware rollout never wait either, so going back is always one step. Changes made on the switch itself or in a vendor's own console are outside Stratum.

## Rules

- Nobody can approve their own request. An organization administrator, a Global administrator, or a Full administrator of that site can.
- What was approved is what is sent. A port is read again first, and nothing is sent when it changed on the switch in the meantime. A Stratum ChangeGuard plan is built again and refused when its lines, switches or serial numbers differ.
- An approval of a bulk change covers the ports that were on the approver's screen, all or none. Each port is still checked, sent and read back on its own, so one that changed in the meantime is not sent and the others are. The request shows the result of each port.
- The requester must still be an administrator when the change is approved and sent.
- A request expires after 7 days. An approval that was not used expires after 24 hours.
- The requester can withdraw a request. Any administrator of the site can end an approved console early, which closes an open session at its next check.
- The change log records who asked, who approved or rejected, and when. Descriptions and configuration lines are not written there; they are encrypted with the request, which is kept for a year.

## Limits

- Stratum cannot limit what is typed in a console. The approver sees the lines the requester plans to run, not a guarantee.
- The rule separates accounts, not people. An administrator who can create accounts could approve with a second account; the change log shows the account being created.
- Requests show as a count in the sidebar. No email or chat message is sent yet.
