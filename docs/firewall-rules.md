# Firewall rules to clean up

**Security › Firewall rules** shows which FortiGate policies you can tidy, and why. It is for administrators. This page only reads the rules: for a rule you can switch off, it gives the lines to paste into the FortiGate. On a firewall where [changes are allowed](firewall-config.md), **Change this rule** opens the rule in Stratum instead.

## What it finds

| Finding | Meaning |
|---|---|
| Hidden | One earlier rule already matches everything this rule matches, so this rule never does anything. Most urgent when it should block traffic that the earlier rule allows. |
| Too open | Anyone on the internet can reach the destination on all ports, or a port such as Remote Desktop or SSH. Also: everything may talk to everything between two internal networks, or any device may use every port to the internet (low: common and often fine). |
| Unused | Nothing matched the rule for 30, 60, 90 (standard), 180 or 365 days. |
| Switched off | The rule is disabled and could be deleted. |

**Keep as it is** takes a finding off the list with a reason. It returns when what the rule matches changes. **All rules** lists every rule in its order with when it was last used.

## Set up

The FortiGate needs a REST API token in Stratum, see [firewall.md](firewall.md#fortigate-rest-api-token). In the token's administrator profile give **Read** on **Firewall** (Policy, Address, Service). Read on Network lets Stratum see which interfaces lead to the internet. A Stratum Sensor needs this release. The rules are read with a poll every 30 minutes.

## How it decides

- **Unused counts from proof.** The FortiGate's own last use proves how long a rule was idle. A rule that was never used counts from when Stratum first saw it, so on a new installation those rules appear only after the chosen time. The firewall card says how many are still being watched.
- **Restarts do not reset it.** A FortiGate without a disk, such as the 60F, clears its counters at every restart. Stratum keeps the last use. If it could not read the counters for more than a day and the firewall restarted in between, watching starts again.
- A changed or re-enabled rule is watched from then. A rule with an open session is in use.
- **Hidden means certain.** Subnets, ranges, groups and ports are compared by value. Countries, domain names, cloud lists, groups with exclusions and services with source ports are compared by name only. A rule for signed-in users does not hide a rule for everyone. "all" does not cover a virtual IP. If the FortiGate itself shows that the rule was used after it was compared, the finding is dropped.
- A virtual IP that forwards one port opens only that port, whatever the service says.

## Limits

- FortiGate only. Several earlier rules that hide a rule only together are not reported.
- VDOMs in policy-based NGFW mode, local-in policies, DoS policies and the older separate IPv6 policies (FortiOS 6.2 and before) are not compared.
- The first 5,000 rules of a firewall are read.
- Real device tests (Administration › Device testing) never read the rules, so a capture holds nobody's rule set.

## API

- `GET /firewall-rules?site=&days=` firewalls, findings, counts
- `GET /firewall-rules/{device}?days=` every rule of one firewall
- `POST /firewall-rules/{device}/keep` `{rule, kind, keep, note}`

All three are for administrators. Rules, names and comments are stored in plain text in the Stratum database (migration 132) and go when the firewall is removed or moved.

## Not verified on real equipment

Written from Fortinet's documentation and tested with simulated answers. Compare the first list with Policy & Objects › Firewall Policy, including the hit counts.

Sources: FortiOS REST API (cmdb firewall, monitor firewall/policy), the fortinet.fortios Ansible collection for field names, and the Fortinet Community articles on [hit counts and restarts](https://community.fortinet.com/fortigate-3/technical-tip-how-to-check-the-hit-count-first-hit-last-hit-and-established-session-count-for-single-or-multiple-firewall-policies-through-cli-and-gui-111903), [open sessions](https://community.fortinet.com/fortigate-3/technical-tip-last-used-and-hit-count-do-not-increase-while-sessions-are-still-being-handled-by-a-firewall-policy-206018) and [virtual IPs with destination "all"](https://community.fortinet.com/fortigate-3/troubleshooting-tip-vip-traffic-not-matching-the-firewall-policy-with-an-all-destination-140780).
