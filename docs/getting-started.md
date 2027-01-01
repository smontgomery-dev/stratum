# Getting started guide

**Overview › Getting started** walks an organization's administrators through setup. Until the first device is added, they land on it after signing in (accounts with several organizations land on the list of organizations first). Once a device exists, sign-in opens Monitoring as before and the guide stays in the menu with the number of steps left.

| Step | Done when |
|---|---|
| Choose your management networks | The organization or a site has networks, or a device is already added |
| Create your sites | A site exists |
| Set up Stratum Relays (optional) | A Stratum Relay has paired |
| Add your first device | A device has answered a poll |
| Turn on alerts (optional) | A rule delivers: by webhook or Teams, or by email with a working mailbox and at least one recipient |
| Set up the quarantine network (optional) | A site has the [quarantine network](quarantine-network.md) Stratum makes on its firewall |
| Back up configurations (optional) | A device has a backup schedule or a stored version |
| Receive device logs (optional) | A syslog message or trap arrived |
| Add your team (optional) | Someone else has access to the organization |
| Protect your account | You use two-step sign-in or single sign-on |

- Progress is read from the organization, so work done elsewhere in the console counts. Everyone sees the same progress, except for the last step, which is about your own account.
- **Not needed** takes an optional step off the list for the whole organization. Open the step again to put it back.
- When a step opens another page, a strip at the top says what to do there and leads back to the guide.
- **Hide from the menu** hides the guide for the organization. It also leaves the menu when no steps are left. Search the console (Ctrl+K) for "Getting started" to open it again.
- Platform administrators and administrators with Full organization access see the guide. Site administrators do not. Both can set up Stratum Relays. A Stratum Relay's site needs its subnets, which either of them enters on the site ([subnets entered on a site](administration.md#subnets-entered-on-a-site)).

The API is `GET` and `POST /setup-guide` (`setup_guide.py`). Migration 093 stores only what was skipped and whether the guide is hidden.
