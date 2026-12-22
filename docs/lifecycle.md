# Lifecycle, warranties and contracts

**Administration → Lifecycle** shows when the vendor stops supporting each device, and
which warranty or support contract covers it. The device page shows the same for one
device. Nothing here changes a device or contacts a vendor.

## Vendor support dates

Stratum knows the end of sale, last security fixes and end of support for the hardware
models in `lifecycle.HARDWARE`. Each date is copied from the vendor's own notice, which the
page links: many Cisco Catalyst, Nexus, Catalyst 9800 and ASA models, Meraki, Arista,
Aruba 3810M and Palo Alto Networks. Resellers' tables are not a source.

| Shown as | Meaning |
|---|---|
| Support ended | Past the end of support. |
| No security fixes | Past the vendor's last date for security fixes, support still runs. |
| Ends within a year | 365 days or less until support, or security fixes, end. |
| Supported | A later date is known. |
| No date known | The model is not in the list and nobody entered a date. This does not mean supported. |

**No date known** is common: the vendor has no notice yet, or publishes it only behind a
login (Fortinet), or names no end of support (Aruba 2530 and 2540). An organization
administrator adds dates under **Models**. They count for every device of that model in the
organization and win over Stratum's list. **Remove my dates** brings the list back.

The software side, support of the running release, stays under Recommendations and CVEs.

## Warranties and contracts

- A **warranty** belongs to one device: bought on, warranty ends, kind and a note.
- A **contract** covers many devices, with its number, start and end, how many days before
  the end you want to know, and whether it renews itself.

| Shown as | Meaning |
|---|---|
| Covered | A warranty or contract is in force. |
| Ending soon | The last one ends within 90 days (warranty) or the contract's own notice. |
| Check serial | The device reports another serial number than when the warranty or contract was entered, so the hardware was swapped. Save it again once it is right. |
| Check renewal | A contract that renews itself is past its end date. Enter the new one. |
| Not covered | Everything entered has ended. |

A stack or chassis with several serial numbers reports none, so a swap is not noticed there.

## Import and export

**Import CSV** reads warranties and contract membership. The first row names the columns:
`Serial` or `Device`, and any of `Purchased`, `Warranty end`, `Warranty`, `Contract` (name or
number of a contract that exists) and `Note`. Empty cells change nothing. The file is
checked first and shows what will be left out and why. Dates such as 03/04/2027 are never
guessed: a date in the file must prove the order, or you are asked. **Export CSV** gives a
file with the same columns.

## Alerts and reports

**Alerts → Support, warranty or contract ending** tells each stage once per site: a year,
90 days and the day after for vendor support, 90 days and the day after for warranties,
the notice and the day after for contracts. A new rule starts with one summary when more
than three dates are already near or past. PagerDuty gets a change event, not an incident.
In a maintenance window the messages wait.

Recommendations, and with them the weekly report, list hardware that has lost support or
will within a year.

## Access

Everyone sees the page for their sites; contract numbers show only to administrators.
Warranties need an administrator of the site. Contracts and model dates need an
administrator of the organization.

## Data and API

Migration **108**: `device_assets`, `hardware_dates`, `support_contracts`,
`contract_devices`. `GET /lifecycle`, `GET` and `POST /lifecycle/devices/{id}`,
`POST /lifecycle/models`, `/lifecycle/contracts`, `/lifecycle/contracts/{id}/remove` and
`/lifecycle/import`. To refresh the vendor list, edit `HARDWARE` from the linked notices and
update `HARDWARE_REVIEWED`.
