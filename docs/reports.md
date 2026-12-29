# Weekly reports

**Overview › Reports** makes one PDF per organization, every week, about uptime, capacity and risks. It is meant for the people who pay for the network or answer for it, not only for those who run it. Only administrators of the whole organization see the page.

## Set it up

1. Turn on **Make a report every week** and choose a day, an hour and a time zone.
2. Enter who gets it, one address per line, 20 at most. Leave it empty to only keep the reports in Stratum.
3. Connect a mailbox under **Alerts › Email delivery** if there is none yet. Reports go out through the organization's mailbox ([email-alerts.md](email-alerts.md)).

**Make a report now** makes one at once and does not email it. **Email** on a finished report sends it to the people on the schedule.

Everyone on the list gets the whole report, with device names and open risks. Take people off the list when they leave.

## The monthly report about Stratum Flare

Where [Stratum Flare](flare.md#the-monthly-report) is on, **Make a Stratum Flare report on the 1st of every month** adds a second PDF about the calendar month before, at the same time and for the same people. It also works with the weekly report turned off. The figures are kept for 65 days, so the month before is always whole.

## What is in it

A report covers the seven full days before the day it is made, in the chosen time zone.

| Part | Contents | Where it comes from |
| --- | --- | --- |
| Overview | Polls answered, internet availability, health score, ports over 70% full, open issues, vulnerabilities to patch now, with the week before | All parts below |
| What needs attention | The most important points in one line each | All parts below |
| Uptime | Missed polls per day, every site, the devices that missed polls, the longest internet outages | Hourly history and the pings every second |
| Capacity | The fullest ports, and devices with high processor, memory or disk use | Hourly history |
| Risks | Recommendations, open issues, and releases with known vulnerabilities, as they stood when the report was made | [Recommendations](recommendations.md), [issues](monitoring.md), [CVEs](cves.md) |

- **Polls answered** is not the same as device uptime. A missed poll can also mean that the path to the device was down or that its sign-in failed. Time in which Stratum itself was not running is not counted.
- **Busiest hours** is the 95th percentile of the hourly averages. Ports whose speed is not known are left out.
- **Health score** is the average of the site scores.
- Something that was not measured shows a dash. A part that could not be read says so. It never looks like "no risks".
- The paper is Letter for time zones in the Americas and A4 elsewhere.
- The PDF uses the standard Helvetica font, which has Western European letters only. Other scripts, such as Greek, Cyrillic or Chinese, show as question marks.

## How it works

- The worker makes the report from what Stratum already keeps. No device is contacted.
- A schedule makes one report per period, also with two workers or after a restart. If Stratum was off at the chosen time, the report is made when it is back.
- A report that could not be made or emailed is tried up to 5 times, with longer waits in between. The page shows the reason, and the System log has events 1520 to 1523 ([logging.md](logging.md)).
- Reports are stored encrypted in the database for 400 days, or 1,830 days with an external PostgreSQL server. Change it under **Settings › History**.
- On the onboard fallback database no reports are made, and earlier PDFs are not available until the main database is back ([database.md](database.md)).
- Organizations that are not active get no reports.

## API

| Request | What it does |
| --- | --- |
| `GET /reports` | The schedule and the last 60 reports |
| `POST /reports/schedule` | Save `enabled`, `weekday` (0 is Monday), `hour` (1 to 23), `timezone`, `recipients`, `flare` for the monthly report |
| `POST /reports` | Make a report now, with `timezone`. `kind` `flare` makes the one about Stratum Flare |
| `GET /reports/{id}/pdf` | Download it |
| `POST /reports/{id}/email` | Email it to the people on the schedule |
