# Synthetic monitoring

**Overview › Synthetic monitoring** tries the services people need from inside every site, around the clock, so that you hear of a problem before the site calls. The site's Stratum Sensor runs the checks. The page shows the selected site; choose another in the site selector. Migration 110.

| Check | What it does | Fails when |
|---|---|---|
| DNS lookup | Asks the site's own DNS server, or one you name, for a record | The name does not resolve, there is no answer, or the answer is not the one you expect |
| Website or API | Opens a web address and times the name lookup, connection, encryption and server | It does not answer, the status or text is not the expected one, or the certificate is expired, untrusted or for another name |
| SaaS app | Asks one to five hosts of an application over HTTPS. 17 applications are listed; add your own hosts for others | A host does not answer, or answers with a server error (500 and up). A sign-in page is a good answer |
| Call quality | Sends 10 seconds of voice-sized packets (50 a second) and measures latency, jitter and loss. Can also ask a phone system over SIP whether it is ready | Nothing answers, or the phone system does not answer SIP or answers with an error |

## Set it up

1. The site needs a [Stratum Sensor](connectors.md) at the current version. Stratum Sensors update themselves. Sites without a Stratum Sensor are shown as such.
2. Choose **Add check**, pick the kind, and choose every site or only some. The selected site is suggested. A check for every site also covers sites added later.
3. The first result arrives within seconds. **Run now** repeats a check at once, at every site it runs at.
4. To be told, turn on **Synthetic check failing or slow** under **Alerts**.

Organization administrators manage every check. A site administrator manages checks that run only at that site. Everyone else sees the results; a web address is shown to them without what follows the `?`.

## Working, slow, failing

- **Slow**: above the limit of the check, 500 ms for DNS and 3 seconds for web and SaaS unless changed. A call is **poor** below a quality of 3.6 on the 1 to 4.5 scale, the same estimate Network › Internet uses.
- After a first failure the Stratum Sensor looks again 30 seconds later. An alert goes out after **two failures in a row** and ends with the first good run. Slow needs three in a row.
- A certificate that ends within 14 days raises an alert as well.
- A site that stops reporting is **Not reporting**, never failing. Results wait on the Stratum Sensor while the hub cannot be reached, for up to a day, and are filled in afterwards. The **Stratum Sensor down** rule covers the Stratum Sensor itself.

Limits: 40 checks at a site, 4 of them for call quality, which run every 5 minutes or less often and one at a time.

## What is measured, and what is not

- Call quality uses ping (ICMP) packets the size and pace of a G.711 call, marked for expedited forwarding on Linux. The other end must answer ping. It says how the network treats a call. It does not place one, and a provider that limits ping can look worse than its calls are. A phone system that drops ping but answers SIP counts as working, without a quality.
- A SaaS check proves that the site reaches the application's front door. It does not sign in.
- Only IPv4 is checked.
- A Stratum Sensor that needs a web proxy (`CONNECTOR_PROXY`) sends web and SaaS checks through it. DNS and call quality checks do not use a proxy.

## Boundaries

- Checks only read: one DNS question, one GET per page, ping and SIP OPTIONS.
- A private address must be inside the management networks of the site's Stratum Sensor, like a device. Loopback and link-local addresses, such as cloud metadata services, are always refused. The rule holds for every redirect, and the connection goes to the very address that was checked.
- Pages never leave the site. The Stratum Sensor reports the status, the times, the certificate's end date and whether the expected text was there.
- User names and passwords in a web address are refused. Do not put keys in one either: the address is stored as it is.

## What is kept

Every run for three days, slow and failed runs and hourly figures for 180 days (400 with an external PostgreSQL server), changed in **Settings › History**.

## How it works

`synthetic_probe.py` runs in the Stratum Sensor. The checks travel with the site's settings and results in the regular exchange. `synthetics.py` judges and stores them (`synthetic_checks`, `synthetic_sites`, `synthetic_state`, `synthetic_results`, `synthetic_hours`) and `synthetics.js` is the page. All Stratum Sensors of a site run a check at the same moment and the first result counts.

`GET /synthetics?site=`, `GET /synthetics/{id}?site=&hours=`, and for administrators `POST /synthetics`, `POST /synthetics/{id}/run` and `POST /synthetics/{id}/remove`. Changes are in the audit log.
