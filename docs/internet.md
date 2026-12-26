# Internet quality, provider and outages

**Network → Internet** shows how the chosen site's internet connection behaves, second by second, and who provides it. **Overview → Outages** shows power, internet and weather trouble reported around each site. Migration 085.

## Second by second

The Stratum Sensor pings two internet addresses (1.1.1.1 and 8.8.8.8 unless you change them) and the provider's gateway **once a second**. Every ten seconds of answers become one record with the pings sent and lost, the average, lowest and highest latency, and the jitter (average change between one answer and the next).

- **Outage**: at least three pings in a row with no answer from any internet address. Start and length are exact to the second. If the gateway still answered, the fault was beyond it; if it did not, the fault was the line or the site's own equipment.
- **Uptime**: measured seconds without an outage, out of the seconds measured. Time nobody measured is a gap, never up or down.
- **Latency, jitter and loss** follow the address that answered best, so one busy server is not taken for a bad line.
- **Call quality** is an estimate from latency, jitter and loss on the 1 to 4.5 scale used for voice calls.

A Stratum Sensor keeps measuring while it cannot reach the server and delivers up to a day of results afterwards, so an outage of the site's own line is still recorded in full.

| Where it is measured | When |
|---|---|
| Inside the site, by its Stratum Sensor | The site has a Stratum Sensor on this version |
| Inside the site, by the server | **Measurement → The Stratum server is at this site** is on |
| From outside, to the site's public address | No Stratum Sensor, and a firewall reported a public address. The address must answer pings |

An organization administrator changes the interval (1, 2, 5 or 10 seconds), the addresses, or turns it off under **Measurement**. One ping a second to three addresses uses about 0.5 GB a month. Where a network drops pings, the time to open a TCP connection to port 443 is measured instead and marked as such.

Ten-second records are kept for 2 days, five-minute records and outages for 400 days, or 5 years with an external PostgreSQL server ([history.md](history.md)).

## Provider

The public address comes from the firewall, or from the Stratum Sensor, which asks 1.1.1.1 or Google's DNS which address it comes from. From it Stratum shows the provider's name and network number, the address block, how long the address has been in use, the provider's status page and website when it lists them, and how your other sites on the same provider are doing.

**Logo.** Each provider shows its real logo: the one it uploaded to its PeeringDB record or, when there is none, the one its own website offers (home screen icon, stated logo, page header or browser tab icon). The large US providers run dozens of regional networks, many without a website in PeeringDB; those are recognized by their registered name and get the brand's logo. The server fetches it once a month and browsers load it from Stratum. Until there is one, the first letters of the name are shown. The marks belong to their owners and only identify the provider. A server that cannot reach the provider's website keeps the letters and tries again every 6 hours.

**When the address changes.** A new address in a block Stratum already knows has its provider within a minute. Any other new address is looked up within about 15 minutes. A site with one firewall link whose firewall only knows a private address shows the provider the Stratum Sensor sees.

With several lines, the firewall's primary link is the site's provider while it is up.

## Outages

Sites are matched by the latitude and longitude of their pin. A site that is not on the map only shows what Stratum sees itself.

| Section | Source | Covers |
|---|---|---|
| Seen by Stratum | This site's own outages, a UPS on battery, and outages of your sites within 80 km or on the same provider | Every site |
| Power | [ODIN](https://odin.ornl.gov/), Oak Ridge National Laboratory: customers without power by county, here and within 40 km. Below it, the utilities that serve the county, with a link to their outage map where Stratum knows it | United States, utilities that take part |
| Internet | [IODA](https://ioda.inetintel.cc.gatech.edu/), Georgia Tech: outages of the provider's network and of the state or region | Worldwide, large outages only |
| Severe weather | [National Weather Service](https://www.weather.gov/) alerts that can affect power or lines. Alerts without a drawn area are given for a county and are marked "Parts of" it | United States |

Each section says when its source was last read. Stratum reads ODIN itself first and, when that does not answer, the copy on Oak Ridge's open data portal. Both can stop for days or weeks: Stratum checks how old the data is, shows no power figures once they are more than 6 hours old, and fills them in again when the source is back. **No report does not prove there is no outage**: many utilities do not publish to ODIN (each utility of the site's county says whether its reports arrive while ODIN answers), and IODA does not see a fault on one street.

**Why not the utility's own website?** Utilities publish outage maps for people, and many forbid programs to read them. The terms of Consumers Energy (Michigan) do, and its site tells robots to stay out of the map. Stratum therefore links to the map, which opens in your browser, and reads only sources meant for it.

## What leaves the server

Site names, positions and public addresses are never sent. Outage reports and the address table are downloaded whole and matched on the server. IODA and PeeringDB are asked by network number or region only.

| Host | From | For |
|---|---|---|
| The ping addresses, ICMP or TCP 443; UDP 53 to 1.1.1.1 or 8.8.8.8 | Stratum Sensor, or the server | Measurement and the public address |
| `iptoasn.com`, `www.peeringdb.com` | Server | Provider |
| `peeringdb-media-prod.s3.amazonaws.com` and the provider's own website | Server | The provider's logo. Only https to public addresses, pictures up to 256 KB |
| `odin.ornl.gov`, `ornl.opendatasoft.com`, `api.weather.gov`, `api.ioda.inetintel.cc.gatech.edu` | Server | Outages |

| Setting | Default | Meaning |
|---|---|---|
| `STRATUM_SITE_PINGS` | `1` | `0` stops all pings |
| `STRATUM_ISP_LOOKUP` | `1` | `0` stops the provider lookup and its logos |
| `STRATUM_OUTAGE_FEEDS` | `1` | `0` stops the public outage reports |

PeeringDB allows operational use only, and IODA's data is copyright Georgia Tech. Check both terms before selling Stratum as a service.

## API and code

`GET /internet?site=&minutes=` (5 to 129600), `POST /sites/{site}/internet` (organization administrators), `GET /outages?site=`. All are limited to the caller's organization and sites; monitor-only accounts see figures without addresses.

`site_probe.py` (the pings, in the Stratum Sensor and the worker), `wan_quality.py` (storing and reporting), `isp.py`, `provider_logo.py`, `outages.py`, `internet.js`, `outages.js`. County borders are in `counties.json.gz` (US Census Bureau through us-atlas); `county_data.py` rebuilds it. The utilities of each county are in `utilities.json.gz` (US Energy Information Administration, form 861 for 2025, through [PUDL](https://catalyst.coop/pudl/) by Catalyst Cooperative, CC BY 4.0); `utility_data.py` rebuilds it and holds the outage map links.

## Limits

- Windows Stratum Sensors use the Windows ping function. It is covered by tests with simulated answers only.
- No alert is raised for an outage or a poor connection yet.
