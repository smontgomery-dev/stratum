# Troubleshooting: internet speed test

**Troubleshooting → Speed test** measures the internet connection of the site chosen in the site selector: download, upload, latency, jitter, and latency while the line is busy. Administrators start a test; everyone who can see the site sees the results.

## Where a test runs

| Site | Runs on | Measures |
|---|---|---|
| With a Stratum Sensor | The Stratum Sensor host | The site's own internet connection |
| Without a Stratum Sensor | The Stratum server | The server's internet connection. The page says so |

The Stratum Sensor takes the test in its normal outbound exchange with the hub, so nothing new listens at the site. It needs outbound HTTPS to the speed test server, directly or through `CONNECTOR_PROXY`. Stratum Sensors get this feature through their signed update. One installed before December 19, 2026 needs the current Stratum Sensor installed once.

When the site's firewall reports a WAN link with the public address the test left from, the result names that link and says whether it is the primary or the backup.

## What it does to the line

A test takes about 20 seconds and fills the line on purpose. It stops at 500 MB down and 250 MB up; a **light test** stops at 60 MB and 30 MB, for metered or mobile links. One test runs per site at a time, with a minute between tests. Nothing runs on a schedule.

- Download and upload use six connections for up to 8 seconds each. The first quarter (at most 2 seconds) is left out while the connections speed up. The rest is read four times a second, and the slowest quarter and the fastest tenth of those readings are left out.
- The test server sometimes takes seconds to answer a request. Another connection then takes over, so the wait does not count against the line. The page says so when it happened three times or more.
- Uploads count when the server has received them, not when they are handed to the network card.
- **Latency while busy** is the higher of the latencies measured during download and upload. Up to 60 ms added is fine; from 200 ms calls and remote desktops suffer. Traffic shaping on the firewall helps.
- **Usually** is the middle value of up to ten earlier full tests over the same link. A result more than 30% under it is marked **Below usual**.
- A light test ends too soon to fill a line faster than about 200 Mbps. Use a full test there.
- Other traffic at the same time, a slow Stratum Sensor host or a 1 Gbps network port lower the result.

## Certificate errors

The Stratum Sensor trusts the public roots in the host's own store and the ones that come with the Stratum Sensor (certifi). Windows adds a public root only when one of its own programs needs it, so a locked-down server can lack the root of an ordinary public site; the Stratum Sensor does not depend on that.

If the server's certificate is still refused, the page names who issued the certificate the Stratum Sensor was shown. A firewall's name there means that TLS inspection still applies to the Stratum Sensor host. Exempt `speed.cloudflare.com`, or add the firewall's CA to the host's trusted roots.

## Speed test server

Tests run against `speed.cloudflare.com`, which sees the site's public address. Cloudflare publishes no promise for use by other products, and limits heavy use: a test that is cut short says so, and one that is refused can be repeated after about an hour. For figures you compare or hold a provider to, use a server of your own.

To use a server of your own, set `STRATUM_SPEEDTEST_URL=https://speed.example.net` in `.env` on the Stratum server and restart. It must be `https` and answer `GET /__down?bytes=N` and `POST /__up`, as [Cloudflare's worker template](https://github.com/cloudflare/worker-speedtest-template) does. `GET /cdn-cgi/trace` is optional and gives the public address.

To test from a site host without the console: `python wan_speed.py [https://server]`.

## For developers

`wan_speed.py` measures (standard library only, threads, shipped in the Stratum Sensor release). `speedtests.py` queues, hands out and stores tests in `speed_tests` (migration 086, the newest 100 per site). The exchange carries a `speed` key: `{busy, report}` from the site and `{id, url, light}` from the hub. Stratum Sensors that send no key are given no test.
