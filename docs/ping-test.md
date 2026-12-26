# Troubleshooting: ping and traceroute

**Troubleshooting › Ping and traceroute** tests a device from the site's own Stratum Sensor, so you see what the site sees and not what the Stratum server sees. It is for administrators only. Migrations 121 and 155.

![Ping test](ping-test.png)

## Run a test

1. Choose the site in the site selector.
2. **From**: the Stratum Sensor that sends the pings. With more than one, compare them; a standby Stratum Sensor pings too.
3. **To**: a device of the site, or **Another address…** for any other IPv4 address, such as a client, a printer or `8.8.8.8`.
4. **Send** 5, 10, 30 or 60 pings, one each second. The answers show while the test runs.

**Packet size** is the data in each ping. If normal pings are answered and full size ones are not, something on the way does not carry 1,500 byte packets, often a VPN or tunnel.

A site without a Stratum Sensor is polled by the Stratum server, so there the server sends the pings, and only to the site's devices.

## Traceroute

Choose **Test: Traceroute** to see every router between the Stratum Sensor and the device, up to 30. Each router is asked three times. A router that is one of the site's devices is shown with its name. A run takes seconds, and up to half a minute when routers stay silent.

![Traceroute](traceroute.png)

| Result | Meaning |
|---|---|
| Reached | The device answered. The last row is the device |
| Ignores pings | The device did not answer, but TCP port 443 or 22 at its address did |
| Unreachable | A router reported that it cannot reach the address: no route, a rule, or the device is off |
| Not reached | Nothing answered after the last row. Look there first: a firewall may block, or the traffic is lost |

- A router without an answer in the middle is normal. Many answer only some of these probes, or none.
- The first row can be the Stratum Sensor's own computer, because its container has a network of its own.
- Several addresses in one row mean that the traffic is spread over several routers.

## Reading a ping result

| Result | Meaning |
|---|---|
| All answered | Every ping was answered within a second |
| 2 of 30 lost | Some were not. Run a longer test. Some switches answer pings late or not at all when they are busy |
| Ignores pings | No ping was answered, but TCP port 443 or 22 was, so the device is most likely up |
| No answer | Neither pings nor those ports were answered |

Jitter is the average change between one answer and the next.

The last 50 tests of a site are kept, and each one is in the audit log.

## Limits

- Private addresses must be inside the site's management networks. The hub checks this before it queues a test and the Stratum Sensor checks it again. Loopback and link-local addresses are refused.
- One test, ping or traceroute, runs per Stratum Sensor at a time.
- IPv4 addresses only, no names. Devices managed through a cloud, such as Meraki organizations, have no address to ping.
- A Stratum Sensor from before ping tests, or before traceroute, takes such a test after it has updated itself.
- A Stratum Sensor gets an address and fixed numbers, never a command. Nothing is stored on its computer.

## How it works

`ping_probe.py` runs in the Stratum Sensor on the sockets of `site_probe.py` (`IcmpSendEcho` on Windows) and ships in the Stratum Sensor release. The exchange carries a `ping` key like `speed`: `{busy, report}` from the Stratum Sensor and a job from the hub. A report repeats all answers so far, so a lost exchange loses nothing. `pings.py` queues tests, checks and stores what comes back in `ping_tests`, and pings from the worker for sites without a Stratum Sensor. `pings.js` is the page.

A traceroute is `ping_probe.trace`: the job is `{id, address, trace: true}` and goes only to a Stratum Sensor whose `ping` message says `trace`. Three echo requests per hop limit go out over the same unprivileged ping socket, and Linux returns the routers' ICMP errors on its error queue (`IP_RECVERR`). A raw socket is the fallback, `IcmpSendEcho` with a TTL the Windows way (not yet run on Windows). No program is started. The hops are kept as JSON in `ping_tests.trace`.
