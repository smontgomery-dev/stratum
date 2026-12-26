# Troubleshooting: packet capture

**Troubleshooting → Packet capture** captures packets for up to a minute at the site chosen in the site selector, shows the first 500 and gives you a pcap file for Wireshark. It is for administrators only.

![Packet capture](packet-capture.png)

## Where a capture can run

| Place | What it sees | What it needs |
|---|---|---|
| Network card of a Stratum Sensor's host (Linux) | The host's own traffic, broadcasts, and everything on a port mirrored to that card | The capture service on the host, turned on once (below) |
| Port of a Catalyst switch with IOS XE | Traffic of that port, both directions | **Settings › Device writes › Packet capture on switches**, privilege 15, and the switch's SSH key trusted under Routing |

Other switches: mirror the port to a network card of the Stratum Sensor's host (SPAN, port mirroring) and capture on that card. Stratum does not set up the mirror.

A Stratum Sensor on Windows cannot capture on the computer's network card. Windows allows that only to administrators or with a driver, and the Stratum Sensor's service is neither. It can still run captures on the Catalyst switches at its site.

## Turn on captures on a Stratum Sensor's host

The Stratum Sensor's container may not read network traffic. On the host, run once:

```sh
sudo STRATUM_CAPTURE=1 sh /opt/stratum-site/install.sh
```

This starts a second, small container from the same image. It may open raw network sockets on the host's network and nothing else: no other Linux capability, a read-only file system, no listening port, no pairing key and no link to Stratum. Only the Stratum Sensor reaches it, over a Unix socket in a shared volume. The Stratum Sensor itself keeps running without privileges. `STRATUM_CAPTURE=0` removes it again.

An older installation gets the new page with the Stratum Sensor's own update, but needs this command once because an update cannot change containers.

## Options

- **Time** 10 seconds, 30 seconds or 1 minute, and a packet limit: up to 10,000 on a network card and 2,000 on a switch. A capture also stops at 3 MB so it can cross a slow site link.
- **Keep** the first 128 bytes of each packet (the default: headers and little else), 512 bytes or whole packets.
- **Filter** by protocol, by one IP or MAC address, and by TCP or UDP port, in both directions.

One capture runs per Stratum Sensor or switch at a time.

## On a switch

Stratum signs in over SSH with the device's login and the trusted key, and runs Cisco's Embedded Packet Capture in EXEC mode with fixed commands:

```text
monitor capture STRATUM interface GigabitEthernet1/0/5 both
monitor capture STRATUM match any
monitor capture STRATUM buffer size 10
monitor capture STRATUM limit duration 30 packet-length 128 packets 1000
monitor capture STRATUM start
monitor capture STRATUM stop
show monitor capture STRATUM buffer brief
show monitor capture STRATUM buffer dump
no monitor capture STRATUM
```

- The running configuration does not change. If removing the capture point fails, the result says so and names the command.
- A switch runs one capture at a time. If someone else's is active, Stratum does nothing and says so.
- The switch's own match works in one direction, so it filters only TCP or UDP. Address, port, ICMP and ARP are filtered by Stratum afterwards. On a busy port the 2,000 packets can fill up before the traffic you look for appears; the result shows how many the switch captured and how many matched.
- Catalyst 9000 switches limit captures to about 1,000 packets a second. Port channels cannot be captured; choose a member port.
- Times come from the switch, relative to the start as the server or Stratum Sensor saw it. Expect them to be right to about a second in absolute terms.

The commands follow Cisco's [packet capture guide for IOS XE 17.12](https://www.cisco.com/c/en/us/td/docs/switches/lan/catalyst9300/software/release/17-12/configuration_guide/nmgmt/b_1712_nmgmt_9300_cg/configuring_packet_capture.html) and the [Embedded Packet Capture command reference](https://www.cisco.com/c/en/us/td/docs/ios-xml/ios/epc/command/epc-cr-book/epc-cr-m1.html). They were tested against simulated replies only, not on a real switch yet.

## Privacy

Packets can hold passwords and private content. On the Stratum Sensor's computer they are only held in memory until the server has them, and never written to its disk. On the server they are stored encrypted, deleted after 7 days, left out of the onboard fallback database, and readable only by administrators with access to the site. Starting, viewing, downloading and removing a capture are in the audit log. Each site keeps its newest 30.

## For developers

`packet_probe.py` captures, reads and writes pcap (standard library; SSH through `drivers.ssh_connect`) and ships in the Stratum Sensor release. `python packet_probe.py helper` is the capture service. `packet_captures.py` starts captures, checks and stores what comes back in `packet_captures` and `packet_files` (migration 113). The exchange carries a `capture` slot like `test`, and `capture_sources` with the host's network cards every 40 exchanges. A standby Stratum Sensor takes captures for its own card only.
