# Network: call quality

**Troubleshooting → Call quality** shows which voice and video calls at a site were bad, and whether the Wi-Fi, a switch or the internet caused it. It works for Microsoft Teams, Zoom, Google Meet, Webex and phones. Only administrators see it.

> Part of the plugin [Stratum Intake](intake.md). Turn that on for the site first. Sites that already used this when the plugin came keep it.

![Call quality with made-up calls](call-quality.png)

## Turn it on

It is off until an administrator turns it on, because it stores who was on a call and when. Tell the people at the site first.

It needs a Stratum Relay on Linux with a second network card, and a copy of the firewall's traffic on that card. If [intrusion detection](intrusion-detection.md) already gets that copy, nothing more is needed on the switch.

1. Turn on [Stratum Intake](intake.md) for the site. Then **Troubleshooting → Call quality**, **Turn on** at the site.
2. If the page says **Nothing arrives yet**, choose **Copy the firewall's port**. Stratum finds the port, sets up the port mirror on the switch after your review, or shows the steps.
3. If the page says **One step left**, run the command it shows on the Stratum Relay's computer, once. The service there that reads network cards is older than call quality.

Set up the copy on the inside of the firewall. On the outside, every client has the same public address.

## What it measures

Every voice and video packet (RTP) carries a number and a time. The Stratum Relay counts, per minute, direction and kind:

| | Voice: fair from | Voice: poor from | Video: fair from | Video: poor from |
|---|---|---|---|---|
| Packets missing | 1% | 5% | 2% | 8% |
| Unevenness (jitter, average) | 20 ms | 30 ms | 50 ms | 100 ms |
| Longest cut | 0.4 s | 1 s | 1 s | 3 s |
| Cuts in a minute | 2 | 6 | 6 | 20 |

A call is **poor** with three poor minutes, or when a fifth of its minutes are poor. It is **fair** with one poor minute, three fair ones, or a quarter fair. These are working values of Stratum. For comparison, [Microsoft](https://learn.microsoft.com/en-gb/microsoftteams/stream-classification-in-call-quality-dashboard) calls a voice stream poor above 10% loss or 30 ms jitter.

## How it finds the cause

The copy is taken at the firewall, so it splits the way in two. A packet **from** the client that is missing there was lost inside the site. A packet **to** the client that is missing there was lost before it reached the site. Then Stratum looks at what else it knows about those minutes:

| Shown cause | Because |
|---|---|
| Poor Wi-Fi | [Wi-Fi health](wifi-health.md) found this client's wireless fair or poor at the time |
| The client's cable or port | [Cables and optics](cable-health.md) knows damaged frames or another fault on its switch port |
| Something several clients share | At least half of the other clients on a call at that time had the same problem |
| Probably the Wi-Fi | The client is wireless, and nothing else stands out |
| Probably the client itself | It is on a cable, its port is clean, and nothing else stands out |
| The internet connection | The Stratum Relay's own pings were lost, uneven or down in those minutes |
| The internet line was full | A line was at least 85% full |
| Probably the internet connection | Other calls had the same problem, or nothing else was measured |
| The service, or the other person's network | The site's line and the other calls were fine |

**Poor Wi-Fi during the call** marks a call as fair whose packets were fine at the firewall while the client's Wi-Fi was poor. What happens between the firewall and the client in that direction is not visible in the copy.

A cause is a conclusion from what was measured, not proof. The page lists what speaks for it.

## What it cannot see

- Calls between two phones that never pass the firewall.
- Calls that had to fall back to TCP, because UDP is blocked. Open UDP for the service: that is better for the calls, too.
- The delay of a call, and echo or bad headsets.
- What was said. The Stratum Relay reads packet headers only and stores no content.

Two other pages look similar. **Overview → Synthetic monitoring → Call quality** sends test packets and works without any call. **Network → Internet** estimates from pings what calls over the line would be like.

## Alerts and storage

The alert **Several people with bad voice or video calls** is sent when three or more clients at a site had a poor call for the same reason within 30 minutes. One bad call is no alert: it is often the other person. Choose where it goes on [Alerts](alert-channels.md). The same event also goes into [incidents](incidents.md).

Calls are kept for the time set under **Settings → History → Call quality**, and at most 50,000 per site. **Delete stored calls** removes them all at once.

## For developers

`packet_probe.CallMeter` measures (RTP and SRTP headers, TURN channel data, Zoom's own wrapping, mirrors inside VXLAN, GRE and ERSPAN). It reports through the batches of `decrypted.py`. `call_quality.py` groups the rows into calls, judges them every 20 seconds and finds the cause. Migration 160. Tests: `test_call_meter.py`, `test_call_quality.py`.

Service names come from published networks: [Microsoft](https://learn.microsoft.com/en-us/microsoft-365/enterprise/urls-and-ip-address-ranges), [Google Meet](https://knowledge.workspace.google.com/admin/meet/prepare-your-network-for-meet-meetings-and-live-streams), [Webex](https://help.webex.com/en-us/article/WBX264/Network-Requirements-for-Webex-Services). Zoom is recognized by its packets ([Princeton, IMC 2022](https://www.cs.princeton.edu/~jrex/papers/zoom22.pdf)). An unknown service is shown with its address and measured the same way.
