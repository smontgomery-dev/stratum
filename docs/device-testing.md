# Testing with real devices

Much of Stratum is developed against simulated devices and vendor documentation. **Administration › Device testing** checks it against yours. Administrators only.

## Test a device

Choose **Test a device**, or **Test what Stratum reads** on a device's page. Stratum reads the device once, the same way a poll does, plus one configuration backup where it supports them. It changes nothing and takes up to two minutes. A device at a Stratum Sensor site is tested by its Stratum Sensor; a Stratum Sensor older than the server updates itself first.

The result has a line for each part Stratum reads on that platform:

| Shown | Means |
|---|---|
| **Read** | Stratum understood the answer. The number read is next to it. |
| **Partly read** | Some fields were missing. They are named. |
| **Read, nothing there** | The device answered with an empty table. Right only if it really has none. |
| **Not read** | The answer was missing or not understood. |
| **Failed** | Sign-in failed, or the backup could not be read, with the reason. |

Stratum can tell that it read something, not that it is true. Compare the result with the device, then press **It matches** or **Something differs** and write down what.

FortiSwitches, FortiAPs, UniFi devices and Meraki devices are not tested on their own. Test the FortiGate or the UniFi console. Meraki is read from its cloud.

## What is kept

The replies of the device are kept for 30 days, encrypted, so a parser can be corrected without the device. The results stay. Ten tests are kept per device.

Private data is replaced where the device is read, before anything leaves the site:

- IP and MAC addresses, host names, serial numbers, descriptions, SSIDs, VLAN names, user names and any other word Stratum does not know to be harmless become made-up ones of the same shape. The same value gets the same replacement within one test.
- Passwords, keys, tokens, communities and certificates are removed.
- The running configuration is never kept, only its number of lines. Sign-ins are never kept.
- A reply that still holds a known private value after that is left out.

Model, release, port names, VLAN numbers, counters and times stay. **View** shows a reply as it was kept. **Download capture** saves all of them in one file, without the device, site or organization. Look through it before you share it: no automatic replacement is perfect.

## Lab checklist

A test only reads. The checklist on the same page names what has to be tried by hand, for the platforms you have: a port change, a restart, an alert after unplugging a cable, and so on. Try them on a device that may go down for a moment, then choose **Record**. Each result keeps the device, its release, your name and a note.

## For developers: replay a capture

A capture can stand in for the device:

```sh
python device_replay.py capture.json            # what is read now, next to what was read then
python device_replay.py capture.json --accept   # after a fix: hold Stratum to today's result
```

Put it in `tests/compat/captures/` and `test_device_replay.py` runs it with every test run. The repository is public, so read the file first.

Replay works for NX-OS, EOS, IOS, IOS XE, Catalyst 9800, SONiC, Junos, OS10, AOS-CX and AOS-S. Captures of FortiGate, UniFi, SNMP devices, UPSes, Cisco Business switches and virtual hosts can be read but not replayed yet.

`device_capture.py` runs in the worker and the Stratum Sensor: `Recorder` listens to the drivers only while a test runs, and `Cleaner` replaces private data. `device_tests.py` starts tests, checks what a Stratum Sensor sends back and stores it (`device_tests`, `device_captures`, `lab_results`, migration 111). To add a check, extend `device_capture.evaluate`, `device_tests.Name` and the words in `device_tests.js`; `test_device_tests.py` fails when they differ.
