# UPS power monitoring

**Infrastructure › UPS power** shows every UPS at the chosen site (or every site): whether it runs on mains, battery or bypass, its charge, runtime left, load, input and output power, battery temperature, last self-test and active alarms. A UPS is added like any other device and polled on the normal schedule through the Stratum Sensor or the central worker.

Stratum only reads. The driver (`drivers.SnmpUps`) sends SNMP GET and GETBULK and never names the UPS-MIB control group, so it cannot switch the UPS, its outlets or start a self-test.

## Adding a UPS

1. Give the UPS a network management card and an address the Stratum Sensor can reach on UDP 161.
2. On the card, create a read-only SNMPv3 user with SHA authentication and AES privacy. SNMPv2c with a read-only community also works on cards that offer nothing else; its community crosses the network in plain text.
3. In Stratum: **Add device → UPS**, pick the maker (APC, Eaton, CyberPower, Vertiv, Tripp Lite or Other), then the name, address, site and SNMP details. Or use **Add UPS** on the UPS power page.

All makers share one platform, `ups`. **Test connection** shows whether the address, SNMP and the sign-in work, one step at a time.

## What is read

| Source | Used for |
|---|---|
| UPS-MIB, RFC 1628 (`1.3.6.1.2.1.33`) | First choice. Identity, battery status, seconds on battery, minutes and charge remaining, battery voltage and temperature, input and output tables (one row per phase), output source, alarms table with the well-known alarms, last self-test summary, rated VA and W. Eaton, CyberPower, Vertiv, Tripp Lite and most other cards publish it. |
| APC PowerNet-MIB (`1.3.6.1.4.1.318.1.1.1`) | APC cards, or any card without UPS-MIB. Fills only what UPS-MIB left empty: model, serial, firmware, battery status, capacity, temperature, runtime, replace-battery indicator, input and output voltage and frequency, load, diagnostics result and date. |

The maker comes from `sysObjectID` (APC 318, Eaton 534 and 705, CyberPower 3808, Vertiv 476, Tripp Lite 850). A device that answers SNMP but publishes neither MIB is reported as a poll error. Values a card does not publish show as a dash.

Notes:
- APC documents that not every PowerNet object applies to every model; some Smart-UPS units keep `upsAdvBatteryReplaceIndicator` at "no" while the card's web page warns. The UPS-MIB alarm "Battery needs replacing" also raises Replace battery.
- On a three-phase UPS the lowest input and output voltage, the highest phase load and the sum of phase power are shown.

The Stratum Sensor result contract is `remote_results.Ups`. Stratum Sensors need a release that contains `SnmpUps`; an older Stratum Sensor reports the poll as an error until it updates.

## Issues and automations

Each poll opens and closes issues on Monitoring (filter **UPS power**):

| Issue | Severity | When |
|---|---|---|
| UPS on battery (`ups_on_battery`) | Critical | Output source is battery |
| UPS not protecting its load (`ups_bypass`) | Warning | Output on bypass or off |
| UPS battery problem (`ups_battery`) | Critical, or warning for Replace battery and Self-test failed | Battery low, depleted or faulty, battery to replace, last self-test failed |
| UPS load high (`ups_overload`) | Warning, critical at 100% | Output load at or above `STRATUM_UPS_LOAD` (default 90%, 50–100) |

A value the card did not report leaves its issue as it was. Automations can start on **UPS operating on battery** (with a minimum duration) and **UPS battery problem** under Environmental.

## Data

No new table: the poll result's `ups` object is kept in the device's latest sample like firewall health. Migration 077 only adds `ups` to `device_platforms`.

## Not yet done

- Not run against a real UPS card; tests use answers built from the MIB definitions.
- No history charts of charge, load or runtime yet (the latest poll only).
- UPS traps (RFC 1628 `upsTraps`, APC PowerNet traps) are received by Syslog and traps but not turned into issues.
- Environmental sensors (temperature and humidity probes) and PDUs are not read.
