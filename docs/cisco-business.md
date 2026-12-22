# Cisco Business switches

| Series | How Stratum reads it | What it gets |
|---|---|---|
| CBS250, CBS350 | SSH, platform `cbs` | Name, model, serial, firmware, uptime, ports with VLAN and description, LLDP neighbors, learned MACs, configuration backups, Save to startup, [port configuration](port-config.md) |
| CBS220 | SNMP, platform `snmp` | Everything in [switches over SNMP](snmp-switches.md). Read only |

The 220 series runs different software from the other two, so Stratum does not configure its ports. A 250 or 350 can also be added over SNMP: that adds traffic rates, which the SSH commands do not report, and gives up backups and port changes.

## Prepare a CBS250 or CBS350

1. Turn on SSH, which is off from the factory: `ip ssh server`, or **Security → TCP/UDP Services → SSH Service** in its web page.
2. Turn on sign-in within SSH: `ip ssh password-auth`. It works without this too; the switch then asks for the user name and password after the connection opens, and Stratum answers.
3. Use an account with privilege level 15. The switch shows its configuration to level 15 only, and VLANs, descriptions and backups come from there. With a lower level the poll is marked partial and still has ports, neighbors and MACs.
4. Turn on LLDP if it was turned off, for neighbors.

## Add it

**Add device → Switch → Cisco → Cisco Business CBS250 and CBS350.** Enter the address and account and choose **Test connection**. Stratum shows the SHA-256 fingerprint of the switch's SSH key before it sends the password. Compare it from a computer on the same network:

```
ssh-keyscan 192.0.2.20 | ssh-keygen -lf -
```

If one of the lines shows the same fingerprint, choose **Trust this key and test again**. If you skip the test, the device page offers the same after the first poll. Stratum refuses a switch whose key changed until an administrator confirms the new one. Each confirmation is audited as `trust SSH key`.

For a CBS220, choose **Cisco Business CBS220** and set up a read-only SNMPv3 user on the switch.

## Good to know

- Very old firmware offers only SHA-1 SSH keys and signatures, which Stratum does not use for polling. Update the firmware, or add the switch over SNMP.
- A stack shows its ports per unit and has no single serial number.
- A port in general or customer mode is shown without a VLAN, and its port settings stay in the switch's web page.
- Backups leave out the file header, the secure-data block and SSH keys, and hide passwords like every other backup.
- ACLs, routing tables, wizards, scheduled restarts and discovery scans do not cover Cisco Business. Discovery does suggest the right entry for a CBS switch seen as a neighbor.

Tested against simulated SSH switches built from the [Cisco Business 350 CLI guide](https://www.cisco.com/c/en/us/td/docs/switches/lan/csbms/CBS_250_350/CLI/cbs-350-cli-.html) and output other people recorded on CBS350, not on hardware yet. Try port changes on a spare port first.

Code: `CiscoBusiness`, `BusinessShell` and `_PortBusiness` in `drivers.py`, `business()` in `config_reader.py`, migration 091. Tests: `test_cbs.py`.
