# Configure a switch

An administrator can configure a switch without a CLI. Open one switch and choose **Configure**.

![The Configure page of one switch](switch-config.png)

Stratum reads that switch and lists what it has. Choose **Add**, **Change** or **Remove**, fill in the form, and read the review. It says in plain words what will change and shows the exact configuration. **Apply** sends it to this switch only.

## What each platform takes

| | IOS XE | IOS | NX-OS | Arista EOS | AOS-CX |
|---|---|---|---|---|---|
| VLANs | ✓ | ✓ | ✓ | ✓ | ✓ |
| IP interfaces, with DHCP relay | ✓ | ✓ | ✓ | ✓ | ✓ |
| Static routes | ✓ | ✓ | ✓ | ✓ | ✓ |
| Port-channels | ✓ | ✓ | ✓ | ✓ | ✓ |
| Spanning tree | ✓ | ✓ | ✓ | ✓ | — |
| IPv4 access lists | ✓ | ✓ | ✓ | ✓ | — |
| IP routing on or off | ✓ | ✓ | — | ✓ | — |
| VRFs ([vrfs.md](vrfs.md)) | ✓ | ✓ | ✓ | ✓ | ✓ |

The page leaves out what the platform does not take. Other platforms do not have this page yet. OSPF, BGP, HSRP, VRRP and DHCP servers are not covered.

## How a change is made

1. Stratum reads the item again and stops when it is no longer what the review showed.
2. When the change can cut the switch off, the switch first holds an automatic undo. If it cannot hold one, nothing is sent, and the page offers to apply the change without it.
3. Stratum sends the lines, reads the item back and calls the undo off. When the switch did not take all of it, the item is put back.
4. With **Save to startup** turned on, the configuration is saved. The box is ticked by default.

The interface that Stratum uses to reach the switch keeps its address, its VRF and its state, and cannot be removed.

IOS XE, IOS and AOS-CX are configured over SSH. The first time, the page shows the SSH key of the switch and asks whether to trust it. NX-OS uses NX-API and EOS uses eAPI.

It needs **Settings › Device writes › Port changes**. With [approvals](approvals.md) turned on, a second administrator approves each change first.

## The command line console

**Console** on a switch opens its command line in the browser, for every switch platform that has one. Stratum signs in with the stored login, also on Cisco Business switches that ask for it after SSH has opened. UniFi, Meraki and FortiSwitches behind a FortiGate are managed by their controller and have no console here.

## Tested with

Simulated switches only (`test_switch_config.py`, `test_console_relay.py`). No real switch has been configured from this page yet. Try each platform on a spare switch first.
