# The Stratum Relay: a mini PC or a virtual machine at a client's site

There are two forms. The **Stratum Relay** is the physical one, a mini PC. The **Stratum VRelay** is the virtual appliance, a virtual machine on a host at the site. Both are installed from an image that Stratum makes, run the same software and update in the same way. Each has a serial number, like `ST-7K3F-9Q2M`, in the Stratum Relays dialog.

A relay is a mini PC with Ubuntu Server that holds a [Stratum Relay](connectors.md) and nothing else. It takes in logs, reads a copy of the firewall's traffic and scans the network. This guide covers setting one up without configuring it on site, what is kept on it, and what protects it.

## What you need

- A mini PC (x86-64) with **UEFI, Secure Boot and a TPM 2.0** security chip, all turned on. Most mini PCs since 2016 have them; the chip is called Intel PTT or AMD fTPM in the firmware settings. 8 GB of memory or more for intrusion detection. A mini PC that really has no chip can be installed too, with less protection: see [Without a security chip](#without-a-security-chip).
- Two network ports if it will read a mirror port: one for the network, one for the copy.
- One USB stick of 4 GB or more.

## Set one up

1. In Stratum open the site's Stratum Relays, choose **Installer (ISO)**, then **Mini PC** and **Download ISO**. It is about 3 GB and works for every client. **Relays › All relays › Download** has the same file.
2. Write it to the USB stick with [balenaEtcher](https://etcher.balena.io/). This erases the stick.
3. Plug a network cable with internet access into the mini PC, start it from the stick (usually F7, F11 or F12 right after switching it on) and press Enter at **Install Stratum Relay**. That is the only question. **The largest disk is erased.**
   The install takes 20 to 40 minutes and restarts by itself. While Ubuntu starts from the stick, the screen can stand still or stay dark for several minutes, longer on a slow computer. Leave it on: once the installer itself runs, it says "STRATUM RELAY - checking" and then "INSTALLING".
   If the screen goes black after Enter, start again and choose **Black screen? Install with basic graphics**. If no menu appears at all, use another video socket or monitor, and write the stick again in the tool's DD or image mode (in Rufus: GPT, UEFI, then "DD Image").
4. When it restarts, take the stick out. About ten minutes later the screen shows a **claim code**, like `ABCD-EFGH-2345-MNOP`. If the stick was left in, the menu says so.
5. Enter the code at the right site in Stratum. The relay connects within half a minute.

While it installs, the screen scrolls lines of text. That is normal. Leave it alone until it restarts.

### If it stops

Before the installer touches the disk, it checks the mini PC and the network. When something is missing, it says so in one sentence and changes nothing. Fix it, then start from the stick again.

| The screen says | What to do |
|---|---|
| started in legacy BIOS mode | In the firmware settings turn on UEFI, or turn off "Legacy" or "CSM". |
| shows no TPM 2.0 security chip | Turn on the chip in the firmware settings. It is called Intel PTT, AMD fTPM or Security Device Support. Only if the mini PC has none: start again and choose **Install on a computer without a security chip**. |
| has a security chip | You chose the entry for a computer without a chip, and this one has it. Start again and choose the first entry, so that the disk is encrypted. |
| Secure Boot is off | Turn on Secure Boot in the firmware settings, with the standard (factory) keys. |
| No network | Plug in a network cable from a network with DHCP. The installer does not use Wi-Fi. |
| does not reach Ubuntu's package server | The network blocks `archive.ubuntu.com` on TCP 80. Use a network with open internet access. |
| does not reach Docker Hub, or pypi.org | At its first start the relay builds the Stratum Relay from parts it fetches there. Allow `registry-1.docker.io`, `auth.docker.io`, `production.cloudflare.docker.com`, `download.docker.com`, `pypi.org` and `files.pythonhosted.org` on TCP 443 for the relay, or install it on a network with open internet access. |
| does not reach your Stratum Core | From this network, the name of your Stratum Relay hub has to resolve and TCP 443 has to be open. |

The firmware settings open with Del or F2 right after switching on, or from **Firmware settings** in the stick's menu.

After the restart the screen says **Setting up** and then shows the claim code. If a problem keeps it from getting there, the reason is on that screen, and the relay tries again every minute.

Do this in your office. You can enter the code there, or note it and enter it later, for up to 90 days before the relay is unpacked. At the client, plug in power and the network cable. It uses DHCP and connects out on TCP 443, so the client's firewall needs no opening.

Set a firmware (BIOS) password and turn off starting from USB and network before you ship it. Software cannot do that.

### Stratum VRelay: a virtual machine

The Stratum VRelay is the same install in a virtual machine, for a site that has a host and no room for a mini PC. It has its own download: choose **Installer (ISO)**, then **Virtual machine**.

1. Make a new virtual machine for Ubuntu Linux (64-bit): 2 processors, 4 GB of memory (8 GB for intrusion detection), a 40 GB disk, one network card on the site's network, and **UEFI** firmware.
2. Turn on **Secure Boot** and a **virtual TPM** where the host has them. On Hyper-V that is a Generation 2 machine with the template "Microsoft UEFI Certificate Authority" and "Enable Trusted Platform Module". On VMware it is EFI firmware with Secure Boot and "Add Trusted Platform Module", which needs a key provider in vCenter.
3. Attach the ISO as the DVD drive, start the machine and press Enter at **Install Stratum VRelay**. **The machine's disk is erased.**
4. When it restarts, disconnect the ISO. The console then shows the claim code. Enter it in Stratum as for a mini PC.

With a virtual TPM the disk is encrypted and tied to that virtual machine, exactly as on a mini PC, and Secure Boot must be on. Without one the install goes on by itself, the disk is not encrypted, and Stratum shows **Disk not encrypted** for it. Whoever can copy the virtual disk at the host can then read it, so protect it there: the host's own disk encryption, and few people with access to the datastore.

To read a copy of the traffic (a mirror port), give the machine a second network card on a port group or virtual switch that allows promiscuous mode or is the target of a port mirror. Snapshots and clones of a VRelay are copies of its key: do not keep them, and never start a clone next to the original.

### Without a security chip

Some cheap mini PCs have no TPM at all. For those the start menu of the stick has a second entry: **Install on a computer without a security chip**. It refuses a computer that does have a chip, so that nobody picks it by mistake.

What is the same: Ubuntu is hardened in the same way, nobody can sign in, the firewall is closed, updates install by themselves, the guard watches the relay, and no password of a device is ever on it.

What is different, and cannot be helped without a chip:

- **The disk is not encrypted.** Nothing on the relay could keep the key away from a thief, and a passphrase typed at every start would leave the relay off after each power cut. Whoever takes the relay or its disk can read it.
- **The relay's own key is a file on that disk.** A thief can copy it. It proves only that this relay is itself: choose **Forget** in Stratum as soon as a relay is missing, and the key is worth nothing.
- What a relay keeps for the server while the internet is down stays sealed. Only your Stratum Core can open it.

Stratum shows **Disk not encrypted** on such a relay and says why. Prefer a mini PC with a chip where you can: it costs about the same.

### Repair it on site

When a relay has lost its connection, someone at the relay can fix it with a screen and a USB keyboard. Press Enter for the **repair menu**:

- **Network address:** automatic (DHCP), or a fixed address with subnet mask, router and DNS server, and which socket it is for. The relay tries the settings first. If it does not reach Stratum with them, the old ones come back after two minutes, unless someone chooses **Keep them anyway**. They also come back when the power goes before that.
- **Test the connection to Stratum:** says what is wrong and shows an error code to read out on the phone.
- **Restart this relay.**

| Code | What is wrong | What to do |
|---|---|---|
| N1 | No network cable | Plug in the cable, or try another socket and cable. |
| N2 | The relay has no network address | Try the other socket. If this network has no DHCP, set a fixed address here. |
| N3 | The router does not answer | Check the router's address and the subnet mask, and which socket is used. |
| N4 | The name of Stratum Core was not found | Check the DNS server. The firewall may block DNS (port 53). |
| N5 | Stratum Core does not answer | Allow outgoing TCP 443 from this relay in the firewall. |
| N6 | The connection was refused | Check that Stratum Core runs, and that the firewall lets the relay out. |
| N7 | Something else answers in place of Stratum Core | Turn off web filtering (HTTPS inspection) for this relay in the firewall. |
| N8 | The clock of the relay is wrong | Allow outgoing NTP (UDP 123). The battery on the board may be empty. |
| S1 | The Stratum Relay is still being set up | Wait ten minutes. The network is fine. |
| S2 | The Stratum Relay is not running | Restart the relay from this menu. |
| S3 | Stratum does not accept this relay | It was removed in Stratum. It has to be set up again. |
| S4 | The claim code was not entered yet | Enter the code from the first screen in Stratum. |
| S5 | The network is fine, but the relay is not connected | It keeps trying. Wait two minutes and test again. |

The menu asks for no password, because the relay has none and someone on site needs it when nothing else works. So it offers nothing that would help a stranger: no command line, no secrets, and no way to choose another Stratum Core. Who changes the address can at most take the relay offline, as with pulling its cable. Plugging in the keyboard and changing the network each raise a [tamper alert](#tamper-alerts) once the relay is connected.

With a fixed address the relay no longer looks for its network cable in another socket by itself. Choose the socket in the menu, or go back to automatic. The menu is only on relays that the installer set up, not on a computer that already ran Ubuntu Server.

### Ship it ready to plug in

A relay can be prepared before you know which client gets it.

1. **Once, in your office:** while the relay shows its claim code, open **Relays › Stock**, choose **Take in a relay** and enter the code. Stratum gives the relay a **serial number**, like `ST-7K3F-9Q2M`. Write it on the relay and switch the relay off.
2. **When it ships:** choose **Assign to a site** next to that serial number and pick the client's site.
3. **At the client:** plug in power and network. The relay joins by itself, usually within a few minutes. Nobody types a code.

An assigned relay has 90 days to connect. After that, cancel it at the site and assign it again. A cancelled relay is back in stock with the same number. A platform administrator has one stock for all organizations and can assign a relay to a site of any of them: switch to that organization first. Everybody else sees the relays of their own organization only.

The serial number is a label. It is printed on the relay and could be guessed, so it opens nothing: Stratum recognises the relay by its own key, which the claim code named. A computer that only knows a serial number, or a claim code, gets no answer but "waiting".

### What is weaker without a security chip, or in a virtual machine

Shipping and swapping work the same for a mini PC without a security chip (TPM) and for a virtual machine. Their protection is weaker in one way, and nothing on the server can make up for it:

| | With a security chip | Without one, or in a virtual machine |
|---|---|---|
| Where the relay's key is | Inside the chip. It cannot be read out. | In a file on the disk |
| Who can pretend to be the relay | Whoever has the whole relay | Also whoever copied its disk, or the virtual machine: a clone, a snapshot or a backup |

What limits a copied key:

- **It joins once.** The first computer that connects with it is the relay. A second one is refused, and Stratum shows **Key was copied** at the site. That also happens when the copy was faster and the real relay is the one refused.
- **It gets old.** Stratum renews the key every 7 days. A copy from before a renewal stops working, 24 hours after it at the latest, and trying it shows **Old certificate used**.
- **You can end it at once.** **Forget**, or **Swap** with **Now**, refuses every copy.
- **It opens little.** No password of a device is on the relay, with or without a chip.

What is left: someone who copies the disk of a running relay can connect as that relay until its key is renewed, and can go on when the copy renews first. Then the real relay is the one that is refused, which you see as **Old certificate used** or as a relay that stays offline. So:

- Use a mini PC with a security chip where strangers can reach the relay, and for shipping it by courier.
- Never clone a virtual machine that has started once: both have the same key. Install each one from the ISO.
- Treat backups and snapshots of the virtual machine like a password, and limit who can open it in the hypervisor.

In the site's Stratum Relay window, the line **Private key** says which kind a connected relay has. A virtual machine with a virtual TPM shows the same line as a real chip, but whoever copies the whole virtual machine with its TPM has the key too.

### Swap a failed relay

In the site's Stratum Relay window choose **Swap** at the relay that failed, then a replacement: a relay from stock, a relay that shows a claim code, or another computer with a setup code. The replacement takes over the site, the name, its place in the order, the syslog and trap ports and the reading of the firewall's traffic copy. Everything set for the site applies to it as before.

Choose when the old relay is blocked:

- **When the replacement connects.** The old relay keeps working until then. This is the choice for a planned swap.
- **Now.** For a relay that is dead or was stolen. The site is not watched until the replacement connects.

Blocked means that every certificate the old relay holds is refused, its running connection ends within seconds, and its serial number cannot be assigned. **Blocked serial numbers** under the stock shows them, and when one last tried to connect.

What a swap cannot move:

- **The address.** Devices send their logs to the old relay's address. Give the replacement the same one in the site's DHCP server, or change it on the devices.
- **DHCP/DNS agents** trust the old relay's certificate, whose key never left it. Give them a new setup code.
- **Logs** that the old relay kept during an outage and had not delivered.
- **The history** of the old relay itself, such as its processor load. What it measured at the site stays.

**A repaired relay** is installed again from the USB stick, which gives it a new key. Take it in with its new claim code and enter the serial number on its label under **More options**, so that the label stays right. The key it had before stays refused.

### Why the claim code is not a secret

The relay makes its own key, inside its security chip if it has one, and shows a short fingerprint of that key. Stratum gives a certificate only to the computer that proves it holds the key. Whoever reads or photographs the code can do nothing with it. A relay nobody has entered may ask, gets "waiting", and Stratum stores nothing about it.

### Without the ISO

If your Stratum Core cannot reach `releases.ubuntu.com`, download Ubuntu Server 26.04 or 24.04 somewhere else and write it to one stick. Choose **Relay kit** under **Relays › All relays › Download › Other files and checksums**, format a second stick as FAT32 with the name `CIDATA` and unzip the kit onto it. Start the mini PC with both sticks and answer `yes` to **Continue with autoinstall?**

### A computer that already runs Ubuntu Server

Download the relay kit, unzip it there and run `sudo sh stratum/box-setup.sh adopt`. It installs the Stratum Relay and the guard and shows the claim code. It cannot encrypt a disk that is in use, and it leaves accounts, SSH, network cards and the firewall alone. Stratum shows what is open.

## No credentials on the relay

| What | On the relay? |
|---|---|
| Passwords, API tokens and SNMP secrets of devices | Never sent there. The server signs in itself ([how](connectors.md#passwords-stay-on-the-server)). |
| Switch account for remote Stratum ChangeGuard (`guard-grants.json`) | No longer used. The Stratum Relay does not read the file and Stratum says so when one is left over. |
| Cloudflare Access service token | A relay does not take one. Let `/stratum/` through with a Bypass policy ([Cloudflare Access](cloudflare-access.md)). An older Stratum Relay that has one is reported. |
| Password in a proxy address | Refused. Allow the relay at the proxy by its address. |
| Accounts on the relay | None. No user, no root password, no SSH, no login prompt. |
| Setup | The USB stick and the claim code hold nothing secret. The disk's first passphrase is made in the installer's memory and removed before the first start. |

Two things remain, and have to:

- **Its own key**, so that Stratum knows which relay is calling. It is made in the security chip and cannot be copied out. [Without a chip](#what-is-weaker-without-a-security-chip-or-in-a-virtual-machine) it is in a file. **Forget** or **Uninstall** in Stratum cancels it within seconds. The key for encrypted syslog and for DHCP/DNS agents is a file on the encrypted disk; it proves only that this relay is itself.
- **SNMPv2c** community strings pass through the Stratum Relay and the site's network readable, because that protocol has no encryption. They are not stored. Stratum lists the devices that still use it, so you can move them to SNMPv3.

### Passwords inside logs and decrypted traffic

Logs and decrypted traffic can contain the passwords of the people on that network. That cannot be sorted out reliably, so all of it is treated as secret:

- Captures and decrypted traffic are read in memory and are not written to the relay's disk. Crash dumps are off, and swap is on the encrypted disk.
- Anything a Stratum Relay has to keep while the internet is down is sealed first (`sealed.py`): only your Stratum Core can open it. The relay cannot read back what it stored.

## Disk encryption and power cuts

The whole system disk is encrypted (LUKS2, AES), except the small start partition. The security chip opens it, and only in this mini PC with Secure Boot unchanged. A disk taken out of the relay is unreadable.

**The relay starts by itself after a power cut.** That is a choice with a price:

| Choice | After a power cut | If the whole relay is stolen |
|---|---|---|
| **Opens by itself (used here)** | Back in a minute or two | It also starts for the thief. They meet no login, but a specialist with time could get at the running system. What was sealed for the server stays unreadable. |
| Asks for a passphrase | Stays off until someone types it at the relay | Unreadable |

When a relay is stolen, choose **Forget** at once: it can no longer connect.

**Recovery key.** The relay makes one after its first connection and seals it to the server. **Show disk recovery key** in the Stratum Relays dialog shows it, and the audit log records each look. You need it at the relay, with a keyboard, after a firmware update that changes Secure Boot, a reset of the chip or a new main board. To avoid that by accident, a relay does not update its firmware or its first boot loader (`shim-signed`) by itself.

## How Ubuntu is hardened

The installer does this on every box, with or without a chip, physical or virtual:

- **No way in.** No user account, a locked root account, no SSH, no login prompt on the screen or a serial port, and no rescue shell when a start goes wrong. The start menu cannot be edited. Ubuntu's first-start setup (cloud-init) is turned off after the install, so a disk named CIDATA cannot bring an account.
- **Closed firewall.** Nothing comes in except what the Stratum Relay opens for the site's own networks (logs, flow records). The relay connects out on TCP 443.
- **Less that runs.** Snap, the modem and disk managers, iSCSI, multipath, crash reporting and Bluetooth are off. Drivers for USB sticks, FireWire, Thunderbolt, Bluetooth and rarely used network protocols and file systems cannot be loaded.
- **A stricter kernel.** It is locked down against changes from the running system (`lockdown=integrity`), hides its addresses and its log, lets no program watch another, refuses redirects and source routing from the network, and ignores the SysRq keys. Crash dumps are off, so nothing that passed through memory lands on the disk.
- **Updates by themselves**, for Ubuntu and for Docker (next section).
- **The relay in containers** that are read-only and hold only the rights they need, started from a signed install.

What software cannot do: a firmware (BIOS) password and the start order. Set those by hand.

## Updates

Nobody has to visit or sign in to a relay to update it. There are three kinds:

- **The Stratum Relay** takes its updates from your Stratum Core, as every Stratum Relay does: when the server is updated, it offers the signed release over the relay's own connection, the relay checks the signature and switches over, and goes back by itself if the new version does not start. Stratum Relays shows the version of each one and lets you choose automatic or manual per site.
- **The install around it** (the containers' definition, the firewall rules, the guard) is updated in the same way, from an archive that is signed with your release key.
- **Ubuntu and Docker** install their security updates by themselves every day, from Ubuntu's and Docker's signed package sources.

Ubuntu's security updates install by themselves. When one needs a restart, the relay restarts at 09:00 UTC, which is night in the Americas, and is back in a minute or two. To choose another time, change `Automatic-Reboot-Time` in `box-setup.sh` before the install is signed. The Stratum Relay's own updates come from your Stratum Core, as on every Stratum Relay.

## Restart the whole relay

**Restart** on the page of a relay offers the relay software alone (less than a minute) or the whole relay with Ubuntu (a few minutes). The security chip opens the disk again, so nobody has to be there.

The Stratum Relay runs in a container without any rights on the computer, so it only leaves a note with the number of the order. The guard, which runs as root, looks once a minute and decides. It accepts nothing but that one order, once for each number, at most 10 minutes old and at most once in 10 minutes. It refuses while the relay is being set up and while Ubuntu, Docker or the install itself is being updated. A computer that was set up by somebody else (`adopt`) is never restarted.

The guard also picks the warnings and errors of the kernel, systemd, Docker and the network out of the computer's log, also those from before a crash. They show under **Logs** as **Its computer**. Packets that the firewall dropped are left out.

## Tamper alerts

A guard on the relay looks once a minute, and the Stratum Relay passes on what it finds. The Stratum Relays dialog shows it until someone chooses **Acknowledge**. For an email or a message, turn on **Possible tampering with a relay** under **Alerts**.

It reports: a USB device plugged in, a sign-in, a new account or SSH key, Stratum's files changed outside an update, Secure Boot or the firewall turned off, a key added to the disk, a new program that accepts connections, a power loss, network settings changed at its screen, another router (the relay was moved), a clock that jumped, and the case being opened when the hardware has a switch for that.

An alert about a new USB device or a power cut does not prove an attack. Whoever becomes root on the relay can also silence the guard. A relay that goes quiet is a sign as well: turn on **Stratum Relay down** too.

## What software cannot do

- **Stop someone from taking the relay**, or notice its case being opened without a switch in it. Put it in a locked cabinet. Few mini PCs have a case switch.
- **Protect the start partition from a specialist with the relay in hand.** Secure Boot checks the boot loader and the kernel, but Ubuntu Server does not check the small start system (initramfs) between them.
- **Set the firmware password**, turn on Secure Boot or the TPM, or make the PC switch on when power returns. The last is a firmware setting, often called "Restore on AC power loss". **Turn it on**, or the relay stays off after a power cut.
- **Repair a client's network.** The relay needs an address, from DHCP or set at its screen, and outgoing TCP 443.

## Network cards

The card that has the network at the first start is the relay's own. Every other wired card is brought up without an address, so it can only listen to a mirror port. Packet capture is on, and intrusion detection too from 4 GB of memory. When the network cable is in another socket later, the relay notices within ten minutes and sorts its cards again, unless it has a fixed address ([repair menu](#repair-it-on-site)).

## For developers

`box_image.py` makes the ISO while it is downloaded. `box-image.json.gz` is the recipe: which parts are copied from Ubuntu's own image, each with its SHA-256, and where the start menu (`box-grub.cfg`), the answers and the kit go. Nothing is stored on the server, and a download that broke off can be resumed. For a new Ubuntu release run `box_image_build.py` with `xorriso` installed, then install a virtual machine with Secure Boot and a TPM from the result before you commit the recipe.

`box_kit.py` builds the kit from `box-user-data.yaml` (Ubuntu's autoinstall), `box-setup.sh`, `box_guard.py` and the Stratum Relay's own install. Pairing by claim: `connector_enroll.claim`, `connector_hub.grant`, `connectors.claim`. Stock and swap: `connector_stock.py` (migration 167), `connector_stock.js`; `take_over` runs in the transaction in which the replacement first connects. Report: `box_guard.py` writes `updater/box.json` and `updater/box-log.json`, and reads the Stratum Relay's `reboot-request.json`; `site_box.py` sends the reports, `box_security.py` keeps it (migration 152). Screen and repair menu: `box_screen.py`. `box-setup.sh`, `box_guard.py` and `box_screen.py` belong to the signed Docker install ([outer updates](connectors.md)).

Background: Ubuntu's [disk unlocking with TPM and Clevis](https://ubuntu.com/server/docs/how-to/security/tpm-backed-luks-decryption-with-clevis/) and [autoinstall reference](https://canonical-subiquity.readthedocs-hosted.com/en/latest/reference/autoinstall-reference.html).
