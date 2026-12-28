# The Stratum box: a mini PC at a client's site

A box is a mini PC with Ubuntu Server that holds a [Stratum Sensor](connectors.md) and nothing else. It takes in logs, reads a copy of the firewall's traffic and scans the network. This guide covers setting one up without configuring it on site, what is kept on it, and what protects it.

## What you need

- A mini PC (x86-64) with **UEFI, Secure Boot and a TPM 2.0** security chip, all turned on. Most mini PCs since 2016 have them; the chip is called Intel PTT or AMD fTPM in the firmware settings. 8 GB of memory or more for intrusion detection.
- Two network ports if it will read a mirror port: one for the network, one for the copy.
- One USB stick of 4 GB or more.

## Set one up

1. In Stratum open the site's Stratum Sensors, choose **Set up a mini PC** and **Download the installer (ISO)**. It is about 3 GB and works for every client.
2. Write it to the USB stick with [balenaEtcher](https://etcher.balena.io/). This erases the stick.
3. Plug a network cable with internet access into the mini PC, start it from the stick (usually F7, F11 or F12 right after switching it on) and press Enter at **Install Stratum Sensor**. That is the only question. **The largest disk is erased.**
4. When it restarts, take the stick out. About ten minutes later the screen shows a **claim code**, like `ABCD-EFGH-2345-MNOP`. If the stick was left in, the menu says so.
5. Enter the code at the right site in Stratum. The box connects within half a minute.

When UEFI, the security chip or Secure Boot is off, the installer says which one and changes nothing.

The installer needs Ubuntu's package server. When it cannot reach it, it stops before it touches the disk.

Do this in your office. You can enter the code there, or note it and enter it later, for up to 90 days before the box is unpacked. At the client, plug in power and the network cable. It uses DHCP and connects out on TCP 443, so the client's firewall needs no opening.

Set a firmware (BIOS) password and turn off starting from USB and network before you ship it. Software cannot do that.

### Ship it ready to plug in

A box can be prepared before you know which client gets it.

1. **Once, in your office:** while the box shows its claim code, open **Overview › Stratum Sensors**, choose **Take in a box** and enter the code. Stratum gives the box a **serial number**, like `ST-7K3F-9Q2M`. Write it on the box and switch the box off.
2. **When it ships:** choose **Assign to a site** next to that serial number and pick the client's site.
3. **At the client:** plug in power and network. The box joins by itself, usually within a few minutes. Nobody types a code.

An assigned box has 90 days to connect. After that, cancel it at the site and assign it again. A cancelled box is back in stock with the same number. A platform administrator has one stock for all organizations and can assign a box to a site of any of them: switch to that organization first. Everybody else sees the boxes of their own organization only.

The serial number is a label. It is printed on the box and could be guessed, so it opens nothing: Stratum recognises the box by its own key, which the claim code named. A computer that only knows a serial number, or a claim code, gets no answer but "waiting".

### What is weaker without a security chip, or in a virtual machine

Shipping and swapping work the same for a mini PC without a security chip (TPM) and for a virtual machine. Their protection is weaker in one way, and nothing on the server can make up for it:

| | With a security chip | Without one, or in a virtual machine |
|---|---|---|
| Where the box's key is | Inside the chip. It cannot be read out. | In a file on the disk |
| Who can pretend to be the box | Whoever has the whole box | Also whoever copied its disk, or the virtual machine: a clone, a snapshot or a backup |

What limits a copied key:

- **It joins once.** The first computer that connects with it is the box. A second one is refused, and Stratum shows **Key was copied** at the site. That also happens when the copy was faster and the real box is the one refused.
- **It gets old.** Stratum renews the key every 7 days. A copy from before a renewal stops working, 24 hours after it at the latest, and trying it shows **Old certificate used**.
- **You can end it at once.** **Forget**, or **Swap** with **Now**, refuses every copy.
- **It opens little.** No password of a device is on the box, with or without a chip.

What is left: someone who copies the disk of a running box can connect as that box until its key is renewed, and can go on when the copy renews first. Then the real box is the one that is refused, which you see as **Old certificate used** or as a box that stays offline. So:

- Use a mini PC with a security chip where strangers can reach the box, and for shipping it by courier.
- Never clone a virtual machine that has started once: both have the same key. Install each one from the ISO.
- Treat backups and snapshots of the virtual machine like a password, and limit who can open it in the hypervisor.

In the site's Stratum Sensor window, the line **Private key** says which kind a connected box has. A virtual machine with a virtual TPM shows the same line as a real chip, but whoever copies the whole virtual machine with its TPM has the key too.

### Swap a failed box

In the site's Stratum Sensor window choose **Swap** at the box that failed, then a replacement: a box from stock, a box that shows a claim code, or another computer with a setup code. The replacement takes over the site, the name, its place in the order, the syslog and trap ports and the reading of the firewall's traffic copy. Everything set for the site applies to it as before.

Choose when the old box is blocked:

- **When the replacement connects.** The old box keeps working until then. This is the choice for a planned swap.
- **Now.** For a box that is dead or was stolen. The site is not watched until the replacement connects.

Blocked means that every certificate the old box holds is refused, its running connection ends within seconds, and its serial number cannot be assigned. **Blocked serial numbers** under the stock shows them, and when one last tried to connect.

What a swap cannot move:

- **The address.** Devices send their logs to the old box's address. Give the replacement the same one in the site's DHCP server, or change it on the devices.
- **DHCP/DNS agents** trust the old box's certificate, whose key never left it. Give them a new setup code.
- **Logs** that the old box kept during an outage and had not delivered.
- **The history** of the old box itself, such as its processor load. What it measured at the site stays.

**A repaired box** is installed again from the USB stick, which gives it a new key. Take it in with its new claim code and enter the serial number on its label under **More options**, so that the label stays right. The key it had before stays refused.

### Why the claim code is not a secret

The box makes its own key, inside its security chip if it has one, and shows a short fingerprint of that key. Stratum gives a certificate only to the computer that proves it holds the key. Whoever reads or photographs the code can do nothing with it. A box nobody has entered may ask, gets "waiting", and Stratum stores nothing about it.

### Without the ISO

If your Stratum server cannot reach `releases.ubuntu.com`, download Ubuntu Server 26.04 or 24.04 somewhere else and write it to one stick. Choose **Download only the box kit**, format a second stick as FAT32 with the name `CIDATA` and unzip the kit onto it. Start the mini PC with both sticks and answer `yes` to **Continue with autoinstall?**

### A computer that already runs Ubuntu Server

Download the box kit, unzip it there and run `sudo sh stratum/box-setup.sh adopt`. It installs the Stratum Sensor and the guard and shows the claim code. It cannot encrypt a disk that is in use, and it leaves accounts, SSH, network cards and the firewall alone. Stratum shows what is open.

## No credentials on the box

| What | On the box? |
|---|---|
| Passwords, API tokens and SNMP secrets of devices | Never sent there. The server signs in itself ([how](connectors.md#passwords-stay-on-the-server)). |
| Switch account for remote ChangeGuard (`guard-grants.json`) | No longer used. The Stratum Sensor does not read the file and Stratum says so when one is left over. |
| Cloudflare Access service token | A box does not take one. Let `/stratum/` through with a Bypass policy ([Cloudflare Access](cloudflare-access.md)). An older Stratum Sensor that has one is reported. |
| Password in a proxy address | Refused. Allow the box at the proxy by its address. |
| Accounts on the box | None. No user, no root password, no SSH, no login prompt. |
| Setup | The USB stick and the claim code hold nothing secret. The disk's first passphrase is made in the installer's memory and removed before the first start. |

Two things remain, and have to:

- **Its own key**, so that Stratum knows which box is calling. It is made in the security chip and cannot be copied out. [Without a chip](#what-is-weaker-without-a-security-chip-or-in-a-virtual-machine) it is in a file. **Forget** or **Uninstall** in Stratum cancels it within seconds. The key for encrypted syslog and for DHCP/DNS agents is a file on the encrypted disk; it proves only that this box is itself.
- **SNMPv2c** community strings pass through the Stratum Sensor and the site's network readable, because that protocol has no encryption. They are not stored. Stratum lists the devices that still use it, so you can move them to SNMPv3.

### Passwords inside logs and decrypted traffic

Logs and decrypted traffic can contain the passwords of the people on that network. That cannot be sorted out reliably, so all of it is treated as secret:

- Captures and decrypted traffic are read in memory and are not written to the box's disk. Crash dumps are off, and swap is on the encrypted disk.
- Anything a Stratum Sensor has to keep while the internet is down is sealed first (`sealed.py`): only your Stratum server can open it. The box cannot read back what it stored.

## Disk encryption and power cuts

The whole system disk is encrypted (LUKS2, AES), except the small start partition. The security chip opens it, and only in this mini PC with Secure Boot unchanged. A disk taken out of the box is unreadable.

**The box starts by itself after a power cut.** That is a choice with a price:

| Choice | After a power cut | If the whole box is stolen |
|---|---|---|
| **Opens by itself (used here)** | Back in a minute or two | It also starts for the thief. They meet no login, but a specialist with time could get at the running system. What was sealed for the server stays unreadable. |
| Asks for a passphrase | Stays off until someone types it at the box | Unreadable |

When a box is stolen, choose **Forget** at once: it can no longer connect.

**Recovery key.** The box makes one after its first connection and seals it to the server. **Show disk recovery key** in the Stratum Sensors dialog shows it, and the audit log records each look. You need it at the box, with a keyboard, after a firmware update that changes Secure Boot, a reset of the chip or a new main board. To avoid that by accident, a box does not update its firmware or its first boot loader (`shim-signed`) by itself.

## Updates

Ubuntu's security updates install by themselves. When one needs a restart, the box restarts at 09:00 UTC, which is night in the Americas, and is back in a minute or two. To choose another time, change `Automatic-Reboot-Time` in `box-setup.sh` before the install is signed. The Stratum Sensor's own updates come from your Stratum server, as on every Stratum Sensor.

## Tamper alerts

A guard on the box looks once a minute, and the Stratum Sensor passes on what it finds. The Stratum Sensors dialog shows it until someone chooses **Acknowledge**. For an email or a message, turn on **Possible tampering with an on-site box** under **Alerts**.

It reports: a USB device plugged in, a sign-in, a new account or SSH key, Stratum's files changed outside an update, Secure Boot or the firewall turned off, a key added to the disk, a new program that accepts connections, a power loss, another router (the box was moved), a clock that jumped, and the case being opened when the hardware has a switch for that.

An alert about a new USB device or a power cut does not prove an attack. Whoever becomes root on the box can also silence the guard. A box that goes quiet is a sign as well: turn on **Stratum Sensor down** too.

## What software cannot do

- **Stop someone from taking the box**, or notice its case being opened without a switch in it. Put it in a locked cabinet. Few mini PCs have a case switch.
- **Protect the start partition from a specialist with the box in hand.** Secure Boot checks the boot loader and the kernel, but Ubuntu Server does not check the small start system (initramfs) between them.
- **Set the firmware password**, turn on Secure Boot or the TPM, or make the PC switch on when power returns. The last is a firmware setting, often called "Restore on AC power loss". **Turn it on**, or the box stays off after a power cut.
- **Repair a client's network.** The box needs DHCP and outgoing TCP 443.

## Network cards

The card that has the network at the first start is the box's own. Every other wired card is brought up without an address, so it can only listen to a mirror port. Packet capture is on, and intrusion detection too from 4 GB of memory. When the network cable is in another socket later, the box notices within ten minutes and sorts its cards again.

## For developers

`box_image.py` makes the ISO while it is downloaded. `box-image.json.gz` is the recipe: which parts are copied from Ubuntu's own image, each with its SHA-256, and where the start menu (`box-grub.cfg`), the answers and the kit go. Nothing is stored on the server, and a download that broke off can be resumed. For a new Ubuntu release run `box_image_build.py` with `xorriso` installed, then install a virtual machine with Secure Boot and a TPM from the result before you commit the recipe.

`box_kit.py` builds the kit from `box-user-data.yaml` (Ubuntu's autoinstall), `box-setup.sh`, `box_guard.py` and the Stratum Sensor's own install. Pairing by claim: `connector_enroll.claim`, `connector_hub.grant`, `connectors.claim`. Stock and swap: `connector_stock.py` (migration 167), `connector_stock.js`; `take_over` runs in the transaction in which the replacement first connects. Report: `box_guard.py` writes `updater/box.json`, `site_box.py` sends it, `box_security.py` keeps it (migration 152). `box-setup.sh` and `box_guard.py` belong to the signed Docker install ([outer updates](connectors.md)).

Background: Ubuntu's [disk unlocking with TPM and Clevis](https://ubuntu.com/server/docs/how-to/security/tpm-backed-luks-decryption-with-clevis/) and [autoinstall reference](https://canonical-subiquity.readthedocs-hosted.com/en/latest/reference/autoinstall-reference.html).
