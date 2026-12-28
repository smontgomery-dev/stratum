#!/bin/sh
# Sets up a mini PC with Ubuntu Server as a Stratum box (docs/connector-box.md).
#
# The box kit from Stratum (Connectors, Set up a Stratum Connector or VConnector) runs this by itself:
#   check     in the Ubuntu installer, before the disk is touched
#   install   in the Ubuntu installer, on the new system
#   first     at every start until the box is set up (stratum-box.service)
#   screen    shows the claim code and the state on the box's own screen
#
# On a computer that already runs Ubuntu Server, from the unpacked kit:
#   sudo sh stratum/box-setup.sh adopt
# That installs the connector and the guard. It does not encrypt the disk, and it
# leaves accounts and SSH as they are. Stratum shows both as open points.
#
# Nothing here is secret, and no password, token or account is made or kept. The
# box's own key is made in its security chip (TPM). The disk opens with that chip.
#
# A computer without a security chip is installed only when somebody chose that in
# the start menu (stratum.nochip), and a virtual machine (stratum.virtual) when it
# has no virtual chip. Its disk is then not encrypted: nothing on the box could keep
# the key. Everything else is the same, and Stratum shows the open disk.
set -eu
umask 022
# The caller's own path stays behind these: Ubuntu's installer keeps curtin in its snap.
PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin${PATH:+:$PATH}
export PATH LC_ALL=C

HUB='@HUB@'
CA_PIN='@CA_PIN@'
KIT=${STRATUM_BOX_KIT:-$(cd "$(dirname "$0")" && pwd)}
ROOT=${STRATUM_BOX_ROOT:-}           # /target in the installer, a folder in tests
HOME_DIR=/opt/stratum-box
SITE_DIR=/opt/stratum-site
STATE=/var/lib/stratum-box
LOG=/var/log/stratum-box.log
FILES="box-setup.sh box_guard.py install.sh bundle.tar.gz"

say() { printf '%s\n' "$*"; }
fail() { printf '\nStratum box: %s\n\n' "$*" >&2; exit 1; }
have() { command -v "$1" >/dev/null 2>&1; }

# ------------------------------------------------------------ in the installer
secure_boot() {
    for name in /sys/firmware/efi/efivars/SecureBoot-*; do
        [ -f "$name" ] || continue
        [ "$(od -An -tu1 -j4 -N1 "$name" 2>/dev/null | tr -d ' ')" = 1 ] && return 0
    done
    return 1
}

# What was chosen in the start menu of the installer image.
chosen() { grep -qw "stratum\.$1" /proc/cmdline 2>/dev/null; }

check() {
    [ -d /sys/firmware/efi ] ||
        fail "This computer started in legacy BIOS mode. Turn on UEFI in its firmware settings, then start again. Nothing was changed."
    case $HUB in ''|@*) fail "This kit is not complete. Download it again in Stratum." ;; esac
    if [ ! -c /dev/tpmrm0 ]; then
        if chosen virtual; then :
        elif chosen nochip; then :
        else
            fail "This computer shows no TPM 2.0 security chip. Turn it on in the firmware settings (Intel PTT or AMD fTPM), then start again. If it has none, start again and choose \"Install on a computer without a security chip\". Nothing was changed."
        fi
        # No chip: nothing here could keep the disk's key, so the disk is not encrypted.
        grep -q '@DISK_PASSPHRASE@' /autoinstall.yaml || fail "The installer's settings are not where they should be."
        sed -i '/@DISK_PASSPHRASE@/d' /autoinstall.yaml
        : > /run/stratum-box/open
        return 0
    fi
    # With a chip the disk is always encrypted, whatever was chosen.
    if chosen nochip; then
        fail "This computer has a security chip. Start again and choose the first entry, so that its disk is encrypted. Nothing was changed."
    fi
    secure_boot ||
        fail "Secure Boot is off. Turn it on in the firmware settings, then start again. Nothing was changed."
    # The first passphrase of the disk: made here, kept in memory (/run), and taken
    # off the disk again in install(), as soon as the security chip opens it.
    (umask 077; head -c 48 /dev/urandom | base64 | tr -dc 'A-Za-z0-9' | head -c 40 > /run/stratum-box/key)
    [ "$(wc -c < /run/stratum-box/key)" -eq 40 ] || fail "No random numbers. Start again."
    passphrase=$(cat /run/stratum-box/key)
    grep -q '@DISK_PASSPHRASE@' /autoinstall.yaml || fail "The installer's settings are not where they should be."
    sed -i "s/@DISK_PASSPHRASE@/$passphrase/" /autoinstall.yaml
}

# The encrypted partition under the running or the new system.
luks_device() {
    lsblk -rpno NAME,FSTYPE | awk '$2 == "crypto_LUKS" {print $1; exit}'
}

inside() { curtin in-target --target="$ROOT" -- "$@"; }

install() {
    ROOT=${STRATUM_BOX_ROOT:-/target}
    mkdir -p "$ROOT$HOME_DIR" "$ROOT$STATE"
    chmod 700 "$ROOT$STATE"
    for name in $FILES; do cp "$KIT/$name" "$ROOT$HOME_DIR/$name"; done

    have curtin || fail "The installer's curtin was not found. The install stops here."
    if [ -f "$KIT/open" ]; then
        # No security chip (check): the disk is not encrypted, and Stratum says so.
        [ -z "$(luks_device)" ] || fail "The disk was encrypted without a security chip. The install stops here."
        : > "$ROOT$STATE/managed-disk"
        : > "$ROOT$STATE/open-disk"
        harden
        units
        inside systemctl enable stratum-box.service stratum-box-screen.service stratum-box-guard.timer stratum-box-clean.service
        inside update-grub
        return 0
    fi
    disk=$(luks_device)
    [ -n "$disk" ] || fail "The disk was not encrypted. The install stops here."
    # What unlocks the disk early in the start: dracut on Ubuntu 26.04, initramfs-tools before.
    if inside sh -c 'command -v dracut >/dev/null'; then early=clevis-dracut; else early=clevis-initramfs; fi
    inside sh -c "DEBIAN_FRONTEND=noninteractive apt-get install -y -q $early" ||
        fail "The program that unlocks the disk at the start could not be installed. Check the internet connection."
    # The state of Secure Boot can look different to the installer, so the disk is
    # tied to the chip now and to Secure Boot as well at the first start.
    inside clevis luks bind -f -k - -d "$disk" tpm2 '{}' < "$KIT/key" ||
        fail "The security chip did not take the disk's key."
    slot=$(inside clevis luks list -d "$disk" | sed -n 's/^\([0-9]*\): tpm2 .*/\1/p' | head -n 1)
    # Only when the chip really gives the key back is the passphrase taken away.
    inside clevis luks pass -d "$disk" -s "$slot" 2>/dev/null |
        cryptsetup open --test-passphrase --key-file=- "$disk" ||
        fail "The security chip did not give the disk's key back."
    cryptsetup luksRemoveKey -q "$disk" "$KIT/key" || fail "The first passphrase could not be removed."
    # The installer keeps its settings on the new disk. The passphrase in them opens
    # nothing any more, and is taken out all the same.
    grep -rlF -f "$KIT/key" "$ROOT/var/log" "$ROOT/etc" 2>/dev/null |
        while read -r name; do sed -i "s/$(cat "$KIT/key")/removed/g" "$name" || true; done
    rm -f "$KIT/key"
    : > "$ROOT$STATE/managed-disk"

    harden
    units
    inside systemctl enable stratum-box.service stratum-box-screen.service stratum-box-guard.timer stratum-box-clean.service
    # Last: the settings above go into the files the computer starts with.
    if [ "$early" = clevis-dracut ]; then inside dracut -f --regenerate-all; else inside update-initramfs -u -k all; fi
    inside update-grub
}

# ------------------------------------------------------- no way in, on a managed box
write() { mkdir -p "$(dirname "$ROOT$1")"; cat > "$ROOT$1"; }

harden() {
    on_box() { if [ -n "$ROOT" ]; then inside "$@"; else "$@"; fi; }
    # Nobody signs in: no login prompts, no SSH, a locked root account, and no root
    # shell when a start goes wrong (systemd asks for a password that does not exist).
    on_box passwd -l root
    on_box systemctl mask getty@.service serial-getty@.service autovt@.service \
        ssh.service ssh.socket ctrl-alt-del.target debug-shell.service
    write /etc/systemd/logind.conf.d/50-stratum.conf <<'FILE'
[Login]
NAutoVTs=0
ReserveVT=0
HandlePowerKey=poweroff
FILE
    # Nothing that passes through memory is written to disk by a crash.
    # The name puts it after Ubuntu's own files (/usr/lib/sysctl.d/55-magic-sysrq.conf
    # and others), which would otherwise win.
    write /etc/sysctl.d/99-stratum-box.conf <<'FILE'
kernel.sysrq=0
kernel.core_pattern=|/bin/false
fs.suid_dumpable=0
kernel.dmesg_restrict=1
kernel.kptr_restrict=2
kernel.kexec_load_disabled=1
kernel.yama.ptrace_scope=2
kernel.unprivileged_bpf_disabled=1
kernel.perf_event_paranoid=3
net.core.bpf_jit_harden=2
dev.tty.ldisc_autoload=0
fs.protected_hardlinks=1
fs.protected_symlinks=1
fs.protected_fifos=2
fs.protected_regular=2
net.ipv4.tcp_syncookies=1
net.ipv4.icmp_echo_ignore_broadcasts=1
net.ipv4.conf.all.accept_redirects=0
net.ipv4.conf.default.accept_redirects=0
net.ipv4.conf.all.secure_redirects=0
net.ipv4.conf.default.secure_redirects=0
net.ipv4.conf.all.send_redirects=0
net.ipv4.conf.default.send_redirects=0
net.ipv4.conf.all.accept_source_route=0
net.ipv4.conf.default.accept_source_route=0
net.ipv6.conf.all.accept_redirects=0
net.ipv6.conf.default.accept_redirects=0
net.ipv6.conf.all.accept_source_route=0
net.ipv6.conf.default.accept_source_route=0
FILE
    write /etc/systemd/system.conf.d/50-stratum.conf <<'FILE'
[Manager]
DefaultLimitCORE=0
FILE
    write /etc/systemd/coredump.conf.d/50-stratum.conf <<'FILE'
[Coredump]
Storage=none
ProcessSizeMax=0
FILE
    on_box systemctl mask apport.service whoopsie.service kdump-tools.service 2>/dev/null || true
    # Programs of Ubuntu Server that a box has no use for: each is one thing less
    # that runs as root or fetches something. Snaps would update outside Ubuntu's
    # security updates.
    on_box systemctl mask snapd.service snapd.socket snapd.seeded.service snapd.apparmor.service \
        ModemManager.service udisks2.service multipathd.service multipathd.socket \
        iscsid.service iscsid.socket open-iscsi.service packagekit.service \
        pollinate.service ubuntu-advantage.service ua-timer.timer apport-autoreport.timer \
        motd-news.timer bluetooth.service 2>/dev/null || true
    # The log has an end, so that it cannot fill the disk.
    write /etc/systemd/journald.conf.d/50-stratum.conf <<'FILE'
[Journal]
Storage=persistent
SystemMaxUse=300M
ForwardToWall=no
FILE
    # Shared memory holds no programs.
    grep -q '^tmpfs /dev/shm ' "$ROOT/etc/fstab" 2>/dev/null ||
        printf 'tmpfs /dev/shm tmpfs rw,nosuid,nodev,noexec 0 0\n' >> "$ROOT/etc/fstab"
    # Without crash dumps, the memory that Ubuntu sets aside for them is free for the box.
    rm -f "$ROOT/etc/default/grub.d/kdump-tools.cfg"
    # Ubuntu's security updates install by themselves. Nobody is there to restart the
    # computer for a new kernel, so it does that itself: at 09:00 UTC, which is night
    # in the Americas. The security chip opens the disk again.
    write /etc/apt/apt.conf.d/52stratum-box <<'FILE'
APT::Periodic::Update-Package-Lists "1";
APT::Periodic::Unattended-Upgrade "1";
Unattended-Upgrade::Automatic-Reboot "true";
Unattended-Upgrade::Automatic-Reboot-Time "09:00";
Unattended-Upgrade::Remove-Unused-Kernel-Packages "true";
Unattended-Upgrade::Remove-Unused-Dependencies "true";
// Docker, which runs the Stratum Sensor, comes from Docker's own signed repository.
Unattended-Upgrade::Origins-Pattern:: "origin=Docker";
FILE
    # USB sticks and other disks are of no use to a box, so their drivers stay out.
    write /etc/modprobe.d/50-stratum-box.conf <<'FILE'
install usb-storage /bin/false
install uas /bin/false
install firewire-core /bin/false
install thunderbolt /bin/false
install bluetooth /bin/false
install btusb /bin/false
install dccp /bin/false
install sctp /bin/false
install rds /bin/false
install tipc /bin/false
install cramfs /bin/false
install freevxfs /bin/false
install hfs /bin/false
install hfsplus /bin/false
install jffs2 /bin/false
install udf /bin/false
FILE
    # The start menu: no recovery entry (it is a root shell on a disk that opened
    # itself), and nobody can edit an entry: the password was thrown away unseen.
    write /etc/default/grub.d/90-stratum.cfg <<'FILE'
GRUB_DISABLE_RECOVERY=true
GRUB_DISABLE_OS_PROBER=true
GRUB_TIMEOUT=0
GRUB_TIMEOUT_STYLE=hidden
GRUB_RECORDFAIL_TIMEOUT=0
GRUB_CMDLINE_LINUX="$GRUB_CMDLINE_LINUX rd.shell=0 rd.emergency=reboot panic=30 lockdown=integrity vsyscall=none"
FILE
    lost=$(head -c 48 /dev/urandom | base64 | tr -d '\n')
    hash=$(printf '%s\n%s\n' "$lost" "$lost" | on_box grub-mkpasswd-pbkdf2 | sed -n 's/.*\(grub\.pbkdf2[^ ]*\)$/\1/p')
    lost=
    [ -n "$hash" ] || fail "The start menu could not be locked."
    write /etc/grub.d/01_stratum <<FILE
#!/bin/sh
cat <<'EOF'
set superusers="stratum"
password_pbkdf2 stratum $hash
EOF
FILE
    chmod 755 "$ROOT/etc/grub.d/01_stratum"
    # Starting needs no password, only changing how it starts. Ubuntu's own script
    # stays as it is, so that its updates are not held up: this one adds a word.
    chmod a-x "$ROOT/etc/grub.d/10_linux"
    write /etc/grub.d/11_stratum_linux <<'FILE'
#!/bin/sh
sh /etc/grub.d/10_linux "$@" |
    sed 's/^\([[:space:]]*\(menuentry\|submenu\) .*\){[[:space:]]*$/\1--unrestricted {/'
FILE
    chmod 755 "$ROOT/etc/grub.d/11_stratum_linux"
    # An update of the firmware's keys or of the first boot loader changes what the
    # chip measures, and the box would then wait for its recovery key. Those are done
    # by someone at the box, with the recovery key at hand.
    # A box without a chip has nothing that such an update could lock.
    if [ ! -f "$ROOT$STATE/open-disk" ]; then
        on_box systemctl mask fwupd.service fwupd-refresh.service fwupd-refresh.timer 2>/dev/null || true
        on_box apt-mark hold shim-signed
    fi
}

units() {
    write /etc/systemd/system/stratum-box.service <<FILE
[Unit]
Description=Set up this Stratum box
Wants=network-online.target
After=network-online.target
ConditionPathExists=!$STATE/ready

[Service]
Type=exec
ExecStart=/bin/sh $HOME_DIR/box-setup.sh first
Restart=on-failure
RestartSec=60

[Install]
WantedBy=multi-user.target
FILE
    write /etc/systemd/system/stratum-box-screen.service <<FILE
[Unit]
Description=State of this Stratum box on its screen
After=multi-user.target

[Service]
ExecStart=/bin/sh $HOME_DIR/box-setup.sh screen
StandardOutput=tty
TTYPath=/dev/tty1
Restart=always
RestartSec=10

[Install]
WantedBy=multi-user.target
FILE
    # The guard of the signed connector install, once it is there: it is updated.
    write /etc/systemd/system/stratum-box-guard.service <<FILE
[Unit]
Description=Look for tampering with this Stratum box

[Service]
Type=oneshot
ExecStartPre=-/bin/sh $HOME_DIR/box-setup.sh cards
ExecStart=/bin/sh -c 'f=$SITE_DIR/box_guard.py; [ -f "\$f" ] || f=$HOME_DIR/box_guard.py; exec python3 -I "\$f"'
TimeoutStartSec=300
FILE
    write /etc/systemd/system/stratum-box-guard.timer <<'FILE'
[Unit]
Description=Look for tampering with this Stratum box every minute

[Timer]
OnBootSec=30
OnUnitInactiveSec=60
AccuracySec=5

[Install]
WantedBy=timers.target
FILE
    # Leaves a mark when the box is switched off properly. Without it the guard
    # knows that the power went.
    write /etc/systemd/system/stratum-box-clean.service <<FILE
[Unit]
Description=Note that this Stratum box is switched off properly
RequiresMountsFor=$STATE

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/bin/true
ExecStop=/usr/bin/touch $STATE/clean

[Install]
WantedBy=multi-user.target
FILE
}

# -------------------------------------------------------------- at the first start
bind_disk() {
    [ -f "$STATE/managed-disk" ] || return 0
    [ ! -f "$STATE/open-disk" ] || return 0
    disk=$(luks_device)
    [ -n "$disk" ] || fail "The encrypted disk was not found."
    sealed='{"pcr_bank":"sha256","pcr_ids":"7"}'
    if ! clevis luks list -d "$disk" | grep -q '"pcr_ids":"7"'; then
        slot=$(clevis luks list -d "$disk" | sed -n 's/^\([0-9]*\): tpm2 .*/\1/p' | head -n 1)
        [ -n "$slot" ] || fail "The disk is not tied to the security chip."
        clevis luks pass -d "$disk" -s "$slot" | clevis luks bind -f -k - -d "$disk" tpm2 "$sealed" ||
            fail "The disk could not be tied to Secure Boot."
    fi
    good=$(clevis luks list -d "$disk" | sed -n 's/^\([0-9]*\): tpm2 .*"pcr_ids":"7".*/\1/p' | head -n 1)
    clevis luks pass -d "$disk" -s "$good" | cryptsetup open --test-passphrase --key-file=- "$disk" ||
        fail "The security chip did not give the disk's key back."
    # Now every way in that is not tied to Secure Boot goes.
    clevis luks list -d "$disk" | grep -v '"pcr_ids":"7"' | sed -n 's/^\([0-9]*\):.*/\1/p' |
        while read -r slot; do clevis luks unbind -f -d "$disk" -s "$slot"; done
}

# Every wired card without the management address comes up without one: it can only
# listen to a copy of the traffic (a mirror port). GRO and LRO would merge packets
# before intrusion detection sees them.
spare_cards() {
    have netplan || return 0
    main=$(ip -4 route show default | sed -n 's/.* dev \([^ ]*\).*/\1/p' | head -n 1)
    [ -n "$main" ] || return 1
    plan=/etc/netplan/60-stratum-capture.yaml
    {
        printf '# Written by box-setup.sh. Cards that only listen (docs/connector-box.md).\n'
        printf 'network:\n  version: 2\n  ethernets:\n'
        for path in /sys/class/net/*; do
            card=${path##*/}
            if [ "$card" = "$main" ] || [ ! -e "$path/device" ] || [ -d "$path/wireless" ] ||
                [ "$(cat "$path/type")" != 1 ]; then continue; fi
            printf '    %s:\n      dhcp4: false\n      dhcp6: false\n      accept-ra: false\n' "$card"
            printf '      link-local: []\n      optional: true\n'
            printf '      generic-receive-offload: false\n      large-receive-offload: false\n'
        done
    } > "$plan.new"
    chmod 600 "$plan.new"
    if ! grep -q dhcp4 "$plan.new"; then rm -f "$plan.new"; return 0; fi
    # The installer gave every card DHCP: the entries of the listening cards replace
    # that, because netplan reads the files in order.
    mv "$plan.new" "$plan"
    netplan apply
}

# The network cable is in another socket than at the first start: look again which
# card has the network. Before every look of the guard, on managed boxes only.
cards() {
    plan=/etc/netplan/60-stratum-capture.yaml
    [ -f "$plan" ] || return 0
    [ -z "$(ip -4 route show default)" ] || return 0
    [ "$(cut -d. -f1 /proc/uptime)" -gt 180 ] || return 0
    [ -z "$(find "$STATE/cards-tried" -mmin -10 2>/dev/null)" ] || return 0
    touch "$STATE/cards-tried"
    mv "$plan" "$STATE/capture.yaml.before"
    netplan apply
    sleep 30
    spare_cards || { mv "$STATE/capture.yaml.before" "$plan"; netplan apply; }
}

connector() {
    mkdir -p "$SITE_DIR"
    # Capture on, so that a mirror port works as soon as the cable is in. Intrusion
    # detection needs memory: from 4 GB on.
    STRATUM_CAPTURE=1
    STRATUM_IDS=
    memory=$(awk '/^MemTotal:/ {print int($2 / 1024)}' /proc/meminfo)
    [ "$memory" -lt 3500 ] || STRATUM_IDS=1
    export STRATUM_CAPTURE STRATUM_IDS
    # Decoys are allowed, because nobody can sign in here to allow them later. No port
    # opens until somebody turns them on in Stratum (docs/decoys.md).
    if [ -f "$STATE/managed-disk" ]; then export STRATUM_DECOYS=1; fi
    if [ -f "$SITE_DIR/connector-secrets/site/cert.pem" ]; then
        STRATUM_SITE_MODE=docker sh "$SITE_DIR/install.sh"
    else
        # The files of the kit, checked by install.sh. The box asks for its site itself.
        cp "$HOME_DIR/bundle.tar.gz" "$SITE_DIR/.bundle.tar.gz"
        STRATUM_SITE_FRESH=1 STRATUM_SITE_MODE=docker \
            sh "$HOME_DIR/install.sh" --docker "$HUB" "claim.$CA_PIN"
    fi
}

first() {
    [ "$(id -u)" = 0 ] || fail "Run this as root or with sudo"
    mkdir -p "$STATE" && chmod 700 "$STATE"
    exec >> "$LOG" 2>&1
    chmod 600 "$LOG"
    say "---- $(date '+%Y-%m-%d %H:%M:%S') setting up"
    bind_disk
    # The installer copied its own log here last. It holds nothing that opens anything,
    # and nobody needs it any more.
    [ ! -f "$STATE/managed-disk" ] || rm -rf /var/log/installer
    # On a computer that somebody else set up, the network and the firewall are theirs.
    if [ -f "$STATE/managed-disk" ]; then
        spare_cards || fail "This box has no network connection yet."
        # Ubuntu's first-start setup (cloud-init) has done its work. From now on it
        # would still read settings from any disk named CIDATA, and could make an
        # account from them.
        [ ! -d /etc/cloud ] || say "Turned off by Stratum: a box takes no settings from a disk." > /etc/cloud/cloud-init.disabled
        ufw default deny incoming >/dev/null
        ufw default allow outgoing >/dev/null
        ufw --force enable >/dev/null
    fi
    connector || fail "The Stratum Sensor could not be installed. It is tried again in a minute."
    touch "$STATE/ready"
    say "This box is set up."
}

adopt() {
    [ "$(id -u)" = 0 ] || fail "Run this as root or with sudo"
    case $HUB in ''|@*) fail "This kit is not complete. Download it again in Stratum." ;; esac
    mkdir -p "$HOME_DIR" "$STATE"
    chmod 700 "$STATE"
    for name in $FILES; do cp "$KIT/$name" "$HOME_DIR/$name"; done
    units
    systemctl daemon-reload
    systemctl enable --now stratum-box-clean.service stratum-box-guard.timer
    systemctl enable stratum-box.service
    systemctl restart --no-block stratum-box.service
    say "The Stratum Sensor is being installed. This takes a few minutes."
    say "The claim code then shows here. Enter it in Stratum under Stratum Sensors."
    shown=
    while [ ! -f "$STATE/ready" ]; do
        code=$(cat "$SITE_DIR/connector-secrets/site/claim" 2>/dev/null || true)
        if [ -n "$code" ] && [ "$code" != "$shown" ]; then
            shown=$code
            printf '\n    Claim code:  %s\n\n' "$code"
        fi
        if systemctl is-failed --quiet stratum-box.service; then
            tail -n 5 "$LOG" >&2
            fail "The setup stopped. The whole log is $LOG"
        fi
        sleep 3
    done
    say "Done. This computer is connected to Stratum."
}

# ------------------------------------------------------------- on the box's screen
screen_text() {
    address=$(ip -4 -br address show scope global 2>/dev/null | awk '$1 !~ /^(docker|br-|veth)/ {print $3; exit}')
    secrets=$SITE_DIR/connector-secrets/site
    printf '\n\n    Stratum\n    -------\n\n'
    if [ -f "$STATE/ready" ]; then
        state=$(stratum-site status 2>/dev/null | sed -n 's/^  State  *//p')
        printf '    %s\n' "${state:-Starting}"
    elif [ -f "$secrets/claim" ]; then
        printf '    Claim code:   %s\n\n' "$(cat "$secrets/claim")"
        printf '    Enter it in Stratum: Stratum Sensors, Set up a mini PC.\n'
        printf '    It is not a secret. It works for this box only.\n\n'
        [ ! -f "$secrets/claim-status" ] || printf '    %s\n' "$(cat "$secrets/claim-status")"
    else
        printf '    Setting up. This takes about ten minutes.\n'
        trouble=$(tail -n 20 "$LOG" 2>/dev/null | sed -n 's/^\(Error\|Stratum box\): //p' | tail -n 1)
        [ -z "$trouble" ] || printf '\n    %s\n' "$trouble"
    fi
    printf '\n    Address:      %s\n' "${address:-no network. Check the cable.}"
}
screen() {
    before=
    while :; do
        text=$(screen_text)
        if [ "$text" != "$before" ]; then
            before=$text
            printf '\033[2J\033[H%s\n' "$text"
        fi
        sleep 10
    done
}

case ${1:-} in
    check|install|first|adopt|screen|cards) "$1" ;;
    *) sed -n '2,/^set -eu/p' "$0" | sed 's/^# \{0,1\}//; /^set -eu/d'; exit 1 ;;
esac
