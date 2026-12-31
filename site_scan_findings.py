"""What a security scan means: names for ports, likely weaknesses, and what to do.

site_scan_probe.py says what answered. This module judges it when somebody looks, so a
better rule or a newly published CVE counts for old scans too. Nothing here is proof of a
hole: a rule names what is open or offered, and a CVE is matched by the version a service
gives itself. A Linux distribution repairs holes without changing that version, so those
matches are marked down and say so.
"""

import re

DAY = 86400
HIGH, MEDIUM, LOW = "high", "medium", "low"
ORDER = {HIGH: 0, MEDIUM: 1, LOW: 2}

SERVICES = {
    21: "FTP", 22: "SSH", 23: "Telnet", 25: "Mail (SMTP)", 53: "DNS", 80: "Web (HTTP)",
    88: "Kerberos", 110: "Mail (POP3)", 111: "RPC portmapper", 135: "Windows RPC",
    139: "Windows file sharing", 143: "Mail (IMAP)", 161: "SNMP", 179: "BGP", 389: "LDAP",
    443: "Web (HTTPS)", 445: "Windows file sharing (SMB)", 465: "Mail (SMTPS)", 512: "rexec",
    513: "rlogin", 514: "rsh", 515: "Printer (LPD)", 541: "FortiManager", 548: "Apple file sharing",
    554: "Camera video (RTSP)", 587: "Mail (submission)", 593: "Windows RPC over HTTP",
    631: "Printer (IPP)", 636: "LDAPS", 873: "rsync", 902: "VMware ESXi", 990: "FTPS",
    993: "Mail (IMAPS)", 995: "Mail (POP3S)", 1080: "SOCKS proxy", 1433: "Microsoft SQL Server",
    1521: "Oracle database", 1723: "PPTP VPN", 1883: "MQTT", 2000: "Cisco phone (SCCP)",
    2049: "NFS file sharing", 2082: "cPanel", 2083: "cPanel", 2086: "WHM", 2087: "WHM",
    2222: "SSH", 2323: "Telnet", 2375: "Docker", 2376: "Docker (TLS)", 2379: "etcd",
    3128: "Web proxy", 3268: "Active Directory", 3306: "MySQL or MariaDB",
    3389: "Remote Desktop", 4786: "Cisco Smart Install", 4899: "Radmin", 5060: "Phones (SIP)",
    5061: "Phones (SIP, TLS)", 5357: "Windows device discovery", 5432: "PostgreSQL",
    5555: "Android debugging (ADB)", 5601: "Kibana", 5631: "pcAnywhere", 5672: "RabbitMQ",
    5800: "VNC", 5900: "VNC", 5901: "VNC", 5938: "TeamViewer", 5984: "CouchDB",
    5985: "Windows remote management", 5986: "Windows remote management (TLS)",
    6379: "Redis", 6443: "Kubernetes", 7547: "Provider management (TR-069)",
    7680: "Windows update sharing", 8006: "Proxmox VE", 8008: "Chromecast", 8009: "Chromecast or Tomcat",
    8123: "Home Assistant", 8291: "MikroTik Winbox", 8554: "Camera video (RTSP)",
    8728: "MikroTik API", 8834: "Nessus", 8883: "MQTT (TLS)", 9042: "Cassandra",
    9100: "Printer (raw)", 9200: "Elasticsearch", 10000: "Webmin", 10250: "Kubernetes node",
    11211: "Memcached", 15672: "RabbitMQ management", 27017: "MongoDB", 32400: "Plex",
    37777: "Camera recorder (Dahua)", 62078: "iPhone or iPad",
}  # fmt: skip

DATABASES = {1433, 1521, 2379, 3306, 5432, 5984, 6379, 9042, 9200, 11211, 27017}
SHARING = {111, 135, 139, 445, 548, 593, 873, 2049}
REMOTE = {3389, 4899, 5631, 5800, 5900, 5901}
RSH = {512, 513, 514}
CAMERAS = {554, 8554, 37777}
PRINTERS = {515, 631, 9100}
ADMIN = {902, 5985, 5986, 6443, 8006, 8291, 8728, 8834, 10000, 10250, 15672, 2082, 2083, 2086, 2087, 541, 5601}  # fmt: skip
# Open to the internet for good reason at many sites.
USUAL = {25, 53, 80, 443, 465, 587, 993, 995}


def service(s):
    """A short name for an open port."""
    flags = set(s.get("flags") or []) | set((s.get("http") or {}).get("flags") or [])
    banner = s.get("banner") or ""
    if s["proto"] == "udp":
        return "SNMP" if s["port"] == 161 else "DNS"
    if banner.startswith("SSH-"):
        return "SSH"
    if "telnet" in flags:
        return "Telnet"
    if known := SERVICES.get(s["port"]):
        return known
    if s.get("http"):
        return "Web (HTTPS)" if s.get("tls") else "Web (HTTP)"
    if s.get("tls"):
        return "Encrypted service (TLS)"
    if banner.startswith("RFB "):
        return "VNC"
    return "Unknown service"


# ------------------------------------------------------------------ products

# pattern, name, CPE vendor and product. The version is the first group.
PRODUCTS = [
    (re.compile(p, re.IGNORECASE), *names)
    for p, *names in (
        (r"\bOpenSSH_(?:for_Windows_)?(\d+\.\d+(?:\.\d+)?(?:p\d+)?)", "OpenSSH", "openbsd", "openssh"),
        (r"\bdropbear_(\d[\d.]+\d)", "Dropbear SSH", "dropbear_ssh_project", "dropbear_ssh"),
        (r"\bApache/(\d+\.\d+\.\d+)", "Apache web server", "apache", "http_server"),
        (r"\bApache Tomcat/(\d+\.\d+\.\d+)", "Apache Tomcat", "apache", "tomcat"),
        (r"\bnginx/(\d+\.\d+\.\d+)", "nginx", "f5", "nginx"),
        (r"\bopenresty/(\d+(?:\.\d+)+)", "OpenResty", "openresty", "openresty"),
        (r"\blighttpd/(\d+\.\d+\.\d+)", "lighttpd", "lighttpd", "lighttpd"),
        (r"\bMicrosoft-IIS/(\d+\.\d+)", "Microsoft IIS", "microsoft", "internet_information_services"),
        (r"\bPHP/(\d+\.\d+\.\d+)", "PHP", "php", "php"),
        (r"\bOpenSSL/(\d+\.\d+\.\d+[a-z]{0,2})", "OpenSSL", "openssl", "openssl"),
        (r"\bvsFTPd (\d+\.\d+\.\d+)", "vsftpd", "vsftpd_project", "vsftpd"),
        (r"\bProFTPD (\d+\.\d+\.\d+[a-z]?)", "ProFTPD", "proftpd", "proftpd"),
        (r"\bExim (\d+\.\d+(?:\.\d+)?)", "Exim", "exim", "exim"),
        (r"\bJetty\((\d+\.\d+\.\d+)", "Jetty", "eclipse", "jetty"),
        (r"\bGoAhead(?:-Webs)?/(\d+\.\d+(?:\.\d+)?)", "GoAhead", "embedthis", "goahead"),
        (r"\bBoa/(\d+\.\d+\.\d+)", "Boa web server", "boa", "boa"),
        (r"\bRomPager/(\d+\.\d+)", "RomPager", "allegrosoft", "rompager"),
        (r"^VERSION (\d+\.\d+\.\d+)", "Memcached", "memcached", "memcached"),
    )
]  # fmt: skip
DISTRO = re.compile(
    r"ubuntu|debian|deb\d|raspb|red ?hat|centos|rocky|\bel\d|fedora|suse|freebsd|for_windows",
    re.IGNORECASE,
)


def products(s):
    """[(name, version, CPE name, repaired by its distribution perhaps)] of a service."""
    web = s.get("http") or {}
    out = {}
    for text in (s.get("banner"), web.get("server"), web.get("powered")):
        for pattern, name, vendor, product in PRODUCTS if text else ():
            if found := pattern.search(text):
                version = found[1].lower()
                base, _, patch = version.partition("p") if name == "OpenSSH" else (version, "", "")  # fmt: skip
                part = f"p{patch}" if patch else "*"
                cpe = f"cpe:2.3:a:{vendor}:{product}:{base}:{part}:*:*:*:*:*:*"
                out[cpe] = (name, version, cpe, bool(DISTRO.search(text)))
    return list(out.values())


# ------------------------------------------------------------------ what a device is


def guess(host, managed=False, vendor=""):
    """What a device most likely is, from what is open on it."""
    held = {s["port"] for s in host["services"] if s["proto"] == "tcp"}
    text = " ".join(
        str(x)
        for s in host["services"]
        for x in (s.get("banner"), (s.get("http") or {}).get("title"), (s.get("http") or {}).get("server"))
        if x
    ).lower()  # fmt: skip
    for sure, kind in (
        (managed, "Managed by Stratum"),
        (88 in held and held & {389, 636, 3268}, "Domain controller"),
        (62078 in held, "iPhone or iPad"),
        (held & {515, 9100} or "jetdirect" in text or "laserjet" in text, "Printer"),
        (held & CAMERAS, "Camera or recorder"),
        (902 in held or 8006 in held, "Virtual machine host"),
        (held & {5060, 5061, 2000}, "Phone or phone system"),
        (held & {8291, 8728}, "MikroTik router"),
        (8123 in held, "Home automation"),
        (held & {8008, 8009} and 8443 in held, "TV or streaming device"),
        (548 in held or held & {5000, 5001} and held & {139, 445}, "Network storage"),
        (held & {135, 3389, 5985} or 445 in held and 135 in held, "Windows computer"),
        (139 in held or 445 in held, "File server"),
        (re.search(r"\b(switch|router|firewall|ios software|fortigate|routeros|access point)\b", text), "Network device"),
        ("ubuntu" in text or "debian" in text or "openssh" in text, "Linux or Unix computer"),
        (22 in held and held <= {22, 23, 80, 443}, "Network device or Linux computer"),
        (any(s.get("http") for s in host["services"]), "Device with a web page"),
    ):  # fmt: skip
        if sure:
            return kind
    return "Unknown device"


# ------------------------------------------------------------------ findings


def _finding(s, code, severity, title, why, fix):
    return {
        "code": code,
        "port": s["port"],
        "proto": s["proto"],
        "severity": severity,
        "title": title,
        "why": why,
        "fix": fix,
    }


CLOSE = "Remove the port forward or rule on the firewall. If people need it from outside, give them a VPN."
PATCH = "Install the maker's current version."


def outside(s):
    """The finding for one port that answers the internet, or None when it is usual."""
    port, web = s["port"], s.get("http") or {}
    name, held = service(s), set(web.get("flags") or [])
    if s["proto"] == "udp":
        return None  # judged by its flags, like inside
    where = f"{name} is open to the internet"
    if port in DATABASES or port == 2375:
        return (HIGH, where, "Databases and container hosts are searched for and emptied or encrypted within hours.", CLOSE)  # fmt: skip
    if port in SHARING or port in RSH:
        return (HIGH, where, "This belongs on the inside only. Ransomware spreads through open file sharing.", CLOSE)  # fmt: skip
    if port in REMOTE or name in ("Telnet", "VNC"):
        return (HIGH, where, "Remote control that the whole internet can try passwords on is a leading way in for ransomware.", CLOSE)  # fmt: skip
    if port in (4786, 5555):
        return (HIGH, where, ("Whoever reaches this port can take over the device without a "
                             "password."), CLOSE)  # fmt: skip
    if port in CAMERAS:
        return (HIGH, where, "Cameras and recorders often have known holes, and strangers may watch.", CLOSE)  # fmt: skip
    if port in ADMIN:
        return (HIGH, where, ("The system is managed here. A stolen password or a new hole "
                             "gives everything away."), CLOSE)  # fmt: skip
    if port in PRINTERS:
        return (MEDIUM, where, "Strangers can print, and read what the printer keeps.", CLOSE)  # fmt: skip
    if name in ("SSH", "FTP") or port in (
        389,
        636,
        990,
        1080,
        1723,
        1883,
        3128,
        5060,
        5061,
    ):
        return (MEDIUM, where, "It is attacked all day with guessed passwords. It should only answer who needs it.",
                "Allow only the addresses that need it, or move it behind the VPN.")  # fmt: skip
    if port == 7547:
        return (LOW, where, "Internet providers manage their routers through it.", "Ask the provider to limit it to their own network.")  # fmt: skip
    if held & {"login", "basic"}:
        page = f" (“{web['title']}”)" if web.get("title") else ""
        return (MEDIUM, f"A sign-in page is open to the internet{page}",
                ("Fine for a page that people use from outside. Not for the page of a "
                "firewall, camera, printer or server."),
                ("If it manages a device, close it to the internet. Otherwise turn on two-step "
                "sign-in and accept this finding."))  # fmt: skip
    if port in USUAL or web:
        return None
    return (LOW, f"Port {port} is open to the internet",
            "Stratum does not recognize what answers here.",
            "Look up in the firewall which device this port leads to, and close it if nobody needs it.")  # fmt: skip


def judge(host, public, t, cves=None):
    """The findings of one device, most serious first. cves: {CPE name: records}."""
    out = []
    for s in host["services"]:

        def add(code, severity, title, why, fix, s=s):
            out.append(_finding(s, code, severity, title, why, fix))

        web, tls = s.get("http") or {}, s.get("tls") or {}
        flags = set(s.get("flags") or []) | set(web.get("flags") or [])
        name, banner = service(s), s.get("banner") or ""
        if public and (found := outside(s)):
            add("open", *found)
        if "unlocked" in flags:
            add("unlocked", HIGH, f"{name} answers without a password",
                "Everybody who reaches it can read and change everything in it.",
                "Set a password, and let only the servers that need it connect.")  # fmt: skip
        if "smb1" in flags:
            add("smb1", HIGH, "Old Windows file sharing (SMB version 1) is on",
                "WannaCry and other ransomware spread through it.",
                "Turn off SMB 1. Update or replace a printer or storage box that still needs "
                "it.")  # fmt: skip
        if "no-nla" in flags:
            add("rdp", MEDIUM, "Remote Desktop without Network Level Authentication",
                "The sign-in screen shows before anybody proved who they are. Attacks such as "
                "BlueKeep use that.",
                "Allow Remote Desktop only with Network Level Authentication.")  # fmt: skip
        if "public" in flags:
            said = f" It says: {banner}" if banner else ""
            add("snmp", HIGH if public else MEDIUM, "SNMP answers to the password “public”",
                "Everybody can read the device's settings and what is connected to it." + said,
                "Change the community, or use SNMP version 3. Turn SNMP off where nothing uses it.")  # fmt: skip
        if "recursion" in flags and public:
            add("resolver", HIGH, "An open DNS server",
                "Attackers use open DNS servers to flood others, and the provider may block "
                "the line.",
                "Let the DNS server answer only the inside, or close port 53 on the firewall.")  # fmt: skip
        if banner.startswith("SSH-1.") and not banner.startswith("SSH-1.99"):
            add("ssh1", HIGH, "Only SSH version 1", "Its encryption has been broken for years.", PATCH)  # fmt: skip
        if not public:
            if name == "Telnet":
                add("telnet", MEDIUM, "Telnet is on",
                    "Passwords travel in plain text.",
                    "Use SSH, then turn Telnet off.")  # fmt: skip
            if s["port"] in RSH:
                add("rsh", MEDIUM, f"{name} is on", "It trusts the other computer's word instead of a password.", "Use SSH, then turn it off.")  # fmt: skip
            if name == "FTP":
                add("ftp", LOW, "FTP is on", "Passwords and files travel in plain text.", "Use SFTP or a file share, then turn FTP off.")  # fmt: skip
            if s["port"] == 4786:
                add("smart", HIGH, "Cisco Smart Install is on",
                    "It has no sign-in. Whoever reaches it can copy or replace the switch's configuration.",
                    "On the switch, enter “no vstack” in configure mode.")  # fmt: skip
            if s["port"] == 5555:
                add("adb", HIGH, "Android debugging is on", "It gives full control over the device, often without a password.", "Turn off USB and network debugging in the developer options.")  # fmt: skip
        if "basic" in flags and not tls:
            add("basic", MEDIUM, "A sign-in without encryption", "The password travels in plain text.", "Turn on HTTPS on the device and turn plain HTTP off.")  # fmt: skip
        elif "login" in flags and not tls:
            add("basic", MEDIUM if public else LOW, "A sign-in page without encryption", "The password travels in plain text.", "Turn on HTTPS on the device and turn plain HTTP off.")  # fmt: skip
        if tls.get("old"):
            add("tls", MEDIUM if public else LOW, "Old encryption is still allowed",
                "The service accepts TLS 1.0 or 1.1, which are retired.",
                "Allow only TLS 1.2 and 1.3 in its settings, or update it.")  # fmt: skip
        if public and (ends := tls.get("expires")):
            if ends < t:
                add("expired", MEDIUM, "The certificate has expired", "Visitors get a warning, and people learn to click it away.", "Renew the certificate.")  # fmt: skip
            elif ends < t + 14 * DAY:
                add("expires", LOW, "The certificate ends within two weeks", "Visitors get a warning once it has ended.", "Renew the certificate.")  # fmt: skip
        for product in products(s):
            if records := (cves or {}).get(product[2]):
                out.append(_known(s, product, records))
    # The same software on two ports of a device is one finding to deal with.
    seen, kept = set(), []
    for f in sorted(out, key=lambda f: (ORDER[f["severity"]], f["port"])):
        key = (
            f["code"]
            if f["code"].startswith("cve ")
            else (f["code"], f["port"], f["proto"])
        )
        if key not in seen:
            seen.add(key)
            kept.append(f)
    return kept


def _known(s, product, records):
    """Published holes in the version a service gives itself."""
    name, version, _, distro = product
    top = sorted(
        records,
        key=lambda r: (not r.get("kev"), -(r.get("epss") or 0), -(r.get("score") or 0)),
    )
    worst = max((r.get("score") or 0) for r in records)
    exploited = [r for r in records if r.get("kev")]
    severity = HIGH if exploited or worst >= 9 else MEDIUM if worst >= 7 else LOW
    many = len(records)
    why = f"{many} published vulnerabilit{'y' if many == 1 else 'ies'} list{'s' if many == 1 else ''} this version."
    if exploited:
        why += f" {len(exploited)} of them {'is' if len(exploited) == 1 else 'are'} used in real attacks (CISA)."
    if distro:
        severity = MEDIUM if exploited else LOW
        why += " Its system repairs holes without changing this number, so it may be fine already."
    found = _finding(
        s, f"cve {name} {version}", severity, f"{name} {version} has known vulnerabilities", why,
        "Install the system's updates." if distro else PATCH,
    )  # fmt: skip
    found["cves"] = [
        {k: r.get(k) for k in ("id", "score", "summary", "kev", "epss")}
        for r in top[:8]
    ]
    found["count"] = many
    return found
