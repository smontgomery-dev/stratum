"""What a baseline checks in a stored configuration, for every platform with backups.

Pure functions: text in, outcomes out. No database and no device access. The text is a
redacted backup (config_reader.sanitize), so a check never needs a password or key, and
says "unknown" when redaction or the platform hides the answer instead of guessing.
See docs/compliance.md.
"""

import hashlib
import ipaddress
import json
import re

from config_reader import REDACTED

# Raise it when a check changes its mind about the same text: stored outcomes are redone.
ENGINE = 1
JSON_XE = ("iosxe", "c9800")
# Structured data whose layout differs by release: only what is found counts, and
# nothing found is "unknown", not a failure.
SOFT = ("sonic", "os10")
CATALOG = {
    "ntp": (
        "NTP servers",
        "Time",
        "servers",
        "Logs and certificates are only useful with the right time.",
    ),
    "logging": (
        "Syslog servers",
        "Logging",
        "servers",
        "Events survive on another system when the device fails.",
    ),
    "dns": (
        "DNS servers",
        "Services",
        "servers",
        "Names resolve through your own servers.",
    ),
    "ssh": (
        "SSH for remote access",
        "Access",
        "",
        "Remote sessions are encrypted.",
    ),
    "telnet": (
        "Telnet is off",
        "Access",
        "",
        "Telnet sends passwords in clear text.",
    ),
    "http": (
        "Plain HTTP management is off",
        "Access",
        "",
        "HTTP sends passwords in clear text. HTTPS may stay on.",
    ),
    "timeout": (
        "Idle sessions are closed",
        "Access",
        "minutes",
        "A forgotten session does not stay open.",
    ),
    "banner": (
        "Login banner",
        "Access",
        "text",
        "Tells people they need permission before they sign in.",
    ),
    "snmp_community": (
        "No SNMP v1 or v2c communities",
        "SNMP",
        "",
        "Communities are passwords sent in clear text.",
    ),
    "snmpv3": (
        "SNMPv3 with encryption",
        "SNMP",
        "",
        "SNMP reads are signed in and encrypted.",
    ),
    "lldp": (
        "LLDP is on",
        "Services",
        "",
        "Stratum draws the network diagram from it.",
    ),
}
# Failing one of these lets someone read a password on the wire.
SERIOUS = ("ssh", "telnet", "http", "snmp_community")


class Config:
    """A stored configuration, as command lines or as flattened JSON settings."""

    def __init__(self, platform, text):
        self.platform = platform
        self.lines = text.split("\n")
        self.json = self.lines[0].startswith("/")
        # Backups of IOS XE may be CLI text, which reads like IOS.
        self.cli = "ios" if platform in JSON_XE else platform
        self.bare = [line.strip() for line in self.lines]
        self.settings = []
        if self.json:
            for line in self.lines:
                path, equals, value = line.partition(" = ")
                if equals:
                    # /Cisco-IOS-XE-native:native/line/vty[0] reads /native/line/vty
                    plain = re.sub(r"\[\d+\]", "", re.sub(r"/[^/:]+:", "/", path))
                    self.settings.append((plain, value, path))

    def has(self, pattern):
        return any(re.match(pattern, line) for line in self.bare)

    def rest(self, pattern):
        """What follows a command, for each line that starts with it."""
        found = []
        for line in self.bare:
            m = re.match(pattern + r"\s+(.+)", line)
            if m:
                found.append(m[m.lastindex])
        return found

    def blocks(self, pattern):
        """(heading, lines under it) for each heading that matches, at any depth."""
        found = []
        for at, line in enumerate(self.lines):
            if re.match(pattern, line.strip()):
                depth = len(line) - len(line.lstrip())
                body = []
                for under in self.lines[at + 1 :]:
                    if len(under) - len(under.lstrip()) <= depth:
                        break
                    body.append(under.strip())
                found.append((line.strip(), body))
        return found

    def values(self, pattern):
        """Values of the JSON settings whose path, without list positions, matches."""
        found = []
        for path, value, _ in self.settings:
            if re.search(pattern, path):
                try:
                    found.append(json.loads(value))
                except ValueError:
                    found.append(REDACTED)
        return found

    def unlabelled(self):
        """Backups made before redacted lines kept their command words hide whether a
        community exists."""
        return REDACTED in self.bare and not any(
            line != REDACTED and line.endswith(REDACTED) for line in self.bare
        )


def ok(words, found=()):
    return "pass", words, list(found)


def bad(words, found=()):
    return "fail", words, list(found)


def unknown(words="This backup does not show it."):
    return "unknown", words, []


def skip(words="Does not apply to this platform."):
    return "na", words, []


# ------------------------------------------------------------ servers


def address(value):
    try:
        return str(ipaddress.ip_address(value))
    except ValueError:
        return None


def host(value):
    """One way to write a server, for comparing."""
    value = str(value).strip().strip('"').lower()
    return address(value) or value


PAIRS = ("vrf", "use-vrf", "priority", "oobm")
WORDS = ("ip", "ipv6", "ipv4", "host", "server")


def first(rest):
    """The server in "vrf MGMT 192.0.2.1 prefer"."""
    tokens = iter(rest.split())
    for token in tokens:
        if token.lower() in PAIRS and token != "oobm":
            next(tokens, None)
        elif token.lower() not in (*WORDS, "oobm"):
            return host(token)
    return None


def addresses(rest):
    return [a for t in rest.split() if (a := address(t.strip('"')))]


def section(cfg, name):
    return [line for _, body in cfg.blocks(rf"config {name}$") for line in body]


def forti_values(lines, name):
    return [host(m[1]) for line in lines if (m := re.match(rf"set {name} (\S+)", line))]


def ntp_servers(cfg):
    if cfg.json:
        if cfg.platform in JSON_XE:
            return cfg.values(
                r"/ntp/[^/]*server/(?:vrf/)?(?:server-list/ip-address|ip/host-name|ipv6/host-name)$"
            )
        if cfg.platform == "junos":
            return cfg.values(r"/system/ntp/server/name(?:/data)?$")
        return cfg.values(r"/[^/]*ntp\b.*server.*/(?:ip-address|address|name|host)$")
    if cfg.platform == "fortigate":
        lines = section(cfg, "system ntp")
        found = forti_values(lines, "server")
        if not found and "set ntpsync enable" in lines:
            found = ["FortiGuard"]
        return found
    word = "s?ntp server" if cfg.cli in ("cbs", "aoss") else "ntp server"
    return [first(r) for r in cfg.rest(word)]


def log_servers(cfg):
    if cfg.json:
        if cfg.platform in JSON_XE:
            return cfg.values(
                r"/logging/host/(?:ipv6/)?[^/]*(?:ipv4-host|ipv6-host)[^/]*-list/(?:ipv4-host|ipv6-host)$"
            )
        if cfg.platform == "junos":
            return cfg.values(r"/system/syslog/host/name(?:/data)?$")
        return cfg.values(
            r"/[^/]*logging\b.*server.*/(?:ip-address|address|name|host)$"
        )
    if cfg.platform == "fortigate":
        found = []
        for _, lines in cfg.blocks(r"config log syslogd\d? setting$"):
            if "set status enable" in lines:
                found += forti_values(lines, "server")
        return found
    if cfg.cli == "nxos":
        return [first(r) for r in cfg.rest("logging server")]
    found = [first(r) for r in cfg.rest(r"logging (?:vrf \S+ )?host")]
    # "logging 192.0.2.1": other words after "logging" are settings, not servers.
    for r in cfg.rest("logging"):
        token = r.split()[0].strip('"')
        if address(token) or (
            cfg.cli in ("aoscx", "aoss") and re.fullmatch(r"[\w-]+(?:\.[\w-]+)+", token)
        ):
            found.append(host(token))
    return found


def dns_servers(cfg):
    if cfg.json:
        if cfg.platform in JSON_XE:
            return cfg.values(
                r"/ip/name-server/(?:no-vrf|vrf/server-ip-list)(?:-ordered)?$"
            )
        if cfg.platform == "junos":
            return cfg.values(r"/system/name-server/name(?:/data)?$")
        return cfg.values(r"/[^/]*dns\b.*server.*/(?:ip-address|address)$")
    if cfg.platform == "fortigate":
        lines = section(cfg, "system dns")
        return forti_values(lines, "primary") + forti_values(lines, "secondary")
    word = (
        "ip dns server-address"
        if cfg.cli in ("aoscx", "aoss")
        else "ip(?:v6)? name-server"
    )
    return [a for r in cfg.rest(word) for a in addresses(r)]


def servers(cfg, read, option):
    found = list(dict.fromkeys(host(v) for v in read(cfg) if v and v != REDACTED))
    wanted = option.get("values") or []
    missing = [v for v in wanted if host(v) not in found]
    allowed = {host(v) for v in wanted}
    extra = [v for v in found if v not in allowed] if option.get("only") else []
    if not found:
        if cfg.json and cfg.platform in SOFT:
            return unknown()
        return bad("None set." + (" Expected " + ", ".join(wanted) if wanted else ""))
    words = []
    if missing:
        words.append("Missing " + ", ".join(missing))
    if wanted and extra:
        words.append("Not in the baseline: " + ", ".join(extra))
    return bad(". ".join(words), found) if words else ok(", ".join(found), found)


# ------------------------------------------------------------ access


def inputs(cfg):
    """The protocols each group of remote lines accepts, None when it is not set."""
    if cfg.json:
        lines: dict[str, list | None] = {}
        for path, value, full in cfg.settings:
            m = re.match(r".*/line/vty\[\d+\]", full)
            if not m or not re.search(r"/line/vty/", path):
                continue
            lines.setdefault(m[0], None)
            t = re.search(r"/transport/input/(input|all|none)$", path)
            if t:
                word = json.loads(value) if t[1] == "input" else t[1]
                lines[m[0]] = [*(lines[m[0]] or []), word]
        return list(lines.values())
    found = []
    for _, body in cfg.blocks(r"line vty\b"):
        rest = [
            m[1].split() for b in body if (m := re.match(r"transport input (.+)", b))
        ]
        found.append(rest[0] if rest else None)
    return found


def vty(cfg):
    """The headings of the remote lines, as commands."""
    if not cfg.json:
        return [heading for heading, _ in cfg.blocks(r"line vty\b")]
    ranges: dict[str, dict] = {}
    for _, value, full in cfg.settings:
        m = re.match(r"(.*/line/vty\[\d+\])/(first|last)$", full)
        if m:
            ranges.setdefault(m[1], {})[m[2]] = value
    return [
        " ".join(["line vty", r["first"], *([r["last"]] if "last" in r else [])])
        for r in ranges.values()
        if "first" in r
    ]


def allowaccess(cfg):
    return {
        word
        for line in cfg.bare
        if line.startswith("set allowaccess ")
        for word in line.split()[2:]
    }


def ssh(cfg, option):
    if cfg.json:
        if cfg.platform in JSON_XE:
            version = cfg.values(r"/ip/ssh/(?:ssh-)?version$")
            if any(str(v) == "1" for v in version):
                return bad("SSH version 1 is set.")
            if version or any("ssh" in (i or ()) for i in inputs(cfg)):
                return ok("SSH version 2")
            return bad("SSH version 2 is not set.")
        if cfg.platform == "junos" and cfg.values(r"/system/services/ssh(?:/|$)"):
            return ok("On")
        return unknown()
    if cfg.cli == "ios":
        if cfg.has(r"ip ssh version 1$"):
            return bad("SSH version 1 is set.")
        if cfg.has(r"ip ssh version 2$") or any(
            "ssh" in (i or ()) for i in inputs(cfg)
        ):
            return ok("SSH version 2")
        return bad("SSH version 2 is not set.")
    if cfg.cli == "nxos":
        return bad("SSH is off.") if cfg.has("no feature ssh$") else ok("On")
    if cfg.cli == "eos":
        off = any("shutdown" in body for _, body in cfg.blocks("management ssh$"))
        return bad("SSH is shut down.") if off else ok("On")
    if cfg.cli == "cbs":
        return (
            ok("On") if cfg.has("ip ssh server$") else bad("ip ssh server is not set.")
        )
    if cfg.cli == "aoscx":
        return ok("On") if cfg.has("ssh server vrf") else bad("No SSH server is set.")
    if cfg.cli == "aoss":
        return bad("SSH is off.") if cfg.has("no ip ssh$") else ok("On")
    if cfg.cli == "fortigate":
        return (
            ok("On") if "ssh" in allowaccess(cfg) else bad("No interface accepts SSH.")
        )
    return skip()


def telnet(cfg, option):
    if cfg.cli == "ios" and (not cfg.json or cfg.platform in JSON_XE):
        lines = inputs(cfg)
        if not lines:
            return unknown("The backup has no remote lines (line vty).")
        if any(i and {"telnet", "all"} & set(i) for i in lines):
            return bad("The remote lines accept Telnet.")
        if any(i is None for i in lines):
            return bad(
                "transport input is not set on every remote line, so the default of the release decides."
            )
        return ok("Off")
    if cfg.json:
        if cfg.platform == "junos" and cfg.values(r"/system/services/telnet(?:/|$)"):
            return bad("Telnet is on.")
        return unknown()
    if cfg.cli == "eos":
        on = any("no shutdown" in body for _, body in cfg.blocks("management telnet$"))
    elif cfg.cli == "aoss":
        # On unless the configuration turns it off.
        on = not cfg.has("no telnet-server")
    elif cfg.cli == "fortigate":
        on = "telnet" in allowaccess(cfg)
    else:
        words = {
            "nxos": r"(?:feature telnet|telnet server enable)$",
            "cbs": "ip telnet server$",
            "aoscx": "telnet server vrf",
        }
        if cfg.cli not in words:
            return skip()
        on = cfg.has(words[cfg.cli])
    return bad("Telnet is on.") if on else ok("Off")


def http(cfg, option):
    if cfg.json:
        if cfg.platform in JSON_XE:
            found = cfg.values(r"/ip/http/server$")
            if not found:
                return unknown()
            return bad("HTTP is on.") if True in found else ok("Off")
        if cfg.platform == "junos" and cfg.values(
            r"/system/services/web-management/http(?:/|$)"
        ):
            return bad("HTTP is on.")
        return unknown()
    if cfg.cli in ("ios", "cbs"):
        if cfg.has("ip http server$"):
            return bad("HTTP is on.")
        return ok("Off") if cfg.has("no ip http server$") else unknown()
    if cfg.cli == "nxos":
        return bad("NX-API accepts HTTP.") if cfg.has("nxapi http port") else ok("Off")
    if cfg.cli == "eos":
        for _, body in cfg.blocks("management api http-commands$"):
            if any(re.match(r"protocol http(?: port \d+)?$", b) for b in body):
                return bad("The API accepts HTTP.")
        return ok("Off")
    if cfg.cli == "aoss":
        off = cfg.has(r"no web-management(?: plaintext)?$")
        return ok("Off") if off else bad("The web page accepts HTTP.")
    if cfg.cli == "fortigate":
        if "http" in allowaccess(cfg):
            return bad("An interface accepts HTTP.")
        return ok("Off")
    return skip()


def timeout(cfg, option):
    """Every remote line in minutes. 0 means never, None that it is not set."""
    limit = option.get("minutes") or 15
    default = None
    found: list = []
    if cfg.json:
        if cfg.platform not in JSON_XE:
            return unknown()
        default = 10
        lines: dict[str, dict] = {}
        for path, value, full in cfg.settings:
            m = re.match(r".*/line/vty\[\d+\]", full)
            if m:
                entry = lines.setdefault(m[0], {})
                t = re.search(r"/exec-timeout/(minutes|seconds)$", path)
                if t:
                    entry[t[1]] = json.loads(value)
        found = [
            e.get("minutes", 0) + e.get("seconds", 0) / 60 if e else None
            for e in lines.values()
        ]
    elif cfg.cli in ("ios", "nxos", "cbs"):
        default = None if cfg.cli == "nxos" else 10
        for _, body in cfg.blocks(r"line (?:vty|ssh|telnet)\b"):
            times = [
                m for b in body if (m := re.match(r"exec-timeout (\d+)(?: (\d+))?", b))
            ]
            found.append(
                int(times[0][1]) + int(times[0][2] or 0) / 60 if times else None
            )
    elif cfg.cli == "eos":
        default = 0
        for _, body in cfg.blocks("management ssh$"):
            found += [
                int(m[1]) for b in body if (m := re.match(r"idle-timeout (\d+)", b))
            ]
    elif cfg.cli == "aoscx":
        default = 30
        found = [
            int(r.split()[0]) for r in cfg.rest("session-timeout") if r[0].isdigit()
        ]
        for _, body in cfg.blocks("cli-session$"):
            found += [int(m[1]) for b in body if (m := re.match(r"timeout (\d+)", b))]
    elif cfg.cli == "aoss":
        default = 0
        found = [
            int(r.split()[0]) / 60
            for r in cfg.rest("console idle-timeout")
            if r[0].isdigit()
        ]
    elif cfg.cli == "fortigate":
        default = 5
        found = [int(v) for v in forti_values(cfg.bare, "admintimeout") if v.isdigit()]
    else:
        return skip()
    times = [default if v is None else v for v in found or [None]]
    if any(v is None for v in times):
        return bad("No idle time is set.")
    if any(v == 0 for v in times):
        return bad("Idle sessions are never closed.")
    longest = max(times)
    words = f"After {longest:g} minutes"
    if longest > limit:
        return bad(f"{words}. The baseline allows {limit}.", [longest])
    return ok(words, [longest])


def flat(text):
    return " ".join(text.lower().split())


def banner(cfg, option):
    body: list[str] = []
    if cfg.json:
        if cfg.platform in JSON_XE:
            body = cfg.values(r"/banner/(?:login|motd)/banner$")
        elif cfg.platform == "junos":
            body = cfg.values(r"/system/login/message(?:/data)?$")
        else:
            return unknown()
    elif cfg.cli == "fortigate":
        if "set pre-login-banner enable" not in cfg.bare:
            return bad("The pre-login banner is off.")
        if option.get("text"):
            return unknown("The banner is on. Its text is not in the backup.")
        return ok("On")
    else:
        mark = None
        for line in cfg.bare:
            if mark:
                body.append(line)
                if line.endswith(mark):
                    mark = None
                continue
            m = re.match(r"banner (?:motd|login)\b\s*(.*)", line)
            if m:
                body.append(m[1])
                # EOS ends the text with EOF. Others repeat the first mark.
                mark = m[1][:2] if m[1].startswith("^") else m[1][:1]
                if cfg.cli == "eos" or not mark:
                    mark = "EOF"
                elif len(m[1]) > len(mark) and m[1].endswith(mark):
                    mark = None
    if not body:
        return bad("No login banner is set.")
    wanted = option.get("text")
    if wanted and flat(wanted) not in flat(" ".join(map(str, body))):
        if any(REDACTED in str(line) for line in body):
            return unknown(
                "Part of the banner is not stored because it names a password or key."
            )
        return bad("The banner does not contain the baseline's text.")
    return ok("Set")


# ------------------------------------------------------------ SNMP and LLDP


def snmp_community(cfg, option):
    words = "SNMP v1 or v2c communities are set."
    if cfg.json:
        if cfg.values(r"/(?:snmp-server/[^/]*community|snmp/community)[^/]*(?:/|$)"):
            return bad(words)
        if cfg.platform in JSON_XE or cfg.platform == "junos":
            return ok("None")
        return bad(words) if cfg.values(r"/community") else unknown()
    if cfg.has(r"snmp-server snmpv3-only$|snmpv3 only$"):
        return ok("Only SNMPv3 is accepted")
    if cfg.cli == "fortigate":
        blocks = cfg.blocks(r"config system snmp community\b")
        if any(b.startswith("edit ") for _, body in blocks for b in body):
            return bad(words)
        # Before the heading was kept, a numbered entry followed a redacted line.
        old = any(
            a == REDACTED and re.match(r"edit \d+$", b)
            for a, b in zip(cfg.bare, cfg.bare[1:], strict=False)
        )
        return unknown() if old else ok("None")
    if cfg.has("snmp-server community "):
        return bad(words)
    if cfg.unlabelled():
        return unknown("The backup is too old to show it. Take a new one.")
    return ok("None")


def snmpv3(cfg, option):
    missing = "SNMPv3 with encryption is not set up."
    if cfg.json:
        if cfg.platform in JSON_XE:
            levels = cfg.values(r"/snmp-server/[^/]*group/.*security-level$")
            return ok("On") if "priv" in levels else bad(missing)
        if cfg.platform == "junos":
            return ok("On") if cfg.values("/snmp/v3/") else bad(missing)
        return unknown()
    if cfg.cli in ("ios", "eos", "cbs"):
        on = cfg.has(r"snmp-server group \S+ v3 priv\b")
    elif cfg.cli == "nxos":
        if not cfg.has("snmp-server globalEnforcePriv$"):
            return bad("Encryption is not enforced for every SNMPv3 user.")
        on = True
    elif cfg.cli == "aoscx":
        on = cfg.has(r"snmpv3 user\b") and not cfg.has(r"snmpv3 security-level auth$")
    elif cfg.cli == "aoss":
        on = cfg.has(r"snmpv3 (?:enable|only)$")
    elif cfg.cli == "fortigate":
        on = "set security-level auth-priv" in cfg.bare
    else:
        return skip()
    return ok("On") if on else bad(missing)


def lldp(cfg, option):
    if cfg.json:
        if cfg.platform in JSON_XE:
            on = bool(cfg.values(r"/[^/]*lldp/run$"))
            return ok("On") if on else bad("LLDP is off.")
        if cfg.platform == "junos":
            on = bool(cfg.values("/protocols/lldp/"))
            return ok("On") if on else bad("LLDP is off.")
        found = cfg.values(r"/[^/]*lldp/(?:config/)?enabled?$")
        if not found:
            return unknown()
        return ok("On") if True in found else bad("LLDP is off.")
    if cfg.cli in ("ios", "nxos"):
        on = cfg.has("lldp run$" if cfg.cli == "ios" else "feature lldp$")
    elif cfg.cli in ("eos", "cbs", "aoss", "aoscx"):
        # On unless the configuration turns it off.
        on = not cfg.has(r"no lldp(?: run| enable)?$")
    else:
        return skip()
    return ok("On") if on else bad("LLDP is off.")


CHECKS = {
    "ntp": lambda c, o: servers(c, ntp_servers, o),
    "logging": lambda c, o: servers(c, log_servers, o),
    "dns": lambda c, o: servers(c, dns_servers, o),
    "ssh": ssh,
    "telnet": telnet,
    "http": http,
    "timeout": timeout,
    "banner": banner,
    "snmp_community": snmp_community,
    "snmpv3": snmpv3,
    "lldp": lldp,
}


# ------------------------------------------------------------ own lines


def like(pattern, line):
    """Whether a line matches text in which * stands for anything. Linear, so no
    pattern can stall the worker."""
    parts = pattern.split("*")
    if len(parts) == 1:
        return pattern == line
    head, *middle, tail = parts
    if not line.startswith(head) or len(line) < len(head) + len(tail):
        return False
    at, end = len(head), len(line) - len(tail)
    if tail and not line.endswith(tail):
        return False
    for part in middle:
        found = line.find(part, at, end)
        if found < 0:
            return False
        at = found + len(part)
    return True


def squeeze(line):
    return " ".join(line.split())


def line_id(rule):
    """The same rule keeps its accepted exceptions when others around it change."""
    core = [rule["mode"], rule.get("under") or "", rule["text"]]
    core.append(sorted(rule.get("platforms") or []))
    return "line-" + hashlib.sha256(json.dumps(core).encode()).hexdigest()[:12]


def line_name(rule):
    words = ("Has “" if rule["mode"] == "require" else "Does not have “") + rule["text"]
    return words + "”" + (f" under “{rule['under']}”" if rule.get("under") else "")


def own_line(cfg, readable, rule):
    if rule.get("platforms") and cfg.platform not in rule["platforms"]:
        return skip()
    require = rule["mode"] == "require"
    text, under = squeeze(rule["text"]), squeeze(rule.get("under") or "")
    if not under:
        hits = [s for line in readable if like(text, s := squeeze(line))]
        if require:
            return ok("Found") if hits else bad("The line is missing.")
        return bad("Found: " + shorten(hits), hits[:20]) if hits else ok("Not found")
    if cfg.json:
        return skip("“Under” works with command lines, which this platform has not.")
    wrong, seen = [], 0
    for heading, body in blocks_like(cfg, under):
        seen += 1
        if any(like(text, squeeze(b)) for b in body) != require:
            wrong.append(heading)
    if not seen:
        return skip(f"Nothing matches “{under}”.")
    if wrong:
        return bad(
            ("Missing under " if require else "Found under ") + shorten(wrong),
            wrong[:20],
        )
    return ok(f"{seen} checked")


def blocks_like(cfg, under):
    """Top level blocks whose heading matches, read once for the whole file."""
    heading, body = None, []
    for line in cfg.lines:
        if line[:1] in (" ", "\t"):
            body.append(line)
            continue
        if heading is not None:
            yield heading, body
        heading, body = (
            (squeeze(line), []) if like(under, squeeze(line)) else (None, [])
        )
    if heading is not None:
        yield heading, body


def shorten(items, most=4):
    shown = ", ".join(items[:most])
    return shown + (f" and {len(items) - most} more" if len(items) > most else "")


# ------------------------------------------------------------ lines that fix it


def fix(cfg, key, option, found):
    """Lines that would make a check pass, for reviewing and pasting. Empty when the
    right lines depend on something the backup does not show."""
    kind = cfg.cli
    if cfg.json and cfg.platform not in JSON_XE:
        return []
    missing = [v for v in option.get("values") or [] if host(v) not in found]
    log = {"nxos": "logging server", "aoscx": "logging", "aoss": "logging"}
    if key == "ntp" and kind in ("ios", "nxos", "eos", "aoscx"):
        return [f"ntp server {v}" for v in missing]
    if key == "logging" and kind in ("ios", "nxos", "eos", "cbs", "aoscx", "aoss"):
        return [f"{log.get(kind, 'logging host')} {v}" for v in missing]
    if key == "dns" and kind in ("ios", "nxos", "eos", "cbs", "aoscx"):
        word = "ip dns server-address" if kind == "aoscx" else "ip name-server"
        return [f"{word} {v}" for v in missing if address(v)]
    if key == "timeout" and kind in ("ios", "nxos", "eos"):
        minutes = option.get("minutes") or 15
        if kind == "eos":
            return ["management ssh", f"   idle-timeout {minutes}"]
        if kind == "nxos":
            return ["line vty", f"  exec-timeout {minutes}"]
        return [x for h in vty(cfg) for x in (h, f" exec-timeout {minutes} 0")]
    if key == "telnet" and kind == "ios":
        return [x for h in vty(cfg) for x in (h, " transport input ssh")]
    fixed = {
        ("telnet", "nxos"): ["no feature telnet"],
        ("telnet", "eos"): ["management telnet", "   shutdown"],
        ("telnet", "cbs"): ["no ip telnet server"],
        ("telnet", "aoss"): ["no telnet-server"],
        ("http", "ios"): ["no ip http server"],
        ("http", "cbs"): ["no ip http server"],
        ("http", "aoss"): ["no web-management plaintext"],
        ("ssh", "ios"): ["ip ssh version 2"],
        ("ssh", "cbs"): ["ip ssh server"],
        ("snmpv3", "nxos"): ["snmp-server globalEnforcePriv"],
        ("lldp", "ios"): ["lldp run"],
        ("lldp", "nxos"): ["feature lldp"],
        ("lldp", "eos"): ["lldp run"],
        ("lldp", "cbs"): ["lldp run"],
        ("lldp", "aoss"): ["lldp run"],
        ("lldp", "aoscx"): ["lldp"],
    }
    return fixed.get((key, kind), [])


def turned(line):
    return line[3:] if line.startswith("no ") else "no " + line


def fix_line(cfg, rule, found):
    if cfg.json:
        return []
    text, require = squeeze(rule["text"]), rule["mode"] == "require"
    if require and "*" in text:
        return []
    if not rule.get("under"):
        return [text] if require else [turned(line) for line in found]
    # Forbidden text with * needs the real line, which only the device page shows.
    if not require and "*" in text:
        return []
    return [x for h in found for x in (h, " " + (text if require else turned(text)))]


# ------------------------------------------------------------ one device


def evaluate(platform, text, readable, baselines):
    """Outcomes of every check of every baseline that applies to a device."""
    cfg = Config(platform, text)
    out = []
    for b in baselines:
        for key, option in b["checks"].items():
            if key not in CHECKS:
                continue
            state, words, found = CHECKS[key](cfg, option)
            out.append(
                {
                    "baseline": b["id"],
                    "key": key,
                    "name": CATALOG[key][0],
                    "state": state,
                    "words": words,
                    "fix": fix(cfg, key, option, found) if state == "fail" else [],
                }
            )
        for rule in b["lines"]:
            state, words, found = own_line(cfg, readable, rule)
            out.append(
                {
                    "baseline": b["id"],
                    "key": line_id(rule),
                    "name": rule.get("name") or line_name(rule),
                    "state": state,
                    "words": words,
                    "fix": fix_line(cfg, rule, found) if state == "fail" else [],
                }
            )
    return out


def suggest(platform, text):
    """The checks a device passes today, with its own values: a start for a baseline."""
    cfg = Config(platform, text)
    out = {}
    for key, check in CHECKS.items():
        state, _, found = check(cfg, {"minutes": 10**6})
        if state != "pass":
            continue
        option: dict = {}
        if CATALOG[key][2] == "servers":
            option = {"values": found[:20], "only": False}
        elif key == "timeout":
            option = {"minutes": max(1, int(-(-found[0] // 1)))}
        out[key] = option
    return out
