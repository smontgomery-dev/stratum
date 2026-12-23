"""Sign-in logs of RADIUS servers and switches, read into one shape.

A RADIUS server sends its log to the site connector as syslog (radius_auth.py routes
the lines of registered servers here). A line becomes one of:

- ``auth``: a sign-in that passed or failed, with the user, the device (MAC), the
  switch or access point and its port, the method, and for a failure the reason;
- ``accounting``: a session start, update or stop, in the shape the connector's own
  accounting records have (radius_collector.record), for servers that log
  accounting but cannot forward it;
- ``outage``: a switch saying a RADIUS server stopped or started answering.

Formats, told apart per line:

| Server | What is read |
|---|---|
| Cisco ISE | CISE_Passed_Authentications, CISE_Failed_Attempts, CISE_RADIUS_Accounting, with long messages put together from their parts |
| Aruba ClearPass | Session and Insight logs exported as "Standard" key=value pairs |
| FreeRADIUS | "Login OK" and "Login incorrect" lines of ``radiusd`` (``auth = yes``) |
| Microsoft NPS | Events 6272, 6273, 6274 and 6278 as a log forwarder sends them, as text or JSON |
| Cisco IOS and IOS XE switches | DOT1X, MAB, AUTHMGR and SESSION_MGR results, RADIUS server dead and alive |

Every failure is put into one of a few plain reasons (REASONS). Passwords are never
read: FreeRADIUS can be told to log them, and what follows the user name there is cut.
"""

from __future__ import annotations

import calendar
import json
import re
import time

from radius_collector import mac as mac_text

KINDS = {
    "ise": "Cisco ISE",
    "clearpass": "Aruba ClearPass",
    "nps": "Microsoft NPS",
    "freeradius": "FreeRADIUS",
    "packetfence": "PacketFence",
    "other": "Another RADIUS server",
}

# reason: (what happened, what it means, what to look at). Shown as they are.
REASONS = {
    "credentials": (
        "Wrong user name or password",
        "The server knows the account but the password did not match, or the name was mistyped.",
        "Ask the user to sign in again. Many in a row from one device usually mean a saved old password.",
    ),
    "unknown_user": (
        "User not known",
        "The server found no account with this name.",
        "Check the spelling and domain, and that the server looks in the right directory.",
    ),
    "unknown_device": (
        "Device not known",
        "The device signed in with its MAC address, and that address is not on the server's list.",
        "Add the MAC address to the server if the device belongs here.",
    ),
    "password_expired": (
        "Password expired",
        "The password is past its time or must be changed before the next sign-in.",
        "The user sets a new password, then joins again.",
    ),
    "account_locked": (
        "Account locked",
        "Too many wrong passwords locked the account.",
        "Unlock it in the directory, and look for a device that keeps trying an old password.",
    ),
    "account_disabled": (
        "Account disabled or expired",
        "The account exists but may not sign in.",
        "Enable it in the directory if the person should have access.",
    ),
    "cert_expired": (
        "The device's certificate has expired",
        "The device showed a certificate that is past its end date.",
        "Renew the certificate on the device.",
    ),
    "cert_untrusted": (
        "The device's certificate is not trusted",
        "The server does not know who issued the device's certificate, or it was revoked.",
        "Check which certificate the device uses and that its issuer is trusted on the server.",
    ),
    "server_cert": (
        "The device does not trust the RADIUS server",
        "The device ended the sign-in when it saw the server's certificate.",
        "Check the server's certificate (see RADIUS servers and certificates) and that devices trust its issuer.",
    ),
    "eap_timeout": (
        "The device stopped answering",
        "The sign-in started and the device did not finish it.",
        "Often a weak wireless signal, a device going to sleep, or a prompt the user did not answer.",
    ),
    "method": (
        "Sign-in method not allowed",
        "The device asked for a way of signing in that the server does not allow here.",
        "Compare the device's 802.1X settings with the methods the policy allows.",
    ),
    "policy": (
        "Denied by policy",
        "The name and password were right, but no rule gives this user or device access here.",
        "Check group membership and the rule that should match on the server.",
    ),
    "unknown_nas": (
        "Switch or access point not known to the server",
        "The request came from a network device the RADIUS server has no entry for.",
        "Add the switch, controller or access point as a client on the RADIUS server.",
    ),
    "bad_secret": (
        "Shared secret does not match",
        "The network device and the RADIUS server use different shared secrets.",
        "Enter the same secret on both.",
    ),
    "directory": (
        "Directory not reachable",
        "The RADIUS server could not ask Active Directory or LDAP.",
        "Check the server's connection to its domain controllers.",
    ),
    "server_down": (
        "RADIUS server did not answer",
        "The switch got no answer from any RADIUS server.",
        "See RADIUS servers and certificates for which server stopped answering.",
    ),
    "tls": (
        "Secure connection could not be set up",
        "The encrypted part of the sign-in failed before a name or password was checked.",
        "Often a certificate or TLS version the device and the server do not agree on.",
    ),
    "other": (
        "Rejected for another reason",
        "The server rejected the sign-in and gave a reason Stratum does not know.",
        "The server's own text is shown with each sign-in.",
    ),
}

# The first that fits wins, so the order matters: a wrong password that Active
# Directory reported is not a directory outage.
_RULES = [
    (k, re.compile(p, re.IGNORECASE))
    for k, p in (
        (
            "server_cert",
            (r"client rejected the .{0,30}certificate|rejected the ise local.certificate|"
            r"treating as a rejection by the client|client.{0,20}(?:alert|sent).{0,40}"
            r"(?:unknown.ca|bad.certificate|certificate.unknown|access.denied)"),
        ),
        (
            "cert_expired",
            r"expired certificate|certificate.{0,60}(?:has |is )?expired|certificate.{0,30}not yet valid",
        ),
        (
            "cert_untrusted",
            (r"unknown ca\b|unknown.ca in the client|authority that is not trusted|not trusted|untrusted|"
            r"certificate.{0,40}revoked|revocation|unable to (?:get|verify).{0,30}(?:issuer|certificate)"),
        ),
        ("account_locked", r"locked out|account.{0,20}locked|lockout"),
        (
            "password_expired",
            (r"password.{0,40}expired|expired password|must change.{0,20}password|"
            r"change.{0,10}password|E=64[89]"),
        ),
        (
            "account_disabled",
            r"account.{0,30}(?:disabled|expired|not active)|disabled account|user is disabled|E=647|E=646",
        ),
        (
            "credentials",
            (r"wrong password|incorrect password|invalid password|bad password|password mismatch|"
            r"password.{0,40}(?:incorrect|mismatch|wrong|invalid|did not match)|credentials mismatch|"
            r"invalid credentials|ms-?chap2?-response is incorrect|E=691|cred(?:ential)?s? fail|"
            r"user authentication failed|authentication failure$"),
        ),
        (
            "unknown_user",
            (r"subject not found|user not found|no such user|unknown user|user.{0,20}unknown|"
            r"account does not exist|does not exist|not found in.{0,60}(?:identity|store|directory|database)|"
            r"no matching entry|invalid user"),
        ),
        (
            "unknown_device",
            (r"endpoint not found|unknown (?:mac|endpoint|device)|mac.{0,30}not (?:found|known|registered)|"
            r"host lookup.{0,20}fail"),
        ),
        (
            "eap_timeout",
            (r"stopped responding|abandoned eap|eap session timed out|did not complete eap|"
            r"supplicant.{0,40}(?:timeout|timed out|not respond)|no.response|request timed out|"
            r"eap.{0,10}timeout|client.{0,20}timed out|^timeout$"),
        ),
        (
            "method",
            (r"failed to negotiate eap|eap.{0,10}type.{0,40}(?:cannot be processed|not (?:enabled|allowed|supported|configured))|"
            r"authentication method that is not enabled|protocol.{0,30}not allowed|allowed protocols|"
            r"no (?:allowed|common) eap|eap.?nak|unsupported.{0,20}(?:eap|method)"),
        ),
        (
            "unknown_nas",
            (r"could not locate network device|unknown (?:nas|client|radius client)|"
            r"network device.{0,30}not (?:found|known)|aaa client.{0,20}not|invalid radius client|"
            r"request from unknown client"),
        ),
        (
            "bad_secret",
            (r"shared secret|message.authenticator.{0,40}(?:invalid|incorrect|missing|mismatch)|"
            r"invalid message.authenticator|authenticator.{0,20}(?:invalid|incorrect)"),
        ),
        (
            "policy",
            (r"rejected per authorization|authorization profile|did not match any|denied by policy|"
            r"access denied|deny.?access|dial-in properties|not (?:match|allowed by).{0,40}(?:policy|rule)|"
            r"vlan failure|authorization fail|failed to classify|time.of.day|not authorized"),
        ),
        (
            "directory",
            (r"active directory.{0,80}(?:unavailable|not reachable|unreachable|down|operation failed|not joined)|"
            r"domain controller|no logon servers|ldap.{0,60}(?:unreachable|timeout|timed out|failed|error|down)|"
            r"identity store.{0,40}(?:unavailable|failed|error)|failed to contact authsource|"
            r"authentication source (?:timed out|error)|rpc.{0,30}(?:fail|unavailable)|winbind"),
        ),
        ("server_down", r"aaa server down|server.{0,10}(?:dead|down|unreachable)|no active radius"),
        ("tls", r"\bssl\b|\btls\b|handshake|cipher|common algorithm|eap-?(?:tls|peap|ttls).{0,20}fail"),
    )
]  # fmt: skip
# Aruba ClearPass names a failure by number (Common.Error-Code).
_CLEARPASS = {
    201: "unknown_user",
    202: "credentials",
    203: "directory",
    204: "policy",
    206: "policy",
    215: "tls",
    216: "credentials",
    218: "directory",
    221: "directory",
    225: "account_disabled",
    226: "account_disabled",
    9002: "eap_timeout",
}
# Microsoft NPS reason codes whose text does not say enough by itself.
_NPS = {
    8: "unknown_user",
    16: "credentials",
    22: "method",
    23: "tls",
    33: "password_expired",
    34: "account_disabled",
    36: "account_locked",
    48: "policy",
    49: "policy",
    65: "policy",
    66: "method",
    265: "cert_untrusted",
}


def reason(text: str, method: str = "") -> str:
    """One of REASONS for what a server said about a failure."""
    found = "other"
    for name, rule in _RULES:
        if rule.search(text or ""):
            found = name
            break
    # A device that signs in with its MAC address has no password to get wrong.
    if method == "mab" and found in ("credentials", "unknown_user"):
        return "unknown_device"
    return found


def who(user: str) -> str:
    """A user name for comparing: lower case, without DOMAIN\\ or @realm."""
    name = (user or "").strip().lower()
    if "\\" in name:
        name = name.rsplit("\\", 1)[1]
    if "@" in name and not name.startswith("host/"):
        name = name.split("@", 1)[0]
    return name[:128]


def person(user: str, mac: str = "") -> bool:
    """Whether a name is a person's: not a computer account, a MAC address or the
    placeholder a device shows before the encrypted part of a sign-in."""
    name = who(user)
    if not name or name.endswith("$") or name.startswith(("host/", "anonymous")):
        return False
    return mac_text(name) is None


def named(user: str) -> dict:
    """A user name in the parts a person reads: "CORP\\dana" and "dana@corp.example" are
    both dana, and a computer is called by its own name. account says what signed in:
    user, computer, mac (a device with its MAC address), hidden or none."""
    text = (user or "").strip()
    name, realm, account = text, "", "user"
    if not text:
        account = "none"
    elif mac_text(who(text)):
        name, account = "", "mac"
    else:
        if "\\" in name:
            realm, name = name.rsplit("\\", 1)
        elif "@" in name:
            name, realm = name.split("@", 1)
        if name.lower().startswith("host/"):
            name, account = name[5:], "computer"
        elif name.endswith("$"):
            name, account = name[:-1], "computer"
        elif name.lower().startswith("anonymous") or not name:
            name, account = "", "hidden"
    return {"name": name, "realm": realm, "account": account}


def clean(value, limit=120) -> str:
    text = "".join(c for c in str(value or "") if c.isprintable())
    return text.strip()[:limit]


def _ip(value) -> str:
    text = clean(value, 45)
    return (
        text
        if re.fullmatch(r"\d{1,3}(?:\.\d{1,3}){3}|[0-9a-fA-F:]{3,39}", text)
        else ""
    )


def _method(*hints) -> str:
    text = " ".join(str(h or "") for h in hints).lower()
    if "mab" in text or "lookup" in text or "mac-auth" in text or "mac auth" in text:
        return "mab"
    if "web" in text or "guest" in text or "captive" in text:
        return "web"
    if re.search(r"dot1x|802\.1x|eap|peap|tls|mschap|ttls|fast|x509", text):
        return "dot1x"
    return ""


def _event(origin, passed, **fields) -> dict:
    out = {
        "type": "auth",
        "origin": origin,
        "outcome": "passed" if passed else "failed",
    }
    out.update({k: v for k, v in fields.items() if v not in (None, "")})
    mac = mac_text(out.get("mac", "")) if out.get("mac") else None
    out["mac"] = mac or ""
    if passed:
        out.pop("reason", None)
    else:
        out.setdefault("reason", reason(out.get("detail", ""), out.get("method", "")))
    return out


# ---------------------------------------------------------------- Cisco ISE

_ISE = re.compile(
    r"(?:^|\s)(?P<host>\S+) (?P<category>CISE_[A-Za-z_]+) (?P<id>\d{6,12}) (?P<total>\d{1,3}) "
    r"(?P<part>\d{1,3}) (?P<body>.*)$",
    re.DOTALL,
)
_ISE_SPLIT = re.compile(r"(?<!\\),\s*")
# ISE writes a comma, an equals sign and a backslash inside a value with a backslash.
_ISE_ESCAPED = re.compile(r"\\([,=\\])")
ISE_PARTS = 2000  # messages kept while their other parts are on the way
_STATUS = {"start": "start", "stop": "stop", "interim-update": "update", "interim": "update",
           "alive": "update", "accounting-on": "on", "accounting-off": "off"}  # fmt: skip


class Assembler:
    """Puts ISE messages together that arrive in parts. One per hub process: a part
    that arrives after a restart finds no beginning and is dropped."""

    def __init__(self):
        self.parts: dict = {}

    def add(self, source, match, scope=None) -> tuple[str, str, str] | None:
        """(host, category, whole text) once every part is here. scope is whose
        line it is (tenant and site): two organizations can have a server at the same
        private address, and their parts must never be joined."""
        total, part = int(match["total"]), int(match["part"])
        if total <= 1:
            return match["host"], match["category"], match["body"]
        key = (scope, source, match["category"], match["id"])
        held = self.parts.setdefault(key, {})
        held[part] = match["body"]
        if len(held) < total:
            while len(self.parts) > ISE_PARTS:
                self.parts.pop(next(iter(self.parts)))
            return None
        del self.parts[key]
        return match["host"], match["category"], " ".join(held[i] for i in sorted(held))


def _pairs(body: str) -> dict:
    """ISE's "Name=value, Name=value". The first of a name counts; cisco-av-pair
    values are folded in under their own names."""
    found: dict = {}
    for item in _ISE_SPLIT.split(body):
        name, mark, value = item.partition("=")
        if not mark:
            continue
        name, value = (
            name.strip(),
            _ISE_ESCAPED.sub(r"\1", value.strip()),
        )
        if name.lower() == "cisco-av-pair":
            name, mark, value = value.partition("=")
            if not mark:
                continue
            name = "av:" + name.strip().lower()
        found.setdefault(name, value)
    return found


def _ise(source, match, assembler, scope=None) -> dict | None:
    whole = assembler.add(source, match, scope)
    if whole is None:
        return None
    host, category, body = whole
    p = _pairs(body)
    user = clean(p.get("UserName") or p.get("User-Name"), 128)
    mac = p.get("Calling-Station-ID") or p.get("EndPointMACAddress") or ""
    nas = _ip(p.get("NAS-IP-Address") or p.get("Device IP Address"))
    port = clean(p.get("NAS-Port-Id") or p.get("NAS-Port"), 80)
    method = _method(
        p.get("av:method"), p.get("AuthenticationMethod"), p.get("EapAuthentication"),
        p.get("EapTunnel"), p.get("Service-Type"),
    )  # fmt: skip
    if category == "CISE_RADIUS_Accounting":
        kind = _STATUS.get((p.get("Acct-Status-Type") or "").lower())
        session = clean(p.get("Acct-Session-Id"), 96)
        if kind is None or (not session and kind not in ("on", "off")):
            return None
        called = p.get("Called-Station-ID") or ""
        station, _, ssid = called.partition(":")
        record = {
            "type": "accounting",
            "kind": kind,
            "user": user,
            "mac": mac_text(mac) or "",
            "ip": _ip(p.get("Framed-IP-Address")),
            "nas": nas,
            "nas_name": clean(p.get("NetworkDeviceName"), 80),
            "port": port,
            "medium": _medium(p.get("NAS-Port-Type")),
            "session": session,
            "seconds": _int(p.get("Acct-Session-Time")),
            "rx": _int(p.get("Acct-Input-Octets")),
            "tx": _int(p.get("Acct-Output-Octets")),
            "cause": clean(p.get("Acct-Terminate-Cause"), 40),
            "ap": mac_text(station) or "",
            "ssid": clean(ssid or p.get("av:cisco-wlan-ssid"), 64),
            "vlan": clean(p.get("av:vlan-id"), 32),
            "method": method,
        }
        return {k: v for k, v in record.items() if v not in (None, "")}
    if category not in ("CISE_Passed_Authentications", "CISE_Failed_Attempts"):
        return None
    if p.get("Protocol", "Radius").lower() != "radius":
        return None  # TACACS+ device administration is another matter
    passed = category == "CISE_Passed_Authentications"
    detail = clean(p.get("FailureReason"), 200)
    protocol = " / ".join(
        v for v in (p.get("EapTunnel"), p.get("EapAuthentication")) if v
    ) or clean(p.get("AuthenticationMethod"), 40)
    event = _event(
        "ise",
        passed,
        user=user,
        mac=mac,
        ip=_ip(p.get("Framed-IP-Address")),
        nas=nas,
        nas_name=clean(p.get("NetworkDeviceName"), 80),
        port=port,
        method=method,
        protocol=clean(protocol, 60),
        detail=detail,
        policy=clean(
            p.get("AuthorizationPolicyMatchedRule")
            or p.get("SelectedAuthorizationProfiles"),
            80,
        ),
        server=clean(host, 80),
    )
    days = p.get("Days to Expiry")
    subject = p.get("Subject - Common Name") or ""
    if passed and subject and _WHOLE.fullmatch(days or ""):
        event["certificate"] = {
            "subject": clean(subject, 120),
            "issuer": clean(p.get("Issuer - Common Name"), 120),
            "serial": clean(p.get("Serial Number"), 64).replace(" ", "").lower(),
            "days": int(days or 0),
        }
    return event


# A log line is whatever its sender wrote. str.isdigit also says yes to "²", which int
# refuses, so numbers are matched as plain digits before they are read.
_WHOLE = re.compile(r"\s*-?[0-9]{1,6}\s*")


def _int(value) -> int | None:
    text = str(value or "").strip()
    return int(text) if re.fullmatch(r"[0-9]{1,18}", text) else None


def _medium(value) -> int | None:
    text = str(value or "").lower()
    if _int(text) is not None:
        return _int(text)
    if "802.11" in text or "wireless" in text:
        return 19
    if "ethernet" in text:
        return 15
    if "virtual" in text:
        return 5
    return None


# ---------------------------------------------------------------- ClearPass

_CP_KEY = re.compile(r"(?:^|(?<=[,\s]))([A-Z][A-Za-z]+\.[A-Za-z0-9_:-]+)=")


def _clearpass(text: str) -> dict | None:
    marks = list(_CP_KEY.finditer(text))
    if len(marks) < 3:
        return None
    p: dict = {}
    for i, m in enumerate(marks):
        end = marks[i + 1].start() if i + 1 < len(marks) else len(text)
        p.setdefault(m[1], text[m.end() : end].strip().rstrip(","))
    status = (p.get("Common.Login-Status") or "").upper()
    kind = _STATUS.get((p.get("RADIUS.Acct-Status-Type") or "").lower())
    user = clean(p.get("Common.Username") or p.get("RADIUS.Acct-Username"), 128)
    mac = (
        p.get("Common.Host-MAC-Address")
        or p.get("RADIUS.Acct-Calling-Station-Id")
        or ""
    )
    nas = _ip(p.get("Common.NAS-IP-Address") or p.get("RADIUS.Acct-NAS-IP-Address"))
    port = clean(p.get("Common.NAS-Port") or p.get("RADIUS.Acct-NAS-Port"), 80)
    if not status and kind:
        session = clean(p.get("RADIUS.Acct-Session-Id"), 96)
        if not session:
            return None
        record = {
            "type": "accounting",
            "kind": kind,
            "user": user,
            "mac": mac_text(mac) or "",
            "ip": _ip(p.get("RADIUS.Acct-Framed-IP-Address")),
            "nas": nas,
            "port": port,
            "medium": _medium(p.get("RADIUS.Acct-NAS-Port-Type")),
            "session": session,
            "seconds": _int(p.get("RADIUS.Acct-Session-Time")),
            "rx": _int(p.get("RADIUS.Acct-Input-Octets")),
            "tx": _int(p.get("RADIUS.Acct-Output-Octets")),
            "cause": clean(p.get("RADIUS.Acct-Termination-Cause"), 40),
        }
        return {k: v for k, v in record.items() if v not in (None, "")}
    if status not in ("ACCEPT", "REJECT", "TIMEOUT", "FAILED"):
        return None
    protocol = clean(p.get("RADIUS.Auth-Method"), 60)
    method = _method(protocol, p.get("Common.Service"), p.get("Common.Auth-Type"))
    code = _int(p.get("Common.Error-Code")) or 0
    detail = clean(p.get("Common.Alerts"), 200)
    why = reason(detail, method) if detail else "other"
    if why == "other" and code in _CLEARPASS:
        why = _CLEARPASS[code]
        if method == "mab" and why in ("credentials", "unknown_user"):
            why = "unknown_device"
    if status == "TIMEOUT" and why == "other":
        why = "eap_timeout"
    event = _event(
        "clearpass",
        status == "ACCEPT",
        user=user,
        mac=mac,
        nas=nas,
        port=port,
        method=method,
        protocol=protocol,
        detail=detail or (f"ClearPass error {code}" if code else ""),
        policy=clean(
            (
                p.get("Common.Enforcement-Profiles") or p.get("Common.Service") or ""
            ).strip("[]"),
            80,
        ),
        reason=why,
    )
    expires = _date(
        p.get("Certificate.Not-Valid-After") or p.get("Certificate:Not-Valid-After")
    )
    subject = p.get("Certificate.Subject-CN") or p.get("Certificate:Subject-CN") or ""
    if status == "ACCEPT" and subject and expires:
        event["certificate"] = {
            "subject": clean(subject, 120),
            "issuer": clean(
                p.get("Certificate.Issuer-CN") or p.get("Certificate:Issuer-CN"), 120
            ),
            "serial": clean(p.get("Certificate.Serial-Number") or "", 64).lower(),
            "expires": expires,
        }
    return event


def _date(value) -> int | None:
    """A certificate end date as servers write it, as a time."""
    text = clean(value, 40)
    for pattern in (
        "%Y-%m-%d %H:%M:%S",
        "%Y-%m-%dT%H:%M:%S",
        "%b %d %H:%M:%S %Y",
        "%y%m%d%H%M%SZ",
        "%Y%m%d%H%M%SZ",
        "%Y-%m-%d",
    ):
        for cut in (text, text[:19], text.replace(" GMT", "").replace(" UTC", "")):
            try:
                return calendar.timegm(time.strptime(cut, pattern))
            except ValueError:
                continue
    return None


# ---------------------------------------------------------------- FreeRADIUS

_FREE = re.compile(
    r"(?P<what>Login OK|Login incorrect|Invalid user)(?: \((?P<why>.*)\))?: "
    r"\[(?P<user>[^\]]*)\] \(from client (?P<client>\S+) port (?P<port>\d+)"
    r"(?: cli (?P<mac>[^\s)]+))?(?P<inner> via TLS tunnel)?\)"
)
_HOST = re.compile(r"^(?:<\d+>)?(?:\d+ )?(?:\S+ +\d+ [\d:]+|\S+T\S+) (\S+) ")


def _freeradius(text: str) -> dict | None:
    m = _FREE.search(text)
    if m is None:
        return None
    # FreeRADIUS can be set to log the password after a slash. It is cut here.
    user = clean(m["user"].split("/", 1)[0], 128)
    if not m["inner"] and user.lower().startswith("anonymous"):
        return (
            None  # the outer half of a tunnelled sign-in; the inner one names the user
        )
    why = clean(m["why"], 200)
    host = _HOST.match(text)
    method = _method(why, "mab" if mac_text(user) else "", "eap" if m["inner"] else "")
    return _event(
        "freeradius",
        m["what"] == "Login OK",
        user=user,
        mac=m["mac"] or "",
        nas_name=clean(m["client"], 80),
        port=m["port"] if m["port"] != "0" else "",
        method=method,
        detail=why or ("Unknown user" if m["what"] == "Invalid user" else ""),
        server=clean(host[1], 80) if host else "",
        reason=None if why or m["what"] != "Login incorrect" else "credentials",
    )


# ---------------------------------------------------------------- Microsoft NPS

_NPS_TEXT = re.compile(
    r"Network Policy Server (granted(?: full)? access to|denied access to|discarded the request for) a user"
)
_NPS_EVENTS = {6272: True, 6278: True, 6273: False, 6274: False}
_ESCAPES = re.compile(r"#01[125]|\\[rnt]|[\r\n\t]")


def _label(text, name, last=False):
    """The value after "Name:" in an event's text. Values end at a wide gap, as the
    event has them, or at the next label where a forwarder closed the gaps."""
    found = re.search(rf"{name}:\s*(.*?)(?=\s{{2,}}|$)", text)
    value = found[1].strip() if found else ""
    if not last and re.search(r"\s[A-Z][A-Za-z0-9 -]{2,40}:\s", value):
        found = re.search(rf"{name}:\s*(.*?)(?=\s+[A-Z][A-Za-z0-9 -]{{2,40}}:|$)", text)
        value = found[1].strip() if found else ""
    return "" if value == "-" else value


def _nps(text: str) -> dict | None:
    fields: dict = {}
    start = text.find("{")
    if start >= 0 and '"' in text[start:]:
        try:
            data = json.loads(text[start:])
        except ValueError:
            data = None
        if isinstance(data, dict):
            inner = data.get("EventData") or data.get("event_data") or {}
            merged = {**data, **(inner if isinstance(inner, dict) else {})}
            code = str(
                merged.get("EventID") or merged.get("event_id") or merged.get("EventId")
            )
            number = _int(code)
            if number in _NPS_EVENTS:
                fields = {
                    str(k): str(v) for k, v in merged.items() if v not in (None, "-")
                }
                passed = _NPS_EVENTS[number]
                get = fields.get
                return _nps_event(
                    passed,
                    user=get("FullyQualifiedSubjectUserName") or get("SubjectUserName"),
                    mac=get("CallingStationID"),
                    called=get("CalledStationID"),
                    nas=get("NASIPv4Address"),
                    nas_name=get("NASIdentifier") or get("ClientName"),
                    port=get("NASPort"),
                    medium=get("NASPortType"),
                    policy=get("NetworkPolicyName"),
                    kind=get("AuthenticationType"),
                    eap=get("EAPType"),
                    code=get("ReasonCode"),
                    detail=get("Reason"),
                    server=get("AuthenticationServer") or get("Hostname"),
                )
    flat = re.sub(r"\s+", " ", _ESCAPES.sub("  ", text))
    m = _NPS_TEXT.search(flat)
    if m is None:
        return None
    spaced = _ESCAPES.sub("  ", text)
    return _nps_event(
        m[1].startswith("granted"),
        user=_label(spaced, "Fully Qualified Account Name")
        or _label(spaced, "Account Name"),
        mac=_label(spaced, "Calling Station Identifier"),
        called=_label(spaced, "Called Station Identifier"),
        nas=_label(spaced, "NAS IPv4 Address"),
        nas_name=_label(spaced, "NAS Identifier")
        or _label(spaced, "Client Friendly Name"),
        port=_label(spaced, "NAS Port"),
        medium=_label(spaced, "NAS Port-Type"),
        policy=_label(spaced, "Network Policy Name"),
        kind=_label(spaced, "Authentication Type"),
        eap=_label(spaced, "EAP Type"),
        code=_label(spaced, "Reason Code"),
        detail=_label(spaced, "Reason", last=True),
        server=_label(spaced, "Authentication Server"),
    )


def _nps_event(passed, *, user, mac, called, nas, nas_name, port, medium, policy,
               kind, eap, code, detail, server):  # fmt: skip
    detail = clean(detail, 200)
    method = _method(kind, eap, "mab" if mac_text(clean(user)) else "")
    why = reason(detail, method)
    number = _int(code)
    if why == "other" and number in _NPS:
        why = _NPS[number]
    station, _, ssid = clean(called, 96).partition(":")
    return _event(
        "nps",
        passed,
        user=clean(user, 128),
        mac=clean(mac, 40),
        nas=_ip(nas),
        nas_name=clean(nas_name, 80),
        port=clean(port, 40),
        method=method or ("dot1x" if "802.11" in str(medium) else ""),
        protocol=clean(" / ".join(v for v in (kind, eap) if v), 60),
        detail=detail,
        policy=clean(policy, 80),
        server=clean(server, 80),
        ssid=clean(ssid, 64) if mac_text(station) else "",
        reason=why,
    )


# ---------------------------------------------------------------- one line


def parse(
    raw, source="", assembler: Assembler | None = None, scope=None
) -> dict | None:
    """One syslog line of a RADIUS server, or None when it is not about a sign-in."""
    if not isinstance(raw, str) or len(raw) > 70_000:
        return None
    m = _ISE.search(raw) if "CISE_" in raw else None
    if m is not None:
        return _ise(source, m, assembler or Assembler(), scope)
    if "Login OK" in raw or "Login incorrect" in raw or "Invalid user" in raw:
        found = _freeradius(raw)
        if found:
            return found
    if "Common." in raw or "RADIUS." in raw:
        found = _clearpass(raw)
        if found:
            return found
    if "Network Policy Server" in raw or "EventID" in raw or "event_id" in raw:
        return _nps(raw)
    return None


# ---------------------------------------------------------------- switches

_SWITCH = re.compile(
    r"%(?P<tag>DOT1X|MAB|AUTHMGR|SESSION_MGR|RADIUS)-\d-(?P<name>[A-Z_]+):\s*(?P<text>.*)$"
)
_CLIENT = re.compile(
    r"for client \((?P<mac>[0-9A-Fa-f.:-]+)\)(?: with reason \((?P<why>[^)]*)\))? on Interface (?P<port>\S+)"
)
_SERVER = re.compile(r"(?:RADIUS|Radius) server (?P<address>\d{1,3}(?:\.\d{1,3}){3})")
_SWITCH_WHY = {
    "cred fail": "credentials",
    "timeout": "eap_timeout",
    "no response": "eap_timeout",
    "no-response": "eap_timeout",
    "aaa server down": "server_down",
    "server dead": "server_down",
}
QUICK = re.compile(r"%(?:DOT1X|MAB|AUTHMGR|SESSION_MGR|RADIUS)-\d-")


def switch(raw) -> dict | None:
    """What a Cisco IOS or IOS XE switch logs about a sign-in or a RADIUS server."""
    if not isinstance(raw, str):
        return None
    m = _SWITCH.search(raw)
    if m is None:
        return None
    tag, name, text = m["tag"], m["name"], m["text"]
    if tag == "RADIUS":
        server = _SERVER.search(text)
        if name == "RADIUS_DEAD" and server:
            return {"type": "outage", "server": server["address"], "down": True}
        if name in ("RADIUS_ALIVE", "SERVERALIVE") and server:
            return {"type": "outage", "server": server["address"], "down": False}
        if name == "ALLDEADSERVER":
            return {"type": "outage", "server": "", "down": True}
        return None
    client = _CLIENT.search(text)
    if client is None or name not in ("SUCCESS", "FAIL"):
        return None
    if name == "SUCCESS" and tag in ("AUTHMGR", "SESSION_MGR"):
        return None  # the DOT1X or MAB line before it already said so
    method = "mab" if tag == "MAB" else "dot1x" if tag == "DOT1X" else ""
    said = clean(client["why"], 80)
    extra = re.search(r"Failure Reason: ([^.]*)", text)
    detail = said or (clean(extra[1], 80) if extra else "")
    if tag in ("AUTHMGR", "SESSION_MGR"):
        why = reason(detail or "authorization failed", method)
        why = "policy" if why == "other" else why
    else:
        why = _SWITCH_WHY.get(detail.lower()) or reason(detail, method)
        if method == "mab" and why in ("credentials", "other"):
            why = "unknown_device"
    named = re.search(r"Username: \(?([^)\s]+)\)?", text)
    return _event(
        "switch",
        name == "SUCCESS",
        user=clean(named[1], 128) if named else "",
        mac=client["mac"],
        port=clean(client["port"], 80).rstrip("."),
        method=method,
        detail=detail,
        reason=why,
    )
