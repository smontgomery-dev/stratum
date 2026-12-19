"""CVE exposure: the releases switches and firewalls run, matched against public threat intelligence.

Sources (all public, read-only, no device access):
- NVD CVE API 2.0 (NIST). One query per CPE name built from a platform and its running
  release, with ``isVulnerable`` so NVD does the version matching against each CVE's
  applicability statements. Only the vendor, product and release leave the server:
  never device names, addresses or sites.
- CISA Known Exploited Vulnerabilities (KEV) catalog: exploited in the wild, CISA due
  date, required action and known ransomware use.
- FIRST EPSS: the probability that a CVE is exploited in the next 30 days.

The worker refreshes once a day by default (``STRATUM_THREAT_INTEL=0`` turns every
outbound call off, a platform administrator can switch the daily refresh off in the
CVEs page). An organization administrator can ask for a refresh at any time. Air-gapped
servers can point the three ``STRATUM_*_URL`` variables at internal mirrors.

Matching is by release only. NVD cannot know whether the affected feature is configured,
so every finding says so and the plan starts with confirming exposure.
"""

from __future__ import annotations

import asyncio
import datetime
import json
import logging
import os
import re
import time
from urllib.parse import quote

import httpx
from cryptography.fernet import InvalidToken
from fastapi import HTTPException
from pydantic import BaseModel, Field

import db
import lifecycle
import platforms
from db import run
from tenancy import audit, require_admin, scope

log = logging.getLogger(__name__)

NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
EPSS_URL = "https://api.first.org/data/v1/epss"
PSIRT_TOKEN_URL = "https://id.cisco.com/oauth2/default/v1/token"
PSIRT_URL = "https://apix.cisco.com/security/advisories/v2"
SOFTWARE_CHECKER = "https://sec.cloudapps.cisco.com/security/center/softwarechecker.x"

# NVD CPE vendor:product per Stratum platform. Aruba moved from arubanetworks to hpe in
# NVD; both are queried so older and newer CVEs are found. SONiC and UniFi have no
# usable CPE for the release a switch reports, so they show as "not covered".
PRODUCTS = {
    "nxos": (("cisco", "nx-os"),),
    "iosxe": (("cisco", "ios_xe"),),
    "c9800": (("cisco", "ios_xe"),),
    "ios": (("cisco", "ios"),),
    "eos": (("arista", "eos"),),
    "junos": (("juniper", "junos"),),
    "os10": (("dell", "smartfabric_os10"),),
    "aoscx": (("hpe", "arubaos-cx"), ("arubanetworks", "arubaos-cx")),
    "aoss": (("hpe", "arubaos-switch"), ("arubanetworks", "arubaos-switch")),
    "aos8": (("hpe", "arubaos"), ("arubanetworks", "arubaos")),
    # Firewalls. The keys follow platforms.py ("fortigate" today; the others are the
    # keys agreed for the firewall drivers being added).
    "fortigate": (("fortinet", "fortios"),),
    "fortios": (("fortinet", "fortios"),),
    "panos": (("paloaltonetworks", "pan-os"),),
    "asa": (("cisco", "adaptive_security_appliance_software"),),
    "ftd": (("cisco", "firepower_threat_defense"),),
    "watchguard": (("watchguard", "fireware"),),
}
# NVD files a few products as applications (a) rather than operating systems (o).
CPE_PART = {
    "adaptive_security_appliance_software": "a",
    "firepower_threat_defense": "a",
}
# Platforms NVD cannot match by release, with the reason shown on the device.
UNMATCHED = {
    "meraki": "Meraki dashboard: check each Meraki device",
    "meraki-mx": "Cisco does not publish Meraki MX firmware in NVD. Check Meraki security advisories in the dashboard",
    "meraki-ms": "Cisco does not publish Meraki MS firmware in NVD. Check Meraki security advisories in the dashboard",
}

# Cisco PSIRT openVuln OS types, by platform. Optional: needs a free API client from
# Cisco (STRATUM_CISCO_PSIRT_ID/SECRET or saved in the CVEs page). Adds Cisco's own
# first-fixed releases and advisories NVD has not analysed yet.
PSIRT_OS = {
    "iosxe": "iosxe",
    "c9800": "iosxe",
    "ios": "ios",
    "nxos": "nxos",
    "asa": "asa",
    "ftd": "ftd",
}
PSIRT_KEY = "_psirt_key"
_CVE = re.compile(r"^CVE-\d{4}-\d{4,7}$")

# Vendor pages that list fixed releases, shown in plans when NVD has no fixed version.
VENDOR_FIXES = {
    "cisco": ("Cisco Software Checker", SOFTWARE_CHECKER),
    "juniper": (
        "Juniper security advisories",
        "https://supportportal.juniper.net/s/global-search/%40uri?language=en_US#sort=%40sfcec_community_publish_date_formula__c%20descending&f:ctype=[Security%20Advisories]",
    ),
    "arista": (
        "Arista security advisories",
        "https://www.arista.com/en/support/advisories-notices/security-advisory",
    ),
    "dell": ("Dell security advisories", "https://www.dell.com/support/security/"),
    "fortinet": ("Fortinet PSIRT advisories", "https://www.fortiguard.com/psirt"),
    "paloaltonetworks": (
        "Palo Alto Networks security advisories",
        "https://security.paloaltonetworks.com/",
    ),
    "watchguard": (
        "WatchGuard security advisories",
        "https://www.watchguard.com/wgrd-psirt/advisories",
    ),
    "hpe": (
        "HPE Aruba Networking security advisories",
        "https://networkingsupport.hpe.com/security-advisories",
    ),
}

# Priority policy. Stratum's defaults, shown on the page so teams can map them to theirs.
PRIORITIES = {
    1: ("P1", "Patch now", 7),
    2: ("P2", "High", 30),
    3: ("P3", "Medium", 90),
    4: ("P4", "Low", 180),
}

STATE = "_state"
SEEN = "_seen"
KEV = "kev"
EPSS = "epss"
MAX_QUERIES = 300  # distinct CPE names in one refresh
SUMMARY = 600


def enabled():
    return os.getenv("STRATUM_THREAT_INTEL", "1").lower() not in {"0", "false", "off"}


def refresh_hours():
    try:
        return max(1, int(os.getenv("STRATUM_THREAT_INTEL_HOURS", "24")))
    except ValueError:
        return 24


def _escape(value):
    """CPE 2.3 formatted-string quoting: anything but letters, digits, '.', '_' and '-'."""
    return re.sub(r"([^A-Za-z0-9._\-])", r"\\\1", value)


def cpe_version(platform, release):
    """(version, update) for NVD, or (None, reason) when the release cannot be matched."""
    raw = str(release or "").strip()
    if not raw:
        return None, "No release reported yet"
    if platform in UNMATCHED:
        return None, UNMATCHED[platform]
    if platform not in PRODUCTS:
        return None, "Not covered by NVD release matching"
    text = raw.lower()
    if platform in ("fortigate", "fortios"):
        # SNMP reports "v7.4.3,build2573,240201 (GA.F)".
        m = re.search(r"(?<![\d.])v?(\d+\.\d+\.\d+)(?![\d.])", text)
        if not m:
            return None, "Needs the full FortiOS release, for example 7.4.3"
        return m[1], ""
    if platform == "panos":
        # 11.1.2-h3: NVD keeps the hotfix in the update field.
        m = re.match(r"^(?:pan-os\s*)?(\d+\.\d+\.\d+)(?:-(h\d+))?", text)
        if not m:
            return None, "Needs the full PAN-OS release, for example 11.1.2-h3"
        return m[1], m[2] or ""
    if platform == "asa":
        # 9.18(4)22 is 9.18.4.22 in NVD.
        m = re.match(r"^(\d+)\.(\d+)\((\d+)\)(\d+)?", text)
        if m:
            return ".".join(x for x in m.groups() if x), ""
        m = re.match(r"^(\d+\.\d+\.\d+(?:\.\d+)?)", text)
        if not m:
            return None, "Needs the full ASA release, for example 9.18(4)22"
        return m[1], ""
    if platform in ("ftd", "watchguard"):
        m = re.search(r"(\d+\.\d+\.\d+(?:\.\d+)?)", text)
        if not m:
            return None, "Needs the full release, for example 7.4.1"
        return m[1], ""
    if platform in ("iosxe", "c9800"):
        m = re.match(r"^(\d+)\.(\d+)\.(\d+)([a-z]*)", text)
        if not m:
            return None, "Needs the full release (for example 17.12.4), not the train"
        # IOS XE prints 17.09.04a; NVD lists 17.9.4a.
        return f"{int(m[1])}.{int(m[2])}.{int(m[3])}{m[4]}", ""
    if platform in ("nxos", "ios"):
        m = re.match(r"^(\d+\.\d+\(\d+[a-z0-9]*\)[a-z0-9.]*)", text)
        if not m:
            return None, "Needs the full release, for example 10.3(4a)"
        return m[1], ""
    if platform == "junos":
        m = re.match(r"^(\d+\.\d+)(r\d+(?:-s\d+)?)", text)
        if not m:
            return None, "Needs the full release, for example 23.4R2-S3"
        return m[1], m[2]
    if platform == "eos":
        m = re.match(r"^(\d+\.\d+\.\d+(?:\.\d+)?)", text)
        if not m:
            return None, "Needs the full release, for example 4.30.2F"
        return m[1], ""
    # Aruba prefixes the release with the platform family (FL.10.13.1050, WC.16.11.0018).
    text = re.sub(r"^[a-z]{2}\.", "", text)
    m = re.match(r"^(\d+(?:\.\d+){2,3})", text)
    if not m:
        return None, "Needs the full release number"
    return m[1], ""


def cpe_names(platform, release):
    """CPE names to query for a running release, and a reason when there are none."""
    version, update = cpe_version(platform, release)
    if version is None:
        return [], update
    part = _escape(update) if update else "*"
    return [
        f"cpe:2.3:{CPE_PART.get(product, 'o')}:{vendor}:{product}:{_escape(version)}:{part}:*:*:*:*:*:*"
        for vendor, product in PRODUCTS[platform]
    ], ""


def _score(metrics):
    for key, label in (
        ("cvssMetricV40", "4.0"),
        ("cvssMetricV31", "3.1"),
        ("cvssMetricV30", "3.0"),
        ("cvssMetricV2", "2.0"),
    ):
        items = metrics.get(key) or []
        if not items:
            continue
        chosen = next((m for m in items if m.get("type") == "Primary"), items[0])
        data = chosen.get("cvssData") or {}
        score = data.get("baseScore")
        severity = data.get("baseSeverity") or chosen.get("baseSeverity")
        if score is not None:
            return (
                float(score),
                str(severity or "").upper() or None,
                label,
                data.get("vectorString"),
            )
    return None, None, None, None


def _matches(cve, vendor, product):
    """Fixed and last-affected releases from version ranges for this product."""
    fixed, through = set(), set()
    needle = f":{vendor}:{product}:"
    for config in cve.get("configurations") or []:
        for node in config.get("nodes") or []:
            for m in node.get("cpeMatch") or []:
                if not m.get("vulnerable") or needle not in m.get("criteria", ""):
                    continue
                if m.get("versionEndExcluding"):
                    fixed.add(str(m["versionEndExcluding"])[:40])
                if m.get("versionEndIncluding"):
                    through.add(str(m["versionEndIncluding"])[:40])
    return sorted(fixed), sorted(through)


def compact(cve, vendor, product):
    """The fields Stratum keeps from one NVD record. No raw responses are stored."""
    score, severity, version, vector = _score(cve.get("metrics") or {})
    summary = next(
        (d["value"] for d in cve.get("descriptions") or [] if d.get("lang") == "en"),
        "",
    )
    refs = []
    for r in cve.get("references") or []:
        url = str(r.get("url", ""))
        if not url.startswith("https://"):
            continue
        tags = [t for t in r.get("tags") or [] if isinstance(t, str)]
        refs.append({"url": url[:400], "tags": tags[:4]})
    preferred = [
        r for r in refs if {"Vendor Advisory", "Patch", "Mitigation"} & set(r["tags"])
    ]
    refs = (preferred or refs)[:4]
    cwe = next(
        (
            d["value"]
            for w in cve.get("weaknesses") or []
            for d in w.get("description") or []
            if str(d.get("value", "")).startswith("CWE-")
        ),
        None,
    )
    fixed, through = _matches(cve, vendor, product)
    record = {
        "id": cve.get("id"),
        "published": str(cve.get("published", ""))[:10],
        "modified": str(cve.get("lastModified", ""))[:10],
        "summary": summary[:SUMMARY],
        "score": score,
        "severity": severity,
        "cvss": version,
        "vector": vector,
        "cwe": cwe,
        "refs": refs,
        "fixed": fixed,
        "through": through,
        "vendor": vendor,
    }
    if cve.get("cisaExploitAdd"):
        record["kev"] = {
            "added": cve.get("cisaExploitAdd"),
            "due": cve.get("cisaActionDue"),
            "action": str(cve.get("cisaRequiredAction") or "")[:400],
            "name": str(cve.get("cisaVulnerabilityName") or "")[:200],
        }
    return record


KEY = "_nvd_key"


def api_key():
    """STRATUM_NVD_API_KEY, else the key a platform administrator saved (encrypted)."""
    if os.getenv("STRATUM_NVD_API_KEY"):
        return os.environ["STRATUM_NVD_API_KEY"]
    with db.engine.connect() as c:
        row = run(c, "SELECT body FROM threat_intel WHERE name=:n", n=KEY).first()
    if not row:
        return ""
    try:
        return db.vault().decrypt(json.loads(row.body)["secret"].encode()).decode()
    except (InvalidToken, KeyError, ValueError):  # A replaced installation key.
        return ""


def _client(transport=None):
    return httpx.Client(
        timeout=httpx.Timeout(30.0, connect=10.0),
        transport=transport,
        follow_redirects=False,
        headers={"User-Agent": "Stratum threat intel"},
    )


def _host(url):
    return httpx.URL(url).host


def fetch_nvd(client, cpe, sleep=time.sleep, key=""):
    """Every CVE NVD lists as affecting this CPE name, compacted."""
    headers = {"apiKey": key} if key else {}
    base = os.getenv("STRATUM_NVD_URL", NVD_URL)
    parts = cpe.split(":")
    vendor, product = parts[3], parts[4]
    found, start = [], 0
    while True:
        url = (
            f"{base}?cpeName={quote(cpe, safe=':*')}&isVulnerable&noRejected"
            f"&resultsPerPage=2000&startIndex={start}"
        )
        response = client.get(url, headers=headers)
        if response.status_code in (403, 429, 503):
            sleep(30)  # NVD's rolling rate limit; one retry.
            response = client.get(url, headers=headers)
        if response.status_code == 404:
            return []  # NVD answers 404 for a CPE name nothing refers to.
        response.raise_for_status()
        body = response.json()
        for item in body.get("vulnerabilities") or []:
            cve = item.get("cve") or {}
            if cve.get("id") and cve.get("vulnStatus") != "Rejected":
                found.append(compact(cve, vendor, product))
        total = int(body.get("totalResults") or 0)
        start += int(body.get("resultsPerPage") or 0) or 2000
        if start >= total:
            return found
        sleep(0.7 if key else 6.5)


def fetch_kev(client, wanted):
    response = client.get(os.getenv("STRATUM_KEV_URL", KEV_URL))
    response.raise_for_status()
    body = response.json()
    out = {}
    for v in body.get("vulnerabilities") or []:
        cid = v.get("cveID")
        if cid in wanted:
            out[cid] = {
                "added": v.get("dateAdded"),
                "due": v.get("dueDate"),
                "action": str(v.get("requiredAction") or "")[:400],
                "name": str(v.get("vulnerabilityName") or "")[:200],
                "ransomware": v.get("knownRansomwareCampaignUse") == "Known",
            }
    return {"version": body.get("catalogVersion"), "items": out}


def fetch_epss(client, ids):
    out, ids = {}, sorted(ids)
    base = os.getenv("STRATUM_EPSS_URL", EPSS_URL)
    for i in range(0, len(ids), 80):
        response = client.get(base, params={"cve": ",".join(ids[i : i + 80])})
        response.raise_for_status()
        for row in response.json().get("data") or []:
            try:
                out[row["cve"]] = [float(row["epss"]), float(row["percentile"])]
            except (KeyError, TypeError, ValueError):
                continue
    return out


def psirt_credentials():
    """(client id, secret) for Cisco openVuln, from the environment or saved encrypted."""
    if os.getenv("STRATUM_CISCO_PSIRT_ID") and os.getenv("STRATUM_CISCO_PSIRT_SECRET"):
        return os.environ["STRATUM_CISCO_PSIRT_ID"], os.environ[
            "STRATUM_CISCO_PSIRT_SECRET"
        ]
    with db.engine.connect() as c:
        row = run(c, "SELECT body FROM threat_intel WHERE name=:n", n=PSIRT_KEY).first()
    if not row:
        return None
    try:
        body = json.loads(row.body)
        pair = json.loads(db.vault().decrypt(body["secret"].encode()).decode())
        return pair["id"], pair["secret"]
    except (InvalidToken, KeyError, ValueError, TypeError):
        return None


def psirt_version(platform, release):
    """The release as openVuln expects it, or None."""
    if platform not in PSIRT_OS:
        return None
    version, _ = cpe_version(platform, release)
    if not version:
        return None
    return version.upper() if platform == "ios" else version


def fetch_psirt_token(client, cid, secret):
    response = client.post(
        os.getenv("STRATUM_PSIRT_TOKEN_URL", PSIRT_TOKEN_URL),
        data={
            "grant_type": "client_credentials",
            "client_id": cid,
            "client_secret": secret,
        },
    )
    response.raise_for_status()
    token = response.json().get("access_token")
    if not token:
        raise ValueError("No access token")
    return token


def fetch_psirt(client, token, ostype, version):
    """Cisco advisories that list this release as affected, compacted."""
    response = client.get(
        f"{os.getenv('STRATUM_PSIRT_URL', PSIRT_URL)}/OSType/{ostype}",
        params={"version": version},
        headers={"Authorization": f"Bearer {token}", "Accept": "application/json"},
    )
    if response.status_code == 404:
        return []  # openVuln answers 404 NO_DATA_FOUND when nothing affects a release.
    response.raise_for_status()
    out = []
    for a in response.json().get("advisories") or []:
        if not isinstance(a, dict):
            continue
        cves = [c for c in a.get("cves") or [] if isinstance(c, str) and _CVE.match(c)]
        if not cves:
            continue
        try:
            score = float(a.get("cvssBaseScore"))
        except (TypeError, ValueError):
            score = None
        url = str(a.get("publicationUrl") or "")
        out.append(
            {
                "advisory": str(a.get("advisoryId") or "")[:80],
                "title": str(a.get("advisoryTitle") or "")[:SUMMARY],
                "cves": cves[:40],
                "sir": str(a.get("sir") or "")[:20],
                "score": score,
                "fixed": [str(v)[:40] for v in a.get("firstFixed") or [] if v][:12],
                "url": url[:400] if url.startswith("https://") else "",
                "published": str(a.get("firstPublished") or "")[:10],
            }
        )
    return out


def _get(c, name):
    row = run(c, "SELECT body,fetched FROM threat_intel WHERE name=:n", n=name).first()
    return (json.loads(row.body), row.fetched) if row else (None, 0)


def _put(c, name, body, stamp=None):
    stamp = db.now() if stamp is None else stamp
    text = json.dumps(body, separators=(",", ":"))
    if not run(
        c,
        "UPDATE threat_intel SET body=:b,fetched=:f WHERE name=:n",
        n=name,
        b=text,
        f=stamp,
    ).rowcount:
        run(c, "INSERT INTO threat_intel VALUES(:n,:b,:f)", n=name, b=text, f=stamp)


def state(c):
    body, version = _get(c, STATE)
    body = body or {}
    body.setdefault("auto", True)
    return body, version


def releases(c):
    """Every (platform, release) in use or chosen as a firmware target, all tenants."""
    pairs = set()
    for d in run(c, "SELECT platform,latest FROM devices"):
        release = json.loads(d.latest or "{}").get("release")
        if release:
            pairs.add((d.platform, str(release)))
    for t in run(c, "SELECT platform,version FROM firmware_targets"):
        if t.version:
            pairs.add((t.platform, t.version))
    return sorted(pairs)


def due(c, now=None):
    """True when a refresh was asked for or the daily refresh is due."""
    if not enabled():
        return False
    now = now or db.now()
    s, _ = state(c)
    if s.get("running") and now - s.get("started", 0) < 3600:
        return False
    if s.get("requested", 0) != s.get("handled", 0):
        return True
    return bool(s.get("auto")) and now - s.get("finished", 0) >= refresh_hours() * 3600


def claim(now=None):
    """Mark the refresh as running. One worker wins when several poll at once."""
    now = now or db.now()
    with db.engine.begin() as c:
        if not due(c, now):
            return False
        s, version = state(c)
        s.update(running=True, started=now, handled=s.get("requested", 0))
        text = json.dumps(s, separators=(",", ":"))
        if version:
            return bool(
                run(
                    c,
                    "UPDATE threat_intel SET body=:b,fetched=:f WHERE name=:n AND fetched=:v",
                    n=STATE,
                    b=text,
                    f=now,
                    v=version,
                ).rowcount
            )
        _put(c, STATE, s, now)
        return True


def refresh(transport=None, sleep=time.sleep):
    """Query NVD for every release in use, then KEV and EPSS for what matched."""
    with db.engine.connect() as c:
        pairs = releases(c)
    queries = []
    for platform, release in pairs:
        for name in cpe_names(platform, release)[0]:
            if name not in queries:
                queries.append(name)
    queries = queries[:MAX_QUERIES]
    errors, matched, failed = [], set(), 0
    key = api_key()
    with _client(transport) as client:
        for i, cpe in enumerate(queries):
            if i:
                sleep(0.7 if key else 6.5)
            try:
                records = fetch_nvd(client, cpe, sleep, key)
            except (httpx.HTTPError, ValueError) as exc:
                failed += 1
                errors.append(_error("NVD", os.getenv("STRATUM_NVD_URL", NVD_URL), exc))
                continue
            matched.update(r["id"] for r in records)
            with db.engine.begin() as c:
                _put(c, "nvd:" + cpe, {"records": records})
        psirt = 0
        creds = psirt_credentials()
        if creds:
            wanted = []
            for platform, release in pairs:
                v = psirt_version(platform, release)
                if v and (PSIRT_OS[platform], v) not in wanted:
                    wanted.append((PSIRT_OS[platform], v))
            try:
                token = fetch_psirt_token(client, *creds) if wanted else None
            except (httpx.HTTPError, ValueError) as exc:
                token = None
                errors.append(
                    _error(
                        "Cisco PSIRT",
                        os.getenv("STRATUM_PSIRT_TOKEN_URL", PSIRT_TOKEN_URL),
                        exc,
                    )
                )
            for i, (ostype, v) in enumerate(wanted[:MAX_QUERIES] if token else []):
                if i:
                    sleep(0.5)
                try:
                    advisories = fetch_psirt(client, token, ostype, v)
                except (httpx.HTTPError, ValueError) as exc:
                    errors.append(
                        _error(
                            "Cisco PSIRT",
                            os.getenv("STRATUM_PSIRT_URL", PSIRT_URL),
                            exc,
                        )
                    )
                    continue
                psirt += 1
                with db.engine.begin() as c:
                    _put(c, f"psirt:{ostype}:{v}", {"advisories": advisories})
        with db.engine.connect() as c:
            for name, _ in run(
                c,
                "SELECT name,fetched FROM threat_intel WHERE name LIKE 'nvd:%' OR name LIKE 'psirt:%'",
            ):
                body, _ = _get(c, name)
                matched.update(r["id"] for r in body.get("records", []))
                for a in body.get("advisories", []):
                    matched.update(a["cves"])
        sources = {}
        if matched:
            try:
                kev = fetch_kev(client, matched)
                with db.engine.begin() as c:
                    _put(c, KEV, kev)
                sources["kev"] = len(kev["items"])
            except (httpx.HTTPError, ValueError) as exc:
                errors.append(
                    _error("CISA KEV", os.getenv("STRATUM_KEV_URL", KEV_URL), exc)
                )
            try:
                scores = fetch_epss(client, matched)
                with db.engine.begin() as c:
                    _put(c, EPSS, scores)
                sources["epss"] = len(scores)
            except (httpx.HTTPError, ValueError) as exc:
                errors.append(
                    _error("FIRST EPSS", os.getenv("STRATUM_EPSS_URL", EPSS_URL), exc)
                )
    today = datetime.datetime.now(datetime.UTC).date().isoformat()
    with db.engine.begin() as c:
        seen, _ = _get(c, SEEN)
        seen = seen or {}
        for cid in matched:
            seen.setdefault(cid, today)
        _put(c, SEEN, {k: v for k, v in seen.items() if k in matched})
        s, _ = state(c)
        s.update(
            running=False,
            finished=db.now(),
            queries=len(queries),
            failed=failed,
            matched=len(matched),
            psirt=psirt if creds else None,
            errors=errors[:5],
            **sources,
        )
        _put(c, STATE, s)
    return s


def _error(source, url, exc):
    # Only the host and the exception type or HTTP status: never headers or keys.
    if isinstance(exc, httpx.HTTPStatusError):
        detail = f"HTTP {exc.response.status_code}"
    else:
        detail = type(exc).__name__
    return f"{source} ({_host(url)}): {detail}"


def run_due(transport=None, sleep=time.sleep):
    if not claim():
        return None
    try:
        return refresh(transport, sleep)
    except Exception:
        with db.engine.begin() as c:
            s, _ = state(c)
            s.update(
                running=False,
                finished=db.now(),
                errors=["Refresh failed. See the worker log."],
            )
            _put(c, STATE, s)
        raise


async def worker():
    while True:
        try:
            await asyncio.to_thread(run_due)
        except Exception:
            log.exception("Threat intelligence refresh failed.")
        await asyncio.sleep(30)


class Settings(BaseModel):
    auto: bool
    # None keeps the saved key, "" removes it.
    nvd_key: str | None = Field(
        default=None, max_length=100, pattern=r"^[A-Za-z0-9-]*$"
    )
    # Cisco openVuln client: both set to save, both "" to remove, None keeps.
    psirt_id: str | None = Field(
        default=None, max_length=100, pattern=r"^[A-Za-z0-9_.-]*$"
    )
    psirt_secret: str | None = Field(
        default=None, max_length=200, pattern=r"^[A-Za-z0-9_.~+/=-]*$"
    )


def request_refresh(user):
    # The data is shared by every organization, so only platform administrators refresh it.
    require_admin(user, platform=True)
    if not enabled():
        raise HTTPException(
            409,
            "Threat intelligence is turned off on this server (STRATUM_THREAT_INTEL=0)",
        )
    with db.engine.begin() as c:
        s, _ = state(c)
        s["requested"] = max(db.now(), s.get("requested", 0) + 1)
        _put(c, STATE, s)
        audit(c, user, "Refresh threat intelligence", "CVEs")
    return {"requested": True}


def save_settings(user, x: Settings):
    require_admin(user, platform=True)
    with db.engine.begin() as c:
        s, _ = state(c)
        s["auto"] = x.auto
        _put(c, STATE, s)
        audit(c, user, "Daily CVE refresh " + ("on" if x.auto else "off"), "CVEs")
        if x.nvd_key is not None:
            run(c, "DELETE FROM threat_intel WHERE name=:n", n=KEY)
            if x.nvd_key:
                secret = db.vault().encrypt(x.nvd_key.encode()).decode()
                _put(c, KEY, {"secret": secret})
            audit(
                c, user, "NVD API key " + ("saved" if x.nvd_key else "removed"), "CVEs"
            )
        if x.psirt_id is not None or x.psirt_secret is not None:
            if bool(x.psirt_id) != bool(x.psirt_secret):
                raise HTTPException(422, "Enter both the Cisco client ID and secret")
            run(c, "DELETE FROM threat_intel WHERE name=:n", n=PSIRT_KEY)
            if x.psirt_id:
                pair = json.dumps({"id": x.psirt_id, "secret": x.psirt_secret})
                _put(
                    c, PSIRT_KEY, {"secret": db.vault().encrypt(pair.encode()).decode()}
                )
            audit(
                c,
                user,
                "Cisco PSIRT client " + ("saved" if x.psirt_id else "removed"),
                "CVEs",
            )
    return {"auto": x.auto}


# ---- Reading: findings, priorities and patching plans ------------------------------


def priority(record, kev=None, epss=None):
    """1 (patch now) to 4 (low), with the reason shown beside it."""
    score = record.get("score") or 0
    if kev:
        return 1, "Known exploited (CISA KEV)"
    if score >= 9.0:
        return 1, f"Critical CVSS {score:g}"
    if epss and epss[0] >= 0.1:
        return 2, f"EPSS {epss[0]:.0%} chance of exploitation in 30 days"
    if score >= 7.0:
        return 2, f"High CVSS {score:g}"
    if score >= 4.0:
        return 3, f"Medium CVSS {score:g}"
    return 4, f"CVSS {score:g}" if score else "No CVSS score yet"


# Interim mitigations by the feature an advisory names. Generic and vendor-neutral: the
# advisory's own workaround always wins.
MITIGATIONS = (
    (
        re.compile(
            r"web ui|web-based|http server|https server|web management|webui",
            re.IGNORECASE,
        ),
        "Turn off the switch's web UI (HTTP/HTTPS server) where it is not used, or limit it to management networks with an access list.",
    ),
    (
        re.compile(r"\bsnmp\b", re.IGNORECASE),
        "Allow SNMP only from your monitoring servers, prefer SNMPv3 and remove default or unused communities.",
    ),
    (
        re.compile(r"\bssh\b", re.IGNORECASE),
        "Limit SSH to management networks with an access list and keep the SSH version and ciphers current.",
    ),
    (
        re.compile(r"\b(bgp|ospf|is-is|eigrp|pim|multicast)\b", re.IGNORECASE),
        "Authenticate routing peers and filter routing protocol traffic at the edge (control plane policing).",
    ),
    (
        re.compile(r"\b(ipv6|icmpv6|neighbor discovery)\b", re.IGNORECASE),
        "Filter IPv6 and ICMPv6 traffic to the switch's own addresses where IPv6 is not used.",
    ),
    (
        re.compile(r"\b(lldp|cdp)\b", re.IGNORECASE),
        "Turn off CDP/LLDP on untrusted access ports.",
    ),
    (
        re.compile(r"\b(dhcp|dot1x|802\.1x|radius|tacacs|aaa)\b", re.IGNORECASE),
        "Review the affected AAA/DHCP feature against the advisory and restrict which networks can reach it.",
    ),
    (
        re.compile(
            r"local attacker|authenticated, local|privilege|cli\b", re.IGNORECASE
        ),
        "Review who has privileged CLI access and remove shared or unused accounts.",
    ),
    (
        re.compile(r"denial of service|\bdos\b|reload|crash", re.IGNORECASE),
        "Apply control plane policing so a flood to the switch cannot exhaust its CPU.",
    ),
)


def mitigations(records):
    found = []
    for pattern, text in MITIGATIONS:
        if any(pattern.search(r.get("summary", "")) for r in records):
            found.append(text)
    return found


def _add_days(start, days):
    try:
        base = datetime.date.fromisoformat(start)
    except (TypeError, ValueError):
        base = datetime.datetime.now(datetime.UTC).date()
    return (base + datetime.timedelta(days=days)).isoformat()


def _load(c):
    cache = {}
    for row in run(
        c, "SELECT name,body,fetched FROM threat_intel WHERE name LIKE 'nvd:%'"
    ):
        body = json.loads(row.body)
        cache[row.name[4:]] = (body.get("records", []), row.fetched)
    for row in run(
        c, "SELECT name,body,fetched FROM threat_intel WHERE name LIKE 'psirt:%'"
    ):
        cache[row.name] = (json.loads(row.body).get("advisories", []), row.fetched)
    kev, kev_at = _get(c, KEV)
    epss, epss_at = _get(c, EPSS)
    seen, _ = _get(c, SEEN)
    return (
        cache,
        (kev or {}).get("items", {}),
        kev_at,
        (kev or {}).get("version"),
        epss or {},
        epss_at,
        seen or {},
    )


def _scan(cache, platform, release):
    """(state, {cve id: record}) for one release."""
    names, reason = cpe_names(platform, release)
    if not names:
        return reason, {}
    v = psirt_version(platform, release)
    advisories = cache.get(f"psirt:{PSIRT_OS[platform]}:{v}") if v else None
    if not all(n in cache for n in names) and advisories is None:
        return "pending", {}
    out = {}
    for n in names:
        for r in (cache.get(n) or ((),))[0]:
            out.setdefault(r["id"], r)
    for a in (advisories or ((),))[0]:
        for cid in a["cves"]:
            r = dict(
                out.get(cid)
                or {
                    "id": cid,
                    "published": a["published"],
                    "summary": a["title"],
                    "score": a["score"],
                    "severity": a["sir"].upper() or None,
                    "cvss": None,
                    "vector": None,
                    "cwe": None,
                    "refs": [],
                    "fixed": [],
                    "through": [],
                    "vendor": "cisco",
                }
            )
            r["advisory"] = {"id": a["advisory"], "url": a["url"], "sir": a["sir"]}
            r["vendor_fixed"] = sorted(set(r.get("vendor_fixed", [])) | set(a["fixed"]))
            if a["url"] and a["url"] not in [x["url"] for x in r["refs"]]:
                r["refs"] = [
                    {"url": a["url"], "tags": ["Vendor Advisory"]},
                    *r["refs"],
                ][:4]
            out[cid] = r
    return "scanned", out


def report(user, site=""):
    """Findings, devices and patching plans for the user's scope."""
    today = datetime.datetime.now(datetime.UTC).date()
    with db.engine.connect() as c:
        if (
            site
            and not run(
                c,
                "SELECT 1 FROM sites WHERE tenant=:tenant AND name=:s AND (:scope='' OR name=:scope)",
                s=site,
                **scope(user),
            ).first()
        ):
            raise HTTPException(404, "Site unavailable")
        cache, kev, kev_at, kev_version, epss, epss_at, seen = _load(c)
        s, _ = state(c)
        targets = dict(
            run(
                c,
                "SELECT platform,version FROM firmware_targets WHERE tenant=:t",
                t=user["tenant"],
            ).all()
        )
        rows = run(
            c,
            """SELECT id,name,platform,site,latest FROM devices WHERE tenant=:tenant
            AND (:scope='' OR site=:scope) AND (:site='' OR site=:site) ORDER BY site,name""",
            site=site,
            **scope(user),
        ).all()
    nvd_at = max(
        (v[1] for k, v in cache.items() if not k.startswith("psirt:")), default=0
    )
    psirt_at = max(
        (v[1] for k, v in cache.items() if k.startswith("psirt:")), default=0
    )
    findings: dict[str, dict] = {}
    devices = []
    groups: dict[tuple, dict] = {}
    for d in rows:
        latest = json.loads(d.latest or "{}")
        release = latest.get("release")
        status_, matched = _scan(cache, d.platform, release)
        device = {
            "id": d.id,
            "name": d.name,
            "site": d.site,
            "platform": d.platform,
            "model": latest.get("model"),
            "version": release,
            "state": status_ if status_ in ("scanned", "pending") else "unsupported",
            "note": "" if status_ in ("scanned", "pending") else status_,
            "cves": sorted(matched),
        }
        devices.append(device)
        if status_ != "scanned":
            continue
        for cid, r in matched.items():
            f = findings.get(cid)
            if not f:
                k = {**(r.get("kev") or {}), **(kev.get(cid) or {})} or None
                e = epss.get(cid)
                rank, reason = priority(r, k, e)
                label, name, sla = PRIORITIES[rank]
                first = seen.get(cid) or today.isoformat()
                deadline = _add_days(first, sla)
                if k and k.get("due") and k["due"] > today.isoformat():
                    deadline = min(deadline, k["due"])
                f = findings[cid] = {
                    **{
                        x: r.get(x)
                        for x in (
                            "id",
                            "published",
                            "summary",
                            "score",
                            "severity",
                            "cvss",
                            "vector",
                            "cwe",
                            "refs",
                            "fixed",
                            "through",
                            "vendor",
                            "advisory",
                            "vendor_fixed",
                        )
                    },
                    "kev": k,
                    "epss": e,
                    "priority": rank,
                    "priority_label": label,
                    "priority_name": name,
                    "reason": reason,
                    "first_seen": first,
                    "deadline": deadline,
                    "overdue": deadline < today.isoformat(),
                    "devices": [],
                    "releases": [],
                }
            f["devices"].append(d.id)
            pair = f"{d.platform} {release}"
            if pair not in f["releases"]:
                f["releases"].append(pair)
        key = (d.platform, str(release))
        g = groups.setdefault(
            key,
            {
                "platform": d.platform,
                "version": str(release),
                "devices": [],
                "cves": set(matched),
            },
        )
        g["devices"].append(device)
    plans = [
        _plan(g, findings, targets, cache, today) for g in groups.values() if g["cves"]
    ]
    plans.sort(
        key=lambda p: (
            p["priority"],
            -p["counts"]["total"],
            p["platform"],
            p["version"],
        )
    )
    ordered = sorted(
        findings.values(), key=lambda f: (f["priority"], -(f["score"] or 0), f["id"])
    )
    return {
        "enabled": enabled(),
        "state": {
            "auto": bool(s.get("auto")),
            "running": bool(s.get("running")),
            "requested": s.get("requested"),
            "pending": s.get("requested", 0) != s.get("handled", 0),
            "finished": s.get("finished"),
            "errors": s.get("errors", []),
            "queries": s.get("queries"),
            "api_key": bool(api_key()),
            "api_key_env": bool(os.getenv("STRATUM_NVD_API_KEY")),
            "hours": refresh_hours(),
            "sources": {
                "nvd": nvd_at or None,
                "kev": kev_at or None,
                "kev_version": kev_version,
                "epss": epss_at or None,
                "psirt": psirt_at or None,
            },
            "psirt": bool(psirt_credentials()),
            "psirt_env": bool(os.getenv("STRATUM_CISCO_PSIRT_ID")),
        },
        "policy": [
            {"rank": k, "label": v[0], "name": v[1], "days": v[2]}
            for k, v in PRIORITIES.items()
        ],
        "findings": ordered,
        "devices": devices,
        "plans": plans,
        "next_steps": _next_steps(ordered, devices, plans, s, enabled()),
    }


def _plan(group, findings, targets, cache, today):
    platform, version = group["platform"], group["version"]
    mine = [findings[c] for c in group["cves"] if c in findings]
    counts = {f"p{k}": sum(1 for f in mine if f["priority"] == k) for k in PRIORITIES}
    counts["total"] = len(mine)
    counts["kev"] = sum(1 for f in mine if f["kev"])
    rank = min((f["priority"] for f in mine), default=4)
    deadline = min((f["deadline"] for f in mine if f["priority"] == rank), default=None)
    vendor = PRODUCTS.get(platform, (("", ""),))[0][0]
    fixed = sorted(
        {v for f in mine for v in f["fixed"] + (f.get("vendor_fixed") or [])}
    )
    target = targets.get(platform)
    target_info = None
    if target:
        t_state, t_matched = _scan(cache, platform, target)
        remaining = sorted(c for c in group["cves"] if c in t_matched)
        new = sorted(c for c in t_matched if c not in group["cves"])
        target_info = {
            "version": target,
            "state": t_state if t_state in ("scanned", "pending") else "unsupported",
            "note": "" if t_state in ("scanned", "pending") else t_state,
            "cleared": len(group["cves"]) - len(remaining)
            if t_state == "scanned"
            else None,
            "remaining": remaining if t_state == "scanned" else [],
            "remaining_p1": sum(
                1 for c in remaining if c in findings and findings[c]["priority"] == 1
            ),
            "other": len(new) if t_state == "scanned" else None,
            "same": target == version,
        }
    life = lifecycle.status(platform, version, today)
    devices = group["devices"]
    sites = sorted({d["site"] for d in devices})
    pilot = devices[0]
    rest = devices[1:]
    waves = []
    if rest:
        size = max(1, min(10, len(rest) // 3 or 1))
        for i in range(0, len(rest), size):
            waves.append([d["id"] for d in rest[i : i + size]])
    worst = sorted(mine, key=lambda f: (f["priority"], -(f["score"] or 0)))
    kev_actions = sorted(
        {f["kev"]["action"] for f in mine if f["kev"] and f["kev"].get("action")}
    )
    advisories = []
    for f in worst:
        for r in f["refs"]:
            if r["url"] not in [a["url"] for a in advisories]:
                advisories.append({"url": r["url"], "cve": f["id"]})
                break
        if len(advisories) >= 6:
            break
    checker = VENDOR_FIXES.get(vendor)
    if target_info and target_info["state"] == "scanned" and not target_info["same"]:
        if target_info["remaining_p1"]:
            release_step = (
                f"The organization target {target} still carries {target_info['remaining_p1']} patch-now CVE(s). "
                "Choose a newer fixed release and update the target in Firmware."
            )
        else:
            release_step = (
                f"Upgrade to the organization target {target}: it clears {target_info['cleared']} of "
                f"{counts['total']} CVEs"
                + (
                    f"; {len(target_info['remaining'])} remain for a later release"
                    if target_info["remaining"]
                    else ""
                )
                + "."
            )
    elif target_info and target_info["same"]:
        release_step = (
            f"These devices already run the organization target {target}, which is itself affected. "
            "Pick a newer fixed release and update the target in Firmware."
        )
    elif target_info and target_info["state"] == "pending":
        release_step = f"The target {target} is queued for the next threat-intel refresh; check back to see what it clears."
    else:
        release_step = "Set an organization firmware target for this platform in Firmware, choosing a release the advisories list as fixed."
        if fixed:
            release_step += (
                " NVD and vendor advisories list fixes from: "
                + ", ".join(fixed[:6])
                + "."
            )
    steps = [
        {
            "title": "Confirm exposure",
            "text": f"Read the advisories for the {counts['p1'] or counts['total']} "
            + ("patch-now" if counts["p1"] else "")
            + " CVE(s) and check whether each affected feature is configured. NVD matches by release only.",
        },
        {
            "title": "Mitigate now",
            "text": "Apply the advisory's workaround while the upgrade is planned."
            + (" CISA requires: " + " ".join(kev_actions[:2]) if kev_actions else ""),
            "items": mitigations(mine),
        },
        {
            "title": "Choose the release",
            "text": release_step,
            "link": checker[1] if checker else None,
            "link_label": checker[0] if checker else None,
        },
        {
            "title": "Back up and stage",
            "text": "Take a fresh configuration backup, confirm the image fits flash and the release supports the model, and copy the image ahead of the window.",
            "page": "backups",
        },
        {
            "title": "Pilot",
            "text": f"Upgrade {pilot['name']} ({pilot['site']}) first and watch it through one full poll cycle.",
        },
        {
            "title": "Roll out in waves",
            "text": (
                f"Then {len(rest)} more device(s) in {len(waves)} wave(s). Keep redundant pairs (vPC, stacks, MLAG) in different waves."
                if rest
                else "Only one switch runs this release."
            ),
        },
        {
            "title": "Verify",
            "text": "After each wave, check the device page shows the new release, then refresh threat intelligence here and confirm the CVEs clear. Record any exception with an owner and review date.",
        },
    ]
    if life and life.get("state") in ("security_ended", "older"):
        steps[2]["text"] += (
            f" Train {life.get('train')} no longer receives security fixes; move to a supported train."
        )
    return {
        "platform": platform,
        "version": version,
        "models": sorted({d["model"] for d in devices if d["model"]}),
        "devices": [d["id"] for d in devices],
        "sites": sites,
        "counts": counts,
        "priority": rank,
        "priority_label": PRIORITIES[rank][0],
        "deadline": deadline,
        "target": target_info,
        "fixed": fixed[:12],
        "lifecycle": life,
        "cves": [f["id"] for f in worst],
        "advisories": advisories,
        "waves": waves,
        "pilot": pilot["id"],
        "steps": steps,
    }


def _label(platform):
    p = platforms.REGISTRY.get(platform)
    return p.label if p else platform


def _next_steps(findings, devices, plans, s, on):
    out = []
    if not on:
        out.append(
            {
                "tone": "partial",
                "text": "Threat intelligence is off on this server (STRATUM_THREAT_INTEL=0). Point the feed URLs at an internal mirror or turn it on to scan.",
            }
        )
        return out
    if not s.get("finished"):
        out.append(
            {
                "tone": "partial",
                "text": "No threat-intelligence refresh has finished yet. Choose Refresh now, or wait for the worker's first run.",
                "action": "refresh",
            }
        )
    if s.get("errors"):
        out.append(
            {
                "tone": "error",
                "text": "The last refresh could not reach every source: "
                + "; ".join(s["errors"][:3])
                + ".",
            }
        )
    kev = [f for f in findings if f["kev"]]
    if kev:
        hit = {d for f in kev for d in f["devices"]}
        out.append(
            {
                "tone": "error",
                "text": f"{len(kev)} known-exploited CVE(s) affect {len(hit)} device(s). Mitigate today and patch first, by the CISA due date where one is set.",
            }
        )
    overdue = [f for f in findings if f["overdue"]]
    if overdue:
        out.append(
            {
                "tone": "error",
                "text": f"{len(overdue)} CVE(s) are past their patch deadline under the priority policy.",
            }
        )
    for p in plans[:3]:
        t = p["target"]
        if not t:
            out.append(
                {
                    "tone": "partial",
                    "text": f"Set a firmware target for {_label(p['platform'])} so {len(p['devices'])} device(s) on {p['version']} have a release to move to.",
                    "page": "firmware",
                }
            )
        elif t["state"] == "scanned" and (t["same"] or t["remaining_p1"]):
            out.append(
                {
                    "tone": "partial",
                    "text": f"The {_label(p['platform'])} target {t['version']} is itself affected. Choose a newer fixed release.",
                    "page": "firmware",
                }
            )
    pending = [d for d in devices if d["state"] == "pending"]
    if pending:
        out.append(
            {
                "tone": "partial",
                "text": f"{len(pending)} device(s) run a release not yet checked. It is included in the next refresh.",
                "action": "refresh",
            }
        )
    vague = [d for d in devices if d["state"] == "unsupported" and d["version"]]
    if vague:
        out.append(
            {
                "tone": "stale",
                "text": f"{len(vague)} device(s) cannot be matched automatically (see Devices). Check them with the vendor's advisories.",
            }
        )
    if not api_key() and len({(d["platform"], d["version"]) for d in devices}) > 5:
        out.append(
            {
                "tone": "stale",
                "text": "Add a free NVD API key in NVD settings below so refreshes run about ten times faster.",
            }
        )
    if s.get("finished") and not findings and not pending:
        out.append(
            {
                "tone": "online",
                "text": "No published CVEs match the releases in this scope. Keep the daily refresh on.",
            }
        )
    return out
