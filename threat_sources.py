"""Threat intelligence sources: the catalog of lists Stratum downloads, and one parser
per format (threat_feeds.py stores, refreshes and matches them).

Every source is a read-only download. Nothing about a site, client or device is sent.
A parser is a generator of ``(kind, value, label)``:

- ``ip``      one public address
- ``cidr``    a public network
- ``domain``  a name; it also covers its subdomains when matched
- ``url``     host and path of one address (no scheme), for exact matches
- ``sha256``, ``sha1``, ``md5``  a file
- ``cert``    SHA-1 fingerprint of a TLS certificate
- ``ja3``     a TLS client fingerprint

``terms`` says who may use a source, as read from the publisher's own page on
2026-12-26 (docs/threat-intelligence.md has the wording and the links):

- ``free``           anyone, also inside a business. On unless turned off.
- ``noncommercial``  private or non-profit use only, or the publisher's written
                     consent is needed for a business. Off until an administrator
                     turns it on.

``needs`` names the account key a source wants (``abuse`` for abuse.ch, ``abuseipdb``).
"""

from __future__ import annotations

import csv
import functools
import gzip
import ipaddress
import json
import re
from dataclasses import dataclass
from pathlib import Path

import httpx

KINDS = ("ip", "cidr", "domain", "url", "sha256", "sha1", "md5", "cert", "ja3")
KIND_WORDS = {
    "ip": "addresses",
    "cidr": "networks",
    "domain": "domains",
    "url": "web addresses",
    "sha256": "file hashes (SHA-256)",
    "sha1": "file hashes (SHA-1)",
    "md5": "file hashes (MD5)",
    "cert": "TLS certificates",
    "ja3": "TLS fingerprints",
    "good": "well-known sites",
}
GOOD = "good"  # not an indicator: a name a guard list says is too well known to flag

# The provider's own names: a list that names one of them (because one file or page
# there was bad) says nothing about a lookup of the service, so neither the name nor
# a subdomain of it ever becomes a domain indicator. Full web addresses still do.
SHARED = {
    "github.com",
    "githubusercontent.com",
    "gitlab.com",
    "bitbucket.org",
    "google.com",
    "googleapis.com",
    "googleusercontent.com",
    "gstatic.com",
    "youtube.com",
    "dropbox.com",
    "dropboxusercontent.com",
    "discord.com",
    "discordapp.com",
    "discordapp.net",
    "onedrive.live.com",
    "live.com",
    "1drv.ms",
    "sharepoint.com",
    "microsoft.com",
    "office.com",
    "windows.net",
    "azureedge.net",
    "amazonaws.com",
    "cloudfront.net",
    "mediafire.com",
    "mega.nz",
    "pastebin.com",
    "telegram.org",
    "t.me",
    "archive.org",
    "cloudflare.com",
    "sourceforge.net",
    "apple.com",
    "icloud.com",
    "facebook.com",
    "fbcdn.net",
    "twitter.com",
    "x.com",
    "linkedin.com",
    "whatsapp.com",
    "bit.ly",
    "tinyurl.com",
    "t.co",
    "wordpress.com",
    "yandex.ru",
    "yandex.net",
    "baidu.com",
    "qq.com",
    "akamaihd.net",
    "akamaized.net",
    "fastly.net",
    "digitaloceanspaces.com",
    "backblazeb2.com",
    "notion.so",
    "canva.com",
    "adobe.com",
    "docusign.net",
    "zoom.us",
    "slack.com",
    "ubuntu.com",
    "debian.org",
    # Found on Phishing.Database on 2027-01-01, and looked up by nearly every
    # network all day: Instagram's link service, Google's AMP cache, Netflix video.
    "instagram.com",
    "cdninstagram.com",
    "ampproject.org",
    "netflix.com",
    "nflxvideo.net",
    "nflximg.net",
    "nflxext.com",
    "nflxso.net",
}
# Places where every customer gets a name of their own. The service's name never
# matches, but one customer's name does when a list names exactly that one.
TENANTS = {
    "github.io",
    "gitlab.io",
    "workers.dev",
    "pages.dev",
    "r2.dev",
    "vercel.app",
    "netlify.app",
    "web.app",
    "firebaseapp.com",
    "herokuapp.com",
    "onrender.com",
    "glitch.me",
    "repl.co",
    "replit.app",
    "ngrok.io",
    "ngrok-free.app",
    "ngrok.app",
    "trycloudflare.com",
    "duckdns.org",
    "no-ip.org",
    "ddns.net",
    "hopto.org",
    "zapto.org",
    "sytes.net",
    "dynu.net",
    "000webhostapp.com",
    "weebly.com",
    "wixsite.com",
    "blogspot.com",
    "appspot.com",
    "azurewebsites.net",
    "cloudapp.azure.com",
    "blob.core.windows.net",
    "web.core.windows.net",
    "myshopify.com",
    "godaddysites.com",
    "webflow.io",
    "framer.app",
    "surge.sh",
    "wpengine.com",
    "square.site",
    "translate.goog",
    "ipfs.io",
    "dweb.link",
}
# Second-level names that registries sell under (co.uk, com.au): a list line with
# only one of these would match a whole country.
_REGISTRY = {
    "co",
    "com",
    "net",
    "org",
    "gov",
    "edu",
    "ac",
    "or",
    "ne",
    "go",
    "gob",
    "mil",
    "nom",
    "sch",
    "info",
    "biz",
    "ltd",
    "plc",
    "me",
    "in",
    "gv",
    "id",
    "web",
}
# Resolvers and other addresses half the Internet uses. Lists name them by mistake.
NEVER_IPS = {
    "8.8.8.8",
    "8.8.4.4",
    "1.1.1.1",
    "1.0.0.1",
    "9.9.9.9",
    "149.112.112.112",
    "208.67.222.222",
    "208.67.220.220",
    "4.2.2.1",
    "4.2.2.2",
    "2001:4860:4860::8888",
    "2001:4860:4860::8844",
    "2606:4700:4700::1111",
    "2606:4700:4700::1001",
    "2620:fe::fe",
}


@dataclass(frozen=True)
class Feed:
    id: str
    name: str
    url: str
    category: str
    severity: str  # of an allowed connection to a listed entry: high, medium or low
    info: str  # the publisher's page, for people
    needs: str = ""  # "abuse" or "abuseipdb" when an account key is required
    parser: str = "lines"
    terms: str = "free"
    licence: str = ""  # shown next to the source
    every: int = 12  # hours between downloads, at least
    more: tuple = ()  # further files of the same source, read with the same parser
    parts: bool = False  # url is a manifest that names the files, one per line
    option: str = ""  # passed to the parser. For a MISP feed: days of events read


C2 = "Botnet command and control"
MALWARE = "Malware infrastructure"
REPORTED = "Reported malware infrastructure"  # collected from reports, not confirmed
DOWNLOAD = "Malware download site"
PHISHING = "Phishing"
CRIMINAL = "Hijacked or criminal network"
COMPROMISED = "Compromised host"
ATTACKER = "Scanner or brute force attacker"
MIXED = "Malware, phishing or scam"
TOR = "Tor exit"
SCANNER = "Internet scanner"
FILE = "Malware file"
TLS = "Malware TLS certificate"
JA3 = "Malware TLS fingerprint"
GUARD = "Well-known sites, never flagged"
ATTACKED = "Attacked a firewall"  # made by Stratum itself (flare.py)
# Categories that mean a host is infected when it keeps trying, even if blocked.
BEACON = {C2, MALWARE}

# How much one match proves, apart from how bad the listed thing is (severity).
ALONE = "alone"  # somebody checked each entry: one match is a finding
SECOND = "second"  # a wide collection: a finding once another list agrees
CONTEXT = "context"  # never a finding, only shown next to one
# Wide collections. They hold a million names between them, made by machines from
# reports and other lists: scam shops, betting sites, a page that was bad once on a
# site that is not. Good to block, but one lookup does not mean a client is infected.
# Measured on 2027-01-01: 2,701 names of HaGeZi and 309 of Phishing.Database were
# among the million most used sites, such as l.instagram.com and nflxvideo.net.
_SECOND = {
    "hagezi_tif",
    "phishing_db",
    "phishing_db_links",
    "phishing_army",
    "digitalside",
    "botvrij",
    "threatview",
    "infoblox",
    "circl_osint",
}
# Lists of where attacks come from, and addresses taken from name lists. A client
# that connects to such an address proves nothing: two of five are cloud servers that
# have a new tenant tomorrow, the rest mostly home routers with changing addresses.
# Firewalls still block them (firewall_feeds.py goes by severity).
_CONTEXT = {"et_compromised", "et_block", "hagezi_tif_ips"}
# Lists of one publisher are one voice.
_FAMILY = {
    "phishing_db_links": "phishing_db",
    "phishing_db_ips": "phishing_db",
    "hagezi_tif_ips": "hagezi_tif",
    "spamhaus_drop6": "spamhaus_drop",
    "flare_scans": "flare",
}


def proof(feed) -> str:
    """ALONE, SECOND or CONTEXT for a Feed."""
    if feed.severity == "low" or feed.id in _CONTEXT:
        return CONTEXT
    return SECOND if feed.id in _SECOND else ALONE


def family(feed_id) -> str:
    return _FAMILY.get(feed_id, feed_id)


_GH = "https://raw.githubusercontent.com/"
_PHISH = _GH + "Phishing-Database/Phishing.Database/master/"

FEEDS = {
    f.id: f
    for f in (
        # ---- Free for anyone, no account ------------------------------------------
        Feed(
            "spamhaus_drop",
            "Spamhaus DROP",
            "https://www.spamhaus.org/drop/drop_v4.json",
            CRIMINAL,
            "high",
            "https://www.spamhaus.org/blocklists/do-not-route-or-peer/",
            parser="spamhaus",
            licence="Free with credit to The Spamhaus Project",
            every=24,
        ),
        Feed(
            "spamhaus_drop6",
            "Spamhaus DROPv6",
            "https://www.spamhaus.org/drop/drop_v6.json",
            CRIMINAL,
            "high",
            "https://www.spamhaus.org/blocklists/do-not-route-or-peer/",
            parser="spamhaus",
            licence="Free with credit to The Spamhaus Project",
            every=24,
        ),
        Feed(
            "feodo",
            "abuse.ch Feodo Tracker",
            "https://feodotracker.abuse.ch/downloads/ipblocklist_recommended.json",
            C2,
            "high",
            "https://feodotracker.abuse.ch/blocklist/",
            parser="feodo",
            licence="CC0",
        ),
        Feed(
            "sslbl_ip",
            "abuse.ch SSL Blacklist: botnet servers",
            "https://sslbl.abuse.ch/blacklist/sslipblacklist.csv",
            C2,
            "high",
            "https://sslbl.abuse.ch/blacklist/",
            parser="sslbl_ip",
            licence="CC0",
        ),
        Feed(
            "sslbl_cert",
            "abuse.ch SSL Blacklist: certificates",
            "https://sslbl.abuse.ch/blacklist/sslblacklist.csv",
            TLS,
            "high",
            "https://sslbl.abuse.ch/blacklist/",
            parser="sslbl_cert",
            licence="CC0",
        ),
        Feed(
            "sslbl_ja3",
            "abuse.ch SSL Blacklist: JA3 fingerprints",
            "https://sslbl.abuse.ch/blacklist/ja3_fingerprints.csv",
            JA3,
            "low",  # abuse.ch warns of false positives
            "https://sslbl.abuse.ch/blacklist/",
            parser="sslbl_ja3",
            licence="CC0",
            every=24,
        ),
        Feed(
            "et_compromised",
            "Emerging Threats compromised hosts",
            "https://rules.emergingthreats.net/blockrules/compromised-ips.txt",
            COMPROMISED,
            "medium",
            "https://rules.emergingthreats.net/",
            licence="ET Open (BSD)",
        ),
        Feed(
            "et_block",
            "Emerging Threats block list",
            "https://rules.emergingthreats.net/fwrules/emerging-Block-IPs.txt",
            CRIMINAL,
            "medium",
            "https://rules.emergingthreats.net/",
            licence="ET Open (BSD)",
        ),
        Feed(
            "certpl",
            "CERT Polska dangerous websites",
            "https://hole.cert.pl/domains/v2/domains.txt",
            PHISHING,
            "high",
            "https://cert.pl/en/warning-list/",
            licence="Any use, also commercial",
        ),
        Feed(
            "phishing_db",
            "Phishing.Database: active domains",
            _PHISH + "phishing-domains-ACTIVE/phishing-domains-ACTIVE.manifest.txt",
            PHISHING,
            "medium",
            "https://github.com/Phishing-Database/Phishing.Database",
            licence="MIT",
            every=24,
            parts=True,
        ),
        Feed(
            "phishing_db_links",
            "Phishing.Database: active pages",
            _PHISH + "phishing-links-ACTIVE/phishing-links-ACTIVE.manifest.txt",
            PHISHING,
            "medium",
            "https://github.com/Phishing-Database/Phishing.Database",
            licence="MIT",
            every=24,
            parts=True,
            option="url-only",
        ),
        Feed(
            "phishing_db_ips",
            "Phishing.Database: active addresses",
            _PHISH + "phishing-IPs-ACTIVE/phishing-IPs-ACTIVE.manifest.txt",
            PHISHING,
            "low",  # mostly shared web hosts
            "https://github.com/Phishing-Database/Phishing.Database",
            licence="MIT",
            every=24,
            parts=True,
        ),
        Feed(
            "hagezi_tif",
            "HaGeZi Threat Intelligence Feeds: domains",
            _GH + "hagezi/dns-blocklists/main/wildcard/tif-onlydomains.txt",
            MIXED,
            "medium",
            "https://github.com/hagezi/dns-blocklists#tif",
            licence="GPL-3.0",
            every=24,
        ),
        Feed(
            "hagezi_tif_ips",
            "HaGeZi Threat Intelligence Feeds: addresses",
            _GH + "hagezi/dns-blocklists/main/ips/tif.txt",
            MIXED,
            "medium",
            "https://github.com/hagezi/dns-blocklists#tifips",
            licence="GPL-3.0",
            every=24,
        ),
        Feed(
            "digitalside",
            "DigitalSide Threat-Intel",
            _GH + "davidonzo/Threat-Intel/master/lists/latestdomains.txt",
            REPORTED,
            "medium",
            "https://osint.digitalside.it/",
            licence="MIT",
            more=(
                _GH + "davidonzo/Threat-Intel/master/lists/latestips.txt",
                _GH + "davidonzo/Threat-Intel/master/lists/latesturls.txt",
            ),
        ),
        Feed(
            "botvrij",
            "Botvrij.eu",
            "https://www.botvrij.eu/data/ioclist.domain.raw",
            REPORTED,
            "medium",
            "https://www.botvrij.eu/",
            licence="Free, also commercial; no resale",
            every=24,
            more=tuple(
                f"https://www.botvrij.eu/data/ioclist.{kind}.raw"
                for kind in ("hostname", "ip-dst", "url", "sha256", "sha1", "md5")
            ),
        ),
        Feed(
            "threatview",
            "Threatview.io high confidence",
            "https://threatview.io/Downloads/IP-High-Confidence-Feed.txt",
            REPORTED,
            "medium",
            "https://threatview.io/",
            licence="Free community feed (no licence text)",
            every=24,
            more=(
                "https://threatview.io/Downloads/DOMAIN-High-Confidence-Feed.txt",
                "https://threatview.io/Downloads/High-Confidence-CobaltStrike-C2%20-Feeds.txt",
                "https://threatview.io/Downloads/URL-High-Confidence-Feed.txt",
                "https://threatview.io/Downloads/SHA-HASH-FEED.txt",
                "https://threatview.io/Downloads/MD5-HASH-ALL.txt",
            ),
        ),
        Feed(
            "ipsum",
            "IPsum (addresses on 3 or more blocklists)",
            _GH + "stamparm/ipsum/master/ipsum.txt",
            ATTACKER,
            "low",
            "https://github.com/stamparm/ipsum",
            parser="ipsum",
            licence="Unlicense (public domain)",
            every=24,
        ),
        Feed(
            "blocklist_de",
            "blocklist.de attackers",
            "https://lists.blocklist.de/lists/all.txt",
            ATTACKER,
            "low",
            "https://www.blocklist.de/en/export.html",
            licence="Free (no licence text)",
        ),
        Feed(
            "cins",
            "CINS Army list",
            "https://cinsscore.com/list/ci-badguys.txt",
            ATTACKER,
            "low",
            "https://cinsscore.com/",
            licence="Free, use as you see fit",
        ),
        Feed(
            "tor_exits",
            "Tor exit nodes",
            "https://check.torproject.org/torbulkexitlist",
            TOR,
            "low",
            "https://check.torproject.org/",
            licence="Public list of The Tor Project",
        ),
        Feed(
            "scanners",
            "Maltrail known Internet scanners",
            _GH + "stamparm/maltrail/master/data/mass_scanner.txt",
            SCANNER,
            "low",
            "https://github.com/stamparm/maltrail",
            licence="MIT",
            every=24,
            more=(_GH + "stamparm/maltrail/master/data/mass_scanner_cidr.txt",),
        ),
        Feed(
            "infoblox",
            "Infoblox Threat Intel",
            _GH + "infobloxopen/threat-intelligence/main/indicators/misp/manifest.json",
            MIXED,
            "medium",
            "https://github.com/infobloxopen/threat-intelligence",
            parser="misp",
            licence="CC BY 4.0",
            every=24,
            option="730",
        ),
        Feed(
            "circl_osint",
            "CIRCL OSINT feed",
            "https://www.circl.lu/doc/misp/feed-osint/manifest.json",
            REPORTED,
            "medium",
            "https://www.circl.lu/doc/misp/feed-osint/",
            parser="misp",
            licence="No licence text; events marked TLP:CLEAR",
            every=24,
            option="90",
        ),
        # Not a threat list. A name on it is never flagged because a list names the
        # whole site: lists that are built from web addresses name popular sites by
        # mistake. A longer name under one of these sites can still match.
        Feed(
            "majestic",
            "Majestic Million top 10,000 sites",
            _GH + "MISP/misp-warninglists/main/lists/majestic_million/list.json",
            GUARD,
            "low",
            "https://github.com/MISP/misp-warninglists",
            parser="warninglist",
            licence="CC BY 3.0 (Majestic), CC0 (MISP warning lists)",
            every=168,
        ),
        # ---- Free with an account key ----------------------------------------------
        Feed(
            "urlhaus",
            "abuse.ch URLhaus",
            "https://urlhaus-api.abuse.ch/v2/files/exports/{key}/recent.csv",
            DOWNLOAD,
            "high",
            "https://urlhaus.abuse.ch/",
            needs="abuse",
            parser="urlhaus",
            licence="CC0, fair use; a business may need a paid plan",
        ),
        Feed(
            "threatfox",
            "abuse.ch ThreatFox",
            "https://threatfox-api.abuse.ch/api/v1/",
            MALWARE,
            "high",
            "https://threatfox.abuse.ch/",
            needs="abuse",
            parser="threatfox",
            licence="CC0, fair use; a business may need a paid plan",
        ),
        Feed(
            "malwarebazaar",
            "abuse.ch MalwareBazaar",
            "https://mb-api.abuse.ch/v2/files/exports/{key}/recent.csv",
            FILE,
            "high",
            "https://bazaar.abuse.ch/",
            needs="abuse",
            parser="bazaar",
            licence="CC0, fair use; a business may need a paid plan",
        ),
        Feed(
            "abuseipdb",
            "AbuseIPDB blacklist",
            "https://api.abuseipdb.com/api/v2/blacklist?confidenceMinimum=90&limit=10000",
            ATTACKER,
            "low",
            "https://www.abuseipdb.com/",
            needs="abuseipdb",
            licence="Free plan: 10,000 addresses, 5 downloads a day",
            every=24,
        ),
        Feed(
            "otx",
            "AlienVault OTX subscribed pulses",
            "https://otx.alienvault.com/api/v1/pulses/subscribed?limit=50&modified_since={since}",
            "Named in a community threat report",
            "low",  # anyone can publish a pulse: context, never a finding alone
            "https://otx.alienvault.com/",
            needs="otx",
            parser="otx",
            licence="Free account; reports are written by the community",
            every=24,
        ),
        # ---- Not for commercial use without the publisher's consent ------------------
        Feed(
            "c2intel",
            "C2IntelFeeds",
            _GH + "drb-ra/C2IntelFeeds/master/feeds/IPC2s-30day.csv",
            C2,
            "high",
            "https://github.com/drb-ra/C2IntelFeeds",
            parser="labelled",
            terms="noncommercial",
            licence="CC BY-NC-SA 4.0",
            every=24,
            more=(_GH + "drb-ra/C2IntelFeeds/master/feeds/DNSC2Domains-30day.csv",),
        ),
        Feed(
            "dshield",
            "SANS ISC DShield block list",
            "https://feeds.dshield.org/feeds/block.txt",
            ATTACKER,
            "low",
            "https://www.dshield.org/feeds_doc.html",
            parser="dshield",
            terms="noncommercial",
            licence="CC BY-NC-SA 4.0 with credit to SANS ISC; its feed page allows commercial use without resale",
            every=24,
        ),
        Feed(
            "openphish",
            "OpenPhish community feed",
            _GH + "openphish/public_feed/refs/heads/main/feed.txt",
            PHISHING,
            "high",
            "https://openphish.com/phishing_feeds.html",
            terms="noncommercial",
            licence="Personal use; a business needs OpenPhish's written consent",
        ),
        Feed(
            "phishing_army",
            "Phishing Army",
            "https://phishing.army/download/phishing_army_blocklist_extended.txt",
            PHISHING,
            "medium",
            "https://phishing.army/",
            terms="noncommercial",
            licence="CC BY-NC 4.0",
            every=24,
        ),
        Feed(
            "binarydefense",
            "Binary Defense ban list",
            "https://www.binarydefense.com/banlist.txt",
            ATTACKER,
            "low",
            "https://www.binarydefense.com/",
            terms="noncommercial",
            licence="Not for use in paid services",
            every=24,
        ),
        Feed(
            "greensnow",
            "GreenSnow attackers",
            "https://blocklist.greensnow.co/greensnow.txt",
            ATTACKER,
            "low",
            "https://greensnow.co/",
            terms="noncommercial",
            licence="All rights reserved; no republication",
            every=24,
        ),
    )
}

KEYS = {
    "abuse": {
        "name": "abuse.ch Auth-Key",
        "where": "https://auth.abuse.ch/",
        "env": "STRATUM_ABUSECH_KEY",
    },
    "abuseipdb": {
        "name": "AbuseIPDB API key",
        "where": "https://www.abuseipdb.com/account/api",
        "env": "STRATUM_ABUSEIPDB_KEY",
    },
    "otx": {
        "name": "AlienVault OTX key",
        "where": "https://otx.alienvault.com/api",
        "env": "STRATUM_OTX_KEY",
    },
}

CREDIT = (
    "DROP data © The Spamhaus Project. Feodo Tracker, SSL Blacklist, URLhaus, ThreatFox and "
    "MalwareBazaar data by abuse.ch. Block lists by Proofpoint Emerging Threats. Warning list by "
    "CERT Polska. Domain boundaries from the Public Suffix List (MPL-2.0). "
    "Phishing.Database (MIT). HaGeZi Threat Intelligence Feeds (GPL-3.0). IPsum and "
    "Maltrail by Miroslav Stampar. DigitalSide Threat-Intel (MIT). Botvrij.eu. Threatview.io. "
    "blocklist.de. CINS Army by Sentinel IPS. Exit list by The Tor Project. Infoblox Threat Intel "
    "(CC BY 4.0). CIRCL OSINT feed. Majestic Million (CC BY 3.0) through the MISP warning lists."
)


# ---- Cleaning one value -------------------------------------------------------------


@functools.lru_cache(maxsize=65536)  # the same few thousand addresses, row after row
def public_ip(value):
    try:
        ip = ipaddress.ip_address(str(value).strip().strip("[]"))
    except ValueError:
        return None
    if ip.version == 6 and ip.ipv4_mapped:
        ip = ip.ipv4_mapped
    return str(ip) if ip.is_global else None


def public_net(value):
    try:
        net = ipaddress.ip_network(str(value).strip(), strict=False)
    except ValueError:
        return None
    if not net.is_global or net.prefixlen < (8 if net.version == 4 else 19):
        return None  # Never a whole /0-/7: a broken line must not flag the Internet.
    return str(net)


_DOMAIN = re.compile(
    r"^(?=.{4,253}$)(?:[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9])?\.)+(?:[a-z]{2,63}|xn--[a-z0-9-]{2,59})$"
)


def tidy(name):
    """A name as it is compared: lower case, no dots around it."""
    return str(name or "").strip().strip(".").lower()


def shared(name):
    """True when the name is a big provider's own, which no list may flag."""
    parts = name.split(".")
    return any(".".join(parts[i:]) in SHARED for i in range(len(parts)))


_suffixes: list = []


def suffixes():
    """The Public Suffix List (publicsuffix.org, MPL-2.0, shipped unchanged as
    public_suffix_list.dat.gz): (names, names whose every child is one, exceptions)."""
    if not _suffixes:
        exact: set[str] = set()
        wild: set[str] = set()
        keep: set[str] = set()
        try:
            with gzip.open(
                Path(__file__).with_name("public_suffix_list.dat.gz"),
                "rt",
                encoding="utf-8",
            ) as lines:
                for line in lines:
                    rule = line.split("//", 1)[0].strip().split(" ")[0].lower()
                    if not rule:
                        continue
                    target = exact
                    if rule.startswith("!"):
                        rule, target = rule[1:], keep
                    elif rule.startswith("*."):
                        rule, target = rule[2:], wild
                    if not rule.isascii():
                        try:
                            rule = rule.encode("idna").decode()
                        except UnicodeError:
                            continue
                    target.add(rule)
        except OSError:  # The list is missing: the rules below still hold.
            pass
        _suffixes.extend((exact, wild, keep))
    return _suffixes


def registry(name):
    """True for a name that others register under: a public suffix such as com, co.uk
    or github.io. A list line with only such a name would match everybody below it."""
    parts = name.split(".")
    if len(parts) < 2:
        return True
    exact, wild, keep = suffixes()
    if name in keep:
        return False
    if name in exact or name in TENANTS or ".".join(parts[1:]) in wild:
        return True
    return len(parts) == 2 and len(parts[1]) == 2 and parts[0] in _REGISTRY


def domain(value):
    name = tidy(value)
    name = name.removeprefix("*.")
    if not _DOMAIN.match(name) or shared(name) or registry(name):
        return None
    return name


def host_of(url):
    try:
        return httpx.URL(str(url).strip()).host or None
    except (httpx.InvalidURL, ValueError, TypeError):
        return None


def web_address(value):
    """``host/path?query`` of a web address, or None when it names a whole site."""
    text = str(value or "").strip()
    if "://" not in text:
        text = "http://" + text
    try:
        u = httpx.URL(text)
    except (httpx.InvalidURL, ValueError, TypeError):
        return None
    host = (u.host or "").lower().strip(".")
    if not host or u.scheme not in ("http", "https"):
        return None
    if not (public_ip(host) or _DOMAIN.match(host)):
        return None
    path = u.raw_path.decode("ascii", "replace")
    if path in ("", "/"):
        return None
    port = f":{u.port}" if u.port and u.port not in (80, 443) else ""
    out = f"{host}{port}{path}"
    return out if len(out) <= 500 else None


_HEX = re.compile(r"^[0-9a-f]+$")
_HASHES = {32: "md5", 40: "sha1", 64: "sha256"}


def file_hash(value):
    text = str(value or "").strip().lower()
    kind = _HASHES.get(len(text))
    return (kind, text) if kind and _HEX.match(text) else None


def label_text(value, limit=60):
    return re.sub(r"[^\w .:/()+-]", "", str(value or ""))[:limit].strip()


def classify(token, hosts=True):
    """Every indicator one list entry stands for: ``[(kind, value), ...]``.

    A web address gives the address itself and, with ``hosts``, its site.
    """
    text = str(token or "").strip().strip("\"'")
    if not text:
        return []
    low = text.lower()
    if low.startswith(("http://", "https://", "hxxp://", "hxxps://")):
        text = "http" + text[4:] if low.startswith("hxxp") else text
        out = []
        url = web_address(text)
        if url:
            out.append(("url", url))
        host = host_of(text)
        if host and hosts:
            ip = public_ip(host)
            if ip:
                if ip not in NEVER_IPS:
                    out.append(("ip", ip))
            elif domain(host):
                out.append(("domain", domain(host)))
        return out
    if "/" in text:
        head = text.split("/", 1)[0]
        if public_ip(head) or ":" in head:
            net = public_net(text)
            if net:
                return [("cidr", net)]
            return []
        url = web_address(text)
        return [("url", url)] if url else []
    ip = public_ip(text)
    if ip:
        return [] if ip in NEVER_IPS else [("ip", ip)]
    if ":" in text and text.count(":") == 1:  # address:port
        ip = public_ip(text.rsplit(":", 1)[0])
        if ip:
            return [] if ip in NEVER_IPS else [("ip", ip)]
    found = file_hash(text)
    if found:
        return [found]
    name = domain(text)
    return [("domain", name)] if name else []


# ---- Parsers (one per format) ------------------------------------------------------


def _entry(line):
    """The value and the comment of one line of a plain list, hosts file or filter list."""
    line = line.strip()
    if not line or line[0] in "#;!":
        return "", ""
    note = ""
    for mark in (" #", "\t#"):
        if mark in line:
            line, note = line.split(mark, 1)
            break
    line = line.strip()
    if line.startswith("||"):
        line = line[2:].split("^", 1)[0]
    if line.lower().startswith(("http://", "https://", "hxxp")):
        return line.split()[0], note
    fields = re.split(r"[\s,;|]+", line)
    if len(fields) > 1 and fields[0] in ("0.0.0.0", "127.0.0.1", "::", "::1"):
        return fields[1], note  # hosts file
    return fields[0], note


def parse_lines(text, option=""):
    """Plain lists: one address, network, name, web address or hash per line."""
    hosts = option != "url-only"
    for line in text.splitlines():
        value, note = _entry(line)
        if not value:
            continue
        label = label_text(note)
        for kind, item in classify(value, hosts):
            yield kind, item, label


def parse_labelled(text, option=""):
    """``value,what it is`` (C2IntelFeeds)."""
    for row in csv.reader(l for l in text.splitlines() if l and l[0] != "#"):
        if not row:
            continue
        label = label_text(row[1] if len(row) > 1 else "")
        for kind, item in classify(row[0]):
            yield kind, item, label


def parse_spamhaus(text, option=""):
    for line in text.splitlines():
        line = line.strip()
        if not line.startswith("{"):
            continue
        try:
            row = json.loads(line)
        except ValueError:
            continue
        net = public_net(row.get("cidr"))
        if net:
            yield "cidr", net, label_text(row.get("sblid"))


def parse_feodo(text, option=""):
    for row in json.loads(text) or []:
        if not isinstance(row, dict):
            continue
        ip = public_ip(row.get("ip_address"))
        if ip:
            yield "ip", ip, label_text(row.get("malware"))


def _rows(text):
    return csv.reader(l for l in text.splitlines() if l and not l.startswith("#"))


def parse_sslbl_ip(text, option=""):
    """First seen, address, port."""
    for row in _rows(text):
        ip = public_ip(row[1]) if len(row) > 1 else None
        if ip and ip not in NEVER_IPS:
            yield "ip", ip, label_text(f"port {row[2]}" if len(row) > 2 else "")


def parse_sslbl_cert(text, option=""):
    """Listing date, SHA-1 of the certificate, reason."""
    for row in _rows(text):
        found = file_hash(row[1]) if len(row) > 1 else None
        if found and found[0] == "sha1":
            yield "cert", found[1], label_text(row[2] if len(row) > 2 else "")


def parse_sslbl_ja3(text, option=""):
    """JA3, first seen, last seen, reason."""
    for row in _rows(text):
        found = file_hash(row[0]) if row else None
        if found and found[0] == "md5":
            yield "ja3", found[1], label_text(row[3] if len(row) > 3 else "")


def parse_ipsum(text, option=""):
    """``address<tab>number of blocklists``; one or two lists are too often wrong."""
    for line in text.splitlines():
        if not line or line[0] == "#":
            continue
        fields = line.split()
        try:
            count = int(fields[1])
        except (IndexError, ValueError):
            continue
        ip = public_ip(fields[0])
        if ip and count >= 3 and ip not in NEVER_IPS:
            yield "ip", ip, f"On {count} blocklists"


def parse_urlhaus(text, option=""):
    """id, date, url, status, last online, threat, tags, link, reporter."""
    for row in _rows(text):
        if len(row) < 3:
            continue
        label = label_text(row[5] if len(row) > 5 else "")
        for kind, item in classify(row[2]):
            yield kind, item, label


def parse_threatfox(text, option=""):
    body = json.loads(text)
    if not isinstance(body, dict) or body.get("query_status") not in (
        "ok",
        "no_result",
    ):
        raise ValueError(
            "ThreatFox answered "
            + label_text(body.get("query_status") if isinstance(body, dict) else "?")
        )
    for row in body.get("data") or []:
        if not isinstance(row, dict):
            continue
        try:
            if int(row.get("confidence_level") or 0) < 50:
                continue
        except (TypeError, ValueError):
            continue
        kind, value = str(row.get("ioc_type") or ""), str(row.get("ioc") or "")
        label = label_text(row.get("malware_printable") or row.get("threat_type"))
        if kind == "ip:port":
            address, _, port = value.rpartition(":")
            ip = public_ip(address)
            if ip and ip not in NEVER_IPS:
                yield (
                    "ip",
                    ip,
                    label_text(f"{label} port {port}" if port.isdigit() else label),
                )
        elif kind in ("domain", "url"):
            for k, item in classify(value):
                yield k, item, label
        elif kind in ("sha256_hash", "md5_hash", "sha1_hash"):
            found = file_hash(value)
            if found:
                yield found[0], found[1], label


def parse_bazaar(text, option=""):
    """first seen, sha256, md5, sha1, reporter, file name, type, mime, signature, ..."""
    for row in _rows(text):
        row = [c.strip().strip('"') for c in row]
        if len(row) < 4:
            continue
        label = label_text(
            (row[8] if len(row) > 8 and row[8] not in ("", "n/a") else "")
            or (row[6] if len(row) > 6 else "")
        )
        for cell in row[1:4]:
            found = file_hash(cell)
            if found:
                yield found[0], found[1], label


def parse_dshield(text, option=""):
    """SANS ISC block list: start, end, prefix length, attacks, name, country, email."""
    for line in text.splitlines():
        if not line or line[0] == "#":
            continue
        fields = line.split("\t")
        if len(fields) < 3 or not fields[2].isdigit():
            continue
        net = public_net(f"{fields[0]}/{fields[2]}")
        if net:
            yield "cidr", net, label_text(fields[4] if len(fields) > 4 else "")


_OTX = {
    "IPv4": "ip",
    "IPv6": "ip",
    "CIDR": "cidr",
    "domain": "domain",
    "hostname": "domain",
    "URL": "url",
    "FileHash-MD5": "md5",
    "FileHash-SHA1": "sha1",
    "FileHash-SHA256": "sha256",
    "JA3": "ja3",
    "SSLCertFingerprint": "cert",
}


def parse_otx(text, option=""):
    """One page of subscribed pulses: results[].indicators[] with indicator and type."""
    body = json.loads(text)
    if not isinstance(body, dict) or not isinstance(body.get("results"), list):
        raise ValueError("OTX answered without results")  # noqa: TRY004 - a bad download
    for pulse in body["results"]:
        if not isinstance(pulse, dict):
            continue
        label = label_text(pulse.get("name"))
        for row in pulse.get("indicators") or []:
            if not isinstance(row, dict) or row.get("is_active") in (0, False):
                continue
            kind = _OTX.get(str(row.get("type") or ""))
            value = str(row.get("indicator") or "")
            if kind in ("ip", "cidr", "domain", "url"):
                for found, item in classify(value, hosts=False):
                    if found == kind:
                        yield kind, item, label
            elif kind:
                found = file_hash(value.replace(":", ""))
                want = {"cert": "sha1", "ja3": "md5"}.get(kind, kind)
                if found and found[0] == want:
                    yield kind, found[1], label


# MISP attribute types that name something Stratum can compare.
_MISP = {
    "ip-dst": "ip",
    "ip-src": "ip",
    "ip-dst|port": "ip",
    "ip-src|port": "ip",
    "domain": "domain",
    "hostname": "domain",
    "hostname|port": "domain",
    "domain|ip": "domain",
    "url": "url",
    "md5": "md5",
    "sha1": "sha1",
    "sha256": "sha256",
    "filename|md5": "md5",
    "filename|sha1": "sha1",
    "filename|sha256": "sha256",
    "x509-fingerprint-sha1": "cert",
    "ja3-fingerprint-md5": "ja3",
}


def parse_misp(text, option=""):
    """One MISP event: Event.Attribute[] and Event.Object[].Attribute[], only the
    attributes its author marked for detection (to_ids). A web address stays a web
    address: the site it is on is not flagged with it."""
    body = json.loads(text)
    event = body.get("Event") if isinstance(body, dict) else None
    if not isinstance(event, dict):
        raise ValueError("Not a MISP event")  # noqa: TRY004 - a bad download
    label = label_text(event.get("info"))
    rows = list(event.get("Attribute") or [])
    for part in event.get("Object") or []:
        if isinstance(part, dict):
            rows += part.get("Attribute") or []
    for row in rows:
        if not isinstance(row, dict) or not row.get("to_ids") or row.get("deleted"):
            continue
        kind = _MISP.get(str(row.get("type") or ""))
        value = str(row.get("value") or "").strip()
        if not kind or not value:
            continue
        first, _, second = value.partition("|")
        if kind in ("ip", "url"):
            for found, item in classify(first, hosts=False):
                if found == kind:
                    yield kind, item, label
        elif kind == "domain":
            name = domain(first)
            if name:
                yield "domain", name, label
            if row.get("type") == "domain|ip":
                for found, item in classify(second, hosts=False):
                    if found == "ip":
                        yield "ip", item, label
        else:
            found = file_hash((second or first).replace(":", ""))
            want = {"cert": "sha1", "ja3": "md5"}.get(kind, kind)
            if found and found[0] == want:
                yield kind, found[1], label


def parse_warninglist(text, option=""):
    """A MISP warning list of names: {"list": [name, ...]}."""
    body = json.loads(text)
    if not isinstance(body, dict) or not isinstance(body.get("list"), list):
        raise ValueError("Not a warning list")  # noqa: TRY004 - a bad download
    for value in body["list"]:
        name = tidy(value)
        if _DOMAIN.match(name):
            yield GOOD, name, ""


PARSERS = {
    "lines": parse_lines,
    "labelled": parse_labelled,
    "spamhaus": parse_spamhaus,
    "feodo": parse_feodo,
    "sslbl_ip": parse_sslbl_ip,
    "sslbl_cert": parse_sslbl_cert,
    "sslbl_ja3": parse_sslbl_ja3,
    "ipsum": parse_ipsum,
    "urlhaus": parse_urlhaus,
    "threatfox": parse_threatfox,
    "bazaar": parse_bazaar,
    "dshield": parse_dshield,
    "otx": parse_otx,
    "misp": parse_misp,
    "warninglist": parse_warninglist,
}


# What Stratum Flare lists (flare.py). These are not in FEEDS: there is nothing to
# download or to switch, and only sites with the plugin are told about them.
# Entries of the file firewalls read. Here, because firewall_feeds.py needs it while flare.py
# may be half loaded.
FLARE_ROOM = 10_000
FLARE = {
    "flare": Feed("flare", "Stratum Flare", "", ATTACKED, "medium", ""),
    # Scanners try every published server, so an allowed connection means little.
    "flare_scans": Feed("flare_scans", "Stratum Flare", "", SCANNER, "low", ""),
}
