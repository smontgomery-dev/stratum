"""What a match in Security › Intrusion detection means, in words for an administrator
who has never seen a detection rule.

A rule's authors describe it for specialists: a prefix, a class and a severity. Here
that becomes a severity, a grade (which preset shows it) and a topic, and a topic has a
headline, an explanation, and steps in the order to do them.
"""

import re

SERIOUS = {
    "trojan-activity", "command-and-control", "domain-c2", "exploit-kit", "coin-mining",
    "credential-theft", "targeted-activity", "successful-admin", "successful-user",
    "shellcode-detect",
}  # fmt: skip
NOTABLE = SERIOUS | {
    "attempted-admin", "attempted-user", "web-application-attack", "social-engineering",
    "attempted-dos", "denial-of-service", "system-call-detect", "default-login-attempt",
}  # fmt: skip
CLASS = re.compile(r"\bclasstype:\s*([\w-]+)\s*;")
LEVEL = re.compile(r"\bsignature_severity (\w+)")
SURE = re.compile(r"\bconfidence (\w+)")
MSG = re.compile(r'\bmsg:\s*"((?:[^"\\]|\\.)*)"\s*;')

# The presets, narrowest first. A site shows the matches up to its number.
PRESETS = {"clear": 1, "recommended": 2, "all": 3}
RECOMMENDED = PRESETS["recommended"]
# Old or special rule families. They need somebody who knows the rule.
SPECIAL = {
    "ACTIVEX", "SCADA", "SCAN", "NETBIOS", "DOS", "FTP", "SMTP", "VOIP", "SNMP", "RPC",
    "TELNET", "SQL", "IMAP", "POP3", "MISC",
}  # fmt: skip
# Judged by how a program calls itself, or by bytes that large downloads can contain too.
UNSURE = {"USER_AGENTS", "SHELLCODE"}
# Ideas for somebody who looks for traces. Never a reason to act alone.
HINTS = {"HUNTING"}


# Lists of addresses that belong to criminals as a whole. The other lists in these rules
# are of computers that scan or were broken into, and many of those serve websites too.
LISTED = re.compile(r'"ET (?:DROP Spamhaus|Threatview\.io) ')


def _parts(rule):
    """(source, family, name, class) of a rule: ("ET", "MALWARE", "ET MALWARE …", "…")."""
    name = m[1] if (m := MSG.search(rule)) else ""
    source, _, rest = name.partition(" ")
    kind = m[1] if (m := CLASS.search(rule)) else ""
    return source, rest.partition(" ")[0], name, kind


def severity(rule):
    """high, medium or low, from what the rule says about itself."""
    _, family, _, kind = _parts(rule)
    level = m[1] if (m := LEVEL.search(rule)) else ""
    sure = m[1] if (m := SURE.search(rule)) else ""
    if family in HINTS:
        return "low"
    if LISTED.search(rule):
        return "medium"
    if (
        kind in SERIOUS
        and family not in UNSURE
        and level in ("Critical", "Major")
        and sure in ("High", "Medium")
    ):
        return "high"
    return "medium" if kind in NOTABLE and sure != "Low" else "low"


def grade(rule):
    """The first preset that shows the rule."""
    level = severity(rule)
    if level == "high":
        sure = SURE.search(rule)
        return PRESETS["clear" if sure and sure[1] == "High" else "recommended"]
    source, family, _, _ = _parts(rule)
    if level == "low" or source == "GPL" or family in SPECIAL:
        return PRESETS["all"]
    return RECOMMENDED


def topic(rule):
    """What the rule is about: a key of TOPICS."""
    about = _topic(rule)
    # A question for a name says less than a connection, and often a DNS server asks it.
    asked = rule.startswith("alert dns ") and about in ASKED
    return "lookup" if asked else about


ASKED = {"malware", "ransom", "miner", "password", "phishing", "breach", "download", "attack"}  # fmt: skip


def _topic(rule):
    _, family, name, kind = _parts(rule)
    if family in ("DROP", "CINS", "COMPROMISED", "Threatview.io"):
        return "listed"
    if family in ("MALWARE", "WORM", "MOBILE_MALWARE", "USER_AGENTS", "COINMINER"):
        if re.search(r"ransom", name, re.IGNORECASE):
            return "ransom"
        if family == "COINMINER" or kind == "coin-mining":
            return "miner"
        return "malware"
    if family == "PHISHING":
        given = re.search(r"\bsuccessful\b", name, re.IGNORECASE)
        return "password" if given else "phishing"
    if kind == "social-engineering":
        return "phishing"
    if re.search(r"web ?shell", name, re.IGNORECASE):
        return "breach"
    if kind in ("successful-admin", "successful-user"):
        return "breach"
    if family in ("EXPLOIT_KIT", "WEB_CLIENT", "ACTIVEX", "ATTACK_RESPONSE", "SHELLCODE"):  # fmt: skip
        return "download"
    if family == "ADWARE_PUP":
        return "unwanted"
    if family == "REMOTE_ACCESS":
        return "remote"
    if family in ("TOR", "DYN_DNS", "FILE_SHARING"):
        return "hidden"
    if kind == "coin-mining":
        return "miner"
    if kind in ("command-and-control", "domain-c2", "targeted-activity"):
        return "malware"
    if family in ("WEB_SPECIFIC_APPS", "WEB_SERVER", "EXPLOIT", "SCAN") or family in SPECIAL:  # fmt: skip
        return "attack"
    return "malware" if kind == "trojan-activity" else "other"


def seen(about, outside):
    """(severity, grade, topic) of a match, when the client is a computer on the
    internet. Every site that can be reached from there is attacked all day. That is no
    news, unless an attack worked. And it is the server that has a problem, not the
    stranger."""
    level, _, what = about
    if not outside or what == "breach":
        return about
    if level == "high":
        return about[0], about[1], "outside" if what == "attack" else "breach"
    return "low", PRESETS["all"], "outside"


OFF = "Take it off the network now: unplug the cable or turn off its Wi-Fi. Leave it switched on."  # fmt: skip
SCAN = "Run a full antivirus scan. If it finds malware, reinstalling the computer is safest."  # fmt: skip
PASSWORDS = ("From another computer, change the passwords of the person who uses it, email "
            "first.")  # fmt: skip
HELP = ("If more than one computer shows this, or you are not sure, get help from a security "
       "specialist.")  # fmt: skip

# headline: {who} is the client, {where} the sites it was seen with, {may} "probably" or
# "may" by how serious the match is.
TOPICS = {
    "malware": {
        "head": "{who} {may} malware",
        "means": "It talked to {where} in a way that known malware does.",
        "steps": [OFF, SCAN, PASSWORDS, HELP],
        "fine": "If the scan finds nothing and this does not come back, it was a false alarm.",
    },
    "ransom": {
        "head": "{who} {may} ransomware",
        "means": "It talked to {where} in a way that known ransomware does. Ransomware locks "
        "files, also on shared folders.",
        "steps": [
            "Take it off the network right now: unplug the cable or turn off its Wi-Fi. Do not restart it.",
            "Look at your shared folders. If files have strange names or do not open, disconnect the file server too.",
            "Check that your backups are safe and not connected to the network.",
            "Get help from a security specialist before you clean or restore anything.",
        ],
        "fine": "If a full antivirus scan finds nothing and no files changed, it was probably a false alarm.",
    },
    "miner": {
        "head": "{who} {may} a program that mines cryptocurrency",
        "means": "It talked to {where} the way miners do. They use the computer's power to "
        "earn money for somebody else, and often come with other malware.",
        "steps": [
            "Ask the person who uses it whether they installed it.",
            SCAN,
            "Install the updates that are missing. Miners often come in through old programs.",
        ],
        "fine": "If somebody here mines on purpose and may do so, mark it as normal.",
    },
    "password": {
        "head": "Somebody at {who} {typed} a password into a fake website",
        "means": "A form was sent to {where}, which looks like a copy of a real sign-in page.",
        "steps": [
            "Call the person now and ask which password it was.",
            "Change that password right away, everywhere it is used.",
            "Turn on two-step sign-in for that account.",
            "Look at the account's recent sign-ins and mail forwarding rules. Remove what the person does not know.",
        ],
        "fine": "If the person knows the site and it is the real one, mark it as normal.",
    },
    "phishing": {
        "head": "{who} opened a website that looks fake",
        "means": "The page at {where} looks like ones that steal passwords or trick people "
        "into calling or installing something.",
        "steps": [
            "Ask the person whether they typed a password, called a number or installed something there.",
            "If they typed a password, change it now and turn on two-step sign-in.",
            "If they installed something, take the computer off the network and scan it.",
            "If it came by email, delete that email and warn the others who got it.",
        ],
        "fine": "If the person only looked and closed the page, nothing more is needed.",
    },
    "download": {
        "head": "{who} received something harmful from a website",
        "means": "What {where} sent looks like code that attacks a browser or loads malware. "
        "It may not have worked.",
        "steps": [
            "Ask the person what they opened, and whether they ran a file or pasted a command.",
            "If they did, take the computer off the network.",
            SCAN,
            "Update the browser and the operating system.",
        ],
        "fine": "An up-to-date browser stops most of these. If the scan finds nothing, no more is needed.",
    },
    "breach": {
        "head": "A break-in may have worked at {where}",
        "means": "The traffic between {who} and {where} looks like somebody controls a server that was broken into.",
        "steps": [
            "Find out whose server {where} is.",
            (
                "If it is yours, take it off the network and get help from a security specialist. "
                "Do not delete anything: it is evidence."
            ),
            "If it is not yours, take {who} off the network and scan it.",
            "Change the passwords that were used on that server.",
        ],
        "fine": "Tools of administrators and security tests can look like this. Ask who worked on it at that time.",
    },
    "lookup": {
        "head": "{who} asked for the address of a known bad site",
        "means": "It looked up {where}. Malware and fake websites do this right before a connection.",
        "steps": [
            (
                "If {who} is your DNS server, it asked for another computer. Its log shows which "
                "one: go on with that computer."
            ),
            "Ask the person who uses it what they opened. A link in an email is enough to cause this.",
            SCAN,
            (
                "If the scan finds something or this comes back, take the computer off the "
                "network and change its user's passwords."
            ),
        ],
        "fine": "Security programs and email filters look up such names too. If that is what "
        "it is, mark it as normal.",
    },
    "listed": {
        "head": "{who} connected to an address with a bad reputation",
        "means": "{where} is on a public list of addresses used for attacks, spam or malware.",
        "steps": [
            "Ask what the person or the program wanted there.",
            "If nobody can explain it, run a full scan with your antivirus program.",
            "Block the address in the firewall if nobody needs it.",
        ],
        "fine": "Such lists also hit harmless sites that share an address with a bad one.",
    },
    "attack": {
        "head": "{who} sent an attack to {where}",
        "means": "It sent a request that tries to use a weakness in a website or device. "
        "Whether it worked is not known.",
        "steps": [
            "Ask whether somebody runs a security test or a scanner on that computer.",
            "If nobody does, treat it as infected: take it off the network and scan it.",
            "If {where} is yours, install its updates.",
        ],
        "fine": "Security scanners do this on purpose. If that is what it is, mark it as normal.",
    },
    "outside": {
        "head": "Somebody on the internet tries to break in at {where}",
        "means": "The computer {who} tried to use a weakness. Everything open to the internet "
        "gets these. Whether it worked is not known.",
        "steps": [
            "Install the updates for {where}.",
            "If it does not have to be reachable from the internet, close it in the firewall.",
            "Block {who} in the firewall if it does not stop.",
        ],
        "fine": "When {where} is up to date, these attempts are harmless.",
    },
    "unwanted": {
        "head": "{who} has an unwanted program",
        "means": "A program that shows advertising or collects data talked to {where}. "
        "Annoying rather than dangerous.",
        "steps": [
            "Look at the installed programs and browser extensions, and remove what nobody needs.",
            SCAN,
        ],
        "fine": "If the program is wanted here, mark it as normal.",
    },
    "remote": {
        "head": "{who} uses a program for remote control",
        "means": "It talked to {where}. Such a program lets somebody control the computer "
        "remotely. IT departments use them, and so do criminals.",
        "steps": [
            "Ask whether your IT or a supplier uses this program.",
            "If nobody knows it, take the computer off the network, remove the program and scan the computer.",
        ],
        "fine": "If it belongs to your IT, mark it as normal.",
    },
    "hidden": {
        "head": "{who} uses a service that hides where traffic goes",
        "means": "It talked to {where}. Services like this are legal, but malware uses them too.",
        "steps": [
            "Ask the person whether they use it, and what for.",
            "If nobody knows it, scan the computer.",
        ],
        "fine": "If it is wanted here, mark it as normal.",
    },
    "other": {
        "head": "{who} did something unusual",
        "means": "Its traffic with {where} matches a detection rule. The rule's name is under Technical details.",
        "steps": [
            "Ask what the computer was doing at that time.",
            "If nobody can explain it, run a full scan with your antivirus program.",
        ],
        "fine": "Many matches of this kind are harmless. If it is normal here, mark it as normal.",
    },
    "own": {
        "head": "{who} matches your rule “{rule}”",
        "means": "It was seen with {where}. Somebody in your organization wrote this rule.",
        "steps": ["Ask the person who wrote the rule what to do."],
        "fine": "If this client may do it, mark it as normal.",
    },
    "test": {
        "head": "Detection works: {who} opened the test page",
        "means": "What the firewall sent arrived here and was compared with the rules.",
        "steps": [],
        "fine": "Nothing to do. This is not a threat.",
    },
}


def _places(hosts):
    named = [h for h in dict.fromkeys(hosts) if h]
    if not named:
        return "an unknown address"
    more = len(named) - 2
    if more > 0:
        return f"{named[0]}, {named[1]} and {more} more"
    return " and ".join(named)


def tell(topic, severity, who, hosts, rule=""):
    """{"head", "means", "steps", "fine"} for one client and one topic."""
    words = TOPICS.get(topic.partition(":")[0], TOPICS["other"])
    fill = {
        "who": who,
        "where": _places(hosts),
        "may": "probably has" if severity == "high" else "may have",
        "typed": "probably typed" if severity == "high" else "may have typed",
        "rule": rule,
    }

    def put(text):
        # One pass: a name from the network that looks like {who} stays what it is.
        return re.sub(r"\{(\w+)\}", lambda m: fill[m[1]], text)

    return {
        "head": put(words["head"]),
        "means": put(words["means"]),
        "steps": [put(s) for s in words["steps"]],
        "fine": put(words["fine"]),
    }
