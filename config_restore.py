"""Restore plans: the CLI lines that take a configuration back to an earlier backup.

Stratum never sends them. Backups hold no secrets, so a full restore from them is not
possible; what differs is turned into lines an administrator reviews and pastes. Lines
that cannot be planned safely are listed for doing by hand instead.
"""

import re

from config_reader import REDACTED

CLI = ("nxos", "eos", "ios", "cbs", "aoscx", "aoss")
# What each device can do by itself, for platforms whose backup is not CLI text.
NATIVE = {
    "junos": "Junos keeps its own earlier configurations: compare with “show system rollback compare”, then load one with “rollback”, check it and “commit confirmed”.",
    "fortigate": "A FortiGate keeps revisions and restores full configuration files under its own Configuration menu. Use the comparison to see what to put back.",
    "iosxe": "Use the comparison to see what to put back. If the switch archives its configuration, “configure replace” with an archived file does the whole restore.",
    "c9800": "Use the comparison to see what to put back. If the controller archives its configuration, “configure replace” with an archived file does the whole restore.",
    "unifi": "Use the comparison to see what to put back in UniFi Network, or restore a UniFi backup file there.",
}
# Settings with one value: the new line replaces the old one, so nothing is removed first.
SINGLE = re.compile(
    r"(description|hostname|name|mtu|speed|duplex|bandwidth|ip default-gateway|spanning-tree mode"
    r"|switchport mode|switchport access vlan|switchport voice vlan"
    r"|switchport trunk native vlan|switchport trunk allowed vlan"
    r"|vlan access|vlan trunk native|ip address)\b"
)
# A list each line adds to: only the difference may be removed or added.
LISTS = re.compile(r"(vlan|vlan trunk allowed) ([\d,-]+)")
PHYSICAL = re.compile(
    r"interface (?!vlan|loopback|lo\d|port-channel|po\d|tunnel|nve|lag|bvi|range|trk)",
    re.IGNORECASE,
)
ACL = re.compile(r"(?:ip |ipv6 |mac |arp )?access-list\b", re.IGNORECASE)
# Several lines of free text up to a closing mark.
BANNER = re.compile(r"\s*banner\b")
SKIP = ("exit", "end", "exit-address-family")
NOTES = (
    "Nothing is sent to the device. Review every line, then paste it in configuration mode.",
    "Work from the console or out of band if a line touches the port, VLAN or route you are connected through.",
    "Take a new backup when you are done and compare it with this version.",
)


class Node:
    def __init__(self, line, depth=-1):
        self.line = line
        self.depth = depth
        self.children: dict[str, Node] = {}


def parse(text):
    """(tree of lines by indentation, banner lines). Repeated lines count once."""
    root = Node("")
    banners = []
    stack = [root]
    mark = None
    for raw in text.split("\n"):
        line = raw.strip()
        if mark:
            banners.append(raw)
            if mark in raw:
                mark = None
            continue
        if BANNER.match(raw):
            banners.append(raw)
            opened = re.match(r"\s*banner(?: \S+)? (\^C|\S)", raw)
            mark = opened[1] if opened else "EOF"
            if opened and raw.count(mark) > 1:
                mark = None
            continue
        if not line or line in SKIP or line.startswith(("!", ";")):
            continue
        depth = len(raw) - len(raw.lstrip())
        while stack[-1].depth >= depth:
            stack.pop()
        node = stack[-1].children.setdefault(line, Node(line))
        node.depth = depth
        stack.append(node)
    return root, banners


def vlans(value):
    out = set()
    for part in value.split(","):
        low, _, high = part.partition("-")
        if low.isdigit() and (high or low).isdigit():
            out |= set(range(int(low), int(high or low) + 1))
    return out


def ranges(numbers):
    out: list[list[int]] = []
    for n in sorted(numbers):
        if out and out[-1][1] == n - 1:
            out[-1][1] = n
        else:
            out.append([n, n])
    return ",".join(str(a) if a == b else f"{a}-{b}" for a, b in out)


def undo(line):
    if line.startswith("no "):
        return line[3:]
    numbered = re.match(r"(\d+) (?:permit|deny|remark)\b", line)
    return "no " + (numbered[1] if numbered else line)


def key(line):
    if line.startswith("ip address ") and line.endswith(" secondary"):
        return None
    m = SINGLE.match(line)
    return m[1] if m else None


class Plan:
    def __init__(self, platform):
        self.platform = platform
        self.manual = []

    def by_hand(self, path, text):
        self.manual.append(" › ".join([*path, text]))

    def whole(self, node, indent):
        """A section or line with everything under it."""
        if node.line.endswith(REDACTED):
            return []
        out = [" " * indent + node.line]
        for child in node.children.values():
            out += self.whole(child, indent + 1)
        if node.children:
            out.append(" " * indent + "exit")
        return out

    def hidden(self, node, path):
        """Say which lines under a node hold a secret and must be typed in."""
        if node.line.endswith(REDACTED):
            self.by_hand(path, "set " + node.line)
        for child in node.children.values():
            self.hidden(child, [*path, node.line])

    def level(self, now, then, path, indent):
        """(lines that remove, lines that add or change) at one level."""
        pad = " " * indent
        drop, add = [], []
        gone = [n for k, n in now.children.items() if k not in then.children]
        back = [n for k, n in then.children.items() if k not in now.children]
        # Settings with one value.
        ours: dict[str, list] = {}
        for n in then.children.values():
            if key(n.line) and not n.children:
                ours.setdefault(key(n.line), []).append(n)
        touched = {
            key(n.line) for n in gone + back if key(n.line) and not n.children
        } - {None}
        for name in sorted(touched):
            if name in ours:
                add += [pad + n.line for n in ours[name]]
            else:
                drop.append(pad + "no " + name)
        gone = [n for n in gone if n.children or key(n.line) not in touched]
        back = [n for n in back if n.children or key(n.line) not in touched]
        # VLAN lists. Taking out a whole list line would take out VLANs that stay.
        for name in ("vlan", "vlan trunk allowed"):
            mine = [
                {
                    m[2]: n
                    for n in nodes
                    if (m := LISTS.fullmatch(n.line)) and m[1] == name
                }
                for nodes in (now.children.values(), then.children.values())
            ]
            have, want = (set().union(*map(vlans, side)) for side in mine)
            if any(n in mine[0].values() for n in gone) or any(
                n in mine[1].values() for n in back
            ):
                if have - want:
                    drop.append(f"{pad}no {name} {ranges(have - want)}")
                for n in back:
                    # A VLAN with settings of its own is added with them below.
                    if n in mine[1].values() and n.children:
                        add += [pad + x for x in self.whole(n, 0)]
                        self.hidden(n, path)
                plain = (want - have) - set().union(
                    *(vlans(k) for k, n in mine[1].items() if n.children)
                )
                if plain:
                    add.append(f"{pad}{name} {ranges(plain)}")
                gone = [n for n in gone if n not in mine[0].values()]
                back = [n for n in back if n not in mine[1].values()]
        for n in gone:
            if n.line.endswith(REDACTED):
                self.by_hand(path, "check " + n.line + " (not in the earlier version)")
            elif self.platform == "aoss" and re.match(
                r"(?:no )?(?:un)?tagged ", n.line
            ):
                self.by_hand(path, "now “" + n.line + "”: check the VLAN's ports")
            elif not path and PHYSICAL.match(n.line):
                self.by_hand(path, n.line + " was not in the earlier version")
            elif undo(n.line) not in then.children:
                drop.append(pad + undo(n.line))
        for n in back:
            self.hidden(n, path)
            if self.platform == "aoss" and re.match(r"(?:no )?(?:un)?tagged ", n.line):
                self.by_hand(path, "was “" + n.line + "”: set the VLAN's ports")
                continue
            add += [pad + x for x in self.whole(n, 0)]
        # Sections in both.
        for k, n in then.children.items():
            old = now.children.get(k)
            if old is None or not (old.children or n.children):
                continue
            if ACL.match(k):
                add += self.acl(old, n, pad)
                continue
            minus, plus = self.level(old, n, [*path, k], indent + 1)
            if minus or plus:
                add += [pad + k, *minus, *plus, pad + "exit"]
        return drop, add

    def acl(self, now, then, pad):
        """Rule order matters, so rules without numbers mean writing the list again."""
        if list(now.children) == list(then.children):
            return []
        rules = [*now.children, *then.children]
        if all(re.match(r"\d+ ", r) for r in rules):
            gone = [r.split()[0] for r in now.children if r not in then.children]
            back = [r for r in then.children if r not in now.children]
            return [
                pad + then.line,
                *(f"{pad} no {n}" for n in gone),
                *(f"{pad} {r}" for r in back),
                pad + "exit",
            ]
        self.by_hand(
            [],
            f"{then.line} is removed and written again. Where it is applied, "
            "traffic is unfiltered or blocked in between",
        )
        return [pad + "no " + then.line, *(pad + x for x in self.whole(then, 0))]


def plan(platform, current, target):
    if platform not in CLI:
        return {
            "supported": False,
            "lines": [],
            "manual": [],
            "notes": [
                NATIVE.get(
                    platform,
                    "Stratum cannot write the lines for this platform. Use the comparison to see what to put back.",
                )
            ],
        }
    work = Plan(platform)
    (now, said), (then, says) = parse(current), parse(target)
    drop, add = work.level(now, then, [], 0)
    if said != says:
        work.by_hand([], "the banner text differs: copy it from the comparison")
    # New sections before the lines that use them, removals once nothing does.
    return {
        "supported": True,
        "lines": add + drop,
        "manual": list(dict.fromkeys(work.manual)),
        "notes": list(NOTES),
    }
