"""The fixed vocabulary of automations: triggers, conditions, actions and templates.

Nothing here runs a command. Every action is a fixed definition that automations.py
implements in code; there is no shell, script or free-form command anywhere in a
workflow. An entry with ``available: False`` is shown in the builder as unavailable
with the dependency it needs, and the server refuses to save a workflow that uses it.

Risk levels follow the ChangeGuard vocabulary: informational, low, moderate, high,
critical. Everything available is read-only collection, reports and notifications
(informational or low), except quarantine.firewall: it holds a client at a FortiGate for
a limited time, through quarantine.py and its permissions. Configuration actions arrive
with ChangeGuard (Phase 4).
"""

import re

RISKS = ("informational", "low", "moderate", "high", "critical")

# ------------------------------------------------------------------ parameters
# A parameter is {name, label, type, default, min, max, options, unit, optional}.
# Types: int, text, time (HH:MM), days (weekday list), choice, bool, zone,
# destination (an organization notification destination), datetime (YYYY-MM-DDTHH:MM).


def p(name, label, kind="int", default=None, **extra):
    return {"name": name, "label": label, "type": kind, "default": default, **extra}


MINUTES = p("minutes", "For at least", "int", 3, min=0, max=1440, unit="minutes")
ZONE = p(
    "timezone",
    "Time zone",
    "zone",
    "site",
    help="Each site's own time zone, or one named zone for every site.",
)

# ------------------------------------------------------------------ triggers
# source: where the data comes from, shown in the builder.
# kind: event (detected from monitoring data), schedule or manual.


def trigger(
    key, group, label, source, kind="event", params=(), available=True, needs=""
):
    return key, {
        "group": group,
        "label": label,
        "source": source,
        "kind": kind,
        "params": list(params),
        "available": available,
        "needs": needs,
    }


ENV = "Environmental telemetry (sensors, PDUs) arrives in Phase 3. UPS units are read today."
NOT_COLLECTED = "Stratum does not collect this telemetry yet."

CLIENT_THREAT = "client.threat"

TRIGGERS = dict(
    [
        # Network devices
        trigger(
            "device.offline",
            "Network devices",
            "Device offline",
            "A poll that failed to reach the device (the Device unreachable issue). "
            "Stale data from a disconnected Stratum Relay never counts.",
            params=[MINUTES],
        ),
        trigger(
            "device.online",
            "Network devices",
            "Device back online",
            "The Device unreachable issue closed after a successful poll.",
        ),
        trigger(
            "device.rebooted",
            "Network devices",
            "Device rebooted",
            "Uptime reported by the device went back since the previous poll.",
        ),
        trigger(
            "device.cpu",
            "Network devices",
            "High CPU utilization",
            "CPU percentage where the device reports it (firewalls and Meraki today).",
            params=[
                p("threshold", "Above", "int", 85, min=1, max=100, unit="%"),
                p("recovery", "Recovered below", "int", 70, min=0, max=100, unit="%"),
                p(
                    "minutes",
                    "For at least",
                    "int",
                    10,
                    min=0,
                    max=1440,
                    unit="minutes",
                ),
            ],
        ),
        trigger(
            "device.memory",
            "Network devices",
            "High memory utilization",
            "Memory percentage where the device reports it (firewalls and Meraki today).",
            params=[
                p("threshold", "Above", "int", 90, min=1, max=100, unit="%"),
                p("recovery", "Recovered below", "int", 80, min=0, max=100, unit="%"),
                p(
                    "minutes",
                    "For at least",
                    "int",
                    10,
                    min=0,
                    max=1440,
                    unit="minutes",
                ),
            ],
        ),
        trigger(
            "device.hardware",
            "Network devices",
            "Hardware fault reported",
            "Hardware faults the device sends by syslog (power supply, fan, module).",
        ),
        trigger(
            "config.changed",
            "Network devices",
            "Configuration changed",
            "A new configuration backup differs from the previous one.",
        ),
        trigger(
            "backup.failed",
            "Network devices",
            "Configuration backup failed",
            "A scheduled or requested backup could not read the configuration.",
        ),
        trigger(
            "device.firmware",
            "Network devices",
            "Firmware changed",
            "",
            available=False,
            needs="Needs release history per device; use Configuration changed for now.",
        ),
        trigger(
            "device.discovered",
            "Network devices",
            "New device discovered",
            "",
            available=False,
            needs="Discovered devices are reviewed by hand today; an event feed is planned.",
        ),
        # Interfaces
        trigger(
            "interface.down",
            "Interfaces",
            "Interface down",
            "An uplink or infrastructure port went down (the Link down issue). "
            "Desk ports going down are normal and are not reported.",
            params=[MINUTES],
        ),
        trigger(
            "interface.flapping",
            "Interfaces",
            "Port flapping",
            "Repeated up and down changes inside the flap window (Monitoring settings).",
        ),
        trigger(
            "interface.err_disabled",
            "Interfaces",
            "Port error-disabled",
            "The switch error-disabled a port.",
        ),
        trigger(
            "interface.utilization",
            "Interfaces",
            "High bandwidth utilization",
            "Receive and transmit rates against the port speed, where the platform "
            "reports rates (IOS XE, UniFi, Meraki today).",
            params=[
                p("threshold", "Above", "int", 80, min=1, max=100, unit="% of speed"),
                p("recovery", "Recovered below", "int", 60, min=0, max=100, unit="%"),
                p(
                    "minutes",
                    "For at least",
                    "int",
                    10,
                    min=0,
                    max=1440,
                    unit="minutes",
                ),
                p(
                    "direction",
                    "Direction",
                    "choice",
                    "either",
                    options=[
                        ["either", "Either"],
                        ["in", "Receive"],
                        ["out", "Transmit"],
                    ],
                ),
            ],
        ),
        trigger(
            "interface.crc",
            "Interfaces",
            "CRC errors increasing",
            "",
            available=False,
            needs="Needs interface error counters, which drivers do not read yet.",
        ),
        trigger(
            "interface.poe",
            "Interfaces",
            "PoE overload",
            "",
            available=False,
            needs="Needs PoE power readings per port.",
        ),
        trigger(
            "interface.optics",
            "Interfaces",
            "Transceiver temperature or optical power warning",
            "",
            available=False,
            needs="Needs transceiver diagnostics (DOM) readings.",
        ),
        # Routing and switching
        trigger(
            "routing.bgp_down",
            "Routing and switching",
            "BGP neighbor down",
            "A BGP session that was established is no longer (routing reads or syslog).",
            params=[MINUTES],
        ),
        trigger(
            "routing.ospf_down",
            "Routing and switching",
            "OSPF adjacency lost",
            "An OSPF neighbor left the FULL state (routing reads or syslog).",
            params=[MINUTES],
        ),
        trigger(
            "switching.stp",
            "Routing and switching",
            "Spanning tree topology change",
            "",
            available=False,
            needs="Spanning tree syslog is classified but not yet an event source.",
        ),
        # Security
        trigger(
            CLIENT_THREAT,
            "Security",
            "Client recommended for quarantine",
            "Security › Quarantine recommends a client: an unknown DHCP server, ARP "
            "spoofing, a call to a listed address, or a detection rule.",
            params=[
                p(
                    "threat",
                    "Threat",
                    "choice",
                    "any",
                    options=[
                        ["any", "Any"],
                        ["dhcp", "Unknown DHCP server"],
                        ["arp", "ARP spoofing"],
                        ["address", "Talks to a known bad address"],
                        ["intrusion", "Matches a detection rule"],
                    ],
                ),
                p(
                    "certainty",
                    "Cases",
                    "choice",
                    "clear",
                    options=[
                        ["clear", "Clear cases only"],
                        ["any", "Every recommendation"],
                    ],
                ),
            ],
        ),
        trigger(
            "security.unknown_mac",
            "Security",
            "Unknown MAC address",
            "",
            available=False,
            needs="Arrives with the Unknown device templates (later phase).",
        ),
        trigger(
            "security.port_violation",
            "Security",
            "Port security violation",
            "",
            available=False,
            needs="Arrives with the Port security template (later phase).",
        ),
        # Wireless
        trigger(
            "wireless.ap_offline",
            "Wireless",
            "Access point offline",
            "",
            available=False,
            needs="Needs AP join history from controllers (later phase).",
        ),
        # Environmental
        trigger(
            "env.temperature",
            "Environmental",
            "High temperature",
            "",
            available=False,
            needs=ENV,
        ),
        trigger(
            "env.humidity",
            "Environmental",
            "High humidity",
            "",
            available=False,
            needs=ENV,
        ),
        trigger(
            "env.ups_battery",
            "Environmental",
            "UPS operating on battery",
            "A UPS polled over SNMP switched to battery (the UPS on battery issue, "
            "Network › UPS). Recovers when mains power returns.",
            params=[MINUTES],
        ),
        trigger(
            "env.ups_fault",
            "Environmental",
            "UPS battery problem",
            "A UPS reports a low, depleted or faulty battery, a battery to replace or a "
            "failed self-test (the UPS battery problem issue).",
        ),
        trigger(
            "env.psu",
            "Environmental",
            "Power supply failure",
            "",
            available=False,
            needs=ENV + " Today use Hardware fault reported.",
        ),
        trigger(
            "env.fan",
            "Environmental",
            "Fan failure",
            "",
            available=False,
            needs=ENV + " Today use Hardware fault reported.",
        ),
        trigger(
            "env.leak",
            "Environmental",
            "Water leak detected",
            "",
            available=False,
            needs=ENV,
        ),
        # Stratum infrastructure
        trigger(
            "connector.offline",
            "Stratum infrastructure",
            "Stratum Relay offline",
            "No Stratum Relay of the site has a live session.",
            params=[MINUTES],
        ),
        trigger(
            "connector.restored",
            "Stratum infrastructure",
            "Stratum Relay restored",
            "A site with no live Stratum Relay has one again.",
        ),
        trigger(
            "site.outage",
            "Stratum infrastructure",
            "Several devices at a site unreachable",
            "Counts Device unreachable issues per site, plus a Stratum Relay outage.",
            params=[
                p("count", "At least", "int", 3, min=2, max=500, unit="devices"),
                p(
                    "percent",
                    "And at least",
                    "int",
                    30,
                    min=1,
                    max=100,
                    unit="% of the site",
                ),
                p("minutes", "For at least", "int", 2, min=0, max=1440, unit="minutes"),
            ],
        ),
        # Time and external events
        trigger(
            "manual",
            "Time and external events",
            "Manual execution",
            "Run now from the console.",
            kind="manual",
        ),
        trigger(
            "schedule.once",
            "Time and external events",
            "Specific date and time",
            "Runs once.",
            kind="schedule",
            params=[p("at", "At", "datetime", ""), ZONE],
        ),
        trigger(
            "schedule.daily",
            "Time and external events",
            "Daily schedule",
            "Every day at a time.",
            kind="schedule",
            params=[p("time", "At", "time", "07:00"), ZONE],
        ),
        trigger(
            "schedule.weekly",
            "Time and external events",
            "Weekly schedule",
            "Chosen weekdays at a time.",
            kind="schedule",
            params=[
                p("days", "On", "days", [0, 1, 2, 3, 4]),
                p("time", "At", "time", "07:00"),
                ZONE,
            ],
        ),
        trigger(
            "schedule.monthly",
            "Time and external events",
            "Monthly schedule",
            "A day of the month at a time. Days past the month's end run on its last day.",
            kind="schedule",
            params=[
                p("day", "Day", "int", 1, min=1, max=31),
                p("time", "At", "time", "07:00"),
                ZONE,
            ],
        ),
        trigger(
            "schedule.cron",
            "Time and external events",
            "Cron expression",
            "Five fields: minute hour day-of-month month day-of-week (0 is Sunday).",
            kind="schedule",
            params=[p("expression", "Expression", "text", "0 6 * * 1-5"), ZONE],
        ),
        trigger(
            "webhook.inbound",
            "Time and external events",
            "Authenticated inbound webhook",
            "",
            available=False,
            needs="Signed inbound webhooks arrive with enterprise integrations (Phase 5).",
        ),
        trigger(
            "syslog.match",
            "Time and external events",
            "Matching syslog event",
            "",
            available=False,
            needs="Planned: matching on classified syslog events.",
        ),
        trigger(
            "trap.match",
            "Time and external events",
            "Matching SNMP trap",
            "",
            available=False,
            needs="Planned: matching on named SNMP traps.",
        ),
    ]
)

# Trigger kinds whose subject has a recovery the engine watches for.
RECOVERS = {
    "device.offline",
    "device.cpu",
    "device.memory",
    "interface.down",
    "interface.flapping",
    "interface.err_disabled",
    "interface.utilization",
    "routing.bgp_down",
    "routing.ospf_down",
    "connector.offline",
    "site.outage",
}

# ------------------------------------------------------------------ conditions

OPERATORS = {
    "equals": "is",
    "not_equals": "is not",
    "contains": "contains",
    "not_contains": "does not contain",
    "in": "is one of",
    "gt": "is greater than",
    "lt": "is less than",
    "between": "is between",
}
TEXT_OPS = ["equals", "not_equals", "contains", "not_contains", "in"]
NUMBER_OPS = ["equals", "gt", "lt", "between"]

CONDITIONS = {
    "site": {"label": "Site", "ops": TEXT_OPS, "available": True},
    "site_tag": {
        "label": "Site tag",
        "ops": ["equals", "not_equals"],
        "available": True,
    },
    "device": {"label": "Device name", "ops": TEXT_OPS, "available": True},
    "device_role": {
        "label": "Device type",
        "ops": ["equals", "not_equals", "in"],
        "available": True,
        "options": ["switch", "controller", "firewall", "member"],
    },
    "vendor": {"label": "Vendor", "ops": TEXT_OPS, "available": True},
    "platform": {"label": "Platform", "ops": TEXT_OPS, "available": True},
    "model": {"label": "Model", "ops": TEXT_OPS, "available": True},
    "release": {"label": "Firmware version", "ops": TEXT_OPS, "available": True},
    "interface": {"label": "Interface", "ops": TEXT_OPS, "available": True},
    "interface_description": {
        "label": "Interface description",
        "ops": TEXT_OPS,
        "available": True,
    },
    "vlan": {"label": "VLAN", "ops": TEXT_OPS, "available": True},
    "severity": {
        "label": "Severity",
        "ops": ["equals", "not_equals"],
        "available": True,
        "options": ["critical", "warning"],
    },
    "device_health": {
        "label": "Current device health",
        "ops": ["equals", "not_equals", "in"],
        "available": True,
        "options": ["online", "partial", "error", "stale"],
    },
    "duration": {
        "label": "Duration of condition (minutes)",
        "ops": NUMBER_OPS,
        "available": True,
    },
    "occurrences": {
        "label": "Number of occurrences",
        "ops": NUMBER_OPS,
        "available": True,
    },
    "metric": {
        "label": "Metric value of the trigger",
        "ops": NUMBER_OPS,
        "available": True,
    },
    "time_of_day": {
        "label": "Time of day (site time)",
        "ops": ["between"],
        "available": True,
    },
    "day_of_week": {
        "label": "Day of week (site time)",
        "ops": ["in"],
        "available": True,
        "options": ["Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"],
    },
    "site_outage": {
        "label": "Site outage in progress",
        "ops": ["equals"],
        "available": True,
        "options": ["yes", "no"],
    },
    "device_group": {
        "label": "Device group",
        "ops": [],
        "available": False,
        "needs": "Device groups are not modelled yet.",
    },
    "device_tag": {
        "label": "Device tag",
        "ops": [],
        "available": False,
        "needs": "Device tags are not modelled yet.",
    },
    "subnet": {
        "label": "IP subnet",
        "ops": [],
        "available": False,
        "needs": "Arrives with client-based triggers.",
    },
    "mac": {
        "label": "MAC address",
        "ops": [],
        "available": False,
        "needs": "Arrives with client-based triggers.",
    },
    "ssid": {
        "label": "SSID",
        "ops": [],
        "available": False,
        "needs": "Arrives with wireless triggers.",
    },
    "maintenance": {
        "label": "Maintenance window",
        "ops": [],
        "available": False,
        "needs": "Maintenance windows arrive with Stratum ChangeGuard automation (Phase 4).",
    },
}

# ------------------------------------------------------------------ actions
# minutes: a conservative estimate of hands-on time a step saves when it succeeds,
# used only for the "Estimated time saved" figure.

WHEN = p(
    "when",
    "Run",
    "choice",
    "always",
    options=[
        ["always", "Always"],
        ["not_recovered", "Only if not recovered"],
        ["recovered", "Only if recovered"],
    ],
)
SUPPRESS = p(
    "suppress_correlated",
    "Skip when part of a site outage incident",
    "bool",
    False,
)
MESSAGE = p("message", "Message", "text", "", optional=True, max=1000)


def action(
    key,
    group,
    label,
    risk="informational",
    params=(),
    available=True,
    needs="",
    minutes=0,
    read_only=True,
    triggers=(),
    hint="",
):
    return key, {
        "group": group,
        "label": label,
        "risk": risk,
        "read_only": read_only,
        "params": list(params) + [WHEN],
        "available": available,
        "needs": needs,
        "minutes": minutes,
        # The only triggers it works with. Empty: all.
        "triggers": list(triggers),
        "hint": hint,
    }


CHANGEGUARD = (
    "Configuration changes run through Stratum ChangeGuard with approval (Phase 4)."
)
LATER = "Enterprise integrations (Phase 5)."

ACTIONS = dict(
    [
        # Notifications
        action(
            "notify.email",
            "Notifications",
            "Send email",
            "low",
            params=[
                p("destination", "To", "destination", "", kinds=["email"]),
                MESSAGE,
                SUPPRESS,
            ],
            minutes=2,
        ),
        action(
            "notify.teams",
            "Notifications",
            "Send Microsoft Teams notification",
            "low",
            params=[
                p("destination", "Channel", "destination", "", kinds=["teams"]),
                MESSAGE,
                SUPPRESS,
            ],
            minutes=2,
        ),
        action(
            "notify.webhook",
            "Notifications",
            "Send signed webhook",
            "low",
            params=[
                p("destination", "Endpoint", "destination", "", kinds=["webhook"]),
                SUPPRESS,
            ],
            minutes=1,
        ),
        action(
            "incident.open",
            "Notifications",
            "Create incident",
            "informational",
            params=[
                p(
                    "severity",
                    "Severity",
                    "choice",
                    "major",
                    options=[
                        ["critical", "Critical"],
                        ["major", "Major"],
                        ["minor", "Minor"],
                    ],
                ),
                p("correlate", "Attach to an open site outage incident", "bool", True),
            ],
            minutes=3,
        ),
        action(
            "incident.resolve",
            "Notifications",
            "Resolve incident",
            "informational",
            minutes=1,
        ),
        action(
            "notify.noc",
            "Notifications",
            "Display NOC dashboard notification",
            available=False,
            needs="Planned with the NOC dashboard.",
        ),
        action(
            "incident.servicenow",
            "Notifications",
            "Create ServiceNow incident",
            available=False,
            needs=LATER,
        ),
        action(
            "incident.pagerduty",
            "Notifications",
            "Trigger PagerDuty",
            available=False,
            needs=LATER,
        ),
        action(
            "incident.jira",
            "Notifications",
            "Create Jira Service Management issue",
            available=False,
            needs=LATER,
        ),
        # Diagnostics
        action(
            "diag.poll",
            "Diagnostics",
            "Poll device immediately",
            "informational",
            params=[
                p(
                    "wait",
                    "Wait for the result up to",
                    "int",
                    3,
                    min=1,
                    max=15,
                    unit="minutes",
                )
            ],
            minutes=2,
        ),
        action(
            "diag.connector", "Diagnostics", "Check Stratum Relay health", minutes=2
        ),
        action(
            "diag.site", "Diagnostics", "Check other devices at the site", minutes=3
        ),
        action(
            "diag.upstream",
            "Diagnostics",
            "Identify upstream devices from topology",
            minutes=5,
        ),
        action(
            "diag.interfaces", "Diagnostics", "Collect interface statistics", minutes=3
        ),
        action(
            "diag.trend",
            "Diagnostics",
            "Collect utilization history",
            params=[p("hours", "Hours", "int", 24, min=1, max=168)],
            minutes=5,
        ),
        action(
            "diag.events",
            "Diagnostics",
            "Collect recent events for the device",
            minutes=3,
        ),
        action(
            "diag.mac",
            "Diagnostics",
            "Collect MAC address information",
            available=False,
            needs="Arrives with the Unknown device templates.",
        ),
        action(
            "diag.connectivity",
            "Diagnostics",
            "Perform an approved connectivity check",
            available=False,
            needs="Needs approved check definitions (later phase).",
        ),
        # Security
        action(
            "quarantine.firewall",
            "Security",
            "Block the client at the firewall",
            "high",
            params=[
                p("hours", "For", "int", 24, min=1, max=168, unit="hours"),
                p(
                    "limit",
                    "At most",
                    "int",
                    3,
                    min=1,
                    max=20,
                    unit="clients a day at a site",
                ),
            ],
            minutes=10,
            read_only=False,
            triggers=[CLIENT_THREAT],
            hint="The FortiGate bans the client's IP address until the time is over or "
            "somebody releases it under Security › Quarantine. Only clear cases are "
            "blocked, and nothing that belongs to the network. The firewall has to allow "
            "it under Configure › Access.",
        ),
        # Backup and compliance
        action(
            "backup.run",
            "Backup and compliance",
            "Create encrypted configuration backup",
            "informational",
            params=[
                p("platform", "Only platform", "text", "", optional=True),
                p(
                    "stagger",
                    "Stagger devices by",
                    "int",
                    20,
                    min=0,
                    max=600,
                    unit="seconds",
                ),
            ],
            minutes=2,
        ),
        action(
            "backup.verify",
            "Backup and compliance",
            "Verify backups and report failures",
            "informational",
            params=[
                p("timeout", "Wait up to", "int", 60, min=5, max=720, unit="minutes"),
                p(
                    "missing_hours",
                    "Flag devices without a backup for",
                    "int",
                    48,
                    min=1,
                    max=720,
                    unit="hours",
                ),
            ],
            minutes=5,
        ),
        action(
            "compliance.evaluate",
            "Backup and compliance",
            "Evaluate compliance rules",
            available=False,
            needs="Planned: compliance from automations.",
        ),
        # Reports
        action(
            "report.health",
            "Reports",
            "Build network health report",
            "informational",
            params=[
                p("hours", "Covering the last", "int", 24, min=1, max=168, unit="hours")
            ],
            minutes=15,
        ),
        # Flow
        action(
            "flow.delay",
            "Flow control",
            "Wait",
            "informational",
            params=[p("minutes", "For", "int", 5, min=1, max=1440, unit="minutes")],
        ),
        action(
            "flow.wait_recovery",
            "Flow control",
            "Wait for recovery",
            "informational",
            params=[p("minutes", "Up to", "int", 10, min=1, max=1440, unit="minutes")],
        ),
        action(
            "flow.approval",
            "Flow control",
            "Request approval",
            available=False,
            needs="Approval steps arrive in Phase 2.",
        ),
        # Configuration (ChangeGuard, Phase 4)
        action(
            "config.poe_cycle",
            "Configuration",
            "Cycle PoE",
            "high",
            available=False,
            needs=CHANGEGUARD,
            read_only=False,
        ),
        action(
            "config.port_profile",
            "Configuration",
            "Apply port profile",
            "moderate",
            available=False,
            needs=CHANGEGUARD,
            read_only=False,
        ),
        action(
            "config.description",
            "Configuration",
            "Update interface description",
            "low",
            available=False,
            needs=CHANGEGUARD,
            read_only=False,
        ),
        action(
            "config.access_vlan",
            "Configuration",
            "Assign access VLAN",
            "moderate",
            available=False,
            needs=CHANGEGUARD,
            read_only=False,
        ),
        action(
            "config.shutdown",
            "Configuration",
            "Administratively disable an interface",
            "high",
            available=False,
            needs=CHANGEGUARD,
            read_only=False,
        ),
        action(
            "config.quarantine",
            "Configuration",
            "Assign approved quarantine VLAN",
            "high",
            available=False,
            needs=CHANGEGUARD,
            read_only=False,
        ),
        action(
            "config.template",
            "Configuration",
            "Apply an approved configuration template",
            "high",
            available=False,
            needs=CHANGEGUARD,
            read_only=False,
        ),
        # Wireless
        action(
            "wireless.ssid",
            "Wireless",
            "Enable or disable an SSID",
            "moderate",
            available=False,
            needs="Planned with Scheduled guest wireless.",
            read_only=False,
        ),
    ]
)

SECTIONS = ("then", "otherwise", "finally", "recovery")

# ------------------------------------------------------------------ templates


def step(action_key, **params):
    return {"action": action_key, "params": params}


TEMPLATES = [
    {
        "id": "device-offline",
        "number": "01",
        "name": "Device offline investigation",
        "category": "Availability",
        "description": "When a switch stays unreachable, check the Stratum Relay and the rest of the site, "
        "find upstream devices from topology, open one incident and notify the organization's administrators. "
        "Sends a recovery notification when the switch answers again.",
        "purpose": "Shortens the first fifteen minutes of every outage: the on-call engineer receives the "
        "Stratum Relay state, the site's other devices and the likely upstream path in one message.",
        "prerequisites": [
            "The switch is polled by Stratum",
            "An email or Teams destination in Automations › Settings",
        ],
        "platforms": "Every polled switch platform",
        "risk": "low",
        "approval": "None: read-only checks and notifications.",
        "recovery_behavior": "Resolves its incident and notifies when the switch is reachable again.",
        "configurable": ["Offline duration", "Sites", "Destination", "Severity"],
        "definition": {
            "trigger": {"type": "device.offline", "params": {"minutes": 3}},
            "conditions": {
                "match": "all",
                "rules": [
                    {"field": "device_role", "op": "equals", "value": "switch"},
                    {"field": "site_outage", "op": "equals", "value": "no"},
                ],
            },
            "then": [
                step("diag.poll", wait=3),
                step("diag.connector"),
                step("diag.site"),
                step("diag.upstream"),
                step("diag.events"),
                step("incident.open", severity="major", correlate=True),
            ],
            "otherwise": [step("incident.open", severity="minor", correlate=True)],
            "finally": [step("notify.email", destination="", suppress_correlated=True)],
            "recovery": [
                step("incident.resolve"),
                step("notify.email", destination=""),
            ],
            "options": {"cooldown_minutes": 30},
        },
    },
    {
        "id": "site-outage",
        "number": "20",
        "name": "Site outage correlation",
        "category": "Availability",
        "description": "When several devices at one site become unreachable, open a single parent incident, "
        "check whether the Stratum Relay, the upstream switch or the WAN is the likely cause and send one "
        "notification instead of one per device.",
        "purpose": "Prevents a notification storm during a site outage and points engineers at the likely cause. "
        "Confirmed causes (a disconnected Stratum Relay) are kept apart from suspected ones.",
        "prerequisites": [
            "Two or more polled devices at the site",
            "A notification destination",
        ],
        "platforms": "Every polled platform",
        "risk": "low",
        "approval": "None: read-only checks and notifications.",
        "recovery_behavior": "Resolves the parent incident and notifies when the site recovers.",
        "configurable": ["Device count and share", "Duration", "Sites", "Destination"],
        "definition": {
            "trigger": {
                "type": "site.outage",
                "params": {"count": 3, "percent": 30, "minutes": 2},
            },
            "conditions": {"match": "all", "rules": []},
            "then": [
                step("diag.connector"),
                step("diag.site"),
                step("diag.upstream"),
                step("incident.open", severity="critical", correlate=False),
            ],
            "otherwise": [],
            "finally": [step("notify.email", destination="")],
            "recovery": [
                step("incident.resolve"),
                step("notify.email", destination=""),
            ],
            "options": {"cooldown_minutes": 60},
        },
    },
    {
        "id": "interface-utilization",
        "number": "04",
        "name": "High bandwidth utilization",
        "category": "Capacity",
        "description": "When an interface runs above a share of its speed for a sustained period, collect its "
        "direction, rate and recent history and notify the NOC. Clears only below the recovery threshold.",
        "purpose": "Surfaces saturated uplinks before users report slowness, without alerting on short bursts.",
        "prerequisites": [
            "A platform that reports port rates (IOS XE, UniFi, Meraki)",
            "A notification destination",
        ],
        "platforms": "Catalyst IOS XE, UniFi, Meraki",
        "risk": "informational",
        "approval": "None.",
        "recovery_behavior": "Notifies once when utilization falls below the recovery threshold.",
        "configurable": [
            "Threshold",
            "Recovery threshold",
            "Duration",
            "Direction",
            "Destination",
        ],
        "definition": {
            "trigger": {
                "type": "interface.utilization",
                "params": {
                    "threshold": 80,
                    "recovery": 60,
                    "minutes": 10,
                    "direction": "either",
                },
            },
            "conditions": {"match": "all", "rules": []},
            "then": [step("diag.interfaces"), step("diag.trend", hours=24)],
            "otherwise": [],
            "finally": [step("notify.teams", destination="")],
            "recovery": [step("notify.teams", destination="")],
            "options": {"cooldown_minutes": 120},
        },
    },
    {
        "id": "nightly-backups",
        "number": "09",
        "name": "Nightly configuration backups",
        "category": "Backup and compliance",
        "description": "Every night, take an encrypted configuration backup of each device, staggered so sites "
        "are not read at once, then verify completion and report failed and missing backups.",
        "purpose": "Guarantees a recent restore point for every device and makes silent backup gaps visible.",
        "prerequisites": [
            "Devices on a platform with configuration backups",
            "A notification destination for the report",
        ],
        "platforms": "Every platform with Config backups",
        "risk": "informational",
        "approval": "None: a fixed, read-only configuration read.",
        "recovery_behavior": "Not applicable. Retention follows Config backups.",
        "configurable": ["Time", "Stagger", "Sites", "Destination"],
        "definition": {
            "trigger": {
                "type": "schedule.daily",
                "params": {"time": "01:30", "timezone": "site"},
            },
            "conditions": {"match": "all", "rules": []},
            "then": [
                step("backup.run", stagger=20),
                step("backup.verify", timeout=90, missing_hours=48),
            ],
            "otherwise": [],
            "finally": [step("notify.email", destination="")],
            "recovery": [],
            "options": {"cooldown_minutes": 0},
        },
    },
    {
        "id": "daily-health",
        "number": "18",
        "name": "Daily network health report",
        "category": "Reporting",
        "description": "Each morning, send the organization a report of device and site availability, open "
        "issues, busy interfaces, failed backups, configuration changes and Stratum Relay health.",
        "purpose": "Gives administrators and customers a single morning view of the network without logging in.",
        "prerequisites": ["An email or Teams destination"],
        "platforms": "Every polled platform",
        "risk": "informational",
        "approval": "None.",
        "recovery_behavior": "Not applicable.",
        "configurable": ["Time", "Weekdays", "Sites", "Destination"],
        "definition": {
            "trigger": {
                "type": "schedule.weekly",
                "params": {
                    "days": [0, 1, 2, 3, 4],
                    "time": "07:00",
                    "timezone": "site",
                },
            },
            "conditions": {"match": "all", "rules": []},
            "then": [step("report.health", hours=24)],
            "otherwise": [],
            "finally": [step("notify.email", destination="")],
            "recovery": [],
            "options": {"cooldown_minutes": 0},
        },
    },
    {
        "id": "client-firewall-block",
        "number": "21",
        "name": "Block a dangerous client at the firewall",
        "category": "Security",
        "description": "When Stratum is sure that a client is a threat, ban it at the site's "
        "FortiGate for a day and tell the administrators.",
        "purpose": "Stops an infected or rogue client from reaching the internet and other "
        "networks at night too, when nobody watches.",
        "prerequisites": [
            "A FortiGate at the site with a REST API token",
            "Hold clients in quarantine at this firewall, under its Configure › Access",
            "Settings › Device writes › Block clients on controllers and firewalls",
            "An email or Teams destination in Automations › Settings",
        ],
        "platforms": "FortiGate",
        "risk": "high",
        "approval": "None. An organization that requires a second administrator for "
        "changes gets the notification only.",
        "recovery_behavior": "The block ends by itself. Release under Security › Quarantine "
        "ends it sooner.",
        "configurable": ["Threat", "Hours", "Clients a day", "Sites", "Destination"],
        "definition": {
            "trigger": {
                "type": CLIENT_THREAT,
                "params": {"threat": "any", "certainty": "clear"},
            },
            "conditions": {"match": "all", "rules": []},
            "then": [step("quarantine.firewall", hours=24, limit=3)],
            "otherwise": [],
            "finally": [step("notify.email", destination="")],
            "recovery": [],
            "options": {"cooldown_minutes": 30},
        },
    },
]
TEMPLATE_IDS = {t["id"]: t for t in TEMPLATES}

# ------------------------------------------------------------------ cron

CRON_FIELDS = ((0, 59), (0, 23), (1, 31), (1, 12), (0, 7))
CRON_PART = re.compile(r"^(\*|\d+(?:-\d+)?)(?:/(\d+))?$")


def cron_parse(expression):
    """Five-field cron to five sets of allowed values. Raises ValueError."""
    fields = str(expression or "").split()
    if len(fields) != 5:
        raise ValueError(
            "A cron expression has five fields: minute hour day month weekday."
        )
    out = []
    for text, (low, high) in zip(fields, CRON_FIELDS, strict=True):
        allowed = set()
        for part in text.split(","):
            m = CRON_PART.match(part)
            if not m:
                raise ValueError(f"Cannot read '{part}' in the cron expression.")
            span, every = m.group(1), int(m.group(2) or 1)
            if every < 1:
                raise ValueError("A cron step must be 1 or more.")
            if span == "*":
                first, last = low, high
            elif "-" in span:
                first, last = (int(x) for x in span.split("-"))
            else:
                first = last = int(span)
            if not (low <= first <= last <= high):
                raise ValueError(f"'{part}' is outside {low}-{high}.")
            allowed.update(range(first, last + 1, every))
        out.append(allowed)
    if 7 in out[4]:
        out[4] = (out[4] - {7}) | {0}
    return out, fields[2] != "*", fields[4] != "*"


# ------------------------------------------------------------------ summary

DAYS = ["Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday", "Sunday"]


def _join(items, word="and"):
    items = [i for i in items if i]
    if len(items) <= 1:
        return "".join(items)
    return ", ".join(items[:-1]) + f" {word} " + items[-1]


def trigger_sentence(trig):
    kind = trig.get("type", "")
    v = trig.get("params") or {}
    meta = TRIGGERS.get(kind)
    if not meta:
        return "an unknown trigger"
    m = v.get("minutes")
    lasting = f" for {m} minute{'s' if m != 1 else ''}" if m else ""
    zone = v.get("timezone") or "site"
    zone_text = "site time" if zone == "site" else zone
    texts = {
        "device.offline": f"a device stays unreachable{lasting}",
        "device.online": "an unreachable device answers again",
        "device.rebooted": "a device restarts",
        "device.cpu": f"CPU stays above {v.get('threshold')}%{lasting}",
        "device.memory": f"memory stays above {v.get('threshold')}%{lasting}",
        "device.hardware": "a device reports a hardware fault",
        "env.ups_battery": f"a UPS runs on battery{lasting}",
        "env.ups_fault": "a UPS reports a battery problem",
        "config.changed": "a device's configuration changes",
        "backup.failed": "a configuration backup fails",
        "interface.down": f"an uplink stays down{lasting}",
        "interface.flapping": "a port flaps",
        "interface.err_disabled": "a port is error-disabled",
        "interface.utilization": f"an interface runs above {v.get('threshold')}% of its speed{lasting}",
        "routing.bgp_down": f"a BGP neighbor stays down{lasting}",
        "routing.ospf_down": f"an OSPF adjacency stays down{lasting}",
        "connector.offline": f"a Stratum Relay stays offline{lasting}",
        "connector.restored": "a Stratum Relay reconnects",
        "site.outage": f"at least {v.get('count')} devices and {v.get('percent')}% of a site are unreachable{lasting}",
        CLIENT_THREAT: {
            "dhcp": "a client is found to be an unknown DHCP server",
            "arp": "a client is found spoofing ARP",
            "address": "a client talks to a known bad address",
            "intrusion": "a client matches a detection rule",
        }.get(v.get("threat"), "a client is recommended for quarantine")
        + (" (every case)" if v.get("certainty") == "any" else " (clear cases only)"),
        "manual": "someone runs it",
        "schedule.once": f"the clock reaches {str(v.get('at', '')).replace('T', ' ')} ({zone_text})",
        "schedule.daily": f"it is {v.get('time')} ({zone_text}) each day",
        "schedule.weekly": f"it is {v.get('time')} ({zone_text}) on "
        + _join([DAYS[int(d)] for d in sorted(v.get("days") or []) if 0 <= int(d) < 7]),
        "schedule.monthly": f"it is {v.get('time')} ({zone_text}) on day {v.get('day')} of each month",
        "schedule.cron": f"the schedule '{v.get('expression')}' fires ({zone_text})",
    }
    return texts.get(kind, meta["label"].lower())


def rule_sentence(rule):
    meta = CONDITIONS.get(rule.get("field"), {"label": rule.get("field", "?")})
    op = OPERATORS.get(rule.get("op"), rule.get("op", ""))
    value = rule.get("value")
    if isinstance(value, list):
        value = _join([str(x) for x in value], "or")
    if rule.get("op") == "between":
        value = f"{rule.get('value')} and {rule.get('value2')}"
    return f"{meta['label'].lower()} {op} {value}"


def step_sentence(s, destinations=None):
    meta = ACTIONS.get(s.get("action"), {"label": s.get("action", "?")})
    v = s.get("params") or {}
    label = meta["label"]
    if s.get("action", "").startswith("notify.") and v.get("destination"):
        name = (destinations or {}).get(v["destination"], "a destination")
        label = {
            "notify.email": f"email {name}",
            "notify.teams": f"notify {name} in Microsoft Teams",
            "notify.webhook": f"send a signed webhook to {name}",
        }.get(s["action"], f"notify {name}")
    if s.get("action") == "flow.delay":
        label = f"wait {v.get('minutes')} minutes"
    if s.get("action") == "quarantine.firewall":
        hours = v.get("hours")
        label = f"block the client at the firewall for {hours} hour{'s' * (hours != 1)}"
    if s.get("action") == "flow.wait_recovery":
        label = f"wait up to {v.get('minutes')} minutes for recovery"
    when = {
        "recovered": " (only if recovered)",
        "not_recovered": " (only if still failing)",
    }.get(v.get("when"), "")
    return label[0].lower() + label[1:] + when


def summary(definition, destinations=None, site_text="every site"):
    """The workflow in plain English, shown before it is enabled."""
    trig = definition.get("trigger") or {}
    parts = [f"When {trigger_sentence(trig)} at {site_text}"]
    rules = (definition.get("conditions") or {}).get("rules") or []
    match = (definition.get("conditions") or {}).get("match", "all")
    if rules:
        parts.append(
            ", and "
            + _join(
                [rule_sentence(r) for r in rules], "or" if match == "any" else "and"
            )
        )
    then = [step_sentence(s, destinations) for s in definition.get("then") or []]
    if then:
        parts.append(", " + _join(then))
    other = [step_sentence(s, destinations) for s in definition.get("otherwise") or []]
    if other and rules:
        parts.append("; otherwise " + _join(other))
    fin = [step_sentence(s, destinations) for s in definition.get("finally") or []]
    if fin:
        parts.append(". Finally, " + _join(fin))
    rec = [step_sentence(s, destinations) for s in definition.get("recovery") or []]
    if rec:
        parts.append(". On recovery, " + _join(rec))
    text = "".join(parts).strip() + "."
    return text[0].upper() + text[1:]


def public():
    """The catalog the builder reads."""
    return {
        "triggers": TRIGGERS,
        "conditions": CONDITIONS,
        "operators": OPERATORS,
        "actions": ACTIONS,
        "risks": RISKS,
        "recovers": sorted(RECOVERS),
        "templates": TEMPLATES,
    }
