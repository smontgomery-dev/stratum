"""Guided first-time setup for the Windows site connector.

Welcome, hub address, setup code, connect (pair, test, save, start, confirm)
and a finish page with the live status. Pairing goes through site_pairing, so
the method can change without touching these pages. The work itself is in
Setup, which has no window and is tested on its own.
"""

import asyncio
import json
import shutil
import socket
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import site_pairing

import connector

BG = "#101318"
PANEL = "#1b2028"
LINE = "#343c48"
DIM = "#a8b5c6"
FG = "#f1f4f7"
ORANGE = "#ff851b"
GREEN = "#48dba7"
RED = "#ff937e"
AMBER = "#ffcf50"
PORT = 443

PAGES = ("Welcome", "Hub", "Setup code", "Connect", "Finish")
STEPS = (
    ("pair", "Check the hub's identity and pair this site"),
    ("test", "Test the secure connection"),
    ("save", "Save settings and start the Windows service"),
    ("confirm", "Wait for the hub to confirm"),
)


def check_host(host):
    """A friendly reason the hub cannot be reached, or None."""
    try:
        connector.validate(host, "192.0.2.0/32")
    except ValueError:
        return "Enter the hub's name only, such as stratum.example.net, without https:// or a port."
    try:
        socket.create_connection((host, PORT), 6).close()
    except socket.gaierror:
        return f"Windows cannot find {host}. Check the name and this computer's DNS."
    except OSError:
        return f"{host} did not answer on TCP {PORT}. Check the firewall and that the Stratum hub is turned on."
    return None


class Setup:
    """Pair, test, save and start. Each run picks up where the last one stopped."""

    def __init__(self, method=None, *, apply=None, probe=None, status=None, home=None):
        self.method = method or site_pairing.METHODS[site_pairing.DEFAULT]
        self._apply, self._probe, self._status = apply, probe, status
        self.home = home
        self.stage = None
        self.paired = None
        self.allowed = None
        self.done = set()

    def apply(self, *args, **options):
        if self._apply:
            return self._apply(*args, **options)
        from site_menu import apply

        return apply(*args, **options)

    def probe(self, host, folder, transport="tls"):
        with site_pairing.transport_env(transport):
            if self._probe:
                return self._probe(host, folder)
            return asyncio.run(connector.probe(host, folder))

    def status(self):
        if self._status:
            return self._status()
        import site_status

        return site_status.read()

    def folder(self):
        """A private staging folder for the new key, readable only by admins."""
        if self.stage is None:
            if self.home is None:
                from site_service import HOME, secure, service_identity

                self.stage = Path(tempfile.mkdtemp(prefix="pairing-", dir=HOME))
                secure(self.stage, service_identity())
            else:
                self.stage = Path(tempfile.mkdtemp(prefix="pairing-", dir=self.home))
        return self.stage

    def run(
        self,
        host,
        secret,
        routing,
        networks=None,
        progress=lambda step: None,
        transport="tls",
    ):
        """Returns the final status code. Raises with a message safe to show."""
        if "pair" not in self.done:
            progress("pair")
            self.paired = self.method.pair(
                host, secret, self.folder(), transport=transport
            )
            self.done.add("pair")
        if networks:
            self.paired.networks = connector.validate(host, networks)
        if not self.paired.networks:
            raise NeedNetworks()
        if "test" not in self.done:
            progress("test")
            try:
                self.probe(host, self.stage, transport)
            except site_pairing.Failed:
                raise
            except Exception as error:  # noqa: BLE001 - shown as a plain sentence
                raise site_pairing.Failed(
                    "Paired, but the connection test failed. "
                    + site_pairing.problem(error, host)
                ) from None
            self.done.add("test")
        if "save" not in self.done:
            progress("save")
            self.allowed = self.apply(
                host, self.paired.networks, self.stage, "", routing, transport=transport
            )
            self.done.add("save")
            self.cleanup()
        progress("confirm")
        deadline = time.monotonic() + 60
        code = self.status()
        while code not in ("connected", "standby") and time.monotonic() < deadline:
            if code in ("rejected", "certificate", "configuration", "unavailable"):
                break
            time.sleep(1)
            code = self.status()
        return code

    def cleanup(self):
        if self.stage is not None:
            shutil.rmtree(self.stage, ignore_errors=True)
            self.stage = None


AGENT_PREFIX = "stratum-dhcp:"


def pair_agent(text, apply=None):
    """Pair this server as a DHCP/DNS agent. Returns (name, site).

    Raises ValueError or dhcp_role.AgentError, both with text safe to show."""
    import dhcp_role

    dhcp_role.read_setup_code(text)  # a clear sentence before anything changes
    if apply is None:
        from site_menu import apply_agent as apply
    config = apply(text.strip())
    return config.get("name") or "This server", config.get("site") or ""


# Windows services of the DHCP Server and DNS Server roles.
SERVER_ROLES = (("DHCPServer", "DHCP Server"), ("DNS", "DNS Server"))


def server_roles(installed=None):
    """The DHCP and DNS Server roles this computer runs, by display name."""
    if installed is None:

        def installed(service):  # pragma: no cover - Windows only
            import winreg

            try:
                winreg.CloseKey(
                    winreg.OpenKey(
                        winreg.HKEY_LOCAL_MACHINE,
                        rf"SYSTEM\CurrentControlSet\Services\{service}",
                    )
                )
                return True
            except OSError:
                return False

    return [name for service, name in SERVER_ROLES if installed(service)]


def agent_code(clipboard):
    """A DHCP/DNS agent setup code from the clipboard, or "" (never anything else)."""
    text = (clipboard or "").strip()
    if not text.startswith(AGENT_PREFIX) or len(text) > 4096:
        return ""
    import dhcp_role

    try:
        dhcp_role.read_setup_code(text)
    except ValueError:
        return ""
    return text


def opens_as_agent(hint, code, roles, connector_paired):
    """Start on the DHCP/DNS agent page: the agent installer was run, an agent
    setup code was copied, or this is a DHCP or DNS server that is not already a
    paired site connector."""
    return bool(hint or code or (roles and not connector_paired))


def paired_agent(root=None):
    """The name of the agent this server is paired as, or ""."""
    if root is None:
        from site_service import AGENT_SETTINGS as root
    try:
        saved = json.loads((root / "dhcp-agent.json").read_text(encoding="utf-8"))
        return str(saved.get("name") or "This server")
    except (OSError, ValueError, AttributeError):
        return ""


def agent_problem(error):
    """A failure of the agent pairing as one sentence."""
    import dhcp_role

    if isinstance(error, (ValueError, dhcp_role.AgentError)) and str(error):
        return str(error)
    if isinstance(error, PermissionError):
        return "Windows did not allow the change. Run setup as an administrator."
    return "Pairing did not finish. Check that the site connector is running, then try again."


class NeedNetworks(Exception):
    """The site has no management networks in Stratum yet."""


def explain(error):
    if isinstance(error, site_pairing.Failed):
        return str(error)
    if isinstance(error, NeedNetworks):
        return "Stratum has no management networks for this site yet. Enter them below."
    if isinstance(error, ValueError):
        return "Check the management networks. Use IPv4 ranges such as 192.0.2.0/25."
    if isinstance(error, PermissionError):
        return "The hub did not accept this connector. Create a new setup code and try again."
    if isinstance(error, OSError):
        return "The hub could not be reached for the connection test. Check outbound TCP 443."
    return "Setup could not finish. Run it again as an administrator."


def show(agent_hint=False, connector_paired=False, agent_paired=False):
    """Run the wizard. Returns "menu" to open the advanced settings next.

    ``agent_hint`` is set by the DHCP/DNS Agent installer: start on that role.
    ``connector_paired`` and ``agent_paired``: the roles this computer already
    has. It can have both, and setting one up never changes the other."""
    import tkinter as tk
    from tkinter import messagebox

    import site_status

    root = tk.Tk()
    root.title("Stratum Site Connector setup")
    root.configure(bg=BG)
    root.resizable(False, False)
    root.geometry("760x500")
    try:
        root.iconbitmap(default=str(site_status.ICONS / "brand.ico"))
        mark = tk.PhotoImage(file=str(site_status.ICONS / "brand.png"))
    except tk.TclError:
        mark = None
    pool = ThreadPoolExecutor(max_workers=1)
    setup = Setup()
    state = {"page": 0, "busy": False, "next": None, "host": "", "secret": ""}
    outcome = {"value": None}

    def font(size=10, bold=False):
        return ("Segoe UI", size, "bold" if bold else "normal")

    def label(parent, text, size=10, color=FG, bold=False, wrap=470, **kw):
        return tk.Label(
            parent,
            text=text,
            bg=parent["bg"],
            fg=color,
            font=font(size, bold),
            anchor="w",
            justify="left",
            wraplength=wrap,
            **kw,
        )

    def button(parent, text, command, primary=False):
        return tk.Button(
            parent,
            text=text,
            command=command,
            font=font(10, True),
            fg=BG if primary else FG,
            bg=ORANGE if primary else "#293240",
            activebackground="#ffa34e" if primary else "#414e60",
            activeforeground=BG if primary else FG,
            disabledforeground="#778495",
            relief="flat",
            bd=0,
            padx=16,
            pady=7,
            cursor="hand2",
        )

    def field(parent, value="", lines=1):
        kind = tk.Text if lines > 1 else tk.Entry
        options = {
            "bg": "#0c1015",
            "fg": FG,
            "insertbackground": FG,
            "highlightthickness": 1,
            "highlightbackground": LINE,
            "highlightcolor": ORANGE,
            "font": font(11),
            "relief": "flat",
        }
        if lines > 1:
            widget = kind(parent, height=lines, width=50, wrap="char", **options)
            widget.insert("1.0", value)
        else:
            widget = kind(parent, width=50, **options)
            widget.insert(0, value)
        widget.pack(fill="x", ipady=5, pady=(6, 0))
        return widget

    # Left rail with the steps, content on the right, buttons at the bottom.
    rail = tk.Frame(root, bg=PANEL, width=200, padx=20, pady=22)
    rail.pack(side="left", fill="y")
    rail.pack_propagate(False)
    if mark:
        tk.Label(rail, image=mark, bg=PANEL).pack(anchor="w")
    label(rail, "S T R A T U M", 9, ORANGE, True).pack(anchor="w", pady=(8, 0))
    role_name = label(rail, "Site connector", 13, bold=True)
    role_name.pack(anchor="w", pady=(0, 18))
    marks = []
    for name in PAGES:
        item = label(rail, name, 10, DIM)
        item.pack(anchor="w", pady=4)
        marks.append(item)
    label(rail, "Version " + site_status.version(), 9, DIM).pack(
        side="bottom", anchor="w"
    )
    side = tk.Frame(root, bg=BG, padx=30, pady=24)
    side.pack(side="left", fill="both", expand=True)
    content = tk.Frame(side, bg=BG)
    content.pack(fill="both", expand=True)
    message = label(side, "", 9, DIM)
    message.pack(fill="x", pady=(6, 8))
    actions = tk.Frame(side, bg=BG)
    actions.pack(fill="x")
    back = button(actions, "Back", lambda: go(state["page"] - 1))
    back.pack(side="left")
    forward = button(actions, "Next", lambda: state["next"](), True)
    forward.pack(side="right")
    extra = button(actions, "", lambda: None)

    def say(text, color=DIM):
        message.configure(text=text, fg=color)

    def clear():
        for child in content.winfo_children():
            child.destroy()
        extra.pack_forget()
        say("")

    def heading(title, detail):
        label(content, title, 17, bold=True).pack(anchor="w")
        label(content, detail, 10, DIM).pack(anchor="w", pady=(6, 14))

    def busy(on):
        state["busy"] = on
        for widget in (back, forward, extra):
            widget.configure(state="disabled" if on else "normal")

    def background(work, then):
        busy(True)
        future = pool.submit(work)

        def check():
            if not future.done():
                root.after(120, check)
                return
            busy(False)
            then(future.exception(), None if future.exception() else future.result())

        check()

    def go(page):
        role_name.configure(text="Site connector")
        state["page"] = max(0, page)
        for index, item in enumerate(marks):
            done = index < state["page"]
            item.configure(
                text=("✓  " if done else "•  " if index == state["page"] else "    ")
                + PAGES[index],
                fg=FG if index == state["page"] else (GREEN if done else DIM),
                font=font(10, index == state["page"]),
            )
        clear()
        back.configure(text="Back", command=lambda: go(state["page"] - 1))
        if 0 < state["page"] < 3:
            back.pack(side="left")
        else:
            back.pack_forget()
        [welcome, hub, code, connect, finish][state["page"]]()

    def welcome():
        heading(
            "Set up this site",
            "This connects the computer to your Stratum hub so it can monitor the switches at this site. "
            "It only connects out, on TCP 443. Nothing needs to reach this computer.",
        )
        for line in (
            "1.  In Stratum, open Sites, choose this site and then Connectors.",
            "2.  Enter a name for this connector and choose Create pairing code.",
            "3.  Copy the setup code for the Windows app. Then choose Next here.",
        ):
            label(content, line, 10).pack(anchor="w", pady=3)
        forward.configure(text="Next")
        state["next"] = lambda: go(1)
        extra.configure(text="Use my own certificates", command=advanced)
        extra.pack(side="right", padx=8)
        # The other role of this app, for a Windows DHCP or DNS server.
        label(
            content,
            "This computer is also the DHCP/DNS agent. Setting up the connector leaves it running."
            if agent_paired
            else "Is this a Windows DHCP or DNS server? It can run the DHCP/DNS agent too.",
            10,
            DIM,
        ).pack(anchor="w", pady=(18, 4))
        button(
            content,
            "DHCP/DNS agent settings" if agent_paired else "Set up the DHCP/DNS agent",
            agent,
        ).pack(anchor="w")

    def agent(text=""):
        clear()
        role_name.configure(text="DHCP/DNS agent")
        for item in marks:
            item.configure(text="    " + item.cget("text").strip(" ✓•"), fg=DIM)
        back.pack_forget()
        roles = server_roles()
        current = paired_agent()
        heading(
            "Set up the DHCP/DNS agent",
            (
                f"This server runs {' and '.join(roles)}. "
                if roles
                else "Run this on a Windows DHCP or DNS server. "
            )
            + "In Stratum, open Sites › Connectors › DHCP/DNS agents and choose Add agent: "
            "the setup code is copied for you. Paste it here. The agent sends leases and "
            "names to this site's connector, never to the internet."
            + (
                " This computer's site connector keeps running."
                if connector_paired
                else ""
            ),
        )
        box = field(content, text, lines=4)
        box.focus_set()
        # The other role. A paired connector has its settings, not a first setup.
        extra.configure(
            text="Connector settings"
            if connector_paired
            else "Set up a site connector",
            command=advanced if connector_paired else lambda: go(0),
        )
        extra.pack(side="right", padx=8)
        if current:
            row = tk.Frame(content, bg=BG)
            row.pack(fill="x", pady=(12, 0))
            label(
                row,
                f"Paired as {current}. A new setup code replaces that pairing.",
                9,
                DIM,
                wrap=300,
            ).pack(side="left")
            button(row, "Remove agent", lambda: remove()).pack(side="right")
        if text:
            say("The setup code you copied in Stratum is filled in. Choose Pair.")

        def done(error, result):
            if error:
                say(agent_problem(error), RED)
                return
            agent_done(*result)

        def submit():
            value = box.get("1.0", "end")
            say("Pairing through the site connector. This can take a minute…")
            background(lambda: pair_agent(value), done)

        def remove():
            if not messagebox.askyesno(
                "Remove the DHCP/DNS agent",
                "Remove the agent from this computer? It stops sending leases and "
                "names. Also remove it in Stratum, under DHCP/DNS agents."
                + (
                    "\n\nThe site connector on this computer keeps running."
                    if connector_paired
                    else ""
                ),
                parent=root,
            ):
                return
            from site_menu import remove_agent

            def removed(error, _):
                nonlocal agent_paired
                if error:
                    say("The agent was not removed. Try again.", RED)
                    return
                agent_paired = False
                agent()
                say("The agent was removed from this computer.", GREEN)

            say("Removing the agent…")
            background(remove_agent, removed)

        forward.configure(text="Pair")
        state["next"] = submit

    def agent_done(name, site):
        clear()
        back.pack_forget()
        heading(
            "This server is paired",
            "The first report goes out within two minutes. The Stratum icon in the "
            "notification area shows the agent's state at any time."
            + (
                " The site connector on this computer kept running."
                if connector_paired
                else ""
            ),
        )
        card = tk.Frame(
            content,
            bg=PANEL,
            padx=16,
            pady=12,
            highlightbackground=LINE,
            highlightthickness=1,
        )
        card.pack(fill="x")
        label(card, "●  DHCP/DNS agent", 11, GREEN, True).pack(anchor="w")
        for title, value in (("Name", name), ("Site", site)):
            if value:
                row = tk.Frame(card, bg=PANEL)
                row.pack(fill="x", pady=1)
                label(row, title, 9, DIM, width=11).pack(side="left")
                label(row, value, 9, FG, wrap=330).pack(side="left")
        forward.configure(text="Finish")
        state["next"] = close

    def advanced():
        outcome["value"] = "menu"
        close()

    def hub():
        heading(
            "Where is your Stratum hub?",
            "The name sites use to reach Stratum, as shown on the Connectors page. "
            "If you copy the whole setup code, this is filled in for you.",
        )
        entry = field(content, state["host"])
        entry.focus_set()
        label(content, "For example stratum.example.net", 9, DIM).pack(
            anchor="w", pady=(6, 0)
        )

        def submit():
            host = entry.get().strip().lower()
            # https:// marks a hub published through Cloudflare Tunnel, as the
            # Connectors page of a tunnel hub shows it.
            tunnel = host.startswith("https://")
            host = host.removeprefix("https://").rstrip("/")
            state["transport"] = "tunnel" if tunnel else "tls"
            state["host"] = host
            say(f"Checking {host} on TCP {PORT}…" if host else "")
            background(
                lambda: check_host(host),
                lambda error, reason: (
                    say("Something went wrong. Try again.", RED)
                    if error
                    else say(reason, RED)
                    if reason
                    else go(2)
                ),
            )

        forward.configure(text="Next")
        state["next"] = submit
        entry.bind("<Return>", lambda _: submit())

    def code():
        heading(
            "Paste the setup code",
            setup.method.hint,
        )
        box = field(content, state["secret"], lines=4)
        box.focus_set()

        def submit():
            pasted = box.get("1.0", "end").strip()
            if pasted.startswith(AGENT_PREFIX):
                # A DHCP/DNS agent code pasted here: take the agent path.
                agent(pasted)
                return
            try:
                parsed = site_pairing.read_code(box.get("1.0", "end"))
            except ValueError as exc:
                say(str(exc), RED)
                return
            if parsed.host and parsed.host != state["host"]:
                state["host"] = parsed.host
            if parsed.transport:
                state["transport"] = parsed.transport
            state["secret"], state["routing"] = parsed.secret, True
            # Another program may hold UDP 514 or 162. Ask before the service starts.
            import site_firewall
            from site_menu import settle_ports
            from site_service import SETTINGS

            try:
                current = site_firewall.used_ports(SETTINGS)
                console = site_firewall.console_ports(SETTINGS)
                ports = settle_ports(root, *current, console.values())
                if ports != current:
                    site_firewall.set_ports(*ports, SETTINGS)
            except (OSError, ValueError):
                say(
                    "The syslog port was not changed. Set it in Advanced settings.", RED
                )
                return
            state["ports"] = ports
            go(3)

        forward.configure(text="Connect")
        state["next"] = submit

    def connect():
        heading(
            "Connecting this site",
            f"Pairing with {state['host']}. This takes under a minute.",
        )
        rows = {}
        for key, text in STEPS:
            row = label(content, "○   " + text, 10, DIM)
            row.pack(anchor="w", pady=4)
            rows[key] = (row, text)
        networks = {"entry": None}

        def mark(key, symbol, color):
            row, text = rows[key]
            row.configure(text=f"{symbol}   {text}", fg=color)

        def progress(key):
            def show_step():
                for done in setup.done:
                    if done in rows:
                        mark(done, "✓", GREEN)
                mark(key, "◌", AMBER)

            root.after(0, show_step)

        def ask_networks():
            label(content, "Site management networks", 10, bold=True).pack(
                anchor="w", pady=(14, 0)
            )
            networks["entry"] = field(content)
            label(
                content, "Comma-separated IPv4 ranges, such as 192.0.2.0/25", 9, DIM
            ).pack(anchor="w", pady=(6, 0))

        def start():
            typed = networks["entry"].get().strip() if networks["entry"] else None
            say("")
            forward.configure(text="Connecting…")
            background(
                lambda: setup.run(
                    state["host"],
                    state["secret"],
                    state.get("routing", True),
                    typed,
                    progress,
                    state.get("transport", "tls"),
                ),
                finished,
            )

        def finished(error, code):
            for key in setup.done:
                mark(key, "✓", GREEN)
            if error:
                failed = next(k for k, _ in STEPS if k not in setup.done)
                mark(failed, "✕", RED)
                say(explain(error), RED)
                if isinstance(error, NeedNetworks) and not networks["entry"]:
                    ask_networks()
                if "pair" not in setup.done:
                    # The code was not used. Go back to fix the address or code.
                    back.configure(command=lambda: go(2))
                    back.pack(side="left")
                forward.configure(text="Try again")
                state["next"] = start
                return
            state["status"] = code
            good = code in ("connected", "standby")
            mark("confirm", "✓" if good else "!", GREEN if good else AMBER)
            go(4)

        forward.configure(text="Try again")
        state["next"] = start
        start()

    def finish():
        code = state.get("status", "connecting")
        badge, title, detail = site_status.STATES.get(
            code, site_status.STATES["running"]
        )
        good = code in ("connected", "standby")
        heading(
            "This site is connected" if good else "Setup is saved",
            "The Stratum icon in the notification area shows the connection at any time."
            if good
            else "The connector keeps trying in the background. "
            "The Stratum icon in the notification area shows when it connects.",
        )
        card = tk.Frame(
            content,
            bg=PANEL,
            padx=16,
            pady=12,
            highlightbackground=LINE,
            highlightthickness=1,
        )
        card.pack(fill="x")
        label(card, "●  " + title, 11, site_status.COLORS[badge], True).pack(anchor="w")
        label(card, detail, 9, DIM).pack(anchor="w", pady=(4, 8))
        if setup.paired:
            ports = state["ports"]
            for name, value in (
                ("Connector", setup.paired.name),
                ("Hub", state["host"]),
                ("Monitors", setup.paired.networks.replace(",", ", ")),
                ("Devices send", "syslog to UDP {}, traps to UDP {}".format(*ports)),
            ):
                row = tk.Frame(card, bg=PANEL)
                row.pack(fill="x", pady=1)
                label(row, name, 9, DIM, width=11).pack(side="left")
                label(row, value, 9, FG, wrap=330).pack(side="left")
        if setup.allowed is False:
            from site_menu import FIREWALL_REFUSED

            label(content, FIREWALL_REFUSED, 9, RED, wrap=430).pack(
                anchor="w", pady=(10, 0)
            )
        forward.configure(text="Finish")
        state["next"] = close
        extra.configure(text="Advanced settings", command=advanced)
        extra.pack(side="right", padx=8)

    def close():
        if state["busy"]:
            return
        setup.cleanup()
        root.destroy()

    root.protocol("WM_DELETE_WINDOW", close)
    try:
        copied = agent_code(root.clipboard_get())
    except tk.TclError:  # nothing, or no text, on the clipboard
        copied = ""
    if opens_as_agent(agent_hint, copied, server_roles(), connector_paired):
        agent(copied)
    else:
        go(0)
    root.mainloop()
    pool.shutdown(wait=False)
    setup.cleanup()
    return outcome["value"]
