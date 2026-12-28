"""Interactive Windows configuration menu. The service itself never opens a window."""

import asyncio
import shutil
import ssl
import tkinter as tk
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from tkinter import filedialog, messagebox

import pywintypes
import site_firewall
import site_status
import win32service
import win32serviceutil as scm
from site_service import (
    AGENT_SERVICE,
    AGENT_SETTINGS,
    DISPLAY,
    PROFILE,
    SERVICE,
    SETTINGS,
    check_inputs,
    config,
    save,
    save_agent,
    service_identity,
)

import connector
import site_receiver

BG = "#101318"
PANEL = "#1b2028"
LINE = "#343c48"
DIM = "#a8b5c6"
FG = "#f1f4f7"
ORANGE = "#ff851b"
GREEN = "#48dba7"
RED = "#ff937e"
FIREWALL_REFUSED = (
    "Settings saved, but Windows Firewall was not changed. "
    "Allow the syslog port for StratumConnector.exe yourself."
)


def settle_ports(root, syslog, traps, console=()):
    """Ask the person at the screen about ports other programs hold. Not about
    ports set in the Stratum console: those can only be changed there."""
    title = "Port in use"
    return site_firewall.settle(
        syslog,
        traps,
        lambda port: None if port in console else site_receiver.port_owner(port),
        lambda text: messagebox.askyesno(title, text, parent=root),
        lambda text: messagebox.showwarning(title, text, parent=root),
    )


def running(service=SERVICE):
    return scm.QueryServiceStatus(service)[1]


def stop(service=SERVICE):
    if running(service) != win32service.SERVICE_STOPPED:
        if running(service) != win32service.SERVICE_STOP_PENDING:
            try:
                scm.StopService(service)
            except pywintypes.error as exc:
                # An unpaired service started by the installer may exit first.
                if exc.winerror != 1062:
                    raise
        scm.WaitForServiceStatus(service, win32service.SERVICE_STOPPED, 25)


def start(service=SERVICE):
    scm.StartService(service)
    scm.WaitForServiceStatus(service, win32service.SERVICE_RUNNING, 25)


def apply(host, networks, source, code, routing, settings=SETTINGS, transport=None):
    check_inputs(host, networks, source, code)
    sid = service_identity()
    was_running = running() == win32service.SERVICE_RUNNING
    stop()
    try:
        save(settings, sid, host, networks, source, code, routing, transport)
    except Exception:
        if was_running:
            start()
        raise
    # False when Windows Firewall refused: the caller says so, the rest works.
    allowed = site_firewall.allow(networks, settings)
    start()
    return allowed


def apply_agent(code, settings=AGENT_SETTINGS):
    """Pair this server as a DHCP/DNS agent and start the agent's own service.
    A site connector on this computer keeps running throughout."""
    config = save_agent(settings, code)
    stop(AGENT_SERVICE)
    start(AGENT_SERVICE)
    return config


def remove_agent(settings=AGENT_SETTINGS):
    """Take only the agent off this computer. The app and a connector stay."""
    stop(AGENT_SERVICE)
    if settings.exists():
        shutil.rmtree(settings)


def show():
    """The advanced settings. Returns "setup" or "agent" to open that setup next."""
    outcome = None
    root = tk.Tk()
    root.title(DISPLAY)
    root.configure(bg=BG)
    root.resizable(False, False)
    root.iconbitmap(default=str(site_status.ICONS / "brand.ico"))
    mark = tk.PhotoImage(file=str(site_status.ICONS / "brand.png"))
    body = tk.Frame(root, bg=BG, padx=26, pady=20)
    body.pack(fill="both", expand=True)
    pool = ThreadPoolExecutor(max_workers=1)
    busy = False

    def label(parent, title, size=10, color=FG, bold=False, **kwargs):
        return tk.Label(
            parent,
            text=title,
            bg=parent["bg"],
            fg=color,
            font=("Segoe UI", size, "bold" if bold else "normal"),
            anchor="w",
            justify=kwargs.pop("justify", "left"),
            padx=0,
            pady=0,
            **kwargs,
        )

    def button(parent, title, command, primary=False):
        return tk.Button(
            parent,
            text=title,
            command=command,
            font=("Segoe UI", 10, "bold"),
            fg=BG if primary else FG,
            bg=ORANGE if primary else "#293240",
            activebackground="#ffa34e" if primary else "#414e60",
            activeforeground=BG if primary else FG,
            disabledforeground="#778495",
            relief="flat",
            bd=0,
            padx=14,
            pady=7,
            cursor="hand2",
        )

    def entry(parent, name, value="", hide=False):
        label(parent, name, bold=True).pack(fill="x", pady=(12, 5))
        row = tk.Frame(parent, bg=parent["bg"])
        row.pack(fill="x")
        field = tk.Entry(
            row,
            width=46,
            bg="#0c1015",
            fg=FG,
            insertbackground=FG,
            highlightthickness=1,
            highlightbackground=LINE,
            highlightcolor=ORANGE,
            font=("Segoe UI", 11),
            relief="flat",
            show="•" if hide else "",
        )
        field.insert(0, value)
        field.pack(side="left", fill="x", ipady=5, expand=True)
        return row, field

    try:
        profile = config(SETTINGS)
    except (OSError, ValueError):
        profile = {}
    current = site_firewall.used_ports(SETTINGS)
    console = site_firewall.console_ports(SETTINGS)
    head = tk.Frame(body, bg=BG)
    head.pack(fill="x")
    tk.Label(head, image=mark, bg=BG).pack(side="left", padx=(0, 10))
    title = tk.Frame(head, bg=BG)
    title.pack(side="left")
    label(title, "S T R A T U M", 9, ORANGE, True).pack(anchor="w")
    label(title, "Stratum Relay", 16, bold=True).pack(anchor="w")
    label(title, "Version " + site_status.version(), 9, DIM).pack(anchor="w")
    label(head, "Outbound  ·  TCP 443", 9, DIM, True).pack(side="right")
    status = label(body, "Checking Windows service…", 10, DIM, True, wraplength=505)
    status.pack(fill="x", pady=(10, 13))
    card = tk.Frame(
        body, bg=PANEL, padx=18, pady=6, highlightbackground=LINE, highlightthickness=1
    )
    card.pack(fill="both")
    row, host = entry(card, "Stratum Core", profile.get("host", ""))
    label(
        card,
        "Enter the hostname only, for example stratum.mydomain.com",
        9,
        DIM,
    ).pack(fill="x", pady=(5, 0))
    _, nets = entry(card, "Site management networks", profile.get("networks", ""))
    label(card, "Comma-separated IPv4 ranges, for example 192.0.2.0/25", 9, DIM).pack(
        fill="x", pady=(5, 0)
    )
    row, syslog_port = entry(card, "Syslog and SNMP trap ports (UDP)", current[0])
    trap_port = tk.Entry(
        row,
        **{
            k: syslog_port.cget(k)
            for k in (
                "bg",
                "fg",
                "insertbackground",
                "highlightthickness",
                "highlightbackground",
                "highlightcolor",
                "font",
                "relief",
            )
        },
    )
    trap_port.insert(0, current[1])
    trap_port.pack(side="left", fill="x", ipady=5, expand=True, padx=(8, 0))
    for kind, box in (("udp", syslog_port), ("snmp", trap_port)):
        if kind in console:
            box.configure(
                state="disabled", disabledbackground=BG, disabledforeground=DIM
            )
    label(
        card,
        "Set in the Stratum console. Change or clear it there, under Syslog and traps."
        if console
        else "Set the same ports on the devices. Change them only if another program needs 514 or 162.",
        9,
        DIM,
    ).pack(fill="x", pady=(5, 0))
    row, folder = entry(card, "Certificate folder", str(SETTINGS) if profile else "")

    def browse():
        selected = filedialog.askdirectory(
            title="Select the site certificate folder", mustexist=True
        )
        if selected:
            folder.delete(0, "end")
            folder.insert(0, selected)
            folder.xview_moveto(1)

    button(row, "Browse…", browse).pack(side="right", padx=(8, 0))
    label(
        card,
        "Include ca.pem, cert.pem and key.pem. For Stratum ChangeGuard, also include\nguard-grants.json, known_hosts and release.pub.",
        9,
        DIM,
    ).pack(fill="x", pady=(5, 0))
    _, code = entry(card, "One-time pairing code", hide=True)
    label(
        card,
        "Use Sites → Stratum Relays for first pairing. Leave blank to reconnect.",
        9,
        DIM,
    ).pack(fill="x", pady=(5, 0))
    result = label(
        body,
        "Check connection status from the Stratum icon in the system tray.",
        9,
        DIM,
        wraplength=500,
        justify="left",
        height=2,
    )
    result.pack(fill="x", pady=5)
    actions = tk.Frame(body, bg=BG)
    actions.pack(fill="x")

    def update():
        try:
            current = running()
            value = site_status.status(current)
            badge, text, detail = site_status.STATES[value]
            color = site_status.COLORS[badge]
            if value == "stopped" and not (SETTINGS / PROFILE).is_file():
                text = "Ready for first pairing"
            elif badge in ("attention", "waiting"):
                text += " · " + detail
            is_running = current == win32service.SERVICE_RUNNING
            can_toggle = (SETTINGS / PROFILE).is_file() and current in (
                win32service.SERVICE_STOPPED,
                win32service.SERVICE_RUNNING,
            )
            toggle.configure(
                text="Stop service" if is_running else "Start service",
                command=lambda: submit("stop" if is_running else "start"),
                state="normal" if can_toggle and not busy else "disabled",
            )
        except (OSError, pywintypes.error):
            text, color = "Service unavailable · check the MSI installation", RED
            toggle.configure(state="disabled")
        status.configure(text="●  " + text, fg=color)
        root.after(1200, update)

    def submit(action):
        nonlocal busy
        if busy:
            return
        values = (
            host.get().strip(),
            nets.get().strip(),
            Path(folder.get().strip()),
            code.get().strip(),
            True,  # routing reads are decided on the Stratum server
        )
        if action in ("save", "test"):
            try:
                connector.validate(values[0], values[1])
            except ValueError:
                result.configure(
                    text="Enter a hostname without a scheme or port and valid IPv4 management ranges.",
                    fg=RED,
                )
                return
            if not folder.get().strip():
                result.configure(text="Choose the site certificate folder.", fg=RED)
                return
        if action == "save":
            try:
                ports = site_firewall.check_ports(syslog_port.get(), trap_port.get())
                ports = settle_ports(root, *ports, console.values())
            except ValueError as problem:
                result.configure(text=str(problem), fg=RED)
                return
            for box, port in zip((syslog_port, trap_port), ports, strict=True):
                box.delete(0, "end")
                box.insert(0, port)

        def perform():
            if action == "test":
                asyncio.run(connector.probe(values[0], values[2]))
            elif action == "save":
                site_firewall.set_ports(*ports, SETTINGS)
                return apply(*values)
            else:
                (start if action == "start" else stop)()
            return None

        busy = True
        for widget in actions.winfo_children():
            widget.configure(state="disabled")
        result.configure(text="Please wait…", fg=DIM)
        future = pool.submit(perform)

        def done():
            nonlocal busy
            if not future.done():
                root.after(120, done)
                return
            busy = False
            for widget in actions.winfo_children():
                widget.configure(state="normal")
            error = future.exception()
            if not error:
                messages = {
                    "save": "Settings saved. Devices send syslog to UDP "
                    f"{syslog_port.get()} and SNMP traps to UDP {trap_port.get()}.",
                    "test": "Hub verified over mutual TLS. The pairing code was not used.",
                    "start": "Service started.",
                    "stop": "Service stopped.",
                }
                if action == "save":
                    code.delete(0, "end")
                    folder.delete(0, "end")
                    folder.insert(0, str(SETTINGS))
                if future.result() is False:
                    result.configure(text=FIREWALL_REFUSED, fg=RED)
                    return
                result.configure(text=messages[action], fg=GREEN)
                return
            if isinstance(error, FileNotFoundError):
                message = "Check that ca.pem, cert.pem and key.pem are present."
            elif isinstance(error, ssl.SSLError):
                message = "Check certificate validity, the hub name, the CA and the matching unencrypted client key."
            elif isinstance(error, ValueError):
                message = (
                    "Check the pairing code, certificate files and management ranges."
                )
            elif action == "test":
                message = "Hub unavailable. Verify DNS, outbound TCP 443, client trust and TLS passthrough."
            else:
                message = "Could not change the service. Check administrator access, certificates and installation."
            result.configure(text=message, fg=RED)

        done()

    def leave(view):
        nonlocal outcome
        if not busy:
            outcome = view
            root.destroy()

    toggle = button(actions, "Start service", lambda: submit("start"))
    toggle.pack(side="left")
    button(actions, "Guided setup", lambda: leave("setup")).pack(side="left", padx=8)
    button(actions, "DHCP/DNS agent", lambda: leave("agent")).pack(side="left")
    button(actions, "Save & connect", lambda: submit("save"), True).pack(side="right")
    button(actions, "Test hub", lambda: submit("test")).pack(side="right", padx=8)
    root.protocol("WM_DELETE_WINDOW", lambda: None if busy else root.destroy())
    host.focus_set()
    update()
    root.mainloop()
    pool.shutdown(wait=False)
    return outcome
