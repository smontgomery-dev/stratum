"""Interactive Windows configuration menu. The service itself never opens a window."""

import asyncio
import ssl
import sys
import tkinter as tk
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from tkinter import filedialog

import pywintypes
import win32service
import win32serviceutil as scm
from site_service import (
    DISPLAY,
    PROFILE,
    SERVICE,
    SETTINGS,
    check_inputs,
    config,
    save,
    service_identity,
)

import connector

BG = "#101318"
PANEL = "#1b2028"
LINE = "#343c48"
DIM = "#a8b5c6"
FG = "#f1f4f7"
ORANGE = "#ff851b"
GREEN = "#48dba7"
RED = "#ff937e"
STATES = {
    "connecting": ("Connecting to the hub", DIM),
    "connected": ("Connected to Stratum", GREEN),
    "standby": ("Connected · standby, ready to take over", GREEN),
    "updating": ("Installing a connector update from the hub", DIM),
    "retrying": ("Offline · retrying automatically", ORANGE),
    "rejected": ("Pairing rejected · check code or revocation", RED),
    "certificate": ("TLS error · check the hostname and CA", RED),
    "cleanup": ("Connected · remove the used pairing-code file", ORANGE),
    "configuration": ("Check the saved configuration", RED),
}


def running():
    return scm.QueryServiceStatus(SERVICE)[1]


def stop():
    if running() != win32service.SERVICE_STOPPED:
        if running() != win32service.SERVICE_STOP_PENDING:
            scm.StopService(SERVICE)
        scm.WaitForServiceStatus(SERVICE, win32service.SERVICE_STOPPED, 25)


def start():
    scm.StartService(SERVICE)
    scm.WaitForServiceStatus(SERVICE, win32service.SERVICE_RUNNING, 25)


def apply(host, networks, source, code, routing, settings=SETTINGS):
    check_inputs(host, networks, source, code)
    sid = service_identity()
    was_running = running() == win32service.SERVICE_RUNNING
    stop()
    try:
        save(settings, sid, host, networks, source, code, routing)
    except Exception:
        if was_running:
            start()
        raise
    start()


def show():
    root = tk.Tk()
    root.title(DISPLAY)
    root.configure(bg=BG)
    root.resizable(False, False)
    asset = (
        Path(getattr(sys, "_MEIPASS", Path(__file__).resolve().parents[1]))
        / "stratum.png"
    )
    logo = tk.PhotoImage(file=str(asset))
    root.iconphoto(True, logo.subsample(16))
    mark = logo.subsample(25)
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
        field.pack(side="left", fill="x", ipady=7, expand=True)
        return row, field

    try:
        profile = config(SETTINGS)
    except (OSError, ValueError):
        profile = {}
    head = tk.Frame(body, bg=BG)
    head.pack(fill="x")
    tk.Label(head, image=mark, bg=BG).pack(side="left", padx=(0, 10))
    label(head, "Site connector", 17, bold=True).pack(side="left")
    label(head, "STRATUM", 10, ORANGE, True).pack(side="right")
    status = label(body, "Checking Windows service…", 10, DIM, True)
    status.pack(fill="x", pady=(10, 13))
    card = tk.Frame(
        body, bg=PANEL, padx=18, pady=6, highlightbackground=LINE, highlightthickness=1
    )
    card.pack(fill="both")
    row, host = entry(card, "Stratum hub", profile.get("host", ""))
    label(row, "TCP 443", 10, ORANGE, True).pack(side="right", padx=(14, 0))
    label(
        card,
        "Outbound only   ·   Enter a hostname such as stratum.mydomain.com",
        9,
        DIM,
    ).pack(fill="x", pady=(5, 0))
    _, nets = entry(card, "Site management networks", profile.get("networks", ""))
    label(card, "Comma-separated IPv4 ranges, for example 192.0.2.0/25", 9, DIM).pack(
        fill="x", pady=(5, 0)
    )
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
        "Include ca.pem, cert.pem and key.pem. ChangeGuard requires guard-grants.json, known_hosts and release.pub.",
        9,
        DIM,
    ).pack(fill="x", pady=(5, 0))
    _, code = entry(card, "One-time pairing code", hide=True)
    label(
        card,
        "Use Sites → Connectors for first pairing. Leave blank to reconnect.",
        9,
        DIM,
    ).pack(fill="x", pady=(5, 0))
    routing = tk.BooleanVar(value=profile.get("routing", False))
    tk.Checkbutton(
        card,
        text="Collect read-only routing data",
        variable=routing,
        selectcolor=BG,
        bg=PANEL,
        activebackground=PANEL,
        fg=FG,
        activeforeground=FG,
        font=("Segoe UI", 10),
        padx=0,
    ).pack(anchor="w", pady=(11, 8))
    result = label(body, "", 9, DIM, wraplength=500, justify="left", height=2)
    result.pack(fill="x", pady=5)
    actions = tk.Frame(body, bg=BG)
    actions.pack(fill="x")

    def update():
        try:
            current = running()
            if current == win32service.SERVICE_RUNNING:
                try:
                    value = (SETTINGS / "status").read_text(encoding="ascii")
                except OSError:
                    value = "connecting"
                text, color = STATES.get(value, STATES["connecting"])
            elif current == win32service.SERVICE_STOPPED:
                text, color = (
                    ("Service stopped", DIM)
                    if (SETTINGS / PROFILE).exists()
                    else ("Ready for first pairing", DIM)
                )
            else:
                text, color = "Changing service state…", DIM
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
            routing.get(),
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

        def perform():
            if action == "test":
                asyncio.run(connector.probe(values[0], values[2]))
            elif action == "save":
                apply(*values)
            else:
                (start if action == "start" else stop)()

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
                    "save": "Settings saved. Waiting for the hub to confirm pairing.",
                    "test": "Hub verified over mutual TLS. The pairing code was not used.",
                    "start": "Service started.",
                    "stop": "Service stopped.",
                }
                if action == "save":
                    code.delete(0, "end")
                    folder.delete(0, "end")
                    folder.insert(0, str(SETTINGS))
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

    toggle = button(actions, "Start service", lambda: submit("start"))
    toggle.pack(side="left")
    button(actions, "Save & connect", lambda: submit("save"), True).pack(side="right")
    button(actions, "Test hub", lambda: submit("test")).pack(side="right", padx=8)
    root.protocol("WM_DELETE_WINDOW", lambda: None if busy else root.destroy())
    host.focus_set()
    update()
    root.mainloop()
    pool.shutdown(wait=False)
