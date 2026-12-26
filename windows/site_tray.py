"""Per-session Windows notification icon. Never run this from the service."""

import ctypes
import sys
import tkinter as tk

import pywintypes
import site_status
import win32api
import win32con as wc
import win32event
import win32gui as gui
import winerror
from site_service import AGENT_DISPLAY, DISPLAY, HOME

WINDOW = "Stratum.SiteConnector.Tray"
CALLBACK = wc.WM_APP + 17
ID = 1
BG = "#14181f"
DIM = "#a9b7c9"
TEXT = "#f2f6fc"
ORANGE = "#ff821f"


def settings(agent=False):
    # Only the separate settings command requests elevation.
    ctypes.windll.shell32.ShellExecuteW(
        None,
        "open",
        sys.executable,
        "--settings --agent" if agent else "--settings",
        str(HOME),
        1,
    )


def remove():
    """Windows' own uninstall for this app, which asks for elevation itself."""
    import winreg

    path = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall"
    with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, path) as apps:
        for index in range(winreg.QueryInfoKey(apps)[0]):
            product = winreg.EnumKey(apps, index)
            try:
                with winreg.OpenKey(apps, product) as app:
                    name = winreg.QueryValueEx(app, "DisplayName")[0]
            except OSError:
                continue
            if name in (DISPLAY, AGENT_DISPLAY) and product.startswith("{"):
                ctypes.windll.shell32.ShellExecuteW(
                    None, "open", "msiexec.exe", "/x " + product, None, 1
                )
                return
    # Not found there: let the person remove it in Settings.
    ctypes.windll.shell32.ShellExecuteW(
        None, "open", "ms-settings:appsfeatures", None, None, 1
    )


class Panel:
    """Small read-only flyout positioned inside the taskbar monitor's work area."""

    def __init__(self, root):
        self.root = root
        root.withdraw()
        root.overrideredirect(True)
        root.attributes("-topmost", True)
        root.configure(bg="#3b4451")
        card = tk.Frame(root, bg=BG, padx=20, pady=16)
        card.pack(fill="both", expand=True, padx=1, pady=1)

        def label(parent, text, size, color=TEXT, bold=False, **kw):
            return tk.Label(
                parent,
                text=text,
                font=("Segoe UI", size, "bold" if bold else "normal"),
                bg=BG,
                fg=color,
                anchor="w",
                justify="left",
                padx=0,
                pady=0,
                **kw,
            )

        heading = tk.Frame(card, bg=BG)
        heading.pack(fill="x")
        self.logo = tk.PhotoImage(file=str(site_status.ICONS / "brand.png"))
        tk.Label(heading, image=self.logo, bg=BG, bd=0).pack(side="left", padx=(0, 12))
        title = tk.Frame(heading, bg=BG)
        title.pack(side="left")
        label(title, "S T R A T U M", 9, ORANGE, True).pack(anchor="w")
        self.name = label(title, "Stratum Sensor", 14, TEXT, True)
        self.name.pack(anchor="w")
        tk.Button(
            heading,
            text="×",
            bg=BG,
            activebackground="#28313e",
            fg=DIM,
            activeforeground=TEXT,
            bd=0,
            font=("Segoe UI", 14),
            cursor="hand2",
            command=root.withdraw,
        ).pack(side="right", anchor="n")
        tk.Frame(card, height=1, bg="#303844").pack(fill="x", pady=14)
        width = int(310 * root.winfo_fpixels("1i") / 96)
        tk.Frame(card, width=width, height=1, bg=BG).pack()
        # One block for each role: this computer can have both.
        roles = tk.Frame(card, bg=BG)
        roles.pack(fill="x")
        self.rows = []
        for _ in range(2):
            row = tk.Frame(roles, bg=BG)
            state = label(row, "", 11, bold=True)
            state.pack(fill="x")
            detail = label(row, "", 10, DIM, wraplength=width, height=2)
            detail.pack(fill="x", pady=(4, 15))
            self.rows.append((row, state, detail))
        self.removed = self.agent = False
        action = self.action = tk.Button(
            card,
            text="Stratum Sensor settings…",
            command=self.open_settings,
            bg=ORANGE,
            fg=BG,
            activebackground="#ffa548",
            activeforeground=BG,
            bd=0,
            pady=7,
            font=("Segoe UI", 10, "bold"),
            cursor="hand2",
        )
        action.pack(fill="x")
        self.version = label(card, "", 9, DIM)
        self.version.pack(fill="x", pady=(10, 0))
        action.bind("<Return>", lambda _: self.open_settings())
        root.bind(
            "<Return>",
            lambda _: self.open_settings() if root.focus_get() == root else None,
        )
        root.bind("<Escape>", lambda _: root.withdraw())
        root.bind("<FocusOut>", lambda _: root.after_idle(self.hide_unfocused))

    def hide_unfocused(self):
        if not self.root.focus_displayof():
            self.root.withdraw()

    def open_settings(self):
        self.root.withdraw()
        if self.removed:
            remove()
        else:
            settings(self.agent)

    def update(self, found):
        self.version.configure(text="Version " + site_status.version())
        both = len(found) > 1
        self.name.configure(text="Stratum Sensor and agent" if both else found[0][0])
        for index, (row, state, detail) in enumerate(self.rows):
            if index >= len(found):
                row.pack_forget()
                continue
            name, code, title, words = found[index]
            color = site_status.COLORS[site_status.STATES[code][0]]
            state.configure(
                text="●  " + (f"{name} · {title}" if both else title), fg=color
            )
            detail.configure(text=words)
            row.pack(fill="x")
        # Once Stratum has removed this connector there is nothing left to set up,
        # unless the app still runs the DHCP/DNS agent.
        self.removed = not both and found[0][1] == "uninstalled"
        self.agent = found[0][0] != "Stratum Sensor"
        self.action.configure(
            text="Remove from this computer…"
            if self.removed
            else "Agent settings…"
            if self.agent
            else "Stratum Sensor settings…"
        )

    def show(self):
        root = self.root
        if root.winfo_viewable():
            root.withdraw()
            return
        self.version.configure(text="Version " + site_status.version())
        root.update_idletasks()
        cursor = gui.GetCursorPos()
        area = win32api.GetMonitorInfo(
            win32api.MonitorFromPoint(cursor, wc.MONITOR_DEFAULTTONEAREST)
        )["Work"]
        w, h = root.winfo_reqwidth(), root.winfo_reqheight()
        x = max(area[0] + 8, min(cursor[0] - w // 2, area[2] - w - 8))
        y = max(area[1] + 8, min(cursor[1] - h - 8, area[3] - h - 8))
        root.geometry(f"{w}x{h}+{x}+{y}")
        root.deiconify()
        root.lift()
        root.focus_force()


class Tray:
    def __init__(self, root):
        self.root = root
        self.panel = Panel(root)
        self.icons = {}
        self.found = []
        self.added = False
        self.created = gui.RegisterWindowMessage("TaskbarCreated")
        cls = gui.WNDCLASS()
        cls.lpszClassName = WINDOW
        cls.hInstance = win32api.GetModuleHandle(None)
        cls.lpfnWndProc = self.event
        gui.RegisterClass(cls)
        self.hwnd = gui.CreateWindow(
            WINDOW, DISPLAY, 0, 0, 0, 0, 0, 0, 0, cls.hInstance, None
        )
        self.tick()

    def refresh(self, force=False):
        found = site_status.roles()
        if self.added and self.found == found and not force:
            return
        badge = site_status.worst(found)
        self.panel.update(found)
        size = win32api.GetSystemMetrics(wc.SM_CXSMICON)
        key = badge, size
        if key not in self.icons:
            self.icons[key] = gui.LoadImage(
                0,
                str(site_status.ICONS / (badge + ".ico")),
                wc.IMAGE_ICON,
                size,
                size,
                wc.LR_LOADFROMFILE,
            )
        tip = "Stratum\n" + "\n".join(f"{name}: {row[1]}" for name, *row in found)
        data = (
            self.hwnd,
            ID,
            gui.NIF_ICON | gui.NIF_MESSAGE | gui.NIF_TIP,
            CALLBACK,
            self.icons[key],
            tip,
        )
        try:
            gui.Shell_NotifyIcon(gui.NIM_MODIFY if self.added else gui.NIM_ADD, data)
            self.added = True
            self.found = found
        except pywintypes.error:
            # Explorer may still be starting. Retry on the next tick.
            self.added = False

    def tick(self):
        self.refresh()
        self.root.after(2000, self.tick)

    def menu(self):
        self.root.withdraw()
        self.refresh()
        menu = gui.CreatePopupMenu()
        try:
            for name, _, title, _ in self.found:
                gui.AppendMenu(
                    menu, wc.MF_STRING | wc.MF_GRAYED, 0, f"{name}  ·  {title}"
                )
            gui.AppendMenu(menu, wc.MF_SEPARATOR, 0, "")
            agent = bool(self.found) and self.found[0][0] != "Stratum Sensor"
            gui.AppendMenu(
                menu,
                wc.MF_STRING,
                1,
                "Agent &settings…" if agent else "Stratum Sensor &settings…",
            )
            gui.AppendMenu(menu, wc.MF_STRING, 2, "&Refresh status")
            gui.AppendMenu(menu, wc.MF_SEPARATOR, 0, "")
            gui.AppendMenu(menu, wc.MF_STRING, 3, "E&xit tray icon")
            x, y = gui.GetCursorPos()
            gui.SetForegroundWindow(self.hwnd)
            action = gui.TrackPopupMenu(
                menu,
                wc.TPM_RIGHTBUTTON | wc.TPM_RETURNCMD | wc.TPM_NONOTIFY,
                x,
                y,
                0,
                self.hwnd,
                None,
            )
            gui.PostMessage(self.hwnd, wc.WM_NULL, 0, 0)
        finally:
            gui.DestroyMenu(menu)
        if action == 1:
            settings(agent)
        elif action == 2:
            self.refresh(True)
        elif action == 3:
            self.root.quit()

    def event(self, hwnd, msg, wparam, lparam):
        if msg == CALLBACK and wparam == ID:
            if lparam in (wc.WM_LBUTTONUP, wc.WM_USER, wc.WM_USER + 1):
                self.refresh()
                self.panel.show()
            elif lparam in (wc.WM_RBUTTONUP, wc.WM_CONTEXTMENU):
                self.menu()
        elif msg == self.created:
            self.added = False
            self.refresh()
        elif msg == wc.WM_DISPLAYCHANGE and hasattr(self, "hwnd"):
            self.refresh(True)
        elif msg in (wc.WM_CLOSE, wc.WM_ENDSESSION):
            self.root.quit()
        else:
            return gui.DefWindowProc(hwnd, msg, wparam, lparam)
        return 0

    def close(self):
        if self.added:
            try:
                gui.Shell_NotifyIcon(gui.NIM_DELETE, (self.hwnd, ID))
            except pywintypes.error:
                self.added = False
        gui.DestroyWindow(self.hwnd)
        gui.UnregisterClass(WINDOW, win32api.GetModuleHandle(None))
        for icon in self.icons.values():
            gui.DestroyIcon(icon)
        self.root.destroy()


def run():
    mutex = win32event.CreateMutex(None, False, "Local\\" + WINDOW)
    try:
        if win32api.GetLastError() == winerror.ERROR_ALREADY_EXISTS:
            return
        ctypes.windll.user32.SetProcessDPIAware()
        tray = Tray(tk.Tk())
        try:
            tray.root.mainloop()
        finally:
            tray.close()
    finally:
        mutex.Close()
