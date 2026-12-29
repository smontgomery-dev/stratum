"""What a site connector tells Stratum about the computer it runs on.

Two things travel in the connector's normal check-in, inside its encrypted link:

- Credentials found at the site. None may be kept there. The connector uses none,
  and says so when an earlier setup left one: it names the kind, never the value.
- The report of the box guard (box_guard.py), where this computer was set up as a
  managed box (docs/connector-box.md). The guard runs as root on the host and writes
  box.json into the updater's folder, which the connector can read and not write.

The recovery key of the box's disk is in the same folder, sealed to the Stratum
server (sealed.py). Nothing at the site can open it. It is sent when the server asks.

It also keeps the connector's own log and starts the connector again when Stratum asks:

- Journal keeps what the connector itself says (never what a device sent) in two small
  files in its state folder, and hands it to the server with the normal check-in. Lines
  from before an outage, a crash or a power cut are still there afterwards and are sent
  then. They hold numbers, names of errors and our own sentences: no secret, no message
  of a foreign library, no device output.
- Power takes one kind of order: start again, either this program or, on a box that
  Stratum installed, the whole computer. Each order has a number that is written down
  before anything happens, so that none is ever carried out twice. The computer is
  restarted by the box guard, which runs as root and decides for itself. This program has
  no right to do that and only leaves a request.

All of it is in this file, because launchers from before 2026-12-26 take 32 files.
Standard library only.
"""

import base64
import hashlib
import json
import logging
import os
import re
import secrets
import threading
import time
from collections import deque
from contextlib import suppress
from pathlib import Path

LOOK_EVERY = 15  # seconds between looks at the files
SAY_EVERY = 300  # an unchanged report is repeated this often
REPORT_BYTES = 64 * 1024
SEALED_BYTES = 4096
REPORT, RECOVERY = "box.json", "recovery.sealed"
LOG = "box-log.json"  # lines of the computer's own log that the box guard picks out
SERIAL = re.compile(r"ST-[0-9A-Z]{4}-[0-9A-Z]{4}")


def folder():
    """The updater's folder: written by root on the host, read-only here."""
    status = os.getenv("OUTER_STATUS", "").strip()
    return Path(status).parent if status else Path("/updater")


def held(identity):
    """The kinds of credentials an earlier setup left at this site."""
    found = []
    if (Path(identity) / "guard-grants.json").exists():
        found.append("switch-account")
    if os.getenv("CF_ACCESS_CLIENT_SECRET", "").strip():
        found.append("access-token")
    if "@" in os.getenv("CONNECTOR_PROXY", ""):
        found.append("proxy-password")
    return found


def _read(name, limit):
    try:
        with (folder() / name).open("rb") as source:
            data = source.read(limit + 1)
    except OSError:
        return None
    return data if 0 < len(data) <= limit else None


_looked: dict = {"at": None, "stamp": None}


def computer_log(clock=time.monotonic):
    """The lines of the computer's log when the box guard wrote new ones, else none."""
    t = clock()
    if _looked["at"] is not None and t - _looked["at"] < LOOK_EVERY:
        return []
    _looked["at"] = t
    try:
        stamp = (folder() / LOG).stat().st_mtime_ns
    except OSError:
        return []
    if stamp == _looked["stamp"]:
        return []
    try:
        lines = json.loads(_read(LOG, REPORT_BYTES) or b"{}").get("lines")
    except (ValueError, AttributeError):
        return []
    _looked["stamp"] = stamp
    return lines if isinstance(lines, list) else []


class Box:
    def __init__(self, clock=time.monotonic):
        self.clock = clock
        self.looked = self.said = None
        self.current: dict = {}
        self.delivered = None
        self.wanted = False
        self.serial = None

    def message(self, identity):
        """The report when it changed or is due again, else None."""
        t = self.clock()
        if self.looked is None or t - self.looked >= LOOK_EVERY:
            self.looked = t
            self.current = {"held": held(identity)}
            raw = _read(REPORT, REPORT_BYTES)
            if raw:
                try:
                    report = json.loads(raw)
                except ValueError:
                    report = None
                if isinstance(report, dict):
                    self.current["report"] = report
            sealed = _read(RECOVERY, SEALED_BYTES)
            if sealed:
                self.current["recovery"] = hashlib.sha256(sealed).hexdigest()
        digest = hashlib.sha256(
            json.dumps(self.current, sort_keys=True).encode()
        ).hexdigest()
        due = self.said is None or t - self.said >= SAY_EVERY
        if digest == self.delivered and not due and not self.wanted:
            return None
        message = dict(self.current)
        if self.wanted and (sealed := _read(RECOVERY, SEALED_BYTES)):
            message["sealed"] = base64.b64encode(sealed).decode("ascii")
        return message

    def note_serial(self, reply):
        """Keep the serial number Stratum gave this sensor where the box's own screen
        finds it: the file "serial" in the connector's state. It is a label, not a
        secret, and nothing reads it back."""
        serial = reply.get("serial") if isinstance(reply, dict) else None
        if not isinstance(serial, str) or not SERIAL.fullmatch(serial):
            return
        if serial == self.serial:
            return
        place = Path(os.getenv("CONNECTOR_STATE", "connector-state")) / "serial"
        try:
            place.write_text(serial + "\n", encoding="ascii")
        except OSError:
            return
        self.serial = serial

    def answered(self, sent, reply):
        """The server has what was sent. Its reply may ask for the sealed key."""
        if not sent:
            return
        self.said = self.clock()
        plain = {k: v for k, v in sent.items() if k != "sealed"}
        self.delivered = hashlib.sha256(
            json.dumps(plain, sort_keys=True).encode()
        ).hexdigest()
        self.note_serial(reply)
        self.wanted = (
            isinstance(reply, dict)
            and reply.get("send") == "recovery"
            and "sealed" not in sent
        )


# ------------------------------------------------------------ the connector's own log

JOURNAL = "relay-log"
FILE_BYTES = 1024 * 1024  # two files of this size, then the oldest lines go
HELD = 5000  # lines waiting for the server
BATCH, BATCH_BYTES = 200, 64 * 1024  # in one check-in
PER_MINUTE = 240
REPEAT = 600  # the same line again and again is written once in this time
STATUS_EVERY = 900
LEVELS = ("info", "warning", "error", "critical")
# Libraries whose words may hold what they carried. Of these only the kind of trouble.
FOREIGN = ("asyncio", "websockets", "httpx", "httpcore", "asyncssh", "connector.wire")
_CONTROL = re.compile(r"[\x00-\x1f\x7f-\x9f\u2028\u2029]+")
# Whatever looks like a secret in a sentence: it should not be there, but if it is, it
# does not leave this program.
_SECRETS = (
    (re.compile(r"(?i)\b(pass(?:word|phrase)?|secret|token|community|api[_-]?key|authorization|bearer)(\s*[=:]\s*|\s+is\s+)\S+"), r"\1\2[removed]"),
    (re.compile(r"//[^/\s:@]+:[^/\s@]+@"), "//[removed]@"),
    (re.compile(r"[A-Za-z0-9+/_=-]{48,}"), "[removed]"),
)  # fmt: skip
_NAMES = re.compile(
    r"(?i)pass|secret|token|cookie|authori|api_?key|private|credential|^code$|^key$"
)


def scrub(text, limit=400):
    text = _CONTROL.sub(" ", str(text)).strip()
    for pattern, instead in _SECRETS:
        text = pattern.sub(instead, text)
    return text if len(text) <= limit else text[: limit - 1] + "…"


def where(error):
    """The kind of an error and where in our code it happened. Not its message."""
    out = [type(error).__name__]
    trace, places = error.__traceback__, []
    while trace is not None:
        code = trace.tb_frame.f_code
        places.append(f"{Path(code.co_filename).name}:{trace.tb_lineno} {code.co_name}")
        trace = trace.tb_next
    return " ".join(out + (["at", " < ".join(reversed(places[-4:]))] if places else []))


def _write(path, text):
    temporary = path.with_name(path.name + ".tmp")
    with temporary.open("w", encoding="utf-8") as out:
        out.write(text)
        out.flush()
        os.fsync(out.fileno())
    os.replace(temporary, path)


def _whole(value):
    return value if isinstance(value, int) and not isinstance(value, bool) else 0


class Journal(logging.Handler):
    """The connector's own log: on its disk, and to the server when there is one."""

    def __init__(self, state, clock=time.time):
        super().__init__(logging.INFO)
        self.folder, self.clock = Path(state) / JOURNAL, clock
        self.waiting: deque = deque(maxlen=HELD)
        self.id, self.number, self.sent, self.system = secrets.token_hex(8), 0, 0, 0
        self.last = None  # (key, when it was written)
        self.repeats, self.repeated = 0, 0
        self.minute, self.used, self.left_out = 0, 0, 0
        self.file = None
        self.agreed = False  # whether this server takes a log
        self.checked = self.told = 0.0
        self.unclean = False
        self._load()

    # On disk -------------------------------------------------------------

    def _load(self):
        lines = []
        with suppress(OSError, ValueError, TypeError, AttributeError):
            self.folder.mkdir(parents=True, exist_ok=True, mode=0o700)
            try:
                kept = json.loads((self.folder / "state.json").read_text("utf-8"))
            except (OSError, ValueError):
                kept = {}
            for name in ("previous.log", "current.log"):
                with suppress(OSError):
                    text = (self.folder / name).read_text("utf-8", "replace")
                    for line in text.splitlines():
                        with suppress(ValueError):  # cut off by a power failure
                            row = json.loads(line)
                            if isinstance(row, dict) and _whole(row.get("n")):
                                lines.append(row)
            if isinstance(kept, dict) and re.fullmatch(
                r"[0-9a-f]{16}", str(kept.get("id"))
            ):
                self.id = kept["id"]
                self.sent, self.system = _whole(kept.get("sent")), _whole(kept.get("system"))  # fmt: skip
            else:
                lines = []  # nobody knows which of them were sent
        lines.sort(key=lambda row: row["n"])
        self.number = max([self.sent, *(row["n"] for row in lines[-1:])])
        self.waiting.extend(row for row in lines if row["n"] > self.sent)
        self.unclean = bool(lines) and lines[-1].get("e") != "stopped"
        self._remember()

    def _remember(self):
        with suppress(OSError):
            _write(
                self.folder / "state.json",
                json.dumps({"id": self.id, "sent": self.sent, "system": self.system}),
            )

    def _store(self, row, safe):
        try:
            if self.file is None:
                self.file = (self.folder / "current.log").open("a", encoding="utf-8")
            self.file.write(json.dumps(row, separators=(",", ":")) + "\n")
            self.file.flush()
            if safe:
                os.fsync(self.file.fileno())
            if self.file.tell() > FILE_BYTES:
                self.file.close()
                self.file = None
                os.replace(self.folder / "current.log", self.folder / "previous.log")
        except (OSError, ValueError):
            # A full or broken disk: the line still goes to the server from memory.
            self.file = None

    # Lines ---------------------------------------------------------------

    def emit(self, record):
        try:
            foreign = record.name.startswith(FOREIGN)
            if foreign and record.levelno < logging.WARNING:
                return
            fields = getattr(record, "fields", None)
            fields = dict(fields) if isinstance(fields, dict) else {}
            error = record.exc_info[1] if record.exc_info else None
            if error is not None:
                fields["trouble"] = where(error)
            text = (
                f"A part this program uses reported trouble ({record.name})."
                if foreign
                else record.getMessage()
            )
            self.add(
                text,
                level=record.levelname.lower(),
                source=record.name,
                event=getattr(record, "event", None) or "",
                **fields,
            )
        except Exception:  # noqa: BLE001 - a log line never stops the connector
            return

    def add(self, text, *, level="info", source="connector", event="", at=None, **fields):  # fmt: skip
        """Keep one line. The same line again is counted instead of written."""
        level = level if level in LEVELS else "info"
        text = scrub(text)
        kept = {}
        for name, value in list(fields.items())[:10]:
            if value is None or value == "":
                continue
            if _NAMES.search(str(name)):
                value = "[removed]"
            elif not isinstance(value, (bool, int, float)):
                value = scrub(value, 300)
            kept[scrub(name, 40)] = value
        with self.lock:
            t = int(self.clock() if at is None else at)
            key = (level, source, event, text)
            if (
                self.last is not None
                and self.last[0] == key
                and 0 <= t - self.last[1] < REPEAT
            ):
                self.repeats, self.repeated = self.repeats + 1, t
                return
            if t // 60 != self.minute:
                if self.left_out:
                    count, self.left_out = self.left_out, 0
                    self._row(t, "warning", "connector", "", f"{count} more lines came within a minute and were left out.", {})  # fmt: skip
                self.minute, self.used = t // 60, 0
            self.used += 1
            if self.used > PER_MINUTE:
                self.left_out += 1
                return
            self._again()
            self._row(t, level, source, event, text, kept)
            self.last = (key, t)

    def _again(self):
        if self.repeats and self.last is not None:
            level, source, event, text = self.last[0]
            self._row(self.repeated, level, source, event, text, {"times": self.repeats})  # fmt: skip
        self.repeats = 0

    def _row(self, t, level, source, event, text, fields):
        self.number += 1
        row = {"n": self.number, "t": t, "l": level, "s": source[:40], "m": text}
        if event:
            row["e"] = str(event)[:60]
        if fields:
            row["f"] = fields
        self.waiting.append(row)
        self._store(row, level != "info" or event in ("started", "stopped"))

    def started(self, **about):
        if self.unclean:
            self.add(
                "The relay software ended without stopping in order: it crashed, was "
                "ended, or the computer lost power. The lines above are its last.",
                level="error",
                event="unclean",
            )
        self.unclean = False
        self.add("The relay software started.", event="started", **about)

    def stopped(self, text, **about):
        self.add(text, event="stopped", **about)

    def status(self, moment=None):
        """Every quarter of an hour: how this program itself is doing. A leak or a full
        disk shows here before it breaks something."""
        moment = time.monotonic() if moment is None else moment
        if self.told and moment - self.told < STATUS_EVERY:
            return
        self.told = moment or 1.0
        self.add("Still running.", event="status", **measures(self.folder))

    def host(self, lines):
        """Lines of the computer's own log, which the box guard picks out."""
        for line in lines if isinstance(lines, list) else []:
            number = _whole(line.get("id")) if isinstance(line, dict) else 0
            if number <= self.system:
                continue
            self.system = number
            self.add(
                str(line.get("m") or ""),
                level=str(line.get("l")),
                source="computer",
                event=str(line.get("s") or "")[:40],
                at=_whole(line.get("t")) or None,
            )

    # To the server --------------------------------------------------------

    def message(self):
        """Lines for the next check-in, the oldest first."""
        with self.lock:
            if not self.agreed or not self.waiting:
                return None
            out, size = [], 0
            for row in self.waiting:
                size += len(json.dumps(row))
                if len(out) >= BATCH or (out and size > BATCH_BYTES):
                    break
                out.append(row)
            return {"id": self.id, "lines": out}

    def answered(self, reply):
        """The server says up to which line it has them."""
        have = _whole(reply.get("have")) if isinstance(reply, dict) else 0
        with self.lock:
            self.agreed = isinstance(reply, dict)
            if not self.sent < have <= self.number:
                return
            while self.waiting and self.waiting[0]["n"] <= have:
                self.waiting.popleft()
            self.sent = have
            self._remember()

    def close(self):
        with self.lock:
            self._again()
            if self.file is not None:
                with suppress(OSError):
                    self.file.close()
                self.file = None
        super().close()


def measures(folder):
    """Figures about this program and its computer, where the system shows them."""
    out: dict = {}
    with suppress(OSError, ValueError, IndexError):
        pages = int(Path("/proc/self/statm").read_text("ascii").split()[1])
        out["memory_mb"] = pages * os.sysconf("SC_PAGE_SIZE") // 1024**2
    with suppress(OSError):
        out["open_files"] = len(os.listdir("/proc/self/fd"))
    out["threads"] = threading.active_count()
    with suppress(ImportError, OSError, TypeError, KeyError):
        import box_health

        memory = box_health._memory(box_health.PROC)
        if memory:
            out["computer_memory_free_mb"] = memory[1] // 1024**2
        disk = box_health.shutil.disk_usage(folder)
        out["disk_free_mb"] = disk.free // 1024**2
        out["computer_up_hours"] = round((box_health._uptime(box_health.PROC) or 0) / 3600, 1)  # fmt: skip
    return out


# --------------------------------------------------------------------- start again

ORDER = re.compile(r"[0-9a-f]{32}")
REQUEST = "reboot-request.json"  # in the state folder, for the box guard
TAKEN = "orders.json"


class Power:
    """Starts this program or its computer again when Stratum asks, once per order."""

    def __init__(self, state, kind, clock=time.monotonic):
        self.state, self.kind, self.clock = Path(state), kind, clock
        self.run = secrets.token_hex(8)  # another one after each start
        self.began = int(time.time())
        self.wanted = None  # the order that starts this program again
        self.since = 0.0
        self.answer = None
        self.report: dict = {}  # what the box guard says about restarting the computer
        try:
            kept = json.loads((self.state / TAKEN).read_text("utf-8"))
            self.taken = [i for i in kept if isinstance(i, str)][-20:]
        except (OSError, ValueError, TypeError):
            self.taken = []

    def guard(self, report):
        """The part of the box guard's report about restarts, or nothing without one."""
        said = report.get("reboot") if isinstance(report, dict) else None
        self.report = said if isinstance(said, dict) else {}

    def message(self):
        out = {
            "run": self.run,
            "began": self.began,
            "reboot": self.report.get("able") is True,
        }
        with suppress(OSError, ValueError, IndexError):
            # Of the computer, also from inside a container.
            out["up"] = int(float(Path("/proc/uptime").read_text("ascii").split()[0]))
        if self.taken:
            out["last"] = self.taken[-1]
        answer = self.answer
        said = self.report
        if self.taken and (said.get("id"), said.get("state")) == (self.taken[-1], "refused"):  # fmt: skip
            why = scrub(said.get("why") or "The relay refused.", 200)
            answer = {"id": self.taken[-1], "state": "refused", "why": why}
        if answer:
            out["answer"] = answer
        return out

    def take(self, order, trial=False):
        """An order from the server. Does nothing for one that was taken before."""
        if not isinstance(order, dict):
            return
        number, what = order.get("id"), order.get("what")
        if not isinstance(number, str) or not ORDER.fullmatch(number):
            return
        if number in self.taken or what not in ("software", "computer"):
            return

        def refuse(why):
            self.answer = {"id": number, "state": "refused", "why": why}

        if trial:
            # Starting again now would count as a failure of the new version.
            return refuse("It is trying out an update. Try again in a few minutes.")
        if what == "computer" and self.report.get("able") is not True:
            return refuse("This install cannot restart its computer.")
        try:
            _write(self.state / TAKEN, json.dumps([*self.taken, number][-20:]))
        except OSError:
            # Without that note it could start again for ever.
            return refuse("Its disk does not take new files.")
        self.taken = [*self.taken, number][-20:]
        if what == "computer":
            try:
                _write(
                    self.state / REQUEST,
                    json.dumps({"id": number, "at": int(time.time())}),
                )
            except OSError:
                return refuse("Its disk does not take new files.")
        else:
            self.wanted, self.since = number, self.clock()
        self.answer = {"id": number, "state": "taken"}
        return

    def due(self, idle, wait=60):
        """Whether to start again now: nothing is under way, or it waited long enough.
        Not before the server has heard that the order was taken."""
        if self.wanted is None or self.answer is not None:
            return False
        return idle or self.clock() - self.since > wait

    def answered(self, sent):
        if sent and sent.get("answer") and sent["answer"] == self.answer:
            self.answer = None


def by_service():
    """Whether something starts this program again when it ends: Docker, Windows, or
    systemd. A program started by hand would simply be gone."""
    kind = os.getenv("CONNECTOR_KIND", "native")
    return kind == "docker" or os.name == "nt" or bool(os.getenv("INVOCATION_ID"))
