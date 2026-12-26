"""Calls in a copy of the firewall's traffic (packet_probe.CallMeter). The packets are
built by hand from the published formats. No real call was recorded."""

import random
import socket
import struct
import sys
import threading

import pytest

import packet_probe as probe
from test_decrypted import packet as tcp

CLIENT, TEAMS, ZOOM = "10.20.0.5", "52.112.10.20", "198.51.100.7"
START = 1_800_000_000 // 60 * 60 + 60


def udp(source, target, load, ports=(50000, 3479), tag=None):
    six = ":" in source
    body = struct.pack("!HHHH", *ports, 8 + len(load), 0) + load
    if six:
        ends = (
            socket.inet_pton(socket.AF_INET6, x)  # type: ignore[attr-defined]
            for x in (source, target)
        )
        ip = struct.pack("!IHBB", 0x60000000, len(body), 17, 60) + b"".join(ends)
    else:
        ip = struct.pack("!BBHHHBBH", 0x45, 0, 20 + len(body), 1, 0, 64, 17, 0)
        ip += socket.inet_aton(source) + socket.inet_aton(target)
    vlan = b"" if tag is None else struct.pack("!HH", 0x8100, tag)
    return bytes(12) + vlan + (b"\x86\xdd" if six else b"\x08\0") + ip + body


def rtp(seq, sent, ssrc=7, kind=111, marker=0, size=80):
    head = struct.pack("!BBHII", 0x80, marker << 7 | kind, seq & 0xFFFF, sent & 0xFFFFFFFF, ssrc)  # fmt: skip
    return head + b"\xee" * size


def voice(seconds, *, start=0.0, clock=48000, every=0.02, seq=65000, **more):
    """(moment, RTP) of a microphone; the numbers wrap around on purpose."""
    for i in range(round(seconds / every)):
        at = start + i * every
        yield at, rtp(seq + i, 4294967000 + round(i * every * clock), **more)


def wrap(load, app, kind=15):
    if app == "turn":
        return struct.pack("!HH", 0x4001, len(load)) + load
    if app in ("zoom", "zoom p2p"):
        head = bytes([kind]) + bytes(probe.ZOOM[kind][0] - 1)
        return (b"\x05" + bytes(7) if app == "zoom" else b"") + head + load
    return load


def measure(packets, until=60, reader=None):
    meter = probe.CallMeter()
    for at, frame in packets:
        meter.frame(frame, START + at)
    if reader:
        meter.reader(*reader, START + 30)
    return meter, meter.harvest(START + until)


def sent(stream, source=CLIENT, target=TEAMS, app="", **more):
    return [(at, udp(source, target, wrap(load, app), **more)) for at, load in stream]


@pytest.mark.parametrize("app", ["", "turn", "zoom", "zoom p2p"])
def test_a_clean_call_is_recognized_in_every_wrapping(app):
    kind = 112 if "zoom" in app else 111
    meter, rows = measure(sent(voice(30, start=5, kind=kind), app=app))
    (row,) = rows
    assert row[:7] == [START, CLIENT, 50000, TEAMS, 3479, "audio", app.split(" ")[0] if "zoom" in app else ""]  # fmt: skip
    assert row[7:9] == [5, 35] and row[9:11] == [1500, 0]
    assert row[11] < 50 and row[12:] == [0, 0, 0]
    assert meter.status() == {"code": "reading", "streams": 1, "heard": 1}


@pytest.mark.parametrize("pair", [("fd00::5", "2001:db8::9"), (CLIENT, TEAMS)])
def test_both_ip_versions_and_vlan_tags(pair):
    _, rows = measure(sent(voice(10), *pair, tag=30))
    assert rows[0][1::2][:2] == list(pair)


def tunneled(frame, how):
    if how == "vxlan":
        return udp("192.0.2.1", "192.0.2.2", bytes(8) + frame, (1, 4789))
    head = {
        "erspan": struct.pack("!HHI", 0x1000, 0x88BE, 1) + bytes(8),
        "erspan1": struct.pack("!HH", 0, 0x88BE),
        "erspan3": struct.pack("!HHI", 0x1000, 0x22EB, 1) + bytes(12),
        "gre": struct.pack("!HH", 0, 0x6558),
    }[how]
    ip = struct.pack("!BBHHHBBH", 0x45, 0, 0, 1, 0, 64, 47, 0) + bytes(8)
    return bytes(12) + b"\x08\0" + ip + head + frame


@pytest.mark.parametrize("how", ["vxlan", "erspan", "erspan1", "erspan3", "gre"])
def test_a_mirror_that_arrives_packed(how):
    _, rows = measure([(at, tunneled(f, how)) for at, f in sent(voice(10))])
    assert rows[0][1] == CLIENT and rows[0][9:11] == [500, 0]


def test_lost_packets_are_counted_and_late_or_repeated_ones_are_not():
    packets = sent(voice(50))
    rng = random.Random(4)
    gone = set(rng.sample(range(20, 2480), 125))
    kept = [p for i, p in enumerate(packets) if i not in gone]
    for i in range(100, 2000, 50):  # out of order, and seen twice by the mirror
        kept[i], kept[i + 1] = (kept[i][0], kept[i + 1][1]), (kept[i + 1][0], kept[i][1])  # fmt: skip
        kept.insert(i + 20, kept[i + 19])
    _, (row,) = measure(kept)
    assert row[9:11] == [2375, 125]


def test_a_cut_is_loss_and_a_delay_that_catches_up_is_one_too():
    packets = [p for p in sent(voice(40)) if not 10 <= p[0] < 11.5]
    _, (row,) = measure(packets)
    assert row[10] == 75 and row[12] == 1 and 1500 <= row[13] <= 1530
    # Wi-Fi that holds everything back for 600 ms and then sends it at once
    held = [(max(at, 20.6) if 20 <= at < 20.6 else at, f) for at, f in sent(voice(40))]
    _, (row,) = measure(held)
    assert row[10] == 0 and row[12] == 1 and 590 <= row[13] <= 620


def test_uneven_arrival_is_measured_for_any_clock():
    for clock in (8000, 16000, 48000):
        rng = random.Random(clock)
        packets = [(at + rng.choice((0, 0.018)), f) for at, f in sent(voice(40, clock=clock))]  # fmt: skip
        _, (row,) = measure(packets)
        assert row[5] == "audio" and 800 <= row[11] <= 1000, clock  # 9 ms on average


def test_silence_is_no_loss_and_no_delay():
    talk = list(voice(10))
    seq = 65000 + 500
    later = [
        (at, rtp(seq + i, 4294967000 + round(at * 48000), marker=int(i == 0)))
        for i, at in enumerate(18 + n * 0.02 for n in range(500))
    ]
    _, (row,) = measure(sent([*talk, *later]))
    assert row[9:11] == [1000, 0] and row[12:] == [0, 0, 0] and row[11] < 50


def test_video_is_told_from_voice():
    pictures = [
        (i / 30, rtp(i * 6 + n, i * 3000, kind=107, marker=int(n == 5), size=1100))
        for i in range(900)
        for n in range(6)
    ]
    _, (row,) = measure(sent(pictures))
    assert row[5] == "video" and row[9:11] == [5400, 0] and row[11] < 100


def test_each_minute_and_direction_has_its_row():
    packets = sent(voice(100, start=30)) + [
        (at, udp(TEAMS, CLIENT, load, (3479, 50000)))
        for at, load in voice(100, start=30, ssrc=8)
    ]
    packets.sort(key=lambda p: p[0])
    meter, rows = measure(packets, until=119)
    assert {(r[0] - START, r[1], r[9]) for r in rows} == {(0, CLIENT, 1500), (0, TEAMS, 1500)}  # fmt: skip
    assert meter.harvest(START + 119) == []
    assert {(r[0] - START, r[9]) for r in meter.harvest(START + 130)} == {(60, 3000)}
    assert sum(r[9] for r in meter.harvest(START + 200)) == 1000
    assert not meter.streams


def test_what_is_no_call_is_not_one():
    rng = random.Random(1)
    noise = []
    for i in range(20000):
        first = rng.choice((0x40, 0x60, 0x80, 0x90, 0xC0, 5, 15, 16))
        load = bytes([first]) + rng.randbytes(rng.choice((3, 40, 1200)))
        noise.append((i / 500, udp(CLIENT, TEAMS, load, (50000, 443))))
    noise.append((41, tcp(True, 1, 0x18, b"\x80" * 40)))
    noise += [(42, frame) for frame in (b"", b"\0" * 14, bytes(12) + b"\x08\0")]
    # RTCP reports use the same start, and STUN shares the port
    noise += sent((i, bytes([0x80, 200, 0, 6]) + bytes(24)) for i in range(30))
    meter = probe.CallMeter()
    for at, frame in noise:
        if len(frame) >= 24:  # the smallest packet a card delivers has 60 bytes
            meter.frame(frame, START + at)
    assert meter.harvest(START + 60) == [] and not meter.streams
    assert len(meter.unsure) <= probe.CALL_STREAMS


def test_contents_stay_out_and_limits_hold(monkeypatch):
    monkeypatch.setattr(probe, "CALL_STREAMS", 5)
    packets = [p for n in range(9) for p in sent(voice(5, ssrc=n), ports=(50000 + n, 3479))]  # fmt: skip
    meter, rows = measure(packets)
    assert meter.total == 5 and len(rows) == 5
    assert all(isinstance(x, (int, str)) for row in rows for x in row)


def test_a_minute_the_reader_missed_is_marked():
    for frames, dropped, spoiled in ((100_000, 20, 0), (100_000, 900, 1)):
        _, (row,) = measure(sent(voice(30)), reader=(frames, dropped))
        assert row[14] == spoiled


# ------------------------------------------------------------------ the reader


def run_filter(code, data, card, kind):
    """What the kernel does with a socket filter of ours (classic BPF)."""
    a = x = at = 0
    while True:
        op, yes, no, k = struct.unpack_from("=HBBI", code, at * 8)
        at += 1
        if op == 0x06:
            return k
        if op == 0x02:
            continue
        if op == 0x15:
            at += yes if a == k else no
        elif op == 0x20:
            a = {0xFFFFF004: kind, 0xFFFFF008: card}.get(k) if k > 0xFFFF0000 else int.from_bytes(data[k : k + 4])  # fmt: skip
        elif op == 0x28:
            a = int.from_bytes(data[k : k + 2])
        elif op == 0x30:
            a = data[k]
        elif op == 0xB1:
            x = (data[k] & 15) * 4
        elif op == 0x48:
            a = int.from_bytes(data[x + k : x + k + 2])
        elif op == 0x60:
            a = kind
        else:
            raise AssertionError(hex(op))


def test_only_what_may_be_a_call_reaches_the_reader():
    calls = probe._only_mirrored((2, 3), (3,), True)
    everything = probe._only_mirrored((2, 3), (3,))
    call = udp(CLIENT, TEAMS, rtp(1, 1))
    for frame, wanted in (
        (call, True),
        (udp("fd00::5", "2001:db8::9", rtp(1, 1)), True),
        (udp(CLIENT, TEAMS, rtp(1, 1), tag=4), True),
        (tunneled(call, "erspan"), True),
        (tcp(True, 1, 0x18, b"x" * 40), False),
        (bytes(12) + b"\x08\x06" + bytes(46), False),
    ):
        for card in (2, 3):
            assert run_filter(everything, frame, card, 3) == 0x40000
            assert run_filter(calls, frame, card, 3) == (probe.CALL_BYTES if wanted else 0)  # fmt: skip
    # The computer's own traffic and what it sends stay out.
    assert run_filter(calls, call, 2, 0) == 0 and run_filter(calls, call, 3, 4) == 0
    assert run_filter(calls, tunneled(call, "erspan"), 2, 0) == probe.CALL_BYTES


@pytest.mark.skipif(sys.platform != "linux", reason="Linux packet sockets")
@pytest.mark.parametrize("room", [False, True])
def test_a_call_through_real_sockets(monkeypatch, room):
    try:
        probe._open().close()
    except probe.Problem:
        pytest.skip("needs the right to open packet sockets")
    monkeypatch.setattr(probe, "roomy", lambda: room)
    monkeypatch.setattr(probe, "STATUS", 0.2)
    monkeypatch.setattr(probe, "WINDOW", 0.4)
    monkeypatch.setattr(probe, "CALL_STEP", 1)
    reports, stop = [], threading.Event()
    reader = threading.Thread(
        target=probe.observe, args=("lo", reports.append, stop), kwargs={"calls": True}
    )
    reader.start()
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            for i in range(150):
                if i % 10:  # one in ten is lost
                    s.sendto(rtp(i, i * 160, kind=0), ("127.0.0.1", 40404))
                threading.Event().wait(0.02)
        threading.Event().wait(1.5)
    finally:
        stop.set()
        reader.join(10)
    rows = [r for x in reports for r in x.get("batch", {}).get("calls", [])]
    got, lost = (sum(r[i] for r in rows) for i in (9, 10))
    assert got >= 120 and 11 <= lost <= 15 and all(r[5] == "audio" for r in rows)
    assert reports[0]["status"]["calls"]["code"] == "reading"


def test_the_connector_passes_the_wish_on_and_notices_an_old_helper(monkeypatch):
    mirror = probe.Mirror()
    seen = []
    monkeypatch.setattr(mirror, "_run", lambda interface, stop: seen.append(mirror.calls))  # fmt: skip
    mirror.configure("*", None, calls=True)
    mirror.configure("*", None, calls=True)
    threading.Event().wait(0.1)
    assert seen == [True]
    mirror.configure("*", None)
    threading.Event().wait(0.1)
    assert seen == [True, False]
    mirror.calls = True
    said = iter([b'{"status": {"frames": 4}}'])

    def read(count):
        nonlocal said
        if count == 4:
            body = next(said, None)
            if body is None:
                raise probe.Problem("failed")
            read.body = body
            return struct.pack("!I", len(body))
        return read.body

    with pytest.raises(probe.Problem):
        mirror._follow(read, threading.Event())
    assert mirror.state["calls"] == {"code": "old"}
