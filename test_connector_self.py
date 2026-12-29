"""A site connector's own log in Stratum, and starting it again from there."""

import asyncio
import json
import logging
from contextlib import asynccontextmanager

import pytest

import connector_self
import db
import site_box
from conftest import site_exchange
from test_app import login
from test_connector_reliability import paired
from test_connectors import EMPTY

RUN, OTHER = "a" * 16, "b" * 16


def said(**more):
    return {**EMPTY, "self": {"run": RUN, "began": db.now(), **more}}


def lines(*texts, start=1, level="info"):
    t = db.now()
    return {
        "id": "c" * 16,
        "lines": [
            {"n": start + i, "t": t + i, "l": level, "s": "connector", "m": text}
            for i, text in enumerate(texts)
        ],
    }


def log(client, identity, **query):
    r = client.get(f"/connectors/{identity['uid']}/log", params=query)
    assert r.is_success, r.text
    return r.json()


def restart(client, identity, what="software"):
    return client.post(f"/connectors/{identity['uid']}/restart", json={"what": what})


def page(client, identity):
    return client.get(f"/connectors/{identity['uid']}/health").json()


# ------------------------------------------------------------------- on the connector


def test_lines_from_before_a_crash_are_still_there(tmp_path):
    first = site_box.Journal(tmp_path)
    first.answered({"have": 0})
    first.started(version="abc")
    first.add("The last thing it did.", level="warning")
    kept = first.message()["lines"]
    assert [row["m"] for row in kept] == ["The relay software started.", "The last thing it did."]  # fmt: skip
    # Power is gone in the middle of a line.
    with (tmp_path / site_box.JOURNAL / "current.log").open("a") as out:
        out.write('{"n": 3, "t": 1, "l": "in')
    again = site_box.Journal(tmp_path)
    again.answered({"have": 1})
    again.started()
    texts = [row["m"] for row in again.message()["lines"]]
    assert texts[0] == "The last thing it did."
    assert "without stopping in order" in texts[1] and "started" in texts[2]
    # One that stopped in order says nothing of the kind.
    again.stopped("The relay software stopped.")
    again.close()
    third = site_box.Journal(tmp_path)
    assert third.id == first.id and not third.unclean and third.number == 5


def test_no_secret_and_no_foreign_words_get_into_the_log(tmp_path):
    journal = site_box.Journal(tmp_path)
    journal.answered({"have": 0})
    logger = logging.getLogger("connector.test")
    logger.propagate = False
    logger.addHandler(journal)
    wire = logging.getLogger("websockets.test")
    wire.propagate = False
    wire.addHandler(journal)
    try:
        logger.warning("Sign-in with password=hunter2 failed\nsecond line")
        logger.warning("Proxy http://joe:hunter2@proxy:8080 is away", extra={"fields": {"token": "hunter2", "port": 5}})  # fmt: skip
        logger.warning("Key %s", "A1b2" * 20)
        wire.warning("frame: hunter2")
        try:
            raise ValueError("hunter2")
        except ValueError:
            logger.exception("It broke")
    finally:
        logger.removeHandler(journal)
        wire.removeHandler(journal)
    text = (tmp_path / site_box.JOURNAL / "current.log").read_text()
    assert "hunter2" not in text and "A1b2A1b2" not in text
    rows = journal.message()["lines"]
    assert len(rows) == 5 and rows[0]["m"].endswith("second line")
    assert rows[1]["f"] == {"token": "[removed]", "port": 5}
    assert "ValueError at test_connector_self.py:" in rows[4]["f"]["trouble"]


def test_the_log_stays_small(tmp_path, monkeypatch):
    clock = [1_700_000_040]
    monkeypatch.setattr(site_box, "FILE_BYTES", 5000)
    journal = site_box.Journal(tmp_path, clock=lambda: clock[0])
    journal.answered({"have": 0})
    for _ in range(50):
        journal.add("The same again.")
    journal.add("Something else.")
    rows = journal.message()["lines"]
    assert [row["m"] for row in rows] == ["The same again.", "The same again.", "Something else."]  # fmt: skip
    assert rows[1]["f"] == {"times": 49}
    for i in range(1000):
        journal.add(f"Line {i}")
    clock[0] += 60
    journal.add("A minute later.")
    texts = [row["m"] for row in journal.waiting]
    assert len(texts) < 260 and "left out" in texts[-2]
    folder = tmp_path / site_box.JOURNAL
    assert sum(p.stat().st_size for p in folder.glob("*.log")) < 11_000
    # A server that does not know this gets nothing.
    journal.answered(None)
    assert journal.message() is None


def test_an_order_is_taken_once(tmp_path):
    power = site_box.Power(tmp_path, "docker")
    order = {"id": "1" * 32, "what": "software"}
    power.take(order)
    assert power.wanted and not power.due(True)  # the server has not heard yet
    power.answered(power.message())
    assert power.due(True) and not power.due(False)
    # The next start finds the note, also when the server sends the order again.
    after = site_box.Power(tmp_path, "docker")
    after.take(order)
    assert after.wanted is None and after.message()["last"] == order["id"]
    # Not while an update is on trial, and not the computer where nobody can do that.
    after.take({"id": "2" * 32, "what": "software"}, trial=True)
    assert after.answer["state"] == "refused" and after.wanted is None
    after.take({"id": "3" * 32, "what": "computer"})
    assert after.answer["state"] == "refused"
    for bad in (None, {}, {"id": "x", "what": "software"}, {"id": "4" * 32, "what": "rm"}):  # fmt: skip
        after.take(bad)
    assert after.answer["id"] == "3" * 32
    # With the box guard, only a request is left for it.
    after.guard({"reboot": {"able": True}})
    after.take({"id": "5" * 32, "what": "computer"})
    assert json.loads((tmp_path / site_box.REQUEST).read_text())["id"] == "5" * 32
    assert after.wanted is None
    after.guard({"reboot": {"able": True, "id": "5" * 32, "state": "refused", "why": "Too soon."}})  # fmt: skip
    assert after.message()["answer"]["why"] == "Too soon."


def test_a_disk_that_takes_nothing_means_no_restart(tmp_path):
    power = site_box.Power(tmp_path / "missing", "docker")
    power.take({"id": "1" * 32, "what": "software"})
    assert power.wanted is None and power.answer["state"] == "refused"
    journal = site_box.Journal(tmp_path / "file" / "under")
    (tmp_path / "plain").write_text("x")
    journal = site_box.Journal(tmp_path / "plain")
    journal.answered({"have": 0})
    journal.add("Still sent from memory.")
    assert journal.message()["lines"][0]["m"] == "Still sent from memory."


# ------------------------------------------------------------------------ on the server


def test_lines_are_stored_once_and_can_be_searched(client):
    identity = paired(client)
    assert not log(client, identity)["supported"]
    reply = site_exchange(identity, said(log=lines("One <b>", "100% full", "Three_x")))
    assert reply["self"]["have"] == 3
    # The answer got lost: the same lines come again with a new one.
    sent = lines("One <b>", "100% full", "Three_x", "Password: hunter2")
    sent["lines"][3]["l"] = "error"
    assert site_exchange(identity, said(log=sent))["self"]["have"] == 4
    shown = log(client, identity)
    assert shown["supported"] and not shown["more"]
    assert [row["text"] for row in shown["lines"]][1:] == ["Three_x", "100% full", "One <b>"]  # fmt: skip
    assert "hunter2" not in json.dumps(shown)
    assert [r["level"] for r in log(client, identity, level="warning")["lines"]] == ["error"]  # fmt: skip
    for word, found in (("100%", 1), ("e_x", 1), ("%", 1), ("one", 1), ("nothing", 0)):
        assert len(log(client, identity, search=word)["lines"]) == found, word
    assert client.get(f"/connectors/{identity['uid']}/log?level=x").status_code == 422
    assert client.get(f"/connectors/{identity['uid']}/log?before=x").status_code == 422
    r = client.get(f"/connectors/{identity['uid']}/log/file")
    assert r.text.index("One <b>") < r.text.index("100% full")
    assert "attachment" in r.headers["content-disposition"]
    assert r.headers["content-type"].startswith("text/plain")
    login(client, "viewer")
    for path in ("log", "log/file"):
        assert client.get(f"/connectors/{identity['uid']}/{path}").status_code == 403


def test_pages_of_the_log_and_its_limits(client, monkeypatch):
    monkeypatch.setattr(connector_self, "PAGE", 4)
    monkeypatch.setattr(connector_self, "KEEP", 6)
    identity = paired(client)
    site_exchange(identity, said(log=lines(*(f"Line {i}" for i in range(10)))))
    seen, before = [], ""
    while True:
        shown = log(client, identity, before=before)
        seen += [row["text"] for row in shown["lines"]]
        if not shown["more"]:
            break
        last = shown["lines"][-1]
        before = f"{last['at']}.{last['n']}"
    assert seen == [f"Line {i}" for i in reversed(range(10))]
    with db.engine.begin() as c:
        connector_self._trim(c, identity["uid"])
        assert db.run(c, "SELECT COUNT(*) FROM connector_lines").scalar() == 6
        db.run(c, "UPDATE connector_lines SET stamp=5")
        connector_self.prune(c)
        assert db.run(c, "SELECT COUNT(*) FROM connector_lines").scalar() == 0


def test_a_bad_report_costs_only_itself(client):
    identity = paired(client)
    for bad in ("x", {"run": "x"}, said(log={"id": "c" * 16, "lines": [{"n": 0}]})["self"]):  # fmt: skip
        reply = site_exchange(identity, {**EMPTY, "self": bad})
        assert "self" not in reply and "role" not in reply


def test_restart_from_the_console(client):
    identity = paired(client)
    assert restart(client, identity).status_code == 409  # its version cannot
    site_exchange(identity, said())
    assert page(client, identity)["restart"] == {
        "software": True, "computer": False, "began": pytest.approx(db.now(), abs=5), "order": None}  # fmt: skip
    login(client, "viewer")
    assert restart(client, identity).status_code == 403
    login(client)
    assert restart(client, identity, "computer").status_code == 409
    assert restart(client, identity, "everything").status_code == 422
    assert restart(client, identity).is_success
    assert restart(client, identity).status_code == 409  # one at a time
    order = site_exchange(identity, said())["self"]["order"]
    assert order["what"] == "software"
    # It is offered until the connector has it, and never after that.
    assert site_exchange(identity, said())["self"]["order"] == order
    taken = {"answer": {"id": order["id"], "state": "taken"}, "last": order["id"]}
    assert "order" not in site_exchange(identity, said(**taken))["self"]
    assert page(client, identity)["restart"]["order"]["state"] == "taken"
    assert "order" not in site_exchange(identity, said(run=OTHER, last=order["id"]))["self"]  # fmt: skip
    shown = page(client, identity)
    assert shown["restart"]["order"]["state"] == "done"
    texts = [e["text"] for e in shown["log"]]
    assert "The relay software restarted, as admin asked" in texts
    assert "Restart of the relay software asked for" in texts


def test_restart_of_the_computer_counts_when_the_computer_started_again(client):
    identity = paired(client)
    site_exchange(identity, said(reboot=True, up=90_000))
    assert restart(client, identity, "computer").is_success
    order = site_exchange(identity, said(reboot=True, up=90_000))["self"]["order"]
    last = {"last": order["id"], "reboot": True}
    # The program started again, the computer did not.
    site_exchange(identity, said(run=OTHER, up=90_010, **last))
    assert page(client, identity)["restart"]["order"]["state"] == "taken"
    site_exchange(identity, said(run=RUN[:-1] + "0", up=20, **last))
    assert page(client, identity)["restart"]["order"]["state"] == "done"


def test_an_old_order_never_waits_for_a_connector(client):
    identity = paired(client)
    site_exchange(identity, said())
    assert restart(client, identity).is_success
    with db.engine.begin() as c:
        db.run(c, "UPDATE connector_self SET order_at=order_at-3600")
    assert page(client, identity)["restart"]["order"]["state"] == "expired"
    assert "order" not in site_exchange(identity, said())["self"]
    # Offline: nobody would hear it, so it is not even asked.
    with db.engine.begin() as c:
        db.run(c, "UPDATE site_connectors SET last_seen=last_seen-3600")
    r = restart(client, identity)
    assert r.status_code == 409 and "offline" in r.json()["detail"]


def test_a_refusal_says_why(client):
    identity = paired(client)
    site_exchange(identity, said())
    assert restart(client, identity).is_success
    order = site_exchange(identity, said())["self"]["order"]
    answer = {"id": order["id"], "state": "refused", "why": "It is trying out an update."}  # fmt: skip
    assert "order" not in site_exchange(identity, said(answer=answer))["self"]
    held = page(client, identity)["restart"]["order"]
    assert held["state"] == "refused" and "update" in held["why"] and not held["open"]


# ------------------------------------------------------------------------- both together


def test_the_real_connector_restarts_and_its_log_arrives(client, tmp_path, monkeypatch):
    """The connector's own loop against the hub's exchange: started, told to start again,
    its lines before and after are in Stratum."""
    import connector
    import connector_runtime

    identity = paired(client)
    asked = []

    class Link:
        def __init__(self):
            self.replies = ["paired"]

        async def send(self, text):
            if text.startswith("{"):
                reply = await asyncio.to_thread(site_exchange, identity, json.loads(text))  # fmt: skip
                if not asked and "self" in json.loads(text):
                    asked.append((await asyncio.to_thread(restart, client, identity)).status_code)  # fmt: skip
                self.replies.append(json.dumps(reply))

        async def recv(self):
            return self.replies.pop(0)

    @asynccontextmanager
    async def outbound(*_args, **_kw):
        yield Link()

    monkeypatch.setattr(connector, "outbound", outbound)
    monkeypatch.setattr(connector, "context_for", lambda folder: None)
    monkeypatch.setattr(connector, "PERIOD", 0)
    monkeypatch.setattr(site_box, "by_service", lambda: False)
    monkeypatch.setenv("MANAGEMENT_CIDRS", "192.0.2.0/24")
    monkeypatch.setenv("CONNECTOR_INTAKE", "")
    monkeypatch.setenv("CONNECTOR_UPDATES", "0")
    folder = tmp_path / "site"
    folder.mkdir()
    runtime = connector_runtime.Runtime(tmp_path / "state")
    assert runtime.writable
    runtime.version, runtime.mode = None, "installed"
    logging.getLogger("connector").setLevel(logging.INFO)

    async def life(seconds):
        await asyncio.wait_for(connector.run("hub.example", folder, runtime=runtime), seconds)  # fmt: skip

    with pytest.raises(connector_runtime.Restart):
        asyncio.run(life(20))
    assert asked == [200]
    with pytest.raises(TimeoutError):
        asyncio.run(life(3))
    shown = page(client, identity)
    assert shown["restart"]["order"]["state"] == "done"
    texts = [row["text"] for row in log(client, identity)["lines"]][::-1]
    stop = texts.index("The relay software starts again, as asked in Stratum.")
    assert texts[0] == "The relay software started."
    assert "The relay software started." in texts[stop:]
    assert not any("without stopping" in text for text in texts)
    assert not [h for h in logging.getLogger().handlers if isinstance(h, site_box.Journal)]  # fmt: skip
