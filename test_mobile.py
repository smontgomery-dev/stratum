"""The phone app: Web Push, who gets an alert, acknowledging and bouncing a port."""

import asyncio
import json
import struct
import time

import httpx
import jwt
import pytest
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from fastapi import HTTPException

import alerts
import approvals
import db
import drivers
import mobile
import port_config
import sso
import web_push
from test_alert_channels import look, rule, setup
from test_app import login
from test_port_config import (
    ACCOUNT,
    ADDRESS,
    CX,
    IOS_LINES,
    NX_ALL,
    XE_1712,
    Aruba,
    Catalyst,
    Cli,
    Shell,
    ios,
    ready,
    run_poll,
)

FCM = "https://fcm.googleapis.com/fcm/send/"


class Browser:
    """A phone's side of a subscription: it can read what it is sent."""

    def __init__(self, name="one", host=FCM):
        self.private = ec.generate_private_key(ec.SECP256R1())
        self.public = web_push._raw(self.private.public_key())
        self.auth = b"0123456789abcdef"
        self.endpoint = host + name

    def body(self, **extra):
        return {
            "subscription": {
                "endpoint": self.endpoint,
                "keys": {
                    "p256dh": web_push.b64(self.public),
                    "auth": web_push.b64(self.auth),
                },
            },
            "label": "Test phone",
            **extra,
        }

    def read(self, body):
        salt, size, length = body[:16], *struct.unpack(">IB", body[16:21])
        theirs, sealed = body[21 : 21 + length], body[21 + length :]
        assert size == 4096 and length == 65 and len(body) <= 4096

        def derive(salt, info, n, key):
            return HKDF(hashes.SHA256(), n, salt, info).derive(key)

        shared = self.private.exchange(
            ec.ECDH(),
            ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), theirs),
        )
        key = derive(self.auth, b"WebPush: info\0" + self.public + theirs, 32, shared)
        text = AESGCM(derive(salt, b"Content-Encoding: aes128gcm\0", 16, key)).decrypt(
            derive(salt, b"Content-Encoding: nonce\0", 12, key), sealed, None
        )
        assert text[-1:] == b"\x02"
        return json.loads(text[:-1])


@pytest.fixture(autouse=True)
def without_the_wait(monkeypatch):
    """These look at what is sent. test_alerts.py covers how long a device is down first."""
    monkeypatch.setattr(alerts, "DEVICE_DOWN_SECONDS", 0)


@pytest.fixture
def service(monkeypatch):
    """The push services: records requests, answers with the status set per address."""

    class Service(httpx.MockTransport):
        def __init__(self):
            self.requests, self.status = [], {}
            super().__init__(self.answer)

        def answer(self, request):
            self.requests.append(request)
            return httpx.Response(self.status.get(str(request.url), 201))

    fake = Service()
    monkeypatch.setattr(web_push, "transport", fake)
    web_push._tokens.clear()
    return fake


def add_phone(client, browser, **extra):
    r = client.post("/mobile/phones", json=browser.body(**extra))
    assert r.is_success, r.text
    return r.json()["id"]


def rows(sql, **values):
    with db.engine.connect() as c:
        return [dict(r) for r in db.run(c, sql, **values).mappings()]


def go_down(uid, status="error"):
    look(uid, stamp=int(time.time()), status=status)
    with db.engine.begin() as c:
        db.run(c, "UPDATE alert_rules SET due=0")
    alerts.evaluate()


def dispatch():
    while asyncio.run(alerts.dispatch()):
        pass


def test_encryption_matches_the_rfc_8291_example():
    private = ec.derive_private_key(
        int.from_bytes(
            web_push.unb64("yfWPiYE-n46HLnH0KqZOF1fJJU3MYrct3AELtAQ-oRw"), "big"
        ),
        ec.SECP256R1(),
    )
    body = web_push.encrypt(
        b"When I grow up, I want to be a watermelon",
        "BCVxsr7N_eNgVRqvHtD0zTZsEc6-VV-JvLexhqUzORcxaOzi6-AYWXvTBHm4bjyPjs7Vd8pZGH6SRpkNtoIAiw4",
        "BTBZMqHH6r4Tts7J_aSIgg",
        salt=web_push.unb64("DGv6ra1nlYgDCS1FRnbzlw"),
        sender=private,
    )
    assert web_push.b64(body) == (
        "DGv6ra1nlYgDCS1FRnbzlwAAEABBBP4z9KsN6nGRTbVYI_c7VJSPQTBtkgcy27mlmlMoZIIgDll6e3vCYLoc"
        "InmYWAmS6TlzAC8wEqKK6PBru3jl7A_yl95bQpu6cVPTpK4Mqgkf1CXztLVBSt2Ks3oZwbuwXPXLWyouBWLV"
        "WGNWQexSgSxsj_Qulcy4a-fN"
    )


@pytest.mark.parametrize(
    "endpoint",
    [
        "https://example.com/push",
        "http://fcm.googleapis.com/fcm/send/x",
        "https://fcm.googleapis.com:8443/x",
        "https://fcm.googleapis.com.evil.test/x",
        "https://127.0.0.1/x",
        "https://user@fcm.googleapis.com/x",
        "https://evil.test/#.push.apple.com",
    ],
)
def test_only_known_push_services(client, endpoint):
    login(client)
    phone = Browser()
    phone.endpoint = endpoint
    assert client.post("/mobile/phones", json=phone.body()).status_code == 422
    assert not rows("SELECT id FROM push_phones")


def test_an_outage_reaches_a_phone_and_is_acknowledged_from_it(client, service):
    uid = setup(client)
    phone = Browser()
    add_phone(client, phone)
    assert client.get("/mobile/home").json()["covered"] == {}
    home = client.post("/mobile/rules", json={"kinds": ["device", "connector"]}).json()
    assert home["covered"] == {"device": 1, "connector": 1}
    go_down(uid)
    dispatch()
    (request,) = service.requests
    assert str(request.url) == phone.endpoint
    assert request.headers["urgency"] == "high" and len(request.headers["topic"]) == 32
    scheme, token, key = request.headers["authorization"].replace(",", "").split()
    public = client.get("/mobile/phones").json()["key"]
    assert scheme == "vapid" and key == "k=" + public
    claims = jwt.decode(
        token[2:],
        ec.EllipticCurvePublicKey.from_encoded_point(
            ec.SECP256R1(), web_push.unb64(public)
        ).public_bytes(
            serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
        ),
        algorithms=["ES256"],
        audience="https://fcm.googleapis.com",
    )
    assert claims["exp"] <= time.time() + 86400
    message = phone.read(request.content)
    assert message["title"] == "Device down" and "core · down" in message["body"]
    assert message["ref"] == "device/" + uid and message["down"]
    # The address and the one-time code are never stored readable.
    stored = json.dumps(
        rows("SELECT * FROM push_phones") + rows("SELECT * FROM push_sent")
    )
    assert phone.endpoint not in stored and message["token"] not in stored

    # On the notification: no session, only the code. Another site cannot send it.
    cookies = dict(client.cookies)
    client.cookies.clear()
    path = "/mobile/acknowledge/notification"
    code = {"token": message["token"]}
    assert client.post(path, json=code, headers={"x-stratum": "0"}).status_code == 403
    assert client.post(path, json={"token": "x" * 32}).status_code == 403
    assert client.post(path, json=code).json() == {"by": "admin"}
    client.cookies.update(cookies)
    (problem,) = client.get("/mobile/home").json()["problems"]
    assert problem["acknowledged"]["by"] == "admin" and problem["device"] == uid
    assert rows("SELECT actor FROM audit WHERE action='Alert acknowledged'") == [
        {"actor": "admin"}
    ]

    # It recovers: the phone hears it, without a button, and the code is spent.
    go_down(uid, "online")
    dispatch()
    message = phone.read(service.requests[-1].content)
    assert message["title"] == "Device recovered" and not message["token"]
    assert service.requests[-1].headers["topic"] == request.headers["topic"]
    home = client.get("/mobile/home").json()
    assert home["problems"] == [] and len(home["recent"]) == 2
    assert client.post(path, json=code).status_code == 409
    ref = {"ref": "device/" + uid}
    assert client.post("/mobile/acknowledge", json=ref).status_code == 409


def test_a_new_outage_needs_a_new_acknowledgement(client, service):
    uid = setup(client)
    phone = Browser()
    add_phone(client, phone)
    rule(client, "device", "push")
    go_down(uid)
    dispatch()
    old = phone.read(service.requests[0].content)["token"]
    assert client.post("/mobile/acknowledge", json={"ref": "device/" + uid}).is_success
    with db.engine.begin() as c:  # an hour passes
        for table in ("alert_events", "alert_acks", "push_sent"):
            db.run(c, f"UPDATE {table} SET stamp=stamp-3600")
    go_down(uid, "online")
    with db.engine.begin() as c:
        db.run(c, "UPDATE alert_events SET stamp=stamp-60 WHERE state='up'")
    go_down(uid)
    (problem,) = client.get("/mobile/home").json()["problems"]
    assert problem["acknowledged"] is None
    # The notification of the first outage does not acknowledge the second.
    r = client.post("/mobile/acknowledge/notification", json={"token": old})
    assert r.status_code == 409 and "came back" in r.json()["detail"]


def test_who_gets_an_alert(client, service):
    """Viewers get what they may see, for as long as they may see it."""
    uid = setup(client)
    rule(client, "device", "push")
    boss, mine, out = Browser("boss"), Browser("mine"), Browser("out")
    add_phone(client, boss)
    with db.engine.begin() as c:
        for name, site in (("inside", "sandbox"), ("outside", "other")):
            db.run(
                c,
                "INSERT INTO users(name,digest,role) VALUES(:n,:d,'viewer')",
                n=name,
                d=db.digest("only-for-testing"),
            )
            db.run(
                c,
                "INSERT INTO memberships(username,tenant,role,access) VALUES(:n,'default','viewer','none')",
                n=name,
            )
            db.run(
                c,
                "INSERT INTO sites(tenant,name) VALUES('default',:s) ON CONFLICT DO NOTHING",
                s=site,
            )
            db.run(
                c,
                "INSERT INTO site_access(username,tenant,site,privilege) VALUES(:n,'default',:s,'monitor')",
                n=name,
                s=site,
            )
    for name, phone in (("inside", mine), ("outside", out)):
        client.post("/logout", json={})
        client.post("/login", json={"username": name, "password": "only-for-testing"})
        add_phone(client, phone, everywhere=True)
    go_down(uid)
    dispatch()
    sent = {str(r.url): r for r in service.requests}
    assert sent.keys() == {boss.endpoint, mine.endpoint}
    # Monitor-only: told, but cannot acknowledge.
    assert mine.read(sent[mine.endpoint].content)["token"] == ""
    # A closed account hears nothing more.
    with db.engine.begin() as c:
        db.run(c, "UPDATE users SET disabled=1 WHERE name='inside'")
    service.requests.clear()
    go_down(uid, "online")
    dispatch()
    assert [str(r.url) for r in service.requests] == [boss.endpoint]
    # Another account cannot list, test or remove a phone that is not its own.
    phone = rows("SELECT id FROM push_phones WHERE owner='admin'")[0]
    assert len(client.get("/mobile/phones").json()["phones"]) == 1
    for action in ("test", "remove"):
        assert client.post("/mobile/phones/" + action, json=phone).status_code == 404


def test_a_phone_changes_hands(client):
    login(client)
    phone = Browser()
    first = add_phone(client, phone)
    assert add_phone(client, phone, level="outages") == first
    client.post("/logout", json={})
    client.post("/login", json={"username": "viewer", "password": "only-for-testing"})
    second = add_phone(client, phone)
    assert second != first
    assert [r["owner"] for r in rows("SELECT owner FROM push_phones")] == ["viewer"]


@pytest.mark.parametrize(
    "how", ["password", "sessions", "signed-out", "disabled", "removed", "sso-denied"]
)
def test_signing_out_everywhere_stops_the_phones(client, service, how):
    """A stolen session must not leave a phone behind that keeps getting alerts."""
    uid = setup(client)
    rule(client, "device", "push")
    boss, theirs = Browser("boss"), Browser("theirs")
    own = how in ("password", "sessions")
    add_phone(client, theirs if own else boss)
    if not own:
        client.post("/logout", json={})
        login(client, "viewer")
        add_phone(client, theirs)
        go_down(uid)
        dispatch()
        sent = [r for r in service.requests if str(r.url) == theirs.endpoint]
        token = theirs.read(sent[0].content)["token"]
        assert token
        client.post("/logout", json={})
        login(client)
    if how == "password":
        change = {"current": "only-for-testing", "new": "a-new-long-password-1"}
        assert client.post("/account/password", json=change).is_success
    elif how == "sessions":
        ended = client.post("/account/sessions/revoke", json={}).json()
        assert ended == {"ended": 0, "phones": 1}
    elif how == "signed-out":
        person = {"username": "viewer"}
        assert client.post("/administrators/sessions/end", json=person).is_success
    elif how == "disabled":
        for off in (True, False):  # open again: the phone does not come back by itself
            person = {"username": "viewer", "disabled": off}
            assert client.post("/administrators/disable", json=person).is_success
    elif how == "removed":
        assert client.post("/members/revoke?username=viewer", json={}).is_success
    else:
        with db.engine.begin() as c:
            sso.denied(c, sso.Denied("no", "viewer", linked=True), "192.0.2.1")
    kept = [] if own else ["admin"]
    assert [r["owner"] for r in rows("SELECT owner FROM push_phones")] == kept
    if not own:
        # The button on a notification it already has is dead too.
        path = "/mobile/acknowledge/notification"
        assert client.post(path, json={"token": token}).status_code == 403


def test_a_customer_address_sees_only_its_own_phones(client):
    """A session through one customer's address (cf_access.py) opens that one only."""
    login(client)
    with db.engine.begin() as c:
        db.run(
            c,
            "INSERT INTO organizations(id,name,collector) VALUES('other','Other','x')",
        )
    everywhere = add_phone(client, Browser("all"), everywhere=True)
    here = add_phone(client, Browser("here"))
    user = {"name": "admin", "tenant": "default"}
    whole, limited = {"name": "admin"}, {"name": "admin", "app_tenant": "default"}

    def seen(account):
        return {p["id"] for p in mobile.phones(user, account)["phones"]}

    assert seen(whole) == {everywhere, here}
    assert seen(limited) == {here}
    assert seen({**limited, "app_tenant": "other"}) == set()
    for act in (mobile.remove_phone, mobile.test_phone):
        with pytest.raises(HTTPException) as refused:
            act(user, limited, everywhere)
        assert refused.value.status_code == 404
    mobile.remove_phone(user, limited, here)
    assert seen(whole) == {everywhere}


def test_retry_skips_phones_that_got_it_and_drops_gone_ones(client, service):
    uid = setup(client)
    rule(client, "device", "push")
    good, slow, gone = Browser("good"), Browser("slow"), Browser("gone")
    for b in (good, slow, gone):
        add_phone(client, b)
    service.status = {slow.endpoint: 503, gone.endpoint: 410}
    go_down(uid)
    dispatch()
    assert len(service.requests) == 3
    assert len(rows("SELECT id FROM push_phones")) == 2
    (event,) = rows("SELECT outcome,problem FROM alert_events")
    assert event["outcome"] == "queued" and "HTTP 503" in event["problem"]
    service.requests.clear()
    service.status = {}
    with db.engine.begin() as c:
        db.run(c, "UPDATE alert_events SET due=0")
    dispatch()
    assert [str(r.url) for r in service.requests] == [slow.endpoint]
    assert rows("SELECT outcome FROM alert_events") == [{"outcome": "sent"}]


def test_outages_only_and_no_phone_at_all(client, service):
    uid = setup(client)
    rule(client, "config", "push")
    with db.engine.begin() as c:
        alerts.config_changed(c, uid, 1, 0)
    dispatch()
    (event,) = rows("SELECT outcome,problem FROM alert_events")
    assert event["outcome"] == "failed" and "Nobody" in event["problem"]
    add_phone(client, Browser(), level="outages")
    with db.engine.begin() as c:
        alerts.config_changed(c, uid, 1, 0)
    dispatch()
    assert not service.requests
    assert [
        r["outcome"] for r in rows("SELECT outcome FROM alert_events ORDER BY outcome")
    ] == ["failed", "sent"]


def test_test_notification_and_problems(client, service):
    login(client)
    phone = Browser(host="https://web.push.apple.com/")
    uid = add_phone(client, phone)
    assert client.post("/mobile/phones/test", json={"id": uid}).json()["sent"]
    assert phone.read(service.requests[0].content)["title"] == "Test alert"
    service.status = {phone.endpoint: 403}
    r = client.post("/mobile/phones/test", json={"id": uid}).json()
    assert not r["sent"] and "web.push.apple.com refused" in r["problem"]
    assert client.get("/mobile/phones").json()["phones"][0]["problem"] == r["problem"]


def test_a_removed_rule_leaves_no_open_alert(client, service):
    uid = setup(client)
    rule(client, "device", "push")
    go_down(uid)
    assert len(client.get("/mobile/home").json()["problems"]) == 1
    rule(client, "device")
    assert client.get("/mobile/home").json()["problems"] == []


def test_app_files_and_link(client, monkeypatch):
    page = client.get("/app")
    assert page.is_success and "mobile.js" in page.text
    assert (
        client.get("/mobile_worker.js")
        .headers["content-type"]
        .startswith("application/javascript")
    )
    manifest = client.get("/mobile.webmanifest")
    assert manifest.headers["content-type"].startswith("application/manifest+json")
    for item in manifest.json()["icons"]:
        assert client.get(item["src"][1:]).is_success
    for path in ("home", "phones", "link", "devices/x"):
        assert client.get("/mobile/" + path).status_code == 401
    login(client)
    assert client.get("/mobile/link").json() == {"url": "", "qr": None}
    monkeypatch.setenv("STRATUM_PUBLIC_URL", "https://stratum.example.net/")
    found = client.get("/mobile/link").json()
    assert found["url"] == "https://stratum.example.net/app" and "<svg" in found["qr"]


# ---------------------------------------------------------------- bouncing a port


@pytest.fixture
def quick(monkeypatch):
    monkeypatch.setenv("MANAGEMENT_CIDRS", "192.0.2.0/24")
    monkeypatch.setattr(drivers, "PORT_RETRY", (0, 0))
    monkeypatch.setattr(drivers, "BOUNCE_WAIT", 0)


def run_bounce(platform, name, handler):
    return asyncio.run(
        drivers.port_run(
            platform,
            ADDRESS,
            ACCOUNT,
            {"kind": "bounce", "port": name, "release": "10.3(4)"},
            httpx.MockTransport(handler),
        )
    )


def test_bounce_shuts_and_restores_on_every_api(monkeypatch, quick):
    switch = Cli("nxos", "Ethernet1/5", NX_ALL)
    done = run_bounce("nxos", "Eth1/5", switch.nxapi)
    assert done["code"] == "applied" and done["config"]["enabled"]
    assert switch.sent == ["shutdown", "no shutdown"]

    switch = Cli("eos", "Ethernet1", ["switchport access vlan 10"])
    done = run_bounce("eos", "Ethernet1", switch.eapi)
    # Shut inside a commit timer: aborting it, or losing contact, turns the port on.
    assert done["code"] == "applied" and switch.sent == ["shutdown"]
    assert switch.aborted and switch.lines == switch.before

    switch = Catalyst(XE_1712)
    assert run_bounce("iosxe", "Gi1/0/5", switch)["code"] == "applied"
    assert "shutdown" in switch.puts[0] and switch.puts[1] == XE_1712
    assert len(switch.puts) == 2

    switch = Aruba(CX)
    assert run_bounce("aoscx", "1/1/5", switch)["code"] == "applied"
    assert [p["admin"] for p in switch.puts] == ["down", "up"] and switch.puts[1] == CX

    shell = Shell(IOS_LINES)
    done = ios(monkeypatch, shell, "bounce")
    assert done["code"] == "applied" and "shutdown" not in shell.lines
    assert shell.sent.index("shutdown") < shell.sent.index("no shutdown")


@pytest.mark.parametrize("platform", ["nxos", "eos"])
def test_bounce_reconnects_until_the_port_is_back_on(quick, platform):
    """Contact is lost right after the shutdown, for the first tries to undo it."""
    name = "Ethernet1/5"
    switch = Cli(platform, name, NX_ALL if platform == "nxos" else [])
    answer = switch.nxapi if platform == "nxos" else switch.eapi
    lost = 0

    def handler(request):
        nonlocal lost
        if "shutdown" in switch.lines and lost < 2:
            lost += 1
            raise httpx.ConnectError("down")
        return answer(request)

    done = run_bounce(platform, name, handler)
    assert lost == 2 and done["code"] == "applied" and done["config"]["enabled"]
    assert "shutdown" not in switch.lines


def test_bounce_that_cannot_finish_says_so(quick):
    switch = Cli("nxos", "Ethernet1/5", NX_ALL)
    switch.dead_after_write = True
    assert run_bounce("nxos", "Eth1/5", switch.nxapi)["code"] == "unconfirmed"
    switch = Cli("nxos", "Ethernet1/5", NX_ALL, ignore=("no shutdown",))
    done = run_bounce("nxos", "Eth1/5", switch.nxapi)
    assert done["code"] == "partial" and not done["config"]["enabled"]
    # Nothing is sent to a port that is off, or when the login may not write.
    off = [x for x in NX_ALL if x != "no shutdown"] + ["shutdown"]
    switch = Cli("nxos", "Ethernet1/5", off)
    assert run_bounce("nxos", "Eth1/5", switch.nxapi)["code"] == "unchanged"
    assert not switch.sent
    switch = Cli("nxos", "Ethernet1/5", NX_ALL, deny=True)
    assert run_bounce("nxos", "Eth1/5", switch.nxapi)["code"] == "refused"
    assert not switch.sent


def bounce_ports(uid, ports, neighbors=()):
    look(
        uid,
        stamp=int(time.time()),
        status="online",
        release="10.3(4a)",
        ports=ports,
        neighbors=list(neighbors),
    )


def test_bounce_from_the_app(client, quick):
    login(client)
    uid = ready(client)
    url = f"/devices/{uid}/port-bounce"
    ports = client.get(f"/mobile/devices/{uid}").json()["ports"]
    assert [p["bounce"] for p in ports] == [True, True, False]
    # First what it interrupts, and nothing is sent.
    plan = client.post(url, json={"port": "Eth1/5"}).json()["plan"]
    assert "loses its connection" in plan["warnings"][0] and not plan["approval"]
    assert not rows("SELECT id FROM port_jobs")
    warned = client.post(url, json={"port": "Eth1/6"}).json()["plan"]["warnings"]
    assert any("core-1" in w for w in warned) and any("trunk" in w for w in warned)
    switch = Cli("nxos", "Ethernet1/5", NX_ALL)
    sent = client.post(url, json={"port": "Eth1/5", "confirm": True}).json()["job"]
    assert sent["state"] == "queued"
    assert client.post(url, json={"port": "Eth1/5", "confirm": True}).status_code == 409
    run_poll(uid, switch.nxapi)
    assert switch.sent == ["shutdown", "no shutdown"]
    job = client.get(f"/devices/{uid}/port-config?port=Eth1/5").json()["job"]
    assert job["id"] == sent["id"] and job["state"] == "done"
    assert job["message"] == "The port was shut down and turned back on."
    actions = {r["action"] for r in rows("SELECT action FROM audit")}
    assert {"Port bounce requested", "Port bounce applied"} <= actions
    client.post("/logout", json={})
    client.post("/login", json={"username": "viewer", "password": "only-for-testing"})
    assert client.post(url, json={"port": "Eth1/5"}).status_code == 403
    assert not any(
        p["bounce"] for p in client.get(f"/mobile/devices/{uid}").json()["ports"]
    )


def test_bounce_refuses_links_to_other_switches(client):
    login(client)
    uid = ready(client)
    names = ("Eth1/1", "Eth1/2", "Eth1/3", "Eth1/4", "port-channel5")
    bounce_ports(
        uid,
        [{"port": n, "state": "connected"} for n in names],
        [
            {
                "port": "Eth1/1",
                "remote_name": "core",
                "capabilities": ["bridge", "router"],
            },
            {
                "port": "Eth1/2",
                "remote_name": "ap",
                "capabilities": ["bridge", "access-point"],
            },
            {"port": "Eth1/3", "remote_name": "what", "capabilities": []},
        ],
    )
    url = f"/devices/{uid}/port-bounce"
    codes = [client.post(url, json={"port": n}).status_code for n in names]
    assert codes == [409, 200, 200, 200, 409]
    confirmed = client.post(url, json={"port": "Eth1/1", "confirm": True})
    assert confirmed.status_code == 409 and "core" in confirmed.json()["detail"]


def test_an_older_connector_does_not_pass_for_a_bounce(client):
    login(client)
    uid = ready(client)
    client.post(f"/devices/{uid}/port-bounce", json={"port": "Eth1/5", "confirm": True})
    with db.engine.begin() as c:
        db.run(c, "UPDATE port_jobs SET state='sending'")
        config = drivers.port_defaults("nxos")
        port_config.record(c, uid, {"code": "read", "config": config})
    job = client.get(f"/devices/{uid}/port-config?port=Eth1/5").json()["job"]
    assert job["state"] == "failed" and "too old to bounce" in job["message"]


def test_bounce_waits_for_a_second_administrator(client, quick, monkeypatch):
    login(client)
    uid = ready(client)
    monkeypatch.setattr(approvals, "required", lambda c, tenant: True)
    r = client.post(
        f"/devices/{uid}/port-bounce", json={"port": "Eth1/5", "confirm": True}
    ).json()
    assert r["asked"] and not rows("SELECT id FROM port_jobs")
    (listed,) = client.get("/approvals").json()["requests"]
    assert listed["title"] == "Bounce Eth1/5" and listed["warnings"]
    with db.engine.begin() as c:
        db.run(c, "UPDATE change_requests SET state='approved',decided=1")
    switch = Cli("nxos", "Ethernet1/5", NX_ALL)
    run_poll(uid, switch.nxapi)
    assert switch.sent == ["shutdown", "no shutdown"]
    (listed,) = client.get("/approvals").json()["requests"]
    assert listed["state"] == "done" and "turned back on" in listed["result"]
