"""Public outage reports matched to where each site is."""

import datetime

import httpx
import pytest

import db
import outages
import places
from test_app import login

CHICAGO = {"latitude": 41.88, "longitude": -87.63}
T = db.now()
ISO = "2026-12-22T10:00:00-06:00"


def odin(**row):
    return {
        "utility_id": "U1",
        "state": "Illinois",
        "county": "Cook",
        "metersaffected": 100,
        "reportedstarttime": ISO,
        "statuskind": "Active",
    } | row


ODIN = [
    odin(incident="1"),
    odin(incident="1"),  # the same incident again
    odin(incident="2", metersaffected="250", state="IL", county="Cook County"),
    odin(incident="3", metersaffected=999, statuskind="Restored"),
    odin(incident="4", county=None, communitydescriptor="17043", metersaffected=40),
    # A ZIP code that is also a county code of another state is not a county here.
    odin(incident="5", county=None, communitydescriptor="48113", metersaffected=7),
    odin(incident="6", state="Texas", county="Dallas", metersaffected=5000),
]


def alert(event, codes=(), shape=None, **more):
    return {
        "id": event,
        "geometry": shape and {"type": "Polygon", "coordinates": [shape]},
        "properties": {
            "event": event,
            "severity": "Severe",
            "messageType": "Alert",
            "headline": event + " issued",
            "onset": "2026-01-01T00:00:00+00:00",
            "ends": "2099-01-01T00:00:00+00:00",
            "geocode": {"SAME": list(codes)},
        }
        | more,
    }


LOOP = [[-88, 41.5], [-87.5, 41.5], [-87.5, 42], [-88, 42], [-88, 41.5]]
SOUTH = [[-88, 41.4], [-87.5, 41.4], [-87.5, 41.6], [-88, 41.6], [-88, 41.4]]
NWS = {
    "features": [
        alert("High Wind Warning", ["017031"]),
        alert("Severe Thunderstorm Warning", ["017031"], LOOP),
        # The county matches but the drawn area does not reach the site.
        alert("Tornado Warning", ["017031"], SOUTH),
        alert("Ice Storm Warning", ["048113"]),
        # The same warning for another part of the county, and one drawn elsewhere.
        alert("High Wind Warning", ["017031"], id="again"),
        alert("Rip Current Statement", ["017031"]),
        alert("Flood Warning", ["017031"], messageType="Cancel"),
    ]
}


def event(code, name, start, end, source="bgp"):
    return {
        "entity": {"code": code, "name": name, "type": "asn"},
        "from": start,
        "until": end,
        "score": 12.5,
        "datasource": source,
        "method": "median",
    }


def told(at):
    return datetime.datetime.fromtimestamp(at, datetime.UTC).isoformat()


def web(asked, broken=(), asof=None, direct=None):
    def answer(request):
        url = str(request.url)
        asked.append(url)
        if any(b in url for b in broken):
            return httpx.Response(503)
        if "odin.ornl.gov" in url:
            if direct is None:
                return httpx.Response(404, text="404 page not found")
            return httpx.Response(200, json=direct["/status" in url])
        if "opendatasoft" in url and "/exports/" not in url:
            about = {"data_processed": told(asof or db.now())}
            return httpx.Response(200, json={"metas": {"default": about}})
        if "opendatasoft" in url:
            return httpx.Response(200, json=ODIN)
        if "weather.gov" in url:
            return httpx.Response(200, json=NWS)
        if "entities/query" in url:
            rows = [
                {"code": "4425", "name": "Illinois"},
                {"code": "4430", "name": "Texas"},
            ]
            return httpx.Response(200, json={"error": None, "data": rows})
        now = db.now()
        rows = [
            event("4425", "Illinois", now - 9000, now - 7200),
            # Cut at IODA's longest look back: the network changed for good.
            event("4425", "Illinois", now - 15 * 86400, now - 86400),
        ]
        if "entityType=asn" in url:
            rows = [event("64500", "AS64500", now - 1200, now - 300, "ping-slash24")]
        return httpx.Response(200, json={"error": None, "data": rows})

    return httpx.Client(transport=httpx.MockTransport(answer))


@pytest.fixture
def sites(client):
    login(client)
    for name, at in (
        ("Chicago", CHICAGO),
        ("Toronto", {"latitude": 43.65, "longitude": -79.38}),
        ("Storage", None),
    ):
        assert client.post("/sites", json={"name": name}).is_success
        if at:
            assert client.post(f"/sites/{name}/position", json=at).is_success
    with db.engine.begin() as c:
        # "Storage" must stay off the map, "Chicago" must not depend on its name.
        t = db.now()
        for name in ("Chicago", "Toronto"):
            db.run(
                c,
                """INSERT INTO site_isp(tenant,site,address,source,first_seen,last_seen,resolved,asn,name)
                VALUES('default',:s,'8.8.4.10','connector',:t,:t,:t,64500,'LAKE-FIBER')""",
                s=name,
                t=t,
            )
    return client


def test_county_lookup():
    found = outages.area(41.88, -87.63)
    assert (found["fips"], found["county"], found["state"]) == (
        "17031",
        "Cook",
        "Illinois",
    )
    assert {"DuPage", "Will"} <= {n["county"] for n in found["near"]}
    assert outages.area(51.5, -0.1) is None and outages.area(35, -50) is None
    assert outages.state_of(43.65, -79.38) == ("CA", "Ontario")
    assert places.nearest(0, -140) is None


def test_reports_are_matched_to_the_site(sites):
    asked = []
    with web(asked) as client:
        outages.refresh(client)
        outages.refresh(client)  # nothing is due again yet
    # Power itself, its copy and the age of that, weather, two countries' states, two questions.
    assert len(asked) == 7 + 1
    # Nothing about the sites leaves: no name and no position.
    assert not any(w in u for u in asked for w in ("41.8", "87.6", "Chicago", "43.6"))
    answer = sites.get("/outages?site=Chicago").json()
    rows = {s["site"]: s for s in answer["sites"]}
    here = rows["Chicago"]
    assert here["place"] == {"county": "Cook", "state": "Illinois", "country": "US"}
    home, near = here["power"]
    assert (home["customers"], home["incidents"], home["home"]) == (350, 2, True)
    assert (near["county"], near["customers"], near["home"]) == ("DuPage", 40, False)
    assert {a["event"] for a in here["weather"]} == {
        "High Wind Warning",
        "Severe Thunderstorm Warning",
    }
    assert len(here["weather"]) == 2
    assert [a["part"] for a in here["weather"]].count(True) == 1
    provider, state = here["internet"]
    assert (provider["scope"], provider["ongoing"]) == ("provider", True)
    assert (state["scope"], state["ongoing"]) == ("state", False)
    assert here["counts"] == {"power": 2, "weather": 2, "internet": 1, "seen": 0}
    assert rows["Toronto"]["place"]["state"] == "Ontario"
    assert rows["Toronto"]["counts"]["power"] == 0
    assert rows["Storage"]["position"] is None
    assert "power" not in rows["Toronto"]  # details only for the chosen site
    assert sites.get("/outages?site=Nowhere").status_code == 404


def test_a_failed_source_keeps_the_last_report_and_says_so(sites):
    with web([], broken=("weather.gov",)) as client:
        outages.refresh(client)
    sources = sites.get("/outages?site=Chicago").json()["sources"]
    assert sources["weather"]["failed"] and sources["weather"]["fetched"] is None
    assert not sources["power"]["failed"]
    with db.engine.begin() as c:
        db.run(
            c, "UPDATE threat_intel SET fetched=fetched-4000 WHERE name='outages:power'"
        )
    asked = []
    with web(asked, broken=("opendatasoft", "weather.gov")) as client:
        outages.refresh(client)
    assert len(asked) == 2  # the weather waits before it is tried again
    after = sites.get("/outages?site=Chicago").json()
    assert after["sources"]["power"]["failed"] and after["sources"]["power"]["stale"]
    assert next(s for s in after["sites"] if s["site"] == "Chicago")["power"]


def test_a_source_that_stopped_publishing_is_not_shown_as_current(sites):
    asof = db.now() - 14 * 86400
    with web([], asof=asof) as client:
        outages.refresh(client)
    answer = sites.get("/outages?site=Chicago").json()
    power = answer["sources"]["power"]
    assert (power["old"], power["asof"], power["stale"]) == (True, asof, False)
    here = next(s for s in answer["sites"] if s["site"] == "Chicago")
    assert here["power"] == [] and here["weather"]
    assert not answer["sources"]["weather"]["old"]


def test_changed_layout_is_an_error_and_not_a_quiet_area():
    def answer(request):
        if "/exports/" not in str(request.url):
            about = {"data_processed": told(db.now())}
            return httpx.Response(200, json={"metas": {"default": about}})
        return httpx.Response(200, json=[{"region": "Cook", "out": 5}])

    with (
        httpx.Client(transport=httpx.MockTransport(answer)) as client,
        pytest.raises(ValueError, match="layout"),
    ):
        outages.power(client)


def test_turned_off(sites, monkeypatch):
    monkeypatch.setenv("STRATUM_OUTAGE_FEEDS", "0")
    asked = []
    with web(asked) as client:
        outages.refresh(client)
    assert not asked and sites.get("/outages").json()["enabled"] is False


def test_what_stratum_sees_itself(sites):
    t = db.now()
    with db.engine.begin() as c:
        db.run(
            c,
            """INSERT INTO site_outages(tenant,site,started,ended,gateway)
            VALUES('default','Toronto',:a,:b,'')""",
            a=t - 600,
            b=t - 20,
        )
    rows = {s["site"]: s for s in sites.get("/outages?site=Chicago").json()["sites"]}
    (other,) = rows["Chicago"]["seen"]
    # 700 km apart, but on the same provider.
    assert (other["kind"], other["site"], other["same_provider"]) == (
        "site",
        "Toronto",
        True,
    )
    assert other["ongoing"] and 650 < other["km"] < 750
    assert rows["Toronto"]["counts"]["seen"] == 1


def utility(eia, name, at, outages=0):
    return {
        "eiaId": eia,
        "name": name,
        "receivedDate": told(at),
        "totalOutages": outages,
        "hasError": False,
    }


def county(fips, meters, *utilities):
    names = []
    for eia, name in utilities:
        names.append({"name": name, "nameType": "UtilityName"})
        names.append({"name": eia, "nameType": "UtilityId"})
    return {"communityDescriptor": fips, "metersAffected": meters, "names": names}


CONSUMERS, GREAT_LAKES = ("4254", "CONSUMERS ENERGY CO"), ("38084", "GREAT LAKES")
MUSKEGON = {"latitude": 43.23, "longitude": -86.24}


def muskegon(client, asked, direct, **options):
    client.post("/sites", json={"name": "Lake"})
    client.post("/sites/Lake/position", json=MUSKEGON)
    with web(asked, direct=direct, **options) as source:
        outages.refresh(source)
    answer = client.get("/outages?site=Lake").json()
    here = next(s for s in answer["sites"] if s["site"] == "Lake")
    return answer["sources"]["power"], here


def test_power_is_read_from_odin_itself(sites):
    t, asked = db.now(), []
    rows = [
        county("26121", 1200, CONSUMERS, GREAT_LAKES),
        county("26139", 3, ("1", "Silent")),
        county("99999", 5, CONSUMERS),
    ]
    status = [
        utility(*CONSUMERS, t - 300, 9),
        utility(*GREAT_LAKES, t - 90000, 1),
        utility("1", "Silent", t - 90000, 1),
    ]
    source, here = muskegon(sites, asked, ({"outage": rows}, status))
    assert not source["old"] and source["asof"] == t - 300
    (home,) = here["power"]  # the silent utility's last figures are left out
    assert (home["county"], home["customers"], home["incidents"]) == (
        "Muskegon",
        1200,
        None,
    )
    assert home["utilities"] == ["Consumers Energy", "Great Lakes Energy Coop"]
    first, second = here["utilities"]
    assert (first["name"], first["state"]) == ("Consumers Energy", "reports")
    assert first["page"] == "https://www.consumersenergy.com/outagemap"
    assert second["state"] == "silent"
    assert not any("opendatasoft" in url for url in asked)
    assert not any("43.2" in url or "26121" in url for url in asked)


def test_a_utility_that_reports_nothing_usable_is_named(sites):
    status = [utility(*CONSUMERS, db.now(), 4)]
    _, here = muskegon(sites, [], ({"outage": []}, status))
    assert here["power"] == []
    assert [u["state"] for u in here["utilities"]] == ["unplaced", "none"]


def test_with_every_power_source_silent_the_utility_is_still_shown(sites):
    asked, asof = [], db.now() - 15 * 86400
    source, here = muskegon(sites, asked, None, asof=asof)
    assert source["old"] and source["asof"] == asof and here["power"] == []
    assert [u["state"] for u in here["utilities"]] == [None, None]
    assert not any("/exports/" in url for url in asked)  # old figures stay there


def test_the_newer_of_two_old_power_reports_counts(client):
    t = db.now()
    direct = ({"outage": []}, [utility(*CONSUMERS, t - 86400)])
    with web([], direct=direct, asof=t - 9 * 86400) as source:
        assert outages.power(source)["asof"] == t - 86400
    with web([], direct=direct, asof=t - 60) as source:
        assert outages.power(source)["asof"] == t - 60
    strange = ({"outage": [county("ZZ", 5, CONSUMERS)]}, [utility(*CONSUMERS, t)])
    with (
        web([], broken=("opendatasoft",), direct=strange) as source,
        pytest.raises(httpx.HTTPError),
    ):
        outages.power(source)


def test_utility_names_are_shortened():
    from utility_data import tidy

    assert tidy("Consumers Energy Co - (MI)") == "Consumers Energy"
    assert tidy("Entergy Texas Inc.") == "Entergy Texas"
    assert tidy("Public Service Co of Colorado") == "Public Service Co of Colorado"
