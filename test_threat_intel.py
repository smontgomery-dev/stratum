import json
from urllib.parse import parse_qs, urlsplit

import httpx

import threat_intel
from test_app import login
from test_workflows import enroll


def nvd_cve(
    cid, score, *, kev=False, summary="A vulnerability in the web UI", fixed=None
):
    cve = {
        "id": cid,
        "published": "2025-01-02T00:00:00.000",
        "lastModified": "2025-02-03T00:00:00.000",
        "vulnStatus": "Analyzed",
        "descriptions": [{"lang": "en", "value": summary}],
        "metrics": {
            "cvssMetricV31": [
                {
                    "type": "Primary",
                    "cvssData": {
                        "baseScore": score,
                        "baseSeverity": "CRITICAL"
                        if score >= 9
                        else "HIGH"
                        if score >= 7
                        else "MEDIUM",
                        "vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                    },
                }
            ]
        },
        "weaknesses": [{"description": [{"lang": "en", "value": "CWE-20"}]}],
        "configurations": [
            {
                "nodes": [
                    {
                        "cpeMatch": [
                            {
                                "vulnerable": True,
                                "criteria": "cpe:2.3:o:cisco:ios_xe:*:*:*:*:*:*:*:*",
                                **({"versionEndExcluding": fixed} if fixed else {}),
                            }
                        ]
                    }
                ]
            }
        ],
        "references": [
            {"url": "javascript:alert(1)", "tags": ["Vendor Advisory"]},
            {
                "url": "https://sec.cloudapps.cisco.com/advisory/" + cid,
                "tags": ["Vendor Advisory"],
            },
            {"url": "https://example.net/blog", "tags": []},
        ],
    }
    if kev:
        cve.update(
            cisaExploitAdd="2025-01-05",
            cisaActionDue="2025-01-26",
            cisaRequiredAction="Apply mitigations per vendor instructions.",
            cisaVulnerabilityName="Cisco IOS XE Web UI",
        )
    return cve


# What the mocked NVD knows: CVEs affecting each queried IOS XE release.
AFFECTED = {
    "17.9.4a": [
        nvd_cve("CVE-2025-0001", 10.0, kev=True, fixed="17.9.5"),
        nvd_cve("CVE-2025-0002", 7.5, summary="SNMP crash"),
        nvd_cve("CVE-2025-0003", 5.3, summary="A local attacker with CLI access"),
    ],
    "17.12.4": [
        nvd_cve("CVE-2025-0003", 5.3, summary="A local attacker with CLI access")
    ],
}


# A changes.csv with nothing recent enough to download.
OLD_CSAF = "2009/cisco-sa-ancient.json,2009-01-01T00:00:00Z\n"


def feeds(calls, *, fail_epss=False, nvd_status=200):
    def handler(request):
        calls.append(request)
        if request.url.host == "services.nvd.nist.gov":
            if nvd_status != 200:
                return httpx.Response(nvd_status)
            q = parse_qs(urlsplit(str(request.url)).query, keep_blank_values=True)
            assert "isVulnerable" in q and "noRejected" in q
            version = q["cpeName"][0].split(":")[5]
            items = AFFECTED.get(version, [])
            start = int(q["startIndex"][0])
            page = items[start : start + 2]
            return httpx.Response(
                200,
                json={
                    "resultsPerPage": 2,
                    "startIndex": start,
                    "totalResults": len(items),
                    "vulnerabilities": [{"cve": c} for c in page],
                },
            )
        if request.url.host == "www.cisco.com":
            return httpx.Response(200, text=OLD_CSAF)
        if request.url.host == "www.cisa.gov":
            return httpx.Response(
                200,
                json={
                    "catalogVersion": "2026.12.18",
                    "vulnerabilities": [
                        {
                            "cveID": "CVE-2025-0001",
                            "dateAdded": "2025-01-05",
                            "dueDate": "2025-01-26",
                            "requiredAction": "Apply mitigations per vendor instructions.",
                            "knownRansomwareCampaignUse": "Known",
                            "vulnerabilityName": "Cisco IOS XE Web UI",
                        },
                        {"cveID": "CVE-2000-9999", "dueDate": "2000-01-01"},
                    ],
                },
            )
        if request.url.host == "api.first.org":
            if fail_epss:
                return httpx.Response(500)
            ids = request.url.params["cve"].split(",")
            return httpx.Response(
                200,
                json={
                    "data": [
                        {
                            "cve": i,
                            "epss": "0.92" if i.endswith("1") else "0.001",
                            "percentile": "0.99",
                        }
                        for i in ids
                    ]
                },
            )
        return httpx.Response(404)

    return httpx.MockTransport(handler)


def set_release(client, uid, release):
    import db

    with db.engine.begin() as c:
        latest = json.loads(
            db.run(c, "SELECT latest FROM devices WHERE id=:i", i=uid).scalar()
        )
        latest["release"] = release
        db.run(
            c, "UPDATE devices SET latest=:l WHERE id=:i", l=json.dumps(latest), i=uid
        )


def test_cpe_names():
    cases = {
        ("iosxe", "17.09.04a"): ["cpe:2.3:o:cisco:ios_xe:17.9.4a:*:*:*:*:*:*:*"],
        ("c9800", "17.12.4"): ["cpe:2.3:o:cisco:ios_xe:17.12.4:*:*:*:*:*:*:*"],
        ("nxos", "10.3(4a)"): ["cpe:2.3:o:cisco:nx-os:10.3\\(4a\\):*:*:*:*:*:*:*"],
        ("ios", "15.2(7)E8"): ["cpe:2.3:o:cisco:ios:15.2\\(7\\)e8:*:*:*:*:*:*:*"],
        ("junos", "23.4R2-S3.9"): ["cpe:2.3:o:juniper:junos:23.4:r2-s3:*:*:*:*:*:*"],
        ("eos", "4.30.2F"): ["cpe:2.3:o:arista:eos:4.30.2:*:*:*:*:*:*:*"],
        ("os10", "10.5.6.2"): [
            "cpe:2.3:o:dell:smartfabric_os10:10.5.6.2:*:*:*:*:*:*:*"
        ],
        ("aoscx", "FL.10.13.1050"): [
            "cpe:2.3:o:hpe:arubaos-cx:10.13.1050:*:*:*:*:*:*:*",
            "cpe:2.3:o:arubanetworks:arubaos-cx:10.13.1050:*:*:*:*:*:*:*",
        ],
    }
    for (platform, release), expected in cases.items():
        assert threat_intel.cpe_names(platform, release) == (expected, "")
    # A train alone cannot be matched; neither can platforms without a CPE.
    assert threat_intel.cpe_names("iosxe", "17.12")[0] == []
    assert "full release" in threat_intel.cpe_names("iosxe", "17.12")[1]
    assert threat_intel.cpe_names("sonic", "4.2.0")[0] == []
    assert threat_intel.cpe_names("iosxe", "")[0] == []
    # Release text from a device never breaks out of its CPE field.
    names, _ = threat_intel.cpe_names("nxos", "10.3(4a):*:evil")
    assert names == ["cpe:2.3:o:cisco:nx-os:10.3\\(4a\\):*:*:*:*:*:*:*"]


def test_priority():
    assert threat_intel.priority({"score": 5.0}, kev={"due": "x"})[0] == 1
    assert threat_intel.priority({"score": 9.8})[0] == 1
    assert threat_intel.priority({"score": 5.0}, epss=[0.4, 0.9])[0] == 2
    assert threat_intel.priority({"score": 7.0})[0] == 2
    assert threat_intel.priority({"score": 4.0})[0] == 3
    assert threat_intel.priority({"score": None})[0] == 4


def test_refresh_report_and_plans(client, monkeypatch):
    login(client)
    a = enroll(client)
    b = enroll(client, name="lab-2", address="192.0.2.21")
    c = enroll(client, name="train-only", address="192.0.2.22")
    set_release(client, a, "17.09.04a")
    set_release(client, b, "17.09.04a")
    # Before any refresh: nothing matched, and the page says what to do.
    data = client.get("/cves").json()
    assert data["findings"] == [] and data["state"]["finished"] is None
    assert any(s.get("action") == "refresh" for s in data["next_steps"])

    assert client.post(
        "/firmware", json={"platform": "iosxe", "version": "17.12.4"}
    ).is_success
    assert client.post("/cves/refresh").is_success
    calls, sleeps = [], []
    result = threat_intel.run_due(feeds(calls), sleeps.append)
    assert result["matched"] == 3 and not result["errors"]
    hosts = [r.url.host for r in calls]
    # Two pages for 17.9.4a, one for the 17.12.4 target, then KEV and EPSS once each.
    assert hosts.count("services.nvd.nist.gov") == 3
    assert hosts.count("www.cisa.gov") == 1 and hosts.count("api.first.org") == 1
    # Only vendor, product and release leave the server: no names, sites or addresses.
    sent = " ".join(str(r.url) for r in calls)
    for private in ("lab", "192.0.2", "sandbox"):
        assert private not in sent
    assert sleeps  # NVD's public rate limit is respected between requests.
    # Not due again until the daily interval passes.
    assert threat_intel.run_due(feeds([]), sleeps.append) is None

    data = client.get("/cves").json()
    ids = [f["id"] for f in data["findings"]]
    assert ids == ["CVE-2025-0001", "CVE-2025-0002", "CVE-2025-0003"]
    top = data["findings"][0]
    assert top["priority"] == 1 and top["kev"]["ransomware"] is True
    assert top["epss"] == [0.92, 0.99] and top["fixed"] == ["17.9.5"]
    assert sorted(top["devices"]) == sorted([a, b])
    assert all(r["url"].startswith("https://") for r in top["refs"])
    by_id = {d["id"]: d for d in data["devices"]}
    assert by_id[a]["state"] == "scanned" and len(by_id[a]["cves"]) == 3
    assert by_id[c]["state"] == "unsupported" and "full release" in by_id[c]["note"]

    [plan] = data["plans"]
    assert (
        plan["priority"] == 1
        and plan["counts"]["kev"] == 1
        and plan["counts"]["total"] == 3
    )
    assert plan["target"]["version"] == "17.12.4"
    assert plan["target"]["cleared"] == 2 and plan["target"]["remaining"] == [
        "CVE-2025-0003"
    ]
    assert plan["pilot"] in (a, b) and sum(len(w) for w in plan["waves"]) == 1
    titles = [s["title"] for s in plan["steps"]]
    assert titles[0] == "Confirm exposure" and titles[-1] == "Verify"
    mitigate = plan["steps"][1]
    assert any("web UI" in m for m in mitigate["items"])
    assert any("SNMP" in m for m in mitigate["items"])
    assert "CISA requires" in mitigate["text"]
    assert "clears 2 of 3" in plan["steps"][2]["text"]
    assert any("known-exploited" in s["text"] for s in data["next_steps"])

    # Viewers read the page but cannot refresh or change the schedule.
    login(client, "viewer")
    assert client.get("/cves").is_success
    assert client.post("/cves/refresh").status_code == 403
    assert client.post("/cves/settings", json={"auto": False}).status_code == 403


def test_errors_and_switches(client, monkeypatch):
    login(client)
    uid = enroll(client)
    set_release(client, uid, "17.9.4a")
    monkeypatch.setenv("STRATUM_NVD_API_KEY", "secret-key-value")
    calls = []
    result = threat_intel.run_due(feeds(calls, nvd_status=500), lambda s: None)
    assert result["failed"] == 1
    assert result["errors"] == ["NVD (services.nvd.nist.gov): HTTP 500"]
    assert calls[0].headers["apiKey"] == "secret-key-value"
    data = client.get("/cves").json()
    assert "secret-key-value" not in json.dumps(data)
    assert data["state"]["api_key"] is True
    assert any(s["tone"] == "error" for s in data["next_steps"])
    # A failed EPSS source keeps NVD results.
    assert client.post("/cves/refresh").is_success
    result = threat_intel.run_due(feeds([], fail_epss=True), lambda s: None)
    assert result["matched"] == 3 and result["errors"] == [
        "FIRST EPSS (api.first.org): HTTP 500"
    ]
    # The daily refresh can be switched off; requests still run.
    assert client.post("/cves/settings", json={"auto": False}).json() == {
        "auto": True
    } | {"auto": False}
    import db

    with db.engine.connect() as c:
        assert threat_intel.due(c, db.now() + 10 * 86400) is False
    # STRATUM_THREAT_INTEL=0 turns every outbound call off.
    monkeypatch.setenv("STRATUM_THREAT_INTEL", "0")
    assert client.post("/cves/refresh").status_code == 409
    assert threat_intel.run_due(feeds([]), lambda s: None) is None
    assert client.get("/cves").json()["enabled"] is False


def test_site_scope(client):
    login(client)
    assert client.get("/cves?site=nowhere").status_code == 404
    assert client.get("/cves.js").status_code == 200
    assert client.get("/cves.png").headers["content-type"] == "image/png"


def test_saved_nvd_key(client, monkeypatch):
    login(client)
    uid = enroll(client)
    set_release(client, uid, "17.9.4a")
    monkeypatch.delenv("STRATUM_NVD_API_KEY", raising=False)
    assert (
        client.post(
            "/cves/settings", json={"auto": True, "nvd_key": "bad key!"}
        ).status_code
        == 422
    )
    assert client.post(
        "/cves/settings", json={"auto": True, "nvd_key": "0f1e2d3c-aaaa"}
    ).is_success
    import db

    with db.engine.connect() as c:
        stored = db.run(
            c, "SELECT body FROM threat_intel WHERE name='_nvd_key'"
        ).scalar()
    assert "0f1e2d3c-aaaa" not in stored  # Encrypted at rest.
    data = client.get("/cves").json()
    assert data["state"]["api_key"] is True and "0f1e2d3c" not in json.dumps(data)
    calls = []
    threat_intel.run_due(feeds(calls), lambda s: None)
    assert calls[0].headers["apiKey"] == "0f1e2d3c-aaaa"
    # Saving the schedule alone keeps the key; an empty key removes it.
    assert client.post("/cves/settings", json={"auto": False}).is_success
    assert client.get("/cves").json()["state"]["api_key"] is True
    assert client.post("/cves/settings", json={"auto": False, "nvd_key": ""}).is_success
    assert client.get("/cves").json()["state"]["api_key"] is False


def test_firewall_releases():
    cases = {
        ("fortigate", "v7.4.3,build2573,240201 (GA.F)"): [
            "cpe:2.3:o:fortinet:fortios:7.4.3:*:*:*:*:*:*:*"
        ],
        ("panos", "11.1.2-h3"): [
            "cpe:2.3:o:paloaltonetworks:pan-os:11.1.2:h3:*:*:*:*:*:*"
        ],
        ("panos", "10.2.9"): ["cpe:2.3:o:paloaltonetworks:pan-os:10.2.9:*:*:*:*:*:*:*"],
        ("asa", "9.18(4)22"): [
            "cpe:2.3:a:cisco:adaptive_security_appliance_software:9.18.4.22:*:*:*:*:*:*:*"
        ],
        ("asa", "9.20(2)"): [
            "cpe:2.3:a:cisco:adaptive_security_appliance_software:9.20.2:*:*:*:*:*:*:*"
        ],
        ("ftd", "7.4.1.1"): [
            "cpe:2.3:a:cisco:firepower_threat_defense:7.4.1.1:*:*:*:*:*:*:*"
        ],
        ("watchguard", "12.10.3.B694706"): [
            "cpe:2.3:o:watchguard:fireware:12.10.3:*:*:*:*:*:*:*"
        ],
    }
    for (platform, release), expected in cases.items():
        assert threat_intel.cpe_names(platform, release) == (expected, ""), platform
    names, reason = threat_intel.cpe_names("meraki-mx", "MX 18.211.2")
    assert names == [] and "Meraki" in reason
    assert threat_intel.psirt_version("ios", "15.2(7)E8") == "15.2(7)E8"
    assert threat_intel.psirt_version("asa", "9.18(4)22") == "9.18.4.22"
    assert threat_intel.psirt_version("eos", "4.30.2F") is None


def psirt(calls):
    nvd = feeds(calls)

    def handler(request):
        if request.url.host == "id.cisco.com":
            calls.append(request)
            assert b"client_secret=psirt-secret" in request.content
            return httpx.Response(200, json={"access_token": "tok", "expires_in": 3600})
        if request.url.host == "apix.cisco.com":
            calls.append(request)
            assert request.headers["Authorization"] == "Bearer tok"
            assert request.url.path == "/security/advisories/v2/OSType/iosxe"
            if request.url.params["version"] != "17.9.4a":
                return httpx.Response(404, json={"errorCode": "NO_DATA_FOUND"})
            return httpx.Response(
                200,
                json={
                    "advisories": [
                        {
                            "advisoryId": "cisco-sa-webui-1",
                            "advisoryTitle": "Cisco IOS XE Web UI Privilege Escalation",
                            "cves": ["CVE-2025-0001", "not-a-cve"],
                            "sir": "Critical",
                            "cvssBaseScore": "10.0",
                            "firstFixed": ["17.9.4b"],
                            "publicationUrl": "https://sec.cloudapps.cisco.com/security/center/content/CiscoSecurityAdvisory/cisco-sa-webui-1",
                            "firstPublished": "2025-01-02T00:00:00",
                        },
                        {
                            "advisoryId": "cisco-sa-new-2",
                            "advisoryTitle": "Cisco IOS XE DHCP Denial of Service",
                            "cves": ["CVE-2026-0042"],
                            "sir": "High",
                            "cvssBaseScore": "8.6",
                            "firstFixed": ["17.9.6"],
                            "publicationUrl": "javascript:alert(1)",
                            "firstPublished": "2026-12-01T00:00:00",
                        },
                    ]
                },
            )
        return nvd.handle_request(request)

    return httpx.MockTransport(handler)


def test_cisco_psirt_advisories(client, monkeypatch):
    login(client)
    uid = enroll(client)
    set_release(client, uid, "17.09.04a")
    monkeypatch.delenv("STRATUM_CISCO_PSIRT_ID", raising=False)
    assert (
        client.post(
            "/cves/settings", json={"auto": True, "psirt_id": "abc", "psirt_secret": ""}
        ).status_code
        == 422
    )
    assert client.post(
        "/cves/settings",
        json={"auto": True, "psirt_id": "client-1", "psirt_secret": "psirt-secret"},
    ).is_success
    import db

    with db.engine.connect() as c:
        stored = db.run(
            c, "SELECT body FROM threat_intel WHERE name='_psirt_key'"
        ).scalar()
    assert "psirt-secret" not in stored
    calls = []
    result = threat_intel.run_due(psirt(calls), lambda s: None)
    assert result["psirt"] == 1 and not result["errors"]
    # Only the OS type and release went to Cisco.
    sent = [str(r.url) for r in calls if r.url.host == "apix.cisco.com"]
    assert sent and all("192.0.2" not in u and "lab" not in u for u in sent)
    data = client.get("/cves").json()
    by_id = {f["id"]: f for f in data["findings"]}
    merged = by_id["CVE-2025-0001"]
    assert merged["advisory"]["id"] == "cisco-sa-webui-1"
    assert merged["vendor_fixed"] == ["17.9.4b"] and merged["fixed"] == ["17.9.5"]
    assert merged["refs"][0]["url"].endswith("cisco-sa-webui-1")
    # A CVE only Cisco lists yet still shows up, without the unsafe link.
    only = by_id["CVE-2026-0042"]
    assert only["score"] == 8.6 and only["refs"] == [] and only["priority"] == 2
    assert "17.9.6" in data["plans"][0]["fixed"]
    assert data["state"]["psirt"] is True and data["state"]["sources"]["psirt"]
    assert "psirt-secret" not in json.dumps(data)
    assert client.post(
        "/cves/settings", json={"auto": True, "psirt_id": "", "psirt_secret": ""}
    ).is_success
    assert client.get("/cves").json()["state"]["psirt"] is False


def ranged(cid, **bounds):
    cve = nvd_cve(cid, 7.5, summary="SNMP crash")
    match = cve["configurations"][0]["nodes"][0]["cpeMatch"][0]
    match.pop("versionEndExcluding", None)
    match.update(bounds)
    return cve


def test_new_release_matched_by_version_range_when_nvd_has_no_entry(client):
    """A release newer than NVD's CPE dictionary is a true zero only after a range check."""
    login(client)
    uid = enroll(client)
    set_release(client, uid, "17.18.1")
    exact = nvd_cve("CVE-2026-1000", 9.8)
    exact["configurations"][0]["nodes"][0]["cpeMatch"][0]["criteria"] = (
        "cpe:2.3:o:cisco:ios_xe:17.18.1:*:*:*:*:*:*:*"
    )
    other = nvd_cve("CVE-2026-1001", 9.8)
    other["configurations"][0]["nodes"][0]["cpeMatch"][0]["criteria"] = (
        "cpe:2.3:o:cisco:ios_xe:17.12.4:*:*:*:*:*:*:*"
    )
    range_items = [
        ranged(
            "CVE-2026-1002",
            versionStartIncluding="17.15.1",
            versionEndExcluding="17.18.2",
        ),
        ranged("CVE-2026-1003", versionEndExcluding="17.18.1"),  # fixed in 17.18.1
        ranged("CVE-2026-1004"),  # "every version" without a range: not trusted alone
        exact,
        other,
    ]
    calls = []

    def handler(request):
        calls.append(request)
        q = parse_qs(urlsplit(str(request.url)).query, keep_blank_values=True)
        if request.url.host == "services.nvd.nist.gov":
            if "cpeName" in q:
                return httpx.Response(404)
            assert q["virtualMatchString"] == ["cpe:2.3:o:cisco:ios_xe"]
            assert q["versionStart"] == q["versionEnd"] == ["17.18.1"]
            return httpx.Response(
                200,
                json={
                    "resultsPerPage": 5,
                    "startIndex": 0,
                    "totalResults": 5,
                    "vulnerabilities": [{"cve": c} for c in range_items],
                },
            )
        if request.url.host == "www.cisco.com":
            return httpx.Response(200, text=OLD_CSAF)
        if request.url.host == "www.cisa.gov":
            return httpx.Response(200, json={"vulnerabilities": []})
        if request.url.host == "api.first.org":
            return httpx.Response(200, json={"data": []})
        return httpx.Response(404)

    result = threat_intel.run_due(httpx.MockTransport(handler), lambda s: None)
    assert result["matched"] == 2 and not result["errors"]
    data = client.get("/cves").json()
    assert sorted(f["id"] for f in data["findings"]) == [
        "CVE-2026-1000",
        "CVE-2026-1002",
    ]
    [device] = data["devices"]
    assert device["state"] == "scanned" and "version ranges" in device["note"]


def test_version_order():
    k = threat_intel._vkey
    assert k("17.9.4a") < k("17.9.10") < k("17.10.1") < k("26.2.1")
    assert k("7.4.3") < k("8.0.3")
    assert threat_intel.norm_release("17.09.04a") == "17.9.4a"
    assert threat_intel.norm_release("10.3(4a)") == "10.3(4a)"


CSAF_DOC = {
    "document": {
        "title": "Cisco IOS XE Software Wireless Controller Denial of Service",
        "tracking": {
            "id": "cisco-sa-wlc-test",
            "initial_release_date": "2026-09-24T16:00:00Z",
        },
        "references": [
            {
                "category": "self",
                "url": "https://sec.cloudapps.cisco.com/security/center/content/CiscoSecurityAdvisory/cisco-sa-wlc-test",
            }
        ],
    },
    "product_tree": {
        "branches": [
            {
                "category": "vendor",
                "name": "Cisco",
                "branches": [
                    {
                        "category": "product_family",
                        "name": "Cisco IOS XE Software",
                        "branches": [
                            {
                                "category": "product_version",
                                "name": "17.18",
                                "branches": [
                                    {
                                        "category": "service_pack",
                                        "name": "17.18.1",
                                        "product": {
                                            "name": "17.18.1",
                                            "product_id": "CSAFPID-1",
                                        },
                                    }
                                ],
                            },
                            {
                                "category": "product_version",
                                "name": "26.2",
                                "branches": [
                                    {
                                        "category": "service_pack",
                                        "name": "26.2.1",
                                        "product": {
                                            "name": "26.2.1",
                                            "product_id": "CSAFPID-2",
                                        },
                                    }
                                ],
                            },
                        ],
                    },
                    {
                        "category": "product_family",
                        "name": "Cisco Webex Meetings",
                        "product": {
                            "name": "Cisco Webex Meetings",
                            "product_id": "CSAFPID-9",
                        },
                    },
                ],
            }
        ]
    },
    "vulnerabilities": [
        {
            "cve": "CVE-2026-2000",
            "product_status": {"known_affected": ["CSAFPID-1", "CSAFPID-9"]},
            "scores": [
                {
                    "cvss_v3": {"baseScore": 8.6, "baseSeverity": "HIGH"},
                    "products": ["CSAFPID-1"],
                }
            ],
        },
        {"cve": "CVE-2026-2001", "product_status": {"known_affected": ["CSAFPID-9"]}},
    ],
}


def test_cisco_csaf_and_palo_alto_advisories_need_no_key(client, monkeypatch):
    login(client)
    wlc = enroll(client)
    set_release(client, wlc, "17.18.1")
    c9200 = enroll(client, name="c9200", address="192.0.2.21")
    set_release(client, c9200, "26.02.01")
    monkeypatch.delenv("STRATUM_CISCO_PSIRT_ID", raising=False)
    monkeypatch.delenv("STRATUM_NVD_API_KEY", raising=False)
    compact = threat_intel.parse_csaf(CSAF_DOC)
    assert compact["id"] == "cisco-sa-wlc-test" and [
        v["cve"] for v in compact["vulns"]
    ] == ["CVE-2026-2000"]
    assert compact["vulns"][0]["families"] == {"ios xe": ["17.18.1"]}
    pan_calls = []

    def handler(request):
        host, path = request.url.host, request.url.path
        assert (
            "apiKey" not in request.headers and "Authorization" not in request.headers
        )
        if host == "www.cisco.com":
            if path.endswith("/2026/"):
                return httpx.Response(
                    200,
                    text='<a href="cisco-sa-wlc-test.json">x</a> <a href="cisco-sa-wlc-test.json.asc">s</a>',
                )
            if path.endswith("/2026/cisco-sa-wlc-test.json"):
                return httpx.Response(200, json=CSAF_DOC)
            return httpx.Response(200, text="")
        if host == "services.nvd.nist.gov":
            return httpx.Response(
                200,
                json={
                    "resultsPerPage": 0,
                    "startIndex": 0,
                    "totalResults": 0,
                    "vulnerabilities": [],
                },
            )
        if host == "security.paloaltonetworks.com":
            pan_calls.append(path)
            return httpx.Response(404)
        if host == "www.cisa.gov":
            return httpx.Response(
                200,
                json={
                    "vulnerabilities": [
                        {
                            "cveID": "CVE-2026-2000",
                            "dueDate": "2026-12-30",
                            "requiredAction": "Patch",
                        }
                    ]
                },
            )
        if host == "api.first.org":
            return httpx.Response(200, json={"data": []})
        return httpx.Response(404)

    monkeypatch.setattr(threat_intel.datetime, "datetime", _Now)
    result = threat_intel.run_due(httpx.MockTransport(handler), lambda s: None)
    assert result["csaf"] == 1, result
    data = client.get("/cves").json()
    [f] = data["findings"]
    assert (
        f["id"] == "CVE-2026-2000"
        and f["kev"]
        and f["advisory"]["id"] == "cisco-sa-wlc-test"
    )
    assert f["devices"] == [wlc]
    by_id = {d["id"]: d for d in data["devices"]}
    assert by_id[c9200]["state"] == "scanned" and by_id[c9200]["cves"] == []
    assert "Cisco advisories" in by_id[c9200]["note"]
    assert data["state"]["sources"]["csaf_documents"] == 1
    # Downloaded advisories are kept: the next refresh fetches only the index.
    assert client.post("/cves/refresh").is_success
    seen = []

    def again(request):
        seen.append(request.url.path)
        return handler(request)

    threat_intel.run_due(httpx.MockTransport(again), lambda s: None)
    assert not [p for p in seen if p.endswith("cisco-sa-wlc-test.json")]
    assert pan_calls == []  # no PAN-OS in use

    # PAN-OS: Palo Alto's public advisories by release.
    fw = enroll(client, name="pa-1", address="192.0.2.30")
    import db

    with db.engine.begin() as c:
        db.run(c, "UPDATE devices SET platform='panos' WHERE id=:i", i=fw)
    set_release(client, fw, "11.1.2-h3")
    record = {
        "cveMetadata": {"cveId": "CVE-2026-0316"},
        "containers": {
            "cna": {
                "title": "PAN-OS: Stored XSS",
                "datePublic": "2026-10-14T16:00:00.000Z",
                "descriptions": [
                    {
                        "lang": "en",
                        "value": "A stored cross-site scripting vulnerability in the web interface.",
                    }
                ],
                "metrics": [
                    {
                        "cvssV4_0": {
                            "baseScore": 4.8,
                            "baseSeverity": "MEDIUM",
                            "vectorString": "CVSS:4.0/AV:N",
                        }
                    }
                ],
                "references": [
                    {"url": "https://security.paloaltonetworks.com/CVE-2026-0316"}
                ],
            }
        },
    }

    def pan(request):
        if request.url.host == "security.paloaltonetworks.com":
            assert request.url.path == "/api/v1/products/PAN-OS/11.1.2-h3/advisories"
            return httpx.Response(200, json={"success": True, "data": [record]})
        return handler(request)

    assert client.post("/cves/refresh").is_success
    threat_intel.run_due(httpx.MockTransport(pan), lambda s: None)
    data = client.get("/cves").json()
    pa = next(f for f in data["findings"] if f["id"] == "CVE-2026-0316")
    assert pa["devices"] == [fw] and pa["score"] == 4.8
    assert pa["refs"][0]["url"] == "https://security.paloaltonetworks.com/CVE-2026-0316"


class _Now(threat_intel.datetime.datetime):
    @classmethod
    def now(cls, tz=None):
        return threat_intel.datetime.datetime(2026, 12, 19, tzinfo=tz)


def test_cisco_csaf_changes_list_headers_and_refusal(client, monkeypatch):
    login(client)
    wlc = enroll(client)
    set_release(client, wlc, "17.18.1")
    stamp = {"value": "2026-09-24T16:00:00Z"}
    fetched = []
    state = {"refuse": False}

    def handler(request):
        host, path = request.url.host, request.url.path
        if host == "www.cisco.com":
            # A regular client User-Agent; the bot filter refuses unusual ones.
            assert request.headers["User-Agent"].startswith(
                "Mozilla/5.0 (compatible; Stratum"
            )
            if state["refuse"]:
                return httpx.Response(403)
            if path == "/.well-known/csaf/changes.csv":
                return httpx.Response(
                    200,
                    text=f"2026/cisco-sa-wlc-test.json,{stamp['value']}\n"
                    "2009/cisco-sa-ancient.json,2009-01-01T00:00:00Z\n",
                )
            if path == "/.well-known/csaf/2026/cisco-sa-wlc-test.json":
                fetched.append(path)
                return httpx.Response(
                    301, headers={"location": "/.well-known/csaf/2026/moved.json"}
                )
            if path == "/.well-known/csaf/2026/moved.json":
                return httpx.Response(200, json=CSAF_DOC)
            raise AssertionError(
                path
            )  # no yearly listing needed, nothing older fetched
        if host == "services.nvd.nist.gov":
            return httpx.Response(
                200,
                json={
                    "resultsPerPage": 0,
                    "startIndex": 0,
                    "totalResults": 0,
                    "vulnerabilities": [],
                },
            )
        if host == "www.cisa.gov":
            return httpx.Response(200, json={"vulnerabilities": []})
        if host == "api.first.org":
            return httpx.Response(200, json={"data": []})
        return httpx.Response(404)

    result = threat_intel.run_due(httpx.MockTransport(handler), lambda s: None)
    assert result["csaf"] == 1 and not result["errors"], result
    assert [f["id"] for f in client.get("/cves").json()["findings"]] == [
        "CVE-2026-2000"
    ]
    # Unchanged: not fetched again. Changed upstream: fetched again.
    client.post("/cves/refresh")
    threat_intel.run_due(httpx.MockTransport(handler), lambda s: None)
    assert len(fetched) == 1
    stamp["value"] = "2026-12-01T00:00:00Z"
    client.post("/cves/refresh")
    threat_intel.run_due(httpx.MockTransport(handler), lambda s: None)
    assert len(fetched) == 2
    # Refused: a plain explanation, and the advisories already held still count.
    state["refuse"] = True
    client.post("/cves/refresh")
    result = threat_intel.run_due(httpx.MockTransport(handler), lambda s: None)
    assert any("HTTP 403, the site refused" in e for e in result["errors"])
    assert [f["id"] for f in client.get("/cves").json()["findings"]] == [
        "CVE-2026-2000"
    ]


def test_train_only_release_says_why():
    names, reason = threat_intel.cpe_names("c9800", "17.18")
    assert names == [] and "next poll" in reason


def test_more_firewall_releases():
    cases = {
        ("sonicwall", "SonicOS 7.0.1-5161"): [
            "cpe:2.3:o:sonicwall:sonicos:7.0.1-5161:*:*:*:*:*:*:*"
        ],
        ("sophos", "SFOS 20.0.1 MR-1-Build342"): [
            "cpe:2.3:a:sophos:firewall:20.0.1:*:*:*:*:*:*:*",
            "cpe:2.3:o:sophos:xg_firewall_firmware:20.0.1:*:*:*:*:*:*:*",
        ],
        ("checkpoint", "R81.20"): ["cpe:2.3:o:checkpoint:gaia_os:r81.20:*:*:*:*:*:*:*"],
        ("srx", "23.4R2-S3.9"): ["cpe:2.3:o:juniper:junos:23.4:r2-s3:*:*:*:*:*:*"],
        ("pfsense", "2.7.2-RELEASE"): ["cpe:2.3:a:pfsense:pfsense:2.7.2:*:*:*:*:*:*:*"],
        ("opnsense", "24.7.5_3"): ["cpe:2.3:a:opnsense:opnsense:24.7.5:*:*:*:*:*:*:*"],
        ("mikrotik", "7.14.2 (stable)"): [
            "cpe:2.3:o:mikrotik:routeros:7.14.2:*:*:*:*:*:*:*"
        ],
    }
    for (platform, release), expected in cases.items():
        assert threat_intel.cpe_names(platform, release) == (expected, ""), platform
    names, reason = threat_intel.cpe_names("barracuda", "9.0.1")
    assert names == [] and "Barracuda" in reason
