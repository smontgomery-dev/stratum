-- Real device tests (device_tests.py, device_capture.py). A test reads one device as a
-- poll does. Its report holds codes and counts. What the device sent, without private
-- data, is kept encrypted in device_captures for a limited time and is not copied to an
-- onboard fallback database (dbfailover.NOT_MIRRORED). lab_results holds what an
-- administrator tried by hand from the lab checklist.
CREATE TABLE device_tests (
 id TEXT PRIMARY KEY,
 tenant TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
 site TEXT NOT NULL,
 device TEXT REFERENCES devices(id) ON DELETE SET NULL,
 name TEXT NOT NULL,
 platform TEXT NOT NULL,
 state TEXT NOT NULL CHECK(state IN ('queued','running','done','failed')),
 actor TEXT NOT NULL,
 requested BIGINT NOT NULL,
 started BIGINT,
 finished BIGINT,
 owner TEXT,
 reason TEXT,
 model TEXT,
 release TEXT,
 report TEXT,
 verdict TEXT CHECK(verdict IN ('matches','differs')),
 note TEXT NOT NULL DEFAULT '',
 judged_by TEXT,
 judged BIGINT,
 FOREIGN KEY(tenant,site) REFERENCES sites(tenant,name) ON UPDATE CASCADE ON DELETE CASCADE
);
CREATE INDEX device_tests_tenant ON device_tests(tenant,requested);
CREATE INDEX device_tests_device ON device_tests(device,requested);
CREATE UNIQUE INDEX device_tests_open ON device_tests(device) WHERE state IN ('queued','running');
CREATE TABLE device_captures (
 test TEXT PRIMARY KEY REFERENCES device_tests(id) ON DELETE CASCADE,
 stored BIGINT NOT NULL,
 content TEXT NOT NULL
);
CREATE TABLE lab_results (
 id TEXT PRIMARY KEY,
 tenant TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
 site TEXT NOT NULL,
 item TEXT NOT NULL,
 device TEXT REFERENCES devices(id) ON DELETE SET NULL,
 name TEXT NOT NULL,
 platform TEXT NOT NULL,
 release TEXT,
 outcome TEXT NOT NULL CHECK(outcome IN ('works','problem')),
 note TEXT NOT NULL DEFAULT '',
 actor TEXT NOT NULL,
 stamp BIGINT NOT NULL,
 FOREIGN KEY(tenant,site) REFERENCES sites(tenant,name) ON UPDATE CASCADE ON DELETE CASCADE
);
CREATE INDEX lab_results_tenant ON lab_results(tenant,stamp)
