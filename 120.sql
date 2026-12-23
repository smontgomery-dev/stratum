-- Client quarantine (quarantine.py). One row for each place a client is held: a switch port
-- (method vlan or shut) or a controller (method block). slot is that place, and only one open
-- quarantine may hold it. undo keeps the port's settings from before and during the quarantine,
-- so a release puts back what was there. watch says why the client is not contained.
CREATE TABLE quarantines (
 id TEXT PRIMARY KEY, tenant TEXT NOT NULL, site TEXT NOT NULL, mac TEXT NOT NULL,
 name TEXT NOT NULL DEFAULT '', hostname TEXT, ip TEXT,
 device TEXT REFERENCES devices(id) ON DELETE SET NULL, device_name TEXT NOT NULL,
 port TEXT NOT NULL DEFAULT '', member TEXT,
 method TEXT NOT NULL CHECK(method IN ('vlan','shut','block')), vlan INTEGER, slot TEXT NOT NULL,
 state TEXT NOT NULL CHECK(state IN ('waiting','applying','active','releasing','released','failed','cancelled')),
 reason TEXT NOT NULL DEFAULT '', actor TEXT NOT NULL, created BIGINT NOT NULL,
 hours INTEGER, started BIGINT, ends BIGINT,
 released BIGINT, released_by TEXT, release_reason TEXT NOT NULL DEFAULT '',
 save INTEGER NOT NULL DEFAULT 0, restart_link INTEGER NOT NULL DEFAULT 0,
 undo TEXT NOT NULL DEFAULT '{}', job TEXT, link_job TEXT, request TEXT,
 result TEXT NOT NULL DEFAULT '', stuck INTEGER NOT NULL DEFAULT 0, tries INTEGER NOT NULL DEFAULT 0,
 watch TEXT,
 FOREIGN KEY(tenant,site) REFERENCES sites(tenant,name) ON UPDATE CASCADE ON DELETE CASCADE
);
CREATE INDEX quarantines_client ON quarantines(tenant,mac);
CREATE INDEX quarantines_state ON quarantines(state,ends);
CREATE UNIQUE INDEX quarantines_slot ON quarantines(slot)
 WHERE state IN ('waiting','applying','active','releasing');
CREATE TABLE quarantine_settings (
 tenant TEXT NOT NULL, site TEXT NOT NULL, vlan INTEGER, actor TEXT NOT NULL, updated BIGINT NOT NULL,
 PRIMARY KEY(tenant,site),
 FOREIGN KEY(tenant,site) REFERENCES sites(tenant,name) ON UPDATE CASCADE ON DELETE CASCADE
)
