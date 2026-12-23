-- Packet captures (packet_captures.py, packet_probe.py). An administrator starts one on
-- a site connector's network card or on a switch port. target is that connector or
-- device. The packets are kept encrypted in packet_files for a limited time and are not
-- copied to an onboard fallback database (dbfailover.NOT_MIRRORED).
CREATE TABLE packet_captures (
 id TEXT PRIMARY KEY,
 tenant TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
 site TEXT NOT NULL,
 source TEXT NOT NULL CHECK(source IN ('connector','switch')),
 target TEXT NOT NULL,
 name TEXT NOT NULL,
 interface TEXT NOT NULL,
 settings TEXT NOT NULL,
 state TEXT NOT NULL CHECK(state IN ('queued','running','done','failed')),
 actor TEXT NOT NULL,
 requested BIGINT NOT NULL,
 started BIGINT,
 finished BIGINT,
 owner TEXT,
 reason TEXT,
 summary TEXT,
 FOREIGN KEY(tenant,site) REFERENCES sites(tenant,name) ON UPDATE CASCADE ON DELETE CASCADE
);
CREATE INDEX packet_captures_site ON packet_captures(tenant,site,requested);
CREATE UNIQUE INDEX packet_captures_open ON packet_captures(target) WHERE state IN ('queued','running');
CREATE TABLE packet_files (
 capture TEXT PRIMARY KEY REFERENCES packet_captures(id) ON DELETE CASCADE,
 stored BIGINT NOT NULL,
 content TEXT NOT NULL
);
-- The network cards a connector can capture on, or why it cannot, as it last reported.
ALTER TABLE site_connectors ADD COLUMN capture TEXT
