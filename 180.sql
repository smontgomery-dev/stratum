-- Stratum Flare's hits and mistakes (flare_hits.py). listed: since when an address is on
-- the list, so that what it did before does not count as a hit.
-- flare_hits: connections of a listed address with a site, a row for each day (day: its
-- start, UTC). way "in": from that address, "out": to it. blocked and passed: connections
-- that the firewall stopped and let through. devices: how many addresses on the other side.
-- flare_false: addresses somebody took off the list. Without a tenant it counts for
-- everybody, with one only for what that organization's firewalls report.
ALTER TABLE flare_reports ADD COLUMN listed BIGINT NOT NULL DEFAULT 0;
UPDATE flare_reports SET listed=last_seen;
CREATE TABLE flare_hits (
 tenant TEXT NOT NULL, site TEXT NOT NULL, address TEXT NOT NULL,
 way TEXT NOT NULL CHECK(way IN ('in','out')), day BIGINT NOT NULL,
 blocked BIGINT NOT NULL, passed BIGINT NOT NULL, devices BIGINT NOT NULL,
 last_hit BIGINT NOT NULL,
 PRIMARY KEY(tenant,site,address,way,day),
 FOREIGN KEY(tenant,site) REFERENCES sites(tenant,name) ON UPDATE CASCADE ON DELETE CASCADE
);
CREATE INDEX flare_hits_day ON flare_hits(day);
CREATE INDEX flare_hits_address ON flare_hits(address);
CREATE TABLE flare_false (
 id TEXT PRIMARY KEY, address TEXT NOT NULL,
 tenant TEXT REFERENCES organizations(id) ON DELETE CASCADE,
 note TEXT NOT NULL DEFAULT '', created BIGINT NOT NULL, actor TEXT NOT NULL
);
CREATE INDEX flare_false_address ON flare_false(address)
