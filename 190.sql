-- What protects a site through Stratum Flare and was seen working (flare_guard.py): a
-- firewall that reads the list, a rule that blocks it, or the rules on a Meraki MX.
-- thing: which of these it is. device: the firewall, for a rule, and NULL for a reader.
-- gap: the usual seconds between two reads. since: silence counts from here, because
-- Stratum could not see it before. missing: when it was found to be gone, or empty.
CREATE TABLE flare_guard (
 tenant TEXT NOT NULL, site TEXT NOT NULL, thing TEXT NOT NULL,
 device TEXT REFERENCES devices(id) ON DELETE CASCADE,
 name TEXT NOT NULL, relay TEXT, first BIGINT NOT NULL, last BIGINT NOT NULL,
 gap BIGINT NOT NULL DEFAULT 0, reads BIGINT NOT NULL DEFAULT 0, since BIGINT NOT NULL,
 missing BIGINT, why TEXT NOT NULL DEFAULT '',
 PRIMARY KEY(tenant,site,thing),
 FOREIGN KEY(tenant,site) REFERENCES sites(tenant,name) ON UPDATE CASCADE ON DELETE CASCADE
)
