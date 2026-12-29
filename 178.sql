-- Stratum Flare (flare.py): internet addresses that firewalls of an organization reported
-- and that every site with the plugin is told about. Made again every few minutes.
-- kind "attack": guessed passwords or attacked. kind "scan": looked for open ports.
-- reasons: fixed sentences, one per line. sites: the names of the sites, as JSON.
CREATE TABLE flare_reports (
 tenant TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
 address TEXT NOT NULL, kind TEXT NOT NULL CHECK(kind IN ('attack','scan')),
 reasons TEXT NOT NULL, sites TEXT NOT NULL, tries BIGINT NOT NULL,
 first_seen BIGINT NOT NULL, last_seen BIGINT NOT NULL,
 PRIMARY KEY(tenant,address,kind)
);
CREATE INDEX flare_reports_address ON flare_reports(address)
