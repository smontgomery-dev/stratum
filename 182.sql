-- Stratum Flare's address database (flare_known.py): every address a firewall reported,
-- a row for each site that saw it. kind "seen": it tried a service there too, which alone
-- would not have been enough. flare_reports.seen: at how many sites in the last 30 days.
ALTER TABLE flare_reports ADD COLUMN seen BIGINT NOT NULL DEFAULT 1;
CREATE TABLE flare_known (
 address TEXT NOT NULL, tenant TEXT NOT NULL, site TEXT NOT NULL,
 kind TEXT NOT NULL CHECK(kind IN ('attack','scan','seen')), reasons TEXT NOT NULL,
 first_seen BIGINT NOT NULL, last_seen BIGINT NOT NULL,
 PRIMARY KEY(address,tenant,site),
 FOREIGN KEY(tenant,site) REFERENCES sites(tenant,name) ON UPDATE CASCADE ON DELETE CASCADE
);
CREATE INDEX flare_known_last ON flare_known(last_seen);
-- How each site uses Stratum Flare (flare_known.py). A site has a row since the plugin
-- was first on there, and keeps it: a firewall that read the list gets an empty one after
-- the plugin was turned off. level: the lowest threat level that is blocked at this site.
-- days: how long an address stays on this site's list after it was last seen anywhere.
-- unchosen: the plugin came with "every site", so nobody chose this one by itself.
CREATE TABLE flare_sites (
 tenant TEXT NOT NULL, site TEXT NOT NULL,
 level TEXT NOT NULL DEFAULT 'low' CHECK(level IN ('low','medium','high')),
 days BIGINT NOT NULL DEFAULT 30 CHECK(days BETWEEN 1 AND 90),
 unchosen SMALLINT NOT NULL DEFAULT 0,
 PRIMARY KEY(tenant,site),
 FOREIGN KEY(tenant,site) REFERENCES sites(tenant,name) ON UPDATE CASCADE ON DELETE CASCADE
);
INSERT INTO flare_sites(tenant,site) SELECT tenant,site FROM plugin_sites
WHERE plugin='flare' AND enabled=1;
INSERT INTO flare_sites(tenant,site,unchosen) SELECT s.tenant,s.name,1 FROM sites s
JOIN plugins p ON p.tenant=s.tenant AND p.plugin='flare' AND p.everywhere=1
WHERE NOT EXISTS (SELECT 1 FROM plugin_sites x WHERE x.tenant=s.tenant AND x.site=s.name
AND x.plugin='flare');
-- It stays on where it is on. Sites that are added later do not get it by themselves.
INSERT INTO plugin_sites(tenant,plugin,site,enabled,changed,actor)
SELECT s.tenant,'flare',s.name,1,p.changed,p.actor FROM sites s
JOIN plugins p ON p.tenant=s.tenant AND p.plugin='flare' AND p.everywhere=1
WHERE NOT EXISTS (SELECT 1 FROM plugin_sites x WHERE x.tenant=s.tenant AND x.site=s.name
AND x.plugin='flare');
UPDATE plugins SET everywhere=0 WHERE plugin='flare'
