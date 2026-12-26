-- Security, Exposure scan (site_scans.py, site_scan_probe.py): what is open at a site.
-- kind "public": the site's own public address, looked at from outside. kind "network":
-- its management networks, scanned by its connector. runner: the connector that scans,
-- or '' for this server. trust: whether a public scan really looked from outside.
CREATE TABLE site_scans (
 id TEXT PRIMARY KEY, tenant TEXT NOT NULL, site TEXT NOT NULL,
 kind TEXT NOT NULL CHECK(kind IN ('network','public')),
 target TEXT NOT NULL, skip TEXT NOT NULL DEFAULT '', ports TEXT NOT NULL DEFAULT 'common',
 actor TEXT NOT NULL, planned INTEGER NOT NULL DEFAULT 0,
 runner TEXT NOT NULL, connector TEXT, trust TEXT NOT NULL DEFAULT 'unknown',
 state TEXT NOT NULL, created BIGINT NOT NULL, started BIGINT, lease_until BIGINT,
 finished BIGINT, progress TEXT, scanned INTEGER, cut INTEGER NOT NULL DEFAULT 0, error TEXT,
 FOREIGN KEY(tenant,site) REFERENCES sites(tenant,name) ON UPDATE CASCADE ON DELETE CASCADE
);
CREATE INDEX site_scans_site ON site_scans(tenant,site,created);
CREATE UNIQUE INDEX site_scans_open ON site_scans(tenant,site,kind,target) WHERE finished IS NULL;
-- What answered. data: open ports and what they said about themselves. No content.
CREATE TABLE site_scan_hosts (
 scan TEXT NOT NULL REFERENCES site_scans(id) ON DELETE CASCADE,
 address TEXT NOT NULL, data TEXT NOT NULL,
 PRIMARY KEY(scan,address)
);
-- Public addresses an administrator confirmed to be the organization's own.
CREATE TABLE site_scan_owned (
 tenant TEXT NOT NULL, site TEXT NOT NULL, address TEXT NOT NULL,
 actor TEXT NOT NULL, confirmed BIGINT NOT NULL,
 PRIMARY KEY(tenant,site,address),
 FOREIGN KEY(tenant,site) REFERENCES sites(tenant,name) ON UPDATE CASCADE ON DELETE CASCADE
);
-- Scans that repeat, at an hour of the site's local time.
CREATE TABLE site_scan_plans (
 tenant TEXT NOT NULL, site TEXT NOT NULL, kind TEXT NOT NULL,
 every INTEGER NOT NULL, hour INTEGER NOT NULL,
 target TEXT NOT NULL DEFAULT '', skip TEXT NOT NULL DEFAULT '', ports TEXT NOT NULL,
 due BIGINT NOT NULL, actor TEXT NOT NULL, changed BIGINT NOT NULL,
 PRIMARY KEY(tenant,site,kind),
 FOREIGN KEY(tenant,site) REFERENCES sites(tenant,name) ON UPDATE CASCADE ON DELETE CASCADE
);
-- Devices that network scans saw, by hardware address: the baseline that a new one is
-- compared with. known 0: turned up after the first scan of its subnet, and nobody has
-- said yet that it belongs there. Hardware addresses that devices make up are left out.
CREATE TABLE site_scan_devices (
 tenant TEXT NOT NULL, site TEXT NOT NULL, mac TEXT NOT NULL,
 address TEXT NOT NULL, name TEXT, known INTEGER NOT NULL, actor TEXT,
 first_seen BIGINT NOT NULL, last_seen BIGINT NOT NULL,
 PRIMARY KEY(tenant,site,mac),
 FOREIGN KEY(tenant,site) REFERENCES sites(tenant,name) ON UPDATE CASCADE ON DELETE CASCADE
);
-- Findings an administrator accepted because they are meant to be so.
CREATE TABLE site_scan_accepted (
 tenant TEXT NOT NULL, site TEXT NOT NULL, finding TEXT NOT NULL,
 title TEXT NOT NULL, note TEXT NOT NULL DEFAULT '',
 actor TEXT NOT NULL, created BIGINT NOT NULL,
 PRIMARY KEY(tenant,site,finding),
 FOREIGN KEY(tenant,site) REFERENCES sites(tenant,name) ON UPDATE CASCADE ON DELETE CASCADE
)
