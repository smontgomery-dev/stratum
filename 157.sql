-- Security > DHCP and ARP from the site connector's own network port (lan_box.py).
-- lan_watch: the last report of each connector. lan_watch_sites: a site where it may
-- only listen. lan_switches: switches that Stratum does not manage (lan_switches.py),
-- with when each source was first read, so that what was there before raises no alert.
CREATE TABLE lan_watch (
 connector TEXT PRIMARY KEY REFERENCES site_connectors(id) ON DELETE CASCADE,
 code TEXT NOT NULL, report TEXT NOT NULL, updated BIGINT NOT NULL
);
CREATE TABLE lan_watch_sites (
 tenant TEXT NOT NULL, site TEXT NOT NULL, ask INTEGER NOT NULL,
 updated BIGINT NOT NULL, actor TEXT NOT NULL,
 PRIMARY KEY (tenant,site),
 FOREIGN KEY(tenant,site) REFERENCES sites(tenant,name) ON UPDATE CASCADE ON DELETE CASCADE
);
CREATE TABLE lan_switches (
 id TEXT PRIMARY KEY, tenant TEXT NOT NULL, site TEXT NOT NULL, ref TEXT NOT NULL,
 how TEXT NOT NULL, source TEXT NOT NULL, name TEXT, mac TEXT, ip TEXT, model TEXT,
 place TEXT NOT NULL, first_seen BIGINT NOT NULL, last_seen BIGINT NOT NULL,
 baseline INTEGER NOT NULL, accepted BIGINT, accepted_by TEXT, note TEXT,
 UNIQUE (tenant,site,ref),
 FOREIGN KEY(tenant,site) REFERENCES sites(tenant,name) ON UPDATE CASCADE ON DELETE CASCADE
);
CREATE TABLE lan_switch_sources (
 tenant TEXT NOT NULL, site TEXT NOT NULL, source TEXT NOT NULL,
 first_look BIGINT NOT NULL, last_look BIGINT NOT NULL,
 PRIMARY KEY (tenant,site,source),
 FOREIGN KEY(tenant,site) REFERENCES sites(tenant,name) ON UPDATE CASCADE ON DELETE CASCADE
)
