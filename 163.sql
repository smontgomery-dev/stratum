-- Threat lists that a site's firewalls read from its connector (firewall_feeds.py,
-- feed_serve.py). feed_sites: where it is on, for which kind of firewall, which lists.
CREATE TABLE feed_sites (
 tenant TEXT NOT NULL, site TEXT NOT NULL, enabled SMALLINT NOT NULL DEFAULT 0,
 firewall TEXT NOT NULL, lists TEXT NOT NULL, changed BIGINT NOT NULL, actor TEXT NOT NULL,
 PRIMARY KEY(tenant,site),
 FOREIGN KEY(tenant,site) REFERENCES sites(tenant,name) ON UPDATE CASCADE ON DELETE CASCADE
);
-- What each connector holds and which firewalls read it, as it last said.
CREATE TABLE feed_status (
 connector TEXT PRIMARY KEY REFERENCES site_connectors(id) ON DELETE CASCADE,
 status TEXT NOT NULL, updated BIGINT NOT NULL
);
-- The finished lists, one per kind and size, packed with gzip and written as base64.
-- They hold nothing about a site. Made again from threat_indicators, so not mirrored.
-- made_from: the revision of the lists and the settings they were made from.
CREATE TABLE feed_files (
 name TEXT NOT NULL, room BIGINT NOT NULL, sha256 TEXT NOT NULL, size BIGINT NOT NULL,
 items BIGINT NOT NULL, total BIGINT NOT NULL, body TEXT NOT NULL,
 made_from TEXT NOT NULL, built BIGINT NOT NULL, changed BIGINT NOT NULL,
 PRIMARY KEY(name,room)
);
CREATE INDEX feed_files_sha ON feed_files(sha256)
