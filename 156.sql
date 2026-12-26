-- Security, Decoys (decoys.py, decoy.py): fake services on a connector's computer.
-- networks: more networks of the site that may talk to them, besides its own ones.
CREATE TABLE decoy_sites (
 tenant TEXT NOT NULL, site TEXT NOT NULL, enabled SMALLINT NOT NULL DEFAULT 0,
 services TEXT NOT NULL, name TEXT NOT NULL, networks TEXT NOT NULL DEFAULT '',
 changed BIGINT NOT NULL, actor TEXT NOT NULL,
 PRIMARY KEY(tenant,site),
 FOREIGN KEY(tenant,site) REFERENCES sites(tenant,name) ON UPDATE CASCADE ON DELETE CASCADE
);
-- batch: the last hits taken from this connector, so that none count twice.
-- worked: when a decoy last listened there.
CREATE TABLE decoy_status (
 connector TEXT PRIMARY KEY REFERENCES site_connectors(id) ON DELETE CASCADE,
 status TEXT NOT NULL, batch TEXT, worked BIGINT, updated BIGINT NOT NULL
);
-- Who touched which decoy, per day. signins: how often a sign-in was tried. What was
-- typed is never known here. listed: 0 when the address is outside the site's networks.
-- handled: an administrator dealt with everything up to this time.
CREATE TABLE decoy_hits (
 tenant TEXT NOT NULL, site TEXT NOT NULL, day BIGINT NOT NULL,
 source TEXT NOT NULL, service TEXT NOT NULL, port INTEGER NOT NULL,
 connector TEXT NOT NULL, hits BIGINT NOT NULL, signins BIGINT NOT NULL,
 accounts TEXT NOT NULL, listed SMALLINT NOT NULL DEFAULT 1,
 first_seen BIGINT NOT NULL, last_seen BIGINT NOT NULL, handled BIGINT NOT NULL DEFAULT 0,
 PRIMARY KEY(tenant,site,day,source,service),
 FOREIGN KEY(tenant,site) REFERENCES sites(tenant,name) ON UPDATE CASCADE ON DELETE CASCADE
);
CREATE INDEX decoy_hits_seen ON decoy_hits(tenant,site,last_seen);
-- Scanners that an administrator approved: they raise nothing.
CREATE TABLE decoy_scanners (
 id TEXT PRIMARY KEY, tenant TEXT NOT NULL, site TEXT NOT NULL, network TEXT NOT NULL,
 note TEXT NOT NULL DEFAULT '', actor TEXT NOT NULL, created BIGINT NOT NULL,
 FOREIGN KEY(tenant,site) REFERENCES sites(tenant,name) ON UPDATE CASCADE ON DELETE CASCADE
);
CREATE UNIQUE INDEX decoy_scanners_network ON decoy_scanners(tenant,site,network)
