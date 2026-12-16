CREATE TABLE device_archives (
 id TEXT PRIMARY KEY, tenant TEXT NOT NULL, site TEXT NOT NULL, device TEXT NOT NULL,
 name TEXT NOT NULL, address TEXT NOT NULL, platform TEXT NOT NULL,
 reason TEXT NOT NULL CHECK(reason IN ('offboarded','replaced')),
 actor TEXT NOT NULL, stamp BIGINT NOT NULL, summary TEXT NOT NULL, encrypted TEXT NOT NULL
);
CREATE INDEX device_archives_scope ON device_archives(tenant,site,stamp);
ALTER TABLE site_connectors ADD COLUMN uninstall_requested BIGINT;
ALTER TABLE site_connectors ADD COLUMN uninstalled BIGINT
