-- Notes people write about a site, device, switch port, access point, VLAN or client (notes.py).
-- A note on a device, port or access point follows the device to another site and goes
-- with it, so only site, VLAN and client notes store a site. ref is the port, the access point
-- id, the VLAN number or the client MAC address.
CREATE TABLE notes (
 id TEXT PRIMARY KEY, tenant TEXT NOT NULL, kind TEXT NOT NULL,
 site TEXT, device TEXT REFERENCES devices(id) ON DELETE CASCADE,
 ref TEXT NOT NULL DEFAULT '', text TEXT NOT NULL,
 author TEXT NOT NULL, created BIGINT NOT NULL,
 editor TEXT, updated BIGINT NOT NULL, version INTEGER NOT NULL DEFAULT 1,
 pinned INTEGER NOT NULL DEFAULT 0,
 FOREIGN KEY(tenant,site) REFERENCES sites(tenant,name) ON UPDATE CASCADE ON DELETE CASCADE
);
CREATE INDEX notes_device ON notes(device);
CREATE INDEX notes_place ON notes(tenant,site)
