-- Where every client was seen (netsearch.py): one row per stay at one place with one
-- IP address. A stay grows while the client is still there. kind is wired, wireless or
-- virtual. port is the switch port, access point or virtual switch, and detail is the SSID,
-- port group or what the port leads to.
CREATE TABLE client_places (
 tenant TEXT NOT NULL, site TEXT NOT NULL, mac TEXT NOT NULL, since BIGINT NOT NULL,
 last_seen BIGINT NOT NULL,
 device TEXT NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
 kind TEXT NOT NULL, port TEXT NOT NULL DEFAULT '', how TEXT NOT NULL,
 vlan INTEGER, ip TEXT, name TEXT, detail TEXT,
 PRIMARY KEY (tenant,site,mac,since),
 FOREIGN KEY(tenant,site) REFERENCES sites(tenant,name) ON UPDATE CASCADE ON DELETE CASCADE
);
CREATE INDEX client_places_ip ON client_places(tenant,ip);
CREATE INDEX client_places_vlan ON client_places(tenant,vlan);
CREATE INDEX client_places_device ON client_places(device);
CREATE INDEX client_places_seen ON client_places(last_seen)
