-- The server signs in to the devices of a connector's site itself (site_relay.py).
-- When the connector last had its relay link up: without it the site is not polled.
ALTER TABLE site_connectors ADD COLUMN relay_seen BIGINT;
-- What the server trusts at such a site: private CAs for device certificates (PEM) and
-- SSH host keys (known_hosts). Connectors used to keep these files themselves. The
-- first connector to come back hands its files over, once. After that only an
-- administrator changes them, so "source" is "connector" or the administrator.
CREATE TABLE site_trust (
 tenant TEXT NOT NULL, site TEXT NOT NULL,
 ca TEXT NOT NULL DEFAULT '', hosts TEXT NOT NULL DEFAULT '',
 source TEXT NOT NULL, updated BIGINT NOT NULL,
 PRIMARY KEY(tenant,site),
 FOREIGN KEY(tenant,site) REFERENCES sites(tenant,name) ON UPDATE CASCADE ON DELETE CASCADE
);
