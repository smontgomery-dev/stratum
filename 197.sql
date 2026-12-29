-- Site-to-site tunnels that Stratum built between two firewalls (site_vpn.py). site: of the
-- first end. sides: JSON, one entry for each end that Stratum sets up, with its firewall, what
-- was reviewed for it and how far it is. other: JSON, the far end when it is set up by hand.
-- secret: the pre-shared key, encrypted, only while the tunnel is being built. lease: until
-- when one request works on it.
CREATE TABLE site_vpns (
 id TEXT PRIMARY KEY, tenant TEXT NOT NULL, site TEXT NOT NULL, name TEXT NOT NULL,
 state TEXT NOT NULL CHECK(state IN ('building','active','undoing','removing')),
 sides TEXT NOT NULL, other TEXT, secret TEXT, error TEXT NOT NULL DEFAULT '',
 lease BIGINT NOT NULL DEFAULT 0, created BIGINT NOT NULL, actor TEXT NOT NULL,
 UNIQUE(tenant,name),
 FOREIGN KEY(tenant,site) REFERENCES sites(tenant,name) ON UPDATE CASCADE ON DELETE CASCADE
)
