-- The quarantine network of a site, which Stratum added to its firewall and carries to its
-- switches (quarantine_network.py). task: JSON, what was reviewed: the VLAN, the network, the
-- interface, who may reach a client in it and what it may reach. No secrets. state: building
-- while the job at the firewall runs or ended without a word, ready, removing. switches:
-- JSON by device, how far each switch is. drift: JSON, what the last look at the firewall
-- found changed. lease: until when one request works on it.
CREATE TABLE quarantine_networks (
 id TEXT PRIMARY KEY, tenant TEXT NOT NULL, site TEXT NOT NULL, device TEXT NOT NULL,
 name TEXT NOT NULL, platform TEXT NOT NULL, vlan INTEGER NOT NULL, subnet TEXT NOT NULL,
 link TEXT NOT NULL, task TEXT NOT NULL,
 state TEXT NOT NULL CHECK(state IN ('building','ready','removing')),
 switches TEXT NOT NULL DEFAULT '{}', error TEXT NOT NULL DEFAULT '',
 drift TEXT NOT NULL DEFAULT '[]', checked BIGINT, lease BIGINT NOT NULL DEFAULT 0,
 created BIGINT NOT NULL, actor TEXT NOT NULL,
 UNIQUE(tenant,site),
 FOREIGN KEY(tenant,site) REFERENCES sites(tenant,name) ON UPDATE CASCADE ON DELETE CASCADE
)
