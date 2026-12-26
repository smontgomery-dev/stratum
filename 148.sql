-- Security > DNS lookups (dns_lookups.py): which client asked a Windows DNS server with a
-- DHCP/DNS agent for which name. One row per client, name and hour. own: a name of the
-- organization's own zones. failed: lookups without an answer. mac: whose address it was then.
CREATE TABLE dns_lookups (
 tenant TEXT NOT NULL, site TEXT NOT NULL, server TEXT NOT NULL, bucket BIGINT NOT NULL,
 client TEXT NOT NULL, name TEXT NOT NULL, mac TEXT, types TEXT NOT NULL,
 hits BIGINT NOT NULL, failed BIGINT NOT NULL, own SMALLINT NOT NULL,
 first_seen BIGINT NOT NULL, last_seen BIGINT NOT NULL,
 PRIMARY KEY (server,bucket,client,name),
 FOREIGN KEY(tenant,site) REFERENCES sites(tenant,name) ON UPDATE CASCADE ON DELETE CASCADE
);
CREATE INDEX dns_lookups_scope ON dns_lookups(tenant,site,bucket);
CREATE INDEX dns_lookups_client ON dns_lookups(tenant,site,client,bucket);
CREATE INDEX dns_lookups_age ON dns_lookups(bucket);
-- One row per client and name on a threat list (threat_feeds.py). hits_list: the lists as
-- threat_feeds returns them. address: set when not the name but what it points to is listed.
-- expected: an administrator said that it is fine.
CREATE TABLE dns_threats (
 id TEXT PRIMARY KEY, tenant TEXT NOT NULL, site TEXT NOT NULL, server TEXT NOT NULL,
 client TEXT NOT NULL, name TEXT NOT NULL, mac TEXT, address TEXT,
 severity TEXT NOT NULL, hits_list TEXT NOT NULL,
 hits BIGINT NOT NULL, failed BIGINT NOT NULL,
 first_seen BIGINT NOT NULL, last_seen BIGINT NOT NULL,
 expected BIGINT, expected_by TEXT, note TEXT,
 UNIQUE (tenant,site,client,name),
 FOREIGN KEY(tenant,site) REFERENCES sites(tenant,name) ON UPDATE CASCADE ON DELETE CASCADE
);
CREATE INDEX dns_threats_age ON dns_threats(last_seen);
-- lookups: whether the agent should read them. lookups_state: what it last said about it.
-- lookups_seen: the last batches, so that none counts twice.
ALTER TABLE dhcp_servers ADD COLUMN lookups SMALLINT NOT NULL DEFAULT 1;
ALTER TABLE dhcp_servers ADD COLUMN lookups_state TEXT;
ALTER TABLE dhcp_servers ADD COLUMN lookups_at BIGINT;
ALTER TABLE dhcp_servers ADD COLUMN lookups_seen TEXT
