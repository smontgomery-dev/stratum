CREATE TABLE dhcp_servers (
 id TEXT PRIMARY KEY, tenant TEXT NOT NULL, site TEXT NOT NULL, name TEXT NOT NULL,
 address TEXT NOT NULL, token_hash TEXT NOT NULL, token_hint TEXT NOT NULL,
 created BIGINT NOT NULL, actor TEXT NOT NULL, last_seen BIGINT, via TEXT,
 agent TEXT, leases BIGINT NOT NULL DEFAULT 0, names BIGINT NOT NULL DEFAULT 0,
 scopes TEXT, problem TEXT
);
CREATE UNIQUE INDEX dhcp_servers_address ON dhcp_servers(tenant,site,address);
CREATE UNIQUE INDEX dhcp_servers_token ON dhcp_servers(token_hash);
CREATE TABLE client_identities (
 tenant TEXT NOT NULL, site TEXT NOT NULL, mac TEXT NOT NULL, ip TEXT,
 hostname TEXT, vendor_class TEXT, user_class TEXT, prl TEXT,
 os TEXT, category TEXT, confidence SMALLINT NOT NULL DEFAULT 0, evidence TEXT,
 state TEXT, scope TEXT, expires BIGINT, source TEXT NOT NULL,
 first_seen BIGINT NOT NULL, last_seen BIGINT NOT NULL,
 PRIMARY KEY (tenant,site,mac)
);
CREATE INDEX client_identities_ip ON client_identities(tenant,site,ip);
CREATE TABLE client_dns_names (
 tenant TEXT NOT NULL, site TEXT NOT NULL, ip TEXT NOT NULL, name TEXT NOT NULL,
 server TEXT NOT NULL, last_seen BIGINT NOT NULL,
 PRIMARY KEY (tenant,site,ip,name)
);
CREATE INDEX client_dns_names_server ON client_dns_names(server)
