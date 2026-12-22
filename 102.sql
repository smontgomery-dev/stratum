CREATE TABLE dhcp_scopes (
 server TEXT NOT NULL REFERENCES dhcp_servers(id) ON DELETE CASCADE,
 scope TEXT NOT NULL, tenant TEXT NOT NULL,
 prefix TEXT NOT NULL, name TEXT, first_ip TEXT NOT NULL, last_ip TEXT NOT NULL,
 active INTEGER NOT NULL DEFAULT 1, lease_seconds BIGINT, gateway TEXT,
 superscope TEXT, partner TEXT,
 free BIGINT NOT NULL DEFAULT 0, used BIGINT NOT NULL DEFAULT 0,
 reserved BIGINT NOT NULL DEFAULT 0, pending BIGINT NOT NULL DEFAULT 0,
 details TEXT NOT NULL, updated BIGINT NOT NULL,
 PRIMARY KEY (server,scope)
);
CREATE INDEX dhcp_scopes_tenant ON dhcp_scopes(tenant);
CREATE TABLE dhcp_usage (
 server TEXT NOT NULL REFERENCES dhcp_servers(id) ON DELETE CASCADE,
 scope TEXT NOT NULL, bucket BIGINT NOT NULL, tenant TEXT NOT NULL,
 used BIGINT NOT NULL, size BIGINT NOT NULL,
 PRIMARY KEY (server,scope,bucket)
);
CREATE INDEX dhcp_usage_bucket ON dhcp_usage(bucket);
CREATE TABLE ipam_subnets (
 id TEXT PRIMARY KEY, tenant TEXT NOT NULL, site TEXT NOT NULL, prefix TEXT NOT NULL,
 name TEXT, vlan INTEGER, gateway TEXT, note TEXT,
 source TEXT NOT NULL, found TEXT, seen BIGINT,
 edited INTEGER NOT NULL DEFAULT 0, hidden INTEGER NOT NULL DEFAULT 0,
 created BIGINT NOT NULL, actor TEXT,
 UNIQUE (tenant,site,prefix),
 FOREIGN KEY(tenant,site) REFERENCES sites(tenant,name) ON UPDATE CASCADE ON DELETE CASCADE
);
CREATE TABLE ipam_addresses (
 tenant TEXT NOT NULL, site TEXT NOT NULL, ip TEXT NOT NULL,
 name TEXT NOT NULL, note TEXT, updated BIGINT NOT NULL, actor TEXT NOT NULL,
 PRIMARY KEY (tenant,site,ip),
 FOREIGN KEY(tenant,site) REFERENCES sites(tenant,name) ON UPDATE CASCADE ON DELETE CASCADE
);
CREATE TABLE ip_sightings (
 tenant TEXT NOT NULL, site TEXT NOT NULL, ip TEXT NOT NULL,
 mac TEXT NOT NULL, name TEXT, source TEXT NOT NULL,
 since BIGINT NOT NULL, last_seen BIGINT NOT NULL,
 other TEXT, other_seen BIGINT, flips INTEGER NOT NULL DEFAULT 0, flip_at BIGINT,
 PRIMARY KEY (tenant,site,ip),
 FOREIGN KEY(tenant,site) REFERENCES sites(tenant,name) ON UPDATE CASCADE ON DELETE CASCADE
);
CREATE TABLE ip_conflicts (
 tenant TEXT NOT NULL, site TEXT NOT NULL, ip TEXT NOT NULL, kind TEXT NOT NULL,
 macs TEXT NOT NULL, detail TEXT NOT NULL,
 first_seen BIGINT NOT NULL, last_seen BIGINT NOT NULL, closed BIGINT,
 ignored BIGINT, ignored_by TEXT,
 PRIMARY KEY (tenant,site,ip,kind),
 FOREIGN KEY(tenant,site) REFERENCES sites(tenant,name) ON UPDATE CASCADE ON DELETE CASCADE
)
