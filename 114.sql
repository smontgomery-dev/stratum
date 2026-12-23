-- Security > DHCP and ARP (lan_threats.py). dhcp_sources: every DHCP server that was
-- heard at a site, or that an administrator trusts. arp_bindings: the MAC address each
-- gateway, managed device and DHCP server is known by. arp_threats: who claims them.
CREATE TABLE dhcp_sources (
 id TEXT PRIMARY KEY, tenant TEXT NOT NULL, site TEXT NOT NULL, ref TEXT NOT NULL,
 ip TEXT, mac TEXT, evidence TEXT NOT NULL,
 first_seen BIGINT, last_seen BIGINT,
 trusted BIGINT, trusted_by TEXT, note TEXT,
 UNIQUE (tenant,site,ref),
 FOREIGN KEY(tenant,site) REFERENCES sites(tenant,name) ON UPDATE CASCADE ON DELETE CASCADE
);
CREATE TABLE arp_bindings (
 tenant TEXT NOT NULL, site TEXT NOT NULL, ip TEXT NOT NULL,
 mac TEXT NOT NULL, role TEXT NOT NULL, label TEXT,
 learned BIGINT NOT NULL, last_seen BIGINT NOT NULL, actor TEXT,
 PRIMARY KEY (tenant,site,ip),
 FOREIGN KEY(tenant,site) REFERENCES sites(tenant,name) ON UPDATE CASCADE ON DELETE CASCADE
);
CREATE TABLE arp_threats (
 id TEXT PRIMARY KEY, tenant TEXT NOT NULL, site TEXT NOT NULL,
 kind TEXT NOT NULL, subject TEXT NOT NULL, severity TEXT NOT NULL,
 ip TEXT, mac TEXT, detail TEXT NOT NULL,
 first_seen BIGINT NOT NULL, last_seen BIGINT NOT NULL, closed BIGINT,
 ignored BIGINT, ignored_by TEXT,
 UNIQUE (tenant,site,kind,subject),
 FOREIGN KEY(tenant,site) REFERENCES sites(tenant,name) ON UPDATE CASCADE ON DELETE CASCADE
)
