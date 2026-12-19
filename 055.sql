CREATE TABLE firewalls (
 id TEXT PRIMARY KEY, tenant TEXT NOT NULL, site TEXT NOT NULL, name TEXT NOT NULL,
 address TEXT NOT NULL, vendor TEXT NOT NULL DEFAULT 'auto', created BIGINT NOT NULL,
 actor TEXT NOT NULL, last_seen BIGINT, messages BIGINT NOT NULL DEFAULT 0,
 traffic BIGINT NOT NULL DEFAULT 0, dns BIGINT NOT NULL DEFAULT 0,
 dhcp BIGINT NOT NULL DEFAULT 0, events BIGINT NOT NULL DEFAULT 0
);
CREATE UNIQUE INDEX firewalls_address ON firewalls(tenant,site,address);
CREATE TABLE firewall_flows (
 tenant TEXT NOT NULL, site TEXT NOT NULL, firewall TEXT NOT NULL, bucket BIGINT NOT NULL,
 src TEXT NOT NULL, dst TEXT NOT NULL, dport INTEGER NOT NULL, proto TEXT NOT NULL,
 action TEXT NOT NULL, hits BIGINT NOT NULL DEFAULT 0, bytes BIGINT NOT NULL DEFAULT 0
);
CREATE UNIQUE INDEX firewall_flows_key ON firewall_flows(firewall,bucket,src,dst,dport,proto,action);
CREATE INDEX firewall_flows_scope ON firewall_flows(tenant,site,bucket);
CREATE TABLE firewall_dns (
 tenant TEXT NOT NULL, site TEXT NOT NULL, firewall TEXT NOT NULL, bucket BIGINT NOT NULL,
 client TEXT NOT NULL, name TEXT NOT NULL, qtype TEXT NOT NULL, blocked SMALLINT NOT NULL,
 hits BIGINT NOT NULL DEFAULT 0
);
CREATE UNIQUE INDEX firewall_dns_key ON firewall_dns(firewall,bucket,client,name,qtype,blocked);
CREATE INDEX firewall_dns_scope ON firewall_dns(tenant,site,bucket);
CREATE TABLE firewall_leases (
 tenant TEXT NOT NULL, site TEXT NOT NULL, mac TEXT NOT NULL, ip TEXT NOT NULL,
 hostname TEXT, first_seen BIGINT NOT NULL, last_seen BIGINT NOT NULL,
 state TEXT NOT NULL, firewall TEXT NOT NULL,
 PRIMARY KEY (tenant,site,mac)
);
CREATE TABLE firewall_events (
 id TEXT PRIMARY KEY, tenant TEXT NOT NULL, site TEXT NOT NULL, firewall TEXT NOT NULL,
 stamp BIGINT NOT NULL, category TEXT NOT NULL, message TEXT NOT NULL
);
CREATE INDEX firewall_events_scope ON firewall_events(tenant,site,stamp)
