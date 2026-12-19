DROP INDEX dhcp_servers_address;
CREATE INDEX dhcp_servers_site ON dhcp_servers(tenant,site);
ALTER TABLE dhcp_servers ADD COLUMN connector TEXT;
ALTER TABLE dhcp_servers ADD COLUMN pair_expires BIGINT;
ALTER TABLE dhcp_servers ADD COLUMN paired BIGINT;
ALTER TABLE dhcp_servers ADD COLUMN hostname TEXT
