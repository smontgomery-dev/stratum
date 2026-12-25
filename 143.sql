-- Whether a DHCP/DNS agent found the DHCP or DNS role on its own server, and when it last
-- said so (client_identity.ingest). Only these servers are trusted by themselves on
-- Security > DHCP and ARP. Agents that reported before this keep what they showed.
ALTER TABLE dhcp_servers ADD COLUMN dhcp_role BIGINT;
ALTER TABLE dhcp_servers ADD COLUMN dns_role BIGINT;
UPDATE dhcp_servers SET dhcp_role=last_seen WHERE paired IS NOT NULL AND scopes IS NOT NULL AND scopes<>'[]';
UPDATE dhcp_servers SET dns_role=last_seen WHERE paired IS NOT NULL AND names>0
