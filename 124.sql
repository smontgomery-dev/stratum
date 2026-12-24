-- The outer install (Windows app, or Docker image and Compose file) of each site
-- connector and DHCP/DNS agent: what it runs, what its updater last said, and what
-- Stratum offered it (outer_release.py). NULL outer_version: installed before the
-- outer install could update itself.
ALTER TABLE site_connectors ADD COLUMN outer_version TEXT;
ALTER TABLE site_connectors ADD COLUMN outer_updater INTEGER;
ALTER TABLE site_connectors ADD COLUMN outer_state TEXT;
ALTER TABLE site_connectors ADD COLUMN outer_problem TEXT;
ALTER TABLE site_connectors ADD COLUMN outer_rejected TEXT;
ALTER TABLE site_connectors ADD COLUMN outer_offered TEXT;
ALTER TABLE site_connectors ADD COLUMN outer_offered_at BIGINT;
ALTER TABLE site_connectors ADD COLUMN outer_requested BIGINT;
ALTER TABLE dhcp_servers ADD COLUMN outer_version TEXT;
ALTER TABLE dhcp_servers ADD COLUMN outer_updater INTEGER;
ALTER TABLE dhcp_servers ADD COLUMN outer_state TEXT;
ALTER TABLE dhcp_servers ADD COLUMN outer_problem TEXT;
ALTER TABLE dhcp_servers ADD COLUMN outer_rejected TEXT;
ALTER TABLE dhcp_servers ADD COLUMN outer_offered TEXT;
ALTER TABLE dhcp_servers ADD COLUMN outer_offered_at BIGINT;
ALTER TABLE dhcp_servers ADD COLUMN outer_requested BIGINT
