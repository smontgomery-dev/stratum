-- The connector release (connector_release.version) each DHCP/DNS agent runs, as its
-- site connector saw it in the agent's hello: a release hash, or "installed" for the
-- code of the Windows installer. Sites › DHCP/DNS agents names it by Stratum version.
ALTER TABLE dhcp_servers ADD COLUMN code_version TEXT;
