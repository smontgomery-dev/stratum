-- Staged updates (connector_rollout.py). Sites whose remote_sites.updates is 'test' take a
-- new release first. The others follow after this many hours without a problem there.
ALTER TABLE organizations ADD COLUMN rollout_hours INTEGER NOT NULL DEFAULT 24;
-- Since when a computer runs what it reports. NULL: since before this was kept.
ALTER TABLE site_connectors ADD COLUMN code_since BIGINT;
ALTER TABLE site_connectors ADD COLUMN outer_since BIGINT;
ALTER TABLE dhcp_servers ADD COLUMN outer_since BIGINT;
-- What was decided about one release: open for every site, or held back.
CREATE TABLE connector_rollouts (
 tenant TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
 part TEXT NOT NULL,
 version TEXT NOT NULL,
 state TEXT NOT NULL,
 decided BIGINT NOT NULL,
 actor TEXT,
 PRIMARY KEY(tenant,part,version)
)
