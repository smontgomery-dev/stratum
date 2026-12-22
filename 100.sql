CREATE TABLE firmware_rollouts (
 id TEXT PRIMARY KEY, tenant TEXT NOT NULL, site TEXT NOT NULL,
 kind TEXT NOT NULL DEFAULT 'upgrade', source TEXT,
 version TEXT NOT NULL, filename TEXT NOT NULL,
 at BIGINT NOT NULL, timezone TEXT NOT NULL, local_time TEXT NOT NULL,
 window_minutes INTEGER NOT NULL, soak_minutes INTEGER NOT NULL, abort_minutes INTEGER NOT NULL,
 actor TEXT NOT NULL, created BIGINT NOT NULL, state TEXT NOT NULL,
 wave INTEGER NOT NULL DEFAULT 0, detail TEXT NOT NULL DEFAULT '',
 ticked BIGINT NOT NULL DEFAULT 0, finished BIGINT, log TEXT NOT NULL DEFAULT '[]',
 FOREIGN KEY(tenant,site) REFERENCES sites(tenant,name) ON UPDATE CASCADE ON DELETE CASCADE
);
CREATE INDEX firmware_rollouts_site ON firmware_rollouts(tenant,site,created);
CREATE INDEX firmware_rollouts_state ON firmware_rollouts(state);
ALTER TABLE firmware_jobs ADD COLUMN rollout TEXT;
ALTER TABLE firmware_jobs ADD COLUMN wave INTEGER NOT NULL DEFAULT 0;
ALTER TABLE firmware_jobs ADD COLUMN released INTEGER NOT NULL DEFAULT 1;
ALTER TABLE firmware_jobs ADD COLUMN acked INTEGER NOT NULL DEFAULT 0;
ALTER TABLE firmware_jobs ADD COLUMN baseline TEXT;
ALTER TABLE firmware_jobs ADD COLUMN fault TEXT;
ALTER TABLE firmware_jobs ADD COLUMN up_at BIGINT;
CREATE INDEX firmware_jobs_rollout ON firmware_jobs(rollout)
