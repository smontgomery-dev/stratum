ALTER TABLE sites ADD COLUMN timezone TEXT NOT NULL DEFAULT '';
CREATE TABLE device_clocks (
 device TEXT PRIMARY KEY REFERENCES devices(id) ON DELETE CASCADE,
 requested BIGINT NOT NULL DEFAULT 0, checked BIGINT, report TEXT
);
CREATE TABLE reboot_schedules (
 id TEXT PRIMARY KEY, tenant TEXT NOT NULL, site TEXT NOT NULL,
 device TEXT NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
 at BIGINT NOT NULL, timezone TEXT NOT NULL, local_time TEXT NOT NULL,
 save_first SMALLINT NOT NULL DEFAULT 0, reason TEXT NOT NULL,
 actor TEXT NOT NULL, created BIGINT NOT NULL, state TEXT NOT NULL,
 sent BIGINT, finished BIGINT, outcome TEXT, clock TEXT, cancelled_by TEXT
);
CREATE INDEX reboot_schedules_due ON reboot_schedules(state,at);
CREATE INDEX reboot_schedules_device ON reboot_schedules(device,created);
CREATE TABLE firmware_images (
 id TEXT PRIMARY KEY, tenant TEXT NOT NULL, filename TEXT NOT NULL,
 size BIGINT NOT NULL, sha256 TEXT NOT NULL, md5 TEXT NOT NULL, sha512 TEXT NOT NULL,
 family TEXT NOT NULL, version TEXT NOT NULL, actor TEXT NOT NULL, stamp BIGINT NOT NULL,
 published TEXT NOT NULL DEFAULT ''
);
CREATE INDEX firmware_images_tenant ON firmware_images(tenant,stamp);
CREATE TABLE firmware_jobs (
 id TEXT PRIMARY KEY, tenant TEXT NOT NULL, site TEXT NOT NULL,
 device TEXT NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
 image TEXT NOT NULL REFERENCES firmware_images(id),
 at BIGINT NOT NULL, timezone TEXT NOT NULL, local_time TEXT NOT NULL,
 abort_minutes INTEGER NOT NULL, actor TEXT NOT NULL, created BIGINT NOT NULL,
 state TEXT NOT NULL, step TEXT NOT NULL DEFAULT '', progress INTEGER NOT NULL DEFAULT 0,
 detail TEXT NOT NULL DEFAULT '', from_version TEXT NOT NULL DEFAULT '',
 lease TEXT, until_at BIGINT NOT NULL DEFAULT 0, remote_owner TEXT,
 staged BIGINT, activated BIGINT, finished BIGINT, cancelled_by TEXT, log TEXT NOT NULL DEFAULT '[]'
);
CREATE INDEX firmware_jobs_queue ON firmware_jobs(state,until_at);
CREATE INDEX firmware_jobs_device ON firmware_jobs(device,created)
