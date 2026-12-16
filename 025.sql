CREATE TABLE guard_runs (
 plan_id TEXT PRIMARY KEY REFERENCES change_plans(id) ON DELETE CASCADE,
 deadline BIGINT NOT NULL, verify_after BIGINT NOT NULL DEFAULT 0,
 digest TEXT NOT NULL UNIQUE, evidence TEXT, reason TEXT NOT NULL DEFAULT ''
);
CREATE TABLE guard_locks (
 device TEXT PRIMARY KEY REFERENCES devices(id), plan_id TEXT NOT NULL REFERENCES guard_runs(plan_id)
);
CREATE VIEW reserved_devices AS SELECT device FROM vpc_locks UNION ALL SELECT device FROM guard_locks;
CREATE INDEX guard_deadlines ON guard_runs(deadline);
