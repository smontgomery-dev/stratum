CREATE TABLE automations (
 id TEXT PRIMARY KEY,
 tenant TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
 name TEXT NOT NULL,
 category TEXT NOT NULL DEFAULT '',
 status TEXT NOT NULL DEFAULT 'disabled' CHECK(status IN ('disabled','enabled','suspended','archived')),
 sites TEXT NOT NULL DEFAULT '[]',
 trigger_type TEXT NOT NULL,
 definition TEXT NOT NULL,
 template TEXT,
 version INTEGER NOT NULL DEFAULT 1,
 owner TEXT NOT NULL,
 created BIGINT NOT NULL,
 updated BIGINT NOT NULL,
 enabled_at BIGINT,
 next_run BIGINT,
 last_run BIGINT,
 last_state TEXT,
 problem TEXT
);
CREATE INDEX automations_tenant ON automations(tenant,status);
CREATE INDEX automations_due ON automations(status,next_run);
CREATE TABLE automation_versions (
 automation TEXT NOT NULL REFERENCES automations(id) ON DELETE CASCADE,
 version INTEGER NOT NULL,
 definition TEXT NOT NULL,
 author TEXT NOT NULL,
 stamp BIGINT NOT NULL,
 PRIMARY KEY(automation,version)
);
CREATE TABLE automation_state (
 automation TEXT NOT NULL REFERENCES automations(id) ON DELETE CASCADE,
 subject TEXT NOT NULL,
 site TEXT,
 since BIGINT NOT NULL,
 seen BIGINT NOT NULL,
 fired BIGINT,
 run TEXT,
 value TEXT,
 PRIMARY KEY(automation,subject)
);
CREATE TABLE automation_runs (
 id TEXT PRIMARY KEY,
 automation TEXT NOT NULL REFERENCES automations(id) ON DELETE CASCADE,
 tenant TEXT NOT NULL,
 site TEXT,
 version INTEGER NOT NULL,
 event_key TEXT NOT NULL,
 kind TEXT NOT NULL CHECK(kind IN ('event','schedule','manual','recovery','simulation','retry')),
 state TEXT NOT NULL CHECK(state IN ('queued','running','waiting','succeeded','failed','skipped','cancelled','blocked')),
 trigger_text TEXT NOT NULL,
 actor TEXT NOT NULL,
 created BIGINT NOT NULL,
 started BIGINT,
 finished BIGINT,
 due BIGINT NOT NULL DEFAULT 0,
 lease TEXT,
 lease_until BIGINT NOT NULL DEFAULT 0,
 attempts INTEGER NOT NULL DEFAULT 0,
 step INTEGER NOT NULL DEFAULT 0,
 plan TEXT NOT NULL,
 context TEXT NOT NULL,
 branch TEXT,
 result TEXT,
 error TEXT,
 devices TEXT NOT NULL DEFAULT '[]',
 saved_minutes INTEGER NOT NULL DEFAULT 0
);
CREATE UNIQUE INDEX automation_runs_event ON automation_runs(automation,event_key);
CREATE INDEX automation_runs_queue ON automation_runs(state,due);
CREATE INDEX automation_runs_tenant ON automation_runs(tenant,created);
CREATE TABLE automation_steps (
 run TEXT NOT NULL REFERENCES automation_runs(id) ON DELETE CASCADE,
 seq INTEGER NOT NULL,
 section TEXT NOT NULL,
 action TEXT NOT NULL,
 label TEXT NOT NULL,
 state TEXT NOT NULL CHECK(state IN ('pending','running','waiting','done','failed','skipped','simulated','cancelled')),
 started BIGINT,
 finished BIGINT,
 attempts INTEGER NOT NULL DEFAULT 0,
 detail TEXT,
 PRIMARY KEY(run,seq)
);
CREATE TABLE automation_destinations (
 id TEXT PRIMARY KEY,
 tenant TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
 name TEXT NOT NULL,
 kind TEXT NOT NULL CHECK(kind IN ('email','teams','webhook')),
 secret TEXT NOT NULL,
 hint TEXT NOT NULL,
 creator TEXT NOT NULL,
 created BIGINT NOT NULL,
 delivered BIGINT,
 failed BIGINT,
 problem TEXT,
 UNIQUE(tenant,name)
);
CREATE TABLE automation_outbox (
 id TEXT PRIMARY KEY,
 run TEXT,
 tenant TEXT NOT NULL,
 destination TEXT NOT NULL,
 subject TEXT NOT NULL,
 body TEXT NOT NULL,
 stamp BIGINT NOT NULL,
 outcome TEXT NOT NULL CHECK(outcome IN ('queued','sent','failed','cancelled')),
 attempts INTEGER NOT NULL DEFAULT 0,
 due BIGINT NOT NULL DEFAULT 0,
 problem TEXT
);
CREATE INDEX automation_outbox_queue ON automation_outbox(outcome,due);
CREATE TABLE automation_incidents (
 id TEXT PRIMARY KEY,
 tenant TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
 site TEXT,
 automation TEXT,
 run TEXT,
 parent TEXT,
 subject TEXT NOT NULL,
 kind TEXT NOT NULL,
 title TEXT NOT NULL,
 severity TEXT NOT NULL CHECK(severity IN ('critical','major','minor')),
 state TEXT NOT NULL CHECK(state IN ('open','resolved')),
 opened BIGINT NOT NULL,
 resolved BIGINT,
 detail TEXT NOT NULL DEFAULT '{}'
);
CREATE INDEX automation_incidents_open ON automation_incidents(tenant,state,site);
CREATE TABLE automation_locks (
 resource TEXT PRIMARY KEY,
 run TEXT NOT NULL,
 until_at BIGINT NOT NULL
);
CREATE TABLE automation_settings (
 tenant TEXT NOT NULL,
 name TEXT NOT NULL,
 value TEXT NOT NULL,
 PRIMARY KEY(tenant,name)
)
