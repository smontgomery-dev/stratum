-- Weekly reports (reports.py). One schedule per organization. Every report made is a row
-- in reports, and its PDF is kept, encrypted, in report_files. The files are not copied
-- to an onboard fallback database (dbfailover.NOT_MIRRORED).
CREATE TABLE report_schedules (
 tenant TEXT PRIMARY KEY REFERENCES organizations(id) ON DELETE CASCADE,
 enabled SMALLINT NOT NULL DEFAULT 0,
 weekday INTEGER NOT NULL CHECK(weekday BETWEEN 0 AND 6),
 hour INTEGER NOT NULL CHECK(hour BETWEEN 1 AND 23),
 timezone TEXT NOT NULL,
 recipients TEXT NOT NULL DEFAULT '[]',
 due BIGINT NOT NULL,
 updated BIGINT NOT NULL,
 actor TEXT NOT NULL
);
CREATE TABLE reports (
 id TEXT PRIMARY KEY,
 tenant TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
 started BIGINT NOT NULL, ended BIGINT NOT NULL, timezone TEXT NOT NULL,
 created BIGINT NOT NULL, actor TEXT NOT NULL,
 scheduled SMALLINT NOT NULL DEFAULT 0,
 state TEXT NOT NULL CHECK(state IN ('queued','sending','done','failed')),
 attempts INTEGER NOT NULL DEFAULT 0, due BIGINT NOT NULL DEFAULT 0,
 recipients TEXT NOT NULL DEFAULT '[]', emailed BIGINT, problem TEXT,
 summary TEXT, bytes BIGINT
);
CREATE UNIQUE INDEX reports_scheduled ON reports(tenant,ended) WHERE scheduled=1;
CREATE INDEX reports_tenant ON reports(tenant,created);
CREATE INDEX reports_waiting ON reports(due) WHERE state IN ('queued','sending');
CREATE TABLE report_files (
 report TEXT PRIMARY KEY REFERENCES reports(id) ON DELETE CASCADE,
 content TEXT NOT NULL
)
