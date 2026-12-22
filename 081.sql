CREATE TABLE port_jobs (
 id TEXT PRIMARY KEY,
 device TEXT NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
 port TEXT NOT NULL, kind TEXT NOT NULL CHECK(kind IN ('read','apply')),
 state TEXT NOT NULL CHECK(state IN ('queued','sending','done','failed')),
 code TEXT, saved TEXT, actor TEXT NOT NULL, requested BIGINT NOT NULL, finished BIGINT,
 job TEXT NOT NULL DEFAULT '{}', result TEXT,
 seq BIGINT NOT NULL DEFAULT 0
);
CREATE INDEX port_jobs_device ON port_jobs(device,state)
