-- Synthetic checks run by site connectors (synthetics.py, synthetic_probe.py).
-- Times in tenths of a millisecond. "slow" is a time in milliseconds, or for a voice
-- check the lowest good call quality times ten.
CREATE TABLE synthetic_checks (
 id TEXT PRIMARY KEY,
 tenant TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
 name TEXT NOT NULL,
 kind TEXT NOT NULL CHECK(kind IN ('dns','http','saas','voice')),
 spec TEXT NOT NULL,
 every INTEGER NOT NULL,
 slow INTEGER NOT NULL DEFAULT 0,
 enabled SMALLINT NOT NULL DEFAULT 1,
 everywhere SMALLINT NOT NULL DEFAULT 0,
 asked BIGINT NOT NULL DEFAULT 0,
 created BIGINT NOT NULL,
 creator TEXT NOT NULL
);
CREATE INDEX synthetic_checks_tenant ON synthetic_checks(tenant);
CREATE TABLE synthetic_sites (
 check_id TEXT NOT NULL REFERENCES synthetic_checks(id) ON DELETE CASCADE,
 tenant TEXT NOT NULL, site TEXT NOT NULL,
 PRIMARY KEY(check_id,site),
 FOREIGN KEY(tenant,site) REFERENCES sites(tenant,name) ON UPDATE CASCADE ON DELETE CASCADE
);
CREATE TABLE synthetic_state (
 check_id TEXT NOT NULL REFERENCES synthetic_checks(id) ON DELETE CASCADE,
 tenant TEXT NOT NULL, site TEXT NOT NULL,
 at BIGINT NOT NULL, state TEXT NOT NULL, since BIGINT NOT NULL,
 fails INTEGER NOT NULL DEFAULT 0, slows INTEGER NOT NULL DEFAULT 0,
 ms BIGINT, quality INTEGER, code TEXT NOT NULL DEFAULT '', detail TEXT NOT NULL DEFAULT '{}',
 PRIMARY KEY(check_id,site),
 FOREIGN KEY(tenant,site) REFERENCES sites(tenant,name) ON UPDATE CASCADE ON DELETE CASCADE
);
CREATE TABLE synthetic_results (
 check_id TEXT NOT NULL REFERENCES synthetic_checks(id) ON DELETE CASCADE,
 tenant TEXT NOT NULL, site TEXT NOT NULL, at BIGINT NOT NULL,
 state TEXT NOT NULL, ms BIGINT, quality INTEGER,
 code TEXT NOT NULL DEFAULT '', detail TEXT NOT NULL DEFAULT '{}',
 PRIMARY KEY(check_id,site,at),
 FOREIGN KEY(tenant,site) REFERENCES sites(tenant,name) ON UPDATE CASCADE ON DELETE CASCADE
);
CREATE INDEX synthetic_results_at ON synthetic_results(at);
CREATE TABLE synthetic_hours (
 check_id TEXT NOT NULL REFERENCES synthetic_checks(id) ON DELETE CASCADE,
 tenant TEXT NOT NULL, site TEXT NOT NULL, bucket BIGINT NOT NULL,
 runs BIGINT NOT NULL DEFAULT 0, failed BIGINT NOT NULL DEFAULT 0, slow BIGINT NOT NULL DEFAULT 0,
 ms_sum BIGINT NOT NULL DEFAULT 0, ms_count BIGINT NOT NULL DEFAULT 0, ms_high BIGINT NOT NULL DEFAULT 0,
 quality_sum BIGINT NOT NULL DEFAULT 0, quality_count BIGINT NOT NULL DEFAULT 0,
 PRIMARY KEY(check_id,site,bucket),
 FOREIGN KEY(tenant,site) REFERENCES sites(tenant,name) ON UPDATE CASCADE ON DELETE CASCADE
);
CREATE INDEX synthetic_hours_bucket ON synthetic_hours(bucket)
