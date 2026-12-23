-- Ping tests (pings.py, ping_probe.py). An administrator starts one from a site's
-- connector, or from the Stratum server for a site without one (runner ''). replies is
-- a JSON list with one entry per ping: tenths of a millisecond, or null when lost.
CREATE TABLE ping_tests (
 id TEXT PRIMARY KEY,
 tenant TEXT NOT NULL, site TEXT NOT NULL, actor TEXT NOT NULL,
 runner TEXT NOT NULL, connector TEXT,
 device TEXT REFERENCES devices(id) ON DELETE SET NULL,
 name TEXT, address TEXT NOT NULL,
 count INTEGER NOT NULL, size INTEGER NOT NULL,
 state TEXT NOT NULL,
 created BIGINT NOT NULL, started BIGINT, lease_until BIGINT, finished BIGINT,
 replies TEXT NOT NULL DEFAULT '[]', port INTEGER, error TEXT,
 FOREIGN KEY (tenant,site) REFERENCES sites(tenant,name) ON UPDATE CASCADE ON DELETE CASCADE
);
CREATE INDEX ping_tests_site ON ping_tests(tenant,site,created);
CREATE INDEX ping_tests_device ON ping_tests(device);
CREATE UNIQUE INDEX ping_tests_open ON ping_tests(tenant,site,runner) WHERE finished IS NULL
