-- Internet speed tests of a site (speedtests.py), run by its connector or, without
-- one, by the server. result and progress are JSON with checked numbers only.
CREATE TABLE speed_tests (
 id TEXT PRIMARY KEY,
 tenant TEXT NOT NULL, site TEXT NOT NULL, actor TEXT NOT NULL,
 light SMALLINT NOT NULL DEFAULT 0,
 state TEXT NOT NULL,
 runner TEXT NOT NULL, connector TEXT, remote_owner TEXT,
 created BIGINT NOT NULL, started BIGINT, lease_until BIGINT, finished BIGINT,
 progress TEXT, result TEXT, error TEXT,
 FOREIGN KEY (tenant,site) REFERENCES sites(tenant,name) ON UPDATE CASCADE ON DELETE CASCADE
);
CREATE INDEX speed_tests_site ON speed_tests(tenant,site,created);
CREATE UNIQUE INDEX speed_tests_open ON speed_tests(tenant,site) WHERE finished IS NULL
