-- Once-a-second pings of each site's internet connection (site_probe.py, wan_quality.py)
-- and who provides it (isp.py). Latency and jitter in tenths of a millisecond. A row
-- of site_pings covers 10 seconds and site_ping_history adds them up per 5 minutes.
CREATE TABLE site_probes (
 tenant TEXT NOT NULL, site TEXT NOT NULL,
 enabled SMALLINT NOT NULL DEFAULT 1, every INTEGER NOT NULL DEFAULT 1,
 targets TEXT NOT NULL DEFAULT '', here SMALLINT NOT NULL DEFAULT 0,
 PRIMARY KEY (tenant,site),
 FOREIGN KEY (tenant,site) REFERENCES sites(tenant,name) ON UPDATE CASCADE ON DELETE CASCADE
);
CREATE TABLE site_pings (
 tenant TEXT NOT NULL, site TEXT NOT NULL, at BIGINT NOT NULL,
 seconds INTEGER NOT NULL, down INTEGER NOT NULL,
 sent INTEGER NOT NULL, lost INTEGER NOT NULL,
 latency BIGINT, low BIGINT, high BIGINT, jitter BIGINT,
 source TEXT NOT NULL, targets TEXT NOT NULL,
 PRIMARY KEY (tenant,site,at),
 FOREIGN KEY (tenant,site) REFERENCES sites(tenant,name) ON UPDATE CASCADE ON DELETE CASCADE
);
CREATE INDEX site_pings_at ON site_pings(at);
CREATE TABLE site_ping_history (
 tenant TEXT NOT NULL, site TEXT NOT NULL, bucket BIGINT NOT NULL,
 seconds BIGINT NOT NULL DEFAULT 0, down BIGINT NOT NULL DEFAULT 0,
 sent BIGINT NOT NULL DEFAULT 0, lost BIGINT NOT NULL DEFAULT 0,
 latency_sum BIGINT NOT NULL DEFAULT 0, latency_count BIGINT NOT NULL DEFAULT 0, high BIGINT NOT NULL DEFAULT 0,
 jitter_sum BIGINT NOT NULL DEFAULT 0, jitter_count BIGINT NOT NULL DEFAULT 0,
 PRIMARY KEY (tenant,site,bucket),
 FOREIGN KEY (tenant,site) REFERENCES sites(tenant,name) ON UPDATE CASCADE ON DELETE CASCADE
);
CREATE INDEX site_ping_history_bucket ON site_ping_history(bucket);
CREATE TABLE site_outages (
 tenant TEXT NOT NULL, site TEXT NOT NULL, started BIGINT NOT NULL, ended BIGINT NOT NULL,
 gateway TEXT NOT NULL DEFAULT '',
 PRIMARY KEY (tenant,site,started),
 FOREIGN KEY (tenant,site) REFERENCES sites(tenant,name) ON UPDATE CASCADE ON DELETE CASCADE
);
CREATE TABLE site_isp (
 tenant TEXT NOT NULL, site TEXT NOT NULL, address TEXT NOT NULL,
 source TEXT NOT NULL, first_seen BIGINT NOT NULL, last_seen BIGINT NOT NULL,
 resolved BIGINT NOT NULL DEFAULT 0, asn BIGINT, name TEXT, country TEXT, range_start TEXT, range_end TEXT,
 PRIMARY KEY (tenant,site,address),
 FOREIGN KEY (tenant,site) REFERENCES sites(tenant,name) ON UPDATE CASCADE ON DELETE CASCADE
)
