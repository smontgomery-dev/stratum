-- Threat intelligence (threat_feeds.py, threat_sources.py): one row per indicator and
-- list, so millions of addresses, domains, web addresses, file hashes and TLS
-- fingerprints are matched by the database instead of being held in memory.
-- kind is ip, cidr, domain, url, sha256, sha1, md5, cert or ja3. Downloaded again
-- after a restore, so neither table is mirrored or needed in a backup.
CREATE TABLE threat_indicators (
 kind TEXT NOT NULL, value TEXT NOT NULL, feed TEXT NOT NULL, label TEXT NOT NULL DEFAULT '',
 PRIMARY KEY(kind,value,feed)
);
CREATE INDEX threat_indicators_feed ON threat_indicators(feed);
-- One row per list: when it was last tried and read, what it held and why it failed.
CREATE TABLE threat_sources (
 feed TEXT PRIMARY KEY, fetched BIGINT NOT NULL DEFAULT 0, tried BIGINT NOT NULL DEFAULT 0,
 changed BIGINT NOT NULL DEFAULT 0, digest TEXT NOT NULL DEFAULT '',
 items BIGINT NOT NULL DEFAULT 0, kinds TEXT NOT NULL DEFAULT '{}', error TEXT
);
-- The lists kept as one JSON document each before this table existed.
DELETE FROM threat_intel WHERE name LIKE 'feed:%'
