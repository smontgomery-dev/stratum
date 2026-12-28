-- DNS blocking: a site's connector answers DNS without the names on the threat lists
-- (dns_block.py at the site, dns_blocking.py here).
-- dns_sites: where it is on, who answers the other names (forward) and which DNS server
-- of the site has which of its own domains (zones), both as JSON.
CREATE TABLE dns_sites (
 tenant TEXT NOT NULL, site TEXT NOT NULL, enabled SMALLINT NOT NULL DEFAULT 0,
 forward TEXT NOT NULL, zones TEXT NOT NULL, changed BIGINT NOT NULL, actor TEXT NOT NULL,
 PRIMARY KEY(tenant,site),
 FOREIGN KEY(tenant,site) REFERENCES sites(tenant,name) ON UPDATE CASCADE ON DELETE CASCADE
);
-- What each connector last said about it. batch: the last report that was counted.
-- worked: when it last answered questions.
CREATE TABLE dns_status (
 connector TEXT PRIMARY KEY REFERENCES site_connectors(id) ON DELETE CASCADE,
 status TEXT NOT NULL, batch TEXT, worked BIGINT, updated BIGINT NOT NULL
);
-- Blocked lookups per hour, client and name. listed: the name on the list that covers it.
-- via: the name it leads to, when only that one is listed. lists: which lists, as JSON.
CREATE TABLE dns_blocked (
 tenant TEXT NOT NULL, site TEXT NOT NULL, bucket BIGINT NOT NULL,
 client TEXT NOT NULL, name TEXT NOT NULL, mac TEXT, listed TEXT NOT NULL,
 via TEXT NOT NULL DEFAULT '', severity TEXT NOT NULL, lists TEXT NOT NULL,
 hits BIGINT NOT NULL, first_seen BIGINT NOT NULL, last_seen BIGINT NOT NULL,
 PRIMARY KEY(tenant,site,bucket,client,name),
 FOREIGN KEY(tenant,site) REFERENCES sites(tenant,name) ON UPDATE CASCADE ON DELETE CASCADE
);
CREATE INDEX dns_blocked_seen ON dns_blocked(last_seen);
-- All questions per hour, as numbers only.
CREATE TABLE dns_counts (
 tenant TEXT NOT NULL, site TEXT NOT NULL, bucket BIGINT NOT NULL,
 queries BIGINT NOT NULL, blocked BIGINT NOT NULL, failed BIGINT NOT NULL,
 PRIMARY KEY(tenant,site,bucket),
 FOREIGN KEY(tenant,site) REFERENCES sites(tenant,name) ON UPDATE CASCADE ON DELETE CASCADE
)
