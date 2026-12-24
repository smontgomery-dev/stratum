-- Security > Decrypted traffic (decrypted.py, Observer in packet_probe.py). A firewall
-- sends a decrypted copy of traffic to a network card of a site connector. Kept are
-- sums per client and site, and findings. Never addresses of pages, headers or contents.
-- decrypted_sites: where it is read and what the connector last said about it. heard is
-- when the copy last held connections.
CREATE TABLE decrypted_sites (
 tenant TEXT NOT NULL, site TEXT NOT NULL, enabled SMALLINT NOT NULL DEFAULT 0,
 connector TEXT NOT NULL, interface TEXT NOT NULL,
 changed BIGINT NOT NULL, actor TEXT NOT NULL,
 status TEXT, updated BIGINT, heard BIGINT, last_batch TEXT,
 PRIMARY KEY(tenant,site),
 FOREIGN KEY(tenant,site) REFERENCES sites(tenant,name) ON UPDATE CASCADE ON DELETE CASCADE
);
-- One row per client, site name and port for each 10 minutes. No client: the sum of the
-- smaller ones. kind other: decrypted, but not a web request.
CREATE TABLE decrypted_usage (
 tenant TEXT NOT NULL, site TEXT NOT NULL, bucket BIGINT NOT NULL,
 client TEXT NOT NULL, host TEXT NOT NULL, port INTEGER NOT NULL, kind TEXT NOT NULL,
 requests BIGINT NOT NULL, sent BIGINT NOT NULL, received BIGINT NOT NULL, errors BIGINT NOT NULL,
 PRIMARY KEY(tenant,site,bucket,client,host,port,kind),
 FOREIGN KEY(tenant,site) REFERENCES sites(tenant,name) ON UPDATE CASCADE ON DELETE CASCADE
);
CREATE INDEX decrypted_usage_age ON decrypted_usage(bucket);
CREATE TABLE decrypted_findings (
 tenant TEXT NOT NULL, site TEXT NOT NULL, kind TEXT NOT NULL,
 client TEXT NOT NULL, host TEXT NOT NULL, detail TEXT NOT NULL,
 first_seen BIGINT NOT NULL, last_seen BIGINT NOT NULL, hits BIGINT NOT NULL,
 PRIMARY KEY(tenant,site,kind,client,host,detail),
 FOREIGN KEY(tenant,site) REFERENCES sites(tenant,name) ON UPDATE CASCADE ON DELETE CASCADE
);
CREATE INDEX decrypted_findings_age ON decrypted_findings(last_seen)
