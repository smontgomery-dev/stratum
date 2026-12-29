-- Secret addresses from which the firewall of a site reads Stratum Flare's list straight
-- from this server (flare_link.py), for a site without a Stratum Relay. Only a checksum
-- of the secret is kept. read_at, reader, reads: the last time, from where, how often.
CREATE TABLE flare_links (
 tenant TEXT NOT NULL, site TEXT NOT NULL, secret TEXT NOT NULL UNIQUE,
 created BIGINT NOT NULL, actor TEXT NOT NULL,
 read_at BIGINT, reader TEXT, reads BIGINT NOT NULL DEFAULT 0,
 PRIMARY KEY(tenant,site),
 FOREIGN KEY(tenant,site) REFERENCES sites(tenant,name) ON UPDATE CASCADE ON DELETE CASCADE
)
