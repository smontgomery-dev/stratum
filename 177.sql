-- Lookalike domains (lookalikes.py). lookalike_watch: a client's own domain, watched for the
-- people of one site. lookalike_found: names in public certificate records that imitate it.
-- word: the part that gave it away. hosts: up to five full names seen, as JSON.
-- state: open, handled (looked at), harmless (somebody else's honest name) or ours.
-- first_seen and last_seen: when a certificate was recorded, by the record's own clock.
CREATE TABLE lookalike_watch (
 id TEXT PRIMARY KEY, tenant TEXT NOT NULL, site TEXT NOT NULL, domain TEXT NOT NULL,
 created BIGINT NOT NULL, actor TEXT NOT NULL,
 UNIQUE(tenant,site,domain),
 FOREIGN KEY(tenant,site) REFERENCES sites(tenant,name) ON UPDATE CASCADE ON DELETE CASCADE
);
CREATE TABLE lookalike_found (
 watch TEXT NOT NULL REFERENCES lookalike_watch(id) ON DELETE CASCADE,
 name TEXT NOT NULL, kind TEXT NOT NULL, severity TEXT NOT NULL, word TEXT NOT NULL,
 hosts TEXT NOT NULL, first_seen BIGINT NOT NULL, last_seen BIGINT NOT NULL,
 state TEXT NOT NULL DEFAULT 'open', actor TEXT, decided BIGINT,
 PRIMARY KEY(watch,name)
)
