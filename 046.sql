CREATE TABLE console_relays (id TEXT PRIMARY KEY, tenant TEXT NOT NULL, site TEXT NOT NULL, kind TEXT NOT NULL CHECK(kind IN ('key','session')), request TEXT NOT NULL, token_hash TEXT, claimed_by TEXT, result TEXT, expires BIGINT NOT NULL);
CREATE INDEX console_relays_site ON console_relays(tenant,site,expires);
