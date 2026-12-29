-- Meraki MX firewalls whose outbound rules hold Stratum Flare's list (flare_meraki.py).
-- An MX cannot read a list, so an administrator lets Stratum keep the rules up to date.
-- secret: a Dashboard API key that may write, when the stored one may only read.
-- sum: which addresses the rules have. stopped: somebody deleted the rules in the dashboard.
CREATE TABLE flare_meraki (
 device TEXT PRIMARY KEY REFERENCES devices(id) ON DELETE CASCADE,
 tenant TEXT NOT NULL, created BIGINT NOT NULL, actor TEXT NOT NULL,
 secret TEXT, sum TEXT NOT NULL, items BIGINT NOT NULL, written BIGINT NOT NULL,
 tried BIGINT NOT NULL, error TEXT, stopped SMALLINT NOT NULL DEFAULT 0
)
