-- Stratum Deception: what single visits to a decoy looked like (decoys.py, decoy.py).
-- did, tool: words from fixed lists. computer, system: what the visitor's program says
-- about itself. account: of a Windows sign-in. What was typed or asked for is never known.
CREATE TABLE decoy_visits (
 id TEXT PRIMARY KEY, tenant TEXT NOT NULL, site TEXT NOT NULL,
 source TEXT NOT NULL, service TEXT NOT NULL, connector TEXT NOT NULL,
 at BIGINT NOT NULL, seconds INTEGER NOT NULL, answered SMALLINT NOT NULL,
 silent SMALLINT NOT NULL, signins INTEGER NOT NULL, account TEXT,
 did TEXT NOT NULL, tool TEXT, computer TEXT, system TEXT,
 FOREIGN KEY(tenant,site) REFERENCES sites(tenant,name) ON UPDATE CASCADE ON DELETE CASCADE
);
CREATE INDEX decoy_visits_source ON decoy_visits(tenant,site,source,at);
CREATE INDEX decoy_visits_age ON decoy_visits(at)
