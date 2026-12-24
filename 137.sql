-- Security, Intrusion detection (intrusion.py).
-- The detection rules every site uses, downloaded once a day. One row.
CREATE TABLE intrusion_rules(
  id INTEGER PRIMARY KEY, sha256 TEXT, size INTEGER, count INTEGER, body TEXT,
  changed INTEGER, checked INTEGER, claimed INTEGER, error TEXT);
-- worked: when the engine last proved that it detects. why: what it says since then.
CREATE TABLE intrusion_sites(
  tenant TEXT NOT NULL, site TEXT NOT NULL, enabled INTEGER NOT NULL DEFAULT 0,
  changed INTEGER NOT NULL, actor TEXT NOT NULL, worked INTEGER, why TEXT,
  PRIMARY KEY(tenant,site));
-- Times without detection, so that a quiet page is not read as a quiet network.
CREATE TABLE intrusion_gaps(
  tenant TEXT NOT NULL, site TEXT NOT NULL, began INTEGER NOT NULL, ended INTEGER NOT NULL,
  why TEXT NOT NULL, PRIMARY KEY(tenant,site,began));
-- An organization's own rules. sid is unique in the installation.
CREATE TABLE intrusion_custom(
  sid INTEGER PRIMARY KEY, tenant TEXT NOT NULL, name TEXT NOT NULL, body TEXT NOT NULL,
  severity TEXT NOT NULL, enabled INTEGER NOT NULL DEFAULT 1, changed INTEGER NOT NULL,
  actor TEXT NOT NULL);
CREATE INDEX intrusion_custom_tenant ON intrusion_custom(tenant);
-- Matches, added up per rule, client and site name. Never the content that matched.
CREATE TABLE intrusion_matches(
  tenant TEXT NOT NULL, site TEXT NOT NULL, sid INTEGER NOT NULL, client TEXT NOT NULL,
  host TEXT NOT NULL, port INTEGER NOT NULL, name TEXT NOT NULL, severity TEXT NOT NULL,
  first_seen INTEGER NOT NULL, last_seen INTEGER NOT NULL, hits INTEGER NOT NULL,
  PRIMARY KEY(tenant,site,sid,client,host,port));
CREATE INDEX intrusion_matches_seen ON intrusion_matches(last_seen);
-- Rules a person does not want to hear about. An empty site or client means all.
CREATE TABLE intrusion_ignored(
  id TEXT PRIMARY KEY, tenant TEXT NOT NULL, sid INTEGER NOT NULL, site TEXT NOT NULL,
  client TEXT NOT NULL, name TEXT NOT NULL, note TEXT NOT NULL, created INTEGER NOT NULL,
  actor TEXT NOT NULL, UNIQUE(tenant,sid,site,client));
