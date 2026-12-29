-- The page a Stratum Relay serves to its own site on TCP 447 (connector_web.py, and
-- feed_serve.Page at the site). enabled: an administrator can turn it off for one relay.
-- seed: what the relay's own sign-in is made from, encrypted with the installation key.
-- Its password changes every 12 hours, and generation makes all of them new at once. The
-- relay only ever gets fingerprints of the passwords. report, reported: what the relay
-- last said about its page. have: the last event of the page that is stored here.
CREATE TABLE connector_web (
 connector TEXT PRIMARY KEY REFERENCES site_connectors(id) ON DELETE CASCADE,
 enabled SMALLINT NOT NULL DEFAULT 1, seed TEXT NOT NULL,
 generation BIGINT NOT NULL DEFAULT 0, report TEXT, reported BIGINT,
 have BIGINT NOT NULL DEFAULT 0, revealed BIGINT, revealed_by TEXT
);
-- An administrator signed in at Stratum and said yes to a sign-in at a relay's page.
-- request: what the relay's page asked with. code: the fingerprint of the code the
-- administrator's browser carries back to the relay. Both count for two minutes, once.
CREATE TABLE connector_web_grants (
 request TEXT PRIMARY KEY,
 connector TEXT NOT NULL REFERENCES site_connectors(id) ON DELETE CASCADE,
 code TEXT NOT NULL, username TEXT NOT NULL, created BIGINT NOT NULL
);
CREATE INDEX connector_web_grants_of ON connector_web_grants(connector,created)
