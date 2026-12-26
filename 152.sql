ALTER TABLE site_connectors ADD COLUMN claim_code TEXT;
CREATE INDEX site_connectors_claim ON site_connectors(claim_code);
CREATE TABLE box_status(
 connector TEXT PRIMARY KEY REFERENCES site_connectors(id) ON DELETE CASCADE,
 updated BIGINT NOT NULL,
 reported BIGINT,
 facts TEXT NOT NULL DEFAULT '{}',
 held TEXT NOT NULL DEFAULT '[]',
 recovery TEXT,
 recovery_digest TEXT,
 recovery_at BIGINT
);
CREATE TABLE box_events(
 connector TEXT NOT NULL REFERENCES site_connectors(id) ON DELETE CASCADE,
 id TEXT NOT NULL,
 stamp BIGINT NOT NULL,
 received BIGINT NOT NULL,
 kind TEXT NOT NULL,
 detail TEXT NOT NULL DEFAULT '',
 acknowledged BIGINT,
 acknowledged_by TEXT,
 PRIMARY KEY(connector,id)
);
CREATE INDEX box_events_open ON box_events(connector,acknowledged,stamp)
