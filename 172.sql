-- What happened to each site connector (connector_log.py): away, restarted, updated, a
-- problem that began or ended. stamp to until is a period, or one moment without until.
CREATE TABLE connector_log (
 connector TEXT NOT NULL REFERENCES site_connectors(id) ON DELETE CASCADE,
 stamp BIGINT NOT NULL,
 until BIGINT,
 kind TEXT NOT NULL,
 tone TEXT NOT NULL DEFAULT '',
 text TEXT NOT NULL,
 count INTEGER NOT NULL DEFAULT 1
);
CREATE INDEX connector_log_time ON connector_log(connector,stamp)
