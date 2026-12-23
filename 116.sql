CREATE TABLE connector_listeners (
 connector TEXT PRIMARY KEY REFERENCES site_connectors(id) ON DELETE CASCADE,
 report TEXT NOT NULL,
 heard TEXT NOT NULL DEFAULT '{}',
 updated BIGINT NOT NULL
)
