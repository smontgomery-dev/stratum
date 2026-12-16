ALTER TABLE app_events ADD COLUMN event_id INTEGER;
CREATE INDEX app_events_id ON app_events(event_id,stamp);
CREATE TABLE log_settings (
 name TEXT PRIMARY KEY, config TEXT NOT NULL, secret TEXT, updated BIGINT NOT NULL
)
