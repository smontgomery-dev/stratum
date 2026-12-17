CREATE TABLE ha_nodes (
    node TEXT PRIMARY KEY,
    role TEXT NOT NULL,
    seen BIGINT NOT NULL,
    since BIGINT NOT NULL,
    detail TEXT
);
CREATE TABLE ha_events (
    stamp BIGINT NOT NULL,
    node TEXT NOT NULL,
    kind TEXT NOT NULL,
    detail TEXT
);
CREATE INDEX ha_events_recent ON ha_events(stamp)
