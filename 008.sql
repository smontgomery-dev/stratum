CREATE TABLE connection_checks (
    id TEXT PRIMARY KEY,
    actor TEXT NOT NULL UNIQUE,
    collector TEXT NOT NULL,
    expires BIGINT NOT NULL,
    request_body TEXT,
    result TEXT
);
CREATE INDEX pending_checks ON connection_checks(collector,expires);
CREATE INDEX check_frequency ON audit(actor,action,stamp);
