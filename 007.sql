CREATE TABLE routing_views (
    device TEXT PRIMARY KEY REFERENCES devices(id) ON DELETE CASCADE,
    stamp BIGINT NOT NULL,
    current_view TEXT NOT NULL,
    previous_view TEXT,
    previous_stamp BIGINT
);

CREATE TABLE console_sessions (
    device TEXT PRIMARY KEY REFERENCES devices(id) ON DELETE CASCADE,
    ticket TEXT NOT NULL UNIQUE,
    session_hash TEXT NOT NULL,
    tenant TEXT NOT NULL,
    site TEXT NOT NULL,
    actor TEXT NOT NULL,
    grant_hash TEXT NOT NULL,
    expires BIGINT NOT NULL,
    connected INTEGER NOT NULL DEFAULT 0
);
