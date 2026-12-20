CREATE TABLE cluster_members (
    node TEXT PRIMARY KEY,
    address TEXT NOT NULL,
    port INTEGER NOT NULL,
    joined BIGINT NOT NULL,
    removed BIGINT,
    actor TEXT NOT NULL DEFAULT ''
);
CREATE TABLE cluster_joins (
    id TEXT PRIMARY KEY,
    secret TEXT NOT NULL,
    created BIGINT NOT NULL,
    expires BIGINT NOT NULL,
    actor TEXT NOT NULL,
    used BIGINT,
    used_by TEXT
);
CREATE TABLE cluster_upgrade (
    id INTEGER PRIMARY KEY CHECK(id=1),
    node TEXT,
    until BIGINT NOT NULL
);
INSERT INTO cluster_upgrade(id,until) VALUES(1,0);
ALTER TABLE console_relays ADD COLUMN origin TEXT
