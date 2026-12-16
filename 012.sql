CREATE TABLE wired_reports (
    device TEXT PRIMARY KEY REFERENCES devices(id) ON DELETE CASCADE,
    stamp BIGINT NOT NULL,
    expires BIGINT NOT NULL,
    encrypted TEXT NOT NULL
);
