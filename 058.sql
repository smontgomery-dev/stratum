CREATE TABLE wireless_insights (
    device TEXT PRIMARY KEY REFERENCES devices(id) ON DELETE CASCADE,
    stamp BIGINT NOT NULL,
    encrypted TEXT NOT NULL
);
