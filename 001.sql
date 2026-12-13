CREATE TABLE users (name TEXT PRIMARY KEY, digest TEXT NOT NULL, role TEXT NOT NULL CHECK(role IN ('admin','viewer')));
CREATE TABLE sessions (token TEXT PRIMARY KEY, owner TEXT REFERENCES users(name), expires BIGINT NOT NULL);
CREATE TABLE devices (id TEXT PRIMARY KEY, name TEXT UNIQUE NOT NULL, address TEXT UNIQUE NOT NULL, site TEXT NOT NULL, secret TEXT NOT NULL, due BIGINT DEFAULT 0, lease TEXT, until_at BIGINT DEFAULT 0, latest TEXT);
CREATE TABLE samples (device TEXT REFERENCES devices(id), stamp BIGINT NOT NULL, payload TEXT NOT NULL);
CREATE INDEX timeline ON samples(device,stamp);
CREATE TABLE audit (stamp BIGINT NOT NULL, actor TEXT NOT NULL, action TEXT NOT NULL, subject TEXT NOT NULL);
