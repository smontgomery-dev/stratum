ALTER TABLE users ADD COLUMN mfa_secret TEXT;
ALTER TABLE users ADD COLUMN mfa_pending TEXT;
ALTER TABLE users ADD COLUMN mfa_step BIGINT;
ALTER TABLE users ADD COLUMN mfa_recovery TEXT;
ALTER TABLE sessions ADD COLUMN created BIGINT;
ALTER TABLE sessions ADD COLUMN seen BIGINT;
CREATE TABLE setup_sessions (token TEXT PRIMARY KEY, owner TEXT NOT NULL REFERENCES users(name) ON DELETE CASCADE, expires BIGINT NOT NULL);
CREATE TABLE auth_failures (subject TEXT NOT NULL, stamp BIGINT NOT NULL);
CREATE INDEX auth_failures_subject ON auth_failures(subject, stamp)
