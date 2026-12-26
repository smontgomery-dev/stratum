-- Staying signed in on a device, and passkeys (signin.py).
-- kept: the person chose to stay signed in. verified: when they last proved who they
-- are, or NULL while a kept session waits for that before it may change anything.
ALTER TABLE sessions ADD COLUMN kept SMALLINT NOT NULL DEFAULT 0;
ALTER TABLE sessions ADD COLUMN verified BIGINT;
ALTER TABLE sessions ADD COLUMN label TEXT;
-- The sign-in a phone was last used with, so signing that device out stops its alerts.
ALTER TABLE push_phones ADD COLUMN session TEXT;
-- When the identity provider last confirmed an account from single sign-on.
ALTER TABLE users ADD COLUMN sso_checked BIGINT;
ALTER TABLE users ADD COLUMN passkey_handle TEXT;
CREATE TABLE signin_settings (
 name TEXT PRIMARY KEY, value BIGINT NOT NULL, actor TEXT NOT NULL, updated BIGINT NOT NULL
);
-- Public keys only. rp is the address the passkey belongs to.
CREATE TABLE passkeys (
 id TEXT PRIMARY KEY, owner TEXT NOT NULL REFERENCES users(name) ON DELETE CASCADE,
 rp TEXT NOT NULL, public_key TEXT NOT NULL, counter BIGINT NOT NULL DEFAULT 0,
 label TEXT NOT NULL, synced SMALLINT NOT NULL DEFAULT 0,
 created BIGINT NOT NULL, used BIGINT
);
CREATE INDEX passkeys_owner ON passkeys(owner);
CREATE TABLE passkey_challenges (
 digest TEXT PRIMARY KEY, purpose TEXT NOT NULL, owner TEXT,
 rp TEXT NOT NULL, expires BIGINT NOT NULL
)
