-- Phone app (mobile.py, web_push.py). One browser subscription per row in push_phones;
-- its address and keys are encrypted. push_sent remembers which phone got which alert, so
-- a retry skips it, and the digest of the one-time code behind Acknowledge on the
-- notification. No reference to alert_events: history is not in the onboard copy.
CREATE TABLE push_keys (
 id INTEGER PRIMARY KEY CHECK(id=1),
 secret TEXT NOT NULL, public TEXT NOT NULL, created BIGINT NOT NULL
);
CREATE TABLE push_phones (
 id TEXT PRIMARY KEY,
 owner TEXT NOT NULL REFERENCES users(name) ON DELETE CASCADE,
 endpoint TEXT NOT NULL UNIQUE,
 secret TEXT NOT NULL,
 label TEXT NOT NULL,
 tenant TEXT REFERENCES organizations(id) ON DELETE CASCADE,
 level TEXT NOT NULL DEFAULT 'all' CHECK(level IN ('all','outages')),
 created BIGINT NOT NULL,
 delivered BIGINT, failed BIGINT, problem TEXT
);
CREATE INDEX push_phones_owner ON push_phones(owner);
CREATE TABLE push_sent (
 event TEXT NOT NULL,
 phone TEXT NOT NULL REFERENCES push_phones(id) ON DELETE CASCADE,
 stamp BIGINT NOT NULL,
 token TEXT UNIQUE,
 delivered BIGINT,
 PRIMARY KEY(event,phone)
);
CREATE TABLE alert_acks (
 tenant TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
 ref TEXT NOT NULL,
 actor TEXT NOT NULL,
 stamp BIGINT NOT NULL,
 PRIMARY KEY(tenant,ref)
);
CREATE INDEX alert_events_ref ON alert_events(tenant,ref,stamp)
