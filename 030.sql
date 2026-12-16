CREATE TABLE issues (
 id TEXT PRIMARY KEY,
 device TEXT NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
 kind TEXT NOT NULL, subject TEXT NOT NULL, severity TEXT NOT NULL CHECK(severity IN ('critical','warning')),
 detail TEXT, source TEXT NOT NULL CHECK(source IN ('poll','syslog')),
 opened BIGINT NOT NULL, seen BIGINT NOT NULL, closed BIGINT, changes INTEGER NOT NULL DEFAULT 0
);
CREATE UNIQUE INDEX issues_open ON issues(device, kind, subject) WHERE closed IS NULL;
CREATE INDEX issues_recent ON issues(closed, seen);
CREATE TABLE issue_changes (
 device TEXT NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
 topic TEXT NOT NULL CHECK(topic IN ('port','route')), subject TEXT NOT NULL,
 state TEXT NOT NULL CHECK(state IN ('up','down')), stamp BIGINT NOT NULL,
 source TEXT NOT NULL CHECK(source IN ('poll','syslog'))
);
CREATE INDEX issue_changes_subject ON issue_changes(device, topic, subject, stamp);
CREATE TABLE talker_usage (
 device TEXT NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
 client TEXT NOT NULL, stamp BIGINT NOT NULL, seconds INTEGER NOT NULL,
 rx BIGINT NOT NULL, tx BIGINT NOT NULL, identity TEXT NOT NULL
);
CREATE INDEX talker_usage_device ON talker_usage(device, stamp);
CREATE INDEX talker_usage_client ON talker_usage(client, stamp);
CREATE TABLE talker_counters (
 device TEXT NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
 client TEXT NOT NULL, stamp BIGINT NOT NULL, rx BIGINT NOT NULL, tx BIGINT NOT NULL,
 PRIMARY KEY(device, client)
)
