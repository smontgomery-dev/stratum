-- Overview › Timeline (timeline.py). Each start of a device, seen when its uptime went
-- back (poll.restarted). was is when it had started before that.
CREATE TABLE device_restarts (
 device TEXT NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
 booted BIGINT NOT NULL, seen BIGINT NOT NULL, was BIGINT,
 PRIMARY KEY (device,booted)
);
CREATE INDEX device_restarts_seen ON device_restarts(seen);
-- The timeline reads both of these by time.
CREATE INDEX issues_opened ON issues(opened);
CREATE INDEX alert_events_scope ON alert_events(tenant,site,stamp)
