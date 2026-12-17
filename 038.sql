INSERT INTO device_platforms VALUES ('aos8');

CREATE TABLE wlan_reports (
    device TEXT PRIMARY KEY REFERENCES devices(id) ON DELETE CASCADE,
    stamp BIGINT NOT NULL,
    expires BIGINT NOT NULL,
    encrypted TEXT NOT NULL
);
