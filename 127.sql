-- Cable and optic health (link_health.py). link_state holds what the last reading said
-- about each port of a device and the problems found, as JSON. link_history adds damaged
-- frames and light levels up per hour and day (step, in seconds), readings counts them.
-- link_resets: from when a port is judged again, after a repair or "this is normal".
CREATE TABLE link_state (
 device TEXT PRIMARY KEY REFERENCES devices(id) ON DELETE CASCADE,
 stamp BIGINT NOT NULL, ports TEXT NOT NULL
);
CREATE TABLE link_history (
 device TEXT NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
 step INTEGER NOT NULL, bucket BIGINT NOT NULL,
 readings BIGINT NOT NULL DEFAULT 0, ports TEXT NOT NULL,
 PRIMARY KEY (device,step,bucket)
);
CREATE INDEX link_history_age ON link_history(step,bucket);
CREATE TABLE link_resets (
 device TEXT NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
 port TEXT NOT NULL, stamp BIGINT NOT NULL, actor TEXT NOT NULL,
 PRIMARY KEY (device,port)
)
