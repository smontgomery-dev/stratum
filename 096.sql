-- Long history (history.py). history adds every poll up per 5 minutes, hour and day
-- (step, in seconds): poll results counted by status, and the figures of the device,
-- its ports and its virtual adapters as compact JSON. rolled is 0 while a 5-minute row
-- still has to be added into its hour and day.
CREATE TABLE history (
 device TEXT NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
 step INTEGER NOT NULL, bucket BIGINT NOT NULL,
 online BIGINT NOT NULL DEFAULT 0, partial BIGINT NOT NULL DEFAULT 0, error BIGINT NOT NULL DEFAULT 0,
 metrics TEXT, ports TEXT, adapters TEXT,
 rolled SMALLINT NOT NULL DEFAULT 0,
 PRIMARY KEY (device,step,bucket)
);
CREATE INDEX history_age ON history(step,bucket);
CREATE INDEX history_waiting ON history(device,bucket) WHERE rolled=0;
-- Bytes of every client per hour and day, from talker_usage, which is kept for a day.
-- client is the same keyed hash as there. client_names holds who it was, encrypted.
CREATE TABLE client_traffic (
 device TEXT NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
 step INTEGER NOT NULL, bucket BIGINT NOT NULL, client TEXT NOT NULL,
 rx BIGINT NOT NULL, tx BIGINT NOT NULL,
 PRIMARY KEY (device,step,bucket,client)
);
CREATE INDEX client_traffic_age ON client_traffic(step,bucket);
CREATE INDEX client_traffic_client ON client_traffic(client,step,bucket);
CREATE TABLE client_names (
 device TEXT NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
 client TEXT NOT NULL, identity TEXT NOT NULL, last_seen BIGINT NOT NULL,
 PRIMARY KEY (device,client)
);
-- How long each kind of history is kept. No row: the default.
CREATE TABLE history_settings (
 name TEXT PRIMARY KEY, days INTEGER NOT NULL, actor TEXT NOT NULL, updated BIGINT NOT NULL
);
-- What the history worker has done so far on this database.
CREATE TABLE history_progress (name TEXT PRIMARY KEY, value TEXT NOT NULL)
