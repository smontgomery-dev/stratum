CREATE TABLE client_observations (
    device TEXT NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
    station TEXT NOT NULL,
    stamp BIGINT NOT NULL,
    ap_id TEXT NOT NULL,
    rssi INTEGER CHECK (rssi BETWEEN -127 AND -1),
    PRIMARY KEY (device, station, stamp)
);
CREATE INDEX client_observations_expiry ON client_observations(device, stamp);
