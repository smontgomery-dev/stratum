CREATE TABLE ap_reports (
    device TEXT NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
    ap_id TEXT NOT NULL,
    stamp BIGINT NOT NULL,
    encrypted TEXT NOT NULL,
    PRIMARY KEY (device, ap_id)
);
