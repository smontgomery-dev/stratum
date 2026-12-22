-- Internet links reported by firewalls and gateways, and their stability in
-- 10-minute buckets (wan.py). Latency and jitter in tenths of a millisecond, loss
-- in hundredths of a percent, so the sums stay whole numbers.
CREATE TABLE wan_links (
 device TEXT NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
 name TEXT NOT NULL, position INTEGER NOT NULL, main SMALLINT NOT NULL DEFAULT 0,
 status TEXT NOT NULL, since BIGINT NOT NULL, first_seen BIGINT NOT NULL, last_seen BIGINT NOT NULL,
 ip TEXT, public_ip TEXT, gateway TEXT, isp TEXT, source TEXT,
 latency BIGINT, jitter BIGINT, loss BIGINT, rx_bps BIGINT, tx_bps BIGINT, speed BIGINT,
 PRIMARY KEY (device,name)
);
CREATE TABLE wan_history (
 bucket BIGINT NOT NULL,
 device TEXT NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
 name TEXT NOT NULL,
 polls BIGINT NOT NULL DEFAULT 0, up BIGINT NOT NULL DEFAULT 0, drops BIGINT NOT NULL DEFAULT 0,
 latency_sum BIGINT NOT NULL DEFAULT 0, latency_polls BIGINT NOT NULL DEFAULT 0, latency_max BIGINT NOT NULL DEFAULT 0,
 jitter_sum BIGINT NOT NULL DEFAULT 0, jitter_polls BIGINT NOT NULL DEFAULT 0,
 loss_sum BIGINT NOT NULL DEFAULT 0, loss_polls BIGINT NOT NULL DEFAULT 0,
 PRIMARY KEY (device,name,bucket)
);
CREATE INDEX wan_history_bucket ON wan_history(bucket)
