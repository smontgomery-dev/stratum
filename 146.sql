-- Security, Intrusion detection without decryption (intrusion.py, intrusion_logs.py).
-- sites_too: the reader also adds up who uses which site (Security, Decrypted traffic).
-- 0: the card is read for intrusion detection alone.
ALTER TABLE decrypted_sites ADD COLUMN sites_too INTEGER NOT NULL DEFAULT 1;
-- mirror: an engine next to the connector inspects a copy of the traffic. 0: only the
-- firewall's logs are compared with the rules. lines_at: the last log line that arrived.
-- names_at: the last one that named a site.
ALTER TABLE intrusion_sites ADD COLUMN mirror INTEGER NOT NULL DEFAULT 1;
ALTER TABLE intrusion_sites ADD COLUMN lines_at BIGINT;
ALTER TABLE intrusion_sites ADD COLUMN names_at BIGINT;
-- What was compared, per 10 minutes, so that a quiet page is not read as a quiet network.
-- lines and names: from the firewall's logs. The others: from the copy of the traffic.
CREATE TABLE intrusion_activity (
 tenant TEXT NOT NULL, site TEXT NOT NULL, bucket BIGINT NOT NULL,
 lines BIGINT NOT NULL DEFAULT 0, names BIGINT NOT NULL DEFAULT 0,
 flows BIGINT NOT NULL DEFAULT 0, amount BIGINT NOT NULL DEFAULT 0,
 PRIMARY KEY(tenant,site,bucket),
 FOREIGN KEY(tenant,site) REFERENCES sites(tenant,name) ON UPDATE CASCADE ON DELETE CASCADE
);
CREATE INDEX intrusion_activity_age ON intrusion_activity(bucket);
-- More kinds of rules are kept from now on: download them at the next start.
UPDATE intrusion_rules SET checked=NULL,claimed=NULL
