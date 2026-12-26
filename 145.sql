-- DHCP ranges a device itself reports, such as a UniFi gateway (capacity.py).
CREATE TABLE capacity_days_145 (
 device TEXT NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
 kind TEXT NOT NULL CHECK(kind IN ('uplink','poe','dhcp')),
 subject TEXT NOT NULL, day BIGINT NOT NULL,
 used DOUBLE PRECISION NOT NULL, size DOUBLE PRECISION,
 PRIMARY KEY (device,kind,subject,day)
);
INSERT INTO capacity_days_145 SELECT device,kind,subject,day,used,size FROM capacity_days;
DROP TABLE capacity_days;
ALTER TABLE capacity_days_145 RENAME TO capacity_days
