INSERT INTO device_platforms VALUES ('unifi-device');
ALTER TABLE devices ADD COLUMN parent TEXT REFERENCES devices(id);
ALTER TABLE devices ADD COLUMN member TEXT;
CREATE UNIQUE INDEX device_members ON devices(parent,member);
