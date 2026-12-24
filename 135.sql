CREATE TABLE connector_days (
 tenant TEXT NOT NULL, site TEXT NOT NULL, connector TEXT NOT NULL,
 bucket BIGINT NOT NULL, kind TEXT NOT NULL,
 bytes BIGINT NOT NULL DEFAULT 0, sent BIGINT NOT NULL DEFAULT 0,
 exchanges BIGINT NOT NULL DEFAULT 0, replies BIGINT NOT NULL DEFAULT 0,
 spans BIGINT NOT NULL DEFAULT 0, seen BIGINT NOT NULL DEFAULT 0,
 PRIMARY KEY (connector,bucket,kind)
);
CREATE INDEX connector_days_scope ON connector_days(tenant,site,bucket);
INSERT INTO connector_days(tenant,site,connector,bucket,kind,bytes,exchanges,spans,seen)
 SELECT MAX(tenant),MAX(site),connector,bucket-bucket%86400,'all',SUM(bytes),SUM(exchanges),COUNT(*),MAX(bucket)
 FROM connector_traffic GROUP BY connector,bucket-bucket%86400
