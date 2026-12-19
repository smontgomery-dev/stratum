ALTER TABLE ai_reports ADD COLUMN kind TEXT NOT NULL DEFAULT 'site';
CREATE TABLE suspicious_expected (
 tenant TEXT NOT NULL, finding TEXT NOT NULL, rule TEXT NOT NULL,
 device TEXT REFERENCES devices(id) ON DELETE CASCADE,
 note TEXT, actor TEXT NOT NULL, stamp BIGINT NOT NULL,
 PRIMARY KEY(tenant,finding)
)
