ALTER TABLE site_connectors ADD COLUMN certificate_issued BIGINT;
ALTER TABLE site_connectors ADD COLUMN next_certificate TEXT;
ALTER TABLE site_connectors ADD COLUMN next_expires BIGINT;
ALTER TABLE site_connectors ADD COLUMN next_issued BIGINT;
ALTER TABLE site_connectors ADD COLUMN rotate_requested BIGINT;
ALTER TABLE site_connectors ADD COLUMN rotation_problem TEXT;
ALTER TABLE site_connectors ADD COLUMN can_rotate SMALLINT;
ALTER TABLE site_connectors ADD COLUMN config_digest TEXT;
CREATE INDEX connectors_next_certificate ON site_connectors(next_certificate);
CREATE TABLE connector_certificates (
 fingerprint TEXT PRIMARY KEY, connector TEXT NOT NULL,
 issued BIGINT NOT NULL, expires BIGINT NOT NULL, retired BIGINT
);
CREATE INDEX connector_certificates_owner ON connector_certificates(connector,issued);
CREATE TABLE connector_releases (
 version TEXT PRIMARY KEY, label TEXT NOT NULL, created BIGINT NOT NULL
)
