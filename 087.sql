-- Organization email can also use an SMTP server with a user name and password
-- (mail.py, provider 'smtp'). The table is rebuilt to widen the provider check.
CREATE TABLE mail_settings_087 (
 tenant TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
 site TEXT NOT NULL DEFAULT '',
 provider TEXT CHECK(provider IN ('google','microsoft','smtp')),
 method TEXT,
 sender TEXT NOT NULL DEFAULT '',
 display TEXT NOT NULL DEFAULT '',
 config TEXT NOT NULL DEFAULT '{}',
 secret TEXT,
 recipients TEXT,
 status TEXT NOT NULL DEFAULT 'incomplete',
 problem TEXT,
 checked BIGINT,
 sent BIGINT,
 updated BIGINT NOT NULL,
 actor TEXT NOT NULL,
 PRIMARY KEY (tenant,site)
);
INSERT INTO mail_settings_087 SELECT tenant,site,provider,method,sender,display,config,secret,recipients,status,problem,checked,sent,updated,actor FROM mail_settings;
DROP TABLE mail_settings;
ALTER TABLE mail_settings_087 RENAME TO mail_settings;
