-- What an administrator allowed Stratum to do on one firewall (firewall_access.py).
-- No row: it is only read. config: rules, addresses and services can be changed.
-- web: its own web page opens through Stratum, for the people named in web_users (JSON),
-- on web_port, only while it presents the certificate confirmed as web_pin.
CREATE TABLE firewall_access (
 device TEXT PRIMARY KEY REFERENCES devices(id) ON DELETE CASCADE,
 config SMALLINT NOT NULL DEFAULT 0, web SMALLINT NOT NULL DEFAULT 0,
 web_users TEXT NOT NULL DEFAULT '[]',
 web_port INTEGER NOT NULL DEFAULT 443, web_pin TEXT,
 actor TEXT NOT NULL, stamp BIGINT NOT NULL
)
