-- The web address of firewalls' own pages, set in the console (firewall_web.py).
-- STRATUM_FIREWALL_WEB_URL on the server wins over it.
CREATE TABLE firewall_web_address (
 id INTEGER PRIMARY KEY CHECK (id=1), url TEXT NOT NULL,
 actor TEXT NOT NULL, stamp BIGINT NOT NULL
);
-- These makes have their page on a port of its own. Only where nobody opened it yet.
UPDATE firewall_access SET web_port=8080 WHERE web=0 AND web_pin IS NULL AND web_port=443
 AND device IN (SELECT id FROM devices WHERE platform='watchguard');
UPDATE firewall_access SET web_port=4444 WHERE web=0 AND web_pin IS NULL AND web_port=443
 AND device IN (SELECT id FROM devices WHERE platform='sophos')
