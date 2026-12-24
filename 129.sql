-- Firewall logs by type: what an event was, how serious, who and which rule.
ALTER TABLE firewall_events ADD COLUMN type TEXT;
ALTER TABLE firewall_events ADD COLUMN severity TEXT;
ALTER TABLE firewall_events ADD COLUMN name TEXT;
ALTER TABLE firewall_events ADD COLUMN src TEXT;
ALTER TABLE firewall_events ADD COLUMN dst TEXT;
ALTER TABLE firewall_events ADD COLUMN dport INTEGER;
ALTER TABLE firewall_events ADD COLUMN action TEXT;
ALTER TABLE firewall_events ADD COLUMN rule TEXT;
ALTER TABLE firewall_events ADD COLUMN account TEXT;
ALTER TABLE firewall_events ADD COLUMN hits BIGINT NOT NULL DEFAULT 1;
CREATE INDEX firewall_events_category ON firewall_events(tenant,category,stamp);
ALTER TABLE firewall_flows ADD COLUMN rule TEXT;
ALTER TABLE firewall_flows ADD COLUMN app TEXT;
