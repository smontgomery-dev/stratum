-- A change to many ports is one request for the approver (port_config.bulk): the
-- rows of one bulk change share batch, and are sent in the order of position.
ALTER TABLE change_requests ADD COLUMN batch TEXT;
ALTER TABLE change_requests ADD COLUMN position INTEGER NOT NULL DEFAULT 0
