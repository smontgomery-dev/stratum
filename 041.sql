CREATE INDEX site_poll_queue ON devices(tenant,site,collector,due,id);
CREATE INDEX active_connector_polls ON devices(remote_owner,until_at) WHERE remote_owner IS NOT NULL;
