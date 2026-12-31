-- Quarantine shuts a wired client's port (quarantine.py), also when Stratum acts by itself.
-- The sites from before had the VLAN as the preset choice. Clients already held keep how they
-- are held, and a site can go back to its VLAN in Security > Quarantine.
UPDATE quarantine_settings SET auto_method='shut'
