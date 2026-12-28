-- Stratum Intake (intake.py): reading a copy of a site's traffic became a plugin. It is on
-- where a copy is read, arrived before, or was set up by somebody, so that no site loses it
-- with the update. Every other site starts without it. A reader that Stratum started by
-- itself and that never got anything (sites_too=0, heard empty) is no use of it.
INSERT INTO plugin_sites(tenant,plugin,site,enabled,changed,actor)
SELECT s.tenant,'intake',s.name,1,0,'' FROM sites s
WHERE EXISTS (SELECT 1 FROM decrypted_sites d WHERE d.tenant=s.tenant AND d.site=s.name
  AND d.enabled=1 AND (d.sites_too=1 OR d.heard IS NOT NULL))
OR EXISTS (SELECT 1 FROM decrypted_usage u WHERE u.tenant=s.tenant AND u.site=s.name)
OR EXISTS (SELECT 1 FROM intrusion_activity a WHERE a.tenant=s.tenant AND a.site=s.name
  AND a.flows>0)
OR EXISTS (SELECT 1 FROM call_sites k WHERE k.tenant=s.tenant AND k.site=s.name
  AND k.enabled=1)
OR EXISTS (SELECT 1 FROM calls h WHERE h.tenant=s.tenant AND h.site=s.name)
