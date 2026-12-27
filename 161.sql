-- Firewall logs: which security profiles of a FortiGate report anything, and how many
-- lines no parser reads, as JSON {name: [lines, last seen]}. NULL until the next line.
ALTER TABLE firewalls ADD COLUMN profiles TEXT
