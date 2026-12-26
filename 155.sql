-- Traceroutes share the table, the queue and the limit of the ping tests (pings.py,
-- ping_probe.trace). trace is NULL for a ping and a JSON object for a traceroute:
-- hops, a list per router of [address, tenths of a millisecond] per probe, how it
-- ended, and whether the first hop is the computer that sent it.
ALTER TABLE ping_tests ADD COLUMN trace TEXT
