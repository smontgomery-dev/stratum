-- Security > Firewall rules (firewall_rules.py). firewall_rules: the policies each
-- FortiGate reported last, and what comparing them found, as JSON. counted is when the
-- usage counters were last read. firewall_rule_use: when each rule was last used, kept
-- here since a FortiGate without a disk forgets it at every restart. since is from when
-- Stratum can vouch for a rule not being used. firewall_rule_keeps: findings an
-- administrator decided to keep.
CREATE TABLE firewall_rules (
 device TEXT PRIMARY KEY REFERENCES devices(id) ON DELETE CASCADE,
 state TEXT NOT NULL, checked BIGINT NOT NULL,
 stamp BIGINT, counted BIGINT, digest TEXT, rules TEXT, findings TEXT
);
CREATE TABLE firewall_rule_use (
 device TEXT NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
 rule TEXT NOT NULL, digest TEXT NOT NULL, enabled INTEGER NOT NULL,
 since BIGINT NOT NULL,
 used BIGINT, hits BIGINT, bytes BIGINT,
 PRIMARY KEY (device,rule)
);
CREATE TABLE firewall_rule_keeps (
 device TEXT NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
 rule TEXT NOT NULL, kind TEXT NOT NULL, digest TEXT NOT NULL,
 note TEXT, actor TEXT NOT NULL, stamp BIGINT NOT NULL,
 PRIMARY KEY (device,rule,kind)
)
