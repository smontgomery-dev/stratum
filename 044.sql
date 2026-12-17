ALTER TABLE samples ADD COLUMN status TEXT;
CREATE INDEX samples_activity ON samples(stamp,device,status);
CREATE INDEX samples_unlabelled ON samples(stamp) WHERE status IS NULL;
CREATE INDEX audit_recent ON audit(stamp);
CREATE INDEX talker_usage_recent ON talker_usage(stamp)
