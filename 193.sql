-- The monthly report about Stratum Flare (flare_report.py), beside the weekly one and made
-- by the same schedule: its time, time zone and people. kind: "weekly" or "flare". A weekly
-- and a monthly period can end on the same day.
ALTER TABLE reports ADD COLUMN kind TEXT NOT NULL DEFAULT 'weekly' CHECK(kind IN ('weekly','flare'));
DROP INDEX reports_scheduled;
CREATE UNIQUE INDEX reports_scheduled ON reports(tenant,kind,ended) WHERE scheduled=1;
ALTER TABLE report_schedules ADD COLUMN flare SMALLINT NOT NULL DEFAULT 0;
ALTER TABLE report_schedules ADD COLUMN flare_due BIGINT NOT NULL DEFAULT 0
