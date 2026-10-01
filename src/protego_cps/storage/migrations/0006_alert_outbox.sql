-- Alert delivery from stored findings (issue #49).
--
-- alert_revision is the latest revision of a finding worth alerting on: its
-- first revision, or a later one that raised severity or made it correlated.
-- alert_at is when that revision was stored. alert_deliveries records, per
-- exporter, the revision last delivered (or given up on), so an exporter
-- sends whatever is pending, in alert_at order, after a crash or outage.
ALTER TABLE cps_data.anomalies ADD COLUMN IF NOT EXISTS alert_revision INTEGER;
ALTER TABLE cps_data.anomalies ADD COLUMN IF NOT EXISTS alert_at TIMESTAMP;

-- Findings stored by earlier versions were published (or not) when they were
-- stored; take their current revision as the alertable one.
UPDATE cps_data.anomalies
SET alert_revision = revision,
    alert_at = coalesce(revised_at, timestamp)
WHERE finding_id IS NOT NULL AND alert_revision IS NULL;
UPDATE cps_data.anomalies
SET anomaly_details = anomaly_details || jsonb_build_object('alert_revision', alert_revision)
WHERE alert_revision IS NOT NULL AND anomaly_details ->> 'alert_revision' IS NULL;

CREATE INDEX IF NOT EXISTS idx_anomalies_alert_at ON cps_data.anomalies (alert_at);

CREATE TABLE IF NOT EXISTS cps_data.alert_deliveries (
    finding_id TEXT NOT NULL REFERENCES cps_data.anomalies (finding_id) ON DELETE CASCADE,
    exporter TEXT NOT NULL,
    revision INTEGER NOT NULL,
    -- published, expired (older than ALERT_MAX_AGE_HOURS when first tried),
    -- failed (rejected by the destination), or migrated (stored before this
    -- migration, when alerts were published directly).
    status TEXT NOT NULL,
    delivered_at TIMESTAMP NOT NULL DEFAULT (now() AT TIME ZONE 'UTC'),
    PRIMARY KEY (finding_id, exporter)
);

-- Earlier versions published alerts as findings were stored; do not send them
-- again after the upgrade.
INSERT INTO cps_data.alert_deliveries (finding_id, exporter, revision, status)
SELECT finding_id, 'kafka', alert_revision, 'migrated'
FROM cps_data.anomalies
WHERE finding_id IS NOT NULL AND alert_revision IS NOT NULL
ON CONFLICT DO NOTHING;
