-- Incidents: a source's findings close together in time, alerted on once
-- (issue #56; see protego_cps.incidents).
--
-- A finding opens an incident or joins one; only a finding that opens an
-- incident, or raises its severity or makes it correlated, is alerted on.
-- The others are stored with alert_revision NULL, which the alert outbox skips.
-- Findings stored before this migration belong to no incident.
CREATE TABLE IF NOT EXISTS cps_data.incidents (
    incident_id TEXT PRIMARY KEY,
    source_id TEXT NOT NULL,
    first_window_start TIMESTAMP NOT NULL,
    last_window_end TIMESTAMP NOT NULL,
    -- Highest severity among the incident's findings; correlated once any is.
    severity TEXT NOT NULL,
    correlated BOOLEAN NOT NULL,
    findings INTEGER NOT NULL,
    -- finding_id of the finding that opened the incident; incident_id is derived from it.
    opened_by TEXT NOT NULL,
    opened_at TIMESTAMP NOT NULL DEFAULT (now() AT TIME ZONE 'UTC'),
    updated_at TIMESTAMP NOT NULL DEFAULT (now() AT TIME ZONE 'UTC')
);

CREATE INDEX IF NOT EXISTS idx_incidents_source_window
    ON cps_data.incidents (source_id, last_window_end);

ALTER TABLE cps_data.anomalies ADD COLUMN IF NOT EXISTS incident_id TEXT;
CREATE INDEX IF NOT EXISTS idx_anomalies_incident_id ON cps_data.anomalies (incident_id);
