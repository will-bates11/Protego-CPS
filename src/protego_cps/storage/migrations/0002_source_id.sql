-- Identify the device, host or service that produced each record (issue #23).
-- Existing rows and producers that do not send source_id get 'unknown'.
ALTER TABLE cps_data.sensor_data ADD COLUMN IF NOT EXISTS source_id TEXT NOT NULL DEFAULT 'unknown';
ALTER TABLE cps_data.network_data ADD COLUMN IF NOT EXISTS source_id TEXT NOT NULL DEFAULT 'unknown';
ALTER TABLE cps_data.application_data ADD COLUMN IF NOT EXISTS source_id TEXT NOT NULL DEFAULT 'unknown';

CREATE INDEX IF NOT EXISTS idx_sensor_source_timestamp ON cps_data.sensor_data (source_id, timestamp);
CREATE INDEX IF NOT EXISTS idx_network_source_timestamp ON cps_data.network_data (source_id, timestamp);
CREATE INDEX IF NOT EXISTS idx_application_source_timestamp ON cps_data.application_data (source_id, timestamp);

-- Findings are queried and pruned by time (issue #12).
CREATE INDEX IF NOT EXISTS idx_anomalies_timestamp ON cps_data.anomalies (timestamp);
