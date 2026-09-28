-- Store each record's measurements as a JSON object keyed by field name, so
-- the fields of a layer can be configured (FEATURES_FILE, issue #35) without
-- schema changes. Existing rows are copied into it; the fixed columns are
-- kept for existing data but no longer written, so they become nullable.
ALTER TABLE cps_data.sensor_data ADD COLUMN IF NOT EXISTS measurements JSONB;
ALTER TABLE cps_data.network_data ADD COLUMN IF NOT EXISTS measurements JSONB;
ALTER TABLE cps_data.application_data ADD COLUMN IF NOT EXISTS measurements JSONB;

UPDATE cps_data.sensor_data
SET measurements = jsonb_build_object('sensor_1', sensor_1, 'sensor_2', sensor_2, 'sensor_3', sensor_3)
WHERE measurements IS NULL;
UPDATE cps_data.network_data
SET measurements = jsonb_build_object('traffic_1', traffic_1, 'traffic_2', traffic_2, 'traffic_3', traffic_3)
WHERE measurements IS NULL;
UPDATE cps_data.application_data
SET measurements = jsonb_build_object('log_1', log_1, 'log_2', log_2)
WHERE measurements IS NULL;

ALTER TABLE cps_data.sensor_data
    ALTER COLUMN sensor_1 DROP NOT NULL,
    ALTER COLUMN sensor_2 DROP NOT NULL,
    ALTER COLUMN sensor_3 DROP NOT NULL,
    ALTER COLUMN measurements SET NOT NULL;
ALTER TABLE cps_data.network_data
    ALTER COLUMN traffic_1 DROP NOT NULL,
    ALTER COLUMN traffic_2 DROP NOT NULL,
    ALTER COLUMN traffic_3 DROP NOT NULL,
    ALTER COLUMN measurements SET NOT NULL;
ALTER TABLE cps_data.application_data
    ALTER COLUMN log_1 DROP NOT NULL,
    ALTER COLUMN log_2 DROP NOT NULL,
    ALTER COLUMN measurements SET NOT NULL;
