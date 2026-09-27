-- Baseline schema. Every statement is idempotent so databases created by the
-- earlier database_setup.sql script are adopted without changes.
-- Create a schema for CPS data storage
CREATE SCHEMA IF NOT EXISTS cps_data;

-- Table to store sensor data (physical layer)
CREATE TABLE IF NOT EXISTS cps_data.sensor_data (
    id SERIAL PRIMARY KEY,                          -- Unique identifier for each record
    timestamp TIMESTAMP DEFAULT CURRENT_TIMESTAMP,  -- Time of data capture
    sensor_1 DOUBLE PRECISION NOT NULL,             -- Sensor 1 data
    sensor_2 DOUBLE PRECISION NOT NULL,             -- Sensor 2 data
    sensor_3 DOUBLE PRECISION NOT NULL              -- Sensor 3 data
);

-- Table to store network traffic data (network layer)
CREATE TABLE IF NOT EXISTS cps_data.network_data (
    id SERIAL PRIMARY KEY,                          -- Unique identifier for each record
    timestamp TIMESTAMP DEFAULT CURRENT_TIMESTAMP,  -- Time of data capture
    traffic_1 DOUBLE PRECISION NOT NULL,            -- Network traffic feature 1
    traffic_2 DOUBLE PRECISION NOT NULL,            -- Network traffic feature 2
    traffic_3 DOUBLE PRECISION NOT NULL             -- Network traffic feature 3
);

-- Table to store application logs (application layer)
CREATE TABLE IF NOT EXISTS cps_data.application_data (
    id SERIAL PRIMARY KEY,                          -- Unique identifier for each record
    timestamp TIMESTAMP DEFAULT CURRENT_TIMESTAMP,  -- Time of data capture
    log_1 DOUBLE PRECISION NOT NULL,                -- Application log feature 1
    log_2 DOUBLE PRECISION NOT NULL                 -- Application log feature 2
);

-- Optional: Table to store detected anomalies (for audit/logging)
CREATE TABLE IF NOT EXISTS cps_data.anomalies (
    id SERIAL PRIMARY KEY,                          -- Unique identifier for each record
    timestamp TIMESTAMP DEFAULT CURRENT_TIMESTAMP,  -- Time of anomaly detection
    anomaly_layer TEXT NOT NULL,                    -- Layer where anomaly was detected (sensor, network, application)
    anomaly_details JSONB                           -- Additional details about the anomaly
);

-- Indexes for fast querying
CREATE INDEX IF NOT EXISTS idx_sensor_timestamp ON cps_data.sensor_data (timestamp);
CREATE INDEX IF NOT EXISTS idx_network_timestamp ON cps_data.network_data (timestamp);
CREATE INDEX IF NOT EXISTS idx_application_timestamp ON cps_data.application_data (timestamp);

-- Grant permissions to the application role when it exists and is not the
-- owner running this script (the owner already has full access). The check
-- keeps initialization working when a different DB_USER is configured.
DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'cps_user')
       AND current_user <> 'cps_user' THEN
        GRANT USAGE ON SCHEMA cps_data TO cps_user;
        GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA cps_data TO cps_user;
        GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA cps_data TO cps_user;
        ALTER DEFAULT PRIVILEGES IN SCHEMA cps_data
            GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES TO cps_user;
        ALTER DEFAULT PRIVILEGES IN SCHEMA cps_data
            GRANT USAGE, SELECT ON SEQUENCES TO cps_user;
    END IF;
END
$$;
