-- Where the detection service stopped (issue #36): the last scored record id
-- per layer, the start of the last evaluated correlation window, and state
-- that cannot be rebuilt from records (sliding-window findings still held
-- back). Written in the same transaction as each cycle's findings. One row
-- per scope; "default" for a single detection service.
CREATE TABLE IF NOT EXISTS cps_data.detection_checkpoint (
    scope TEXT PRIMARY KEY,
    watermarks JSONB NOT NULL,
    horizon TIMESTAMP,
    state JSONB NOT NULL DEFAULT '{}'::jsonb,
    updated_at TIMESTAMP NOT NULL DEFAULT (now() AT TIME ZONE 'UTC')
);
