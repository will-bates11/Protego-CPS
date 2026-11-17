-- Detection shared by several instances (issue #41).
--
-- Each source belongs to one of 16 shards (see protego_cps.detection.shards,
-- which computes the same in Python), and each shard is detected by the
-- instance holding its lease. Declared IMMUTABLE although convert_to is only
-- STABLE: converting text to UTF-8 gives the same bytes whatever the session,
-- and the index below needs an immutable expression.
CREATE OR REPLACE FUNCTION cps_data.source_shard(source_id TEXT) RETURNS INTEGER
LANGUAGE sql IMMUTABLE STRICT PARALLEL SAFE
AS $$ SELECT get_byte(sha256(convert_to(source_id, 'UTF8')), 0) % 16 $$;

-- An instance reads its shards' records past its watermark, in id order.
-- Building these locks the record tables against writes until done.
CREATE INDEX IF NOT EXISTS idx_sensor_shard_id
    ON cps_data.sensor_data (cps_data.source_shard(source_id), id);
CREATE INDEX IF NOT EXISTS idx_network_shard_id
    ON cps_data.network_data (cps_data.source_shard(source_id), id);
CREATE INDEX IF NOT EXISTS idx_application_shard_id
    ON cps_data.application_data (cps_data.source_shard(source_id), id);

-- Who detects each shard, until when. fencing grows with every claim; an
-- instance writes a shard's findings and checkpoint only while the lease
-- still carries the fencing value it claimed it with, so one that paused
-- past its lease cannot write over the instance that took the shard over.
CREATE TABLE IF NOT EXISTS cps_data.detection_leases (
    shard INTEGER PRIMARY KEY CHECK (shard >= 0 AND shard < 16),
    owner TEXT,
    expires_at TIMESTAMP NOT NULL DEFAULT '-infinity',
    fencing BIGINT NOT NULL DEFAULT 0
);
INSERT INTO cps_data.detection_leases (shard)
SELECT s FROM generate_series(0, 15) AS s
ON CONFLICT (shard) DO NOTHING;

-- Running detection instances, renewed with their leases; the live ones
-- divide the shards between them.
CREATE TABLE IF NOT EXISTS cps_data.detection_instances (
    owner TEXT PRIMARY KEY,
    started_at TIMESTAMP NOT NULL DEFAULT (now() AT TIME ZONE 'UTC'),
    expires_at TIMESTAMP NOT NULL
);
