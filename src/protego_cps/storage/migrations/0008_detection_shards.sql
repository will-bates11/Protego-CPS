-- protego: no-transaction
-- Detection shared by several instances (issue #41).
--
-- Runs statement by statement outside a transaction, so that the indexes are
-- built with CREATE INDEX CONCURRENTLY and storing records goes on meanwhile
-- (issue #110). Every statement can run again after a failure part way.
--
-- Each source belongs to one of 16 shards (see protego_cps.detection.shards,
-- which computes the same in Python), and each shard is detected by the
-- instance holding its lease. Declared IMMUTABLE although convert_to is only
-- STABLE: converting text to UTF-8 gives the same bytes whatever the session,
-- and the indexes below need an immutable expression.
CREATE OR REPLACE FUNCTION cps_data.source_shard(source_id TEXT) RETURNS INTEGER
LANGUAGE sql IMMUTABLE STRICT PARALLEL SAFE
AS $$ SELECT get_byte(sha256(convert_to(source_id, 'UTF8')), 0) % 16 $$;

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

-- A concurrent build that failed leaves an invalid index, which IF NOT EXISTS
-- below would keep: drop it so that it is built again.
DO $$
DECLARE
    idx text;
BEGIN
    FOREACH idx IN ARRAY ARRAY['idx_sensor_shard_id', 'idx_network_shard_id',
                               'idx_application_shard_id'] LOOP
        IF EXISTS (
            SELECT 1 FROM pg_index i
            JOIN pg_class c ON c.oid = i.indexrelid
            JOIN pg_namespace n ON n.oid = c.relnamespace
            WHERE n.nspname = 'cps_data' AND c.relname = idx AND NOT i.indisvalid
        ) THEN
            EXECUTE format('DROP INDEX cps_data.%I', idx);
        END IF;
    END LOOP;
END
$$;

-- An instance reads its shards' records past its watermark, in id order.
CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_sensor_shard_id
    ON cps_data.sensor_data (cps_data.source_shard(source_id), id);
CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_network_shard_id
    ON cps_data.network_data (cps_data.source_shard(source_id), id);
CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_application_shard_id
    ON cps_data.application_data (cps_data.source_shard(source_id), id);
