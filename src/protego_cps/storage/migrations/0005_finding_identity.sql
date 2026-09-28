-- Finding identity and duplicate-free records (issue #37).
--
-- Findings get a stable id: SHA-256 over
-- 'protego-cps.finding.v1|source_id|window_start|window_end|correlation_mode',
-- the same value protego_cps.findings.finding_id computes. Findings stored
-- before correlation modes existed were tumbling.
ALTER TABLE cps_data.anomalies ADD COLUMN IF NOT EXISTS finding_id TEXT;
ALTER TABLE cps_data.anomalies ADD COLUMN IF NOT EXISTS revision INTEGER NOT NULL DEFAULT 1;
ALTER TABLE cps_data.anomalies ADD COLUMN IF NOT EXISTS revised_at TIMESTAMP;

UPDATE cps_data.anomalies
SET finding_id = encode(sha256(convert_to(concat_ws('|',
        'protego-cps.finding.v1',
        coalesce(anomaly_details ->> 'source_id', 'unknown'),
        anomaly_details ->> 'window_start',
        anomaly_details ->> 'window_end',
        coalesce(anomaly_details ->> 'correlation_mode', 'tumbling')), 'UTF8')), 'hex')
WHERE finding_id IS NULL
  AND anomaly_details ->> 'window_start' IS NOT NULL
  AND anomaly_details ->> 'window_end' IS NOT NULL;

-- Findings stored more than once (by restarts before #36, or records that
-- arrived late) are merged into the earliest row: the union of their layers,
-- per layer the strongest evidence (a strong anomaly, then the lowest tail
-- probability), recomputed layer count, severity and correlated flag, and a
-- revision per distinct content. The other rows are deleted.
DO $$
DECLARE
    merged_rows INTEGER;
    removed_rows INTEGER;
BEGIN
    CREATE TEMPORARY TABLE protego_duplicate_findings ON COMMIT DROP AS
    SELECT finding_id,
           min(id) AS keep_id,
           count(DISTINCT anomaly_details -> 'per_layer') AS contents,
           bool_or(coalesce((anomaly_details ->> 'correlated')::boolean, false)) AS correlated,
           max(coalesce((anomaly_details ->> 'min_layers')::integer, 2)) AS min_layers
    FROM cps_data.anomalies
    WHERE finding_id IS NOT NULL
    GROUP BY finding_id
    HAVING count(*) > 1;

    WITH best AS (
        SELECT DISTINCT ON (a.finding_id, l.key) a.finding_id, l.key AS layer, l.value AS stats
        FROM cps_data.anomalies a
        JOIN protego_duplicate_findings d USING (finding_id)
        CROSS JOIN LATERAL jsonb_each(a.anomaly_details -> 'per_layer') AS l
        ORDER BY a.finding_id, l.key,
                 coalesce((l.value ->> 'strong')::boolean, false) DESC,
                 coalesce((l.value ->> 'p_value')::double precision, 1) ASC,
                 a.id
    ),
    merged AS (
        SELECT finding_id,
               jsonb_object_agg(layer, stats) AS per_layer,
               jsonb_agg(layer ORDER BY array_position(ARRAY['sensor', 'network', 'application'], layer)) AS layers,
               string_agg(layer, ',' ORDER BY array_position(ARRAY['sensor', 'network', 'application'], layer)) AS layer_list,
               count(*) AS layer_count
        FROM best
        GROUP BY finding_id
    )
    UPDATE cps_data.anomalies a
    SET anomaly_layer = m.layer_list,
        anomaly_details = a.anomaly_details || jsonb_build_object(
            'layers', m.layers,
            'per_layer', m.per_layer,
            'layer_count', m.layer_count,
            'correlated', d.correlated OR m.layer_count >= d.min_layers,
            'severity', CASE WHEN m.layer_count >= 3 THEN 'high'
                             WHEN m.layer_count >= 2 THEN 'medium'
                             ELSE 'low' END,
            'revision', d.contents),
        revision = d.contents,
        revised_at = CASE WHEN d.contents > 1 THEN (now() AT TIME ZONE 'UTC') END
    FROM protego_duplicate_findings d
    JOIN merged m USING (finding_id)
    WHERE a.id = d.keep_id;
    GET DIAGNOSTICS merged_rows = ROW_COUNT;

    DELETE FROM cps_data.anomalies a
    USING protego_duplicate_findings d
    WHERE a.finding_id = d.finding_id AND a.id <> d.keep_id;
    GET DIAGNOSTICS removed_rows = ROW_COUNT;

    IF removed_rows > 0 THEN
        RAISE NOTICE 'Merged % duplicate findings into % findings', removed_rows, merged_rows;
    END IF;
END
$$;

UPDATE cps_data.anomalies
SET anomaly_details = anomaly_details || jsonb_build_object('finding_id', finding_id, 'revision', revision)
WHERE finding_id IS NOT NULL AND anomaly_details ->> 'finding_id' IS NULL;

CREATE UNIQUE INDEX IF NOT EXISTS idx_anomalies_finding_id ON cps_data.anomalies (finding_id);

-- Where each record came from in Kafka. A redelivered message has the same
-- topic, partition, offset and Kafka timestamp and is stored once; the
-- timestamp keeps records apart when a topic is recreated and offsets restart.
ALTER TABLE cps_data.sensor_data
    ADD COLUMN IF NOT EXISTS kafka_topic TEXT,
    ADD COLUMN IF NOT EXISTS kafka_partition INTEGER,
    ADD COLUMN IF NOT EXISTS kafka_offset BIGINT,
    ADD COLUMN IF NOT EXISTS kafka_timestamp BIGINT;
ALTER TABLE cps_data.network_data
    ADD COLUMN IF NOT EXISTS kafka_topic TEXT,
    ADD COLUMN IF NOT EXISTS kafka_partition INTEGER,
    ADD COLUMN IF NOT EXISTS kafka_offset BIGINT,
    ADD COLUMN IF NOT EXISTS kafka_timestamp BIGINT;
ALTER TABLE cps_data.application_data
    ADD COLUMN IF NOT EXISTS kafka_topic TEXT,
    ADD COLUMN IF NOT EXISTS kafka_partition INTEGER,
    ADD COLUMN IF NOT EXISTS kafka_offset BIGINT,
    ADD COLUMN IF NOT EXISTS kafka_timestamp BIGINT;

CREATE UNIQUE INDEX IF NOT EXISTS idx_sensor_kafka_position
    ON cps_data.sensor_data (kafka_topic, kafka_partition, kafka_offset, kafka_timestamp);
CREATE UNIQUE INDEX IF NOT EXISTS idx_network_kafka_position
    ON cps_data.network_data (kafka_topic, kafka_partition, kafka_offset, kafka_timestamp);
CREATE UNIQUE INDEX IF NOT EXISTS idx_application_kafka_position
    ON cps_data.application_data (kafka_topic, kafka_partition, kafka_offset, kafka_timestamp);
