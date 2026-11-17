-- Least-privilege PostgreSQL roles for protego-cps.
--
-- Each service connects as its own login role, a member of one of these group
-- roles, so that a compromised service cannot change what another one relies
-- on: the detection service cannot write records, the trainer cannot write
-- findings, and ingestion cannot read or change findings.
--
--   protego_migrate  owns the cps_data schema and its tables; runs `protego-cps migrate`
--   protego_ingest   adds records                       (`protego-cps ingest`)
--   protego_detect   reads records; writes findings, incidents, the detection
--                    checkpoint and alert deliveries   (`protego-cps detect --no-ingest`)
--   protego_train    reads records                      (`protego-cps train`)
--   protego_prune    deletes old records and findings   (`protego-cps prune`)
--   protego_view     reads findings and incidents only  (`protego-cps findings`,
--                    `protego-cps incidents`)
--
-- Apply it after `protego-cps migrate`, and again after every upgrade that adds
-- migrations, as a superuser or as a role with CREATEROLE that owns the cps_data
-- objects. It is idempotent. `protego-cps roles` applies it and creates or
-- updates one login role per service, each a member of exactly one group:
--
--   protego-cps roles --create-passwords \
--     --login protego_detector=detect:/run/secrets/detector ...
--
-- `protego-cps roles --print` prints this file, to apply it by other means.
-- A migrator login should act as protego_migrate (ALTER ROLE ... SET role =
-- 'protego_migrate'), so that tables added by later migrations are owned by
-- the group role too. Run every service except the migrator with
-- DB_AUTO_MIGRATE=false. See "Database roles" in DEPLOYMENT.md.

DO $$
DECLARE
    name text;
BEGIN
    FOREACH name IN ARRAY ARRAY[
        'protego_migrate', 'protego_ingest', 'protego_detect', 'protego_train', 'protego_prune',
        'protego_view'
    ] LOOP
        IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = name) THEN
            EXECUTE format('CREATE ROLE %I NOLOGIN', name);
        END IF;
    END LOOP;
END
$$;

-- Ownership: the schema and every table in it belong to protego_migrate.
-- Sequences behind SERIAL columns follow their tables.
DO $$
DECLARE
    item record;
BEGIN
    IF NOT pg_has_role(current_user, 'protego_migrate', 'MEMBER') THEN
        EXECUTE format('GRANT protego_migrate TO %I', current_user);
    END IF;
    EXECUTE format('GRANT CREATE, CONNECT ON DATABASE %I TO protego_migrate', current_database());
    ALTER SCHEMA cps_data OWNER TO protego_migrate;
    FOR item IN
        SELECT c.relname
        FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
        WHERE n.nspname = 'cps_data' AND c.relkind IN ('r', 'p', 'v', 'm')
    LOOP
        EXECUTE format('ALTER TABLE cps_data.%I OWNER TO protego_migrate', item.relname);
    END LOOP;
END
$$;

-- Nobody else gets anything by default.
REVOKE ALL ON SCHEMA cps_data FROM PUBLIC;
REVOKE ALL ON ALL TABLES IN SCHEMA cps_data
    FROM PUBLIC, protego_ingest, protego_detect, protego_train, protego_prune, protego_view;
REVOKE ALL ON ALL SEQUENCES IN SCHEMA cps_data
    FROM PUBLIC, protego_ingest, protego_detect, protego_train, protego_prune, protego_view;

DO $$
BEGIN
    EXECUTE format(
        'GRANT CONNECT ON DATABASE %I TO protego_ingest, protego_detect, protego_train, '
        'protego_prune, protego_view',
        current_database()
    );
END
$$;
GRANT USAGE ON SCHEMA cps_data
    TO protego_ingest, protego_detect, protego_train, protego_prune, protego_view;

-- Ingestion: add records. RETURNING id needs SELECT on that column only.
GRANT INSERT, SELECT (id) ON cps_data.sensor_data, cps_data.network_data,
    cps_data.application_data TO protego_ingest;
DO $$
DECLARE
    tbl text;
BEGIN
    FOREACH tbl IN ARRAY ARRAY['sensor_data', 'network_data', 'application_data'] LOOP
        EXECUTE format(
            'GRANT USAGE ON SEQUENCE %s TO protego_ingest',
            pg_get_serial_sequence('cps_data.' || tbl, 'id')
        );
    END LOOP;
END
$$;

-- Detection: read records; write findings, incidents, the checkpoint and alert
-- deliveries; hold leases on shards (rows of every shard exist already) and
-- record that it runs.
GRANT SELECT ON cps_data.sensor_data, cps_data.network_data, cps_data.application_data
    TO protego_detect;
GRANT SELECT, INSERT, UPDATE ON cps_data.anomalies, cps_data.detection_checkpoint,
    cps_data.alert_deliveries, cps_data.incidents TO protego_detect;
GRANT SELECT, UPDATE ON cps_data.detection_leases TO protego_detect;
GRANT SELECT, INSERT, UPDATE, DELETE ON cps_data.detection_instances TO protego_detect;
DO $$
BEGIN
    EXECUTE format(
        'GRANT USAGE ON SEQUENCE %s TO protego_detect',
        pg_get_serial_sequence('cps_data.anomalies', 'id')
    );
END
$$;

-- Training: read records.
GRANT SELECT ON cps_data.sensor_data, cps_data.network_data, cps_data.application_data
    TO protego_train;

-- Retention: delete old records and findings (alert deliveries follow their
-- findings through the foreign key), and incidents left without findings.
GRANT SELECT, DELETE ON cps_data.sensor_data, cps_data.network_data,
    cps_data.application_data, cps_data.anomalies, cps_data.incidents TO protego_prune;

-- Viewing: read findings and incidents, nothing else (not the records, the
-- checkpoint or alert deliveries).
GRANT SELECT ON cps_data.anomalies, cps_data.incidents TO protego_view;
