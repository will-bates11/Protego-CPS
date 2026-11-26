#!/usr/bin/env bash
# Check the database privileges of a running compose stack (see "Database
# roles" in DEPLOYMENT.md). Each check runs inside the service's own container,
# connected as that service's login role, so it shows what a compromised
# container could do:
#
#   ingest       may add records; may not read findings or record contents
#   protego-cps  may read records and write findings; may not add records,
#                delete anything or create tables
#   trainer      may read records; may not write findings or records
#   pruner       may delete; may not add records
#
# It also checks the hardening of the running application containers, and
# reports who owns the schema and how many records each layer holds,
# which shows that an upgrade from a stack that used the owner everywhere kept
# its data. Run it from the repository root against a stack started with
# `docker compose up -d`; extra compose arguments go in COMPOSE_ARGS, for
# example COMPOSE_ARGS="-f docker-compose.yml -f docker-compose.tls.yml".
# In the stack without Kafka (docker-compose.direct.yml) there is no ingest
# service: name the one that stores records as INGEST_SERVICE, for example
# INGEST_SERVICE=test-data-generator or INGEST_SERVICE=mqtt-bridge.
# Exits 1 if any check fails.
set -euo pipefail

COMPOSE=(docker compose ${COMPOSE_ARGS:-})
INGEST_SERVICE=${INGEST_SERVICE:-ingest}

# Runs inside a container: connects as the container's own login and checks
# each argument. allow:SQL and deny:SQL run a statement (rolled back) and
# expect it to succeed or be refused. exact:TABLE=PRIV,PRIV;... compares the
# login's effective privileges on every cps_data table with the list (tables
# not listed: none), and expects no CREATE on the schema or the database. The
# expected privileges match tests/test_database_roles.py.
CHECK='
import os, sys
import psycopg2
from psycopg2 import errors

user = os.environ["DB_USER"]
with open(os.environ["DB_PASSWORD_FILE"], encoding="utf-8") as f:
    password = f.read().rstrip("\r\n")
conn = psycopg2.connect(
    host=os.environ["DB_HOST"], port=os.environ["DB_PORT"], dbname=os.environ["DB_NAME"],
    user=user, password=password,
)
failed = 0
with conn.cursor() as cur:
    cur.execute(
        "SELECT rolsuper OR rolcreaterole OR rolcreatedb FROM pg_roles WHERE rolname = current_user"
    )
    if cur.fetchone()[0]:
        print("FAIL", user, "has elevated attributes")
        failed += 1
conn.rollback()
PRIVILEGES = ("SELECT", "INSERT", "UPDATE", "DELETE", "TRUNCATE", "REFERENCES", "TRIGGER")
for check in sys.argv[1:]:
    expect, statement = check.split(":", 1)
    if expect == "exact":
        wanted = {}
        for item in filter(None, statement.split(";")):
            table, privileges = item.split("=")
            wanted[table] = set(filter(None, privileges.split(",")))
        with conn.cursor() as cur:
            cur.execute("SELECT tablename FROM pg_tables WHERE schemaname = %s", ["cps_data"])
            tables = sorted(row[0] for row in cur.fetchall())
            wrong = 0
            for table in tables:
                granted = set()
                for privilege in PRIVILEGES:
                    cur.execute(
                        "SELECT has_table_privilege(current_user, %s, %s)",
                        [f"cps_data.{table}", privilege],
                    )
                    if cur.fetchone()[0]:
                        granted.add(privilege)
                expected = wanted.get(table, set())
                if granted != expected:
                    wrong += 1
                    print("FAIL", user + ":", table, "has", sorted(granted), "expected", sorted(expected))
            cur.execute(
                "SELECT has_schema_privilege(current_user, %s, %s), "
                "has_database_privilege(current_user, current_database(), %s)",
                ["cps_data", "CREATE", "CREATE"],
            )
            creates = cur.fetchone()
        conn.rollback()
        if any(creates):
            wrong += 1
            print("FAIL", user + ": can create objects in the schema or the database")
        failed += bool(wrong)
        print("ok  " if not wrong else "FAIL", user + ":", "exact privileges on", len(tables), "tables")
        continue
    try:
        with conn.cursor() as cur:
            cur.execute(statement)
        outcome = "allow"
    except errors.InsufficientPrivilege:
        outcome = "deny"
    finally:
        conn.rollback()
    ok = outcome == expect
    failed += not ok
    print("ok  " if ok else "FAIL", user + ":", expect, statement)
sys.exit(1 if failed else 0)
'

RECORDS="sensor_data network_data application_data"
OUTPUTS="anomalies detection_checkpoint alert_deliveries incidents"
# exact:... for the given tables, each with the given privileges.
grants() {
  local privileges=$1 table spec=""
  shift
  for table in "$@"; do spec+="$table=$privileges;"; done
  printf '%s' "$spec"
}

failures=0
run_check() {
  local how=$1 service=$2
  shift 2
  local cmd
  if [[ $how == exec ]]; then
    cmd=("${COMPOSE[@]}" exec -T "$service" python -c "$CHECK" "$@")
  else
    cmd=("${COMPOSE[@]}" --profile train --profile retention --profile view run --rm --no-deps -T
         --entrypoint python "$service" -c "$CHECK" "$@")
  fi
  if ! "${cmd[@]}"; then
    failures=$((failures + 1))
  fi
}

echo "== $INGEST_SERVICE (ingestion)"
run_check exec "$INGEST_SERVICE" \
  "exact:$(grants INSERT $RECORDS)" \
  "allow:SELECT id FROM cps_data.sensor_data LIMIT 1" \
  "deny:SELECT measurements FROM cps_data.sensor_data LIMIT 1" \
  "deny:SELECT * FROM cps_data.anomalies LIMIT 1" \
  "deny:DELETE FROM cps_data.sensor_data" \
  "deny:CREATE TABLE cps_data.check_ingest (x int)"

echo "== protego-cps (detection)"
run_check exec protego-cps \
  "exact:$(grants SELECT $RECORDS)$(grants SELECT,INSERT,UPDATE $OUTPUTS)$(grants SELECT,UPDATE detection_leases)$(grants SELECT,INSERT,UPDATE,DELETE detection_instances)" \
  "allow:SELECT * FROM cps_data.sensor_data LIMIT 1" \
  "allow:SELECT * FROM cps_data.anomalies LIMIT 1" \
  "allow:SELECT shard FROM cps_data.detection_leases WHERE shard = 0 FOR SHARE" \
  "deny:INSERT INTO cps_data.detection_leases (shard) VALUES (16)" \
  "deny:DELETE FROM cps_data.detection_leases" \
  "deny:INSERT INTO cps_data.sensor_data (timestamp) VALUES (now())" \
  "deny:DELETE FROM cps_data.anomalies" \
  "deny:DROP TABLE cps_data.sensor_data" \
  "deny:CREATE TABLE cps_data.check_detect (x int)" \
  "deny:CREATE TABLE public.check_detect (x int)"

echo "== trainer"
run_check run trainer \
  "exact:$(grants SELECT $RECORDS)" \
  "allow:SELECT * FROM cps_data.sensor_data LIMIT 1" \
  "deny:INSERT INTO cps_data.anomalies (anomaly_layer) VALUES ('sensor')" \
  "deny:UPDATE cps_data.anomalies SET anomaly_layer = 'x'" \
  "deny:INSERT INTO cps_data.sensor_data (timestamp) VALUES (now())" \
  "deny:CREATE TABLE cps_data.check_train (x int)"

echo "== pruner"
run_check run pruner \
  "exact:$(grants SELECT,DELETE $RECORDS anomalies incidents)" \
  "allow:DELETE FROM cps_data.sensor_data WHERE false" \
  "deny:INSERT INTO cps_data.sensor_data (timestamp) VALUES (now())" \
  "deny:CREATE TABLE cps_data.check_prune (x int)"

echo "== view"
run_check run view \
  "exact:$(grants SELECT anomalies incidents)" \
  "allow:SELECT * FROM cps_data.anomalies LIMIT 1" \
  "allow:SELECT * FROM cps_data.incidents LIMIT 1" \
  "deny:SELECT * FROM cps_data.sensor_data LIMIT 1" \
  "deny:SELECT * FROM cps_data.alert_deliveries LIMIT 1" \
  "deny:SELECT * FROM cps_data.detection_checkpoint LIMIT 1" \
  "deny:UPDATE cps_data.anomalies SET anomaly_layer = 'x'" \
  "deny:DELETE FROM cps_data.incidents" \
  "deny:CREATE TABLE cps_data.check_view (x int)"

echo "== ownership and data"
"${COMPOSE[@]}" exec -T postgres sh -c 'psql -v ON_ERROR_STOP=1 -U "$POSTGRES_USER" -d "$POSTGRES_DB" -At -c "
  SELECT '\''schema owner: '\'' || nspowner::regrole FROM pg_namespace WHERE nspname = '\''cps_data'\'';
  SELECT '\''tables not owned by protego_migrate: '\'' || count(*) FROM pg_tables
    WHERE schemaname = '\''cps_data'\'' AND tableowner <> '\''protego_migrate'\'';
  SELECT '\''records: sensor '\'' || (SELECT count(*) FROM cps_data.sensor_data)
    || '\'', network '\'' || (SELECT count(*) FROM cps_data.network_data)
    || '\'', application '\'' || (SELECT count(*) FROM cps_data.application_data);"'

# Container hardening (see "Container hardening" in DEPLOYMENT.md): every
# running application container has a read-only root filesystem, no
# capabilities and no-new-privileges. The MQTT bridge
# (docker-compose.bridge.yml) is among them when it runs.
echo "== container hardening"
for service in ingest protego-cps trainer pruner view test-data-generator mqtt-bridge; do
  for container in $("${COMPOSE[@]}" ps -q "$service" 2>/dev/null); do
    state=$(docker inspect "$container" --format \
      '{{.HostConfig.ReadonlyRootfs}} {{.HostConfig.CapDrop}} {{.HostConfig.SecurityOpt}}')
    name=$(docker inspect "$container" --format '{{.Name}}')
    if [[ $state == "true [ALL] [no-new-privileges:true]" ]]; then
      echo "ok   ${name#/}: read-only root, no capabilities, no-new-privileges"
    else
      echo "FAIL ${name#/}: read-only root, capabilities dropped, security options: $state"
      failures=$((failures + 1))
    fi
  done
done

# The MQTT bridge, when it runs, has no database settings beyond DB_MOCK: it
# never connects to the database, so its container must hold no login and
# none of the key volumes (database passwords, model signing keys). Storing
# records itself (INGEST_TRANSPORT=direct), it holds the ingester's login and
# that password alone, and its privileges are checked above as INGEST_SERVICE.
for container in $("${COMPOSE[@]}" ps -q mqtt-bridge 2>/dev/null); do
  echo "== mqtt-bridge"
  name=$(docker inspect "$container" --format '{{.Name}}')
  if docker inspect "$container" --format '{{range .Config.Env}}{{println .}}{{end}}' |
    grep -qx 'INGEST_TRANSPORT=direct'; then
    user=$(docker inspect "$container" --format '{{range .Config.Env}}{{println .}}{{end}}' |
      sed -n 's/^DB_USER=//p')
    mounts=$(docker inspect "$container" --format \
      '{{range .Mounts}}{{println .Destination}}{{end}}' | grep '^/app/keys' | tr '\n' ' ' || true)
    if [[ $user == protego_ingester && $mounts == "/app/keys/db/ingest " ]]; then
      echo "ok   ${name#/}: stores records as protego_ingester, with that password only"
    else
      echo "FAIL ${name#/}: database user ${user:-none}; key volumes: ${mounts:-none}"
      failures=$((failures + 1))
    fi
    continue
  fi
  settings=$(docker inspect "$container" --format '{{range .Config.Env}}{{println .}}{{end}}' |
    grep -E '^DB_' | grep -v '^DB_MOCK=true$' | cut -d= -f1 | tr '\n' ' ' || true)
  keys=$(docker inspect "$container" --format \
    '{{range .Mounts}}{{println .Destination}}{{end}}' | grep -c '^/app/keys' || true)
  if [[ -z $settings && $keys == 0 ]]; then
    echo "ok   ${name#/}: no database settings, no key volumes"
  else
    echo "FAIL ${name#/}: database settings: ${settings:-none}; key volumes mounted: $keys"
    failures=$((failures + 1))
  fi
done

if ((failures)); then
  echo "$failures service(s) failed their checks" >&2
  exit 1
fi
echo "All privilege checks passed"
