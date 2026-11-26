"""
Health checks for monitoring and container orchestration.

By default checks the database, Kafka broker connectivity and the runtime
directories. With --service it instead asks the running detection or
ingestion service (`protego-cps detect` or `protego-cps ingest`) for its
readiness through the status endpoint.
Exit status 0 means healthy.
"""

import asyncio
import json
import os
import sys
import urllib.error
import urllib.request

from protego_cps.cli.arguments import parse_health as parse_args
from protego_cps.config.settings import (
    ALERTS,
    DATABASE,
    INGESTION,
    KAFKA,
    LOGGING,
    MODEL_DIR,
    SOURCE_TOPICS,
    STATUS,
)
from protego_cps.status_server import bind_address

TIMEOUT_SECONDS = 5


def check_database():
    """Check that the database accepts a connection. :return: (ok, detail)"""
    if DATABASE["mock"]:
        return True, "mock (in-memory; development only)"
    try:
        import psycopg2

        conn = psycopg2.connect(
            host=DATABASE["host"],
            port=DATABASE["port"],
            user=DATABASE["user"],
            password=DATABASE["password"],
            dbname=DATABASE["db_name"],
            connect_timeout=TIMEOUT_SECONDS,
        )
        conn.close()
    except Exception as e:
        return False, f"{type(e).__name__}: {str(e).strip().splitlines()[0]}"
    return True, f"{DATABASE['host']}:{DATABASE['port']}"


async def _kafka_topics():
    from aiokafka import AIOKafkaConsumer

    from protego_cps.kafka_client import connection_options

    consumer = AIOKafkaConsumer(request_timeout_ms=TIMEOUT_SECONDS * 1000, **connection_options())
    try:
        await consumer.start()
        return await consumer.topics()
    finally:
        await consumer.stop()


def check_kafka():
    """Check that a broker answers a metadata request. :return: (ok, detail)"""
    try:
        topics = asyncio.run(asyncio.wait_for(_kafka_topics(), TIMEOUT_SECONDS * 2))
    except Exception as e:
        return False, f"{type(e).__name__}: {e}"
    from protego_cps.source_topics import SourceBinding

    binding = SourceBinding(SOURCE_TOPICS)
    consumed = {t for layer, d in KAFKA["topics"].items() for t in binding.topics(layer, d)}
    missing = sorted(consumed - set(topics))
    if missing:
        # Topics may be created on first write; report without failing.
        return True, f"connected; topics not created yet: {', '.join(missing)}"
    return True, "connected"


def check_models():
    """Check that the model directory exists. :return: (ok, detail)"""
    return os.path.isdir(MODEL_DIR), MODEL_DIR


def check_logs():
    """Check that the log file's directory exists and is writable. :return: (ok, detail)"""
    if not LOGGING["log_file"]:
        return True, "file logging disabled (stderr only)"
    logs_dir = os.path.dirname(LOGGING["log_file"]) or "."
    if not os.path.isdir(logs_dir):
        return False, f"{logs_dir} does not exist"
    test_file = os.path.join(logs_dir, ".health_check")
    try:
        with open(test_file, "w") as f:
            f.write("test")
        os.remove(test_file)
    except OSError as e:
        return False, f"{logs_dir} not writable: {e.strerror}"
    return True, logs_dir


def check_service():
    """Ask the running detection or ingestion service for readiness. :return: (ok, detail)"""
    if not STATUS["port"]:
        return False, "STATUS_PORT is 0, so the service has no status endpoint"
    # A wildcard bind address is reached through loopback from inside the container.
    wildcard = STATUS["bind"] in ("0.0.0.0", "::", "")  # noqa: S104
    try:
        host = "127.0.0.1" if wildcard else bind_address(STATUS["bind"])
        url = f"http://{host}:{STATUS['port']}/readyz"
        with urllib.request.urlopen(url, timeout=TIMEOUT_SECONDS) as response:  # noqa: S310
            body = json.load(response)
            return True, body.get("status", "ready")
    except urllib.error.HTTPError as e:
        try:
            checks = json.load(e).get("checks", {})
        except ValueError:
            checks = {}
        failing = [name for name, ok in checks.items() if not ok]
        return False, f"not ready: {', '.join(failing) or e.code}"
    except (urllib.error.URLError, OSError, ValueError) as e:
        return False, f"unreachable: {e}"


def kafka_in_use(ingestion=None, alerts=None):
    """Whether this deployment uses Kafka at all: for records, or for alerts."""
    ingestion = INGESTION if ingestion is None else ingestion
    alerts = ALERTS if alerts is None else alerts
    return ingestion["transport"] != "direct" or bool(alerts["topic"])


def health_check(skip_kafka=False, service=False):
    """Run the checks and print the results. :return: True if all passed."""
    if service:
        checks = {"service": check_service()}
    else:
        checks = {
            "database": check_database(),
            "models_dir": check_models(),
            "logs_dir": check_logs(),
        }
        if not skip_kafka and kafka_in_use():
            checks["kafka"] = check_kafka()

    print("Health Check Results:")
    for name, (ok, detail) in checks.items():
        print(f"  {name}: {'PASS' if ok else 'FAIL'} ({detail})")
    return all(ok for ok, _ in checks.values())


def main(argv=None):
    """Console entry point. Returns a process exit code."""
    args = parse_args(argv)
    return 0 if health_check(skip_kafka=args.skip_kafka, service=args.service) else 1


if __name__ == "__main__":
    sys.exit(main())
