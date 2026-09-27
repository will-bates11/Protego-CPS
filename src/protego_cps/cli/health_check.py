"""
Health check script for monitoring system status.
Can be used by orchestration tools like Kubernetes or Docker Compose.
"""
import os
import sys

from protego_cps.config.settings import DATABASE, LOGGING, MODEL_DIR


def check_database():
    """Check if database is accessible."""
    try:
        if DATABASE.get('mock', False):
            # Mock database is always available
            return True
        else:
            import psycopg2
            conn = psycopg2.connect(
                host=DATABASE['host'],
                port=DATABASE['port'],
                user=DATABASE['user'],
                password=DATABASE['password'],
                dbname=DATABASE['db_name'],
                connect_timeout=5
            )
            conn.close()
            return True
    except Exception as e:
        print(f"Database check failed: {e}")
        return False


def check_models():
    """Check if the configured model directory exists."""
    return os.path.isdir(MODEL_DIR)


def check_logs():
    """Check that the configured log file's directory exists and is writable."""
    if not LOGGING["log_file"]:
        # File logging is disabled; logs go to stderr only.
        return True
    logs_dir = os.path.dirname(LOGGING["log_file"]) or "."
    if not os.path.isdir(logs_dir):
        return False
    
    # Try to create a test file
    try:
        test_file = os.path.join(logs_dir, ".health_check")
        with open(test_file, 'w') as f:
            f.write("test")
        os.remove(test_file)
        return True
    except Exception as e:
        print(f"Logs directory not writable: {e}")
        return False


def check_kafka():
    """Check that the Kafka client library is available.

    This does not contact the broker yet; a real connectivity check is tracked in #18.
    """
    try:
        import aiokafka  # noqa: F401
    except ImportError:
        return False
    return True


def health_check():
    """Run all health checks."""
    checks = {
        "database": check_database(),
        "models_dir": check_models(),
        "logs_dir": check_logs(),
        "kafka": check_kafka()
    }
    
    all_passed = all(checks.values())
    
    print("Health Check Results:")
    for check_name, result in checks.items():
        status = "✓ PASS" if result else "✗ FAIL"
        print(f"  {check_name}: {status}")
    
    return all_passed


def main():
    """Console entry point. Returns a process exit code."""
    return 0 if health_check() else 1


if __name__ == "__main__":
    sys.exit(main())
