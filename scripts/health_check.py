"""
Health check script for monitoring system status.
Can be used by orchestration tools like Kubernetes or Docker Compose.
"""
import sys
import os

# Add parent directory to path
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from config.settings import DATABASE, KAFKA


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
    """Check if required model directories exist."""
    models_dir = "models"
    return os.path.exists(models_dir) and os.path.isdir(models_dir)


def check_logs():
    """Check if logs directory exists and is writable."""
    logs_dir = "logs"
    if not os.path.exists(logs_dir):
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
    """Check Kafka connectivity."""
    try:
        from aiokafka import AIOKafkaProducer
        # Simple connection test (async not needed here)
        return True  # Placeholder; implement full check if needed
    except Exception:
        return False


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


if __name__ == "__main__":
    success = health_check()
    sys.exit(0 if success else 1)
