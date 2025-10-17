import os

# Database Configuration
DATABASE = {
    "host": os.getenv("DB_HOST", "localhost"),
    "port": int(os.getenv("DB_PORT", "5432")),
    "user": os.getenv("DB_USER", "cps_user"),
    "password": os.getenv("DB_PASSWORD", "secure_password"),
    "db_name": os.getenv("DB_NAME", "cps_data"),
    "mock": os.getenv("DB_MOCK", "True").lower() == "true"
}

# Kafka Configuration
KAFKA = {
    "bootstrap_servers": os.getenv("KAFKA_BOOTSTRAP_SERVERS", "localhost:9092").split(","),
    "topics": {
        "sensor": os.getenv("KAFKA_TOPIC_SENSOR", "sensor_data"),
        "network": os.getenv("KAFKA_TOPIC_NETWORK", "network_data"),
        "application": os.getenv("KAFKA_TOPIC_APP", "app_data")
    }
}

# Logging Configuration
LOGGING = {
    "log_file": os.getenv("LOG_FILE", "logs/cps_detection.log"),
    "log_level": os.getenv("LOG_LEVEL", "INFO")
}

def validate_config():
    """Validate critical configuration."""
    if not DATABASE['mock'] and not all([DATABASE['host'], DATABASE['user'], DATABASE['password']]):
        raise ValueError("PostgreSQL config incomplete when DB_MOCK=False")
    if not KAFKA['bootstrap_servers']:
        raise ValueError("Kafka bootstrap servers required")

validate_config()