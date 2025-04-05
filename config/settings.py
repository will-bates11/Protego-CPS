DATABASE = {
    "host": "localhost",
    "port": 5432,
    "user": "cps_user",
    "password": "secure_password",
    "db_name": "cps_data",
    "mock": True
}

KAFKA = {
    "bootstrap_servers": ["localhost:9092"],
    "topics": {
        "sensor": "sensor_data",
        "network": "network_data",
        "application": "app_data"
    }
}

LOGGING = {
    "log_file": "logs/cps_detection.log",
    "log_level": "INFO"
}