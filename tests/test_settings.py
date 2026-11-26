import pytest

from protego_cps.config.errors import ConfigError
from protego_cps.config.settings import load_settings

REAL_DB = {"DB_PASSWORD": "a-real-database-password"}


def load(**env):
    return load_settings(env)


def test_defaults_require_database_password():
    with pytest.raises(ConfigError, match="DB_PASSWORD .* is required when DB_MOCK is false"):
        load()


def test_mock_mode_defaults():
    s = load(DB_MOCK="true")
    assert s.database["mock"] is True
    assert s.database["port"] == 5432
    assert s.kafka["bootstrap_servers"] == ["localhost:9092"]
    assert s.kafka["topics"] == {
        "sensor": "sensor_data",
        "network": "network_data",
        "application": "app_data",
    }
    assert s.kafka["group_id"] == "protego-cps"
    assert s.kafka["security_protocol"] == "PLAINTEXT"
    assert s.kafka["max_message_bytes"] == 65536
    assert s.logging == {"log_file": "logs/cps_detection.log", "log_level": "INFO"}
    assert s.model_dir == "models"
    assert s.obsolete_signing_key is False
    assert s.model_keys == {
        "signing_key_file": None,
        "signing_key_passphrase_file": None,
        "trusted_keys_file": None,
    }
    assert s.ingestion == {
        "transport": "kafka",
        "batch_size": 500,
        "flush_seconds": 1.0,
        "max_past_skew_seconds": 86400,
        "mock_max_rows": 100_000,
    }
    assert s.correlation == {
        "window_seconds": 60,
        "min_layers": 2,
        "alpha": 1e-9,
        "mode": "tumbling",
        "lookback_windows": 2,
    }
    assert s.detection == {
        "detector": "deviation",
        "contamination": 0.0003,
        "random_state": 42,
    }


def test_database_mode_with_password():
    s = load(**REAL_DB)
    assert s.database["mock"] is False
    assert s.database["password"] == "a-real-database-password"


def test_environment_overrides():
    s = load(
        **REAL_DB,
        DB_HOST="db.internal",
        DB_PORT="6543",
        KAFKA_BOOTSTRAP_SERVERS=" k1:9092 , k2:9093 ,",
        KAFKA_TOPIC_APP="apps",
        KAFKA_GROUP_ID="detectors",
        LOG_LEVEL="debug",
        MODEL_DIR="/var/lib/protego/models",
    )
    assert s.database["host"] == "db.internal"
    assert s.database["port"] == 6543
    assert s.kafka["bootstrap_servers"] == ["k1:9092", "k2:9093"]
    assert s.kafka["topics"]["application"] == "apps"
    assert s.kafka["group_id"] == "detectors"
    assert s.logging["log_level"] == "DEBUG"
    assert s.model_dir == "/var/lib/protego/models"


@pytest.mark.parametrize("value", ["true", "TRUE", "1", "yes", "on"])
def test_boolean_true_spellings(value):
    assert load(DB_MOCK=value).database["mock"] is True


@pytest.mark.parametrize("value", ["false", "False", "0", "no", "off"])
def test_boolean_false_spellings(value):
    assert load(DB_MOCK=value, **REAL_DB).database["mock"] is False


def test_unrecognised_boolean_rejected():
    with pytest.raises(ConfigError, match="DB_MOCK must be one of"):
        load(DB_MOCK="maybe")


@pytest.mark.parametrize("port", ["abc", "0", "65536", "-1", "5432.0"])
def test_invalid_port_rejected(port):
    with pytest.raises(ConfigError, match="DB_PORT"):
        load(DB_MOCK="true", DB_PORT=port)


@pytest.mark.parametrize("password", ["secure_password", "ChangeMe", "password"])
def test_placeholder_password_rejected(password):
    with pytest.raises(ConfigError, match="placeholder"):
        load(DB_PASSWORD=password)


@pytest.mark.parametrize("name", ["DB_HOST", "DB_USER", "DB_NAME"])
def test_empty_database_field_rejected(name):
    with pytest.raises(ConfigError, match=name):
        load(**REAL_DB, **{name: ""})


def test_error_messages_do_not_include_secret_values():
    with pytest.raises(ConfigError) as info:
        load(DB_PASSWORD="secure_password")
    assert "secure_password" not in str(info.value)


def test_password_from_file(tmp_path):
    secret = tmp_path / "db_password"
    secret.write_text("from-a-file\n")
    assert load(DB_PASSWORD_FILE=str(secret)).database["password"] == "from-a-file"


def test_password_and_password_file_are_exclusive(tmp_path):
    secret = tmp_path / "db_password"
    secret.write_text("x")
    with pytest.raises(ConfigError, match="only one of DB_PASSWORD and DB_PASSWORD_FILE"):
        load(DB_PASSWORD="a-real-database-password", DB_PASSWORD_FILE=str(secret))


def test_unreadable_password_file(tmp_path):
    with pytest.raises(ConfigError, match="Cannot read DB_PASSWORD_FILE"):
        load(DB_PASSWORD_FILE=str(tmp_path / "missing"))


@pytest.mark.parametrize("servers", ["", " , ", "localhost", "host:port", ":9092", "h:70000"])
def test_invalid_bootstrap_servers_rejected(servers):
    with pytest.raises(ConfigError, match="KAFKA_BOOTSTRAP_SERVERS"):
        load(DB_MOCK="true", KAFKA_BOOTSTRAP_SERVERS=servers)


def test_empty_topic_rejected():
    with pytest.raises(ConfigError, match="KAFKA_TOPIC_SENSOR"):
        load(DB_MOCK="true", KAFKA_TOPIC_SENSOR="")


def test_invalid_log_level_rejected():
    with pytest.raises(ConfigError, match="LOG_LEVEL"):
        load(DB_MOCK="true", LOG_LEVEL="loud")


# Kafka security


def test_unknown_security_protocol_rejected():
    with pytest.raises(ConfigError, match="KAFKA_SECURITY_PROTOCOL"):
        load(DB_MOCK="true", KAFKA_SECURITY_PROTOCOL="TLS")


def test_ssl_files_must_exist(tmp_path):
    with pytest.raises(ConfigError, match="KAFKA_SSL_CAFILE"):
        load(DB_MOCK="true", KAFKA_SECURITY_PROTOCOL="SSL", KAFKA_SSL_CAFILE=str(tmp_path / "x"))


def test_client_cert_requires_key(tmp_path):
    cert = tmp_path / "cert.pem"
    cert.write_text("x")
    with pytest.raises(ConfigError, match="must be set together"):
        load(DB_MOCK="true", KAFKA_SECURITY_PROTOCOL="SSL", KAFKA_SSL_CERTFILE=str(cert))


def test_sasl_scram_configuration():
    s = load(
        DB_MOCK="true",
        KAFKA_SECURITY_PROTOCOL="sasl_ssl",
        KAFKA_SASL_MECHANISM="scram-sha-512",
        KAFKA_SASL_USERNAME="protego",
        KAFKA_SASL_PASSWORD="kafka-secret",
    )
    assert s.kafka["security_protocol"] == "SASL_SSL"
    assert s.kafka["sasl_mechanism"] == "SCRAM-SHA-512"
    assert s.kafka["sasl_username"] == "protego"
    assert s.kafka["sasl_password"] == "kafka-secret"


@pytest.mark.parametrize(
    ("missing", "message"),
    [
        ("KAFKA_SASL_MECHANISM", "KAFKA_SASL_MECHANISM is required"),
        ("KAFKA_SASL_USERNAME", "KAFKA_SASL_USERNAME is required"),
        ("KAFKA_SASL_PASSWORD", "KAFKA_SASL_PASSWORD .* is required"),
    ],
)
def test_sasl_requires_all_fields(missing, message):
    env = {
        "DB_MOCK": "true",
        "KAFKA_SECURITY_PROTOCOL": "SASL_SSL",
        "KAFKA_SASL_MECHANISM": "SCRAM-SHA-256",
        "KAFKA_SASL_USERNAME": "protego",
        "KAFKA_SASL_PASSWORD": "kafka-secret",
    }
    del env[missing]
    with pytest.raises(ConfigError, match=message):
        load(**env)


def test_sasl_plain_over_plaintext_rejected():
    with pytest.raises(ConfigError, match="PLAIN requires"):
        load(
            DB_MOCK="true",
            KAFKA_SECURITY_PROTOCOL="SASL_PLAINTEXT",
            KAFKA_SASL_MECHANISM="PLAIN",
            KAFKA_SASL_USERNAME="protego",
            KAFKA_SASL_PASSWORD="kafka-secret",
        )


# Model keys


def test_model_key_paths():
    s = load(
        DB_MOCK="true",
        MODEL_SIGNING_KEY_FILE="/keys/private.pem",
        MODEL_SIGNING_KEY_PASSPHRASE_FILE="/keys/pass",
        MODEL_TRUSTED_KEYS_FILE="/keys/trusted.pem",
    )
    assert s.model_keys == {
        "signing_key_file": "/keys/private.pem",
        "signing_key_passphrase_file": "/keys/pass",
        "trusted_keys_file": "/keys/trusted.pem",
    }


def test_the_obsolete_signing_secret_is_noted_but_not_kept():
    # MODEL_SIGNING_KEY signed models before 0.1.0 (#52): only that it is set is recorded.
    key = "k" * 40
    s = load(DB_MOCK="true", MODEL_SIGNING_KEY=key)
    assert s.obsolete_signing_key is True
    assert key not in repr(s)
    assert load(DB_MOCK="true", MODEL_SIGNING_KEY="").obsolete_signing_key is False


# Ingestion and detection


def test_detection_overrides():
    s = load(
        DB_MOCK="true",
        DETECTOR="DEVIATION",
        DETECTOR_CONTAMINATION="0.002",
        DETECTOR_RANDOM_STATE="7",
    )
    assert s.detection == {"detector": "deviation", "contamination": 0.002, "random_state": 7}


@pytest.mark.parametrize("detector", ["isolation_forest", "one_class_svm", "ONE_CLASS_SVM"])
def test_a_removed_detector_is_refused_and_names_the_replacement(detector):
    with pytest.raises(ConfigError) as e:
        load(DB_MOCK="true", DETECTOR=detector)
    message = str(e.value)
    assert f"DETECTOR={detector.lower()} was removed" in message
    assert "the only detector is deviation" in message and "retrain" in message


def test_settings_of_the_removed_detectors_are_not_read():
    # They had no effect on the deviation detector before either.
    s = load(
        DB_MOCK="true",
        DETECTOR_NU="abc",
        DETECTOR_N_ESTIMATORS="1",
        DETECTOR_STRONG_QUANTILE="0.5",
    )
    assert set(s.detection) == {"detector", "contamination", "random_state"}


@pytest.mark.parametrize(
    ("name", "value"),
    [
        ("DETECTOR", "kmeans"),
        ("DETECTOR_CONTAMINATION", "0"),
        ("DETECTOR_CONTAMINATION", "0.9"),
        ("DETECTOR_CONTAMINATION", "nan"),
        ("INGEST_BATCH_SIZE", "0"),
        ("INGEST_FLUSH_SECONDS", "inf"),
        ("INGEST_MAX_PAST_SKEW_SECONDS", "-1"),
        ("INGEST_MAX_PAST_SKEW_SECONDS", "1.5"),
        ("INGEST_MAX_PAST_SKEW_SECONDS", str(10 * 365 * 86400 + 1)),
        ("MOCK_MAX_ROWS", "-5"),
    ],
)
def test_invalid_numeric_and_choice_settings_rejected(name, value):
    with pytest.raises(ConfigError, match=name):
        load(DB_MOCK="true", **{name: value})


def test_ingestion_overrides():
    s = load(
        DB_MOCK="true",
        INGEST_BATCH_SIZE="50",
        INGEST_FLUSH_SECONDS="0.25",
        INGEST_MAX_PAST_SKEW_SECONDS="0",
        MOCK_MAX_ROWS="10",
    )
    assert s.ingestion == {
        "transport": "kafka",
        "batch_size": 50,
        "flush_seconds": 0.25,
        "max_past_skew_seconds": 0,
        "mock_max_rows": 10,
    }


@pytest.mark.parametrize(
    ("name", "value"),
    [
        ("CORRELATION_WINDOW_SECONDS", "0"),
        ("CORRELATION_MIN_LAYERS", "4"),
        ("CORRELATION_ALPHA", "0.9"),
        ("CORRELATION_ALPHA", "sometimes"),
    ],
)
def test_invalid_correlation_settings_rejected(name, value):
    with pytest.raises(ConfigError, match=name):
        load(DB_MOCK="true", **{name: value})


def test_numeric_correlation_alpha():
    assert load(DB_MOCK="true", CORRELATION_ALPHA="0.005").correlation["alpha"] == 0.005


def test_database_and_service_defaults():
    s = load(DB_MOCK="true")
    assert s.database["auto_migrate"] is True
    assert s.service["retention_days"] == 0.0


def test_database_and_service_overrides():
    s = load(DB_MOCK="true", DB_AUTO_MIGRATE="no", RETENTION_DAYS="90")
    assert s.database["auto_migrate"] is False
    assert s.service["retention_days"] == 90.0


def test_status_and_alert_defaults():
    s = load(DB_MOCK="true")
    assert s.status == {"bind": "127.0.0.1", "port": 8000}
    assert s.alerts == {
        "topic": None,
        "min_severity": "medium",
        "max_age_hours": 24.0,
        "incident_gap_windows": 1,
        "syslog": None,
        "stix": None,
    }


def test_status_and_alert_overrides():
    s = load(
        DB_MOCK="true",
        STATUS_PORT="0",
        ALERT_TOPIC="cps_alerts",
        ALERT_MIN_SEVERITY="HIGH",
        ALERT_MAX_AGE_HOURS="0",
        ALERT_INCIDENT_GAP_WINDOWS="3",
    )
    assert s.status["port"] == 0
    assert s.alerts == {
        "topic": "cps_alerts",
        "min_severity": "high",
        "max_age_hours": 0.0,
        "incident_gap_windows": 3,
        "syslog": None,
        "stix": None,
    }
    assert (
        load(DB_MOCK="true", ALERT_INCIDENT_GAP_WINDOWS=" Off ").alerts["incident_gap_windows"]
        is None
    )
    assert load(DB_MOCK="true", ALERT_INCIDENT_GAP_WINDOWS="0").alerts["incident_gap_windows"] == 0


@pytest.mark.parametrize(
    ("name", "value"),
    [
        ("ALERT_TOPIC", "bad topic!"),
        ("ALERT_MIN_SEVERITY", "critical"),
        ("ALERT_MAX_AGE_HOURS", "-1"),
        ("ALERT_INCIDENT_GAP_WINDOWS", "-1"),
        ("ALERT_INCIDENT_GAP_WINDOWS", "1001"),
        ("ALERT_INCIDENT_GAP_WINDOWS", "never"),
        ("STATUS_PORT", "70000"),
    ],
)
def test_invalid_status_and_alert_settings(name, value):
    with pytest.raises(ConfigError, match=name):
        load(DB_MOCK="true", **{name: value})


def test_detector_defaults():
    deviation = load(DB_MOCK="true", DETECTOR_CONTAMINATION="", CORRELATION_ALPHA="")
    assert deviation.detection["contamination"] == 0.0003
    assert deviation.correlation["alpha"] == 1e-9
    assert load(DB_MOCK="true", DETECTOR_CONTAMINATION="0.00003").detection["contamination"] == 3e-5
    with pytest.raises(ConfigError, match="DETECTOR_CONTAMINATION must be between"):
        load(DB_MOCK="true", DETECTOR_CONTAMINATION="0.0000001")
    explicit = load(DB_MOCK="true", DETECTOR_CONTAMINATION="0.001", CORRELATION_ALPHA="auto")
    assert explicit.detection["contamination"] == 0.001 and explicit.correlation["alpha"] == "auto"
    with pytest.raises(ConfigError, match="DETECTOR_CONTAMINATION must be a number"):
        load(DB_MOCK="true", DETECTOR_CONTAMINATION="auto")


def test_build_commit():
    assert load(DB_MOCK="true").build == {"commit": None}
    assert load(DB_MOCK="true", PROTEGO_BUILD_COMMIT="").build == {"commit": None}
    commit = "0123456789abcdef0123456789abcdef01234567"
    assert load(DB_MOCK="true", PROTEGO_BUILD_COMMIT=commit.upper()).build == {"commit": commit}
    assert load(DB_MOCK="true", PROTEGO_BUILD_COMMIT="abc1234").build == {"commit": "abc1234"}


@pytest.mark.parametrize("value", ["abc12", "not-a-commit", "0" * 41, "abc1234\nx"])
def test_invalid_build_commit_rejected(value):
    with pytest.raises(ConfigError, match="PROTEGO_BUILD_COMMIT"):
        load(DB_MOCK="true", PROTEGO_BUILD_COMMIT=value)


def test_training_range_warning_settings():
    service = load(DB_MOCK="true").service
    assert service["training_range_warn_share"] == 0.5
    assert service["training_range_warn_minutes"] == 60.0
    service = load(
        DB_MOCK="true", TRAINING_RANGE_WARN_SHARE="0.8", TRAINING_RANGE_WARN_MINUTES="15"
    ).service
    assert (service["training_range_warn_share"], service["training_range_warn_minutes"]) == (
        0.8,
        15.0,
    )


@pytest.mark.parametrize(
    ("name", "value"),
    [
        ("TRAINING_RANGE_WARN_SHARE", "0"),
        ("TRAINING_RANGE_WARN_SHARE", "1.5"),
        ("TRAINING_RANGE_WARN_MINUTES", "0.5"),
        ("TRAINING_RANGE_WARN_MINUTES", "20000"),
        ("TRAINING_RANGE_WARN_MINUTES", "soon"),
    ],
)
def test_invalid_training_range_warning_settings_rejected(name, value):
    with pytest.raises(ConfigError, match=name):
        load(DB_MOCK="true", **{name: value})


def test_threshold_rise_setting():
    assert load(DB_MOCK="true").service["train_max_threshold_rise"] == 10.0
    service = load(DB_MOCK="true", TRAIN_MAX_THRESHOLD_RISE="3").service
    assert service["train_max_threshold_rise"] == 3.0


@pytest.mark.parametrize("value", ["0.5", "-1", "high"])
def test_invalid_threshold_rise_setting_rejected(value):
    with pytest.raises(ConfigError, match="TRAIN_MAX_THRESHOLD_RISE"):
        load(DB_MOCK="true", TRAIN_MAX_THRESHOLD_RISE=value)


def test_max_new_sources_setting():
    assert load(DB_MOCK="true").service["detect_max_new_sources"] == 1000
    assert load(DB_MOCK="true", DETECT_MAX_NEW_SOURCES="0").service["detect_max_new_sources"] == 0
    for value in ("-1", "100001", "many"):
        with pytest.raises(ValueError, match="DETECT_MAX_NEW_SOURCES"):
            load(DB_MOCK="true", DETECT_MAX_NEW_SOURCES=value)


def test_silence_windows_setting():
    assert load(DB_MOCK="true").service["silence_windows"] == 2
    assert load(DB_MOCK="true", SILENCE_WINDOWS="0").service["silence_windows"] == 0
    assert load(DB_MOCK="true", SILENCE_WINDOWS="5").service["silence_windows"] == 5


@pytest.mark.parametrize("value", ["-1", "1001", "1.5", "often"])
def test_invalid_silence_windows_rejected(value):
    with pytest.raises(ConfigError, match="SILENCE_WINDOWS"):
        load(DB_MOCK="true", SILENCE_WINDOWS=value)


def test_replay_lookback_setting():
    assert load(DB_MOCK="true").service["replay_lookback_records"] == 600
    assert load(DB_MOCK="true", REPLAY_LOOKBACK_RECORDS="0").service["replay_lookback_records"] == 0


@pytest.mark.parametrize("value", ["-1", "10001", "60.5", "all"])
def test_invalid_replay_lookback_rejected(value):
    with pytest.raises(ConfigError, match="REPLAY_LOOKBACK_RECORDS"):
        load(DB_MOCK="true", REPLAY_LOOKBACK_RECORDS=value)


def test_correlation_lookback_setting():
    assert (
        load(DB_MOCK="true", CORRELATION_LOOKBACK_WINDOWS="0").correlation["lookback_windows"] == 0
    )


@pytest.mark.parametrize("value", ["-1", "101", "2.5", "some"])
def test_invalid_correlation_lookback_rejected(value):
    with pytest.raises(ConfigError, match="CORRELATION_LOOKBACK_WINDOWS"):
        load(DB_MOCK="true", CORRELATION_LOOKBACK_WINDOWS=value)


def test_replay_long_hours_setting():
    assert load(DB_MOCK="true").service["replay_long_hours"] == 24
    assert load(DB_MOCK="true", REPLAY_LONG_HOURS="0").service["replay_long_hours"] == 0


def test_replay_tolerance_setting():
    def tolerance(**env):
        return load(DB_MOCK="true", **env).service["replay_tolerance_steps"]

    assert tolerance() == 4.0
    assert tolerance(REPLAY_TOLERANCE_STEPS="0") == 0
    assert tolerance(REPLAY_TOLERANCE_STEPS="2.5") == 2.5


@pytest.mark.parametrize("value", ["-1", "1001", "nan", "steps"])
def test_invalid_replay_tolerance_rejected(value):
    with pytest.raises(ConfigError, match="REPLAY_TOLERANCE_STEPS"):
        load(DB_MOCK="true", REPLAY_TOLERANCE_STEPS=value)


@pytest.mark.parametrize("value", ["-1", "169", "1.5", "day"])
def test_invalid_replay_long_hours_rejected(value):
    with pytest.raises(ConfigError, match="REPLAY_LONG_HOURS"):
        load(DB_MOCK="true", REPLAY_LONG_HOURS=value)


def test_model_verify_interval_setting():
    assert load(DB_MOCK="true").service["model_verify_interval_seconds"] == 300
    zero = load(DB_MOCK="true", MODEL_VERIFY_INTERVAL_SECONDS="0")
    assert zero.service["model_verify_interval_seconds"] == 0
    for value in ("-1", "86401", "soon"):
        with pytest.raises(ValueError, match="MODEL_VERIFY_INTERVAL_SECONDS"):
            load(DB_MOCK="true", MODEL_VERIFY_INTERVAL_SECONDS=value)


def test_status_bind_setting():
    assert load(DB_MOCK="true").status["bind"] == "127.0.0.1"
    assert load(DB_MOCK="true", STATUS_BIND="10.0.0.5").status["bind"] == "10.0.0.5"
    facing = load(DB_MOCK="true", STATUS_BIND="facing:protego-cps-status")
    assert facing.status["bind"] == "facing:protego-cps-status"
    for value in ("facing:", "facing:two words", "facing:-x"):
        with pytest.raises(ConfigError, match="STATUS_BIND"):
            load(DB_MOCK="true", STATUS_BIND=value)
