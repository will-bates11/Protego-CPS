import pytest


def test_defaults(reload_settings):
    s = reload_settings()
    assert s.DATABASE["host"] == "localhost"
    assert s.DATABASE["port"] == 5432
    assert s.DATABASE["mock"] is True
    assert s.KAFKA["bootstrap_servers"] == ["localhost:9092"]
    assert s.KAFKA["topics"] == {
        "sensor": "sensor_data",
        "network": "network_data",
        "application": "app_data",
    }
    assert s.LOGGING == {"log_file": "logs/cps_detection.log", "log_level": "INFO"}
    assert s.MODEL_DIR == "models"


def test_environment_overrides(reload_settings):
    s = reload_settings(
        DB_HOST="db.internal",
        DB_PORT="6543",
        DB_MOCK="False",
        KAFKA_BOOTSTRAP_SERVERS="k1:9092,k2:9092",
        KAFKA_TOPIC_APP="apps",
        MODEL_DIR="/var/lib/protego/models",
    )
    assert s.DATABASE["host"] == "db.internal"
    assert s.DATABASE["port"] == 6543
    assert s.DATABASE["mock"] is False
    assert s.KAFKA["bootstrap_servers"] == ["k1:9092", "k2:9092"]
    assert s.KAFKA["topics"]["application"] == "apps"
    assert s.MODEL_DIR == "/var/lib/protego/models"


@pytest.mark.parametrize("value", ["true", "TRUE", "True"])
def test_db_mock_true_spellings(reload_settings, value):
    assert reload_settings(DB_MOCK=value).DATABASE["mock"] is True


@pytest.mark.parametrize("value", ["false", "False", "0", "no"])
def test_db_mock_other_values_disable_mock(reload_settings, value):
    assert reload_settings(DB_MOCK=value).DATABASE["mock"] is False


def test_non_integer_port_is_rejected(reload_settings):
    with pytest.raises(ValueError):
        reload_settings(DB_PORT="abc")


def test_empty_password_rejected_when_not_mock(reload_settings):
    with pytest.raises(ValueError, match="PostgreSQL config incomplete"):
        reload_settings(DB_MOCK="False", DB_PASSWORD="")


def test_empty_password_allowed_in_mock_mode(reload_settings):
    assert reload_settings(DB_MOCK="True", DB_PASSWORD="").DATABASE["mock"] is True


@pytest.mark.xfail(strict=True, reason="Empty broker list passes validation, see #8 and #16")
def test_empty_bootstrap_servers_rejected(reload_settings):
    with pytest.raises(ValueError):
        reload_settings(KAFKA_BOOTSTRAP_SERVERS="")
