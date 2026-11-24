"""
Application configuration, read from environment variables.

load_settings() parses and validates a mapping of variables and is safe to
call from tests. The module-level constants are built from os.environ at
import time, so a process with invalid configuration fails at startup rather
than part way through a run.

Secrets (DB_PASSWORD, KAFKA_SASL_PASSWORD) may instead be supplied through a
file named by the matching *_FILE variable, which suits Docker and Kubernetes
secrets. Model signing keys are always files: MODEL_SIGNING_KEY_FILE (the
trainer's private key) and MODEL_TRUSTED_KEYS_FILE (the detection service's
public keys); they are read by the commands that use them, not here. Error
messages name the variable but never include its value.
"""

import os
import re
from dataclasses import dataclass, field

from protego_cps.config.errors import ConfigError

_TRUE = {"1", "true", "yes", "on"}
_FALSE = {"0", "false", "no", "off"}

# Placeholder passwords that appear in examples and must never reach a real database.
_PLACEHOLDER_PASSWORDS = {"secure_password", "password", "changeme", "change-me", "change_me"}

_SECURITY_PROTOCOLS = {"PLAINTEXT", "SSL", "SASL_PLAINTEXT", "SASL_SSL"}
_SASL_MECHANISMS = {"PLAIN", "SCRAM-SHA-256", "SCRAM-SHA-512"}

MIN_SIGNING_KEY_LENGTH = 32
# How many times further from normal a retrained deviation model's threshold may
# lie than the model's in service before `protego-cps train` refuses it (#80).
MAX_THRESHOLD_RISE = 10.0


@dataclass(frozen=True)
class Settings:
    database: dict
    kafka: dict
    logging: dict
    model_dir: str
    ingestion: dict = field(default_factory=dict)
    detection: dict = field(default_factory=dict)
    correlation: dict = field(default_factory=dict)
    service: dict = field(default_factory=dict)
    status: dict = field(default_factory=dict)
    alerts: dict = field(default_factory=dict)
    # Device class name -> source_id patterns; empty when DEVICE_CLASSES_FILE is unset.
    device_classes: dict = field(default_factory=dict)
    # Device class name -> layer -> LayerFeatures, for classes with their own fields.
    class_features: dict = field(default_factory=dict)
    # Layer -> topic -> allowed source_id patterns; empty when SOURCE_TOPICS_FILE is unset.
    source_topics: dict = field(default_factory=dict)
    # Layer -> LayerFeatures; the built-in definitions when FEATURES_FILE is unset.
    features: dict = field(default_factory=dict)
    # Paths of the model key files (see model_keys()).
    model_keys: dict = field(default_factory=dict)
    # The build the code came from (see _build()), recorded in model provenance.
    build: dict = field(default_factory=dict)
    # The version 1 HMAC secret (MODEL_SIGNING_KEY), used only by `models convert`,
    # which checks it with legacy_hmac_key(). Excluded from repr so it never
    # appears in logs or tracebacks.
    legacy_hmac_key: bytes | None = field(default=None, repr=False)


def _get(env, name, default=None):
    value = env.get(name)
    if value is None:
        return default
    return value.strip()


def _secret(env, name):
    """Read a secret from NAME or from the file named by NAME_FILE."""
    direct = env.get(name)
    file_name = _get(env, f"{name}_FILE")
    if direct and file_name:
        raise ConfigError(f"Set only one of {name} and {name}_FILE")
    if file_name:
        try:
            with open(file_name, encoding="utf-8") as f:
                return f.read().rstrip("\r\n")
        except OSError as e:
            raise ConfigError(f"Cannot read {name}_FILE: {e.strerror}") from None
    return direct


def _bool(env, name, default):
    raw = _get(env, name)
    if raw is None or raw == "":
        return default
    value = raw.lower()
    if value in _TRUE:
        return True
    if value in _FALSE:
        return False
    raise ConfigError(f"{name} must be one of true/false, yes/no, on/off, 1/0")


def _int(env, name, default, minimum, maximum):
    raw = _get(env, name)
    if raw is None or raw == "":
        return default
    try:
        value = int(raw)
    except ValueError:
        raise ConfigError(f"{name} must be an integer") from None
    if not minimum <= value <= maximum:
        raise ConfigError(f"{name} must be between {minimum} and {maximum}")
    return value


def _float(env, name, default, minimum, maximum):
    raw = _get(env, name)
    if raw is None or raw == "":
        return default
    try:
        value = float(raw)
    except ValueError:
        raise ConfigError(f"{name} must be a number") from None
    # The comparison also rejects NaN.
    if not minimum <= value <= maximum:
        raise ConfigError(f"{name} must be between {minimum} and {maximum}")
    return value


def _stuck_factor(env):
    value = _float(env, "STUCK_VALUE_FACTOR", 0.0, 0.0, 1000.0)
    if 0 < value < 1:
        raise ConfigError("STUCK_VALUE_FACTOR must be 0 (off) or between 1 and 1000")
    return value


def _required(env, name, default=None):
    value = _get(env, name, default)
    if not value:
        raise ConfigError(f"{name} is required")
    return value


def _existing_file(env, name):
    path = _get(env, name)
    if not path:
        return None
    if not os.path.isfile(path):
        raise ConfigError(f"{name} does not name a readable file")
    return path


def _bootstrap_servers(env):
    raw = _get(env, "KAFKA_BOOTSTRAP_SERVERS", "localhost:9092")
    servers = [s.strip() for s in raw.split(",") if s.strip()]
    if not servers:
        raise ConfigError("KAFKA_BOOTSTRAP_SERVERS must list at least one host:port")
    for server in servers:
        host, sep, port = server.rpartition(":")
        if not sep or not host or not port.isdigit() or not 1 <= int(port) <= 65535:
            raise ConfigError("KAFKA_BOOTSTRAP_SERVERS entries must be host:port")
    return servers


def _database(env):
    mock = _bool(env, "DB_MOCK", False)
    database = {
        "host": _get(env, "DB_HOST", "localhost"),
        "port": _int(env, "DB_PORT", 5432, 1, 65535),
        "user": _get(env, "DB_USER", "cps_user"),
        "password": _secret(env, "DB_PASSWORD"),
        "db_name": _get(env, "DB_NAME", "cps_data"),
        "mock": mock,
        # Apply pending schema migrations when detect or train starts. Turn off
        # when the runtime user has no DDL rights and `protego-cps migrate`
        # runs separately as a privileged user.
        "auto_migrate": _bool(env, "DB_AUTO_MIGRATE", True),
    }
    if not mock:
        for key, name in (("host", "DB_HOST"), ("user", "DB_USER"), ("db_name", "DB_NAME")):
            if not database[key]:
                raise ConfigError(f"{name} is required when DB_MOCK is false")
        if not database["password"]:
            raise ConfigError("DB_PASSWORD (or DB_PASSWORD_FILE) is required when DB_MOCK is false")
        if database["password"].lower() in _PLACEHOLDER_PASSWORDS:
            raise ConfigError("DB_PASSWORD is set to a placeholder value; choose a real password")
    return database


def _kafka(env):
    protocol = _get(env, "KAFKA_SECURITY_PROTOCOL", "PLAINTEXT").upper()
    if protocol not in _SECURITY_PROTOCOLS:
        raise ConfigError(
            f"KAFKA_SECURITY_PROTOCOL must be one of {', '.join(sorted(_SECURITY_PROTOCOLS))}"
        )

    kafka = {
        "bootstrap_servers": _bootstrap_servers(env),
        "topics": {
            "sensor": _required(env, "KAFKA_TOPIC_SENSOR", "sensor_data"),
            "network": _required(env, "KAFKA_TOPIC_NETWORK", "network_data"),
            "application": _required(env, "KAFKA_TOPIC_APP", "app_data"),
        },
        "group_id": _required(env, "KAFKA_GROUP_ID", "protego-cps"),
        "security_protocol": protocol,
        "ssl_cafile": _existing_file(env, "KAFKA_SSL_CAFILE"),
        "ssl_certfile": _existing_file(env, "KAFKA_SSL_CERTFILE"),
        "ssl_keyfile": _existing_file(env, "KAFKA_SSL_KEYFILE"),
        "sasl_mechanism": None,
        "sasl_username": None,
        "sasl_password": None,
        "max_message_bytes": _int(env, "KAFKA_MAX_MESSAGE_BYTES", 65536, 1, 10 * 1024 * 1024),
    }

    if bool(kafka["ssl_certfile"]) != bool(kafka["ssl_keyfile"]):
        raise ConfigError("KAFKA_SSL_CERTFILE and KAFKA_SSL_KEYFILE must be set together")

    if protocol.startswith("SASL_"):
        mechanism = _required(env, "KAFKA_SASL_MECHANISM").upper()
        if mechanism not in _SASL_MECHANISMS:
            raise ConfigError(
                f"KAFKA_SASL_MECHANISM must be one of {', '.join(sorted(_SASL_MECHANISMS))}"
            )
        if protocol == "SASL_PLAINTEXT" and mechanism == "PLAIN":
            # PLAIN sends the password itself; without TLS it crosses the network in clear text.
            raise ConfigError(
                "KAFKA_SASL_MECHANISM PLAIN requires KAFKA_SECURITY_PROTOCOL=SASL_SSL"
            )
        password = _secret(env, "KAFKA_SASL_PASSWORD")
        if not password:
            raise ConfigError("KAFKA_SASL_PASSWORD (or KAFKA_SASL_PASSWORD_FILE) is required")
        kafka["sasl_mechanism"] = mechanism
        kafka["sasl_username"] = _required(env, "KAFKA_SASL_USERNAME")
        kafka["sasl_password"] = password

    return kafka


def _logging(env):
    level = _get(env, "LOG_LEVEL", "INFO").upper()
    if level not in {"DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"}:
        raise ConfigError("LOG_LEVEL must be one of DEBUG, INFO, WARNING, ERROR, CRITICAL")
    return {
        "log_file": _get(env, "LOG_FILE", "logs/cps_detection.log"),
        "log_level": level,
    }


# Ten years: a larger past skew is no different from no limit (0).
MAX_PAST_SKEW_LIMIT = 10 * 365 * 86400


def _ingestion(env):
    return {
        "batch_size": _int(env, "INGEST_BATCH_SIZE", 500, 1, 10000),
        "flush_seconds": _float(env, "INGEST_FLUSH_SECONDS", 1.0, 0.05, 60.0),
        # Event times older than this before ingestion are replaced with the
        # ingest time; 0 trusts any past time, for replaying historical data.
        "max_past_skew_seconds": _int(
            env, "INGEST_MAX_PAST_SKEW_SECONDS", 86400, 0, MAX_PAST_SKEW_LIMIT
        ),
        "mock_max_rows": _int(env, "MOCK_MAX_ROWS", 100_000, 1, 10_000_000),
    }


_DETECTORS = {"isolation_forest", "one_class_svm", "deviation"}


# Defaults that depend on the detector (see DEPLOYMENT.md, "Detection models").
_DEFAULT_CONTAMINATION = {"deviation": 0.0003}
_DEFAULT_ALPHA = {"deviation": 1e-9}


def _detection(env):
    detector = _get(env, "DETECTOR", "deviation").lower()
    if detector not in _DETECTORS:
        raise ConfigError(f"DETECTOR must be one of {', '.join(sorted(_DETECTORS))}")
    default = _DEFAULT_CONTAMINATION.get(detector, 0.01)
    contamination = (_get(env, "DETECTOR_CONTAMINATION") or str(default)).lower()
    if contamination == "auto" and detector == "deviation":
        raise ConfigError("DETECTOR_CONTAMINATION cannot be auto with DETECTOR=deviation")
    if contamination != "auto":
        # Down to 1e-6: with relations and lag features, 0.00003 (about the most
        # extreme held-out record) is recommended (see DEPLOYMENT.md).
        contamination = _float(env, "DETECTOR_CONTAMINATION", default, 0.000001, 0.5)
    return {
        "detector": detector,
        # IsolationForest: the threshold is set so this share of the (assumed
        # normal) training data scores as anomalous, i.e. the target false
        # positive rate. "auto" uses the paper's fixed offset instead, which
        # flags far more records on typical data.
        "contamination": contamination,
        "n_estimators": _int(env, "DETECTOR_N_ESTIMATORS", 200, 10, 5000),
        # OneClassSVM: upper bound on the share of training rows treated as outliers.
        "nu": _float(env, "DETECTOR_NU", 0.01, 0.0001, 0.5),
        "random_state": _int(env, "DETECTOR_RANDOM_STATE", 42, 0, 2**32 - 1),
        # Training score quantile at or below which one record is a strong anomaly.
        "strong_quantile": _float(env, "DETECTOR_STRONG_QUANTILE", 0.0002, 0.0, 0.1),
    }


def _alpha(env, detector):
    default = _DEFAULT_ALPHA.get(detector, "auto")
    raw = (_get(env, "CORRELATION_ALPHA") or str(default)).lower()
    if raw == "auto":
        return "auto"
    return _float(env, "CORRELATION_ALPHA", default, 1e-12, 0.5)


def _correlation(env, detector):
    return {
        "window_seconds": _int(env, "CORRELATION_WINDOW_SECONDS", 60, 1, 86400),
        "min_layers": _int(env, "CORRELATION_MIN_LAYERS", 2, 1, 3),
        # Significance level for "this layer has more anomalies in the window
        # than its false positive rate explains". "auto" uses each layer's
        # calibrated false positive rate.
        "alpha": _alpha(env, detector),
        # "tumbling": fixed windows; "sliding": windows starting every quarter window.
        "mode": _correlation_mode(env),
        # Layers significant in a source's findings up to this many windows away
        # count towards a finding's correlation (see FindingLinker); 0 turns it off.
        "lookback_windows": _int(env, "CORRELATION_LOOKBACK_WINDOWS", 2, 0, 100),
    }


_CORRELATION_MODES = ("tumbling", "sliding")


def _correlation_mode(env):
    mode = _get(env, "CORRELATION_MODE", "tumbling").lower()
    if mode not in _CORRELATION_MODES:
        raise ConfigError(f"CORRELATION_MODE must be one of {', '.join(_CORRELATION_MODES)}")
    return mode


def _service(env):
    return {
        "detect_interval_seconds": _float(env, "DETECT_INTERVAL_SECONDS", 30.0, 1.0, 3600.0),
        "detect_max_records": _int(env, "DETECT_MAX_RECORDS", 10000, 1, 1_000_000),
        # New source ids judged per window; 0 judges every source.
        "detect_max_new_sources": _int(env, "DETECT_MAX_NEW_SOURCES", 1000, 0, 100_000),
        "model_verify_interval_seconds": _int(env, "MODEL_VERIFY_INTERVAL_SECONDS", 300, 0, 86_400),
        # While catching up, windows wait for their records to be scored, for at
        # most this long; 0 always closes windows by the clock.
        "detect_backlog_max_seconds": _float(
            env, "DETECT_BACKLOG_MAX_SECONDS", 600.0, 0.0, 7 * 86400.0
        ),
        # Detection instances hold leases on shards of the sources (see
        # protego_cps.detection.leases) for this long, renewed every third of it.
        "detect_lease_seconds": _float(env, "DETECT_LEASE_SECONDS", 30.0, 3.0, 3600.0),
        "train_window_hours": _float(env, "TRAIN_WINDOW_HOURS", 24.0, 0.01, 24.0 * 366),
        "train_min_records": _int(env, "TRAIN_MIN_RECORDS", 50, 1, 10_000_000),
        "train_max_records": _int(env, "TRAIN_MAX_RECORDS", 200_000, 1, 10_000_000),
        "train_max_threshold_rise": _float(
            env, "TRAIN_MAX_THRESHOLD_RISE", MAX_THRESHOLD_RISE, 1.0, 1e12
        ),
        # 0 keeps data forever; otherwise the detection service deletes records
        # and findings older than this many days, once an hour.
        "retention_days": _float(env, "RETENTION_DAYS", 0.0, 0.0, 36500.0),
        # A source is warned about once this share of its records, over this
        # many minutes, were outside the model's training range (see
        # protego_cps.detection.outside_share).
        "training_range_warn_share": _float(env, "TRAINING_RANGE_WARN_SHARE", 0.5, 0.01, 1.0),
        "training_range_warn_minutes": _float(
            env, "TRAINING_RANGE_WARN_MINUTES", 60.0, 1.0, 7 * 24 * 60.0
        ),
        # Correlation windows a source must send nothing in a layer, while records
        # keep arriving from elsewhere, to be reported silent; 0 turns it off
        # (see protego_cps.detection.silence).
        "silence_windows": _int(env, "SILENCE_WINDOWS", 2, 0, 1000),
        # Correlation windows without any record of a layer, after it has had some,
        # before the feed of the layer is reported lost; 0 turns it off (see
        # protego_cps.detection.feed).
        "feed_loss_windows": _int(env, "FEED_LOSS_WINDOWS", 3, 0, 10000),
        # Records of each source that training learns, and detection compares, a
        # record with to flag replayed readings; 0 turns it off (see
        # protego_cps.detection.repeats).
        "replay_lookback_records": _int(env, "REPLAY_LOOKBACK_RECORDS", 600, 0, 10_000),
        # Hours of each source's records, one in 16 kept, that a record is also
        # compared with; 0 compares the last REPLAY_LOOKBACK_RECORDS only.
        "replay_long_hours": _int(env, "REPLAY_LONG_HOURS", 24, 0, 168),
        # Resolution steps within which a run of records matching an earlier run
        # of its source counts as a replay; 0 matches exactly only.
        "replay_tolerance_steps": _float(env, "REPLAY_TOLERANCE_STEPS", 4.0, 0.0, 1000.0),
        # How many times its longest unchanged run in training a field's reading
        # must hold to be flagged as stuck; 0, the default, leaves the check off
        # (see protego_cps.detection.stuck).
        "stuck_value_factor": _stuck_factor(env),
    }


_SEVERITIES = ("low", "medium", "high")
_TOPIC = re.compile(r"[A-Za-z0-9._-]{1,249}")


_HOST = re.compile(r"[A-Za-z0-9]([A-Za-z0-9.:_-]{0,252}[A-Za-z0-9])?")


def _status_bind(env):
    """An address, or "facing:NAME" (see protego_cps.status_server.bind_address)."""
    value = _required(env, "STATUS_BIND", "127.0.0.1")
    if value.startswith("facing:") and not _HOST.fullmatch(value[len("facing:") :]):
        raise ConfigError("STATUS_BIND: facing: must be followed by a host name or address")
    return value


def _status(env):
    return {
        # The listener has no authentication; keep it on loopback unless a
        # trusted scraper on another host needs it.
        "bind": _status_bind(env),
        "port": _int(env, "STATUS_PORT", 8000, 0, 65535),
    }


def _alerts(env):
    topic = _get(env, "ALERT_TOPIC", "")
    if topic and not _TOPIC.fullmatch(topic):
        raise ConfigError("ALERT_TOPIC must be a valid Kafka topic name")
    severity = _get(env, "ALERT_MIN_SEVERITY", "medium").lower()
    if severity not in _SEVERITIES:
        raise ConfigError(f"ALERT_MIN_SEVERITY must be one of {', '.join(_SEVERITIES)}")
    return {
        "topic": topic or None,
        "min_severity": severity,
        # Pending alerts older than this are dropped instead of sent late; 0 never drops.
        "max_age_hours": _float(env, "ALERT_MAX_AGE_HOURS", 24.0, 0.0, 24.0 * 366),
        "incident_gap_windows": _incident_gap(env),
        "syslog": _syslog(env),
        "stix": _stix(env),
    }


def _readable(env, name):
    """A file path setting that must name a readable file, or None when unset."""
    path = _get(env, name) or None
    if path is not None and not os.access(path, os.R_OK):
        raise ConfigError(f"{name} cannot be read: {path}")
    return path


def _syslog(env):
    """The syslog exporter (see protego_cps.detection.syslog_export); None when off."""
    from protego_cps.detection.syslog_export import FACILITIES, FORMATS, HOSTNAME, parse_url

    url = _get(env, "ALERT_SYSLOG_URL", "")
    if not url:
        return None
    try:
        target = parse_url(url)
    except ValueError as e:
        raise ConfigError(f"ALERT_SYSLOG_URL {e}") from None
    hostname = _get(env, "ALERT_SYSLOG_HOSTNAME") or None
    if hostname is not None and not HOSTNAME.fullmatch(hostname):
        raise ConfigError(
            "ALERT_SYSLOG_HOSTNAME must be 1 to 255 printable ASCII characters without spaces"
        )
    facility = _get(env, "ALERT_SYSLOG_FACILITY", "local4").lower()
    if facility not in FACILITIES:
        raise ConfigError(f"ALERT_SYSLOG_FACILITY must be one of {', '.join(FACILITIES)}")
    message_format = _get(env, "ALERT_SYSLOG_FORMAT", "cef").lower()
    if message_format not in FORMATS:
        raise ConfigError(f"ALERT_SYSLOG_FORMAT must be one of {', '.join(FORMATS)}")
    tls = {
        "cafile": _readable(env, "ALERT_SYSLOG_CAFILE"),
        "certfile": _readable(env, "ALERT_SYSLOG_CERTFILE"),
        "keyfile": _readable(env, "ALERT_SYSLOG_KEYFILE"),
    }
    if target.transport == "udp" and any(tls.values()):
        raise ConfigError("ALERT_SYSLOG_CAFILE, _CERTFILE and _KEYFILE need a tls:// URL")
    if tls["keyfile"] and not tls["certfile"]:
        raise ConfigError("ALERT_SYSLOG_KEYFILE needs ALERT_SYSLOG_CERTFILE")
    return {
        "url": url,
        "hostname": hostname,
        "facility": facility,
        "message_format": message_format,
        **tls,
    }


def _stix(env):
    """The STIX exporter (see protego_cps.detection.stix_export); None when off."""
    url = _get(env, "ALERT_TAXII_URL", "")
    directory = _get(env, "ALERT_STIX_DIR", "")
    if not url and not directory:
        for name in ("ALERT_TAXII_TOKEN", "ALERT_TAXII_USER", "ALERT_TAXII_PASSWORD"):
            if env.get(name) or env.get(f"{name}_FILE"):
                raise ConfigError(f"{name} needs ALERT_TAXII_URL")
        return None
    if url and directory:
        raise ConfigError("Set only one of ALERT_TAXII_URL and ALERT_STIX_DIR")
    identity = _get(env, "ALERT_STIX_IDENTITY") or None
    if identity is not None and not 1 <= len(identity) <= 256:
        raise ConfigError("ALERT_STIX_IDENTITY must be 1 to 256 characters")
    if directory:
        return {"directory": directory, "identity": identity}
    if not url.startswith("https://"):
        raise ConfigError("ALERT_TAXII_URL must be an https:// URL of a TAXII 2.1 collection")
    if "@" in url.split("/", 3)[2]:
        raise ConfigError(
            "ALERT_TAXII_URL must not hold credentials; use ALERT_TAXII_TOKEN or _USER and "
            "_PASSWORD"
        )
    token = _secret(env, "ALERT_TAXII_TOKEN") or None
    user = _get(env, "ALERT_TAXII_USER") or None
    password = _secret(env, "ALERT_TAXII_PASSWORD") or None
    if token and (user or password):
        raise ConfigError("Use either ALERT_TAXII_TOKEN or ALERT_TAXII_USER and _PASSWORD")
    if bool(user) != bool(password):
        raise ConfigError("ALERT_TAXII_USER and ALERT_TAXII_PASSWORD go together")
    return {
        "url": url,
        "token": token,
        "user": user,
        "password": password,
        "cafile": _readable(env, "ALERT_TAXII_CAFILE"),
        "identity": identity,
    }


def _incident_gap(env):
    """
    Quiet correlation windows allowed between findings of one incident
    (see protego_cps.incidents); None ("off") alerts on every finding.
    """
    raw = (_get(env, "ALERT_INCIDENT_GAP_WINDOWS", "") or "").strip().lower()
    if raw == "off":
        return None
    return _int(env, "ALERT_INCIDENT_GAP_WINDOWS", 1, 0, 1000)


def _device_classes(env):
    """:return: (class -> patterns, class -> layer -> the class's own LayerFeatures)."""
    path = _get(env, "DEVICE_CLASSES_FILE", "")
    if not path:
        return {}, {}
    from protego_cps.device_classes import load_device_class_file

    try:
        return load_device_class_file(path)
    except ValueError as e:
        raise ConfigError(f"DEVICE_CLASSES_FILE is invalid: {e}") from None


def _source_topics(env):
    path = _get(env, "SOURCE_TOPICS_FILE", "")
    if not path:
        return {}
    from protego_cps.source_topics import load_source_topics

    try:
        return load_source_topics(path)
    except ValueError as e:
        raise ConfigError(f"SOURCE_TOPICS_FILE is invalid: {e}") from None


def _features(env):
    from protego_cps.feature_config import DEFAULTS, load_features

    path = _get(env, "FEATURES_FILE", "")
    if not path:
        return dict(DEFAULTS)
    try:
        return load_features(path)
    except ValueError as e:
        raise ConfigError(f"FEATURES_FILE is invalid: {e}") from None


def _model_keys(env):
    return {
        # The trainer's Ed25519 private key (PEM), optionally encrypted.
        "signing_key_file": _get(env, "MODEL_SIGNING_KEY_FILE") or None,
        "signing_key_passphrase_file": _get(env, "MODEL_SIGNING_KEY_PASSPHRASE_FILE") or None,
        # The detection service's trusted Ed25519 public keys (PEM).
        "trusted_keys_file": _get(env, "MODEL_TRUSTED_KEYS_FILE") or None,
    }


_COMMIT = re.compile(r"[0-9a-f]{7,40}")


def _build(env):
    """
    PROTEGO_BUILD_COMMIT: the git commit the code was built from, set by the
    image build; unset for an installation from a source tree.
    """
    commit = (_get(env, "PROTEGO_BUILD_COMMIT") or "").lower() or None
    if commit is not None and not _COMMIT.fullmatch(commit):
        raise ConfigError("PROTEGO_BUILD_COMMIT must be a git commit id (7 to 40 hex digits)")
    return {"commit": commit}


def legacy_hmac_key(value: bytes | None) -> bytes | None:
    """
    Check a version 1 HMAC secret, used only to re-sign models.
    :return: The secret, or None when unset.
    """
    if not value:
        return None
    if len(value) < MIN_SIGNING_KEY_LENGTH:
        raise ConfigError(f"MODEL_SIGNING_KEY must be at least {MIN_SIGNING_KEY_LENGTH} characters")
    return value


def load_settings(env=None):
    """
    Parse and validate configuration.
    :param env: Mapping of environment variables; defaults to os.environ.
    :return: Settings instance.
    :raises ConfigError: If any value is missing or invalid.
    """
    env = os.environ if env is None else env
    detection = _detection(env)
    device_classes, class_features = _device_classes(env)
    return Settings(
        database=_database(env),
        kafka=_kafka(env),
        logging=_logging(env),
        model_dir=_required(env, "MODEL_DIR", "models"),
        ingestion=_ingestion(env),
        detection=detection,
        correlation=_correlation(env, detection["detector"]),
        service=_service(env),
        status=_status(env),
        alerts=_alerts(env),
        device_classes=device_classes,
        class_features=class_features,
        source_topics=_source_topics(env),
        features=_features(env),
        model_keys=_model_keys(env),
        build=_build(env),
        legacy_hmac_key=(env.get("MODEL_SIGNING_KEY") or "").encode("utf-8") or None,
    )


SETTINGS = load_settings()

DATABASE = SETTINGS.database
KAFKA = SETTINGS.kafka
# An empty LOG_FILE disables the file handler; logs always go to stderr so
# container runtimes can collect them.
LOGGING = SETTINGS.logging
# Relative paths resolve against the working directory.
MODEL_DIR = SETTINGS.model_dir
MODEL_KEYS = SETTINGS.model_keys
LEGACY_HMAC_KEY = SETTINGS.legacy_hmac_key
INGESTION = SETTINGS.ingestion
DETECTION = SETTINGS.detection
CORRELATION = SETTINGS.correlation
SERVICE = SETTINGS.service
STATUS = SETTINGS.status
ALERTS = SETTINGS.alerts
DEVICE_CLASSES = SETTINGS.device_classes
CLASS_FEATURES = SETTINGS.class_features
SOURCE_TOPICS = SETTINGS.source_topics
FEATURES = SETTINGS.features
BUILD = SETTINGS.build
