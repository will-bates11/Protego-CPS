"""
The three monitored layers and their fixed measurement fields.

This is the single definition used by ingestion, storage, feature
extraction and detection. Field and table names are interpolated into SQL
as identifiers, so they must only ever come from here.
"""

LAYERS = ("sensor", "network", "application")

FIELDS = {
    "sensor": ("sensor_1", "sensor_2", "sensor_3"),
    "network": ("traffic_1", "traffic_2", "traffic_3"),
    "application": ("log_1", "log_2"),
}

TABLES = {
    "sensor": "sensor_data",
    "network": "network_data",
    "application": "application_data",
}

SCHEMA = "cps_data"

# No reading is taken to be larger than this in magnitude. Ingestion accepts
# any finite number, and squaring one near the largest float (as a standard
# deviation does) overflows to infinity, which no model can score: one such
# record stopped detection (#126). Far beyond any physical quantity in any
# unit and any 64-bit counter, and small enough that its square stays finite.
MAX_READING = 1e30

# Optional identity of the device, host or service that produced a record.
DEFAULT_SOURCE_ID = "unknown"
SOURCE_ID_MAX_LENGTH = 128
SOURCE_ID_PATTERN = r"[A-Za-z0-9._:-]+"


def check_layer(layer: str) -> str:
    """Raise ValueError unless layer is one of LAYERS."""
    if layer not in FIELDS:
        raise ValueError(f"Unknown layer: {layer}")
    return layer


# Detectors that existed before #156. A setting or a model file that names one
# is refused with a message that says to retrain; it never falls back to the
# deviation detector silently.
REMOVED_DETECTORS = ("isolation_forest", "one_class_svm")
