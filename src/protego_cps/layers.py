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


def check_layer(layer):
    """Raise ValueError unless layer is one of LAYERS."""
    if layer not in FIELDS:
        raise ValueError(f"Unknown layer: {layer}")
    return layer
