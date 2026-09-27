"""
Mock database module for testing without PostgreSQL dependency.
"""

from datetime import datetime
from typing import Any

import pandas as pd


class MockDatabase:
    def __init__(self):
        self.sensor_data = []
        self.network_data = []
        self.application_data = []
        self.anomalies = []

    def insert_sensor_data(self, data: dict[str, Any]):
        self.sensor_data.append(
            {
                "timestamp": datetime.now(),
                "sensor_1": data.get("sensor_1", 0.0),
                "sensor_2": data.get("sensor_2", 0.0),
                "sensor_3": data.get("sensor_3", 0.0),
            }
        )

    def insert_network_data(self, data: dict[str, Any]):
        self.network_data.append(
            {
                "timestamp": datetime.now(),
                "traffic_1": data.get("traffic_1", 0.0),
                "traffic_2": data.get("traffic_2", 0.0),
                "traffic_3": data.get("traffic_3", 0.0),
            }
        )

    def insert_application_data(self, data: dict[str, Any]):
        self.application_data.append(
            {
                "timestamp": datetime.now(),
                "log_1": data.get("log_1", 0.0),
                "log_2": data.get("log_2", 0.0),
            }
        )

    def insert_anomaly(self, layer: str, details: dict[str, Any]):
        self.anomalies.append(
            {"timestamp": datetime.now(), "anomaly_layer": layer, "anomaly_details": details}
        )

    def get_sensor_data(self) -> pd.DataFrame:
        return pd.DataFrame(self.sensor_data)

    def get_network_data(self) -> pd.DataFrame:
        return pd.DataFrame(self.network_data)

    def get_application_data(self) -> pd.DataFrame:
        return pd.DataFrame(self.application_data)


# Global instance
mock_db = MockDatabase()
