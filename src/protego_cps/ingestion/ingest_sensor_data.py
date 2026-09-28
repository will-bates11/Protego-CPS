"""
Sensor data ingestion module.

Running this module is equivalent to `protego-cps ingest --layer sensor`.
"""

import sys


async def ingest_sensor_data():
    """Consume sensor data from Kafka until cancelled."""
    from protego_cps.ingestion.consumer import consume_layer

    await consume_layer("sensor")


if __name__ == "__main__":
    from protego_cps.cli.launcher import ingest_layer

    sys.exit(ingest_layer("sensor"))
