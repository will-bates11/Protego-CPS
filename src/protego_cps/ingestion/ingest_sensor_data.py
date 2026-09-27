"""
Sensor data ingestion module.
"""

import asyncio

from protego_cps.ingestion.consumer import consume_layer


async def ingest_sensor_data():
    """Consume sensor data from Kafka until cancelled."""
    await consume_layer("sensor")


if __name__ == "__main__":
    asyncio.run(ingest_sensor_data())
