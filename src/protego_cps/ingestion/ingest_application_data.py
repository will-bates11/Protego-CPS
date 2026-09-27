"""
Application data ingestion module.
"""

import asyncio

from protego_cps.ingestion.consumer import consume_layer


async def ingest_application_data():
    """Consume application data from Kafka until cancelled."""
    await consume_layer("application")


if __name__ == "__main__":
    asyncio.run(ingest_application_data())
