"""
Network data ingestion module.
"""

import asyncio

from protego_cps.ingestion.consumer import consume_layer


async def ingest_network_data():
    """Consume network data from Kafka until cancelled."""
    await consume_layer("network")


if __name__ == "__main__":
    asyncio.run(ingest_network_data())
