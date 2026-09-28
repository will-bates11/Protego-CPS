"""
Network data ingestion module.

Running this module is equivalent to `protego-cps ingest --layer network`.
"""

import sys


async def ingest_network_data():
    """Consume network data from Kafka until cancelled."""
    from protego_cps.ingestion.consumer import consume_layer

    await consume_layer("network")


if __name__ == "__main__":
    from protego_cps.cli.launcher import ingest_layer

    sys.exit(ingest_layer("network"))
