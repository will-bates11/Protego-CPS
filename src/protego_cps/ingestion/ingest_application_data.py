"""
Application data ingestion module.

Running this module is equivalent to `protego-cps ingest --layer application`.
"""

import sys


async def ingest_application_data():
    """Consume application data from Kafka until cancelled."""
    from protego_cps.ingestion.consumer import consume_layer

    await consume_layer("application")


if __name__ == "__main__":
    from protego_cps.cli.launcher import ingest_layer

    sys.exit(ingest_layer("application"))
