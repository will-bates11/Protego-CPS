"""
Bridges from OT sources to ingestion (issue #45).

Each bridge is its own process (`protego-cps-bridge <kind>`): it reads an OT
source and produces records, as the JSON messages ingestion validates, to the
layers' Kafka topics. OT protocol libraries and OT network access stay out of
the detection and ingestion services.

With INGEST_TRANSPORT=direct (issue #154) a site without Kafka has the bridge
store the records itself, through the same checks as ingestion (see
protego_cps.ingestion.direct).
"""

from protego_cps.config.settings import INGESTION


def sink_check() -> str:
    """The name of the readiness check for where a bridge's records go."""
    return "database_sink" if INGESTION["transport"] == "direct" else "kafka_producer"
