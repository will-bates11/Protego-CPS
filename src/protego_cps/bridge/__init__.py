"""
Bridges from OT sources to the ingestion topics (issue #45).

Each bridge is its own process (`protego-cps-bridge <kind>`): it reads an OT
source and produces records, as the JSON messages ingestion validates, to the
layers' Kafka topics. OT protocol libraries and OT network access stay out of
the detection and ingestion services; Kafka stays the single ingestion path.
"""
