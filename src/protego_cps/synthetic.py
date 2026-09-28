"""
Synthetic layer data with labelled anomaly scenarios.

Used by the Kafka test data generator, the demo command and the evaluation
harness. Normal behaviour has structure the detector can learn (the three
sensors track one process value; application metrics move together), and
each scenario breaks that structure in a recognisable way.
"""

from typing import Any

import numpy as np

from protego_cps.layers import LAYERS

# Scenarios that affect a single layer, by layer.
SCENARIOS = {
    "sensor": ("sensor_spike", "sensor_drift", "sensor_stuck"),
    "network": ("traffic_flood", "traffic_exfiltration"),
    "application": ("error_burst",),
}

COORDINATED = "coordinated_attack"

# Device profiles: how much larger than the default device each layer's
# normal values are. A "boiler" runs at six times a pump's process value,
# traffic and application activity; its noise scales with it.
PROFILES = {"pump": 1.0, "boiler": 6.0}


def normal_record(layer: str, rng: np.random.Generator, profile: str = "pump") -> dict[str, float]:
    """One record of normal behaviour for a layer on a device with the given profile."""
    scale = PROFILES[profile]
    if layer == "sensor":
        process = rng.normal(50.0 * scale, 1.5 * scale)
        return {f"sensor_{i}": process + rng.normal(0.0, 0.5 * scale) for i in (1, 2, 3)}
    if layer == "network":
        base = rng.lognormal(np.log(500.0 * scale), 0.1)
        return {f"traffic_{i}": base * rng.lognormal(0.0, 0.05) for i in (1, 2, 3)}
    if layer == "application":
        log_1 = rng.normal(5.0 * scale, 0.5 * scale)
        return {"log_1": log_1, "log_2": log_1 + rng.normal(1.0 * scale, 0.2 * scale)}
    raise ValueError(f"Unknown layer: {layer}")


def anomalous_record(layer: str, scenario: str, rng: np.random.Generator) -> dict[str, float]:
    """One record for a layer under an anomaly scenario."""
    if scenario != COORDINATED and scenario not in SCENARIOS.get(layer, ()):
        raise ValueError(f"Unknown scenario for {layer}: {scenario}")
    record = normal_record(layer, rng)
    if scenario == "sensor_spike":
        record[f"sensor_{rng.integers(1, 4)}"] += rng.choice([-1, 1]) * rng.uniform(15, 30)
    elif scenario == "sensor_drift":
        record["sensor_2"] += rng.uniform(8, 12)
    elif scenario == "sensor_stuck":
        record = {f"sensor_{i}": 0.0 for i in (1, 2, 3)}
    elif scenario == "traffic_flood":
        factor = rng.uniform(5, 10)
        record = {k: v * factor for k, v in record.items()}
    elif scenario == "traffic_exfiltration":
        record["traffic_3"] *= rng.uniform(4, 8)
    elif scenario == "error_burst":
        record["log_1"] = rng.uniform(15, 25)
        record["log_2"] = rng.uniform(0, 1)
    else:
        record = anomalous_record(layer, _coordinated_part(layer), rng)
    return record


def _coordinated_part(layer):
    return {"sensor": "sensor_spike", "network": "traffic_flood", "application": "error_burst"}[
        layer
    ]


def normal_records(
    layer: str, n: int, rng: np.random.Generator, profile: str = "pump"
) -> list[dict[str, float]]:
    return [normal_record(layer, rng, profile) for _ in range(n)]


def labelled_timeline(
    windows,
    records_per_window,
    window_seconds,
    single_rate,
    coordinated_rate,
    rng,
    start,
):
    """
    Generate a labelled timeline for all layers.

    Each window holds records_per_window normal records per layer. With
    probability single_rate a window gets one anomalous record in one random
    layer; with probability coordinated_rate it gets one anomalous record in
    every layer. Records are spread evenly through their window.

    :param start: Naive UTC datetime aligned to a window boundary.
    :return: (records, incidents). records maps layer to a list of dicts with
        the fields plus "timestamp", "label" (1 anomalous, 0 normal) and
        "scenario"; incidents lists {"window_start", "kind", "layers"}.
    """
    import datetime as dt

    records: dict[str, list[dict]] = {layer: [] for layer in LAYERS}
    incidents: list[dict] = []
    step = dt.timedelta(seconds=window_seconds / (records_per_window + 1))
    for w in range(windows):
        window_start = start + dt.timedelta(seconds=w * window_seconds)
        draw = rng.random()
        if draw < coordinated_rate:
            affected = {layer: COORDINATED for layer in LAYERS}
            incidents.append(
                {"window_start": window_start, "kind": COORDINATED, "layers": list(LAYERS)}
            )
        elif draw < coordinated_rate + single_rate:
            layer = LAYERS[rng.integers(0, len(LAYERS))]
            scenario = SCENARIOS[layer][rng.integers(0, len(SCENARIOS[layer]))]
            affected = {layer: scenario}
            incidents.append({"window_start": window_start, "kind": scenario, "layers": [layer]})
        else:
            affected = {}

        for layer in LAYERS:
            anomalous_slot = rng.integers(0, records_per_window) if layer in affected else None
            for slot in range(records_per_window):
                record: dict[str, Any]
                if slot == anomalous_slot:
                    record = dict(anomalous_record(layer, affected[layer], rng))
                    record.update(label=1, scenario=affected[layer])
                else:
                    record = dict(normal_record(layer, rng))
                    record.update(label=0, scenario="normal")
                record["timestamp"] = window_start + step * (slot + 1)
                records[layer].append(record)
    return records, incidents
