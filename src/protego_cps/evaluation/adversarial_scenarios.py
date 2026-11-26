"""
Names of the adversarial evaluation scenarios (see protego_cps.evaluation.adversarial).

Kept apart so the command line can offer them without loading the configuration.
"""

SCENARIOS = (
    "poisoned_training",
    "replay",
    "timestamp_manipulation",
    "source_spoofing",
    "low_and_slow",
    "missing_layer",
    "duplication_reordering",
    "extreme_values",
    "source_flood",
)
