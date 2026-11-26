"""
The configurations `protego-cps evaluate --dataset` compares (see
protego_cps.evaluation.dataset_evaluation, which describes each), in report
order. Kept apart so the argument parser can list them without importing the
evaluation and its dependencies.
"""

CONFIGURATIONS = (
    "per_record",
    "history",
    "per_stage",
    "device_classes",
    "relations",
    "dynamics",
    "dynamics_unchecked",
    "plant_dynamics",
)
