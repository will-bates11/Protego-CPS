"""
Evaluation of the detector: on synthetic data, on public datasets, on a
site's own records with injected attacks, and against adversarial scenarios.

Used by `protego-cps evaluate` only. No running service (ingestion, detection,
the bridges, storage) imports from this package; tests/test_import_boundary.py
enforces it.
"""
