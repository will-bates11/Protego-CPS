"""
Console script entry points.

Configuration is validated when protego_cps.config.settings is first
imported. Importing the command modules here, inside a handler, turns a
configuration error into a one-line message and exit status 2 instead of a
traceback.
"""

import importlib
import sys

from protego_cps.config.errors import ConfigError

CONFIG_ERROR_EXIT = 2


def _launch(module_name, function_name, *args):
    try:
        module = importlib.import_module(module_name)
    except ConfigError as e:
        print(f"Configuration error: {e}", file=sys.stderr)
        return CONFIG_ERROR_EXIT
    return getattr(module, function_name)(*args)


def pipeline():
    return _launch("protego_cps.cli.main", "run")


def health():
    return _launch("protego_cps.cli.health_check", "main")


def validate():
    return _launch("protego_cps.cli.validate_setup", "main")


def generate():
    return _launch("protego_cps.cli.generate_test_data", "main")


def ingest_layer(layer):
    """Run `protego-cps ingest --layer LAYER` (used by the per-layer ingestion modules)."""
    return _launch("protego_cps.cli.main", "main", ["ingest", "--layer", layer])
