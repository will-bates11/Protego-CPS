"""
Console script entry points.

Configuration is validated when protego_cps.config.settings is first
imported. Arguments are parsed first, by protego_cps.cli.arguments, which
loads none: --help and argument errors never need a configuration, nor does
keygen. Importing the command modules here, inside a handler, then turns a
configuration error into a one-line message and exit status 2 instead of a
traceback.
"""

import importlib
import os
import sys

from protego_cps.cli import arguments, keygen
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
    argv = sys.argv[1:]
    args = arguments.parse_main(argv)
    if args.command == "keygen":
        try:
            return keygen.cmd_keygen(args)
        except ConfigError as e:
            print(f"Configuration error: {e}", file=sys.stderr)
            return CONFIG_ERROR_EXIT
    return _launch("protego_cps.cli.main", "main", argv)


def health():
    argv = sys.argv[1:]
    arguments.parse_health(argv)
    return _launch("protego_cps.cli.health_check", "main", argv)


def validate():
    return _launch("protego_cps.cli.validate_setup", "main")


def generate():
    argv = sys.argv[1:]
    arguments.parse_generate(argv)
    return _launch("protego_cps.cli.generate_test_data", "main", argv)


def ingest_layer(layer):
    """Run `protego-cps ingest --layer LAYER` (used by the per-layer ingestion modules)."""
    return _launch("protego_cps.cli.main", "main", ["ingest", "--layer", layer])


def bridge():
    argv = sys.argv[1:]
    arguments.parse_bridge(argv)
    # A bridge that produces to Kafka never connects to the database, so its
    # settings are not required (the bridge may run in a DMZ without them).
    # One that stores its records itself (issue #154) needs them like any
    # other service.
    if os.environ.get("INGEST_TRANSPORT", "").strip().lower() != "direct":
        os.environ["DB_MOCK"] = "true"
    return _launch("protego_cps.bridge.cli", "main", argv)
