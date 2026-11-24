"""
Validation script to check if the setup is correct before running the application.
Run this before starting the application to catch configuration issues early.
"""

import argparse
import os
import sys

from protego_cps.cli.arguments import add_version

MODEL_FILE_SUFFIX = "_model.skops"


def _runtime_dirs():
    """Directories the application writes to, taken from configuration."""
    from protego_cps.config.settings import LOGGING, MODEL_DIR

    dirs = [MODEL_DIR]
    if LOGGING["log_file"]:
        dirs.append(os.path.dirname(LOGGING["log_file"]) or ".")
    return dirs


def validate_directories():
    """Ensure the configured runtime directories exist, creating them if needed."""
    try:
        required_dirs = _runtime_dirs()
    except Exception as e:
        print(f"error: configuration: {e}")
        return False

    for directory in required_dirs:
        try:
            os.makedirs(directory, exist_ok=True)
        except OSError as e:
            print(f"error: Cannot create directory {directory}: {e}")
            return False

    print(f"ok: Runtime directories available: {', '.join(required_dirs)}")
    return True


def validate_configuration():
    """Check if configuration can be loaded."""
    try:
        from protego_cps.config.settings import DATABASE, KAFKA, LOGGING

        # Check required keys
        required_db = ["host", "port", "user", "password", "db_name", "mock"]
        required_kafka = ["bootstrap_servers", "topics"]
        required_logging = ["log_file", "log_level"]

        for key in required_db:
            if key not in DATABASE:
                print(f"error: Missing DATABASE configuration: {key}")
                return False

        for key in required_kafka:
            if key not in KAFKA:
                print(f"error: Missing KAFKA configuration: {key}")
                return False

        for key in required_logging:
            if key not in LOGGING:
                print(f"error: Missing LOGGING configuration: {key}")
                return False

        print("ok: Configuration loaded successfully")
        print(f"   - Database mode: {'Mock' if DATABASE['mock'] else 'PostgreSQL'}")
        print(f"   - Kafka servers: {KAFKA['bootstrap_servers']}")
        print(f"   - Log level: {LOGGING['log_level']}")
        return True

    except Exception as e:
        print(f"error: configuration: {e}")
        return False


def validate_python_files():
    """Check if key Python files exist and are importable."""
    key_modules = [
        "protego_cps.config.settings",
        "protego_cps.detection.anomaly_detection",
        "protego_cps.detection.correlation",
        "protego_cps.ingestion.ingest_sensor_data",
        "protego_cps.processing.features",
        "protego_cps.storage",
    ]

    failed = []
    for module in key_modules:
        try:
            __import__(module)
        except Exception as e:
            failed.append(f"{module}: {e}")

    if failed:
        print("error: Failed to import modules:")
        for failure in failed:
            print(f"   - {failure}")
        return False

    print(f"ok: All {len(key_modules)} key modules are importable")
    return True


def validate_write_permissions():
    """Check that the configured runtime directories are writable."""
    try:
        dirs = _runtime_dirs()
    except Exception as e:
        print(f"error: configuration: {e}")
        return False

    for directory in dirs:
        test_file = os.path.join(directory, ".write_test")
        try:
            with open(test_file, "w") as f:
                f.write("test")
            os.remove(test_file)
        except OSError as e:
            print(f"error: Cannot write to {directory}: {e}")
            return False
    print("ok: Write permissions verified for runtime directories")
    return True


def validate_model_keys():
    """
    Check the model key settings with the loaders `train` and `detect` use.

    A key file that is set but cannot be used is a failure. An unset one is not:
    the trainer holds the private key and the detection service the public keys,
    so each host has only its own. It only means the command that needs it would
    refuse to start here, which the summary says.
    :return: (passed, refusals): refusals maps "train" and "detect" to the reason
        each would refuse to start, or None when it would start.
    """
    try:
        from protego_cps.cli import main as cli
        from protego_cps.config.errors import ConfigError
        from protego_cps.config.settings import MODEL_DIR, MODEL_KEYS
        from protego_cps.model_signing import TrustedKeys
    except Exception as e:
        print(f"error: configuration: {e}")
        return False, {}

    passed = True
    refusals: dict[str, str | None] = {}
    try:
        cli.trainer_signer()
        refusals["train"] = None
        print("ok: MODEL_SIGNING_KEY_FILE holds a usable signing key")
    except ConfigError as e:
        refusals["train"] = str(e)
        if MODEL_KEYS["signing_key_file"]:
            print(f"error: {e}")
            passed = False

    if MODEL_KEYS["trusted_keys_file"]:
        try:
            keys = TrustedKeys(MODEL_KEYS["trusted_keys_file"])
            print(f"ok: MODEL_TRUSTED_KEYS_FILE holds {len(keys)} public key(s)")
        except ConfigError as e:
            print(f"error: {e}")
            passed = False
    try:
        cli.detector_trusted_keys()
        refusals["detect"] = None
    except ConfigError as e:
        refusals["detect"] = str(e)

    try:
        models = [n for n in os.listdir(MODEL_DIR) if n.endswith(MODEL_FILE_SUFFIX)]
    except OSError as e:
        print(f"error: Cannot list MODEL_DIR {MODEL_DIR}: {e.strerror}")
        return False, refusals
    if models:
        print(f"ok: MODEL_DIR holds {len(models)} model file(s)")
    else:
        print("note: MODEL_DIR holds no models yet: detect waits for one (run protego-cps train)")
    return passed, refusals


def parse_args(argv=None):
    parser = argparse.ArgumentParser(
        prog="protego-cps-validate",
        description=(
            "Check the configuration, create the runtime directories, check the model "
            "keys, and report which commands would start on this host."
        ),
        epilog=(
            "Exit status: 0 when every check passed (commands reported as not ready lack "
            "a setting this host may not need), 1 when a check failed."
        ),
    )
    add_version(parser)
    return parser.parse_args(argv)


def main(argv=None):
    """Run all validations."""
    parse_args(argv)
    print("=" * 60)
    print("Protego CPS Setup Validation")
    print("=" * 60)
    print()

    results = []

    print("1. Checking directories...")
    results.append(validate_directories())
    print()

    print("2. Validating configuration...")
    results.append(validate_configuration())
    print()

    print("3. Checking Python modules...")
    results.append(validate_python_files())
    print()

    print("4. Verifying write permissions...")
    results.append(validate_write_permissions())
    print()

    print("5. Checking model keys and models...")
    passed, refusals = validate_model_keys()
    results.append(passed)
    print()

    print("=" * 60)
    if all(results):
        print("ALL CHECKS PASSED")
        print("=" * 60)
        print()
        for command in ("train", "detect"):
            reason = refusals.get(command)
            if reason is None:
                print(f"  protego-cps {command}: would start")
            else:
                print(f"  protego-cps {command}: would refuse to start: {reason}")
        print()
        print("Without keys: protego-cps demo (with DB_MOCK=true), protego-cps-generate")
        print()
        return 0
    else:
        print("VALIDATION FAILED - Please fix the issues above")
        print("=" * 60)
        return 1


if __name__ == "__main__":
    sys.exit(main())
