"""
Command line arguments of the console scripts.

Nothing here loads the configuration (protego_cps.config.settings), so
--help, argument errors and commands that need no configuration (keygen)
work before it is set; the launcher parses first and loads it only for the
commands that use it.
"""

import argparse
import os
import re
from importlib import metadata

from protego_cps.cli import view
from protego_cps.detection.adversarial_scenarios import SCENARIOS
from protego_cps.detection.dataset_configurations import CONFIGURATIONS as DATASET_CONFIGURATIONS
from protego_cps.layers import LAYERS

HEALTH_DESCRIPTION = """Health checks for monitoring and container orchestration.

By default checks the database, Kafka broker connectivity and the runtime
directories. With --service it instead asks the running detection or
ingestion service (`protego-cps detect` or `protego-cps ingest`) for its
readiness through the status endpoint.
Exit status 0 means healthy."""


VERIFY_HELP = (
    "check a model's signature and whether its training records are unchanged "
    "(exit 0 unchanged, 1 changed or invalid, 3 cannot check, 4 database unreachable)"
)


def version_text(prog: str) -> str:
    """
    What --version prints: the installed package version and, when the image
    or environment records it (PROTEGO_BUILD_COMMIT), the commit it was built
    from. Read here, not from the settings, so that it needs no configuration.
    """
    try:
        version = metadata.version("protego-cps")
    except metadata.PackageNotFoundError:
        version = "unknown (not installed as a package)"
    commit = os.environ.get("PROTEGO_BUILD_COMMIT", "").strip().lower()
    built = f" (commit {commit})" if re.fullmatch(r"[0-9a-f]{7,40}", commit) else ""
    return f"{prog} {version}{built}"


def add_version(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--version",
        action="version",
        version=version_text(parser.prog),
        help="print the version, and the build commit when it is known, and exit",
    )


def _describe(commands) -> None:
    """Give every subcommand without a description of its own its one-line help as one."""
    summaries = {action.dest: action.help for action in commands._choices_actions}
    for name, parser in commands.choices.items():
        if parser.description is None and summaries.get(name):
            parser.description = summaries[name][0].upper() + summaries[name][1:] + "."


PRUNE_DESCRIPTION = """Delete stored data older than a number of days: the records of every layer
and the findings older than that, with the alert deliveries of those
findings, and incidents left without findings. Models, keys, detection
checkpoints and the schema are not touched. Deleted data cannot be recovered;
a model trained on deleted records stays usable, but can be verified against
its training records only from an export (train --export-training-data).

exit status:
  0  done (the number of rows deleted is logged)
  2  configuration error, or neither --days nor RETENTION_DAYS is set
  4  database unreachable
"""

MIGRATE_DESCRIPTION = """Apply the database schema migrations that are not applied yet,
in order, and record them. Safe to run again: applied migrations are skipped.
Needs a role that may change the schema (the owner, or protego_migrate).

exit status:
  0  the schema is up to date
  2  configuration error
  4  database unreachable
"""

DEMO_DESCRIPTION = """A self-contained demonstration on synthetic data: trains models in a temporary
directory with a throwaway key, replays a timeline with attacks, and prints
the findings. Needs DB_MOCK=true; it reads and writes no database and no Kafka.
"""


def _positive_float(value):
    number = float(value)
    if not number > 0:
        raise argparse.ArgumentTypeError("must be positive")
    return number


def _positive_int(value):
    number = int(value)
    if number < 1:
        raise argparse.ArgumentTypeError("must be at least 1")
    return number


def _share(value):
    number = float(value)
    if not 0.1 <= number <= 0.95:
        raise argparse.ArgumentTypeError("must be 0.1 to 0.95")
    return number


def _limit(value):
    number = int(value)
    if not 1 <= number <= view.MAX_LIMIT:
        raise argparse.ArgumentTypeError(f"must be 1 to {view.MAX_LIMIT}")
    return number


def _since(value):
    try:
        return view.parse_since(value)
    except ValueError as e:
        raise argparse.ArgumentTypeError(str(e)) from None


def _source(value):
    if not value or len(value) > 255:
        raise argparse.ArgumentTypeError("must be 1 to 255 characters")
    return value


def _view_arguments(parser, noun):
    parser.add_argument(
        "--limit",
        type=_limit,
        default=20,
        help=f"show at most this many, newest first (1 to {view.MAX_LIMIT}, default 20)",
    )
    parser.add_argument(
        "--since",
        type=_since,
        metavar="AGE_OR_TIME",
        help=f"only {noun} whose window ends after this: an age (30m, 24h, 7d) or an "
        "ISO 8601 time (UTC unless it has an offset)",
    )
    parser.add_argument(
        "--min-severity", choices=view.SEVERITIES, help=f"only {noun} of this severity or higher"
    )
    parser.add_argument("--source", type=_source, help=f"only {noun} of this source_id")
    parser.add_argument("--json", action="store_true", help="print one JSON object per line")


def parse_main(argv=None):
    parser = argparse.ArgumentParser(
        prog="protego-cps", description="Cross-layer anomaly detection for CPS environments."
    )
    add_version(parser)
    commands = parser.add_subparsers(dest="command", required=True, metavar="COMMAND")

    detect = commands.add_parser(
        "detect", help="run ingestion and continuous detection until stopped"
    )
    detect.add_argument(
        "--no-ingest",
        action="store_true",
        help="only detect on stored records; run `protego-cps ingest` to consume Kafka",
    )
    ingest = commands.add_parser(
        "ingest", help="consume Kafka and store records until stopped, without detection"
    )
    ingest.add_argument(
        "--layer",
        action="append",
        choices=LAYERS,
        help="consume only this layer's topic; repeat for several (default: all layers)",
    )
    train = commands.add_parser("train", help="train all layer models on recent stored records")
    train.add_argument(
        "--no-screen",
        action="store_true",
        help="do not leave out training records the models in service rate as strong "
        "anomalies (for retraining after the plant deliberately changed how it runs)",
    )
    train.add_argument(
        "--accept-threshold-change",
        action="store_true",
        help="save new models even if their threshold rose more than TRAIN_MAX_THRESHOLD_RISE "
        "times above the models in service",
    )
    train.add_argument(
        "--reproduce",
        metavar="MANIFEST",
        help="train this model again from its recorded data and settings, without saving, "
        "and report whether it scores identically (exit 0 identical, 1 different, "
        "3 cannot check, 4 database unreachable)",
    )
    train.add_argument(
        "--export-training-data",
        metavar="DIR",
        help="also write each model's training records to DIR (mode 0600), so it can be "
        "verified and reproduced after RETENTION_DAYS prunes them; holds plant data, so "
        "keep DIR as protected as the database, and outside MODEL_DIR",
    )
    train.add_argument(
        "--training-data",
        metavar="FILE",
        help="with --reproduce: train again from this export (see --export-training-data) "
        "instead of the database, after checking it against the model's signed digest",
    )
    verify = commands.add_parser(
        "verify-model",
        help=VERIFY_HELP,
        description=VERIFY_HELP[0].upper() + VERIFY_HELP[1:] + ".",
    )
    verify.add_argument("path", help="the model file or its manifest")
    verify.add_argument(
        "--training-data",
        metavar="FILE",
        help="check this export of the training records (see train --export-training-data) "
        "against the model's signed digest instead of querying the database",
    )
    verify.add_argument(
        "--trusted-keys",
        metavar="FILE",
        help="public keys the model may be signed with (default: MODEL_TRUSTED_KEYS_FILE)",
    )
    findings = commands.add_parser(
        "findings",
        help="show the latest stored findings (read-only)",
        description="Show the latest stored findings, newest first, without changing anything. "
        "With --json, each line is the finding in the alert format (protego-cps.alert.v1).",
    )
    _view_arguments(findings, "findings")
    findings.add_argument("--kind", choices=view.FINDING_KINDS, help="only findings of this kind")
    incidents = commands.add_parser(
        "incidents",
        help="show the latest incidents (read-only)",
        description="Show the latest incidents, by the end of their last window, newest first, "
        "without changing anything.",
    )
    _view_arguments(incidents, "incidents")
    commands.add_parser(
        "migrate",
        help="apply pending database schema migrations",
        description=MIGRATE_DESCRIPTION,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    roles = commands.add_parser(
        "roles",
        help="apply the least-privilege database roles (after migrate) and create or update "
        "service login roles; needs the database owner or a superuser",
    )
    roles.add_argument("--print", action="store_true", help="print the roles SQL and exit")
    roles.add_argument(
        "--login",
        action="append",
        metavar="NAME=SERVICE:PASSWORD_FILE",
        help="create or update login role NAME as a member of SERVICE's group only "
        "(migrate, ingest, detect, train, prune or view), with the password in PASSWORD_FILE; "
        "repeat for several",
    )
    roles.add_argument(
        "--create-passwords",
        action="store_true",
        help="write a new random password (mode 0600) to each missing PASSWORD_FILE",
    )
    prune_parser = commands.add_parser(
        "prune",
        help="delete records and findings older than a number of days",
        description=PRUNE_DESCRIPTION,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    prune_parser.add_argument(
        "--days",
        type=_positive_float,
        default=None,
        help="delete what is older than this many days (default: RETENTION_DAYS)",
    )
    demo = commands.add_parser(
        "demo",
        help="self-contained demonstration on synthetic data (DB_MOCK=true)",
        description=DEMO_DESCRIPTION,
    )
    demo.add_argument("--seed", type=int, default=0)
    evaluate_parser = commands.add_parser(
        "evaluate",
        help="measure detection quality on synthetic labelled data or a public CPS dataset",
    )
    evaluate_parser.add_argument("--seed", type=int, default=0)
    evaluate_parser.add_argument(
        "--windows",
        type=_positive_int,
        help="timeline length in windows (default: 500, or 240 with --adversarial)",
    )
    evaluate_parser.add_argument(
        "--device-classes",
        action="store_true",
        help="compare a shared model with per-device-class models on two kinds of device",
    )
    evaluate_parser.add_argument(
        "--windowing",
        action="store_true",
        help="compare tumbling and sliding correlation windows, including attacks "
        "that straddle a window boundary",
    )
    evaluate_parser.add_argument(
        "--history",
        action="store_true",
        help="compare per-record sensor features with history features on slow drift "
        "and frozen sensor scenarios",
    )
    evaluate_parser.add_argument(
        "--adversarial",
        action="store_true",
        help="run scenarios in which an attacker targets the detector or the pipeline, "
        "through the detection service on an in-memory store",
    )
    evaluate_parser.add_argument(
        "--scenario",
        action="append",
        choices=SCENARIOS,
        help="with --adversarial, run only this scenario (repeatable; default: all)",
    )
    evaluate_parser.add_argument(
        "--injected",
        action="store_true",
        help="inject labelled manipulations into the site's own attack-free records and "
        "report what the configured models detect (the last TRAIN_WINDOW_HOURS in the "
        "database, or --records)",
    )
    evaluate_parser.add_argument(
        "--records",
        action="append",
        metavar="LAYER=FILE",
        help="with --injected, read a layer's records from a CSV file (timestamp, the "
        "layer's fields, optionally source_id) instead of the database; once per layer",
    )
    evaluate_parser.add_argument(
        "--layer",
        action="append",
        choices=LAYERS,
        help="with --injected, manipulate only this layer's fields (repeatable; default: all)",
    )
    evaluate_parser.add_argument(
        "--train-share",
        type=_share,
        help="with --injected, the share of the records' time span to train on (default: 0.7)",
    )
    evaluate_parser.add_argument(
        "--dataset",
        choices=("hai", "batadal", "skab", "tep", "swat", "wadi"),
        help="evaluate on a public CPS dataset instead of synthetic data",
    )
    evaluate_parser.add_argument(
        "--config",
        action="append",
        choices=DATASET_CONFIGURATIONS,
        metavar="NAME",
        help="with --dataset, run only this configuration (repeatable; default: all): "
        + ", ".join(DATASET_CONFIGURATIONS),
    )
    evaluate_parser.add_argument(
        "--path",
        default="datasets",
        help="directory holding the dataset's own directory (default: %(default)s)",
    )
    evaluate_parser.add_argument(
        "--download",
        action="store_true",
        help="download the dataset first and verify its pinned checksums (all but SWaT and WADI)",
    )
    evaluate_parser.add_argument(
        "--version",
        help="dataset version (HAI: 20.07, 21.03, 22.04, 23.05, or haiend-23.05 for the "
        "controller's internal tags of 23.05)",
    )
    evaluate_parser.add_argument(
        "--train-max-records",
        type=_positive_int,
        help="training records per model, evenly spaced (default: TRAIN_MAX_RECORDS)",
    )
    evaluate_parser.add_argument(
        "--window-seconds",
        type=_positive_int,
        help="correlation window (default: per dataset, 60 for HAI)",
    )
    keygen = commands.add_parser("keygen", help="create an Ed25519 key pair for signing models")
    keygen.add_argument("--out", required=True, help="directory for the key files")
    keygen.add_argument(
        "--name", default="model_signing_key", help="file name stem (default: %(default)s)"
    )
    keygen.add_argument(
        "--passphrase-file", help="encrypt the private key with the passphrase in this file"
    )
    keygen.add_argument(
        "--trust", metavar="FILE", help="also append the public key to this trusted keys file"
    )
    keygen.add_argument(
        "--if-missing",
        action="store_true",
        help="do nothing, successfully, when the key pair already exists",
    )
    models = commands.add_parser("models", help="manage model files")
    model_commands = models.add_subparsers(dest="models_command", required=True, metavar="ACTION")
    convert = model_commands.add_parser(
        "convert",
        help="convert the pickle models in MODEL_DIR to skops models signed with "
        "MODEL_SIGNING_KEY_FILE, after verifying them",
    )
    convert.add_argument(
        "--hmac-key-file",
        help="file holding the old MODEL_SIGNING_KEY, for version 1 (HMAC) manifests "
        "(default: the variable)",
    )
    convert.add_argument(
        "--trusted-keys",
        metavar="FILE",
        help="public keys version 2 manifests may be signed with, besides the signing key's own",
    )
    _describe(commands)
    _describe(model_commands)
    return parser.parse_args(argv)


def parse_health(argv=None):
    parser = argparse.ArgumentParser(prog="protego-cps-health", description=HEALTH_DESCRIPTION)
    add_version(parser)
    parser.add_argument("--skip-kafka", action="store_true", help="do not contact Kafka")
    parser.add_argument(
        "--service",
        action="store_true",
        help="check the running service's /readyz endpoint instead",
    )
    return parser.parse_args(argv)


def _rate(value):
    rate = float(value)
    if not 0.0 <= rate <= 1.0:
        raise argparse.ArgumentTypeError("must be between 0 and 1")
    return rate


def _positive(value):
    number = float(value)
    if not number > 0:
        raise argparse.ArgumentTypeError("must be positive")
    return number


def _non_negative_int(value):
    number = int(value)
    if number < 0:
        raise argparse.ArgumentTypeError("must not be negative")
    return number


def parse_generate(argv=None):
    parser = argparse.ArgumentParser(
        prog="protego-cps-generate", description="Send synthetic data to the Kafka topics."
    )
    add_version(parser)
    parser.add_argument("--interval", type=_positive, default=1.0, help="seconds between rounds")
    parser.add_argument(
        "--anomaly-rate",
        type=_rate,
        default=0.0,
        help="probability that a round contains an anomaly (default 0)",
    )
    parser.add_argument("--seed", type=int, default=None, help="random seed")
    parser.add_argument(
        "--rounds",
        type=_positive_int,
        default=None,
        help="stop after this many rounds (at least 1; default: run until stopped)",
    )
    parser.add_argument(
        "--sources",
        type=_non_negative_int,
        default=0,
        help="number of simulated devices, each tagged with a source_id (default 0: none)",
    )
    return parser.parse_args(argv)


BRIDGE_DESCRIPTION = """\
Bridge an OT source to the ingestion topics: read it, and produce its readings
as records to the layers' Kafka topics (see DEPLOYMENT.md, "Bridges").

exit status:
  0  stopped by SIGTERM or SIGINT
  1  producing to Kafka failed, or the bridge could not start
  2  configuration error (environment or mapping file)
"""


def parse_bridge(argv=None):
    parser = argparse.ArgumentParser(
        prog="protego-cps-bridge",
        description=BRIDGE_DESCRIPTION,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    add_version(parser)
    kinds = parser.add_subparsers(dest="kind", required=True, metavar="KIND")
    mqtt = kinds.add_parser("mqtt", help="subscribe to an MQTT broker")
    mqtt.add_argument(
        "--mapping",
        required=True,
        metavar="FILE",
        help="the broker and how its messages become records (JSON)",
    )
    _describe(kinds)
    return parser.parse_args(argv)
