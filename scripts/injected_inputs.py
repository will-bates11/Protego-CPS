"""
Inputs for `protego-cps evaluate --injected` from a public dataset (issue #160).

The command judges a site's own attack-free records and needs a file per
layer. A public dataset's attack-free training readings can stand in for the
site's sensor records. This script writes, to --out:

- sensor.csv: the readings of the dataset's last training file (its last
  --last records), as one source, "plant";
- network.csv and application.csv: synthetic normal records of another
  source, "filler", over the same time, since every layer needs a model. They
  carry no information about the plant; keep them out of the manipulations
  with --layer sensor;
- features-plant_dynamics.json and features-per_record.json: a FEATURES_FILE
  with one sensor model over every tag that varies in training, with relations
  and earlier values, and with the readings alone.

The files are the same on every run; between platforms the filler readings can
differ in their last digit. See "Evaluation on a site's own records" in
docs/EVALUATION.md for the commands and what they gave.

Usage (from the repository, with the development install):

    python scripts/injected_inputs.py --dataset batadal --download --out build/injected
"""

import argparse
import json
import os
import sys

import numpy as np
import pandas as pd

from protego_cps import synthetic
from protego_cps.evaluation.dataset_evaluation import LAYER, feature_spec, varying
from protego_cps.evaluation.datasets import DatasetError, loaders
from protego_cps.layers import LAYERS

CONFIGURATIONS = ("plant_dynamics", "per_record")
# Enough to train a model on, and few enough to add little memory and time.
MAX_FILLER_RECORDS = 10_000


def filler(layer, times, rng):
    """Normal records of a layer, evenly over the times, from the first to the last."""
    count = min(len(times), MAX_FILLER_RECORDS)
    chosen = np.linspace(0, len(times) - 1, count).round().astype(int)
    frame = pd.DataFrame([synthetic.normal_record(layer, rng) for _ in range(count)])
    frame.insert(0, "timestamp", times.iloc[chosen].to_numpy())
    frame.insert(1, "source_id", "filler")
    return frame


def write(dataset, out, last=None):
    """Write the files for a dataset; returns their paths."""
    os.makedirs(out, exist_ok=True)
    train = dataset.train[dataset.train["segment"] == dataset.train["segment"].max()]
    if last:
        train = train.tail(last)
    tags = sorted({tag for columns in dataset.stages.values() for tag in columns})
    # Chosen over every training file, as `evaluate --dataset` chooses them.
    fields = varying(dataset.train, tags)
    rng = np.random.default_rng(0)
    frames = {layer: filler(layer, train["timestamp"], rng) for layer in LAYERS if layer != LAYER}
    frames[LAYER] = train[["timestamp"]].assign(source_id="plant").join(train[fields])
    paths = []
    for layer, frame in frames.items():
        paths.append(os.path.join(out, f"{layer}.csv"))
        frame.to_csv(paths[-1], index=False, lineterminator="\n")
    for configuration in CONFIGURATIONS:
        paths.append(os.path.join(out, f"features-{configuration}.json"))
        with open(paths[-1], "w", encoding="utf-8", newline="\n") as f:
            json.dump({LAYER: feature_spec(configuration, fields)}, f, indent=2)
            f.write("\n")
    return paths


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.strip().splitlines()[0])
    parser.add_argument("--dataset", required=True, choices=sorted(loaders()))
    parser.add_argument("--version", help="the dataset's version (default: the loader's)")
    parser.add_argument("--path", default="datasets", help="as for evaluate --dataset")
    parser.add_argument("--download", action="store_true", help="as for evaluate --dataset")
    parser.add_argument("--last", type=int, help="only the last LAST records of the file")
    parser.add_argument("--out", required=True, help="directory to write the files to")
    args = parser.parse_args(argv)
    if args.last is not None and args.last < 1:
        parser.error("--last must be at least 1")
    try:
        dataset = loaders()[args.dataset].load(args.path, args.version, fetch=args.download)
    except (DatasetError, ValueError) as e:
        print(f"Dataset error: {e}", file=sys.stderr)
        return 2
    if dataset.notice:
        print(dataset.notice, file=sys.stderr)
    for path in write(dataset, args.out, args.last):
        print(path)
    return 0


if __name__ == "__main__":
    sys.exit(main())
