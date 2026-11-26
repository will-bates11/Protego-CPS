"""
Loaders for public CPS datasets, used by `protego-cps evaluate --dataset`.

Each loader reads a dataset from a directory, optionally downloading the
openly published files first, and returns a Dataset: an attack-free training
split and a labelled test split of process readings, with column names made
valid as field names. Dataset files are never part of this repository.
"""

from dataclasses import dataclass, field

import pandas as pd


@dataclass
class Dataset:
    """
    A dataset ready for evaluation.
    :ivar train: Attack-free records: "timestamp", "segment" (the file each row
        came from, so history never spans two files) and one column per tag.
    :ivar test: Labelled records: the same columns plus a boolean "attack".
    :ivar stages: Process stage name -> its tag columns.
    :ivar interval_seconds: Time between readings.
    :ivar window_seconds: Correlation window used for this dataset, holding a
        useful number of readings per source.
    :ivar files: File name -> SHA-256, for the report.
    :ivar notice: Terms to remind the user of, or None.
    """

    name: str
    version: str
    train: pd.DataFrame
    test: pd.DataFrame
    stages: dict[str, list[str]]
    interval_seconds: float
    window_seconds: int
    files: dict[str, str] = field(default_factory=dict)
    notice: str | None = None


class DatasetError(Exception):
    """A dataset is missing, unreadable, or failed its checksum."""


def loaders():
    from protego_cps.evaluation.datasets import batadal, hai, skab, swat, tep, wadi

    return {"hai": hai, "batadal": batadal, "skab": skab, "tep": tep, "swat": swat, "wadi": wadi}
