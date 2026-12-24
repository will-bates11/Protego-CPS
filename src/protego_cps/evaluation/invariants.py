"""
Declared invariants: relations a site knows to hold in its plant (issue #158).

Experimental, and used by `protego-cps evaluate --dataset --invariants` only:
no service reads an invariant file. The format below is not stable.

Every process model in the detector is learned from records. An invariant is
the opposite: the site writes down a relation that follows from how the plant
is built or controlled (a pump's head against its flow, a control rule, a
status against a flow), and a record that breaks it is reported by the
invariant's name. Nothing is trained for the relation itself, so it holds in
operating regimes the training records never covered.

An invariant file is a JSON object {"invariants": [...]}, each entry:

- "name": letters, digits and "_", unique in the file.
- "description": optional text, for example where the relation comes from.
- "when": optional condition; the invariant is judged only on records where
  it is true.
- one of
  - "holds": a condition that must be true, or
  - "residual": a number that must stay within "tolerance" of zero. Without
    "tolerance" it is learned: the largest residual in the training records
    (with "for", the largest that lasted that many records), widened by
    "margin" (default 0.25).
- "for": how many consecutive records of one source must break the invariant
  before it is reported (default 1).

Expressions are arithmetic over the layer's fields: numbers, field names,
+ - * / **, comparisons, and / or / not, parentheses, and the functions
abs, min, max, prev(x) (the value at the source's previous record), prev(x, n)
(n records earlier), delta(x) and delta(x, n) (x less that earlier value) and
mean(x, n) (over the source's last n records). A balance over a tank needs a
span: between two readings a level moves less than its sensor's noise. An
expression is parsed into a tree of these and nothing else and is never
executed as code; anything outside the list is refused, as is an expression
that is too long or too large.

A record lacking a reading the invariant uses, or whose expression has no
finite value (a division by zero), is not judged for that invariant.
"""

import ast
import logging
import re
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from typing import Any

import numpy as np
import pandas as pd

logger = logging.getLogger(__name__)

MAX_INVARIANTS = 256
MAX_EXPRESSION_LENGTH = 500
# Nodes of the parsed expression: bounds the work of one record.
MAX_NODES = 200
MAX_DESCRIPTION_LENGTH = 500
MAX_FOR = 10_000
MAX_EXPONENT = 8.0
MAX_NUMBER = 1e300
# Records that prev, delta and mean may span.
MAX_SPAN = 10_000
DEFAULT_MARGIN = 0.25
MAX_MARGIN = 100.0
# Judged training records an invariant needs for its tolerance to be learned.
MIN_RECORDS = 100
# Added to every learned tolerance: a residual that is exactly zero in
# training is not reported for a difference in the last digits.
FLOOR = 1e-9
NAME = re.compile(r"[A-Za-z][A-Za-z0-9_]{0,63}")
KEYS = {"name", "description", "when", "holds", "residual", "tolerance", "margin", "for"}

NUMBER, TRUTH = "number", "truth"
_ARITHMETIC: dict[type, Callable[[Any, Any], Any]] = {
    ast.Add: np.add,
    ast.Sub: np.subtract,
    ast.Mult: np.multiply,
    ast.Div: np.divide,
    ast.Pow: np.power,
}
_COMPARISONS: dict[type, Callable[[Any, Any], Any]] = {
    ast.Lt: np.less,
    ast.LtE: np.less_equal,
    ast.Gt: np.greater,
    ast.GtE: np.greater_equal,
    ast.Eq: np.equal,
    ast.NotEq: np.not_equal,
}
_FUNCTIONS = {
    "abs": (1, 1),
    "min": (2, 8),
    "max": (2, 8),
    "prev": (1, 2),
    "delta": (1, 2),
    "mean": (2, 2),
}
# Functions whose second value is a number of records.
_SPANNING = {"prev", "delta", "mean"}


class InvariantError(ValueError):
    """An invariant file or one of its expressions is not valid."""


@dataclass(frozen=True)
class Expression:
    text: str
    tree: ast.expr
    kind: str
    fields: tuple[str, ...]


@dataclass(frozen=True)
class Invariant:
    name: str
    description: str
    when: Expression | None
    holds: Expression | None
    residual: Expression | None
    tolerance: float | None
    margin: float
    persist: int

    @property
    def fields(self) -> tuple[str, ...]:
        parts = (self.when, self.holds, self.residual)
        return tuple(sorted({f for part in parts if part is not None for f in part.fields}))


def _constant(node: ast.expr) -> float | None:
    """The value of a number, with or without a sign; None for anything else."""
    if isinstance(node, ast.UnaryOp) and isinstance(node.op, ast.USub | ast.UAdd):
        inner = _constant(node.operand)
        if inner is None:
            return None
        return -inner if isinstance(node.op, ast.USub) else inner
    if (
        isinstance(node, ast.Constant)
        and isinstance(node.value, int | float)
        and not isinstance(node.value, bool)
    ):
        try:
            value = float(node.value)
        except OverflowError:
            return None
        return value if np.isfinite(value) and abs(value) <= MAX_NUMBER else None
    return None


def _span(node: ast.expr) -> int:
    """The number of records a spanning function names."""
    if isinstance(node, ast.Constant) and type(node.value) is int and 1 <= node.value <= MAX_SPAN:
        return node.value
    raise InvariantError(f"a number of records must be a whole number from 1 to {MAX_SPAN}")


def _kind(node: ast.expr, fields: Sequence[str], used: set[str]) -> str:
    """The node's kind (NUMBER or TRUTH), refusing everything not in the language."""

    def need(child: ast.expr, kind: str, what: str) -> None:
        if _kind(child, fields, used) != kind:
            raise InvariantError(f"{what} needs a {kind}")

    if isinstance(node, ast.Constant):
        if _constant(node) is None:
            raise InvariantError("only finite numbers are allowed as constants")
        return NUMBER
    if isinstance(node, ast.Name):
        if node.id not in fields:
            raise InvariantError(f"{node.id!r} is not a field of the layer")
        used.add(node.id)
        return NUMBER
    if isinstance(node, ast.UnaryOp):
        if isinstance(node.op, ast.Not):
            need(node.operand, TRUTH, "not")
            return TRUTH
        if isinstance(node.op, ast.USub | ast.UAdd):
            need(node.operand, NUMBER, "a sign")
            return NUMBER
    if isinstance(node, ast.BinOp) and type(node.op) in _ARITHMETIC:
        need(node.left, NUMBER, "arithmetic")
        need(node.right, NUMBER, "arithmetic")
        if isinstance(node.op, ast.Pow):
            exponent = _constant(node.right)
            if exponent is None or not 0 <= exponent <= MAX_EXPONENT:
                raise InvariantError(f"an exponent must be a number from 0 to {MAX_EXPONENT:g}")
        return NUMBER
    if isinstance(node, ast.Compare) and all(type(op) in _COMPARISONS for op in node.ops):
        for child in (node.left, *node.comparators):
            need(child, NUMBER, "a comparison")
        return TRUTH
    if isinstance(node, ast.BoolOp):
        for child in node.values:
            need(child, TRUTH, "and/or")
        return TRUTH
    if isinstance(node, ast.Call):
        name = node.func.id if isinstance(node.func, ast.Name) else None
        if name not in _FUNCTIONS or node.keywords:
            raise InvariantError(f"only the functions {', '.join(sorted(_FUNCTIONS))} are allowed")
        low, high = _FUNCTIONS[name]
        if not low <= len(node.args) <= high:
            raise InvariantError(f"{name} takes {low} to {high} values")
        values = node.args
        if name in _SPANNING:
            if len(values) == 2:
                _span(values[1])
            values = values[:1]
        for child in values:
            need(child, NUMBER, name)
        return NUMBER
    raise InvariantError("only numbers, fields, + - * / **, comparisons and and/or/not are allowed")


def compile_expression(text: Any, fields: Sequence[str], kind: str) -> Expression:
    """
    Parse one expression of the kind wanted (NUMBER or TRUTH).
    :raises InvariantError: If it is not in the language (see the module docstring).
    """
    if not isinstance(text, str) or not text.strip():
        raise InvariantError("an expression must be a non-empty string")
    if len(text) > MAX_EXPRESSION_LENGTH:
        raise InvariantError(f"an expression is at most {MAX_EXPRESSION_LENGTH} characters")
    try:
        # Parsing builds a tree; nothing in the text is executed.
        tree = ast.parse(text.strip(), mode="eval").body
    except (SyntaxError, ValueError, RecursionError, MemoryError) as e:
        raise InvariantError(f"cannot parse {text!r}") from e
    if sum(1 for _ in ast.walk(tree)) > MAX_NODES:
        raise InvariantError(f"{text!r} is too large")
    used: set[str] = set()
    found = _kind(tree, fields, used)
    if found != kind:
        wanted = "a condition" if kind == TRUTH else "a number"
        raise InvariantError(f"{text!r} must be {wanted}")
    return Expression(text.strip(), tree, kind, tuple(sorted(used)))


def _finite(value: Any, low: float, high: float) -> bool:
    return (
        isinstance(value, int | float)
        and not isinstance(value, bool)
        and bool(np.isfinite(value))
        and low <= value <= high
    )


def parse(data: Any, fields: Sequence[str]) -> list[Invariant]:
    """
    The invariants of a parsed invariant file, for a layer with these fields.
    :raises InvariantError: Naming the entry and what is wrong with it.
    """
    if not isinstance(data, Mapping) or set(data) != {"invariants"}:
        raise InvariantError('an invariant file is an object with the one key "invariants"')
    entries = data["invariants"]
    if not isinstance(entries, list) or not 1 <= len(entries) <= MAX_INVARIANTS:
        raise InvariantError(f"invariants must be a list of 1 to {MAX_INVARIANTS} entries")
    result: list[Invariant] = []
    names: set[str] = set()
    for position, entry in enumerate(entries):
        label = f"invariants[{position}]"
        if not isinstance(entry, Mapping):
            raise InvariantError(f"{label} must be an object")
        unknown = sorted(str(key) for key in set(entry) - KEYS)
        if unknown:
            raise InvariantError(f"{label} has unknown keys: {', '.join(unknown)}")
        name = entry.get("name")
        if not isinstance(name, str) or not NAME.fullmatch(name):
            raise InvariantError(f"{label}.name must be letters, digits and _, at most 64")
        label = f"invariant {name}"
        if name in names:
            raise InvariantError(f"{label} is defined twice")
        names.add(name)
        description = entry.get("description", "")
        if not isinstance(description, str) or len(description) > MAX_DESCRIPTION_LENGTH:
            raise InvariantError(
                f"{label}: description must be text of at most {MAX_DESCRIPTION_LENGTH} characters"
            )
        if ("holds" in entry) == ("residual" in entry):
            raise InvariantError(f"{label} needs exactly one of holds and residual")
        try:
            when = compile_expression(entry["when"], fields, TRUTH) if "when" in entry else None
            holds = compile_expression(entry["holds"], fields, TRUTH) if "holds" in entry else None
            residual = (
                compile_expression(entry["residual"], fields, NUMBER)
                if "residual" in entry
                else None
            )
        except InvariantError as e:
            raise InvariantError(f"{label}: {e}") from e
        tolerance = entry.get("tolerance")
        margin = entry.get("margin", DEFAULT_MARGIN)
        if holds is not None and ("tolerance" in entry or "margin" in entry):
            raise InvariantError(f"{label}: tolerance and margin go with residual")
        if tolerance is not None and (not _finite(tolerance, 0, MAX_NUMBER) or tolerance <= 0):
            raise InvariantError(f"{label}: tolerance must be a positive number")
        if tolerance is not None and "margin" in entry:
            raise InvariantError(f"{label}: margin is for a learned tolerance")
        if not _finite(margin, 0, MAX_MARGIN):
            raise InvariantError(f"{label}: margin must be a number from 0 to {MAX_MARGIN:g}")
        persist = entry.get("for", 1)
        if not isinstance(persist, int) or isinstance(persist, bool) or not 1 <= persist <= MAX_FOR:
            raise InvariantError(f"{label}: for must be a whole number from 1 to {MAX_FOR}")
        result.append(
            Invariant(
                name,
                description,
                when,
                holds,
                residual,
                None if tolerance is None else float(tolerance),
                float(margin),
                persist,
            )
        )
    return result


class _Readings:
    """A frame's readings in source and time order, with each source's previous record."""

    def __init__(self, records: pd.DataFrame, fields: Sequence[str]):
        order = np.lexsort(
            (
                np.arange(len(records)),
                records["timestamp"].to_numpy(),
                records["source_id"].astype(str).to_numpy(),
            )
        )
        self.order = order
        source = records["source_id"].astype(str).to_numpy()[order]
        # True where a record follows another of the same source.
        self.follows = np.zeros(len(records), dtype=bool)
        if len(records) > 1:
            self.follows[1:] = source[1:] == source[:-1]
        # How many earlier records of its source each record has.
        index = np.arange(len(records))
        self.earlier = index - np.maximum.accumulate(np.where(self.follows, 0, index))
        self.values: dict[str, np.ndarray] = {}
        for field in fields:
            if field in records:
                column = pd.to_numeric(records[field], errors="coerce").to_numpy(dtype=float)
            else:
                column = np.full(len(records), np.nan)
            column = column[order]
            self.values[field] = np.where(np.isfinite(column), column, np.nan)

    def previous(self, values: np.ndarray, records: int = 1) -> np.ndarray:
        shifted = np.full(len(values), np.nan)
        shifted[records:] = values[:-records]
        return np.where(self.earlier >= records, shifted, np.nan)

    def mean(self, values: np.ndarray, records: int) -> np.ndarray:
        """Over the last `records` records of the source; NaN with fewer, or one lacking a value."""
        means = pd.Series(values).rolling(records).mean().to_numpy()
        return np.where(self.earlier >= records - 1, means, np.nan)

    def number(self, node: ast.expr) -> np.ndarray:
        """A number node's value per record; NaN where it has none."""
        constant = _constant(node)
        if constant is not None:
            return np.full(len(self.order), constant)
        if isinstance(node, ast.Name):
            return self.values[node.id]
        with np.errstate(all="ignore"):
            if isinstance(node, ast.UnaryOp):
                value = self.number(node.operand)
                return -value if isinstance(node.op, ast.USub) else value
            if isinstance(node, ast.BinOp):
                result = _ARITHMETIC[type(node.op)](self.number(node.left), self.number(node.right))
            elif isinstance(node, ast.Call) and isinstance(node.func, ast.Name):
                name = node.func.id
                spanning = name in _SPANNING
                records = _span(node.args[1]) if spanning and len(node.args) == 2 else 1
                values = [self.number(value) for value in node.args[: 1 if spanning else None]]
                if name == "abs":
                    result = np.abs(values[0])
                elif name == "prev":
                    result = self.previous(values[0], records)
                elif name == "delta":
                    result = values[0] - self.previous(values[0], records)
                elif name == "mean":
                    result = self.mean(values[0], records)
                else:
                    # NaN in any value gives NaN: not judged.
                    stacked = np.vstack(values)
                    result = stacked.min(axis=0) if name == "min" else stacked.max(axis=0)
            else:  # pragma: no cover - compile_expression admits nothing else
                raise InvariantError("not a number")
            return np.where(np.isfinite(result), result, np.nan)

    def truth(self, node: ast.expr) -> tuple[np.ndarray, np.ndarray]:
        """A condition node per record: (whether it is true, whether it could be judged)."""
        if isinstance(node, ast.UnaryOp):
            value, known = self.truth(node.operand)
            return ~value & known, known
        if isinstance(node, ast.BoolOp):
            parts = [self.truth(child) for child in node.values]
            known = np.logical_and.reduce([k for _, k in parts])
            combine = np.logical_and if isinstance(node.op, ast.And) else np.logical_or
            return combine.reduce([v for v, _ in parts]) & known, known
        if isinstance(node, ast.Compare):
            numbers = [self.number(child) for child in (node.left, *node.comparators)]
            known = np.logical_and.reduce([~np.isnan(n) for n in numbers])
            value = np.ones(len(self.order), dtype=bool)
            with np.errstate(invalid="ignore"):
                for op, left, right in zip(node.ops, numbers[:-1], numbers[1:], strict=True):
                    value &= _COMPARISONS[type(op)](left, right)
            return value & known, known
        raise InvariantError("not a condition")  # pragma: no cover

    def judged(self, invariant: Invariant) -> np.ndarray:
        """Where the invariant applies: its condition is true (or it has none)."""
        if invariant.when is None:
            return np.ones(len(self.order), dtype=bool)
        value, known = self.truth(invariant.when.tree)
        return value & known

    def in_frame_order(self, values: np.ndarray) -> np.ndarray:
        result = np.empty_like(values)
        result[self.order] = values
        return result


def _persisting(broken: np.ndarray, follows: np.ndarray, records: int) -> np.ndarray:
    """Where `broken` has held for at least `records` consecutive records of one source."""
    if records <= 1:
        return broken
    index = np.arange(len(broken))
    continues = np.zeros(len(broken), dtype=bool)
    continues[1:] = broken[1:] & broken[:-1] & follows[1:]
    # The position each run began at, carried forward along the run.
    began = np.maximum.accumulate(np.where(broken & ~continues, index, -1))
    return broken & (index - began + 1 >= records)


def _sustained(residual: np.ndarray, follows: np.ndarray, records: int) -> float:
    """
    The largest level the residual stayed above for `records` consecutive
    records of one source: what a learned tolerance has to clear, since only
    a residual that persists that long is reported.
    """
    if records <= 1 or len(residual) < records:
        return float(residual.max()) if len(residual) and records <= 1 else 0.0
    # Number each source's stretch of records, so a window never spans two.
    stretch = np.cumsum(~follows)
    lowest = (
        pd.Series(residual).groupby(stretch).rolling(records, min_periods=records).min().to_numpy()
    )
    return float(np.nanmax(lowest)) if not np.isnan(lowest).all() else 0.0


def learn(records: pd.DataFrame, invariants: Sequence[Invariant]) -> dict[str, Any]:
    """
    What the invariants need from training records, and how they fit them.
    :return: {name: {"tolerance": the given or learned tolerance (None for a
        "holds" invariant, or when it could not be learned), "judged": records
        the invariant applied to, "broken": how many of those break it}}. A
        declared invariant that training records break is wrong for the
        plant, or the records are not normal: the caller should say so.
    """
    fields = sorted({f for invariant in invariants for f in invariant.fields})
    readings = _Readings(records, fields)
    result: dict[str, Any] = {}
    for invariant in invariants:
        applies = readings.judged(invariant)
        if invariant.holds is not None:
            value, known = readings.truth(invariant.holds.tree)
            judged = applies & known
            failing = _persisting(judged & ~value, readings.follows, invariant.persist)
            result[invariant.name] = {
                "tolerance": None,
                "judged": int(judged.sum()),
                "broken": int(failing.sum()),
            }
            continue
        if invariant.residual is None:  # pragma: no cover - parse gives one of the two
            continue
        residual = np.abs(readings.number(invariant.residual.tree))
        judged = applies & ~np.isnan(residual)
        tolerance = invariant.tolerance
        if tolerance is None and int(judged.sum()) >= MIN_RECORDS:
            tolerance = _sustained(
                np.where(judged, residual, 0.0), readings.follows, invariant.persist
            )
            tolerance = tolerance * (1 + invariant.margin) + FLOOR
        if tolerance is None:
            logger.warning(
                "The invariant %s is not checked: it has no tolerance and fewer than %d "
                "training records it applies to",
                invariant.name,
                MIN_RECORDS,
            )
        failing = np.zeros(len(judged), dtype=bool)
        if tolerance is not None:
            with np.errstate(invalid="ignore"):
                failing = _persisting(
                    judged & (residual > tolerance), readings.follows, invariant.persist
                )
        result[invariant.name] = {
            "tolerance": tolerance,
            "judged": int(judged.sum()),
            "broken": int(failing.sum()),
        }
    return result


def broken(
    records: pd.DataFrame, invariants: Sequence[Invariant], learned: Mapping[str, Any]
) -> np.ndarray:
    """
    Which records break which invariant.
    :param learned: From learn(); gives the tolerances.
    :return: Boolean array of shape (records, invariants), in the frame's order.
    """
    flags = np.zeros((len(records), len(invariants)), dtype=bool)
    if records.empty or not invariants:
        return flags
    fields = sorted({f for invariant in invariants for f in invariant.fields})
    readings = _Readings(records, fields)
    for k, invariant in enumerate(invariants):
        applies = readings.judged(invariant)
        if invariant.holds is not None:
            value, known = readings.truth(invariant.holds.tree)
            failing = applies & known & ~value
        else:
            tolerance = learned.get(invariant.name, {}).get("tolerance")
            if tolerance is None or invariant.residual is None:
                continue
            residual = np.abs(readings.number(invariant.residual.tree))
            with np.errstate(invalid="ignore"):
                failing = applies & (residual > tolerance)
        failing = _persisting(failing, readings.follows, invariant.persist)
        flags[:, k] = readings.in_frame_order(failing)
    return flags
