"""
Detectors besides the scikit-learn ones.

MaxDeviation scores a record by its most deviant feature. It sits after the
pipeline's RobustScaler, so each feature arrives as its distance from the
training median in interquartile ranges, and the score is minus the largest
absolute value. One tag far from its normal range is enough, however many
other tags behave: a multivariate detector over dozens of tags dilutes such
a deviation, which is what most process attacks look like. The threshold
(offset_) is set on held-out data, not on the records the scaler was fitted
on, so the share of flagged records carries over to new data.

RelationResiduals is a transformer for the "relations": "linear" feature
option: it replaces each field by how far it is from what the other fields
imply, so a tag that stays in its normal range but stops agreeing with the
others shows up.
"""

import numpy as np
from sklearn.base import BaseEstimator, OutlierMixin, TransformerMixin

# Bounds scaled values, so a tag that was constant in training (scaled by a
# tiny spread) cannot produce infinities.
CLIP = 1e9


class MaxDeviation(OutlierMixin, BaseEstimator):
    """
    :param quantile: Share of reference records to flag, setting offset_.
    """

    def __init__(self, quantile: float = 0.0001):
        self.quantile = quantile

    def score_samples(self, X):
        """Minus the largest absolute scaled feature; lower is more anomalous."""
        values = np.nan_to_num(np.asarray(X, dtype=float), nan=0.0, posinf=CLIP, neginf=-CLIP)
        return -np.max(np.abs(np.clip(values, -CLIP, CLIP)), axis=1)

    def fit(self, X, y=None):
        """Set the threshold on X; call set_offset with held-out records to replace it."""
        self.n_features_in_ = int(np.asarray(X).shape[1])
        self.set_offset(self.score_samples(X))
        return self

    def set_offset(self, scores):
        """Flag the given reference scores' lowest `quantile` share from now on."""
        self.offset_ = float(np.quantile(np.asarray(scores, dtype=float), self.quantile))
        return self

    def decision_function(self, X):
        return self.score_samples(X) - self.offset_

    def predict(self, X):
        return np.where(self.decision_function(X) < 0, -1, 1)


# Ridge penalty on standardized tags, so that tags that move together do not
# make the relations unstable. HAI results barely change between 0.001 and
# 0.03 (see docs/EVALUATION.md, "Evaluation on public datasets").
RELATIONS_RIDGE = 0.01
# Readings are on a decimal grid of at most this many decimals.
MAX_DECIMALS = 9
# A reading counts as coarser than training when its grid step is at least
# this many times the field's typical step in training (three decimals lost),
# and a record's readings count as rounded when more than COARSE_SHARE of its
# non-zero fields are coarser. A resolution change comes from what reports the
# readings (historian, gateway, export) and affects a source's fields
# together, whereas single round values, such as setpoints, are exact.
COARSER = 1000.0
COARSE_SHARE = 0.5
# The training regime: each input between its 0.05th and 99.95th percentiles
# in training, widened by a tenth of that span each side. Relation models
# judge records outside it by their values; every model reports them (see
# protego_cps.processing.features.training_range).
ENVELOPE_QUANTILE = 0.0005
ENVELOPE_MARGIN = 0.1
# How many times its weight an input beyond the training regime may explain
# of a field's error (see RelationResiduals). Detection on HAI and
# BATADAL changes little between 3 and 100, and false alarms stay at or below
# those of not judging such records by relations at all (#159).
OUTSIDE_FACTOR = 10.0


def envelope(values):
    """
    Per column, the training regime's (low, high) bounds; NaN for a column
    without any finite value, which then never counts as outside.
    """
    values = np.asarray(values, dtype=float)
    values = np.where(np.isfinite(values), values, np.nan)
    empty = np.isnan(values).all(axis=0)
    filled = np.where(empty[None, :], 0.0, values)
    low = np.nanquantile(filled, ENVELOPE_QUANTILE, axis=0)
    high = np.nanquantile(filled, 1 - ENVELOPE_QUANTILE, axis=0)
    pad = ENVELOPE_MARGIN * np.maximum(high - low, 1e-12)
    return np.where(empty, np.nan, low - pad), np.where(empty, np.nan, high + pad)


def outside_envelope(values, low, high):
    """Per value, whether it lies outside (low, high); missing values and bounds never do."""
    values = np.asarray(values, dtype=float)
    with np.errstate(invalid="ignore"):
        return (values < low) | (values > high)


def reading_steps(values):
    """
    Per reading, the step of the coarsest decimal grid it lies on: 1 for 3.0,
    0.01 for 2.98, 10**-MAX_DECIMALS at the finest. Zero lies on every grid,
    so it gets the finest step and never counts as coarse.
    """
    values = np.asarray(values, dtype=float)
    steps = np.full(values.shape, 10.0**-MAX_DECIMALS)
    found = values == 0
    tolerance = 1e-9 * np.maximum(1.0, np.abs(values))
    for decimals in range(MAX_DECIMALS):
        on_grid = ~found & (np.abs(np.round(values, decimals) - values) <= tolerance)
        steps[on_grid] = 10.0**-decimals
        found |= on_grid
    return steps


class RelationResiduals(TransformerMixin, BaseEstimator):
    """
    Replace each field by how far it is from what the other fields imply.

    Each field is predicted linearly from all the other fields at the same
    time, by ridge regression on the training records, and replaced by the
    prediction error in its own units. The output is these errors, followed
    by the input's other columns (built-in derived and history features).
    An attack that keeps every value within its normal range, but not in its
    normal relation to the others (a level reading held while the flow into
    the tank rises), shows up as a large error, while a change the related
    tags follow, such as a new setpoint, does not.

    Context columns (lag features: each field's value some records earlier)
    are predictors only: each field is then predicted from the other fields
    now and from every field's earlier values, which captures how the
    process evolves, not only how it stands. Context columns are not in the
    output.

    All predictions come from one regularized inverse covariance matrix over
    the fields and the context: for standardized inputs z, the error of field
    j is (P z)_j / P_jj, with P = inverse(covariance + ridge * I).

    A field that the others predict almost exactly is watched very closely,
    so readings reported more coarsely than in training (fewer decimals, as
    after a historian change) would look anomalous through rounding alone.
    When most of a record's non-zero readings are coarser than their fields' typical
    resolution in training (see COARSER), each error is reduced by the most
    that rounding those readings can explain, half a grid step each times its
    weight in the error, and only the excess counts.

    Relations learned in one operating regime need not hold in another: a
    plant that moves, in normal operation, to values its training data never
    reached would get large errors on every record. An input outside the
    training regime (see ENVELOPE_QUANTILE) therefore excuses what it can
    explain of each field's error: its distance beyond the regime, times its
    weight in that field's error, times OUTSIDE_FACTOR, since the weight is
    not known to hold out there. That covers the field's own reading, whose
    weight in its own error is 1. Fields that do not depend on the input
    keep their relation error, so one reading out of range no longer hides
    every other field of the record (#159). What is left is never less than
    the field's distance from its training median in its own interquartile
    ranges, expressed in the units of its relation error, which is how a
    model of values alone would judge it: far-out values still stand out,
    while a modest move to a new regime does not. With envelope False,
    relations judge every record in full.

    A field that holds one value for most of training (a parked valve, a pump
    status, a manual/auto switch) has no interquartile range to measure its
    distance in: its other usual values would count as infinitely far out,
    and a model whose held-out records held one could never flag (#116).
    Such a field keeps its whole relation error outside the regime too.

    :param fields: Column positions of the fields.
    :param context: Column positions of predictor-only columns (lag features).
    :param ridge: Penalty relative to the standardized inputs' variance.
    """

    def __init__(
        self, fields=(), context=(), ridge: float = RELATIONS_RIDGE, envelope: bool = True
    ):
        self.fields = fields
        self.context = context
        self.ridge = ridge
        self.envelope = envelope

    def _split(self, X):
        """:return: (fields followed by context columns, the other columns)."""
        X = np.nan_to_num(np.asarray(X, dtype=float), nan=0.0, posinf=CLIP, neginf=-CLIP)
        X = np.clip(X, -CLIP, CLIP)
        fields = list(self.fields)
        if not fields:
            raise ValueError("RelationResiduals needs at least one field")
        # Fitted before context columns existed: none.
        inputs = fields + list(getattr(self, "context", ()))
        others = [i for i in range(X.shape[1]) if i not in set(inputs)]
        return X[:, inputs], X[:, others]

    def fit(self, X, y=None):
        values, _ = self._split(X)
        targets = len(list(self.fields))
        self.n_features_in_ = int(np.asarray(X).shape[1])
        self.mean_ = values.mean(axis=0)
        spread = values.std(axis=0)
        self.spread_ = np.where(spread > 1e-12, spread, 1.0)
        standardized = (values - self.mean_) / self.spread_
        covariance = standardized.T @ standardized / len(standardized)
        precision = np.linalg.inv(covariance + self.ridge * np.eye(len(covariance)))
        # One row per field: its error from all fields and context columns.
        self.weights_ = precision[:targets] / np.diag(precision)[:targets, None]
        if self.envelope:
            self.envelope_low_, self.envelope_high_ = envelope(values)
            errors = (standardized @ self.weights_.T) * self.spread_[:targets]
            error_iqr = np.subtract(*np.percentile(errors, [75, 25], axis=0))
            field_iqr = np.subtract(*np.percentile(values[:, :targets], [75, 25], axis=0))
            self.median_ = np.median(values[:, :targets], axis=0)
            # Fields without a spread to judge their values by keep relations.
            self.keep_relation_ = field_iqr <= 1e-12
            # Distance from the median, in field IQRs, in relation-error units
            # (unused, and 1, for the fields that keep relations).
            self.outside_scale_ = np.where(
                self.keep_relation_,
                1.0,
                np.maximum(error_iqr, 1e-12) / np.maximum(field_iqr, 1e-12),
            )
        # Typical grid step of each field's non-zero training readings.
        steps = reading_steps(values)
        self.resolution_ = np.full(values.shape[1], 10.0**-MAX_DECIMALS)
        for j in range(values.shape[1]):
            nonzero = steps[values[:, j] != 0, j]
            if nonzero.size:
                self.resolution_[j] = float(np.median(nonzero))
        return self

    def _coarse_steps(self, values):
        """Grid steps of the readings that count as rounded, 0 for the others."""
        resolution = getattr(self, "resolution_", None)
        if resolution is None:
            # Fitted before resolution was recorded.
            return np.zeros_like(values)
        steps = reading_steps(values)
        nonzero = values != 0
        coarse = (steps >= resolution * COARSER) & nonzero
        share = coarse.sum(axis=1) / np.maximum(nonzero.sum(axis=1), 1)
        return np.where(coarse & (share > COARSE_SHARE)[:, None], steps, 0.0)

    def rounded_records(self, X):
        """Per record, whether its readings count as more coarsely reported than in training."""
        values, _ = self._split(X)
        return (self._coarse_steps(values) > 0).any(axis=1)

    def _rounding(self, values):
        """Per record and field, the most of its error that coarse readings can explain."""
        rounded = self._coarse_steps(values)
        # Input i enters field j's error with weight w_ji * spread_j / spread_i.
        targets = self.weights_.shape[0]
        weight = np.abs(self.weights_) * self.spread_[:targets, None] / self.spread_[None, :]
        return 0.5 * rounded @ weight.T

    def outside_records(self, X):
        """Per record, whether any input lies outside the training regime."""
        values, _ = self._split(X)
        return self._outside(values)

    def _outside(self, values):
        low = getattr(self, "envelope_low_", None)
        if low is None:
            # Fitted without an envelope, or before the regime was recorded.
            return np.zeros(len(values), dtype=bool)
        return outside_envelope(values, low, self.envelope_high_).any(axis=1)

    def _excess(self, values):
        """Per input, how far it lies beyond the training regime (0 inside it);
        None for a model fitted without an envelope, or before it was recorded."""
        low = getattr(self, "envelope_low_", None)
        if low is None:
            return None
        with np.errstate(invalid="ignore"):
            beyond = np.maximum(low - values, 0.0) + np.maximum(values - self.envelope_high_, 0.0)
        return np.nan_to_num(beyond, nan=0.0, posinf=CLIP)

    def transform(self, X):
        values, others = self._split(X)
        targets = self.weights_.shape[0]
        standardized = (values - self.mean_) / self.spread_
        errors = (standardized @ self.weights_.T) * self.spread_[:targets]
        errors = np.sign(errors) * np.maximum(np.abs(errors) - self._rounding(values), 0.0)
        excess = self._excess(values)
        rows = np.flatnonzero((excess > 0).any(axis=1)) if excess is not None else ()
        if len(rows):
            # Input i enters field j's error with weight w_ji * spread_j / spread_i.
            weight = np.abs(self.weights_) * self.spread_[:targets, None] / self.spread_[None, :]
            allowance = OUTSIDE_FACTOR * excess[rows] @ weight.T
            judged = (values[rows, :targets] - self.median_) * self.outside_scale_
            # Fitted before #116: every field is judged by its value.
            keep = getattr(self, "keep_relation_", None)
            if keep is not None:
                allowance = np.where(keep, 0.0, allowance)
                judged = np.where(keep, 0.0, judged)
            left = errors[rows]
            left = np.sign(left) * np.maximum(np.abs(left) - allowance, 0.0)
            errors[rows] = np.where(np.abs(judged) > np.abs(left), judged, left)
        return np.hstack([errors, others])


class TailScaler(TransformerMixin, BaseEstimator):
    """
    Divide each feature by how far its training values reach (the `quantile`
    of their absolute values), so that every feature's tail ends at about 1.

    MaxDeviation compares the largest feature against one threshold. That
    suits values and same-time relation errors, whose scaled tails are
    alike, but errors predicted from earlier values (lag features) are not:
    a setpoint that steps when an operator changes it has rare large errors,
    a smooth level has none, and the threshold set by the first would hide
    deviations of the second. Used after robust scaling in relation models
    with lag features.

    :param quantile: Share of training values each feature's tail is measured at.
    """

    def __init__(self, quantile: float = 0.9999):
        self.quantile = quantile

    def fit(self, X, y=None):
        values = np.abs(np.nan_to_num(np.asarray(X, dtype=float), posinf=CLIP, neginf=CLIP))
        self.n_features_in_ = int(values.shape[1])
        reach = (
            np.quantile(values, self.quantile, axis=0) if len(values) else np.ones(values.shape[1])
        )
        self.reach_ = np.where(reach > 1e-9, reach, 1.0)
        return self

    def transform(self, X):
        return np.asarray(X, dtype=float) / self.reach_
