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
# 0.03 (see DEPLOYMENT.md, "Evaluation on public datasets").
RELATIONS_RIDGE = 0.01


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

    All predictions come from one regularized inverse covariance matrix: for
    standardized fields z, the error of field j is (P z)_j / P_jj, with
    P = inverse(covariance + ridge * I).

    :param fields: Column positions of the fields.
    :param ridge: Penalty relative to the standardized fields' variance.
    """

    def __init__(self, fields=(), ridge: float = RELATIONS_RIDGE):
        self.fields = fields
        self.ridge = ridge

    def _split(self, X):
        X = np.nan_to_num(np.asarray(X, dtype=float), nan=0.0, posinf=CLIP, neginf=-CLIP)
        X = np.clip(X, -CLIP, CLIP)
        fields = list(self.fields)
        if not fields:
            raise ValueError("RelationResiduals needs at least one field")
        others = [i for i in range(X.shape[1]) if i not in set(fields)]
        return X[:, fields], X[:, others]

    def fit(self, X, y=None):
        values, _ = self._split(X)
        self.n_features_in_ = int(np.asarray(X).shape[1])
        self.mean_ = values.mean(axis=0)
        spread = values.std(axis=0)
        self.spread_ = np.where(spread > 1e-12, spread, 1.0)
        standardized = (values - self.mean_) / self.spread_
        covariance = standardized.T @ standardized / len(standardized)
        precision = np.linalg.inv(covariance + self.ridge * np.eye(len(covariance)))
        self.weights_ = precision / np.diag(precision)[:, None]
        return self

    def transform(self, X):
        values, others = self._split(X)
        standardized = (values - self.mean_) / self.spread_
        errors = (standardized @ self.weights_.T) * self.spread_
        return np.hstack([errors, others])
