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
"""

import numpy as np
from sklearn.base import BaseEstimator, OutlierMixin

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
