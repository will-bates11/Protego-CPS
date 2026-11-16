"""
A layer whose records stop arriving altogether (issue #98).

Silence tracking (see protego_cps.detection.silence) judges one source
against the others, in event time, so it says nothing when every source of a
layer stops: a gateway down, a network cut, ingestion stopped, a topic
emptied. An attacker who cuts the feed blinds the detector, and the alert
channels would otherwise only ever show "no alerts".

The detection service tells this watch, each cycle, which layers had new
stored records. A layer that has had records once, and then has none for
`threshold` of the service's own clock, is lost: one feed_lost event, high
severity. When its records come back, one feed_restored event follows. A
layer that never had a record is never reported, so a fresh install, or a
deployment without that layer, raises nothing.

The events are findings of their own kind ("kind": "feed_lost" or
"feed_restored", source_id null, the layer in "layers"): they go through the
alert outbox to every exporter, outside incidents and whatever
ALERT_MIN_SEVERITY is, so a recovery always follows its loss. "feed_id" is
the finding_id of the loss, shared by its recovery. The window is the time
without records: from the last cycle that saw records to when the loss was
noticed, or to when records came back.

The state is saved in the detection checkpoint (see state and restore), so
a restart during an outage neither forgets it nor reports it again, and a
loss that began while the service was down is still found.
"""

import hashlib
import logging
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from typing import Any

import pandas as pd

from protego_cps.findings import FEED_KINDS, FEED_LOST, FEED_RESTORED, is_feed_event
from protego_cps.layers import LAYERS

__all__ = ["FEED_KINDS", "FEED_LOST", "FEED_RESTORED", "FeedWatch", "is_feed_event"]

FEED_ID_DOMAIN = "protego-cps.feed.v1"
# Version of the saved state (see FeedWatch.state).
STATE_VERSION = 1

logger = logging.getLogger(__name__)


def feed_event_id(kind: str, layer: str, since: str) -> str:
    """The finding_id of a feed event: per kind, layer and the time records stopped."""
    return hashlib.sha256(f"{FEED_ID_DOMAIN}|{kind}|{layer}|{since}".encode()).hexdigest()


@dataclass
class Loss:
    """A layer without records: since the last cycle that saw some, noticed at `detected`."""

    since: pd.Timestamp
    detected: pd.Timestamp


def _event(kind, layer, since, until, severity, feed_id, **extra):
    event = {
        "kind": kind,
        "source_id": None,
        "window_start": since.isoformat(),
        "window_end": until.isoformat(),
        "layers": [layer],
        "layer_count": 0,
        "correlated": False,
        "severity": severity,
        "per_layer": {},
        "finding_id": feed_event_id(kind, layer, since.isoformat()),
        "feed_id": feed_id,
        "alert_reason": kind,
    }
    event.update(extra)
    return event


class FeedWatch:
    """
    Follow when each layer last had new records (see the module docstring).
    :param threshold_seconds: Time without records after which a layer is lost.
    """

    def __init__(self, threshold_seconds: float):
        self.threshold = pd.Timedelta(seconds=threshold_seconds)
        self._last: dict[str, pd.Timestamp] = {}
        self._lost: dict[str, Loss] = {}

    def lost_layers(self) -> list[str]:
        return [layer for layer in LAYERS if layer in self._lost]

    def update(self, seen: Iterable[str], now: pd.Timestamp) -> list[dict[str, Any]]:
        """
        One detection cycle: `seen` are the layers with new records in it.
        :return: The feed events to store: losses noticed now, and recoveries.
        """
        now = pd.Timestamp(now)
        seen = set(seen)
        events = []
        for layer in LAYERS:
            if layer in seen:
                loss = self._lost.pop(layer, None)
                if loss is not None:
                    since = loss.since.isoformat()
                    lost_id = feed_event_id(FEED_LOST, layer, since)
                    events.append(
                        _event(
                            FEED_RESTORED,
                            layer,
                            loss.since,
                            now,
                            "low",
                            lost_id,
                            lost_detected_at=loss.detected.isoformat(),
                        )
                    )
                    logger.info(
                        "Records of the %s layer are arriving again, after none since %s",
                        layer,
                        since,
                    )
                self._last[layer] = now
                continue
            last = self._last.get(layer)
            if last is None or layer in self._lost or now - last < self.threshold:
                continue
            self._lost[layer] = Loss(last, now)
            lost_id = feed_event_id(FEED_LOST, layer, last.isoformat())
            events.append(_event(FEED_LOST, layer, last, now, "high", lost_id))
            logger.warning(
                "No %s records have arrived since %s: the feed of the layer is lost "
                "(gateway, network, ingestion or producers down, or cut)",
                layer,
                last.isoformat(),
            )
        return events

    def state(self) -> dict[str, Any]:
        """JSON-serializable state for the detection checkpoint."""
        return {
            "version": STATE_VERSION,
            "last": {layer: t.isoformat() for layer, t in self._last.items()},
            "lost": {
                layer: {"since": loss.since.isoformat(), "detected": loss.detected.isoformat()}
                for layer, loss in self._lost.items()
            },
        }

    def restore(self, state: Any) -> bool:
        """
        Continue from a saved state; a malformed one is ignored, as if new.
        :return: Whether the state was restored.
        """
        try:
            if not isinstance(state, Mapping) or state.get("version") != STATE_VERSION:
                raise ValueError("unknown version")
            last = {
                str(layer): pd.Timestamp(t)
                for layer, t in dict(state["last"]).items()
                if layer in LAYERS
            }
            lost = {
                str(layer): Loss(pd.Timestamp(v["since"]), pd.Timestamp(v["detected"]))
                for layer, v in dict(state["lost"]).items()
                if layer in LAYERS
            }
        except (KeyError, TypeError, ValueError, AttributeError) as e:
            logger.warning("Ignoring the saved feed state (%s); layers are followed anew", e)
            return False
        self._last, self._lost = last, lost
        return True
