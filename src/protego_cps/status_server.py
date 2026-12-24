"""
HTTP status endpoints for the detection and ingestion services.

- /healthz: liveness. For the detection service, 200 while the detection
  loop has completed a cycle recently, 503 otherwise. An ingestion-only
  service is live while it serves; it exits when a consumer fails.
- /readyz: readiness. 200 when live, every layer has a verified model it can
  be scored with (detection only; see ModelSet.layer_ready) and every consumer
  it runs is up; the JSON body lists each check. A detection service that has
  stopped receiving any record of a layer (see protego_cps.detection.feed)
  stays ready, since it still works, but reports status "degraded" and the
  layers under "feed_lost". With leases (sharded detection), it is ready only
  while its leases were renewed within the lease period, and the body gives
  the shards it detects and how many no instance has held for two lease
  periods ("shards").
- /metrics: Prometheus text format.

The listener has no authentication and serves no record content. It binds
to STATUS_BIND (127.0.0.1 by default); expose it only to trusted networks.
"""

import json
import logging
import socket
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from protego_cps import metrics
from protego_cps.layers import LAYERS

logger = logging.getLogger(__name__)


class ServiceStatus:
    """
    :param interval_seconds: Detection interval, used for liveness.
    :param ingest: Whether this process runs Kafka consumers.
    :param detect: Whether this process runs the detection loop.
    :param layers: The layers whose consumers this process runs.
    :param lease_seconds: DETECT_LEASE_SECONDS, when detection holds leases.
    """

    def __init__(
        self,
        interval_seconds,
        ingest,
        clock=time.time,
        detect=True,
        layers=LAYERS,
        lease_seconds=None,
    ):
        self.interval = interval_seconds
        self.lease_seconds = lease_seconds
        self.ingest = ingest
        self.detect = detect
        self.layers = tuple(layers)
        self.clock = clock
        self.started = clock()

    def _stale_after(self):
        # A cycle may take a while on a backlog; allow several intervals.
        return max(3 * self.interval, 60.0)

    def live(self):
        if not self.detect:
            return True
        last = metrics.LAST_CYCLE.value() or self.started
        return self.clock() - last <= self._stale_after()

    def checks(self):
        checks = {}
        if self.detect:
            checks["detection_loop"] = self.live()
            for layer in LAYERS:
                checks[f"model_{layer}"] = metrics.LAYER_READY.value(layer=layer) == 1
            if self.lease_seconds:
                renewed = metrics.LAST_LEASE_RENEWAL.value()
                checks["leases"] = self.clock() - renewed <= self.lease_seconds
        if self.ingest:
            for layer in self.layers:
                checks[f"consumer_{layer}"] = metrics.CONSUMER_UP.value(layer=layer) == 1
        return checks

    def feed_lost(self):
        """Layers whose records have stopped arriving altogether (detection only)."""
        if not self.detect:
            return []
        return [layer for layer in LAYERS if 1 in metrics.FEED_LOST.matching(layer=layer)]

    def models_altered(self):
        """Layers with a model file changed on disk after it was verified (detection only)."""
        if not self.detect:
            return []
        return [layer for layer in LAYERS if metrics.MODEL_FILE_ALTERED.value(layer=layer)]

    def shards(self):
        """Shards detected here and shards nobody detects (sharded detection only)."""
        if not (self.detect and self.lease_seconds):
            return None
        return {
            "owned": metrics.SHARDS_OWNED.value(),
            "unowned": metrics.UNOWNED_SHARDS.value(),
        }

    def ready(self):
        return all(self.checks().values())


def _handler(status):
    class Handler(BaseHTTPRequestHandler):
        # Slow or idle clients cannot hold a thread for long.
        timeout = 10

        def _send(self, code, body, content_type):
            data = body.encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(data)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(data)

        def do_GET(self):  # noqa: N802 (http.server naming)
            path = self.path.split("?", 1)[0]
            if path == "/healthz":
                live = status.live()
                body = json.dumps({"status": "ok" if live else "stalled"})
                self._send(200 if live else 503, body, "application/json")
            elif path == "/readyz":
                checks = status.checks()
                ready = all(checks.values())
                lost = status.feed_lost()
                altered = status.models_altered()
                state = ("degraded" if lost or altered else "ready") if ready else "not_ready"
                report = {"status": state, "checks": checks, "feed_lost": lost}
                if altered:
                    report["models_altered"] = altered
                shards = status.shards()
                if shards is not None:
                    report["shards"] = shards
                body = json.dumps(report)
                self._send(200 if ready else 503, body, "application/json")
            elif path == "/metrics":
                self._send(200, metrics.render(), "text/plain; version=0.0.4; charset=utf-8")
            else:
                self._send(404, json.dumps({"error": "not found"}), "application/json")

        def log_message(self, format, *args):  # noqa: A002 (base class signature)
            logger.debug("status %s - %s", self.address_string(), format % args)

    return Handler


FACING = "facing:"


def bind_address(bind: str) -> str:
    """
    The address STATUS_BIND stands for.

    "facing:NAME" is the local address this host would use to reach NAME:
    the one on the network it shares with NAME. Several replicas of a service
    share one network alias, which resolves to any of them, so a replica
    cannot bind the alias itself; facing it (or the scraper) gives each
    replica its own address on that network, and nothing on its others.
    Anything else is used as it is.
    :raises OSError: If NAME does not resolve or cannot be routed to.
    """
    if not bind.startswith(FACING):
        return bind
    name = bind[len(FACING) :]
    # IPv4, as the status server listens on.
    peer = socket.getaddrinfo(name, 9, socket.AF_INET, socket.SOCK_DGRAM)[0][4]
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as probe:
        # Connecting a datagram socket sends nothing; it only picks the route.
        probe.connect(peer)
        return str(probe.getsockname()[0])


def start_status_server(status, bind, port):
    """
    Serve the status endpoints from a daemon thread.
    :param bind: STATUS_BIND (see bind_address).
    :return: The server; call shutdown() and server_close() to stop it.
    """
    bind = bind_address(bind)
    server = ThreadingHTTPServer((bind, port), _handler(status))
    server.daemon_threads = True
    thread = threading.Thread(target=server.serve_forever, name="status-server", daemon=True)
    thread.start()
    logger.info("Status endpoints on http://%s:%d (/healthz, /readyz, /metrics)", bind, port)
    return server
