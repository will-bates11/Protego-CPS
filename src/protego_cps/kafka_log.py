"""
What the Kafka client logs about topics the broker has yet to create.
"""

import logging
from collections.abc import Iterable

# The Kafka client module that logs topics missing from the cluster metadata.
_CLIENT_LOG = logging.getLogger("aiokafka.cluster")


class FirstMissingTopic(logging.Filter):
    """
    Lowers to INFO the Kafka client's first "Topic ... not found in cluster
    metadata" line for each of a producer's topics (issues #147 and #157),
    from install() to remove(), or within a `with` block.

    On a broker that creates topics on first use, the first message makes the
    client ask for a topic that does not exist yet; the client logs that at
    ERROR, the broker creates the topic and the message is delivered. One such
    line is the expected start of a new deployment, not a failure. Every later
    one passes unchanged: where the topic is never created, the client keeps
    logging it at ERROR and the send fails.
    """

    MESSAGE = "Topic %s not found in cluster metadata"

    def __init__(self, topics: Iterable[str]):
        super().__init__()
        self._unseen = set(topics)

    def install(self) -> None:
        _CLIENT_LOG.addFilter(self)

    def remove(self) -> None:
        _CLIENT_LOG.removeFilter(self)

    def __enter__(self) -> "FirstMissingTopic":
        self.install()
        return self

    def __exit__(self, *exc: object) -> None:
        self.remove()

    def filter(self, record: logging.LogRecord) -> bool:
        if record.msg != self.MESSAGE or not isinstance(record.args, tuple):
            return True
        topic = record.args[0]
        if topic not in self._unseen:
            return True
        self._unseen.discard(str(topic))
        record.levelno, record.levelname = logging.INFO, "INFO"
        record.msg = (
            "Topic %s does not exist yet; a broker that creates topics on first use "
            "creates it now. If this is followed by errors, create the topic"
        )
        return True
