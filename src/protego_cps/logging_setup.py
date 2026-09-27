"""
Process-wide logging configuration for the command-line entry points.
"""

import logging
import logging.handlers
import os
import sys

LOG_FORMAT = "%(asctime)s %(levelname)s %(name)s: %(message)s"

# Bounded so a long-running process cannot fill the disk with logs.
MAX_LOG_BYTES = 10 * 1024 * 1024
LOG_BACKUP_COUNT = 5


def configure_logging(level: str = "INFO", log_file: str | None = None) -> None:
    """
    Configure the root logger with a stderr handler and, when log_file is set,
    a rotating file handler. The log file's parent directory is created if needed.
    :param level: Level name such as "DEBUG" or "INFO".
    :param log_file: Path to the log file, or None/"" to log to stderr only.
    :raises ValueError: If the level name is not a standard logging level.
    """
    level_name = str(level).strip().upper()
    numeric_level = logging.getLevelNamesMapping().get(level_name)
    if numeric_level is None:
        raise ValueError(
            f"Invalid LOG_LEVEL {level!r}; expected one of DEBUG, INFO, WARNING, ERROR, CRITICAL"
        )

    formatter = logging.Formatter(LOG_FORMAT)
    handlers: list[logging.Handler] = []

    stream_handler = logging.StreamHandler(sys.stderr)
    stream_handler.setFormatter(formatter)
    handlers.append(stream_handler)

    if log_file:
        parent = os.path.dirname(log_file)
        if parent:
            os.makedirs(parent, exist_ok=True)
        file_handler = logging.handlers.RotatingFileHandler(
            log_file, maxBytes=MAX_LOG_BYTES, backupCount=LOG_BACKUP_COUNT
        )
        file_handler.setFormatter(formatter)
        handlers.append(file_handler)

    logging.basicConfig(level=numeric_level, handlers=handlers, force=True)
