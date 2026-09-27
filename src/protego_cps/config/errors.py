"""
Configuration errors, kept separate from settings so they can be imported
without triggering configuration loading.
"""


class ConfigError(ValueError):
    """Raised when configuration is missing or invalid."""
