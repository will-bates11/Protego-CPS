import logging

from protego_cps.layers import TABLES

logger = logging.getLogger(__name__)

_LAYER_BY_TABLE = {table: layer for layer, table in TABLES.items()}


def load_data(table_name, storage=None):
    """
    Loads all records from one layer table.
    :param table_name: "sensor_data", "network_data" or "application_data".
    :param storage: Storage backend; defaults to the shared backend.
    :return: DataFrame with id, timestamp and the layer's fields.
    :raises ValueError: If the table name is not a known data table.
    """
    layer = _LAYER_BY_TABLE.get(table_name)
    if layer is None:
        raise ValueError(f"Unknown table name: {table_name}")
    if storage is None:
        from protego_cps.storage import get_storage

        storage = get_storage()
    return storage.fetch_records(layer)


def handle_missing_values(df):
    """
    Handles missing values by filling them with the mean of each column.
    :param df: DataFrame to process.
    :return: DataFrame with missing values filled.
    """
    return df.fillna(df.mean())


def normalize_data(df):
    """
    Normalizes data using min-max scaling.
    :param df: DataFrame to normalize.
    :return: Normalized DataFrame.
    """
    return (df - df.min()) / (df.max() - df.min())


def preprocess_data(table_name):
    """
    Full preprocessing pipeline for data from a specific table.
    :param table_name: Name of the table to preprocess.
    :return: Preprocessed DataFrame.
    """
    logger.info("Loading data from table: %s", table_name)
    df = load_data(table_name)
    logger.debug("Handling missing values")
    df = handle_missing_values(df)
    logger.debug("Normalizing data")
    df = normalize_data(df)
    return df
