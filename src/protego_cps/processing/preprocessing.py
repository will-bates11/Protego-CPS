import logging

import pandas as pd

from protego_cps.config.settings import DATABASE

logger = logging.getLogger(__name__)

# Table names are interpolated into SQL as identifiers, so only these are accepted.
TABLES = ("sensor_data", "network_data", "application_data")


def load_data(table_name):
    """
    Loads data from a specific table in the PostgreSQL database or mock database.
    :param table_name: Name of the table to load data from.
    :return: DataFrame containing the table data.
    :raises ValueError: If the table name is not a known data table.
    """
    if table_name not in TABLES:
        raise ValueError(f"Unknown table name: {table_name}")

    if DATABASE.get("mock", False):
        from protego_cps.storage.mock_database import mock_db

        if table_name == "sensor_data":
            return mock_db.get_sensor_data()
        if table_name == "network_data":
            return mock_db.get_network_data()
        return mock_db.get_application_data()

    import psycopg2
    from psycopg2 import sql

    query = sql.SQL("SELECT * FROM {}.{}").format(
        sql.Identifier("cps_data"), sql.Identifier(table_name)
    )
    conn = psycopg2.connect(
        host=DATABASE["host"],
        port=DATABASE["port"],
        user=DATABASE["user"],
        password=DATABASE["password"],
        dbname=DATABASE["db_name"],
    )
    try:
        with conn.cursor() as cur:
            cur.execute(query)
            columns = [desc.name for desc in cur.description]
            return pd.DataFrame(cur.fetchall(), columns=columns)
    finally:
        conn.close()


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
