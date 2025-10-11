import pandas as pd
import numpy as np
from config.settings import DATABASE

def load_data(table_name):
    """
    Loads data from a specific table in the PostgreSQL database or mock database.
    :param table_name: Name of the table to load data from.
    :return: DataFrame containing the table data.
    """
    if DATABASE.get('mock', False):
        # Use mock database
        try:
            from storage.mock_database import mock_db
        except ImportError:
            # Fallback mock_db implementation
            class MockDB:
                def get_sensor_data(self):
                    # Return an empty DataFrame or dummy data
                    return pd.DataFrame({'sensor_id': [], 'value': [], 'timestamp': []})
                def get_network_data(self):
                    return pd.DataFrame({'network_id': [], 'status': [], 'timestamp': []})
                def get_application_data(self):
                    return pd.DataFrame({'app_id': [], 'metric': [], 'timestamp': []})
            mock_db = MockDB()
        if table_name == 'sensor_data':
            return mock_db.get_sensor_data()
        elif table_name == 'network_data':
            return mock_db.get_network_data()
        elif table_name == 'application_data':
            return mock_db.get_application_data()
        else:
            raise ValueError(f"Unknown table name: {table_name}")
    else:
        # Use PostgreSQL
        import psycopg2
        conn = psycopg2.connect(
            host=DATABASE['host'],
            port=DATABASE['port'],
            user=DATABASE['user'],
            password=DATABASE['password'],
            dbname=DATABASE['db_name']
        )
        query = f"SELECT * FROM cps_data.{table_name};"
        df = pd.read_sql_query(query, conn)
        conn.close()
        return df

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
    print(f"Loading data from table: {table_name}")
    df = load_data(table_name)
    print("Handling missing values...")
    df = handle_missing_values(df)
    print("Normalizing data...")
    df = normalize_data(df)
    return df

if __name__ == "__main__":
    # Example usage for preprocessing sensor data
    sensor_data = preprocess_data("sensor_data")
    print(sensor_data.head())