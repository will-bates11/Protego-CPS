import pandas as pd

def extract_features(df, layer_type):
    """
    Extracts features based on the type of data layer.
    :param df: Preprocessed DataFrame.
    :param layer_type: Layer type ('sensor', 'network', or 'application').
    :return: Feature matrix (X) and target vector (y) if available.
    """
    if 'label' in df.columns:
        y = df['label']
        drop_cols = [col for col in ['id', 'timestamp', 'label'] if col in df.columns]
        X = df.drop(columns=drop_cols)
    else:
        y = None
        drop_cols = [col for col in ['id', 'timestamp'] if col in df.columns]
        X = df.drop(columns=drop_cols)

    if layer_type == 'sensor':
        # Example: Apply domain-specific feature engineering for sensors
        X['sensor_mean'] = X.iloc[:, 0:3].mean(axis=1)  # Mean of sensor readings
        X['sensor_std'] = X.iloc[:, 0:3].std(axis=1)    # Standard deviation of sensor readings

    elif layer_type == 'network':
        # Example: Calculate traffic statistics for network data
        X['traffic_sum'] = X.iloc[:, 0:3].sum(axis=1)   # Total network traffic
        X['traffic_max'] = X.iloc[:, 0:3].max(axis=1)   # Maximum network traffic

    elif layer_type == 'application':
        # Example: Extract metrics for application logs
        X['log_diff'] = df['log_2'] - df['log_1']        # Difference between log metrics

    return X, y
