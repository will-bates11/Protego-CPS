import numpy as np

def correlate_anomalies(sensor_anomalies, network_anomalies, application_anomalies):
    """
    Correlates anomalies across sensor, network, and application layers.
    :param sensor_anomalies: Array of anomalies detected in the sensor layer.
    :param network_anomalies: Array of anomalies detected in the network layer.
    :param application_anomalies: Array of anomalies detected in the application layer.
    :return: Correlated anomalies (1 for anomaly, 0 for normal).
    """
    print("Correlating anomalies across layers...")
    # Combine anomalies into a matrix
    combined_anomalies = np.vstack([sensor_anomalies, network_anomalies, application_anomalies])

    # Compute the average anomaly score across layers
    average_scores = np.mean(combined_anomalies == -1, axis=0)

    # Mark as an anomaly if the score exceeds 0.5 (majority anomaly across layers)
    correlated_anomalies = (average_scores > 0.5).astype(int)
    return correlated_anomalies

if __name__ == "__main__":
    # Example usage
    sensor = np.array([-1, 1, -1, 1, -1])  # -1 indicates anomaly
    network = np.array([1, -1, -1, 1, -1])
    application = np.array([-1, 1, -1, 1, 1])

    correlated = correlate_anomalies(sensor, network, application)
    print("Correlated Anomalies:", correlated)