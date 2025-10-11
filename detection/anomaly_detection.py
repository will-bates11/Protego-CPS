from sklearn.ensemble import IsolationForest
from sklearn.svm import OneClassSVM
import joblib
import pandas as pd
import os
import logging

logger = logging.getLogger(__name__)

def train_isolation_forest(X, contamination=0.1, model_path="models/isolation_forest.pkl"):
    """
    Trains an Isolation Forest model for anomaly detection.
    :param X: Feature matrix.
    :param contamination: Proportion of anomalies in the dataset.
    :param model_path: Path to save the trained model.
    :return: Trained model.
    """
    logger.info("Training Isolation Forest model...")
    
    # Ensure the models directory exists
    os.makedirs(os.path.dirname(model_path), exist_ok=True)
    
    model = IsolationForest(contamination=contamination, random_state=42)
    model.fit(X)
    joblib.dump(model, model_path)
    logger.info(f"Model saved to {model_path}")
    return model

def train_one_class_svm(X, model_path="models/one_class_svm.pkl"):
    """
    Trains a One-Class SVM model for anomaly detection.
    :param X: Feature matrix.
    :param model_path: Path to save the trained model.
    :return: Trained model.
    """
    logger.info("Training One-Class SVM model...")
    
    # Ensure the models directory exists
    os.makedirs(os.path.dirname(model_path), exist_ok=True)
    
    model = OneClassSVM(kernel="rbf", gamma=0.01, nu=0.1)
    model.fit(X)
    joblib.dump(model, model_path)
    logger.info(f"Model saved to {model_path}")
    return model

def load_model(model_path):
    """
    Loads a trained model from disk.
    :param model_path: Path to the saved model.
    :return: Loaded model.
    :raises FileNotFoundError: If the model file doesn't exist.
    """
    if not os.path.exists(model_path):
        raise FileNotFoundError(f"Model file not found: {model_path}. Please train the model first.")
    
    logger.info(f"Loading model from {model_path}")
    return joblib.load(model_path)

def detect_anomalies(model, X):
    """
    Detects anomalies using a trained model.
    :param model: Trained anomaly detection model.
    :param X: Feature matrix.
    :return: Anomaly predictions (-1 for anomalies, 1 for normal).
    """
    logger.info("Detecting anomalies...")
    return model.predict(X)

if __name__ == "__main__":
    # Example usage with a dummy dataset
    data = pd.DataFrame({
        "feature_1": [0.1, 0.5, 0.9, 0.2, 0.8],
        "feature_2": [0.3, 0.7, 0.4, 0.6, 0.5]
    })

    model = train_isolation_forest(data)
    anomalies = detect_anomalies(model, data)
    print("Anomaly Predictions:", anomalies)