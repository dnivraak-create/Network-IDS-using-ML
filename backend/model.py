"""
Machine Learning Module for Network Intrusion Detection System
This module handles:
- Training the RandomForest classifier on synthetic network traffic data
- Making predictions on new traffic samples
- Calculating model performance metrics
"""

import numpy as np
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.model_selection import train_test_split
from sklearn.metrics import accuracy_score, precision_score, recall_score, f1_score, confusion_matrix, classification_report
import pickle
import os

ATTACK_LABELS = {
    0: 'Normal',
    1: 'DoS',
    2: 'ARP Spoof',
    3: 'Port Scan'
}

LABEL_TO_INT = {v: k for k, v in ATTACK_LABELS.items()}


def generate_synthetic_dataset(n_samples=2000):
    """
    Generate a synthetic dataset that mimics network traffic patterns.
    This creates labeled data for training the ML model with realistic patterns
    for Normal traffic, DoS attacks, ARP Spoofing, and Port Scans.
    """
    np.random.seed(42)
    data = []
    
    n_per_class = n_samples // 4
    
    for _ in range(n_per_class):
        data.append({
            'src_port': np.random.randint(1024, 65535),
            'dst_port': np.random.choice([80, 443, 22, 21, 25, 53, 8080]),
            'protocol': np.random.choice([6, 17]),
            'packet_length': np.random.randint(64, 1500),
            'tcp_flags': np.random.randint(0, 32),
            'packets_per_second': np.random.uniform(1, 50),
            'bytes_per_second': np.random.uniform(100, 5000),
            'unique_dst_ports': np.random.randint(1, 5),
            'connection_count': np.random.randint(1, 10),
            'avg_packet_size': np.random.uniform(100, 1000),
            'label': 0
        })
    
    for _ in range(n_per_class):
        data.append({
            'src_port': np.random.randint(1024, 65535),
            'dst_port': np.random.choice([80, 443]),
            'protocol': 6,
            'packet_length': np.random.randint(40, 100),
            'tcp_flags': np.random.choice([2, 18]),
            'packets_per_second': np.random.uniform(500, 2000),
            'bytes_per_second': np.random.uniform(50000, 200000),
            'unique_dst_ports': np.random.randint(1, 3),
            'connection_count': np.random.randint(100, 500),
            'avg_packet_size': np.random.uniform(40, 80),
            'label': 1
        })
    
    for _ in range(n_per_class):
        data.append({
            'src_port': 0,
            'dst_port': 0,
            'protocol': 0,
            'packet_length': np.random.randint(28, 60),
            'tcp_flags': 0,
            'packets_per_second': np.random.uniform(10, 100),
            'bytes_per_second': np.random.uniform(500, 5000),
            'unique_dst_ports': 0,
            'connection_count': np.random.randint(50, 200),
            'avg_packet_size': np.random.uniform(28, 60),
            'label': 2
        })
    
    for _ in range(n_per_class):
        data.append({
            'src_port': np.random.randint(1024, 65535),
            'dst_port': np.random.randint(1, 1024),
            'protocol': 6,
            'packet_length': np.random.randint(40, 80),
            'tcp_flags': 2,
            'packets_per_second': np.random.uniform(100, 500),
            'bytes_per_second': np.random.uniform(5000, 20000),
            'unique_dst_ports': np.random.randint(50, 500),
            'connection_count': np.random.randint(50, 200),
            'avg_packet_size': np.random.uniform(40, 60),
            'label': 3
        })
    
    return pd.DataFrame(data)


class IDSModel:
    """
    Machine Learning model for Intrusion Detection System.
    Uses RandomForestClassifier to classify network traffic into:
    - Normal traffic
    - DoS (Denial of Service) attacks
    - ARP Spoofing attacks
    - Port Scan attacks
    """
    
    def __init__(self):
        self.model = RandomForestClassifier(
            n_estimators=100,
            max_depth=10,
            random_state=42,
            n_jobs=-1
        )
        self.feature_columns = [
            'src_port', 'dst_port', 'protocol', 'packet_length',
            'tcp_flags', 'packets_per_second', 'bytes_per_second',
            'unique_dst_ports', 'connection_count', 'avg_packet_size'
        ]
        self.is_trained = False
        self.metrics = {}
    
    def train(self, data=None):
        """
        Train the model on network traffic data.
        If no data is provided, generates synthetic training data.
        """
        if data is None:
            data = generate_synthetic_dataset(2000)
        
        X = data[self.feature_columns]
        y = data['label']
        
        X_train, X_test, y_train, y_test = train_test_split(
            X, y, test_size=0.2, random_state=42, stratify=y
        )
        
        self.model.fit(X_train, y_train)
        self.is_trained = True
        
        y_pred = self.model.predict(X_test)
        
        self.metrics = {
            'accuracy': float(accuracy_score(y_test, y_pred)),
            'precision': float(precision_score(y_test, y_pred, average='weighted')),
            'recall': float(recall_score(y_test, y_pred, average='weighted')),
            'f1_score': float(f1_score(y_test, y_pred, average='weighted')),
            'confusion_matrix': confusion_matrix(y_test, y_pred).tolist(),
            'classification_report': classification_report(y_test, y_pred, target_names=list(ATTACK_LABELS.values()))
        }
        
        return self.metrics
    
    def predict(self, features):
        """
        Predict the class of network traffic.
        
        Args:
            features: dict or DataFrame with feature values
            
        Returns:
            dict with prediction label and confidence score
        """
        if not self.is_trained:
            self.train()
        
        if isinstance(features, dict):
            features = pd.DataFrame([features])
        
        for col in self.feature_columns:
            if col not in features.columns:
                features[col] = 0
        
        X = features[self.feature_columns]
        
        prediction = self.model.predict(X)[0]
        probabilities = self.model.predict_proba(X)[0]
        confidence = float(max(probabilities))
        
        return {
            'label': ATTACK_LABELS[prediction],
            'label_id': int(prediction),
            'confidence': round(confidence * 100, 2),
            'probabilities': {
                ATTACK_LABELS[i]: round(float(p) * 100, 2) 
                for i, p in enumerate(probabilities)
            }
        }
    
    def predict_batch(self, features_list):
        """
        Predict classes for multiple traffic samples.
        """
        if not self.is_trained:
            self.train()
        
        if isinstance(features_list, list):
            features_df = pd.DataFrame(features_list)
        else:
            features_df = features_list
        
        for col in self.feature_columns:
            if col not in features_df.columns:
                features_df[col] = 0
        
        X = features_df[self.feature_columns]
        
        predictions = self.model.predict(X)
        probabilities = self.model.predict_proba(X)
        
        results = []
        for i, (pred, probs) in enumerate(zip(predictions, probabilities)):
            results.append({
                'label': ATTACK_LABELS[pred],
                'label_id': int(pred),
                'confidence': round(float(max(probs)) * 100, 2),
                'probabilities': {
                    ATTACK_LABELS[j]: round(float(p) * 100, 2) 
                    for j, p in enumerate(probs)
                }
            })
        
        return results
    
    def get_metrics(self):
        """Return the model performance metrics."""
        if not self.metrics:
            if not self.is_trained:
                self.train()
        return self.metrics
    
    def save_model(self, filepath='models/ids_model.pkl'):
        """Save the trained model to disk."""
        os.makedirs(os.path.dirname(filepath), exist_ok=True)
        with open(filepath, 'wb') as f:
            pickle.dump({
                'model': self.model,
                'metrics': self.metrics,
                'is_trained': self.is_trained
            }, f)
    
    def load_model(self, filepath='models/ids_model.pkl'):
        """Load a trained model from disk."""
        if os.path.exists(filepath):
            with open(filepath, 'rb') as f:
                data = pickle.load(f)
                self.model = data['model']
                self.metrics = data['metrics']
                self.is_trained = data['is_trained']
            return True
        return False


ids_model = IDSModel()
