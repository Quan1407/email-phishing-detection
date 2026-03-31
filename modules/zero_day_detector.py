"""
Zero-Day Phishing Detection
Unsupervised learning và anomaly detection cho unknown threats
"""
import numpy as np
from sklearn.ensemble import IsolationForest
from sklearn.preprocessing import StandardScaler
from typing import Dict, Any, List, Optional
import pickle
from pathlib import Path

class ZeroDayDetector:
    """Zero-day phishing detection sử dụng unsupervised learning"""
    
    def __init__(self, model_dir: str = "models"):
        self.model_dir = Path(model_dir)
        self.model_dir.mkdir(exist_ok=True)
        
        self.isolation_forest = IsolationForest(
            contamination=0.1,
            random_state=42,
            n_estimators=100
        )
        self.scaler = StandardScaler()
        self.is_trained = False
        self.feature_names = []
    
    def train(self, feature_vectors: List[Dict[str, Any]], labels: List[str] = None):
        """Train model với feature vectors"""
        if not feature_vectors:
            return {'success': False, 'error': 'No training data'}
        
        # Convert to numpy array
        X = self._features_to_array(feature_vectors)
        
        if X.shape[0] < 10:
            return {'success': False, 'error': 'Not enough training data (need at least 10 samples)'}
        
        # Scale features
        X_scaled = self.scaler.fit_transform(X)
        
        # Train Isolation Forest (unsupervised)
        self.isolation_forest.fit(X_scaled)
        self.is_trained = True
        
        # Save model
        self.save_model()
        
        return {
            'success': True,
            'samples': X.shape[0],
            'features': X.shape[1]
        }
    
    def predict(self, feature_vector: Dict[str, Any]) -> Dict[str, Any]:
        """Dự đoán xem email có phải zero-day threat không"""
        if not self.is_trained:
            return {
                'is_zero_day': False,
                'anomaly_score': 0.5,
                'confidence': 0.0,
                'error': 'Model not trained'
            }
        
        # Convert to array
        X = self._features_to_array([feature_vector])
        X_scaled = self.scaler.transform(X)
        
        # Predict
        prediction = self.isolation_forest.predict(X_scaled)[0]
        anomaly_scores = self.isolation_forest.score_samples(X_scaled)[0]
        
        # Normalize score to 0-1 (lower = more anomalous)
        normalized_score = 1 / (1 + np.exp(-anomaly_scores))
        
        # -1 = anomaly (zero-day), 1 = normal
        is_zero_day = prediction == -1
        
        return {
            'is_zero_day': is_zero_day,
            'anomaly_score': float(anomaly_scores),
            'normalized_score': float(normalized_score),
            'confidence': abs(anomaly_scores) / 2.0,  # Rough confidence
            'prediction': 'anomaly' if is_zero_day else 'normal'
        }
    
    def _features_to_array(self, feature_vectors: List[Dict[str, Any]]) -> np.ndarray:
        """Convert feature dicts to numpy array"""
        if not feature_vectors:
            return np.array([])
        
        # Get all feature names
        if not self.feature_names:
            self.feature_names = sorted(set().union(*[fv.keys() for fv in feature_vectors]))
        
        # Convert to array
        X = []
        for fv in feature_vectors:
            row = [fv.get(name, 0) for name in self.feature_names]
            X.append(row)
        
        return np.array(X)
    
    def save_model(self):
        """Lưu model"""
        model_file = self.model_dir / "zero_day_detector.pkl"
        with open(model_file, 'wb') as f:
            pickle.dump({
                'model': self.isolation_forest,
                'scaler': self.scaler,
                'feature_names': self.feature_names,
                'is_trained': self.is_trained
            }, f)
    
    def load_model(self):
        """Load model"""
        model_file = self.model_dir / "zero_day_detector.pkl"
        if model_file.exists():
            try:
                with open(model_file, 'rb') as f:
                    data = pickle.load(f)
                    self.isolation_forest = data['model']
                    self.scaler = data['scaler']
                    self.feature_names = data.get('feature_names', [])
                    self.is_trained = data.get('is_trained', False)
                return True
            except Exception as e:
                print(f"Error loading model: {e}")
                return False
        return False

