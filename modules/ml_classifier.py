import joblib
import numpy as np
import pandas as pd
from typing import Dict, Any, List, Tuple, Optional
from sklearn.linear_model import LogisticRegression
from sklearn.svm import SVC
from sklearn.ensemble import RandomForestClassifier
from sklearn.model_selection import train_test_split, cross_val_score, GridSearchCV
from sklearn.preprocessing import StandardScaler, LabelEncoder
from sklearn.metrics import accuracy_score, precision_score, recall_score, f1_score
from sklearn.metrics import confusion_matrix, classification_report, roc_auc_score, roc_curve
import xgboost as xgb
import matplotlib.pyplot as plt
import seaborn as sns
from pathlib import Path
import json

class MLClassifier:
    """Machine Learning classifier cho email phishing detection"""
    
    def __init__(self, model_dir: str = "models"):
        self.model_dir = Path(model_dir)
        self.model_dir.mkdir(exist_ok=True)
        
        self.models = {
            'logistic_regression': LogisticRegression(random_state=42, max_iter=1000),
            'svm': SVC(random_state=42, probability=True),
            'random_forest': RandomForestClassifier(random_state=42, n_estimators=100),
            'xgboost': xgb.XGBClassifier(random_state=42, eval_metric='logloss')
        }
        
        self.trained_models = {}
        self.scaler = StandardScaler()
        self.label_encoder = LabelEncoder()
        self.feature_names = []
        self.is_trained = False
        
        # Performance metrics storage
        self.performance_metrics = {}
        
    def prepare_training_data(self, email_features: List[Dict[str, Any]], 
                            labels: List[str]) -> Tuple[np.ndarray, np.ndarray]:
        """Chuẩn bị dữ liệu training"""
        
        # Convert feature dicts to DataFrame
        df = pd.DataFrame(email_features)
        
        # Handle missing values
        df = df.fillna(0)
        
        # Store feature names
        self.feature_names = list(df.columns)
        
        # Convert to numpy arrays
        X = df.values.astype(float)
        y = np.array(labels)
        
        # Encode labels
        y_encoded = self.label_encoder.fit_transform(y)
        
        # Scale features
        X_scaled = self.scaler.fit_transform(X)
        
        return X_scaled, y_encoded
    
    def train_models(self, X: np.ndarray, y: np.ndarray, 
                    test_size: float = 0.2) -> Dict[str, Any]:
        """Train tất cả models và đánh giá performance"""
        
        # Split data
        X_train, X_test, y_train, y_test = train_test_split(
            X, y, test_size=test_size, random_state=42, stratify=y
        )
        
        training_results = {}
        
        for model_name, model in self.models.items():
            print(f"Training {model_name}...")
            
            # Train model
            model.fit(X_train, y_train)
            
            # Predictions
            y_pred = model.predict(X_test)
            y_pred_proba = model.predict_proba(X_test)[:, 1] if hasattr(model, 'predict_proba') else None
            
            # Calculate metrics
            metrics = self.calculate_metrics(y_test, y_pred, y_pred_proba)
            
            # Cross-validation
            cv_scores = cross_val_score(model, X_train, y_train, cv=5, scoring='f1')
            metrics['cv_f1_mean'] = cv_scores.mean()
            metrics['cv_f1_std'] = cv_scores.std()
            
            # Store results
            training_results[model_name] = metrics
            self.trained_models[model_name] = model
            
            print(f"{model_name} - F1: {metrics['f1']:.4f}, Accuracy: {metrics['accuracy']:.4f}")
        
        self.performance_metrics = training_results
        self.is_trained = True
        
        # Find best model
        best_model_name = max(training_results.keys(), 
                            key=lambda k: training_results[k]['f1'])
        
        return {
            'training_results': training_results,
            'best_model': best_model_name,
            'best_f1_score': training_results[best_model_name]['f1']
        }
    
    def calculate_metrics(self, y_true: np.ndarray, y_pred: np.ndarray, 
                         y_pred_proba: Optional[np.ndarray] = None) -> Dict[str, float]:
        """Tính toán các metrics đánh giá"""
        metrics = {
            'accuracy': accuracy_score(y_true, y_pred),
            'precision': precision_score(y_true, y_pred, average='weighted'),
            'recall': recall_score(y_true, y_pred, average='weighted'),
            'f1': f1_score(y_true, y_pred, average='weighted')
        }
        
        if y_pred_proba is not None:
            metrics['roc_auc'] = roc_auc_score(y_true, y_pred_proba)
        
        return metrics
    
    def hyperparameter_tuning(self, X: np.ndarray, y: np.ndarray) -> Dict[str, Any]:
        """Hyperparameter tuning cho các models"""
        
        param_grids = {
            'logistic_regression': {
                'C': [0.1, 1, 10, 100],
                'penalty': ['l1', 'l2'],
                'solver': ['liblinear', 'saga']
            },
            'svm': {
                'C': [0.1, 1, 10],
                'kernel': ['rbf', 'linear'],
                'gamma': ['scale', 'auto']
            },
            'random_forest': {
                'n_estimators': [50, 100, 200],
                'max_depth': [None, 10, 20],
                'min_samples_split': [2, 5, 10]
            },
            'xgboost': {
                'n_estimators': [50, 100, 200],
                'max_depth': [3, 6, 9],
                'learning_rate': [0.01, 0.1, 0.2]
            }
        }
        
        tuning_results = {}
        
        for model_name, param_grid in param_grids.items():
            print(f"Tuning {model_name}...")
            
            model = self.models[model_name]
            grid_search = GridSearchCV(
                model, param_grid, cv=5, scoring='f1', n_jobs=-1
            )
            
            grid_search.fit(X, y)
            
            tuning_results[model_name] = {
                'best_params': grid_search.best_params_,
                'best_score': grid_search.best_score_,
                'best_estimator': grid_search.best_estimator_
            }
            
            # Update model with best parameters
            self.models[model_name] = grid_search.best_estimator_
        
        return tuning_results
    
    def predict_single(self, features: Dict[str, Any], model_name: str = None) -> Dict[str, Any]:
        """Predict cho một email"""
        if not self.is_trained:
            raise ValueError("Models chưa được train")
        
        # Convert features to array
        feature_array = self.prepare_single_features(features)
        
        results = {}
        
        if model_name:
            # Use specific model
            if model_name not in self.trained_models:
                raise ValueError(f"Model {model_name} không tồn tại")
            
            model = self.trained_models[model_name]
            prediction = model.predict([feature_array])[0]
            probability = model.predict_proba([feature_array])[0] if hasattr(model, 'predict_proba') else None
            
            results = {
                'model': model_name,
                'prediction': self.label_encoder.inverse_transform([prediction])[0],
                'confidence': max(probability) if probability is not None else None,
                'probabilities': dict(zip(self.label_encoder.classes_, probability)) if probability is not None else None
            }
        else:
            # Use all models for ensemble prediction
            predictions = {}
            confidences = {}
            
            for name, model in self.trained_models.items():
                pred = model.predict([feature_array])[0]
                pred_label = self.label_encoder.inverse_transform([pred])[0]
                
                predictions[name] = pred_label
                
                if hasattr(model, 'predict_proba'):
                    proba = model.predict_proba([feature_array])[0]
                    confidences[name] = max(proba)
            
            # Ensemble prediction (majority vote)
            from collections import Counter
            vote_counter = Counter(predictions.values())
            ensemble_prediction = vote_counter.most_common(1)[0][0]
            
            results = {
                'ensemble_prediction': ensemble_prediction,
                'individual_predictions': predictions,
                'confidences': confidences,
                'vote_distribution': dict(vote_counter)
            }
        
        return results
    
    def prepare_single_features(self, features: Dict[str, Any]) -> np.ndarray:
        """Chuẩn bị features cho một email để predict"""
        # Create DataFrame with same structure as training data
        feature_df = pd.DataFrame([features])
        
        # Ensure all feature columns are present
        for feature_name in self.feature_names:
            if feature_name not in feature_df.columns:
                feature_df[feature_name] = 0
        
        # Reorder columns to match training data
        feature_df = feature_df[self.feature_names]
        
        # Fill missing values
        feature_df = feature_df.fillna(0)
        
        # Convert to array and scale
        feature_array = feature_df.values.astype(float)[0]
        feature_scaled = self.scaler.transform([feature_array])[0]
        
        return feature_scaled
    
    def generate_feature_importance(self, model_name: str = 'random_forest') -> Dict[str, float]:
        """Tạo feature importance analysis"""
        if not self.is_trained or model_name not in self.trained_models:
            return {}
        
        model = self.trained_models[model_name]
        
        if hasattr(model, 'feature_importances_'):
            importances = model.feature_importances_
        elif hasattr(model, 'coef_'):
            importances = np.abs(model.coef_[0])
        else:
            return {}
        
        # Create feature importance dict
        feature_importance = dict(zip(self.feature_names, importances))
        
        # Sort by importance
        feature_importance = dict(sorted(
            feature_importance.items(), 
            key=lambda x: x[1], 
            reverse=True
        ))
        
        return feature_importance
    
    def plot_performance_comparison(self, save_path: str = None):
        """Vẽ biểu đồ so sánh performance của các models"""
        if not self.performance_metrics:
            return
        
        metrics = ['accuracy', 'precision', 'recall', 'f1']
        models = list(self.performance_metrics.keys())
        
        fig, axes = plt.subplots(2, 2, figsize=(15, 10))
        axes = axes.ravel()
        
        for i, metric in enumerate(metrics):
            values = [self.performance_metrics[model][metric] for model in models]
            
            axes[i].bar(models, values)
            axes[i].set_title(f'{metric.upper()} Comparison')
            axes[i].set_ylabel(metric.capitalize())
            axes[i].tick_params(axis='x', rotation=45)
            
            # Add value labels on bars
            for j, v in enumerate(values):
                axes[i].text(j, v + 0.01, f'{v:.3f}', ha='center')
        
        plt.tight_layout()
        
        if save_path:
            plt.savefig(save_path, dpi=300, bbox_inches='tight')
        
        plt.show()
    
    def plot_confusion_matrix(self, X_test: np.ndarray, y_test: np.ndarray, 
                            model_name: str = 'xgboost', save_path: str = None):
        """Vẽ confusion matrix"""
        if model_name not in self.trained_models:
            return
        
        model = self.trained_models[model_name]
        y_pred = model.predict(X_test)
        
        cm = confusion_matrix(y_test, y_pred)
        
        plt.figure(figsize=(8, 6))
        sns.heatmap(cm, annot=True, fmt='d', cmap='Blues',
                   xticklabels=self.label_encoder.classes_,
                   yticklabels=self.label_encoder.classes_)
        
        plt.title(f'Confusion Matrix - {model_name}')
        plt.xlabel('Predicted')
        plt.ylabel('Actual')
        
        if save_path:
            plt.savefig(save_path, dpi=300, bbox_inches='tight')
        
        plt.show()
    
    def save_models(self):
        """Lưu trained models"""
        for model_name, model in self.trained_models.items():
            model_path = self.model_dir / f"{model_name}.joblib"
            joblib.dump(model, model_path)
        
        # Save scaler and label encoder
        joblib.dump(self.scaler, self.model_dir / "scaler.joblib")
        joblib.dump(self.label_encoder, self.model_dir / "label_encoder.joblib")
        
        # Save feature names and performance metrics
        metadata = {
            'feature_names': self.feature_names,
            'performance_metrics': self.performance_metrics,
            'is_trained': self.is_trained
        }
        
        with open(self.model_dir / "metadata.json", 'w') as f:
            json.dump(metadata, f, indent=2)
        
        print(f"Models saved to {self.model_dir}")
    
    def load_models(self):
        """Load trained models"""
        try:
            # Load metadata
            with open(self.model_dir / "metadata.json", 'r') as f:
                metadata = json.load(f)
            
            self.feature_names = metadata['feature_names']
            self.performance_metrics = metadata['performance_metrics']
            self.is_trained = metadata['is_trained']
            
            # Load scaler and label encoder
            self.scaler = joblib.load(self.model_dir / "scaler.joblib")
            self.label_encoder = joblib.load(self.model_dir / "label_encoder.joblib")
            
            # Load models
            for model_name in self.models.keys():
                model_path = self.model_dir / f"{model_name}.joblib"
                if model_path.exists():
                    self.trained_models[model_name] = joblib.load(model_path)
            
            print(f"Models loaded from {self.model_dir}")
            return True
            
        except Exception as e:
            print(f"Error loading models: {str(e)}")
            return False
    
    def get_model_summary(self) -> Dict[str, Any]:
        """Lấy tổng quan về các models"""
        if not self.is_trained:
            return {"error": "Models chưa được train"}
        
        summary = {
            'total_models': len(self.trained_models),
            'feature_count': len(self.feature_names),
            'performance_metrics': self.performance_metrics
        }
        
        # Find best performing model
        if self.performance_metrics:
            best_model = max(self.performance_metrics.keys(),
                           key=lambda k: self.performance_metrics[k]['f1'])
            summary['best_model'] = {
                'name': best_model,
                'f1_score': self.performance_metrics[best_model]['f1'],
                'accuracy': self.performance_metrics[best_model]['accuracy']
            }
        
        return summary

if __name__ == "__main__":
    # Test ML Classifier
    classifier = MLClassifier()
    print("MLClassifier module ready for testing")
