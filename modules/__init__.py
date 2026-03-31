# Email Phishing Detection Modules

from .collector import EmailCollector
from .parser import EmailParser
from .feature_builder import FeatureBuilder
from .rule_engine import RuleEngine
from .ml_classifier import MLClassifier

__all__ = [
    'EmailCollector',
    'EmailParser', 
    'FeatureBuilder',
    'RuleEngine',
    'MLClassifier'
]
