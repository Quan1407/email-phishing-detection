import math
import re
import whois
import socket
from datetime import datetime, timezone
from collections import Counter
from typing import Dict, Any, List, Optional
from sklearn.feature_extraction.text import TfidfVectorizer
from textblob import TextBlob
import numpy as np
import tldextract
from urllib.parse import urlparse

class FeatureBuilder:
    """Module trích xuất features để train ML model"""
    
    def __init__(self):
        self.tfidf_vectorizer = TfidfVectorizer(
            max_features=1000,
            stop_words='english',
            ngram_range=(1, 2),
            min_df=2,
            max_df=0.95
        )
        self.is_fitted = False
        
    def build_features(self, parsed_email: Dict[str, Any]) -> Dict[str, Any]:
        """Trích xuất tất cả features từ email đã parse"""
        features = {}
        
        # Text features (TF-IDF)
        features.update(self.extract_text_features(parsed_email))
        
        # Header features
        features.update(self.extract_header_features(parsed_email))
        
        # URL features
        features.update(self.extract_url_features(parsed_email))
        
        # Attachment features
        features.update(self.extract_attachment_features(parsed_email))
        
        # Content features
        features.update(self.extract_content_features(parsed_email))
        
        # Security features
        features.update(self.extract_security_features(parsed_email))
        
        # Structural features
        features.update(self.extract_structural_features(parsed_email))
        
        return features
    
    def extract_text_features(self, parsed_email: Dict[str, Any]) -> Dict[str, Any]:
        """Trích xuất features từ text content (TF-IDF)"""
        features = {}
        
        # Kết hợp subject và body
        subject = parsed_email.get('headers', {}).get('subject', '')
        text_body = parsed_email.get('body', {}).get('text', '')
        html_body = parsed_email.get('body', {}).get('html', '')
        
        # Clean HTML content
        if html_body:
            html_text = re.sub(r'<[^>]+>', ' ', html_body)
            text_content = f"{subject} {text_body} {html_text}"
        else:
            text_content = f"{subject} {text_body}"
        
        # Text statistics
        features['text_length'] = len(text_content)
        features['word_count'] = len(text_content.split())
        features['sentence_count'] = len(re.findall(r'[.!?]+', text_content))
        features['avg_word_length'] = np.mean([len(word) for word in text_content.split()]) if text_content.split() else 0
        
        # Character entropy
        features['text_entropy'] = self.calculate_entropy(text_content)
        
        # Language detection & sentiment
        try:
            blob = TextBlob(text_content)
            features['sentiment_polarity'] = blob.sentiment.polarity
            features['sentiment_subjectivity'] = blob.sentiment.subjectivity
        except:
            features['sentiment_polarity'] = 0
            features['sentiment_subjectivity'] = 0
        
        # Special character ratios
        features['uppercase_ratio'] = len(re.findall(r'[A-Z]', text_content)) / len(text_content) if text_content else 0
        features['digit_ratio'] = len(re.findall(r'[0-9]', text_content)) / len(text_content) if text_content else 0
        features['special_char_ratio'] = len(re.findall(r'[!@#$%^&*()_+=\[\]{}|;:,.<>?]', text_content)) / len(text_content) if text_content else 0
        
        # Suspicious keywords count
        suspicious_keywords = [
            'urgent', 'click here', 'verify', 'suspended', 'expired',
            'winner', 'congratulations', 'free', 'money', 'lottery',
            'inheritance', 'beneficiary', 'transfer', 'wire'
        ]
        
        features['suspicious_keywords_count'] = sum(
            text_content.lower().count(keyword) for keyword in suspicious_keywords
        )
        
        return features
    
    def extract_header_features(self, parsed_email: Dict[str, Any]) -> Dict[str, Any]:
        """Trích xuất features từ email headers"""
        features = {}
        headers = parsed_email.get('headers', {})
        
        # From/Reply-To mismatch
        from_addr = headers.get('from', '').lower()
        reply_to = headers.get('reply_to', '').lower()
        features['from_reply_mismatch'] = int(from_addr != reply_to and reply_to != '')
        
        # Domain analysis
        from_domain = self.extract_domain_from_email(from_addr)
        features['from_domain_entropy'] = self.calculate_entropy(from_domain)
        features['from_domain_length'] = len(from_domain)
        features['from_has_subdomain'] = int('.' in from_domain.replace('.com', '').replace('.org', '').replace('.net', ''))
        
        # Subject analysis
        subject = headers.get('subject', '')
        features['subject_length'] = len(subject)
        features['subject_has_re'] = int(subject.lower().startswith('re:'))
        features['subject_has_fwd'] = int(subject.lower().startswith('fwd:'))
        features['subject_exclamation_count'] = subject.count('!')
        features['subject_question_count'] = subject.count('?')
        features['subject_all_caps'] = int(subject.isupper() and len(subject) > 3)
        
        # Received chain analysis
        received_chain = headers.get('received_chain', [])
        features['received_hops'] = len(received_chain)
        
        # Message-ID analysis
        message_id = headers.get('message_id', '')
        features['has_message_id'] = int(bool(message_id))
        features['message_id_domain_match'] = int(
            from_domain in message_id if from_domain and message_id else 0
        )
        
        return features
    
    def extract_url_features(self, parsed_email: Dict[str, Any]) -> Dict[str, Any]:
        """Trích xuất features từ URLs"""
        features = {}
        urls = parsed_email.get('urls', [])
        
        features['url_count'] = len(urls)
        features['shortened_url_count'] = sum(1 for url in urls if url.get('is_shortened', False))
        features['suspicious_url_count'] = sum(1 for url in urls if url.get('is_suspicious', False))
        features['ip_url_count'] = sum(1 for url in urls if url.get('ip_address', False))
        
        if urls:
            # Domain analysis
            domains = [url.get('domain', '') for url in urls if url.get('domain')]
            unique_domains = len(set(domains))
            features['unique_domain_count'] = unique_domains
            features['domain_diversity'] = unique_domains / len(urls) if urls else 0
            
            # URL length statistics
            url_lengths = [len(url.get('url', '')) for url in urls]
            features['avg_url_length'] = np.mean(url_lengths)
            features['max_url_length'] = max(url_lengths)
            features['min_url_length'] = min(url_lengths)
            
            # Domain age analysis (simplified)
            features['has_new_domains'] = self.check_new_domains(domains)
            
            # Path analysis
            paths = [url.get('path', '') for url in urls]
            features['avg_path_length'] = np.mean([len(path) for path in paths])
            features['suspicious_path_count'] = sum(
                1 for path in paths if any(
                    suspicious in path.lower() 
                    for suspicious in ['login', 'verify', 'secure', 'update', 'confirm']
                )
            )
        else:
            features.update({
                'unique_domain_count': 0,
                'domain_diversity': 0,
                'avg_url_length': 0,
                'max_url_length': 0,
                'min_url_length': 0,
                'has_new_domains': 0,
                'avg_path_length': 0,
                'suspicious_path_count': 0
            })
        
        return features
    
    def extract_attachment_features(self, parsed_email: Dict[str, Any]) -> Dict[str, Any]:
        """Trích xuất features từ attachments"""
        features = {}
        attachments = parsed_email.get('attachments', [])
        
        features['attachment_count'] = len(attachments)
        features['suspicious_attachment_count'] = sum(
            1 for att in attachments if att.get('is_suspicious', False)
        )
        
        if attachments:
            # File type analysis
            file_types = [att.get('content_type', '').split('/')[0] for att in attachments]
            features['has_executable'] = int('application' in file_types)
            features['has_image'] = int('image' in file_types)
            features['has_document'] = int(any(
                'pdf' in att.get('content_type', '').lower() or 
                'word' in att.get('content_type', '').lower() or
                'excel' in att.get('content_type', '').lower()
                for att in attachments
            ))
            
            # Size analysis
            sizes = [att.get('size', 0) for att in attachments]
            features['total_attachment_size'] = sum(sizes)
            features['avg_attachment_size'] = np.mean(sizes)
            features['max_attachment_size'] = max(sizes)
        else:
            features.update({
                'has_executable': 0,
                'has_image': 0,
                'has_document': 0,
                'total_attachment_size': 0,
                'avg_attachment_size': 0,
                'max_attachment_size': 0
            })
        
        return features
    
    def extract_content_features(self, parsed_email: Dict[str, Any]) -> Dict[str, Any]:
        """Trích xuất features từ content structure"""
        features = {}
        body = parsed_email.get('body', {})
        
        features['is_multipart'] = int(body.get('is_multipart', False))
        features['has_html'] = int(bool(body.get('html', '')))
        features['has_text'] = int(bool(body.get('text', '')))
        
        # HTML analysis
        html_content = body.get('html', '')
        if html_content:
            features['html_tag_count'] = len(re.findall(r'<[^>]+>', html_content))
            features['html_link_count'] = len(re.findall(r'<a\s+href', html_content, re.IGNORECASE))
            features['html_image_count'] = len(re.findall(r'<img\s+', html_content, re.IGNORECASE))
            features['html_form_count'] = len(re.findall(r'<form\s+', html_content, re.IGNORECASE))
            features['html_script_count'] = len(re.findall(r'<script\s+', html_content, re.IGNORECASE))
            
            # CSS/JS obfuscation indicators
            features['has_hidden_elements'] = int('display:none' in html_content or 'visibility:hidden' in html_content)
            features['has_small_text'] = int('font-size:0' in html_content or 'font-size:1px' in html_content)
        else:
            features.update({
                'html_tag_count': 0,
                'html_link_count': 0,
                'html_image_count': 0,
                'html_form_count': 0,
                'html_script_count': 0,
                'has_hidden_elements': 0,
                'has_small_text': 0
            })
        
        return features
    
    def extract_security_features(self, parsed_email: Dict[str, Any]) -> Dict[str, Any]:
        """Trích xuất features từ email security checks"""
        features = {}
        security = parsed_email.get('security_checks', {})
        
        # SPF, DKIM, DMARC scores
        features['spf_pass'] = int(security.get('spf', {}).get('status') == 'pass')
        features['dkim_pass'] = int(security.get('dkim', {}).get('status') == 'pass')
        features['dmarc_pass'] = int(security.get('dmarc', {}).get('status') == 'pass')
        features['authentication_score'] = security.get('authentication_score', 0)
        
        # Suspicious indicators
        indicators = parsed_email.get('suspicious_indicators', {})
        features['urgent_language_count'] = len(indicators.get('urgent_language', []))
        features['financial_requests_count'] = len(indicators.get('financial_requests', []))
        features['credential_requests_count'] = len(indicators.get('credential_requests', []))
        features['suspicious_total_score'] = indicators.get('total_score', 0)
        
        return features
    
    def extract_structural_features(self, parsed_email: Dict[str, Any]) -> Dict[str, Any]:
        """Trích xuất features về cấu trúc email"""
        features = {}
        
        # Text vs HTML ratio
        text_content = parsed_email.get('body', {}).get('text', '')
        html_content = parsed_email.get('body', {}).get('html', '')
        
        text_len = len(text_content)
        html_len = len(html_content)
        total_len = text_len + html_len
        
        if total_len > 0:
            features['text_ratio'] = text_len / total_len
            features['html_ratio'] = html_len / total_len
        else:
            features['text_ratio'] = 0
            features['html_ratio'] = 0
        
        # Line structure analysis
        if text_content:
            lines = text_content.split('\n')
            features['line_count'] = len(lines)
            features['avg_line_length'] = np.mean([len(line) for line in lines])
            features['max_line_length'] = max(len(line) for line in lines)
            features['empty_line_ratio'] = sum(1 for line in lines if not line.strip()) / len(lines)
        else:
            features.update({
                'line_count': 0,
                'avg_line_length': 0,
                'max_line_length': 0,
                'empty_line_ratio': 0
            })
        
        return features
    
    def calculate_entropy(self, text: str) -> float:
        """Tính entropy của text"""
        if not text:
            return 0.0
        
        # Count character frequencies
        char_counts = Counter(text.lower())
        total_chars = len(text)
        
        # Calculate entropy
        entropy = 0.0
        for count in char_counts.values():
            probability = count / total_chars
            if probability > 0:
                entropy -= probability * math.log2(probability)
        
        return entropy
    
    def extract_domain_from_email(self, email_addr: str) -> str:
        """Trích xuất domain từ email address"""
        if '@' in email_addr:
            return email_addr.split('@')[1].strip('<>')
        return ''
    
    def check_new_domains(self, domains: List[str]) -> int:
        """Kiểm tra xem có domain mới không (simplified)"""
        # Trong thực tế, cần check domain age qua WHOIS
        # Đây là implementation đơn giản
        suspicious_tlds = ['.tk', '.ml', '.ga', '.cf', '.click', '.download']
        return int(any(
            any(domain.endswith(tld) for tld in suspicious_tlds)
            for domain in domains
        ))
    
    def fit_tfidf(self, email_texts: List[str]):
        """Fit TF-IDF vectorizer với training data"""
        self.tfidf_vectorizer.fit(email_texts)
        self.is_fitted = True
    
    def get_tfidf_features(self, text: str) -> np.ndarray:
        """Lấy TF-IDF features cho text"""
        if not self.is_fitted:
            # Nếu chưa fit, return zero vector
            return np.zeros(1000)
        
        return self.tfidf_vectorizer.transform([text]).toarray()[0]
    
    def build_feature_vector(self, parsed_email: Dict[str, Any]) -> Dict[str, Any]:
        """Tạo feature vector hoàn chỉnh cho ML model"""
        # Extract all features
        features = self.build_features(parsed_email)
        
        # Add TF-IDF features
        subject = parsed_email.get('headers', {}).get('subject', '')
        text_body = parsed_email.get('body', {}).get('text', '')
        html_body = parsed_email.get('body', {}).get('html', '')
        
        if html_body:
            html_text = re.sub(r'<[^>]+>', ' ', html_body)
            full_text = f"{subject} {text_body} {html_text}"
        else:
            full_text = f"{subject} {text_body}"
        
        # Get TF-IDF features
        tfidf_features = self.get_tfidf_features(full_text)
        
        # Add TF-IDF features to main features
        for i, tfidf_val in enumerate(tfidf_features):
            features[f'tfidf_{i}'] = tfidf_val
        
        return features

if __name__ == "__main__":
    # Test feature builder
    builder = FeatureBuilder()
    print("FeatureBuilder module ready for testing")
