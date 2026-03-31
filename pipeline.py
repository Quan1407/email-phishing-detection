#!/usr/bin/env python3
"""
Email Phishing Detection Pipeline
Tích hợp tất cả modules để phân tích email phishing/spam
"""

import sys
import json
import time
import pandas as pd
from pathlib import Path
from typing import Dict, Any, List, Optional
from datetime import datetime

# Import các modules
from modules.collector import EmailCollector
from modules.parser import EmailParser
from modules.feature_builder import FeatureBuilder
from modules.rule_engine import RuleEngine
from modules.ml_classifier import MLClassifier

class EmailSecurityPipeline:
    """Main pipeline cho Email Phishing Detection System"""
    
    def __init__(self, config_file: str = None):
        self.config = self.load_config(config_file)
        
        # Khởi tạo các modules
        self.collector = EmailCollector()
        self.parser = EmailParser()
        self.feature_builder = FeatureBuilder()
        self.rule_engine = RuleEngine()
        self.ml_classifier = MLClassifier()
        
        # Load trained models nếu có
        self.ml_classifier.load_models()
        
        print("[OK] Email Phishing Detection Pipeline initialized!")
    
    def load_config(self, config_file: str = None) -> Dict[str, Any]:
        """Load configuration"""
        default_config = {
            'threat_thresholds': {
                'LOW': 10,
                'MEDIUM': 25,
                'HIGH': 50,
                'CRITICAL': 75
            },
            'ml_models': ['xgboost', 'random_forest', 'logistic_regression'],
            'default_model': 'xgboost',
            'enable_rule_engine': True,
            'enable_ml_classifier': True,
            'output_format': 'json',
            'save_results': True
        }
        
        if config_file and Path(config_file).exists():
            with open(config_file, 'r') as f:
                user_config = json.load(f)
                default_config.update(user_config)
        
        return default_config
    
    def analyze_email(self, email_path: str) -> Dict[str, Any]:
        """Phân tích một email đơn lẻ"""
        print(f"[*] Analyzing email: {email_path}")
        
        start_time = time.time()
        analysis_result = {
            'email_path': email_path,
            'timestamp': datetime.now().isoformat(),
            'processing_time': 0,
            'status': 'success',
            'stages': {}
        }
        
        try:
            # Stage 1: Collect email
            print("[*] Stage 1: Collecting email...")
            email_data = self.collector.collect_from_file(email_path)
            
            if email_data['status'] != 'success':
                analysis_result['status'] = 'error'
                analysis_result['error'] = f"Collection failed: {email_data.get('error')}"
                return analysis_result
            
            analysis_result['stages']['collection'] = {'status': 'success'}
            
            # Stage 2: Parse email
            print("[*] Stage 2: Parsing email...")
            parsed_email = self.parser.parse_email(email_data['message'])
            analysis_result['stages']['parsing'] = {'status': 'success', 'components_found': len(parsed_email)}
            # Attach header/body summary for UI
            headers = parsed_email.get('headers', {})
            body = parsed_email.get('body', {})
            analysis_result['headers'] = {
                'from': headers.get('from', ''),
                'to': headers.get('to', ''),
                'subject': headers.get('subject', '')
            }
            text_content = (body.get('text') or '')
            analysis_result['body_snippet'] = text_content[:200]
            
            # Stage 3: Rule-based analysis
            if self.config['enable_rule_engine']:
                print("[*] Stage 3: Rule-based analysis...")
                rule_results = self.rule_engine.analyze_email(parsed_email)
                analysis_result['rule_analysis'] = rule_results
                analysis_result['stages']['rule_engine'] = {
                    'status': 'success',
                    'rules_triggered': len(rule_results['triggered_rules']),
                    'threat_score': rule_results['total_score']
                }
            
            # Stage 4: Feature extraction
            print("[*] Stage 4: Feature extraction...")
            features = self.feature_builder.build_feature_vector(parsed_email)
            analysis_result['stages']['feature_extraction'] = {
                'status': 'success',
                'features_count': len(features)
            }
            
            # Stage 5: ML classification
            if self.config['enable_ml_classifier'] and self.ml_classifier.is_trained:
                print("[*] Stage 5: ML classification...")
                ml_prediction = self.ml_classifier.predict_single(
                    features, 
                    model_name=self.config['default_model']
                )
                analysis_result['ml_analysis'] = ml_prediction
                analysis_result['stages']['ml_classification'] = {
                    'status': 'success',
                    'model_used': self.config['default_model']
                }
            else:
                print("[WARNING] ML Classifier not trained, skipping...")
                analysis_result['stages']['ml_classification'] = {
                    'status': 'skipped',
                    'reason': 'Model not trained'
                }
            
            # Stage 6: Final threat assessment
            print("[*] Stage 6: Final threat assessment...")
            final_assessment = self.calculate_final_threat_level(analysis_result)
            analysis_result['final_assessment'] = final_assessment
            
            # Processing time
            analysis_result['processing_time'] = round(time.time() - start_time, 2)
            
            print(f"[OK] Analysis completed in {analysis_result['processing_time']}s")
            print(f"[*] Final Threat Level: {final_assessment['threat_level']}")
            
        except Exception as e:
            analysis_result['status'] = 'error'
            analysis_result['error'] = str(e)
            analysis_result['processing_time'] = round(time.time() - start_time, 2)
            print(f"[ERROR] Analysis failed: {str(e)}")
        
        return analysis_result
    
    def batch_analyze(self, emails_directory: str) -> List[Dict[str, Any]]:
        """Phân tích batch emails"""
        print(f"[*] Batch analyzing emails in: {emails_directory}")
        
        # Collect all emails
        email_sources = [{'type': 'directory', 'path': emails_directory}]
        collected_emails = self.collector.collect_batch(email_sources)
        
        results = []
        successful_analyses = 0
        
        for i, email_data in enumerate(collected_emails, 1):
            if email_data['status'] == 'success':
                file_path = email_data.get('file_path', f'email_{i}')
                print(f"\n[{i}/{len(collected_emails)}] Processing: {Path(file_path).name}")
                
                # Create temporary file if needed and analyze
                try:
                    result = self.analyze_single_email_data(email_data)
                    results.append(result)
                    
                    if result['status'] == 'success':
                        successful_analyses += 1
                        threat_level = result.get('final_assessment', {}).get('threat_level', 'UNKNOWN')
                        print(f"[OK] Result: {threat_level}")
                    else:
                        print(f"[ERROR] Failed: {result.get('error', 'Unknown error')}")
                        
                except Exception as e:
                    error_result = {
                        'email_path': file_path,
                        'status': 'error',
                        'error': str(e),
                        'timestamp': datetime.now().isoformat()
                    }
                    results.append(error_result)
                    print(f"[ERROR] Exception: {str(e)}")
            else:
                error_result = {
                    'email_path': email_data.get('file_path', 'unknown'),
                    'status': 'error',
                    'error': email_data.get('error', 'Collection failed'),
                    'timestamp': datetime.now().isoformat()
                }
                results.append(error_result)
        
        print(f"\n[*] Batch Analysis Summary:")
        print(f"  Total emails: {len(collected_emails)}")
        print(f"  Successful analyses: {successful_analyses}")
        print(f"  Failed analyses: {len(results) - successful_analyses}")
        
        # Generate batch summary
        batch_summary = self.generate_batch_summary(results)
        
        return {
            'summary': batch_summary,
            'individual_results': results
        }
    
    def analyze_single_email_data(self, email_data: Dict[str, Any]) -> Dict[str, Any]:
        """Phân tích một email data object"""
        start_time = time.time()
        analysis_result = {
            'email_path': email_data.get('file_path', 'unknown'),
            'timestamp': datetime.now().isoformat(),
            'processing_time': 0,
            'status': 'success',
            'stages': {}
        }
        
        try:
            # Parse email
            parsed_email = self.parser.parse_email(email_data['message'])
            analysis_result['stages']['parsing'] = {'status': 'success'}
            # Attach header/body summary for UI
            headers = parsed_email.get('headers', {})
            body = parsed_email.get('body', {})
            analysis_result['headers'] = {
                'from': headers.get('from', ''),
                'to': headers.get('to', ''),
                'subject': headers.get('subject', '')
            }
            text_content = (body.get('text') or '')
            analysis_result['body_snippet'] = text_content[:200]
            
            # Rule-based analysis
            if self.config['enable_rule_engine']:
                rule_results = self.rule_engine.analyze_email(parsed_email)
                analysis_result['rule_analysis'] = rule_results
                analysis_result['stages']['rule_engine'] = {
                    'status': 'success',
                    'rules_triggered': len(rule_results['triggered_rules'])
                }
            
            # Feature extraction
            features = self.feature_builder.build_feature_vector(parsed_email)
            analysis_result['stages']['feature_extraction'] = {'status': 'success'}
            
            # ML classification
            if self.config['enable_ml_classifier'] and self.ml_classifier.is_trained:
                ml_prediction = self.ml_classifier.predict_single(features, model_name=self.config['default_model'])
                analysis_result['ml_analysis'] = ml_prediction
                analysis_result['stages']['ml_classification'] = {'status': 'success'}
            
            # Final assessment
            final_assessment = self.calculate_final_threat_level(analysis_result)
            analysis_result['final_assessment'] = final_assessment
            
            analysis_result['processing_time'] = round(time.time() - start_time, 2)
            
        except Exception as e:
            analysis_result['status'] = 'error'
            analysis_result['error'] = str(e)
            analysis_result['processing_time'] = round(time.time() - start_time, 2)
        
        return analysis_result
    
    def calculate_final_threat_level(self, analysis_result: Dict[str, Any]) -> Dict[str, Any]:
        """Tính toán threat level cuối cùng"""
        final_assessment = {
            'threat_level': 'LOW',
            'confidence_score': 0,
            'risk_factors': [],
            'recommendations': [],
            'reasons_vi': [],
            'reasons_kind': 'suspicious'  # 'suspicious' | 'legit'
        }
        
        total_score = 0
        
        # Rule-based score
        rule_analysis = analysis_result.get('rule_analysis', {})
        rule_score = rule_analysis.get('total_score', 0)
        total_score += rule_score
        
        if rule_score > 0:
            final_assessment['risk_factors'].append(f"Rule violations: {rule_score} points")
            final_assessment['recommendations'].extend(rule_analysis.get('recommendations', []))
            # Build Vietnamese reasons from triggered rules (Header & SA only)
            reasons_map = {
                'from_reply_mismatch': 'Địa chỉ From và Reply-To không khớp (dấu hiệu giả mạo người gửi)',
                'missing_message_id': 'Thiếu Message-ID trong header (email có thể không hợp lệ)',
                'spoofed_sender': 'Có dấu hiệu giả mạo nhà cung cấp/dịch vụ phổ biến',
                'suspicious_routing': 'Đường truyền email bất thường (qua IP lạ/nhiều hop)',
                'domain_spoofing': 'Có dấu hiệu giả mạo/typosquatting tên miền nổi tiếng',
                'spf_failed': 'SPF authentication thất bại (nguy cơ giả mạo người gửi)',
                'dkim_failed': 'DKIM authentication thất bại (email có thể bị chỉnh sửa)',
                'dmarc_failed': 'DMARC authentication thất bại (nguy cơ cao bị giả mạo)',
                'spf_softfail': 'SPF softfail (đáng nghi ngờ)',
                'dkim_none': 'Không tìm thấy DKIM signature (không được xác thực)',
                'dmarc_none': 'Không tìm thấy DMARC policy (không được bảo vệ)'
            }
            for r in rule_analysis.get('triggered_rules', []):
                name = r.get('name')
                if name in reasons_map:
                    final_assessment['reasons_vi'].append(reasons_map[name])
        
        # ML prediction score
        ml_analysis = analysis_result.get('ml_analysis', {})
        if 'confidence' in ml_analysis and ml_analysis['confidence']:
            ml_confidence = ml_analysis['confidence']
            if ml_analysis.get('prediction') in ['spam', 'phishing']:
                ml_score = ml_confidence * 50  # Convert to 0-50 scale
                total_score += ml_score
                final_assessment['risk_factors'].append(f"ML prediction: {ml_analysis['prediction']} ({ml_confidence:.2f})")
                final_assessment['reasons_vi'].append('Mô hình ML dự đoán email là rủi ro (spam/phishing)')
            elif ml_analysis.get('prediction') in ['ham', 'legit', 'benign']:
                # Ghi nhận bằng chứng tích cực
                final_assessment['reasons_vi'].append('Mô hình ML dự đoán email HỢP LỆ (ham)')
        
        # Determine threat level
        if total_score >= self.config['threat_thresholds']['CRITICAL']:
            final_assessment['threat_level'] = 'CRITICAL'
        elif total_score >= self.config['threat_thresholds']['HIGH']:
            final_assessment['threat_level'] = 'HIGH'
        elif total_score >= self.config['threat_thresholds']['MEDIUM']:
            final_assessment['threat_level'] = 'MEDIUM'
        else:
            final_assessment['threat_level'] = 'LOW'
        
        final_assessment['confidence_score'] = min(100, int(total_score))
        
        # Nếu mức LOW: chuyển reasons sang hướng tích cực nếu phù hợp
        if final_assessment['threat_level'] == 'LOW':
            final_assessment['reasons_kind'] = 'legit'
            positives = []
            if not rule_analysis.get('triggered_rules'):
                positives.append('Không phát hiện quy tắc vi phạm bảo mật')
            if 'ml_analysis' in analysis_result:
                pred = analysis_result.get('ml_analysis', {}).get('prediction')
                if pred in ['ham', 'legit', 'benign']:
                    positives.append('Mô hình ML đánh giá email là hợp lệ (ham)')
            if final_assessment['confidence_score'] <= 25:
                positives.append('Điểm rủi ro tổng thấp')
            # Nếu đã có reasons_vi tiêu cực, ưu tiên hiển thị positives khi LOW
            if positives:
                final_assessment['reasons_vi'] = positives
        
        # Add general recommendations based on threat level
        if final_assessment['threat_level'] in ['CRITICAL', 'HIGH']:
            final_assessment['recommendations'].insert(0, "[ALERT] HIGH RISK - Do not interact with this email")
        elif final_assessment['threat_level'] == 'MEDIUM':
            final_assessment['recommendations'].insert(0, "[WARNING] CAUTION - Verify sender before taking action")
        
        return final_assessment
    
    def generate_batch_summary(self, results: List[Dict[str, Any]]) -> Dict[str, Any]:
        """Tạo summary cho batch analysis"""
        threat_distribution = {'LOW': 0, 'MEDIUM': 0, 'HIGH': 0, 'CRITICAL': 0}
        successful_results = [r for r in results if r['status'] == 'success']
        
        for result in successful_results:
            threat_level = result.get('final_assessment', {}).get('threat_level', 'LOW')
            threat_distribution[threat_level] += 1
        
        return {
            'total_emails': len(results),
            'successful_analyses': len(successful_results),
            'failed_analyses': len(results) - len(successful_results),
            'threat_distribution': threat_distribution,
            'high_risk_emails': threat_distribution['HIGH'] + threat_distribution['CRITICAL'],
            'analysis_timestamp': datetime.now().isoformat()
        }
    
    def save_results(self, results: Dict[str, Any], output_file: str = None):
        """Lưu kết quả phân tích"""
        if not output_file:
            timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
            output_file = f"analysis_results_{timestamp}.json"
        
        with open(output_file, 'w', encoding='utf-8') as f:
            json.dump(results, f, indent=2, ensure_ascii=False)
        
        print(f"[OK] Results saved to: {output_file}")
    
    def train_ml_models(self, training_data_file: str):
        """Train ML models từ CSV được gán nhãn.

        Yêu cầu CSV có một trong hai schema:
        1) email_path,label  (đường dẫn tới file .eml)
        2) text,label        (nội dung văn bản thô)
        """
        print("[*] Training ML models from CSV...")

        # Load CSV
        df = pd.read_csv(training_data_file)
        if 'label' not in df.columns or not (('email_path' in df.columns) or ('text' in df.columns)):
            raise ValueError("CSV must contain 'label' and one of ['email_path','text'] columns")

        parsed_emails: List[Dict[str, Any]] = []
        labels: List[str] = []
        email_texts: List[str] = []

        def _full_text_from_parsed(p: Dict[str, Any]) -> str:
            subject = p.get('headers', {}).get('subject', '')
            text_body = p.get('body', {}).get('text', '')
            html_body = p.get('body', {}).get('html', '')
            if html_body:
                # Strip tags (very simple) to keep consistency with feature_builder
                import re as _re
                html_text = _re.sub(r'<[^>]+>', ' ', html_body)
                return f"{subject} {text_body} {html_text}".strip()
            return f"{subject} {text_body}".strip()

        for _, row in df.iterrows():
            label = str(row['label'])
            try:
                if 'email_path' in df.columns and isinstance(row.get('email_path'), str):
                    email_path = row['email_path']
                    email_data = self.collector.collect_from_file(email_path)
                    if email_data.get('status') != 'success':
                        continue
                    parsed = self.parser.parse_email(email_data['message'])
                else:
                    # Fallback: build minimal parsed structure from raw text
                    text = row.get('text', '') or ''
                    parsed = {
                        'headers': {'subject': ''},
                        'body': {'text': text, 'html': '', 'is_multipart': False},
                        'urls': [],
                        'attachments': [],
                        'security_checks': {'spf': {'status': 'unknown'}, 'dkim': {'status': 'unknown'}, 'dmarc': {'status': 'unknown'}, 'authentication_score': 0},
                        'suspicious_indicators': {'urgent_language': [], 'financial_requests': [], 'credential_requests': [], 'social_engineering': [], 'total_score': 0}
                    }

                parsed_emails.append(parsed)
                labels.append(label)
                email_texts.append(_full_text_from_parsed(parsed))
            except Exception:
                continue

        if not parsed_emails:
            raise ValueError("No valid training samples were loaded from CSV")

        # Fit TF-IDF on training texts
        self.feature_builder.fit_tfidf(email_texts)

        # Build feature vectors
        feature_dicts: List[Dict[str, Any]] = []
        for p in parsed_emails:
            feature_dicts.append(self.feature_builder.build_feature_vector(p))

        # Prepare data and train
        X, y = self.ml_classifier.prepare_training_data(feature_dicts, labels)
        results = self.ml_classifier.train_models(X, y)

        # Persist artifacts
        self.ml_classifier.save_models()

        print("[OK] Training completed. Best model:", results.get('best_model'))
        return results

    def train_from_directory(self, labeled_root_dir: str):
        """Train ML từ thư mục có cấu trúc <root>/<label>/*.eml (không cần CSV)."""
        print(f"[*] Training ML models from directory: {labeled_root_dir}")

        root = Path(labeled_root_dir)
        if not root.exists() or not root.is_dir():
            raise ValueError("Training root directory not found or not a directory")

        parsed_emails: List[Dict[str, Any]] = []
        labels: List[str] = []
        email_texts: List[str] = []

        def _full_text_from_parsed(p: Dict[str, Any]) -> str:
            subject = p.get('headers', {}).get('subject', '')
            text_body = p.get('body', {}).get('text', '')
            html_body = p.get('body', {}).get('html', '')
            if html_body:
                import re as _re
                html_text = _re.sub(r'<[^>]+>', ' ', html_body)
                return f"{subject} {text_body} {html_text}".strip()
            return f"{subject} {text_body}".strip()

        # Duyệt tất cả thư mục con coi như label
        for label_dir in root.iterdir():
            if not label_dir.is_dir():
                continue
            current_label = label_dir.name
            for any_path in label_dir.rglob('*'):
                if not any_path.is_file():
                    continue
                try:
                    email_data = self.collector.collect_from_file(str(any_path))
                    if email_data.get('status') != 'success':
                        continue
                    parsed = self.parser.parse_email(email_data['message'])
                    parsed_emails.append(parsed)
                    labels.append(current_label)
                    email_texts.append(_full_text_from_parsed(parsed))
                except Exception:
                    continue

        if not parsed_emails:
            raise ValueError("No training samples found in directory structure")

        # Fit TF-IDF và build features
        self.feature_builder.fit_tfidf(email_texts)
        feature_dicts: List[Dict[str, Any]] = [
            self.feature_builder.build_feature_vector(p) for p in parsed_emails
        ]

        # Train và lưu
        X, y = self.ml_classifier.prepare_training_data(feature_dicts, labels)
        results = self.ml_classifier.train_models(X, y)
        self.ml_classifier.save_models()

        print("[OK] Directory training completed. Best model:", results.get('best_model'))
        return results

def main():
    """Main function để chạy pipeline"""
    import argparse
    
    parser = argparse.ArgumentParser(description='Email Phishing Detection Pipeline')
    parser.add_argument('--email', '-e', help='Path to single email file (.eml)')
    parser.add_argument('--batch', '-b', help='Path to directory containing email files')
    parser.add_argument('--config', '-c', help='Path to configuration file')
    parser.add_argument('--output', '-o', help='Output file for results')
    parser.add_argument('--demo', action='store_true', help='Run demo with sample emails')
    
    args = parser.parse_args()
    
    # Initialize pipeline
    pipeline = EmailSecurityPipeline(config_file=args.config)
    
    if args.demo:
        # Demo mode với sample emails
        print("[*] Running demo mode...")
        sample_dir = "sample_emails"
        results = pipeline.batch_analyze(sample_dir)
        
        if args.output:
            pipeline.save_results(results, args.output)
        else:
            print("\n[*] Demo Results Summary:")
            print(json.dumps(results['summary'], indent=2))
    
    elif args.email:
        # Single email analysis
        result = pipeline.analyze_email(args.email)
        
        if args.output:
            pipeline.save_results(result, args.output)
        else:
            print("\n[*] Analysis Result:")
            print(json.dumps(result, indent=2))
    
    elif args.batch:
        # Batch analysis
        results = pipeline.batch_analyze(args.batch)
        
        if args.output:
            pipeline.save_results(results, args.output)
        else:
            print("\n[*] Batch Analysis Summary:")
            print(json.dumps(results['summary'], indent=2))
    
    else:
        print("📋 Usage examples:")
        print("  python pipeline.py --demo")
        print("  python pipeline.py --email sample_emails/spam_advertising.eml")
        print("  python pipeline.py --batch sample_emails/")
        print("  python pipeline.py --batch sample_emails/ --output results.json")

if __name__ == "__main__":
    main()
