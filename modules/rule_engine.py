import re
import json
from typing import Dict, Any, List, Tuple
from urllib.parse import urlparse
from datetime import datetime

class RuleEngine:
    """Rule-based engine để phát hiện email phishing/spam"""
    
    def __init__(self):
        self.rules = self.load_rules()
        # Điểm theo chuẩn SA (Sender Authentication)
        # SPF: 30 điểm, DKIM: 40 điểm, DMARC: 30 điểm (tổng 100)
        # Nếu fail thì tính điểm rủi ro tương ứng
        self.threat_scores = {
            'LOW': 5,
            'MEDIUM': 15,
            'HIGH': 30,
            'CRITICAL': 50
        }
        # Điểm SA riêng
        self.sa_scores = {
            'SPF_FAIL': 30,
            'DKIM_FAIL': 40,
            'DMARC_FAIL': 30,
            'SPF_SOFTFAIL': 15,
            'DKIM_NONE': 20,
            'DMARC_NONE': 15
        }
    
    def load_rules(self) -> Dict[str, List[Dict[str, Any]]]:
        """Load các rules để detect phishing/spam - CHỈ PHÂN TÍCH HEADER"""
        return {
            'header_rules': [
                {
                    'name': 'from_reply_mismatch',
                    'description': 'From và Reply-To khác nhau',
                    'severity': 'MEDIUM',
                    'check': self.check_from_reply_mismatch
                },
                {
                    'name': 'missing_message_id',
                    'description': 'Thiếu Message-ID header',
                    'severity': 'LOW',
                    'check': self.check_missing_message_id
                },
                {
                    'name': 'spoofed_sender',
                    'description': 'Sender có thể bị giả mạo',
                    'severity': 'HIGH',
                    'check': self.check_spoofed_sender
                },
                {
                    'name': 'suspicious_routing',
                    'description': 'Đường truyền email khả nghi',
                    'severity': 'MEDIUM',
                    'check': self.check_suspicious_routing
                },
                {
                    'name': 'domain_spoofing',
                    'description': 'Giả mạo domain nổi tiếng',
                    'severity': 'CRITICAL',
                    'check': self.check_domain_spoofing
                }
            ],
            'security_rules': [
                {
                    'name': 'spf_failed',
                    'description': 'SPF authentication failed',
                    'severity': 'HIGH',
                    'check': self.check_spf_failed
                },
                {
                    'name': 'dkim_failed',
                    'description': 'DKIM authentication failed',
                    'severity': 'HIGH',
                    'check': self.check_dkim_failed
                },
                {
                    'name': 'dmarc_failed',
                    'description': 'DMARC authentication failed',
                    'severity': 'HIGH',
                    'check': self.check_dmarc_failed
                },
                {
                    'name': 'spf_softfail',
                    'description': 'SPF softfail',
                    'severity': 'MEDIUM',
                    'check': self.check_spf_softfail
                },
                {
                    'name': 'dkim_none',
                    'description': 'DKIM signature not found',
                    'severity': 'MEDIUM',
                    'check': self.check_dkim_none
                },
                {
                    'name': 'dmarc_none',
                    'description': 'DMARC policy not found',
                    'severity': 'MEDIUM',
                    'check': self.check_dmarc_none
                }
            ]
        }
    
    def analyze_email(self, parsed_email: Dict[str, Any]) -> Dict[str, Any]:
        """Phân tích email theo rules - CHỈ PHÂN TÍCH HEADER VÀ SA (Sender Authentication)"""
        results = {
            'total_score': 0,
            'threat_level': 'LOW',
            'triggered_rules': [],
            'rule_categories': {
                'header_rules': [],
                'security_rules': []
            },
            'sa_score': 0,  # Sender Authentication score
            'sa_details': {
                'spf': {'status': 'unknown', 'score': 0},
                'dkim': {'status': 'unknown', 'score': 0},
                'dmarc': {'status': 'unknown', 'score': 0}
            },
            'recommendations': []
        }
        
        # Chạy header rules
        for category, rules in self.rules.items():
            for rule in rules:
                try:
                    is_triggered, details = rule['check'](parsed_email)
                    if is_triggered:
                        # Tính điểm theo chuẩn SA cho security rules
                        if category == 'security_rules' and rule['name'] in self.sa_scores:
                            score = self.sa_scores[rule['name']]
                        else:
                            score = self.threat_scores[rule['severity']]
                        
                        rule_result = {
                            'name': rule['name'],
                            'description': rule['description'],
                            'severity': rule['severity'],
                            'score': score,
                            'details': details
                        }
                        
                        results['triggered_rules'].append(rule_result)
                        results['rule_categories'][category].append(rule_result)
                        results['total_score'] += rule_result['score']
                        
                        # Cập nhật SA score và details
                        if category == 'security_rules':
                            if 'spf' in rule['name']:
                                results['sa_details']['spf']['status'] = 'fail' if 'failed' in rule['name'] else 'softfail'
                                results['sa_details']['spf']['score'] = score
                                results['sa_score'] += score
                            elif 'dkim' in rule['name']:
                                results['sa_details']['dkim']['status'] = 'fail' if 'failed' in rule['name'] else 'none'
                                results['sa_details']['dkim']['score'] = score
                                results['sa_score'] += score
                            elif 'dmarc' in rule['name']:
                                results['sa_details']['dmarc']['status'] = 'fail' if 'failed' in rule['name'] else 'none'
                                results['sa_details']['dmarc']['score'] = score
                                results['sa_score'] += score
                        
                except Exception as e:
                    # Log error nhưng không dừng phân tích
                    print(f"Error in rule {rule['name']}: {str(e)}")
        
        # Cập nhật SA details từ security_checks nếu có
        security = parsed_email.get('security_checks', {})
        if security:
            spf_status = security.get('spf', {}).get('status', 'unknown')
            dkim_status = security.get('dkim', {}).get('status', 'unknown')
            dmarc_status = security.get('dmarc', {}).get('status', 'unknown')
            
            # Nếu pass thì không có rule triggered, nhưng vẫn ghi nhận
            if spf_status == 'pass':
                results['sa_details']['spf']['status'] = 'pass'
                results['sa_details']['spf']['score'] = 0
            if dkim_status == 'pass':
                results['sa_details']['dkim']['status'] = 'pass'
                results['sa_details']['dkim']['score'] = 0
            if dmarc_status == 'pass':
                results['sa_details']['dmarc']['status'] = 'pass'
                results['sa_details']['dmarc']['score'] = 0
        
        # Xác định threat level
        results['threat_level'] = self.calculate_threat_level(results['total_score'])
        
        # Tạo recommendations
        results['recommendations'] = self.generate_recommendations(results)
        
        return results
    
    def calculate_threat_level(self, total_score: int) -> str:
        """Tính threat level dựa trên tổng điểm"""
        if total_score >= 50:
            return 'CRITICAL'
        elif total_score >= 30:
            return 'HIGH'
        elif total_score >= 15:
            return 'MEDIUM'
        else:
            return 'LOW'
    
    def generate_recommendations(self, results: Dict[str, Any]) -> List[str]:
        """Tạo recommendations dựa trên rules được trigger (Header & SA)"""
        recommendations = []
        
        threat_level = results['threat_level']
        triggered_rules = results['triggered_rules']
        sa_score = results.get('sa_score', 0)
        
        if threat_level in ['CRITICAL', 'HIGH']:
            recommendations.append("🚨 Email có nguy cơ cao - KHÔNG mở attachments hoặc click links")
            recommendations.append("📧 Báo cáo email này cho IT Security team")
        
        # Specific recommendations based on triggered rules
        rule_names = [rule['name'] for rule in triggered_rules]
        
        # SA (Sender Authentication) recommendations
        if sa_score > 0:
            sa_details = results.get('sa_details', {})
            failed_auths = []
            if sa_details.get('spf', {}).get('status') in ['fail', 'softfail']:
                failed_auths.append('SPF')
            if sa_details.get('dkim', {}).get('status') in ['fail', 'none']:
                failed_auths.append('DKIM')
            if sa_details.get('dmarc', {}).get('status') in ['fail', 'none']:
                failed_auths.append('DMARC')
            
            if failed_auths:
                recommendations.append(f"⚠️ Sender Authentication thất bại: {', '.join(failed_auths)} - Email có thể bị giả mạo")
        
        if 'spoofed_sender' in rule_names or 'domain_spoofing' in rule_names:
            recommendations.append("🔍 Có dấu hiệu giả mạo người gửi - Xác minh qua kênh khác")
        
        if 'from_reply_mismatch' in rule_names:
            recommendations.append("📧 From và Reply-To không khớp - Cẩn thận với reply")
        
        if 'suspicious_routing' in rule_names:
            recommendations.append("🛣️ Đường truyền email khả nghi - Có thể bị chuyển tiếp qua server lạ")
        
        return recommendations
    
    # Header Rules Implementation
    def check_from_reply_mismatch(self, parsed_email: Dict[str, Any]) -> Tuple[bool, str]:
        """Kiểm tra From và Reply-To có khác nhau không"""
        headers = parsed_email.get('headers', {})
        from_addr = headers.get('from', '').lower()
        reply_to = headers.get('reply_to', '').lower()
        
        if reply_to and from_addr != reply_to:
            return True, f"From: {from_addr}, Reply-To: {reply_to}"
        return False, ""
    
    def check_missing_message_id(self, parsed_email: Dict[str, Any]) -> Tuple[bool, str]:
        """Kiểm tra thiếu Message-ID"""
        headers = parsed_email.get('headers', {})
        message_id = headers.get('message_id', '')
        
        if not message_id:
            return True, "Missing Message-ID header"
        return False, ""
    
    # Subject analysis đã được chuyển sang ML - không còn trong rule engine
    
    def check_spoofed_sender(self, parsed_email: Dict[str, Any]) -> Tuple[bool, str]:
        """Kiểm tra sender có thể bị giả mạo"""
        headers = parsed_email.get('headers', {})
        from_addr = headers.get('from', '').lower()
        
        # Kiểm tra giả mạo các service phổ biến
        legitimate_domains = {
            'paypal.com': ['paypal.com'],
            'amazon.com': ['amazon.com', 'amazon.co.uk'],
            'google.com': ['google.com', 'gmail.com'],
            'microsoft.com': ['microsoft.com', 'outlook.com', 'hotmail.com'],
            'apple.com': ['apple.com', 'icloud.com'],
            'facebook.com': ['facebook.com'],
            'twitter.com': ['twitter.com']
        }
        
        for legit_domain, valid_domains in legitimate_domains.items():
            if legit_domain.replace('.', '') in from_addr.replace('.', '').replace('-', ''):
                # Tìm thấy từ khóa của domain hợp lệ
                actual_domain = from_addr.split('@')[-1] if '@' in from_addr else ''
                if actual_domain not in valid_domains:
                    return True, f"Possible spoofing of {legit_domain}, actual: {actual_domain}"
        
        return False, ""
    
    # URL và Content rules đã được chuyển sang ML - không còn trong rule engine
    # Rule engine chỉ phân tích HEADER và SENDER AUTHENTICATION (SA)
    
    # Security Rules Implementation - Sender Authentication (SA)
    def check_spf_failed(self, parsed_email: Dict[str, Any]) -> Tuple[bool, str]:
        """Kiểm tra SPF failed"""
        security = parsed_email.get('security_checks', {})
        spf_status = security.get('spf', {}).get('status', 'unknown')
        
        if spf_status == 'fail':
            return True, "SPF authentication failed"
        return False, ""
    
    def check_dkim_failed(self, parsed_email: Dict[str, Any]) -> Tuple[bool, str]:
        """Kiểm tra DKIM failed"""
        security = parsed_email.get('security_checks', {})
        dkim_status = security.get('dkim', {}).get('status', 'unknown')
        
        if dkim_status == 'fail':
            return True, "DKIM authentication failed"
        return False, ""
    
    def check_dmarc_failed(self, parsed_email: Dict[str, Any]) -> Tuple[bool, str]:
        """Kiểm tra DMARC failed"""
        security = parsed_email.get('security_checks', {})
        dmarc_status = security.get('dmarc', {}).get('status', 'unknown')
        
        if dmarc_status == 'fail':
            return True, "DMARC authentication failed"
        return False, ""
    
    def check_spf_softfail(self, parsed_email: Dict[str, Any]) -> Tuple[bool, str]:
        """Kiểm tra SPF softfail"""
        security = parsed_email.get('security_checks', {})
        spf_status = security.get('spf', {}).get('status', 'unknown')
        
        if spf_status == 'softfail':
            return True, "SPF softfail (suspicious)"
        return False, ""
    
    def check_dkim_none(self, parsed_email: Dict[str, Any]) -> Tuple[bool, str]:
        """Kiểm tra DKIM không có signature"""
        security = parsed_email.get('security_checks', {})
        dkim_status = security.get('dkim', {}).get('status', 'unknown')
        
        if dkim_status == 'none' or dkim_status == 'unknown':
            return True, "DKIM signature not found"
        return False, ""
    
    def check_dmarc_none(self, parsed_email: Dict[str, Any]) -> Tuple[bool, str]:
        """Kiểm tra DMARC policy không có"""
        security = parsed_email.get('security_checks', {})
        dmarc_status = security.get('dmarc', {}).get('status', 'unknown')
        
        if dmarc_status == 'none' or dmarc_status == 'unknown':
            return True, "DMARC policy not found"
        return False, ""
    
    def check_suspicious_routing(self, parsed_email: Dict[str, Any]) -> Tuple[bool, str]:
        """Kiểm tra đường truyền email khả nghi (từ header)"""
        headers = parsed_email.get('headers', {})
        received_chain = headers.get('received_chain', [])
        
        # Quá nhiều hops
        if len(received_chain) > 10:
            return True, f"Too many routing hops: {len(received_chain)}"
        
        # Kiểm tra suspicious servers
        suspicious_servers = []
        for hop in received_chain:
            servers = hop.get('servers', [])
            for server in servers:
                if re.search(r'[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}', server):
                    suspicious_servers.append(server)
        
        if suspicious_servers:
            return True, f"Routing through IP addresses: {', '.join(suspicious_servers[:3])}"
        
        return False, ""
    
    def check_domain_spoofing(self, parsed_email: Dict[str, Any]) -> Tuple[bool, str]:
        """Kiểm tra giả mạo domain nổi tiếng"""
        headers = parsed_email.get('headers', {})
        from_addr = headers.get('from', '').lower()
        
        # Domain typosquatting patterns
        legitimate_domains = [
            'paypal.com', 'amazon.com', 'google.com', 'microsoft.com',
            'apple.com', 'facebook.com', 'twitter.com', 'netflix.com',
            'banking.com', 'visa.com', 'mastercard.com'
        ]
        
        if '@' in from_addr:
            sender_domain = from_addr.split('@')[1]
            
            for legit_domain in legitimate_domains:
                # Check for character substitution
                if self.is_domain_similar(sender_domain, legit_domain):
                    return True, f"Possible spoofing of {legit_domain} with {sender_domain}"
        
        return False, ""
    
    def is_domain_similar(self, domain1: str, domain2: str) -> bool:
        """Kiểm tra 2 domain có tương tự không (typosquatting)"""
        if domain1 == domain2:
            return False
        
        # Character substitution patterns
        substitutions = {
            'o': '0', 'i': '1', 'l': '1', 'e': '3', 's': '5',
            'g': '9', 'a': '@', 'o': 'ο', 'a': 'а'  # Cyrillic characters
        }
        
        # Remove TLD for comparison
        d1_base = domain1.split('.')[0]
        d2_base = domain2.split('.')[0]
        
        # Check if one domain is a variation of another
        if len(d1_base) == len(d2_base):
            diff_count = sum(c1 != c2 for c1, c2 in zip(d1_base, d2_base))
            if diff_count == 1:  # Only 1 character different
                return True
        
        # Check character substitution
        for orig, sub in substitutions.items():
            if d2_base.replace(orig, sub) == d1_base or d1_base.replace(orig, sub) == d2_base:
                return True
        
        return False

if __name__ == "__main__":
    # Test rule engine
    rule_engine = RuleEngine()
    print(f"Loaded {sum(len(rules) for rules in rule_engine.rules.values())} rules")
    print("RuleEngine module ready for testing")
