import email
import re
import dns.resolver
import socket
from email.header import decode_header
from email.utils import parseaddr
from typing import Dict, Any, List, Optional
from urllib.parse import urlparse
import tldextract

class EmailParser:
    """Module phân tích header email và kiểm tra chuẩn bảo mật"""
    
    def __init__(self):
        self.suspicious_patterns = [
            r'urgent',
            r'immediate action',
            r'verify.*account',
            r'click.*here',
            r'limited.*time',
            r'congratulations',
            r'winner',
            r'free.*money'
        ]
    
    def parse_email(self, message: email.message.Message) -> Dict[str, Any]:
        """Phân tích toàn bộ email"""
        return {
            'headers': self.parse_headers(message),
            'body': self.parse_body(message),
            'urls': self.extract_urls(message),
            'attachments': self.analyze_attachments(message),
            'security_checks': self.check_email_security(message),
            'suspicious_indicators': self.detect_suspicious_patterns(message)
        }
    
    def parse_headers(self, message: email.message.Message) -> Dict[str, Any]:
        """Phân tích headers email"""
        headers = {}
        
        # Basic headers
        headers['from'] = self.decode_header_value(message.get('From', ''))
        headers['to'] = self.decode_header_value(message.get('To', ''))
        headers['subject'] = self.decode_header_value(message.get('Subject', ''))
        headers['date'] = message.get('Date', '')
        headers['message_id'] = message.get('Message-ID', '')
        headers['reply_to'] = self.decode_header_value(message.get('Reply-To', ''))
        
        # Authentication headers
        headers['received_spf'] = message.get('Received-SPF', '')
        headers['authentication_results'] = message.get('Authentication-Results', '')
        headers['dkim_signature'] = message.get('DKIM-Signature', '')
        headers['arc_authentication_results'] = message.get('ARC-Authentication-Results', '')
        
        # Other security headers
        headers['return_path'] = message.get('Return-Path', '')
        headers['x_originating_ip'] = message.get('X-Originating-IP', '')
        headers['x_sender_ip'] = message.get('X-Sender-IP', '')
        
        # Received chain analysis
        headers['received_chain'] = self.analyze_received_chain(message)
        
        return headers
    
    def decode_header_value(self, header_value: str) -> str:
        """Decode email header value"""
        if not header_value:
            return ''
        
        decoded_parts = decode_header(header_value)
        decoded_string = ''
        
        for part, encoding in decoded_parts:
            if isinstance(part, bytes):
                if encoding:
                    decoded_string += part.decode(encoding)
                else:
                    decoded_string += part.decode('utf-8', errors='ignore')
            else:
                decoded_string += part
        
        return decoded_string
    
    def parse_body(self, message: email.message.Message) -> Dict[str, Any]:
        """Phân tích nội dung email"""
        body_data = {
            'text': '',
            'html': '',
            'is_multipart': message.is_multipart(),
            'content_type': message.get_content_type()
        }
        
        if message.is_multipart():
            for part in message.walk():
                content_type = part.get_content_type()
                if content_type == 'text/plain':
                    body_data['text'] += part.get_payload(decode=True).decode('utf-8', errors='ignore')
                elif content_type == 'text/html':
                    body_data['html'] += part.get_payload(decode=True).decode('utf-8', errors='ignore')
        else:
            payload = message.get_payload(decode=True)
            if payload:
                body_data['text'] = payload.decode('utf-8', errors='ignore')
        
        return body_data
    
    def extract_urls(self, message: email.message.Message) -> List[Dict[str, Any]]:
        """Trích xuất và phân tích URLs"""
        urls = []
        content = str(message)
        
        # Regex pattern for URLs
        url_pattern = r'https?://[^\s<>"{}|\\^`\[\]]+'
        found_urls = re.findall(url_pattern, content)
        
        for url in found_urls:
            url_info = self.analyze_url(url)
            urls.append(url_info)
        
        return urls
    
    def analyze_url(self, url: str) -> Dict[str, Any]:
        """Phân tích chi tiết URL"""
        try:
            parsed = urlparse(url)
            extracted = tldextract.extract(url)
            
            return {
                'url': url,
                'domain': parsed.netloc,
                'path': parsed.path,
                'scheme': parsed.scheme,
                'subdomain': extracted.subdomain,
                'domain_name': extracted.domain,
                'suffix': extracted.suffix,
                'is_shortened': self.is_shortened_url(url),
                'is_suspicious': self.is_suspicious_url(url),
                'ip_address': self.is_ip_address(parsed.netloc)
            }
        except Exception as e:
            return {
                'url': url,
                'error': str(e),
                'is_suspicious': True
            }
    
    def is_shortened_url(self, url: str) -> bool:
        """Kiểm tra URL rút gọn"""
        short_domains = [
            'bit.ly', 'tinyurl.com', 'goo.gl', 'ow.ly', 't.co',
            'short.link', 'is.gd', 'buff.ly', 'tiny.cc'
        ]
        domain = urlparse(url).netloc.lower()
        return any(short_domain in domain for short_domain in short_domains)
    
    def is_suspicious_url(self, url: str) -> bool:
        """Kiểm tra URL khả nghi"""
        suspicious_patterns = [
            r'[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}',  # IP address
            r'[a-z0-9]{20,}',  # Very long random strings
            r'secure.*login',
            r'verify.*account',
            r'update.*payment'
        ]
        
        for pattern in suspicious_patterns:
            if re.search(pattern, url.lower()):
                return True
        return False
    
    def is_ip_address(self, hostname: str) -> bool:
        """Kiểm tra xem hostname có phải IP address không"""
        try:
            socket.inet_aton(hostname)
            return True
        except socket.error:
            return False
    
    def analyze_attachments(self, message: email.message.Message) -> List[Dict[str, Any]]:
        """Phân tích attachments"""
        attachments = []
        
        for part in message.walk():
            if part.get_content_disposition() == 'attachment':
                filename = part.get_filename()
                if filename:
                    att_info = {
                        'filename': filename,
                        'content_type': part.get_content_type(),
                        'size': len(part.get_payload()),
                        'is_suspicious': self.is_suspicious_attachment(filename)
                    }
                    attachments.append(att_info)
        
        return attachments
    
    def is_suspicious_attachment(self, filename: str) -> bool:
        """Kiểm tra attachment khả nghi"""
        suspicious_extensions = [
            '.exe', '.scr', '.bat', '.cmd', '.com', '.pif', '.vbs',
            '.js', '.jar', '.zip', '.rar', '.7z'
        ]
        
        filename_lower = filename.lower()
        return any(filename_lower.endswith(ext) for ext in suspicious_extensions)
    
    def check_email_security(self, message: email.message.Message) -> Dict[str, Any]:
        """Kiểm tra các chuẩn bảo mật email"""
        security_info = {
            'spf': self.check_spf(message),
            'dkim': self.check_dkim(message),
            'dmarc': self.check_dmarc(message),
            'authentication_score': 0
        }
        
        # Tính điểm bảo mật
        if security_info['spf']['status'] == 'pass':
            security_info['authentication_score'] += 30
        if security_info['dkim']['status'] == 'pass':
            security_info['authentication_score'] += 40
        if security_info['dmarc']['status'] == 'pass':
            security_info['authentication_score'] += 30
        
        return security_info
    
    def check_spf(self, message: email.message.Message) -> Dict[str, Any]:
        """Kiểm tra SPF record"""
        received_spf = message.get('Received-SPF', '')
        auth_results = message.get('Authentication-Results', '')
        
        spf_status = 'unknown'
        spf_details = ''
        
        if 'spf=pass' in auth_results.lower():
            spf_status = 'pass'
        elif 'spf=fail' in auth_results.lower():
            spf_status = 'fail'
        elif 'spf=softfail' in auth_results.lower():
            spf_status = 'softfail'
        elif received_spf:
            if 'pass' in received_spf.lower():
                spf_status = 'pass'
            elif 'fail' in received_spf.lower():
                spf_status = 'fail'
        
        return {
            'status': spf_status,
            'details': received_spf or auth_results,
            'raw': received_spf
        }
    
    def check_dkim(self, message: email.message.Message) -> Dict[str, Any]:
        """Kiểm tra DKIM signature"""
        dkim_signature = message.get('DKIM-Signature', '')
        auth_results = message.get('Authentication-Results', '')
        
        dkim_status = 'unknown'
        if 'dkim=pass' in auth_results.lower():
            dkim_status = 'pass'
        elif 'dkim=fail' in auth_results.lower():
            dkim_status = 'fail'
        elif dkim_signature:
            dkim_status = 'present'
        
        return {
            'status': dkim_status,
            'signature_present': bool(dkim_signature),
            'details': auth_results,
            'raw': dkim_signature
        }
    
    def check_dmarc(self, message: email.message.Message) -> Dict[str, Any]:
        """Kiểm tra DMARC policy"""
        auth_results = message.get('Authentication-Results', '')
        
        dmarc_status = 'unknown'
        if 'dmarc=pass' in auth_results.lower():
            dmarc_status = 'pass'
        elif 'dmarc=fail' in auth_results.lower():
            dmarc_status = 'fail'
        
        return {
            'status': dmarc_status,
            'details': auth_results
        }
    
    def analyze_received_chain(self, message: email.message.Message) -> List[Dict[str, Any]]:
        """Phân tích chuỗi Received headers"""
        received_headers = message.get_all('Received') or []
        received_chain = []
        
        for i, received in enumerate(received_headers):
            hop_info = {
                'hop_number': i + 1,
                'header': received,
                'servers': self.extract_servers_from_received(received),
                'timestamp': self.extract_timestamp_from_received(received)
            }
            received_chain.append(hop_info)
        
        return received_chain
    
    def extract_servers_from_received(self, received: str) -> List[str]:
        """Trích xuất server names từ Received header"""
        # Simplified extraction - trong thực tế cần regex phức tạp hơn
        servers = []
        pattern = r'from\s+([^\s\[\]]+)'
        matches = re.findall(pattern, received)
        servers.extend(matches)
        return servers
    
    def extract_timestamp_from_received(self, received: str) -> str:
        """Trích xuất timestamp từ Received header"""
        # Tìm timestamp cuối header
        lines = received.split('\n')
        for line in reversed(lines):
            if re.search(r'\d{1,2}\s+\w+\s+\d{4}', line):
                return line.strip()
        return ''
    
    def detect_suspicious_patterns(self, message: email.message.Message) -> Dict[str, Any]:
        """Phát hiện các pattern khả nghi"""
        content = str(message).lower()
        subject = self.decode_header_value(message.get('Subject', '')).lower()
        
        suspicious_indicators = {
            'urgent_language': [],
            'financial_requests': [],
            'credential_requests': [],
            'social_engineering': [],
            'total_score': 0
        }
        
        # Urgent language patterns
        urgent_patterns = [
            r'urgent', r'immediate', r'asap', r'expire[sd]?', r'deadline',
            r'act now', r'limited time', r'hurry'
        ]
        
        for pattern in urgent_patterns:
            if re.search(pattern, content) or re.search(pattern, subject):
                suspicious_indicators['urgent_language'].append(pattern)
                suspicious_indicators['total_score'] += 10
        
        # Financial request patterns
        financial_patterns = [
            r'money', r'payment', r'bank', r'credit card', r'wire transfer',
            r'refund', r'tax', r'invoice', r'billing'
        ]
        
        for pattern in financial_patterns:
            if re.search(pattern, content):
                suspicious_indicators['financial_requests'].append(pattern)
                suspicious_indicators['total_score'] += 15
        
        # Credential request patterns
        credential_patterns = [
            r'verify.*account', r'update.*password', r'login.*credentials',
            r'confirm.*identity', r'suspended.*account'
        ]
        
        for pattern in credential_patterns:
            if re.search(pattern, content):
                suspicious_indicators['credential_requests'].append(pattern)
                suspicious_indicators['total_score'] += 20
        
        return suspicious_indicators

if __name__ == "__main__":
    # Test parser
    parser = EmailParser()
    print("EmailParser module ready for testing")
