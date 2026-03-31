"""
Threat Intelligence Integration Module
Tích hợp với VirusTotal, AbuseIPDB, và các nguồn threat intelligence khác
"""
import requests
import time
from typing import Dict, Any, List, Optional
from datetime import datetime, timedelta
import hashlib
from urllib.parse import urlparse
import json

class ThreatIntelligence:
    """Threat Intelligence service"""
    
    def __init__(self, config: Dict[str, Any] = None):
        self.config = config or {}
        self.cache = {}  # Simple in-memory cache
        self.cache_ttl = 3600  # 1 hour
        
        # API keys
        self.virustotal_api_key = self.config.get('virustotal_api_key', '')
        self.abuseipdb_api_key = self.config.get('abuseipdb_api_key', '')
        
        # Rate limiting
        self.last_request_time = {}
        self.min_request_interval = 15  # seconds between requests
        
    def check_url(self, url: str) -> Dict[str, Any]:
        """Check URL với VirusTotal"""
        if not self.virustotal_api_key:
            return {'error': 'VirusTotal API key not configured'}
        
        # Check cache
        cache_key = f"url_{hashlib.md5(url.encode()).hexdigest()}"
        if cache_key in self.cache:
            cached_data, cached_time = self.cache[cache_key]
            if time.time() - cached_time < self.cache_ttl:
                return cached_data
        
        # Rate limiting
        if not self._can_make_request('virustotal'):
            return {'error': 'Rate limit exceeded, please wait'}
        
        try:
            # Submit URL for scanning
            url_id = hashlib.sha256(url.encode()).hexdigest()
            submit_url = 'https://www.virustotal.com/vtapi/v2/url/report'
            params = {
                'apikey': self.virustotal_api_key,
                'resource': url
            }
            
            response = requests.get(submit_url, params=params, timeout=10)
            
            if response.status_code == 200:
                data = response.json()
                
                result = {
                    'url': url,
                    'scan_date': data.get('scan_date', ''),
                    'positives': data.get('positives', 0),
                    'total': data.get('total', 0),
                    'permalink': data.get('permalink', ''),
                    'scans': data.get('scans', {}),
                    'is_malicious': data.get('positives', 0) > 0,
                    'threat_score': (data.get('positives', 0) / max(data.get('total', 1), 1)) * 100
                }
                
                # Cache result
                self.cache[cache_key] = (result, time.time())
                self.last_request_time['virustotal'] = time.time()
                
                return result
            else:
                return {'error': f'VirusTotal API error: {response.status_code}'}
        except Exception as e:
            return {'error': str(e)}
    
    def check_domain(self, domain: str) -> Dict[str, Any]:
        """Check domain với VirusTotal"""
        if not self.virustotal_api_key:
            return {'error': 'VirusTotal API key not configured'}
        
        cache_key = f"domain_{hashlib.md5(domain.encode()).hexdigest()}"
        if cache_key in self.cache:
            cached_data, cached_time = self.cache[cache_key]
            if time.time() - cached_time < self.cache_ttl:
                return cached_data
        
        if not self._can_make_request('virustotal'):
            return {'error': 'Rate limit exceeded'}
        
        try:
            url = 'https://www.virustotal.com/vtapi/v2/domain/report'
            params = {
                'apikey': self.virustotal_api_key,
                'domain': domain
            }
            
            response = requests.get(url, params=params, timeout=10)
            
            if response.status_code == 200:
                data = response.json()
                
                result = {
                    'domain': domain,
                    'detected_urls': len(data.get('detected_urls', [])),
                    'undetected_urls': len(data.get('undetected_urls', [])),
                    'detected_samples': len(data.get('detected_samples', [])),
                    'undetected_samples': len(data.get('undetected_samples', [])),
                    'categories': data.get('categories', {}),
                    'subdomains': data.get('subdomains', []),
                    'is_suspicious': len(data.get('detected_urls', [])) > 0
                }
                
                self.cache[cache_key] = (result, time.time())
                self.last_request_time['virustotal'] = time.time()
                
                return result
            else:
                return {'error': f'VirusTotal API error: {response.status_code}'}
        except Exception as e:
            return {'error': str(e)}
    
    def check_ip(self, ip_address: str) -> Dict[str, Any]:
        """Check IP với AbuseIPDB"""
        if not self.abuseipdb_api_key:
            return {'error': 'AbuseIPDB API key not configured'}
        
        cache_key = f"ip_{ip_address}"
        if cache_key in self.cache:
            cached_data, cached_time = self.cache[cache_key]
            if time.time() - cached_time < self.cache_ttl:
                return cached_data
        
        if not self._can_make_request('abuseipdb'):
            return {'error': 'Rate limit exceeded'}
        
        try:
            url = 'https://api.abuseipdb.com/api/v2/check'
            headers = {
                'Key': self.abuseipdb_api_key,
                'Accept': 'application/json'
            }
            params = {
                'ipAddress': ip_address,
                'maxAgeInDays': 90,
                'verbose': ''
            }
            
            response = requests.get(url, headers=headers, params=params, timeout=10)
            
            if response.status_code == 200:
                data = response.json()
                ip_data = data.get('data', {})
                
                result = {
                    'ip': ip_address,
                    'is_public': ip_data.get('isPublic', False),
                    'ip_version': ip_data.get('ipVersion', 0),
                    'is_whitelisted': ip_data.get('isWhitelisted', False),
                    'abuse_confidence_score': ip_data.get('abuseConfidencePercentage', 0),
                    'usage_type': ip_data.get('usageType', ''),
                    'isp': ip_data.get('isp', ''),
                    'domain': ip_data.get('domain', ''),
                    'country': ip_data.get('countryName', ''),
                    'is_malicious': ip_data.get('abuseConfidencePercentage', 0) > 25
                }
                
                self.cache[cache_key] = (result, time.time())
                self.last_request_time['abuseipdb'] = time.time()
                
                return result
            else:
                return {'error': f'AbuseIPDB API error: {response.status_code}'}
        except Exception as e:
            return {'error': str(e)}
    
    def analyze_email_urls(self, parsed_email: Dict[str, Any]) -> Dict[str, Any]:
        """Phân tích tất cả URLs trong email với threat intelligence"""
        urls = parsed_email.get('urls', [])
        results = {
            'total_urls': len(urls),
            'checked_urls': 0,
            'malicious_urls': [],
            'suspicious_domains': [],
            'suspicious_ips': []
        }
        
        for url_obj in urls:
            url = url_obj.get('url', '')
            domain = url_obj.get('domain', '')
            
            if url:
                url_result = self.check_url(url)
                if url_result.get('is_malicious', False):
                    results['malicious_urls'].append({
                        'url': url,
                        'threat_score': url_result.get('threat_score', 0),
                        'positives': url_result.get('positives', 0)
                    })
                results['checked_urls'] += 1
            
            if domain:
                domain_result = self.check_domain(domain)
                if domain_result.get('is_suspicious', False):
                    results['suspicious_domains'].append({
                        'domain': domain,
                        'detected_urls': domain_result.get('detected_urls', 0)
                    })
        
        return results
    
    def _can_make_request(self, service: str) -> bool:
        """Kiểm tra rate limit"""
        if service not in self.last_request_time:
            return True
        
        elapsed = time.time() - self.last_request_time.get(service, 0)
        return elapsed >= self.min_request_interval
    
    def get_cache_stats(self) -> Dict[str, Any]:
        """Thống kê cache"""
        return {
            'cache_size': len(self.cache),
            'cache_ttl': self.cache_ttl
        }

