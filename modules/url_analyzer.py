"""
URL & Link Analysis Deep Dive
Phân tích sâu URLs: redirect following, screenshot, SSL check, etc.
"""
import requests
import ssl
import socket
from urllib.parse import urlparse, urljoin
from typing import Dict, Any, List, Optional, Tuple
import re
import hashlib
from datetime import datetime
import time

class URLAnalyzer:
    """Deep URL analysis service"""
    
    def __init__(self, config: Dict[str, Any] = None):
        self.config = config or {}
        self.max_redirects = 10
        self.timeout = 10
        self.user_agent = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36'
        
    def analyze_url(self, url: str, follow_redirects: bool = True) -> Dict[str, Any]:
        """Phân tích URL sâu"""
        result = {
            'original_url': url,
            'final_url': url,
            'redirect_chain': [],
            'status_code': None,
            'ssl_info': {},
            'domain_info': {},
            'is_live': False,
            'is_safe': True,
            'warnings': []
        }
        
        try:
            # Parse URL
            parsed = urlparse(url)
            result['domain_info'] = {
                'domain': parsed.netloc,
                'scheme': parsed.scheme,
                'path': parsed.path,
                'query': parsed.query
            }
            
            # Follow redirects
            if follow_redirects:
                redirect_result = self._follow_redirects(url)
                result['redirect_chain'] = redirect_result['chain']
                result['final_url'] = redirect_result['final_url']
                result['status_code'] = redirect_result['status_code']
                result['is_live'] = redirect_result['is_live']
                
                # Check for suspicious redirects
                if len(redirect_result['chain']) > 3:
                    result['warnings'].append('Multiple redirects detected')
                
                # Check if final domain differs from original
                final_parsed = urlparse(result['final_url'])
                if final_parsed.netloc != parsed.netloc:
                    result['warnings'].append(f'Redirected to different domain: {final_parsed.netloc}')
                    result['is_safe'] = False
            
            # SSL Certificate check
            if parsed.scheme == 'https':
                ssl_info = self._check_ssl_certificate(parsed.netloc)
                result['ssl_info'] = ssl_info
                
                if not ssl_info.get('valid', False):
                    result['warnings'].append('Invalid SSL certificate')
                    result['is_safe'] = False
            
            # Domain analysis
            domain_analysis = self._analyze_domain(parsed.netloc)
            result['domain_info'].update(domain_analysis)
            
            # Check if URL is accessible
            if not result.get('is_live'):
                try:
                    response = requests.head(url, timeout=self.timeout, allow_redirects=False)
                    result['is_live'] = response.status_code < 400
                    result['status_code'] = response.status_code
                except:
                    result['is_live'] = False
            
        except Exception as e:
            result['error'] = str(e)
            result['is_safe'] = False
        
        return result
    
    def _follow_redirects(self, url: str) -> Dict[str, Any]:
        """Follow redirect chain"""
        chain = [url]
        current_url = url
        max_redirects = self.max_redirects
        
        try:
            session = requests.Session()
            session.max_redirects = max_redirects
            session.headers.update({'User-Agent': self.user_agent})
            
            response = session.get(url, timeout=self.timeout, allow_redirects=True)
            
            # Extract redirect chain from history
            for resp in response.history:
                chain.append(resp.url)
            
            chain.append(response.url)
            
            return {
                'chain': chain,
                'final_url': response.url,
                'status_code': response.status_code,
                'is_live': response.status_code < 400
            }
        except requests.TooManyRedirects:
            return {
                'chain': chain,
                'final_url': current_url,
                'status_code': None,
                'is_live': False,
                'error': 'Too many redirects'
            }
        except Exception as e:
            return {
                'chain': chain,
                'final_url': current_url,
                'status_code': None,
                'is_live': False,
                'error': str(e)
            }
    
    def _check_ssl_certificate(self, hostname: str) -> Dict[str, Any]:
        """Check SSL certificate"""
        try:
            context = ssl.create_default_context()
            with socket.create_connection((hostname, 443), timeout=5) as sock:
                with context.wrap_socket(sock, server_hostname=hostname) as ssock:
                    cert = ssock.getpeercert()
                    
                    # Parse certificate info
                    issuer = dict(x[0] for x in cert.get('issuer', []))
                    subject = dict(x[0] for x in cert.get('subject', []))
                    
                    # Check expiration
                    not_after = datetime.strptime(cert['notAfter'], '%b %d %H:%M:%S %Y %Z')
                    is_expired = datetime.now() > not_after
                    
                    return {
                        'valid': not is_expired,
                        'issuer': issuer.get('organizationName', 'Unknown'),
                        'subject': subject.get('commonName', 'Unknown'),
                        'expires': cert['notAfter'],
                        'is_expired': is_expired,
                        'serial_number': cert.get('serialNumber', '')
                    }
        except Exception as e:
            return {
                'valid': False,
                'error': str(e)
            }
    
    def _analyze_domain(self, domain: str) -> Dict[str, Any]:
        """Phân tích domain"""
        analysis = {
            'domain': domain,
            'is_ip': False,
            'has_subdomain': False,
            'suspicious_tlds': ['.tk', '.ml', '.ga', '.cf', '.click', '.download', '.zip'],
            'is_suspicious_tld': False
        }
        
        # Check if domain is IP address
        try:
            socket.inet_aton(domain)
            analysis['is_ip'] = True
            analysis['is_suspicious'] = True
        except:
            pass
        
        # Check for subdomain
        parts = domain.split('.')
        if len(parts) > 2:
            analysis['has_subdomain'] = True
        
        # Check TLD
        for tld in analysis['suspicious_tlds']:
            if domain.endswith(tld):
                analysis['is_suspicious_tld'] = True
                analysis['is_suspicious'] = True
                break
        
        return analysis
    
    def analyze_email_urls(self, parsed_email: Dict[str, Any]) -> Dict[str, Any]:
        """Phân tích tất cả URLs trong email"""
        urls = parsed_email.get('urls', [])
        results = {
            'total_urls': len(urls),
            'analyzed_urls': [],
            'suspicious_urls': [],
            'redirect_chains': [],
            'ssl_issues': []
        }
        
        for url_obj in urls:
            url = url_obj.get('url', '')
            if url:
                analysis = self.analyze_url(url)
                results['analyzed_urls'].append(analysis)
                
                if not analysis.get('is_safe', True):
                    results['suspicious_urls'].append(analysis)
                
                if len(analysis.get('redirect_chain', [])) > 1:
                    results['redirect_chains'].append({
                        'original': url,
                        'final': analysis.get('final_url', ''),
                        'chain': analysis.get('redirect_chain', [])
                    })
                
                if analysis.get('ssl_info', {}).get('valid') == False:
                    results['ssl_issues'].append(analysis)
        
        return results

