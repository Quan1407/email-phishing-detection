"""
Notification Service - Multi-channel alert system
"""
import json
import requests
import smtplib
from email.mime.text import MIMEText
from email.mime.multipart import MIMEMultipart
from typing import Dict, Any, List, Optional
from datetime import datetime
import threading
from queue import Queue

class NotificationService:
    """Service để gửi notifications qua nhiều channels"""
    
    def __init__(self, config: Dict[str, Any] = None):
        self.config = config or {}
        self.notification_queue = Queue()
        self.alert_history = []
        self.alert_rules = []
        
        # Notification channels config
        self.email_config = self.config.get('email', {})
        self.webhook_config = self.config.get('webhook', {})
        self.slack_config = self.config.get('slack', {})
        
    def send_alert(self, alert_data: Dict[str, Any], channels: List[str] = None) -> bool:
        """Gửi alert qua các channels được chỉ định"""
        if channels is None:
            channels = ['webhook']  # Default
        
        alert_data['timestamp'] = datetime.now().isoformat()
        alert_data['id'] = f"alert_{datetime.now().strftime('%Y%m%d_%H%M%S_%f')}"
        
        success = True
        results = {}
        
        for channel in channels:
            try:
                if channel == 'email':
                    results[channel] = self._send_email(alert_data)
                elif channel == 'webhook':
                    results[channel] = self._send_webhook(alert_data)
                elif channel == 'slack':
                    results[channel] = self._send_slack(alert_data)
                else:
                    results[channel] = {'success': False, 'error': f'Unknown channel: {channel}'}
                
                if not results[channel].get('success', False):
                    success = False
            except Exception as e:
                results[channel] = {'success': False, 'error': str(e)}
                success = False
        
        # Store alert history
        alert_data['results'] = results
        self.alert_history.append(alert_data)
        
        # Keep only last 1000 alerts
        if len(self.alert_history) > 1000:
            self.alert_history = self.alert_history[-1000:]
        
        return success
    
    def _send_email(self, alert_data: Dict[str, Any]) -> Dict[str, Any]:
        """Gửi alert qua email"""
        if not self.email_config.get('enabled', False):
            return {'success': False, 'error': 'Email notifications not configured'}
        
        try:
            smtp_server = self.email_config.get('smtp_server', 'smtp.gmail.com')
            smtp_port = self.email_config.get('smtp_port', 587)
            username = self.email_config.get('username', '')
            password = self.email_config.get('password', '')
            from_addr = self.email_config.get('from', username)
            to_addrs = self.email_config.get('to', [])
            
            if not to_addrs:
                return {'success': False, 'error': 'No recipients configured'}
            
            msg = MIMEMultipart()
            msg['From'] = from_addr
            msg['To'] = ', '.join(to_addrs)
            msg['Subject'] = f"🚨 Email Security Alert: {alert_data.get('threat_level', 'UNKNOWN')}"
            
            body = self._format_email_body(alert_data)
            msg.attach(MIMEText(body, 'html'))
            
            with smtplib.SMTP(smtp_server, smtp_port) as server:
                server.starttls()
                if username and password:
                    server.login(username, password)
                server.send_message(msg)
            
            return {'success': True, 'channel': 'email'}
        except Exception as e:
            return {'success': False, 'error': str(e)}
    
    def _send_webhook(self, alert_data: Dict[str, Any]) -> Dict[str, Any]:
        """Gửi alert qua webhook"""
        webhook_url = self.webhook_config.get('url', '')
        if not webhook_url:
            return {'success': False, 'error': 'Webhook URL not configured'}
        
        try:
            payload = {
                'alert_id': alert_data.get('id'),
                'timestamp': alert_data.get('timestamp'),
                'threat_level': alert_data.get('threat_level', 'UNKNOWN'),
                'email_path': alert_data.get('email_path', ''),
                'summary': alert_data.get('summary', ''),
                'details': alert_data.get('details', {})
            }
            
            headers = {'Content-Type': 'application/json'}
            if self.webhook_config.get('auth_token'):
                headers['Authorization'] = f"Bearer {self.webhook_config['auth_token']}"
            
            response = requests.post(
                webhook_url,
                json=payload,
                headers=headers,
                timeout=10
            )
            
            if response.status_code in [200, 201, 204]:
                return {'success': True, 'channel': 'webhook', 'status_code': response.status_code}
            else:
                return {'success': False, 'error': f'HTTP {response.status_code}', 'response': response.text}
        except Exception as e:
            return {'success': False, 'error': str(e)}
    
    def _send_slack(self, alert_data: Dict[str, Any]) -> Dict[str, Any]:
        """Gửi alert qua Slack"""
        webhook_url = self.slack_config.get('webhook_url', '')
        if not webhook_url:
            return {'success': False, 'error': 'Slack webhook URL not configured'}
        
        try:
            threat_level = alert_data.get('threat_level', 'UNKNOWN')
            color_map = {
                'CRITICAL': '#ff0000',
                'HIGH': '#ff6600',
                'MEDIUM': '#ffaa00',
                'LOW': '#00aa00'
            }
            
            slack_payload = {
                'text': f"🚨 Email Security Alert: {threat_level}",
                'attachments': [{
                    'color': color_map.get(threat_level, '#cccccc'),
                    'fields': [
                        {'title': 'Threat Level', 'value': threat_level, 'short': True},
                        {'title': 'Email Path', 'value': alert_data.get('email_path', 'N/A'), 'short': True},
                        {'title': 'Summary', 'value': alert_data.get('summary', 'No summary'), 'short': False},
                        {'title': 'Timestamp', 'value': alert_data.get('timestamp', ''), 'short': True}
                    ]
                }]
            }
            
            response = requests.post(webhook_url, json=slack_payload, timeout=10)
            
            if response.status_code == 200:
                return {'success': True, 'channel': 'slack'}
            else:
                return {'success': False, 'error': f'HTTP {response.status_code}'}
        except Exception as e:
            return {'success': False, 'error': str(e)}
    
    def _format_email_body(self, alert_data: Dict[str, Any]) -> str:
        """Format email body HTML"""
        threat_level = alert_data.get('threat_level', 'UNKNOWN')
        color_map = {
            'CRITICAL': '#ff0000',
            'HIGH': '#ff6600',
            'MEDIUM': '#ffaa00',
            'LOW': '#00aa00'
        }
        
        html = f"""
        <html>
        <body style="font-family: Arial, sans-serif;">
            <h2 style="color: {color_map.get(threat_level, '#000')};">
                🚨 Email Security Alert: {threat_level}
            </h2>
            <table style="border-collapse: collapse; width: 100%;">
                <tr><td style="padding: 8px; border: 1px solid #ddd;"><strong>Threat Level:</strong></td>
                    <td style="padding: 8px; border: 1px solid #ddd;">{threat_level}</td></tr>
                <tr><td style="padding: 8px; border: 1px solid #ddd;"><strong>Email Path:</strong></td>
                    <td style="padding: 8px; border: 1px solid #ddd;">{alert_data.get('email_path', 'N/A')}</td></tr>
                <tr><td style="padding: 8px; border: 1px solid #ddd;"><strong>Summary:</strong></td>
                    <td style="padding: 8px; border: 1px solid #ddd;">{alert_data.get('summary', 'No summary')}</td></tr>
                <tr><td style="padding: 8px; border: 1px solid #ddd;"><strong>Timestamp:</strong></td>
                    <td style="padding: 8px; border: 1px solid #ddd;">{alert_data.get('timestamp', '')}</td></tr>
            </table>
        </body>
        </html>
        """
        return html
    
    def add_alert_rule(self, rule: Dict[str, Any]):
        """Thêm alert rule"""
        self.alert_rules.append(rule)
    
    def check_alert_rules(self, analysis_result: Dict[str, Any]) -> List[Dict[str, Any]]:
        """Kiểm tra analysis result với alert rules và trigger alerts nếu cần"""
        triggered_alerts = []
        
        for rule in self.alert_rules:
            if self._evaluate_rule(rule, analysis_result):
                alert_data = {
                    'threat_level': analysis_result.get('final_assessment', {}).get('threat_level', 'UNKNOWN'),
                    'email_path': analysis_result.get('email_path', ''),
                    'summary': rule.get('message', 'Alert triggered'),
                    'details': analysis_result,
                    'rule_name': rule.get('name', 'Unknown')
                }
                
                channels = rule.get('channels', ['webhook'])
                self.send_alert(alert_data, channels)
                triggered_alerts.append(alert_data)
        
        return triggered_alerts
    
    def _evaluate_rule(self, rule: Dict[str, Any], analysis_result: Dict[str, Any]) -> bool:
        """Đánh giá xem rule có trigger không"""
        conditions = rule.get('conditions', [])
        
        for condition in conditions:
            field = condition.get('field', '')
            operator = condition.get('operator', '==')
            value = condition.get('value', '')
            
            # Navigate nested dict
            result_value = analysis_result
            for part in field.split('.'):
                if isinstance(result_value, dict):
                    result_value = result_value.get(part, None)
                else:
                    return False
            
            # Evaluate condition
            if operator == '>=' and result_value >= value:
                continue
            elif operator == '<=' and result_value <= value:
                continue
            elif operator == '==' and result_value == value:
                continue
            elif operator == 'in' and result_value in value:
                continue
            else:
                return False
        
        return True
    
    def get_alert_history(self, limit: int = 100) -> List[Dict[str, Any]]:
        """Lấy lịch sử alerts"""
        return self.alert_history[-limit:]
    
    def get_alert_stats(self) -> Dict[str, Any]:
        """Thống kê alerts"""
        if not self.alert_history:
            return {'total': 0, 'by_level': {}, 'by_channel': {}}
        
        stats = {
            'total': len(self.alert_history),
            'by_level': {},
            'by_channel': {}
        }
        
        for alert in self.alert_history:
            level = alert.get('threat_level', 'UNKNOWN')
            stats['by_level'][level] = stats['by_level'].get(level, 0) + 1
            
            results = alert.get('results', {})
            for channel, result in results.items():
                if result.get('success', False):
                    stats['by_channel'][channel] = stats['by_channel'].get(channel, 0) + 1
        
        return stats

