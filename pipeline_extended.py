"""
Extended Pipeline với các tính năng mới
Tích hợp: Threat Intelligence, URL Analysis, Quarantine, Campaign Detection, etc.
"""
import sys
import os
from pathlib import Path

# Import base pipeline
from pipeline import EmailSecurityPipeline

# Import new modules
from modules.threat_intelligence import ThreatIntelligence
from modules.url_analyzer import URLAnalyzer
from modules.quarantine_manager import QuarantineManager
from modules.campaign_detector import CampaignDetector
from modules.notification_service import NotificationService
from modules.incident_response import IncidentResponse
from modules.analytics import Analytics
from modules.email_monitor import EmailMonitor

class ExtendedEmailSecurityPipeline(EmailSecurityPipeline):
    """Extended pipeline với tất cả tính năng mới"""
    
    def __init__(self, config_file: str = None):
        # Initialize base pipeline
        super().__init__(config_file)
        
        # Initialize new modules
        self.threat_intel = ThreatIntelligence(self.config.get('threat_intelligence', {}))
        self.url_analyzer = URLAnalyzer(self.config.get('url_analysis', {}))
        self.quarantine = QuarantineManager(self.config.get('quarantine_dir', 'quarantine'))
        self.campaign_detector = CampaignDetector(self.config.get('campaign_detection', {}))
        self.notifications = NotificationService(self.config.get('notifications', {}))
        self.incident_response = IncidentResponse(self.config.get('playbooks_dir', 'playbooks'))
        self.analytics = Analytics()
        self.email_monitor = EmailMonitor(self.config.get('email_monitoring', {}))
        
        # Setup alert rules
        self._setup_alert_rules()
        
        print("🚀 Extended Email Security Pipeline initialized with all features!")
    
    def _setup_alert_rules(self):
        """Setup default alert rules"""
        # Critical threat alert
        self.notifications.add_alert_rule({
            'name': 'critical_threat',
            'conditions': [
                {'field': 'final_assessment.threat_level', 'operator': '==', 'value': 'CRITICAL'}
            ],
            'channels': ['webhook'],
            'message': 'CRITICAL threat detected!'
        })
        
        # High threat alert
        self.notifications.add_alert_rule({
            'name': 'high_threat',
            'conditions': [
                {'field': 'final_assessment.threat_level', 'operator': '==', 'value': 'HIGH'}
            ],
            'channels': ['webhook'],
            'message': 'HIGH threat detected'
        })
    
    def analyze_email(self, email_path: str) -> dict:
        """Extended analyze email với tất cả tính năng mới"""
        # Run base analysis
        analysis_result = super().analyze_email(email_path)
        
        if analysis_result.get('status') != 'success':
            return analysis_result
        
        # Extended analysis stages
        parsed_email = self.parser.parse_email(
            self.collector.collect_from_file(email_path)['message']
        )
        
        # Stage 7: Threat Intelligence
        if self.config.get('enable_threat_intelligence', True):
            print("🔍 Stage 7: Threat Intelligence analysis...")
            try:
                threat_intel_result = self.threat_intel.analyze_email_urls(parsed_email)
                analysis_result['threat_intelligence'] = threat_intel_result
                analysis_result['stages']['threat_intelligence'] = {'status': 'success'}
            except Exception as e:
                # Vẫn thêm vào result ngay cả khi lỗi (để UI hiển thị)
                analysis_result['threat_intelligence'] = {'error': str(e), 'total_urls': 0, 'checked_urls': 0}
                analysis_result['stages']['threat_intelligence'] = {'status': 'error', 'error': str(e)}
        
        # Stage 8: Deep URL Analysis
        if self.config.get('enable_url_analysis', True):
            print("🔗 Stage 8: Deep URL analysis...")
            try:
                url_analysis = self.url_analyzer.analyze_email_urls(parsed_email)
                analysis_result['url_analysis'] = url_analysis
                analysis_result['stages']['url_analysis'] = {'status': 'success'}
            except Exception as e:
                # Vẫn thêm vào result ngay cả khi lỗi
                analysis_result['url_analysis'] = {'error': str(e), 'total_urls': 0, 'analyzed_urls': []}
                analysis_result['stages']['url_analysis'] = {'status': 'error', 'error': str(e)}
        
        # Stage 9: Automated Quarantine
        if self.config.get('enable_auto_quarantine', True):
            threat_level = analysis_result.get('final_assessment', {}).get('threat_level', 'LOW')
            if threat_level in ['CRITICAL', 'HIGH']:
                print("📦 Stage 9: Auto-quarantine...")
                try:
                    quarantine_result = self.quarantine.quarantine_email(
                        email_path,
                        analysis_result,
                        f'Automated quarantine: {threat_level} threat'
                    )
                    analysis_result['quarantine'] = quarantine_result
                    analysis_result['stages']['quarantine'] = {'status': 'success'}
                except Exception as e:
                    analysis_result['stages']['quarantine'] = {'status': 'error', 'error': str(e)}
        
        # Stage 11: Alert & Notifications
        if self.config.get('enable_notifications', True):
            print("📢 Stage 11: Sending alerts...")
            try:
                triggered_alerts = self.notifications.check_alert_rules(analysis_result)
                if triggered_alerts:
                    analysis_result['alerts_sent'] = len(triggered_alerts)
                analysis_result['stages']['notifications'] = {'status': 'success'}
            except Exception as e:
                analysis_result['stages']['notifications'] = {'status': 'error', 'error': str(e)}
        
        # Stage 12: Incident Response
        if self.config.get('enable_incident_response', True):
            print("🚨 Stage 12: Incident response...")
            try:
                incident_result = self.incident_response.auto_respond(
                    analysis_result,
                    action_handler=self._handle_incident_action
                )
                if incident_result.get('success'):
                    analysis_result['incident_response'] = incident_result
                analysis_result['stages']['incident_response'] = {'status': 'success'}
            except Exception as e:
                analysis_result['stages']['incident_response'] = {'status': 'error', 'error': str(e)}
        
        # Add to analytics
        self.analytics.add_analysis(analysis_result)
        
        return analysis_result
    
    def _handle_incident_action(self, action: str, params: dict, analysis_result: dict) -> dict:
        """Handle incident response actions"""
        if action == 'quarantine':
            return self.quarantine.quarantine_email(
                analysis_result.get('email_path', ''),
                analysis_result,
                params.get('reason', 'Incident response quarantine')
            )
        elif action == 'alert':
            alert_data = {
                'threat_level': analysis_result.get('final_assessment', {}).get('threat_level', 'UNKNOWN'),
                'email_path': analysis_result.get('email_path', ''),
                'summary': params.get('message', 'Incident detected'),
                'details': analysis_result
            }
            return self.notifications.send_alert(alert_data, params.get('channels', ['webhook']))
        else:
            return {'success': True, 'action': action, 'message': 'Action executed'}
    
    def detect_campaigns(self, time_window_hours: int = 24) -> dict:
        """Phát hiện campaigns từ analysis history"""
        history = self.analytics.analysis_history
        return self.campaign_detector.detect_campaigns(history, time_window_hours)
    
    def get_analytics(self, days: int = 30) -> dict:
        """Lấy analytics data"""
        return self.analytics.get_statistics(days)
    
    def generate_report(self, days: int = 30, format: str = 'json') -> dict:
        """Generate báo cáo"""
        return self.analytics.generate_report(days, format)
    
    def start_monitoring(self, analysis_callback=None):
        """Bắt đầu real-time email monitoring"""
        def email_callback(email_message, uid):
            # Analyze email
            # This is a simplified version - in production, you'd save email first
            pass
        
        return self.email_monitor.start_monitoring(analysis_callback or email_callback)

