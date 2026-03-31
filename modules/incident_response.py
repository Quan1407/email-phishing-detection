"""
Incident Response Automation
Workflows và playbooks cho incident response
"""
import json
from typing import Dict, Any, List, Optional, Callable
from datetime import datetime
from pathlib import Path

class IncidentResponse:
    """Incident response automation"""
    
    def __init__(self, playbooks_dir: str = "playbooks"):
        self.playbooks_dir = Path(playbooks_dir)
        self.playbooks_dir.mkdir(exist_ok=True)
        self.playbooks = {}
        self.incidents = []
        self._load_playbooks()
    
    def _load_playbooks(self):
        """Load playbooks từ files"""
        # Default playbooks
        self.playbooks = {
            'critical_phishing': {
                'name': 'Critical Phishing Response',
                'trigger_conditions': [
                    {'field': 'final_assessment.threat_level', 'operator': '==', 'value': 'CRITICAL'}
                ],
                'steps': [
                    {'action': 'quarantine', 'params': {}},
                    {'action': 'alert', 'params': {'channels': ['webhook', 'email']}},
                    {'action': 'create_ticket', 'params': {'priority': 'high'}},
                    {'action': 'notify_security_team', 'params': {}}
                ]
            },
            'high_phishing': {
                'name': 'High Threat Response',
                'trigger_conditions': [
                    {'field': 'final_assessment.threat_level', 'operator': '==', 'value': 'HIGH'}
                ],
                'steps': [
                    {'action': 'quarantine', 'params': {}},
                    {'action': 'alert', 'params': {'channels': ['webhook']}},
                    {'action': 'log_incident', 'params': {}}
                ]
            },
            'campaign_detection': {
                'name': 'Campaign Detection Response',
                'trigger_conditions': [
                    {'field': 'campaign_detected', 'operator': '==', 'value': True}
                ],
                'steps': [
                    {'action': 'alert', 'params': {'channels': ['webhook', 'email']}},
                    {'action': 'create_ticket', 'params': {'priority': 'high', 'title': 'Phishing Campaign Detected'}},
                    {'action': 'block_domains', 'params': {}}
                ]
            }
        }
    
    def execute_playbook(self, playbook_name: str, analysis_result: Dict[str, Any], 
                        action_handler: Callable = None) -> Dict[str, Any]:
        """Thực thi playbook"""
        playbook = self.playbooks.get(playbook_name)
        if not playbook:
            return {'success': False, 'error': f'Playbook {playbook_name} not found'}
        
        # Check trigger conditions
        if not self._check_conditions(playbook.get('trigger_conditions', []), analysis_result):
            return {'success': False, 'error': 'Playbook conditions not met'}
        
        # Execute steps
        incident = {
            'incident_id': f"inc_{datetime.now().strftime('%Y%m%d_%H%M%S')}",
            'playbook': playbook_name,
            'analysis_result': analysis_result,
            'steps_executed': [],
            'status': 'in_progress',
            'created_at': datetime.now().isoformat()
        }
        
        for step in playbook.get('steps', []):
            step_result = self._execute_step(step, analysis_result, action_handler)
            incident['steps_executed'].append({
                'step': step,
                'result': step_result
            })
        
        incident['status'] = 'completed'
        incident['completed_at'] = datetime.now().isoformat()
        
        self.incidents.append(incident)
        
        return {
            'success': True,
            'incident': incident
        }
    
    def _check_conditions(self, conditions: List[Dict[str, Any]], 
                         analysis_result: Dict[str, Any]) -> bool:
        """Kiểm tra điều kiện trigger"""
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
            
            # Evaluate
            if operator == '==' and result_value != value:
                return False
            elif operator == '!=' and result_value == value:
                return False
            elif operator == '>=' and result_value < value:
                return False
            elif operator == '<=' and result_value > value:
                return False
        
        return True
    
    def _execute_step(self, step: Dict[str, Any], analysis_result: Dict[str, Any],
                     action_handler: Callable = None) -> Dict[str, Any]:
        """Thực thi một step"""
        action = step.get('action', '')
        params = step.get('params', {})
        
        if action_handler:
            return action_handler(action, params, analysis_result)
        
        # Default actions
        return {
            'action': action,
            'status': 'executed',
            'message': f'Action {action} executed'
        }
    
    def auto_respond(self, analysis_result: Dict[str, Any], 
                    action_handler: Callable = None) -> Dict[str, Any]:
        """Tự động chọn và thực thi playbook phù hợp"""
        threat_level = analysis_result.get('final_assessment', {}).get('threat_level', 'LOW')
        
        if threat_level == 'CRITICAL':
            return self.execute_playbook('critical_phishing', analysis_result, action_handler)
        elif threat_level == 'HIGH':
            return self.execute_playbook('high_phishing', analysis_result, action_handler)
        
        return {'success': False, 'message': 'No playbook matched'}
    
    def get_incidents(self, limit: int = 100) -> List[Dict[str, Any]]:
        """Lấy danh sách incidents"""
        return self.incidents[-limit:]
    
    def get_incident_stats(self) -> Dict[str, Any]:
        """Thống kê incidents"""
        stats = {
            'total': len(self.incidents),
            'by_status': {},
            'by_playbook': {}
        }
        
        for incident in self.incidents:
            status = incident.get('status', 'unknown')
            playbook = incident.get('playbook', 'unknown')
            
            stats['by_status'][status] = stats['by_status'].get(status, 0) + 1
            stats['by_playbook'][playbook] = stats['by_playbook'].get(playbook, 0) + 1
        
        return stats

