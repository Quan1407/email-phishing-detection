"""
Automated Quarantine System
Quản lý email bị cách ly tự động
"""
import os
import json
import shutil
from pathlib import Path
from typing import Dict, Any, List, Optional
from datetime import datetime, timedelta
import hashlib

class QuarantineManager:
    """Quản lý quarantine emails"""
    
    def __init__(self, quarantine_dir: str = "quarantine"):
        self.quarantine_dir = Path(quarantine_dir)
        self.quarantine_dir.mkdir(exist_ok=True)
        
        self.metadata_file = self.quarantine_dir / "metadata.json"
        self.quarantine_db = self._load_metadata()
        
        # Auto-cleanup policy (days)
        self.retention_days = 30
    
    def _load_metadata(self) -> Dict[str, Any]:
        """Load quarantine metadata"""
        if self.metadata_file.exists():
            try:
                with open(self.metadata_file, 'r', encoding='utf-8') as f:
                    return json.load(f)
            except:
                return {'quarantined_emails': []}
        return {'quarantined_emails': []}
    
    def _save_metadata(self):
        """Save quarantine metadata"""
        with open(self.metadata_file, 'w', encoding='utf-8') as f:
            json.dump(self.quarantine_db, f, indent=2, ensure_ascii=False)
    
    def quarantine_email(self, email_path: str, analysis_result: Dict[str, Any], 
                        reason: str = None) -> Dict[str, Any]:
        """Cách ly email"""
        threat_level = analysis_result.get('final_assessment', {}).get('threat_level', 'UNKNOWN')
        
        # Chỉ quarantine CRITICAL và HIGH
        if threat_level not in ['CRITICAL', 'HIGH']:
            return {'success': False, 'error': f'Threat level {threat_level} does not require quarantine'}
        
        try:
            # Generate quarantine ID
            email_id = hashlib.md5(f"{email_path}{datetime.now().isoformat()}".encode()).hexdigest()
            quarantine_path = self.quarantine_dir / f"{email_id}.eml"
            
            # Copy email to quarantine
            if os.path.exists(email_path):
                shutil.copy2(email_path, quarantine_path)
            else:
                return {'success': False, 'error': 'Email file not found'}
            
            # Create metadata
            metadata = {
                'id': email_id,
                'original_path': email_path,
                'quarantine_path': str(quarantine_path),
                'threat_level': threat_level,
                'reason': reason or f'Automated quarantine due to {threat_level} threat level',
                'quarantined_at': datetime.now().isoformat(),
                'analysis_result': analysis_result,
                'status': 'quarantined',
                'reviewed': False,
                'reviewed_by': None,
                'reviewed_at': None,
                'action': None  # 'release', 'delete', 'keep'
            }
            
            # Add to database
            self.quarantine_db['quarantined_emails'].append(metadata)
            self._save_metadata()
            
            return {
                'success': True,
                'quarantine_id': email_id,
                'quarantine_path': str(quarantine_path),
                'metadata': metadata
            }
        except Exception as e:
            return {'success': False, 'error': str(e)}
    
    def get_quarantined_emails(self, status: str = None, limit: int = 100) -> List[Dict[str, Any]]:
        """Lấy danh sách emails bị quarantine"""
        emails = self.quarantine_db.get('quarantined_emails', [])
        
        if status:
            emails = [e for e in emails if e.get('status') == status]
        
        # Sort by date (newest first)
        emails.sort(key=lambda x: x.get('quarantined_at', ''), reverse=True)
        
        return emails[:limit]
    
    def get_quarantine_stats(self) -> Dict[str, Any]:
        """Thống kê quarantine"""
        emails = self.quarantine_db.get('quarantined_emails', [])
        
        stats = {
            'total': len(emails),
            'by_status': {},
            'by_threat_level': {},
            'reviewed': 0,
            'pending_review': 0
        }
        
        for email in emails:
            status = email.get('status', 'unknown')
            threat_level = email.get('threat_level', 'UNKNOWN')
            
            stats['by_status'][status] = stats['by_status'].get(status, 0) + 1
            stats['by_threat_level'][threat_level] = stats['by_threat_level'].get(threat_level, 0) + 1
            
            if email.get('reviewed', False):
                stats['reviewed'] += 1
            else:
                stats['pending_review'] += 1
        
        return stats
    
    def review_email(self, quarantine_id: str, action: str, reviewed_by: str = None) -> Dict[str, Any]:
        """Review và action trên quarantined email"""
        emails = self.quarantine_db.get('quarantined_emails', [])
        
        for email in emails:
            if email.get('id') == quarantine_id:
                email['reviewed'] = True
                email['reviewed_by'] = reviewed_by or 'admin'
                email['reviewed_at'] = datetime.now().isoformat()
                email['action'] = action
                
                if action == 'release':
                    email['status'] = 'released'
                    # Copy back to original location (if needed)
                    # Implementation depends on requirements
                elif action == 'delete':
                    email['status'] = 'deleted'
                    # Delete the file
                    quarantine_path = Path(email.get('quarantine_path', ''))
                    if quarantine_path.exists():
                        quarantine_path.unlink()
                
                self._save_metadata()
                return {'success': True, 'email': email}
        
        return {'success': False, 'error': 'Quarantine ID not found'}
    
    def auto_cleanup(self) -> Dict[str, Any]:
        """Tự động cleanup emails cũ"""
        emails = self.quarantine_db.get('quarantined_emails', [])
        cutoff_date = datetime.now() - timedelta(days=self.retention_days)
        
        deleted_count = 0
        kept_emails = []
        
        for email in emails:
            quarantined_at = datetime.fromisoformat(email.get('quarantined_at', ''))
            
            if quarantined_at < cutoff_date and email.get('status') != 'reviewed':
                # Delete old email
                quarantine_path = Path(email.get('quarantine_path', ''))
                if quarantine_path.exists():
                    quarantine_path.unlink()
                deleted_count += 1
            else:
                kept_emails.append(email)
        
        self.quarantine_db['quarantined_emails'] = kept_emails
        self._save_metadata()
        
        return {
            'success': True,
            'deleted_count': deleted_count,
            'kept_count': len(kept_emails)
        }
    
    def get_email(self, quarantine_id: str) -> Optional[Dict[str, Any]]:
        """Lấy thông tin email bị quarantine"""
        emails = self.quarantine_db.get('quarantined_emails', [])
        for email in emails:
            if email.get('id') == quarantine_id:
                return email
        return None

