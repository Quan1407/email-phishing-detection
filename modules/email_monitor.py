"""
Real-time Email Monitoring
Monitor email server (IMAP/POP3) và auto-analyze
"""
import imaplib
import email
import time
import threading
from typing import Dict, Any, List, Optional, Callable
from datetime import datetime
import email.utils

class EmailMonitor:
    """Real-time email monitoring service"""
    
    def __init__(self, config: Dict[str, Any] = None):
        self.config = config or {}
        self.is_monitoring = False
        self.monitor_thread = None
        self.callbacks = []  # Callbacks khi phát hiện email mới
        self.processed_uids = set()
        
    def start_monitoring(self, analysis_callback: Callable = None):
        """Bắt đầu monitor email server"""
        if self.is_monitoring:
            return {'success': False, 'error': 'Already monitoring'}
        
        if analysis_callback:
            self.callbacks.append(analysis_callback)
        
        self.is_monitoring = True
        self.monitor_thread = threading.Thread(target=self._monitor_loop, daemon=True)
        self.monitor_thread.start()
        
        return {'success': True, 'message': 'Monitoring started'}
    
    def stop_monitoring(self):
        """Dừng monitoring"""
        self.is_monitoring = False
        if self.monitor_thread:
            self.monitor_thread.join(timeout=5)
        return {'success': True, 'message': 'Monitoring stopped'}
    
    def _monitor_loop(self):
        """Main monitoring loop"""
        check_interval = self.config.get('check_interval', 60)  # seconds
        
        while self.is_monitoring:
            try:
                self._check_new_emails()
                time.sleep(check_interval)
            except Exception as e:
                print(f"Monitoring error: {str(e)}")
                time.sleep(check_interval)
    
    def _check_new_emails(self):
        """Kiểm tra emails mới"""
        imap_config = self.config.get('imap', {})
        if not imap_config.get('enabled', False):
            return
        
        try:
            # Connect to IMAP server
            mail = imaplib.IMAP4_SSL(imap_config.get('server', 'imap.gmail.com'))
            mail.login(imap_config.get('username', ''), imap_config.get('password', ''))
            mail.select('INBOX')
            
            # Search for unseen emails
            status, messages = mail.search(None, 'UNSEEN')
            
            if status == 'OK':
                email_ids = messages[0].split()
                
                for email_id in email_ids:
                    uid = email_id.decode('utf-8')
                    
                    if uid not in self.processed_uids:
                        # Fetch email
                        status, msg_data = mail.fetch(email_id, '(RFC822)')
                        
                        if status == 'OK':
                            email_body = msg_data[0][1]
                            email_message = email.message_from_bytes(email_body)
                            
                            # Call callbacks
                            for callback in self.callbacks:
                                try:
                                    callback(email_message, uid)
                                except Exception as e:
                                    print(f"Callback error: {str(e)}")
                            
                            self.processed_uids.add(uid)
            
            mail.close()
            mail.logout()
            
        except Exception as e:
            print(f"Email check error: {str(e)}")
    
    def add_callback(self, callback: Callable):
        """Thêm callback function"""
        self.callbacks.append(callback)
    
    def get_status(self) -> Dict[str, Any]:
        """Lấy trạng thái monitoring"""
        return {
            'is_monitoring': self.is_monitoring,
            'processed_count': len(self.processed_uids),
            'callbacks_count': len(self.callbacks)
        }

