import email
import os
import json
import imaplib
import requests
from typing import List, Dict, Any
from pathlib import Path

class EmailCollector:
    """Module thu thập email từ các nguồn khác nhau"""
    
    def __init__(self):
        self.supported_sources = ['eml', 'mailhog', 'directory']
    
    def collect_from_file(self, file_path: str) -> Dict[str, Any]:
        """Đọc email từ bất kỳ file (không phụ thuộc đuôi)."""
        try:
            with open(file_path, 'rb') as f:
                raw_bytes = f.read()
            msg = email.message_from_bytes(raw_bytes)
            return {
                'source': 'file',
                'file_path': file_path,
                'message': msg,
                'raw_content': raw_bytes,
                'status': 'success'
            }
        except Exception as e:
            return {
                'source': 'file',
                'file_path': file_path,
                'error': str(e),
                'status': 'error'
            }
    
    def collect_from_eml(self, file_path: str) -> Dict[str, Any]:
        """Đọc email từ file .eml"""
        return self.collect_from_file(file_path)
    
    def collect_from_mailhog(self, mailhog_url: str = "http://localhost:8025") -> List[Dict[str, Any]]:
        """Thu thập email từ Mailhog API"""
        try:
            response = requests.get(f"{mailhog_url}/api/v2/messages")
            if response.status_code == 200:
                messages = response.json()
                collected_emails = []
                
                for msg_data in messages.get('items', []):
                    # Tạo email object từ raw content
                    raw_content = msg_data.get('Raw', {}).get('Data', '')
                    if raw_content:
                        msg = email.message_from_string(raw_content)
                        collected_emails.append({
                            'source': 'mailhog',
                            'message_id': msg_data.get('ID'),
                            'message': msg,
                            'raw_content': raw_content.encode(),
                            'status': 'success'
                        })
                
                return collected_emails
            else:
                return [{'source': 'mailhog', 'error': f'HTTP {response.status_code}', 'status': 'error'}]
                
        except Exception as e:
            return [{'source': 'mailhog', 'error': str(e), 'status': 'error'}]
    
    def collect_from_directory(self, directory_path: str) -> List[Dict[str, Any]]:
        """Thu thập tất cả file trong thư mục (mọi đuôi)."""
        emails = []
        directory = Path(directory_path)
        
        if not directory.exists():
            return [{'source': 'directory', 'error': 'Directory not found', 'status': 'error'}]
        
        # Tìm tất cả files (bỏ qua thư mục)
        all_files = [p for p in directory.glob("**/*") if p.is_file()]
        
        for file_path in all_files:
            email_data = self.collect_from_file(str(file_path))
            emails.append(email_data)
        
        return emails
    
    def collect_batch(self, sources: List[Dict[str, str]]) -> List[Dict[str, Any]]:
        """Thu thập email từ nhiều nguồn"""
        all_emails = []
        
        for source in sources:
            source_type = source.get('type')
            source_path = source.get('path')
            
            if source_type == 'eml':
                email_data = self.collect_from_eml(source_path)
                all_emails.append(email_data)
            elif source_type == 'directory':
                emails = self.collect_from_directory(source_path)
                all_emails.extend(emails)
            elif source_type == 'mailhog':
                emails = self.collect_from_mailhog(source_path)
                all_emails.extend(emails)
        
        return all_emails

if __name__ == "__main__":
    # Test collector
    collector = EmailCollector()
    
    # Test với sample emails
    print("Testing EmailCollector...")
    test_sources = [
        {'type': 'directory', 'path': 'sample_emails/'}
    ]
    
    emails = collector.collect_batch(test_sources)
    print(f"Collected {len(emails)} emails")
    
    for email_data in emails:
        if email_data['status'] == 'success':
            print(f"✓ Collected: {email_data.get('file_path', 'Unknown')}")
        else:
            print(f"✗ Error: {email_data.get('error', 'Unknown error')}")
