"""
AI-Powered Phishing Campaign Detection
Phát hiện phishing campaigns sử dụng clustering và pattern recognition
"""
import numpy as np
from sklearn.cluster import DBSCAN
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.metrics.pairwise import cosine_similarity
from typing import Dict, Any, List, Optional
from datetime import datetime, timedelta
from collections import defaultdict
import hashlib

class CampaignDetector:
    """Phát hiện phishing campaigns"""
    
    def __init__(self, config: Dict[str, Any] = None):
        self.config = config or {}
        self.campaigns = []
        self.email_features = []
        self.vectorizer = TfidfVectorizer(max_features=100, stop_words='english')
        
    def detect_campaigns(self, analysis_results: List[Dict[str, Any]], 
                         time_window_hours: int = 24) -> Dict[str, Any]:
        """Phát hiện campaigns từ analysis results"""
        if len(analysis_results) < 2:
            return {'campaigns': [], 'total_emails': len(analysis_results)}
        
        # Filter emails trong time window
        cutoff_time = datetime.now() - timedelta(hours=time_window_hours)
        recent_emails = [
            r for r in analysis_results
            if datetime.fromisoformat(r.get('timestamp', '')) > cutoff_time
        ]
        
        if len(recent_emails) < 2:
            return {'campaigns': [], 'total_emails': len(recent_emails)}
        
        # Extract features for clustering
        features = self._extract_campaign_features(recent_emails)
        
        if len(features) < 2:
            return {'campaigns': [], 'total_emails': len(recent_emails)}
        
        # Clustering
        clusters = self._cluster_emails(features)
        
        # Identify campaigns
        campaigns = self._identify_campaigns(recent_emails, clusters)
        
        return {
            'campaigns': campaigns,
            'total_emails': len(recent_emails),
            'campaign_count': len(campaigns),
            'detected_at': datetime.now().isoformat()
        }
    
    def _extract_campaign_features(self, emails: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        """Trích xuất features để clustering"""
        features = []
        
        for email in emails:
            # Combine text features
            subject = email.get('headers', {}).get('subject', '')
            body_snippet = email.get('body_snippet', '')
            text = f"{subject} {body_snippet}".strip()
            
            # Extract patterns
            from_addr = email.get('headers', {}).get('from', '')
            domain = from_addr.split('@')[-1] if '@' in from_addr else ''
            
            # Threat level
            threat_level = email.get('final_assessment', {}).get('threat_level', 'LOW')
            
            feature = {
                'text': text,
                'domain': domain,
                'threat_level': threat_level,
                'timestamp': email.get('timestamp', ''),
                'email_id': email.get('email_path', '')
            }
            features.append(feature)
        
        return features
    
    def _cluster_emails(self, features: List[Dict[str, Any]]) -> List[int]:
        """Cluster emails sử dụng DBSCAN"""
        if len(features) < 2:
            return [0] * len(features)
        
        # Vectorize text
        texts = [f['text'] for f in features]
        
        try:
            vectors = self.vectorizer.fit_transform(texts).toarray()
            
            # Also use domain similarity
            domain_vectors = []
            for f in features:
                domain = f.get('domain', '')
                # Simple domain encoding
                domain_hash = int(hashlib.md5(domain.encode()).hexdigest()[:8], 16) % 1000
                domain_vectors.append([domain_hash])
            
            # Combine features
            combined_vectors = np.hstack([vectors, np.array(domain_vectors)])
            
            # DBSCAN clustering
            clustering = DBSCAN(eps=0.5, min_samples=2, metric='cosine')
            clusters = clustering.fit_predict(combined_vectors)
            
            return clusters.tolist()
        except:
            # Fallback: simple grouping by domain
            domain_groups = {}
            for i, f in enumerate(features):
                domain = f.get('domain', 'unknown')
                if domain not in domain_groups:
                    domain_groups[domain] = []
                domain_groups[domain].append(i)
            
            clusters = [0] * len(features)
            cluster_id = 0
            for domain, indices in domain_groups.items():
                if len(indices) > 1:  # Only cluster if multiple emails
                    for idx in indices:
                        clusters[idx] = cluster_id
                    cluster_id += 1
            
            return clusters
    
    def _identify_campaigns(self, emails: List[Dict[str, Any]], 
                           clusters: List[int]) -> List[Dict[str, Any]]:
        """Xác định campaigns từ clusters"""
        campaign_map = defaultdict(list)
        
        for i, cluster_id in enumerate(clusters):
            if cluster_id >= 0:  # DBSCAN uses -1 for noise
                campaign_map[cluster_id].append(i)
        
        campaigns = []
        for cluster_id, email_indices in campaign_map.items():
            if len(email_indices) >= 2:  # Campaign needs at least 2 emails
                campaign_emails = [emails[i] for i in email_indices]
                
                # Calculate campaign stats
                threat_levels = [e.get('final_assessment', {}).get('threat_level', 'LOW') 
                                for e in campaign_emails]
                most_common_threat = max(set(threat_levels), key=threat_levels.count)
                
                # Extract common patterns
                domains = set()
                subjects = []
                for e in campaign_emails:
                    from_addr = e.get('headers', {}).get('from', '')
                    if '@' in from_addr:
                        domains.add(from_addr.split('@')[-1])
                    subjects.append(e.get('headers', {}).get('subject', ''))
                
                campaign = {
                    'campaign_id': f"campaign_{cluster_id}_{datetime.now().strftime('%Y%m%d')}",
                    'email_count': len(campaign_emails),
                    'threat_level': most_common_threat,
                    'domains': list(domains),
                    'sample_subjects': subjects[:5],  # First 5 subjects
                    'first_seen': min([e.get('timestamp', '') for e in campaign_emails]),
                    'last_seen': max([e.get('timestamp', '') for e in campaign_emails]),
                    'email_ids': [e.get('email_path', '') for e in campaign_emails],
                    'detected_at': datetime.now().isoformat()
                }
                campaigns.append(campaign)
        
        return campaigns
    
    def get_campaign_timeline(self, campaign_id: str, 
                            analysis_results: List[Dict[str, Any]]) -> Dict[str, Any]:
        """Lấy timeline của campaign"""
        # Find campaign
        campaign = None
        for c in self.campaigns:
            if c.get('campaign_id') == campaign_id:
                campaign = c
                break
        
        if not campaign:
            return {'error': 'Campaign not found'}
        
        # Get emails in campaign
        email_ids = campaign.get('email_ids', [])
        campaign_emails = [
            r for r in analysis_results
            if r.get('email_path', '') in email_ids
        ]
        
        # Sort by timestamp
        campaign_emails.sort(key=lambda x: x.get('timestamp', ''))
        
        return {
            'campaign_id': campaign_id,
            'timeline': [
                {
                    'timestamp': e.get('timestamp', ''),
                    'email_id': e.get('email_path', ''),
                    'threat_level': e.get('final_assessment', {}).get('threat_level', 'UNKNOWN')
                }
                for e in campaign_emails
            ],
            'total_emails': len(campaign_emails)
        }

