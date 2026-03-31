"""
Advanced Analytics & Reporting
Thống kê, trends, và báo cáo
"""
import json
from typing import Dict, Any, List, Optional
from datetime import datetime, timedelta
from collections import defaultdict
import pandas as pd

class Analytics:
    """Advanced analytics và reporting"""
    
    def __init__(self):
        self.analysis_history = []
    
    def add_analysis(self, analysis_result: Dict[str, Any]):
        """Thêm analysis result vào history"""
        self.analysis_history.append(analysis_result)
    
    def get_statistics(self, days: int = 30) -> Dict[str, Any]:
        """Thống kê tổng quan"""
        cutoff_date = datetime.now() - timedelta(days=days)
        recent_analyses = [
            a for a in self.analysis_history
            if datetime.fromisoformat(a.get('timestamp', '')) > cutoff_date
        ]
        
        if not recent_analyses:
            return {'error': 'No data available'}
        
        stats = {
            'total_emails': len(recent_analyses),
            'by_threat_level': defaultdict(int),
            'by_status': defaultdict(int),
            'avg_processing_time': 0,
            'threat_trends': [],
            'top_domains': defaultdict(int),
            'top_senders': defaultdict(int)
        }
        
        total_time = 0
        for analysis in recent_analyses:
            # Threat level
            threat_level = analysis.get('final_assessment', {}).get('threat_level', 'UNKNOWN')
            stats['by_threat_level'][threat_level] += 1
            
            # Status
            status = analysis.get('status', 'unknown')
            stats['by_status'][status] += 1
            
            # Processing time
            processing_time = analysis.get('processing_time', 0)
            total_time += processing_time
            
            # Domains
            from_addr = analysis.get('headers', {}).get('from', '')
            if '@' in from_addr:
                domain = from_addr.split('@')[-1]
                stats['top_domains'][domain] += 1
                stats['top_senders'][from_addr] += 1
        
        stats['avg_processing_time'] = total_time / len(recent_analyses) if recent_analyses else 0
        stats['by_threat_level'] = dict(stats['by_threat_level'])
        stats['by_status'] = dict(stats['by_status'])
        
        # Top domains (top 10)
        stats['top_domains'] = dict(sorted(
            stats['top_domains'].items(),
            key=lambda x: x[1],
            reverse=True
        )[:10])
        
        # Top senders (top 10)
        stats['top_senders'] = dict(sorted(
            stats['top_senders'].items(),
            key=lambda x: x[1],
            reverse=True
        )[:10])
        
        return stats
    
    def get_trends(self, days: int = 30) -> Dict[str, Any]:
        """Trends theo thời gian"""
        cutoff_date = datetime.now() - timedelta(days=days)
        recent_analyses = [
            a for a in self.analysis_history
            if datetime.fromisoformat(a.get('timestamp', '')) > cutoff_date
        ]
        
        # Group by date
        daily_stats = defaultdict(lambda: defaultdict(int))
        
        for analysis in recent_analyses:
            timestamp = datetime.fromisoformat(analysis.get('timestamp', ''))
            date_key = timestamp.strftime('%Y-%m-%d')
            threat_level = analysis.get('final_assessment', {}).get('threat_level', 'UNKNOWN')
            daily_stats[date_key][threat_level] += 1
        
        # Convert to list for charting
        trends = []
        for date in sorted(daily_stats.keys()):
            trends.append({
                'date': date,
                'counts': dict(daily_stats[date])
            })
        
        return {
            'trends': trends,
            'period_days': days
        }
    
    def generate_report(self, days: int = 30, format: str = 'json') -> Dict[str, Any]:
        """Generate báo cáo"""
        stats = self.get_statistics(days)
        trends = self.get_trends(days)
        
        report = {
            'generated_at': datetime.now().isoformat(),
            'period_days': days,
            'statistics': stats,
            'trends': trends,
            'summary': {
                'total_emails': stats.get('total_emails', 0),
                'high_risk_count': stats.get('by_threat_level', {}).get('HIGH', 0) + 
                                 stats.get('by_threat_level', {}).get('CRITICAL', 0),
                'avg_processing_time': stats.get('avg_processing_time', 0)
            }
        }
        
        if format == 'json':
            return report
        elif format == 'csv':
            # Convert to CSV format
            return self._report_to_csv(report)
        else:
            return report
    
    def _report_to_csv(self, report: Dict[str, Any]) -> str:
        """Convert report to CSV"""
        # Simple CSV conversion
        lines = []
        lines.append("Report Generated," + report['generated_at'])
        lines.append("Period Days," + str(report['period_days']))
        lines.append("")
        lines.append("Summary")
        lines.append("Total Emails," + str(report['summary']['total_emails']))
        lines.append("High Risk Count," + str(report['summary']['high_risk_count']))
        lines.append("")
        lines.append("Threat Level Distribution")
        for level, count in report['statistics'].get('by_threat_level', {}).items():
            lines.append(f"{level},{count}")
        
        return "\n".join(lines)
    
    def export_to_file(self, filename: str, days: int = 30, format: str = 'json'):
        """Export report to file"""
        report = self.generate_report(days, format)
        
        if format == 'json':
            with open(filename, 'w', encoding='utf-8') as f:
                json.dump(report, f, indent=2, ensure_ascii=False)
        elif format == 'csv':
            with open(filename, 'w', encoding='utf-8') as f:
                f.write(self._report_to_csv(report))
        
        return {'success': True, 'filename': filename}

