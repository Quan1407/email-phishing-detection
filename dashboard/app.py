from flask import Flask, render_template, request, jsonify, flash, redirect, url_for
import json
import os
import sys
from datetime import datetime
from pathlib import Path
from typing import Dict, Any
import plotly.graph_objects as go
import plotly.utils
from werkzeug.utils import secure_filename
import numpy as np
import threading
import time
import requests
import csv

# Add parent directory to path để import modules
sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from pipeline import EmailSecurityPipeline
# Import extended pipeline với tất cả tính năng mới
try:
    from pipeline_extended import ExtendedEmailSecurityPipeline
    USE_EXTENDED_PIPELINE = True
except ImportError:
    USE_EXTENDED_PIPELINE = False
    print("⚠️ Extended pipeline not available, using basic pipeline")

app = Flask(__name__)
app.secret_key = 'email_security_dashboard_secret_key_2023'
app.config['UPLOAD_FOLDER'] = 'uploads'
app.config['MAX_CONTENT_LENGTH'] = 16 * 1024 * 1024  # 16MB max file size

# Ensure upload directory exists
os.makedirs(app.config['UPLOAD_FOLDER'], exist_ok=True)

# Initialize pipeline (extended nếu có)
if USE_EXTENDED_PIPELINE:
    pipeline = ExtendedEmailSecurityPipeline()
    print("✅ Using Extended Pipeline with all new features")
else:
    pipeline = EmailSecurityPipeline()
    print("⚠️ Using Basic Pipeline")

# Global variables to store analysis results
current_results = {}
analysis_history = []
notification_queue = []  # Store notifications
mailhog_monitoring = False
monitoring_thread = None
whitelist = set()
blacklist = set()
training_results = {}  # Store training results

@app.route('/')
def index():
    """Dashboard home page"""    
    return render_template('index.html', 
                         current_results=current_results,
                         total_analyses=len(analysis_history))

@app.route('/upload', methods=['POST'])
def upload_email():
    """Upload và phân tích email file hoặc thư mục"""
    global current_results, analysis_history
    
    # Check for folder upload first
    if 'folder_files' in request.files:
        folder_files = request.files.getlist('folder_files')
        if folder_files and folder_files[0].filename:
            # Chấp nhận mọi loại file, không phân biệt đuôi
            all_files = [f for f in folder_files if f.filename]
            if not all_files:
                flash('Không tìm thấy file trong thư mục', 'error')
                return redirect(url_for('index'))
            
            try:
                # Create temporary directory for batch processing
                timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
                temp_dir = os.path.join(app.config['UPLOAD_FOLDER'], f"batch_{timestamp}")
                os.makedirs(temp_dir, exist_ok=True)
                
                # Save all files (mọi loại file)
                saved_files = []
                for file in all_files:
                    try:
                        # Giữ nguyên cấu trúc thư mục nếu có
                        filename = file.filename
                        # Xử lý path an toàn
                        if '/' in filename or '\\' in filename:
                            path_parts = filename.replace('\\', '/').split('/')
                            subdir = os.path.join(temp_dir, *path_parts[:-1])
                            os.makedirs(subdir, exist_ok=True)
                            safe_filename = secure_filename(path_parts[-1])
                            filepath = os.path.join(subdir, safe_filename)
                        else:
                            safe_filename = secure_filename(filename)
                            filepath = os.path.join(temp_dir, safe_filename)
                        
                        file.save(filepath)
                        saved_files.append(filepath)
                    except Exception as e:
                        print(f"Error saving file {filename}: {str(e)}")
                        continue
                
                if not saved_files:
                    flash('Không thể lưu file từ thư mục', 'error')
                    import shutil
                    shutil.rmtree(temp_dir, ignore_errors=True)
                    return redirect(url_for('index'))
                
                # Run batch analysis (sẽ tự động tìm file .eml hoặc thử parse mọi file)
                results = pipeline.batch_analyze(temp_dir)
                
                # Store results globally
                current_results = results
                for result in results.get('individual_results', []):
                    analysis_history.append(result)
                
                # Clean up
                import shutil
                shutil.rmtree(temp_dir, ignore_errors=True)
                
                flash(f'Đã phân tích {len(saved_files)} file từ thư mục!', 'success')
                return redirect(url_for('batch_results'))
                
            except Exception as e:
                flash(f'Lỗi khi phân tích thư mục: {str(e)}', 'error')
                # Clean up
                import shutil
                if os.path.exists(temp_dir):
                    shutil.rmtree(temp_dir, ignore_errors=True)
                return redirect(url_for('index'))
    
    # Single file upload
    if 'email_file' not in request.files:
        flash('Không có file được chọn')
        return redirect(request.url)
    
    file = request.files['email_file']
    if file.filename == '':
        flash('Không có file được chọn')
        return redirect(request.url)
    
    # Chấp nhận mọi loại file
    if file and file.filename:
        filename = secure_filename(file.filename)
        # Add timestamp to prevent conflicts
        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        filename = f"{timestamp}_{filename}"
        filepath = os.path.join(app.config['UPLOAD_FOLDER'], filename)
        file.save(filepath)
        
        try:
            # Analyze the uploaded file (thử parse như email)
            results = pipeline.analyze_email(filepath)
            
            # Store results globally
            current_results = results
            analysis_history.append(results)
            
            # Clean up uploaded file
            os.remove(filepath)
            
            flash('File đã được phân tích thành công!', 'success')
            return redirect(url_for('analysis_results'))
            
        except Exception as e:
            flash(f'Lỗi khi phân tích file: {str(e)}', 'error')
            # Clean up uploaded file
            if os.path.exists(filepath):
                os.remove(filepath)
            return redirect(url_for('index'))
    
    flash('Không có file được chọn', 'error')
    return redirect(url_for('index'))

@app.route('/demo')
def demo_analysis():
    """Chạy demo với sample emails"""
    try:
        sample_dir = "sample_emails"
        if not os.path.exists(sample_dir):
            flash(f'Thư mục sample emails không tồn tại: {sample_dir}', 'error')
            return redirect(url_for('index'))
        
        # Run batch analysis
        results = pipeline.batch_analyze(sample_dir)
        
        # Store results
        global current_results, analysis_history
        current_results = results
        
        # Add individual results to history  
        for result in results['individual_results']:
            analysis_history.append(result)
        
        flash('Demo analysis hoàn tất!', 'success')
        return redirect(url_for('batch_results'))
        
    except Exception as e:
        flash(f'Lỗi khi chạy demo: {str(e)}', 'error')
        return redirect(url_for('index'))

@app.route('/results')
def analysis_results():
    """Hiển thị kết quả phân tích đơn lẻ"""
    global current_results
    if not current_results:
        flash('Chưa có kết quả phân tích nào', 'warning')
        return redirect(url_for('index'))
    
    # Prepare data for visualization
    chart_data = prepare_single_analysis_charts(current_results)
    
    return render_template('results.html', 
                         results=current_results,
                         chart_data=chart_data)

def _clean_for_json(obj, seen=None):
    """Recursively clean object for JSON serialization, handling numpy types"""
    if seen is None:
        seen = set()
    
    # Handle circular reference
    obj_id = id(obj)
    if obj_id in seen:
        return None
    
    # Handle basic types
    if isinstance(obj, (str, int, float, bool, type(None))):
        return obj
    
    # Handle numpy types
    if isinstance(obj, (np.floating, np.integer, np.bool_)):
        return float(obj.item()) if hasattr(obj, 'item') else float(obj)
    
    # Handle numpy float32, float64, etc.
    if hasattr(obj, 'dtype') and 'float' in str(obj.dtype):
        return float(obj)
    if hasattr(obj, 'dtype') and 'int' in str(obj.dtype):
        return int(obj)
    
    # Handle datetime
    if isinstance(obj, datetime):
        return obj.isoformat()
    
    # Handle dict
    if isinstance(obj, dict):
        seen.add(obj_id)
        try:
            return {k: _clean_for_json(v, seen) for k, v in obj.items()}
        finally:
            seen.discard(obj_id)
    
    # Handle list/tuple
    if isinstance(obj, (list, tuple)):
        seen.add(obj_id)
        try:
            return [_clean_for_json(item, seen) for item in obj]
        finally:
            seen.discard(obj_id)
    
    # Handle set
    if isinstance(obj, set):
        seen.add(obj_id)
        try:
            return list(_clean_for_json(item, seen) for item in obj)
        finally:
            seen.discard(obj_id)
    
    # For other types, try to convert to dict or string
    try:
        if hasattr(obj, '__dict__'):
            seen.add(obj_id)
            try:
                return _clean_for_json(obj.__dict__, seen)
            finally:
                seen.discard(obj_id)
    except:
        pass
    
    # Final fallback: convert to string
    return str(obj)

@app.route('/batch_results')
def batch_results():
    """Hiển thị kết quả batch analysis"""
    global current_results
    if not current_results or 'summary' not in current_results:
        flash('Chưa có kết quả batch analysis', 'warning')
        return redirect(url_for('index'))
    
    # Clean results for JSON serialization
    cleaned_results = _clean_for_json(current_results)
    
    # Prepare data for visualization
    chart_data = prepare_batch_analysis_charts(current_results)
    
    return render_template('batch_results.html',
                         results=cleaned_results,
                         chart_data=chart_data)

@app.route('/upload_folder')
def upload_folder_page():
    """Trang riêng để upload thư mục"""
    return render_template('upload_folder.html')

@app.route('/history')
def analysis_history_page():
    """Hiển thị lịch sử phân tích"""
    recent = analysis_history[-50:]
    
    # Clean data before serialization (using the global function)
    cleaned_history = _clean_for_json(recent)
    
    try:
        history_json = json.dumps(cleaned_history, ensure_ascii=False, indent=2)
    except Exception as e:
        # If still fails, create minimal safe version
        safe_history = []
        for item in recent:
            safe_item = {
                'email_path': item.get('email_path', ''),
                'timestamp': item.get('timestamp', ''),
                'status': item.get('status', ''),
                'final_assessment': {
                    'threat_level': item.get('final_assessment', {}).get('threat_level', 'UNKNOWN'),
                    'confidence_score': item.get('final_assessment', {}).get('confidence_score', 0)
                },
                'headers': item.get('headers', {}),
                'body_snippet': item.get('body_snippet', '')[:200] if item.get('body_snippet') else '',
                'processing_time': item.get('processing_time', 0)
            }
            safe_history.append(safe_item)
        history_json = json.dumps(safe_history, ensure_ascii=False, indent=2)
    
    return render_template('history.html', 
                         history=recent,
                         history_json=history_json)  # Show last 50 analyses

@app.route('/api/history/clear', methods=['POST'])
def clear_history():
    """Xóa toàn bộ lịch sử phân tích"""
    global analysis_history
    try:
        analysis_history.clear()
        return jsonify({'success': True, 'message': 'Đã xóa toàn bộ lịch sử phân tích'})
    except Exception as e:
        return jsonify({'success': False, 'message': f'Lỗi khi xóa lịch sử: {str(e)}'}), 500

@app.route('/api/analyze', methods=['POST'])
def api_analyze():
    """API endpoint for email analysis"""
    try:
        data = request.get_json()
        
        if 'email_content' not in data:
            return jsonify({'error': 'Missing email_content'}), 400
        
        # Save content to temporary file
        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        temp_file = f"temp_email_{timestamp}.eml"
        
        with open(temp_file, 'w', encoding='utf-8') as f:
            f.write(data['email_content'])
        
        # Analyze
        results = pipeline.analyze_email(temp_file)
        
        # Clean up
        os.remove(temp_file)
        
        return jsonify(results)
        
    except Exception as e:
        return jsonify({'error': str(e)}), 500

@app.route('/api/stats')
def api_stats():
    """API endpoint for statistics"""
    stats = {
        'total_analyses': len(analysis_history),
        'threat_distribution': get_threat_distribution(),
        'recent_analyses': len([a for a in analysis_history if 
                              (datetime.now() - datetime.fromisoformat(a.get('timestamp', '1900-01-01T00:00:00'))).days < 7])
    }
    return jsonify(stats)

## CSV export removed per user request

@app.route('/api/whitelist', methods=['GET', 'POST', 'DELETE'])
def api_whitelist():
    """Manage whitelist domains/emails"""
    global whitelist
    if request.method == 'GET':
        return jsonify(sorted(list(whitelist)))
    data = request.get_json() or {}
    value = (data.get('value') or '').strip().lower()
    if not value:
        return jsonify({'error': 'value required'}), 400
    if request.method == 'POST':
        whitelist.add(value)
        return jsonify({'status': 'added'})
    if request.method == 'DELETE':
        whitelist.discard(value)
        return jsonify({'status': 'deleted'})

@app.route('/api/blacklist', methods=['GET', 'POST', 'DELETE'])
def api_blacklist():
    """Manage blacklist domains/emails"""
    global blacklist
    if request.method == 'GET':
        return jsonify(sorted(list(blacklist)))
    data = request.get_json() or {}
    value = (data.get('value') or '').strip().lower()
    if not value:
        return jsonify({'error': 'value required'}), 400
    if request.method == 'POST':
        blacklist.add(value)
        return jsonify({'status': 'added'})
    if request.method == 'DELETE':
        blacklist.discard(value)
        return jsonify({'status': 'deleted'})

@app.route('/api/notifications')
def api_notifications():
    """API endpoint for notifications"""
    global notification_queue
    notifications = notification_queue.copy()
    notification_queue.clear()  # Clear after reading
    return jsonify(notifications)

@app.route('/api/feedback', methods=['POST'])
def api_feedback():
    """Record misclassification feedback"""
    data = request.get_json() or {}
    feedback_item = {
        'type': 'feedback',
        'timestamp': datetime.now().isoformat(),
        'email_path': data.get('email_path', ''),
        'expected_label': data.get('expected_label', ''),
        'notes': data.get('notes', '')
    }
    analysis_history.append(feedback_item)
    return jsonify({'status': 'received'})

@app.route('/api/mailhog/start', methods=['POST'])
def start_mailhog_monitoring():
    """Start MailHog monitoring"""
    global mailhog_monitoring, monitoring_thread
    
    if not mailhog_monitoring:
        mailhog_monitoring = True
        monitoring_thread = threading.Thread(target=monitor_mailhog, daemon=True)
        monitoring_thread.start()
        return jsonify({'status': 'started', 'message': 'MailHog monitoring started'})
    return jsonify({'status': 'already_running'})

@app.route('/api/mailhog/stop', methods=['POST'])
def stop_mailhog_monitoring():
    """Stop MailHog monitoring"""
    global mailhog_monitoring
    mailhog_monitoring = False
    return jsonify({'status': 'stopped', 'message': 'MailHog monitoring stopped'})

@app.route('/api/mailhog/status')
def mailhog_status():
    """Get MailHog monitoring status"""
    return jsonify({
        'monitoring': mailhog_monitoring,
        'total_processed': len(analysis_history)
    })

def monitor_mailhog(mailhog_url="http://localhost:8025", check_interval=5):
    """Monitor MailHog for new emails and auto-analyze"""
    global mailhog_monitoring, notification_queue
    
    processed_ids = set()
    
    while mailhog_monitoring:
        try:
            # Get messages from MailHog
            response = requests.get(f"{mailhog_url}/api/v2/messages", timeout=10)
            if response.status_code == 200:
                messages = response.json()
                
                for msg_data in messages.get('items', []):
                    msg_id = msg_data.get('ID')
                    if msg_id and msg_id not in processed_ids:
                        try:
                            # Parse email from MailHog
                            raw_content = msg_data.get('Raw', {}).get('Data', '')
                            if raw_content:
                                import email as email_lib
                                msg = email_lib.message_from_string(raw_content)
                                
                                # Analyze email
                                email_data = {
                                    'source': 'mailhog',
                                    'message_id': msg_id,
                                    'message': msg,
                                    'raw_content': raw_content.encode(),
                                    'status': 'success'
                                }
                                
                                result = pipeline.analyze_single_email_data(email_data)
                                
                                # Add to history
                                analysis_history.append(result)
                                
                                # Check if spam/phishing
                                threat_level = result.get('final_assessment', {}).get('threat_level', 'LOW')
                                prediction = result.get('ml_analysis', {}).get('prediction', '')
                                
                                if threat_level in ['HIGH', 'CRITICAL'] or prediction in ['spam', 'phishing']:
                                    notification_queue.append({
                                        'type': 'spam_detected',
                                        'message': '📧 Email spam/phishing được phát hiện',
                                        'timestamp': datetime.now().isoformat(),
                                        'email_subject': result.get('headers', {}).get('subject', 'No subject'),
                                        'threat_level': threat_level
                                    })
                                else:
                                    # Legitimate email
                                    notification_queue.append({
                                        'type': 'ham_received',
                                        'message': f'✅ Email hợp lệ đã được nhận',
                                        'timestamp': datetime.now().isoformat(),
                                        'email_subject': result.get('headers', {}).get('subject', 'No subject'),
                                        'threat_level': threat_level
                                    })
                                
                                processed_ids.add(msg_id)
                                
                        except Exception as e:
                            print(f"Error processing MailHog email {msg_id}: {str(e)}")
                            
        except Exception as e:
            print(f"MailHog monitoring error: {str(e)}")
            
        time.sleep(check_interval)

def allowed_file(filename):
    """Chấp nhận mọi file (dashboard sẽ cố gắng parse như email)."""
    return True

def prepare_single_analysis_charts(results):
    """Chuẩn bị data cho charts của single analysis"""
    chart_data = {}
    
    # Rule analysis pie chart
    rule_analysis = results.get('rule_analysis', {})
    if rule_analysis:
        rule_categories = rule_analysis.get('rule_categories', {})
        categories = []
        counts = []
        
        for category, rules in rule_categories.items():
            if rules:
                categories.append(category.replace('_', ' ').title())
                counts.append(len(rules))
        
        if categories:
            fig = go.Figure(data=[go.Pie(labels=categories, values=counts, 
                                       title="Rules Triggered by Category")])
            chart_data['rule_pie'] = json.dumps(fig, cls=plotly.utils.PlotlyJSONEncoder)
    
    # Threat score gauge
    final_assessment = results.get('final_assessment', {})
    confidence_score = final_assessment.get('confidence_score', 0)
    
    fig = go.Figure(go.Indicator(
        mode = "gauge+number+delta",
        value = confidence_score,
        domain = {'x': [0, 1], 'y': [0, 1]},
        title = {'text': "Threat Score"},
        delta = {'reference': 50},
        gauge = {
            'axis': {'range': [None, 100]},
            'bar': {'color': "darkblue"},
            'steps': [
                {'range': [0, 25], 'color': "lightgray"},
                {'range': [25, 50], 'color': "yellow"},
                {'range': [50, 75], 'color': "orange"},
                {'range': [75, 100], 'color': "red"}],
            'threshold': {
                'line': {'color': "red", 'width': 4},
                'thickness': 0.75,
                'value': 90}}))
    
    chart_data['threat_gauge'] = json.dumps(fig, cls=plotly.utils.PlotlyJSONEncoder)
    
    return chart_data

def prepare_batch_analysis_charts(results):
    """Chuẩn bị data cho charts của batch analysis"""
    chart_data = {}
    
    # Threat distribution
    summary = results.get('summary', {})
    threat_dist = summary.get('threat_distribution', {})
    
    if threat_dist:
        levels = list(threat_dist.keys())
        counts = list(threat_dist.values())
        
        colors = {
            'LOW': 'green',
            'MEDIUM': 'yellow', 
            'HIGH': 'orange',
            'CRITICAL': 'red'
        }
        
        bar_colors = [colors.get(level, 'gray') for level in levels]
        
        fig = go.Figure(data=[go.Bar(x=levels, y=counts, 
                                   marker_color=bar_colors)])
        fig.update_layout(
            title="Threat Level Distribution",
            template='plotly_dark',
            height=400
        )
        chart_data['threat_distribution'] = json.dumps(fig, cls=plotly.utils.PlotlyJSONEncoder)
    
    # Processing time analysis
    individual_results = results.get('individual_results', [])
    processing_times = [r.get('processing_time', 0) for r in individual_results 
                       if r.get('status') == 'success']
    
    if processing_times:
        fig = go.Figure(data=[go.Histogram(x=processing_times)])
        fig.update_layout(
            title="Processing Time Distribution (seconds)",
            template='plotly_dark',
            height=400
        )
        chart_data['processing_times'] = json.dumps(fig, cls=plotly.utils.PlotlyJSONEncoder)
    
    return chart_data

def get_threat_distribution():
    """Lấy threat distribution từ analysis history"""
    distribution = {'LOW': 0, 'MEDIUM': 0, 'HIGH': 0, 'CRITICAL': 0}
    
    for analysis in analysis_history:
        if analysis.get('status') == 'success':
            threat_level = analysis.get('final_assessment', {}).get('threat_level', 'LOW')
            if threat_level in distribution:
                distribution[threat_level] += 1
    
    return distribution

# Training routes removed per user request

def prepare_training_charts(train_results: Dict[str, Any]) -> Dict[str, str]:
    """Chuẩn bị data cho charts của training results"""
    chart_data = {}
    training_results_data = train_results.get('training_results', {})
    
    if not training_results_data:
        return chart_data
    
    # 1. Model Comparison Chart (Accuracy, Precision, Recall, F1)
    models = list(training_results_data.keys())
    metrics = ['accuracy', 'precision', 'recall', 'f1']
    
    fig = go.Figure()
    for metric in metrics:
        values = [training_results_data[model].get(metric, 0) for model in models]
        fig.add_trace(go.Bar(
            name=metric.capitalize(),
            x=models,
            y=values,
            text=[f'{v:.3f}' for v in values],
            textposition='auto'
        ))
    
    fig.update_layout(
        title='Model Performance Comparison',
        xaxis_title='Models',
        yaxis_title='Score',
        barmode='group',
        template='plotly_dark',
        height=500
    )
    chart_data['model_comparison'] = json.dumps(fig, cls=plotly.utils.PlotlyJSONEncoder)
    
    # 2. F1 Score Bar Chart
    f1_scores = [training_results_data[model].get('f1', 0) for model in models]
    colors = ['#6366f1' if score == max(f1_scores) else '#8b5cf6' for score in f1_scores]
    
    fig = go.Figure(data=[go.Bar(
        x=models,
        y=f1_scores,
        marker_color=colors,
        text=[f'{score:.4f}' for score in f1_scores],
        textposition='auto'
    )])
    fig.update_layout(
        title='F1 Score by Model',
        xaxis_title='Model',
        yaxis_title='F1 Score',
        template='plotly_dark',
        height=400
    )
    chart_data['f1_scores'] = json.dumps(fig, cls=plotly.utils.PlotlyJSONEncoder)
    
    # 3. Metrics Radar Chart
    best_model = train_results.get('best_model', models[0])
    best_metrics = training_results_data.get(best_model, {})
    
    metrics_list = ['accuracy', 'precision', 'recall', 'f1']
    values = [best_metrics.get(m, 0) for m in metrics_list]
    
    fig = go.Figure(data=go.Scatterpolar(
        r=values + [values[0]],  # Close the loop
        theta=metrics_list + [metrics_list[0]],
        fill='toself',
        name=best_model
    ))
    fig.update_layout(
        polar=dict(
            radialaxis=dict(
                visible=True,
                range=[0, 1]
            )),
        showlegend=True,
        title=f'Performance Metrics - {best_model}',
        template='plotly_dark',
        height=500
    )
    chart_data['radar_chart'] = json.dumps(fig, cls=plotly.utils.PlotlyJSONEncoder)
    
    # 4. Cross-Validation Scores
    cv_means = [training_results_data[model].get('cv_f1_mean', 0) for model in models]
    cv_stds = [training_results_data[model].get('cv_f1_std', 0) for model in models]
    
    fig = go.Figure()
    fig.add_trace(go.Bar(
        x=models,
        y=cv_means,
        error_y=dict(type='data', array=cv_stds),
        name='CV F1 Score',
        marker_color='#10b981'
    ))
    fig.update_layout(
        title='Cross-Validation F1 Scores (with std dev)',
        xaxis_title='Model',
        yaxis_title='CV F1 Score',
        template='plotly_dark',
        height=400
    )
    chart_data['cv_scores'] = json.dumps(fig, cls=plotly.utils.PlotlyJSONEncoder)
    
    return chart_data

if __name__ == '__main__':
    print("🌐 Starting Email Phishing Detection Dashboard...")
    print("📱 Access dashboard at: http://localhost:5000")
    print("🛠️ Available endpoints:")
    print("   GET  /                  - Main dashboard")
    print("   POST /upload            - Upload email/folder for analysis")
    print("   GET  /demo              - Run demo analysis")
    print("   GET  /results           - View single analysis results") 
    print("   GET  /batch_results     - View batch analysis results") 
    print("   GET  /history           - View analysis history")
    print("   POST /api/analyze       - API endpoint for analysis")
    print("   GET  /api/stats         - API endpoint for statistics")
    
    app.run(debug=True, host='0.0.0.0', port=5000)
