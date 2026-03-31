#!/usr/bin/env python3
"""
Email Phishing Detection System - Main Entry Point
Hệ thống phát hiện email phishing/spam sử dụng AI và Rule-based Engine

Usage:
    python main.py --demo                           # Chạy demo với sample emails  
    python main.py --email sample.eml              # Phân tích email đơn lẻ
    python main.py --batch sample_emails/          # Phân tích batch emails
    python main.py --dashboard                      # Khởi động web dashboard
    python main.py --help                          # Hiển thị help
"""

import os
import sys
import argparse
import json
from pathlib import Path

# Add current directory to Python path
sys.path.append(os.path.dirname(os.path.abspath(__file__)))

from pipeline import EmailSecurityPipeline

def print_banner():
    """In banner của hệ thống"""
    banner = """
╔══════════════════════════════════════════════════════════════╗
║                EMAIL PHISHING DETECTION SYSTEM                ║
║                                                              ║
║  🛡️  AI-Powered Email Security Analysis                      ║
║  🔍  Phishing & Spam Detection                              ║
║  ⚖️   Rule-based + Machine Learning                          ║
║                                                              ║
║  Tính năng:                                                  ║
║  • SPF/DKIM/DMARC validation                                ║
║  • URL analysis & domain reputation                         ║
║  • Content analysis với TF-IDF                              ║
║  • ML Classification (LogReg, SVM, XGBoost)                 ║
║  • Web Dashboard với Plotly charts                          ║
║                                                              ║
╚══════════════════════════════════════════════════════════════╝
    """
    print(banner)

def print_demo_results(results):
    """In kết quả demo một cách đẹp mắt"""
    if not results:
        print("❌ Không có kết quả demo")
        return
    
    summary = results.get('summary', {})
    individual_results = results.get('individual_results', [])
    
    print("\n" + "="*60)
    print("📊 KẾT QUẢ DEMO PHÂN TÍCH EMAIL")
    print("="*60)
    
    # Summary statistics
    print(f"📧 Tổng số emails phân tích: {summary.get('total_emails', 0)}")
    print(f"✅ Phân tích thành công: {summary.get('successful_analyses', 0)}")
    print(f"❌ Phân tích thất bại: {summary.get('failed_analyses', 0)}")
    print(f"🚨 Emails nguy hiểm: {summary.get('high_risk_emails', 0)}")
    
    # Threat distribution
    print("\n🎯 PHÂN BỐ MỨC ĐỘ NGUY HIỂM:")
    threat_dist = summary.get('threat_distribution', {})
    for level, count in threat_dist.items():
        emoji = {"LOW": "🟢", "MEDIUM": "🟡", "HIGH": "🟠", "CRITICAL": "🔴"}.get(level, "⚪")
        print(f"   {emoji} {level}: {count} email(s)")
    
    # Individual results
    print(f"\n📋 CHI TIẾT TỪNG EMAIL:")
    print("-" * 60)
    
    for result in individual_results:
        if result.get('status') == 'success':
            assessment = result.get('final_assessment', {})
            threat_level = assessment.get('threat_level', 'UNKNOWN')
            confidence = assessment.get('confidence_score', 0)
            
            # Threat level emoji
            threat_emoji = {
                "LOW": "🟢", "MEDIUM": "🟡", 
                "HIGH": "🟠", "CRITICAL": "🔴"
            }.get(threat_level, "⚪")
            
            email_name = Path(result.get('email_path', 'unknown')).name
            processing_time = result.get('processing_time', 0)
            
            print(f"{threat_emoji} {email_name}")
            print(f"   Mức độ nguy hiểm: {threat_level} ({confidence}%)")
            print(f"   Thời gian xử lý: {processing_time}s")
            
            # Risk factors
            risk_factors = assessment.get('risk_factors', [])
            if risk_factors:
                print(f"   ⚠️  Yếu tố rủi ro: {len(risk_factors)} yếu tố")
                for factor in risk_factors[:2]:  # Show first 2 factors
                    print(f"      • {factor}")
                if len(risk_factors) > 2:
                    print(f"      • ... và {len(risk_factors) - 2} yếu tố khác")
            
            # Recommendations
            recommendations = assessment.get('recommendations', [])
            if recommendations:
                print(f"   💡 Khuyến nghị: {recommendations[0]}")
            
            print()
        else:
            email_name = Path(result.get('email_path', 'unknown')).name
            error = result.get('error', 'Unknown error')
            print(f"❌ {email_name}: {error}")
            print()
    
    print("="*60)
    print("🚀 Demo hoàn tất! Truy cập dashboard để xem chi tiết:")
    print("   python main.py --dashboard")
    print("   Hoặc: http://localhost:5000")
    print("="*60)

def demo_mode():
    """Chạy demo với sample emails"""
    print("🎭 Chạy demo với sample emails...")
    
    # Check if sample emails exist
    sample_dir = Path("sample_emails")
    if not sample_dir.exists():
        print(f"❌ Thư mục sample emails không tồn tại: {sample_dir}")
        print("   Hãy đảm bảo các file sample email đã được tạo.")
        return False
    
    # Count sample files
    sample_files = list(sample_dir.glob("*.eml"))
    if not sample_files:
        print(f"❌ Không tìm thấy file .eml nào trong {sample_dir}")
        return False
    
    print(f"📁 Tìm thấy {len(sample_files)} sample emails:")
    for file in sample_files:
        print(f"   📧 {file.name}")
    
    # Initialize pipeline and run analysis
    try:
        pipeline = EmailSecurityPipeline()
        results = pipeline.batch_analyze(str(sample_dir))
        
        # Print results
        print_demo_results(results)
        
        # Save results
        output_file = "demo_results.json"
        pipeline.save_results(results, output_file)
        
        return True
        
    except Exception as e:
        print(f"❌ Lỗi khi chạy demo: {str(e)}")
        return False

def analyze_single_email(email_path):
    """Phân tích email đơn lẻ"""
    if not Path(email_path).exists():
        print(f"❌ File không tồn tại: {email_path}")
        return False
    
    print(f"🔍 Phân tích email: {email_path}")
    
    try:
        pipeline = EmailSecurityPipeline()
        result = pipeline.analyze_email(email_path)
        
        if result.get('status') == 'success':
            assessment = result.get('final_assessment', {})
            
            print("\n" + "="*50)
            print("📊 KẾT QUẢ PHÂN TÍCH")
            print("="*50)
            
            # Basic info
            threat_level = assessment.get('threat_level', 'UNKNOWN')
            confidence = assessment.get('confidence_score', 0)
            processing_time = result.get('processing_time', 0)
            
            threat_emoji = {
                "LOW": "🟢", "MEDIUM": "🟡", 
                "HIGH": "🟠", "CRITICAL": "🔴"
            }.get(threat_level, "⚪")
            
            print(f"{threat_emoji} Mức độ nguy hiểm: {threat_level}")
            print(f"📊 Độ tin cậy: {confidence}%")
            print(f"⏱️  Thời gian xử lý: {processing_time}s")
            
            # Risk factors
            risk_factors = assessment.get('risk_factors', [])
            if risk_factors:
                print(f"\n⚠️  YẾU TỐ RỦI RO ({len(risk_factors)}):")
                for i, factor in enumerate(risk_factors, 1):
                    print(f"   {i}. {factor}")
            
            # Recommendations  
            recommendations = assessment.get('recommendations', [])
            if recommendations:
                print(f"\n💡 KHUYẾN NGHỊ ({len(recommendations)}):")
                for i, rec in enumerate(recommendations, 1):
                    print(f"   {i}. {rec}")
            
            # Rule analysis
            rule_analysis = result.get('rule_analysis', {})
            if rule_analysis.get('triggered_rules'):
                print(f"\n⚖️  RULES VI PHẠM ({len(rule_analysis['triggered_rules'])}):")
                for rule in rule_analysis['triggered_rules'][:5]:  # Show first 5
                    severity = rule.get('severity', 'LOW')
                    name = rule.get('name', 'Unknown').replace('_', ' ').title()
                    print(f"   • {name} ({severity})")
            
            # ML analysis
            ml_analysis = result.get('ml_analysis', {})
            if ml_analysis:
                print(f"\n🤖 MACHINE LEARNING:")
                print(f"   Model: {ml_analysis.get('model', 'Unknown')}")
                print(f"   Dự đoán: {ml_analysis.get('prediction', 'Unknown')}")
                if ml_analysis.get('confidence'):
                    print(f"   Confidence: {ml_analysis['confidence']:.3f}")
            
            print("="*50)
            
        else:
            print(f"❌ Lỗi phân tích: {result.get('error', 'Unknown error')}")
            return False
        
        return True
        
    except Exception as e:
        print(f"❌ Exception khi phân tích: {str(e)}")
        return False

def batch_analyze(directory):
    """Phân tích batch emails"""
    dir_path = Path(directory)
    if not dir_path.exists():
        print(f"❌ Thư mục không tồn tại: {directory}")
        return False
    
    print(f"📂 Phân tích batch emails trong: {directory}")
    
    try:
        pipeline = EmailSecurityPipeline()
        results = pipeline.batch_analyze(directory)
        
        print_demo_results(results)
        
        # Save results
        output_file = f"batch_results_{Path(directory).name}.json"
        pipeline.save_results(results, output_file)
        
        return True
        
    except Exception as e:
        print(f"❌ Lỗi batch analysis: {str(e)}")
        return False

def start_dashboard():
    """Khởi động web dashboard"""
    print("🌐 Đang khởi động Web Dashboard...")
    print("📱 Dashboard sẽ khả dụng tại: http://localhost:5000")
    print("🛑 Nhấn Ctrl+C để dừng")
    
    try:
        # Import and run dashboard
        from dashboard.app import app
        app.run(debug=False, host='0.0.0.0', port=5000)
    except ImportError:
        print("❌ Không thể import dashboard. Kiểm tra Flask installation.")
        return False
    except Exception as e:
        print(f"❌ Lỗi khởi động dashboard: {str(e)}")
        return False

def check_dependencies():
    """Kiểm tra dependencies cần thiết"""
    required_packages = {
        'flask': 'flask',
        'sklearn': 'scikit-learn', 
        'xgboost': 'xgboost',
        'pandas': 'pandas',
        'numpy': 'numpy',
        'matplotlib': 'matplotlib',
        'seaborn': 'seaborn',
        'plotly': 'plotly',
        'bs4': 'beautifulsoup4',
        'requests': 'requests',
        'dns': 'dnspython',
        'textblob': 'textblob',
        'email_validator': 'email-validator',
        'tldextract': 'tldextract'
    }
    
    missing_packages = []
    
    for import_name, package_name in required_packages.items():
        try:
            __import__(import_name)
        except ImportError:
            missing_packages.append(package_name)
    
    if missing_packages:
        print("❌ Thiếu các packages sau:")
        for package in missing_packages:
            print(f"   • {package}")
        print("\n💡 Cài đặt bằng lệnh:")
        print("   pip install -r requirements.txt")
        return False
    
    print("✅ Tất cả dependencies đã được cài đặt")
    return True

def main():
    """Main function"""
    parser = argparse.ArgumentParser(
        description="Email Phishing Detection System",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Ví dụ sử dụng:
  python main.py --demo                    # Chạy demo
  python main.py --email sample.eml       # Phân tích 1 email  
  python main.py --batch emails/          # Phân tích nhiều email
  python main.py --dashboard              # Web dashboard
        """
    )
    
    parser.add_argument('--demo', action='store_true', 
                       help='Chạy demo với sample emails')
    parser.add_argument('--email', '-e', type=str,
                       help='Phân tích email đơn lẻ (file .eml)')
    parser.add_argument('--batch', '-b', type=str,
                       help='Phân tích batch emails (thư mục)')
    parser.add_argument('--dashboard', '-d', action='store_true',
                       help='Khởi động web dashboard')
    parser.add_argument('--check-deps', action='store_true',
                       help='Kiểm tra dependencies')
    parser.add_argument('--train-csv', type=str,
                       help='Train ML models từ CSV (các cột: email_path,label hoặc text,label)')
    parser.add_argument('--train-dir', type=str,
                       help='Train ML models từ thư mục nhãn: root/<label>/*.eml')
    
    args = parser.parse_args()
    
    # Print banner
    print_banner()
    
    # Check dependencies first
    if args.check_deps:
        if check_dependencies():
            print("✅ Tất cả dependencies đã được cài đặt")
        return
    
    # No arguments provided
    if not any([args.demo, args.email, args.batch, args.dashboard, args.train_csv, args.train_dir]):
        print("💡 Sử dụng --help để xem các tùy chọn")
        print("🎭 Hoặc chạy demo: python main.py --demo")
        return
    
    # Check dependencies before running
    if not check_dependencies():
        return
    
    # Execute based on arguments
    success = True
    
    if args.demo:
        success = demo_mode()
    
    elif args.email:
        success = analyze_single_email(args.email)
    
    elif args.batch:
        success = batch_analyze(args.batch)
    
    elif args.dashboard:
        success = start_dashboard()
    elif args.train_csv:
        try:
            pipeline = EmailSecurityPipeline()
            train_results = pipeline.train_ml_models(args.train_csv)
            print(json.dumps({
                'best_model': train_results.get('best_model'),
                'best_f1_score': train_results.get('best_f1_score')
            }, indent=2))
            success = True
        except Exception as e:
            print(f"❌ Training failed: {str(e)}")
            success = False
    elif args.train_dir:
        try:
            pipeline = EmailSecurityPipeline()
            train_results = pipeline.train_from_directory(args.train_dir)
            print(json.dumps({
                'best_model': train_results.get('best_model'),
                'best_f1_score': train_results.get('best_f1_score')
            }, indent=2))
            success = True
        except Exception as e:
            print(f"❌ Directory training failed: {str(e)}")
            success = False
    
    if success:
        print("\n✅ Hoàn tất!")
    else:
        print("\n❌ Có lỗi xảy ra!")
        sys.exit(1)

if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print("\n\n👋 Tạm biệt!")
        sys.exit(0)
    except Exception as e:
        print(f"\n❌ Lỗi không mong muốn: {str(e)}")
        sys.exit(1)
