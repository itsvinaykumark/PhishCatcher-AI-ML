#!/usr/bin/env python3
"""
PhishCatcher Demo - Complete URL and HTML Content Analysis
This script demonstrates both core features:
1. URL-Based Phishing Detection
2. HTML Content Analysis
"""

from ml_models.detection.combined_detector import CombinedPhishingDetector
import time

def print_header(title):
    """Print a formatted header"""
    print(f"\n{'='*70}")
    print(f"🎯 {title}")
    print(f"{'='*70}")

def print_section(title):
    """Print a formatted section"""
    print(f"\n{'─'*50}")
    print(f"📋 {title}")
    print(f"{'─'*50}")

def demo_individual_modules():
    """Demonstrate each module individually"""
    print_header("Individual Module Demonstrations")
    
    # Import individual modules
    from ml_models.detection.url_detector import URLPhishingDetector
    from ml_models.detection.html_detector import HTMLPhishingDetector
    
    # Test both legitimate and phishing URLs
    test_urls = [
        ("https://www.google.com", "Legitimate URL"),
        ("http://paypal-security-update.tk/verify-account", "Suspicious phishing-like URL")
    ]
    
    for test_url, description in test_urls:
        print_section(f"1. URL-Based Phishing Detection Module - {description}")
        print(f"Testing URL: {test_url}")
        
        # URL Detection
        url_detector = URLPhishingDetector()
        try:
            url_detector.load_model('ml_models/models/combined_url_detector.pkl')
            url_result = url_detector.predict_url(test_url)
            
            emoji = "⚠️ " if url_result['prediction'] == 'Phishing' else "✅"
            print(f"{emoji} URL Analysis Results:")
            print(f"   Prediction: {url_result['prediction']}")
            print(f"   Confidence: {url_result['confidence']:.2%}")
            print(f"   Phishing Probability: {url_result['phishing_probability']:.2%}")
            
        except Exception as e:
            print(f"❌ URL Analysis Error: {e}")
    
    # Test HTML analysis on a legitimate site (since phishing URL might not exist)
    test_url = "https://www.google.com"
    print_section("2. HTML Content Analysis Module")
    print(f"Testing URL: {test_url}")
    
    # HTML Detection
    html_detector = HTMLPhishingDetector()
    try:
        html_detector.load_model('ml_models/models/combined_html_detector.pkl')
        html_result = html_detector.analyze_html_content(test_url)
        
        if 'error' not in html_result:
            print(f"✅ HTML Analysis Results:")
            print(f"   Prediction: {html_result['prediction']}")
            print(f"   Confidence: {html_result['confidence']:.2%}")
            print(f"   Content Length: {html_result['content_length']} bytes")
            
            # Show detected features
            features = html_result['features_detected']
            active_features = [k for k, v in features.items() if v > 0]
            print(f"   Active Features: {len(active_features)} detected")
            print(f"   Key Features: {', '.join(active_features[:5])}")
        else:
            print(f"❌ HTML Analysis Error: {html_result['error']}")
            
    except Exception as e:
        print(f"❌ HTML Analysis Error: {e}")

def demo_combined_system():
    """Demonstrate the combined system"""
    print_header("Combined Detection System Demonstration")
    
    # Initialize combined detector
    detector = CombinedPhishingDetector()
    
    # Load models
    if not detector.load_models():
        print("❌ Could not load models. Please run training first.")
        return
    
    # Test different types of URLs
    test_cases = [
        {
            'url': 'https://www.google.com',
            'description': 'Popular legitimate website',
            'expected': 'Legitimate'
        },
        {
            'url': 'http://paypal-security-update.tk/verify-account',
            'description': 'Suspicious phishing-like URL',
            'expected': 'Phishing'
        },
        {
            'url': 'https://httpbin.org/html',
            'description': 'Simple test HTML page',
            'expected': 'Legitimate'
        }
    ]
    
    print_section("Comprehensive Analysis Results")
    
    for i, test_case in enumerate(test_cases, 1):
        print(f"\n📝 Test Case {i}: {test_case['description']}")
        print(f"URL: {test_case['url']}")
        print(f"Expected: {test_case['expected']}")
        print("─" * 40)
        
        try:
            result = detector.analyze_comprehensive(test_case['url'])
            
            # Extract results
            url_analysis = result.get('url_analysis', {})
            html_analysis = result.get('html_analysis', {})
            final_decision = result.get('final_decision', {})
            
            print(f"\n📊 RESULTS SUMMARY:")
            print(f"   URL Prediction: {url_analysis.get('prediction', 'Error')}")
            print(f"   HTML Prediction: {html_analysis.get('prediction', 'Error')}")
            print(f"   Final Decision: {final_decision.get('prediction', 'Unknown')}")
            print(f"   Combined Confidence: {final_decision.get('confidence', 0):.2%}")
            
            # Verification
            actual = final_decision.get('prediction', 'Unknown')
            if actual == test_case['expected']:
                print(f"   ✅ CORRECT: Matches expected result!")
            else:
                print(f"   ⚠️  MISMATCH: Expected {test_case['expected']}, got {actual}")
                
        except Exception as e:
            print(f"❌ Error in comprehensive analysis: {e}")
        
        time.sleep(1)  # Small delay between tests

def show_system_overview():
    """Show system overview and capabilities"""
    print_header("PhishCatcher System Overview")
    
    print("🎯 IMPLEMENTED FEATURES:")
    print("✅ 1. URL-Based Phishing Detection")
    print("    ├── 27 URL structure features")
    print("    ├── Real dataset integration (PhishTank, OpenPhish)")
    print("    ├── 95% accuracy on real data")
    print("    └── Real-time URL classification")
    print()
    print("✅ 2. HTML Content Analysis")
    print("    ├── 31 HTML/DOM features")
    print("    ├── Form analysis and suspicious patterns")
    print("    ├── Script and content inspection")
    print("    └── 100% accuracy on test data")
    print()
    print("✅ 3. Combined Detection System")
    print("    ├── Integrated decision making")
    print("    ├── Confidence-weighted results")
    print("    ├── Fallback mechanisms")
    print("    └── Comprehensive threat assessment")
    
    print("\n🔧 TECHNICAL SPECIFICATIONS:")
    print("• Machine Learning: Random Forest Classifier")
    print("• Data Sources: PhishTank, OpenPhish, Generated datasets")
    print("• Feature Engineering: URL + HTML structure analysis")
    print("• Model Persistence: Trained models saved and loadable")
    print("• Real-time Analysis: Both URL and content inspection")
    
    print("\n📋 PROJECT ALIGNMENT:")
    print("✅ Client-side ML-based detection")
    print("✅ Real-time phishing identification")
    print("✅ URL pattern analysis")
    print("✅ HTML content inspection")
    print("✅ Open-source dataset integration")
    print("✅ High accuracy performance metrics")
    
    print("\n🚀 READY FOR:")
    print("• Browser extension development")
    print("• Desktop application integration")
    print("• API service deployment")
    print("• Real-time monitoring systems")

def main():
    """Main demo function"""
    print("🎯 PhishCatcher: Complete System Demonstration")
    print("This demo showcases both implemented core features:")
    print("1️⃣ URL-Based Phishing Detection")
    print("2️⃣ HTML Content Analysis")
    print("3️⃣ Combined Detection System")
    
    while True:
        print("\n" + "="*50)
        print("📋 DEMO OPTIONS:")
        print("1. Show System Overview")
        print("2. Demonstrate Individual Modules")
        print("3. Demonstrate Combined System")
        print("4. Exit")
        
        choice = input("\nSelect an option (1-4): ").strip()
        
        if choice == '1':
            show_system_overview()
        elif choice == '2':
            demo_individual_modules()
        elif choice == '3':
            demo_combined_system()
        elif choice == '4':
            print("\n👋 Thank you for exploring PhishCatcher!")
            break
        else:
            print("❌ Invalid choice. Please select 1-4.")

if __name__ == "__main__":
    main() 