#!/usr/bin/env python3
"""
PhishCatcher Interactive URL Tester
Test any URL for phishing indicators in real-time
"""

from ml_models.detection.url_detector import URLPhishingDetector
import sys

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

def print_result(result):
    """Print analysis result in a formatted way"""
    prediction = result.get('prediction', 'Unknown')
    confidence = result.get('confidence', 0.0)
    phish_prob = result.get('phishing_probability', 0.0)
    legit_prob = result.get('legitimate_probability', 0.0)
    
    # Determine emoji based on prediction
    if prediction == 'Phishing':
        emoji = "⚠️"
    elif prediction == 'Legitimate':
        emoji = "✅"
    else:
        emoji = "❓"
    
    print(f"\n{emoji} RESULT: {prediction.upper()}")
    print(f"   Confidence: {confidence:.2%}")
    print(f"   Phishing Probability: {phish_prob:.2%}")
    print(f"   Legitimate Probability: {legit_prob:.2%}")

def interactive_tester():
    """Interactive URL testing function"""
    print_header("PhishCatcher Interactive URL Tester")
    print("Test any URL for phishing indicators in real-time")
    
    # Initialize URL detector
    print("\nInitializing URL detector...")
    detector = URLPhishingDetector()
    
    try:
        detector.load_model('ml_models/models/url_detector_model.pkl')
        print("✅ Model loaded successfully!")
    except Exception as e:
        print(f"❌ Error loading model: {e}")
        print("Attempting to load alternative model...")
        try:
            detector.load_model('ml_models/models/combined_url_detector.pkl')
            print("✅ Alternative model loaded successfully!")
        except Exception as e:
            print(f"❌ Error loading alternative model: {e}")
            print("⚠️  No model available. Please train a model first.")
            return
    
    print("\n🔍 Ready to analyze URLs for phishing indicators.")
    print("Type 'exit', 'quit', or 'q' to exit the program.")
    
    while True:
        print("\n" + "="*50)
        url = input("Enter a URL to analyze: ").strip()
        
        if url.lower() in ['exit', 'quit', 'q']:
            print("\n👋 Thank you for using PhishCatcher!")
            break
        
        if not url:
            print("❌ Please enter a valid URL.")
            continue
        
        # Add http:// if no protocol specified
        if not url.startswith(('http://', 'https://')):
            url = 'http://' + url
        
        print(f"\n🔍 Analyzing: {url}")
        
        try:
            result = detector.predict_url(url)
            print_result(result)
            
            # Show detailed explanation based on URL features
            print("\n📋 ANALYSIS DETAILS:")
            
            # Explain key indicators
            if result['prediction'] == 'Phishing':
                print("Suspicious indicators detected:")
                
                # Extract features from URL for explanation
                features = detector.extract_features(url)
                feature_dict = {name: value for name, value in zip(detector.feature_names, features)}
                
                # Check for specific suspicious indicators
                indicators = []
                
                if feature_dict.get('suspicious_tld', 0) > 0:
                    indicators.append("• Uses suspicious TLD (.tk, .ml, .ga, etc.)")
                
                if feature_dict.get('is_https', 0) == 0:
                    indicators.append("• Not using HTTPS (insecure connection)")
                
                if feature_dict.get('has_ip', 0) > 0:
                    indicators.append("• Contains IP address instead of domain name")
                
                if feature_dict.get('domain_in_path', 0) > 0:
                    indicators.append("• Contains brand name in URL path (possible spoofing)")
                
                if feature_dict.get('shortening_service', 0) > 0:
                    indicators.append("• Uses URL shortening service")
                
                if feature_dict.get('num_dots', 0) > 3:
                    indicators.append(f"• Excessive dots in URL ({feature_dict.get('num_dots')})")
                
                if feature_dict.get('url_length', 0) > 75:
                    indicators.append(f"• Unusually long URL ({feature_dict.get('url_length')} characters)")
                
                # Print all indicators or a default message
                if indicators:
                    for indicator in indicators:
                        print(indicator)
                else:
                    print("• Multiple subtle patterns consistent with phishing URLs")
                    
            else:
                print("URL appears legitimate based on its structure and characteristics.")
            
        except Exception as e:
            print(f"❌ Error analyzing URL: {e}")

def main():
    """Main function"""
    if len(sys.argv) > 1:
        # Command line mode
        url = sys.argv[1]
        print(f"Analyzing URL: {url}")
        
        detector = URLPhishingDetector()
        try:
            detector.load_model('ml_models/models/url_detector_model.pkl')
            result = detector.predict_url(url)
            print_result(result)
        except Exception as e:
            print(f"❌ Error: {e}")
    else:
        # Interactive mode
        interactive_tester()

if __name__ == "__main__":
    main() 