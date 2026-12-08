"""
Combined PhishCatcher - Integrated URL and HTML Content Analysis
This module combines both URL-based detection and HTML content analysis
"""

import pandas as pd
import numpy as np
from ml_models.detection.url_detector import URLPhishingDetector
from ml_models.detection.html_detector import HTMLPhishingDetector
import warnings
from urllib.parse import urlparse
import re

warnings.filterwarnings('ignore')

class CombinedPhishingDetector:
    def __init__(self):
        self.url_detector = URLPhishingDetector()
        self.html_detector = HTMLPhishingDetector()
        self.is_trained = False
        
    def train_models(self, use_real_url_data=True):
        """Train both URL and HTML detection models"""
        print("🚀 Training Combined Phishing Detection System")
        print("=" * 60)
        
        # Train URL detector
        print("\n1️⃣ Training URL-Based Detection Model...")
        try:
            url_accuracy = self.url_detector.train_model_with_real_data(use_real_data=use_real_url_data)
            self.url_detector.save_model('ml_models/models/combined_url_detector.pkl')
            print(f"✅ URL Detection Model trained with {url_accuracy:.4f} accuracy")
        except Exception as e:
            print(f"❌ Error training URL model: {e}")
            return False
        
        # Train HTML detector
        print("\n2️⃣ Training HTML Content Analysis Model...")
        try:
            html_accuracy = self.html_detector.train_model()
            self.html_detector.save_model('ml_models/models/combined_html_detector.pkl')
            print(f"✅ HTML Content Model trained with {html_accuracy:.4f} accuracy")
        except Exception as e:
            print(f"❌ Error training HTML model: {e}")
            return False
        
        self.is_trained = True
        print(f"\n🎯 Combined Detection System Ready!")
        print(f"   URL Model Accuracy: {url_accuracy:.4f}")
        print(f"   HTML Model Accuracy: {html_accuracy:.4f}")
        
        return True
    
    def load_models(self):
        """Load pre-trained models"""
        try:
            self.url_detector.load_model('ml_models/models/combined_url_detector.pkl')
            self.html_detector.load_model('ml_models/models/combined_html_detector.pkl')
            self.is_trained = True
            print("✅ Combined models loaded successfully!")
            return True
        except Exception as e:
            print(f"❌ Error loading models: {e}")
            return False
    
    def _is_trusted_domain(self, url):
        """
        Checks if a URL belongs to a trusted domain (e.g., amazon.com, amazon.in, flipkart.com).
        """
        trusted_domains = [
            'amazon.com', 'amazon.in', 'flipkart.com', 'google.com', 'microsoft.com', 'apple.com'
        ]
        try:
            parsed_url = urlparse(url)
            domain = parsed_url.netloc.lower()
            # Remove 'www.' prefix if present
            if domain.startswith('www.'):
                domain = domain[4:]
            for trusted in trusted_domains:
                if domain == trusted or domain.endswith('.' + trusted):
                    return True
            return False
        except Exception:
            return False

    def analyze_comprehensive(self, url):
        """Perform comprehensive analysis using both URL and HTML detection"""
        if not self.is_trained:
            raise ValueError("Models not trained. Call train_models() or load_models() first.")
        
        # Check for trusted domain first
        if self._is_trusted_domain(url):
            print(f"\n🔒 Trusted Domain Detected: {url}")
            print("✅ This URL is from a trusted domain and is considered Legitimate.")
            results = {
                'url': url,
                'timestamp': pd.Timestamp.now(),
                'analysis_type': 'comprehensive',
                'final_decision': {
                    'prediction': 'Legitimate',
                    'confidence': 1.0,
                    'reasoning': 'Trusted domain whitelist'
                }
            }
            self._display_final_results(results)
            return results
        
        print(f"\n🔍 Comprehensive Analysis: {url}")
        print("=" * 50)
        
        results = {
            'url': url,
            'timestamp': pd.Timestamp.now(),
            'analysis_type': 'comprehensive'
        }
        
        # 1. URL-based analysis
        print("1️⃣ URL Structure Analysis...")
        try:
            url_result = self.url_detector.predict_url(url)
            results['url_analysis'] = {
                'prediction': url_result['prediction'],
                'confidence': url_result['confidence'],
                'phishing_probability': url_result['phishing_probability'],
                'legitimate_probability': url_result['legitimate_probability']
            }
            
            url_emoji = "⚠️ " if url_result['prediction'] == 'Phishing' else "✅"
            print(f"   {url_emoji} URL Prediction: {url_result['prediction']}")
            print(f"   📊 URL Confidence: {url_result['confidence']:.2%}")
            
        except Exception as e:
            print(f"   ❌ URL Analysis Error: {e}")
            results['url_analysis'] = {'error': str(e)}
        
        # 2. HTML content analysis
        print("\n2️⃣ HTML Content Analysis...")
        try:
            html_result = self.html_detector.analyze_html_content(url)
            
            if 'error' not in html_result:
                results['html_analysis'] = {
                    'prediction': html_result['prediction'],
                    'confidence': html_result['confidence'],
                    'phishing_probability': html_result['phishing_probability'],
                    'legitimate_probability': html_result['legitimate_probability'],
                    'content_length': html_result['content_length'],
                    'key_features': {k: v for k, v in html_result['features_detected'].items() if v > 0}
                }
                
                html_emoji = "⚠️ " if html_result['prediction'] == 'Phishing' else "✅"
                print(f"   {html_emoji} HTML Prediction: {html_result['prediction']}")
                print(f"   📊 HTML Confidence: {html_result['confidence']:.2%}")
                print(f"   📄 Content Length: {html_result['content_length']} bytes")
                
                # Show key features detected
                key_features = list(results['html_analysis']['key_features'].keys())[:5]
                if key_features:
                    print(f"   🔍 Key Features: {', '.join(key_features)}")
            else:
                results['html_analysis'] = html_result
                print(f"   ❌ HTML Analysis Error: {html_result['error']}")
                
        except Exception as e:
            print(f"   ❌ HTML Analysis Error: {e}")
            results['html_analysis'] = {'error': str(e)}
        
        # 3. Combined decision
        print("\n3️⃣ Combined Decision...")
        final_decision = self._make_combined_decision(results)
        results['final_decision'] = final_decision
        
        # Display final results
        self._display_final_results(results)
        
        return results
    
    def _make_combined_decision(self, results):
        """Make final decision based on both URL and HTML analysis"""
        url_analysis = results.get('url_analysis', {})
        html_analysis = results.get('html_analysis', {})
        
        # Handle cases where one or both analyses failed
        if 'error' in url_analysis and 'error' in html_analysis:
            return {
                'prediction': 'Unknown',
                'confidence': 0.0,
                'reasoning': 'Both URL and HTML analysis failed'
            }
        
        # If only one analysis succeeded, use that
        if 'error' in url_analysis:
            return {
                'prediction': html_analysis.get('prediction', 'Unknown'),
                'confidence': html_analysis.get('confidence', 0.0),
                'reasoning': 'Based on HTML analysis only (URL analysis failed)'
            }
        
        if 'error' in html_analysis:
            return {
                'prediction': url_analysis.get('prediction', 'Unknown'),
                'confidence': url_analysis.get('confidence', 0.0),
                'reasoning': 'Based on URL analysis only (HTML analysis failed)'
            }
        
        # Both analyses succeeded - combine results
        url_pred = url_analysis.get('prediction')
        html_pred = html_analysis.get('prediction')
        url_conf = url_analysis.get('confidence', 0.0)
        html_conf = html_analysis.get('confidence', 0.0)
        url_phish_prob = url_analysis.get('phishing_probability', 0.0)
        html_phish_prob = html_analysis.get('phishing_probability', 0.0)
        
        # Decision logic
        if url_pred == html_pred:
            # Both agree
            combined_confidence = (url_conf + html_conf) / 2
            return {
                'prediction': url_pred,
                'confidence': combined_confidence,
                'reasoning': f'Both URL and HTML analysis agree ({url_pred})'
            }
        else:
            # Disagreement - use weighted approach
            # Give more weight to the analysis with higher confidence
            if url_conf > html_conf:
                primary_pred = url_pred
                primary_conf = url_conf
                reasoning = f'URL analysis has higher confidence ({url_conf:.2%} vs {html_conf:.2%})'
            else:
                primary_pred = html_pred
                primary_conf = html_conf
                reasoning = f'HTML analysis has higher confidence ({html_conf:.2%} vs {url_conf:.2%})'
            
            # Also consider phishing probabilities
            combined_phish_prob = (url_phish_prob + html_phish_prob) / 2
            
            # If combined phishing probability is high, lean towards phishing
            if combined_phish_prob > 0.6:
                return {
                    'prediction': 'Phishing',
                    'confidence': combined_phish_prob,
                    'reasoning': f'High combined phishing probability ({combined_phish_prob:.2%})'
                }
            
            return {
                'prediction': primary_pred,
                'confidence': primary_conf,
                'reasoning': reasoning
            }
    
    def _display_final_results(self, results):
        """Display the final results of the analysis"""
        final_decision = results.get('final_decision', {})
        
        print("\n📊 FINAL DECISION:")
        print("=" * 50)
        
        prediction = final_decision.get('prediction', 'Unknown')
        confidence = final_decision.get('confidence', 0.0)
        reasoning = final_decision.get('reasoning', 'No reasoning provided')
        
        if prediction == 'Phishing':
            print(f"⚠️  VERDICT: URL IS POTENTIALLY PHISHING")
            print(f"⚠️  Confidence: {confidence:.2%}")
        elif prediction == 'Legitimate':
            print(f"✅ VERDICT: URL APPEARS LEGITIMATE")
            print(f"✅ Confidence: {confidence:.2%}")
        else:
            print(f"❓ VERDICT: UNABLE TO DETERMINE")
            print(f"❓ Confidence: {confidence:.2%}")
        
        print(f"📝 Reasoning: {reasoning}")
    
    def batch_analyze(self, urls):
        """Analyze multiple URLs in batch mode"""
        if not self.is_trained:
            raise ValueError("Models not trained. Call train_models() or load_models() first.")
        
        results = []
        
        print(f"🔍 Batch analyzing {len(urls)} URLs...")
        for i, url in enumerate(urls, 1):
            print(f"\n[{i}/{len(urls)}] Analyzing: {url}")
            try:
                result = self.analyze_comprehensive(url)
                results.append(result)
            except Exception as e:
                print(f"❌ Error analyzing {url}: {e}")
                results.append({
                    'url': url,
                    'error': str(e)
                })
        
        print(f"\n✅ Batch analysis complete. Analyzed {len(urls)} URLs.")
        return results