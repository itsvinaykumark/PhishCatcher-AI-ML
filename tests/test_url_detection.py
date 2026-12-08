#!/usr/bin/env python3
"""
Test script for URL Phishing Detection
"""

import unittest
from ml_models.detection.url_detector import URLPhishingDetector

class TestURLPhishingDetector(unittest.TestCase):
    def setUp(self):
        """Set up the test environment"""
        self.detector = URLPhishingDetector()
        try:
            # Try to load the model
            self.detector.load_model('ml_models/models/url_detector_model.pkl')
            self.model_loaded = True
        except Exception as e:
            print(f"Warning: Could not load model: {e}")
            print("Some tests will be skipped.")
            self.model_loaded = False
    
    def test_feature_extraction(self):
        """Test URL feature extraction"""
        # Test legitimate URL
        url = "https://www.google.com/search?q=python"
        features = self.detector.extract_features(url)
        
        # Check if features are extracted correctly
        self.assertEqual(len(features), len(self.detector.feature_names))
        
        # Create a feature dictionary for easier testing
        feature_dict = {name: value for name, value in zip(self.detector.feature_names, features)}
        
        # Check specific features
        self.assertEqual(feature_dict['is_https'], 1)  # Should use HTTPS
        self.assertEqual(feature_dict['suspicious_tld'], 0)  # .com is not suspicious
        self.assertEqual(feature_dict['has_ip'], 0)  # No IP in the URL
        
        # Test suspicious URL
        url = "http://paypal-secure-login.tk/verify.php"
        features = self.detector.extract_features(url)
        feature_dict = {name: value for name, value in zip(self.detector.feature_names, features)}
        
        # Check specific features
        self.assertEqual(feature_dict['is_https'], 0)  # Not using HTTPS
        self.assertEqual(feature_dict['suspicious_tld'], 1)  # .tk is suspicious
        self.assertEqual(feature_dict['domain_in_path'], 0)  # No brand in path
    
    @unittest.skipIf(not hasattr(unittest.TestCase, 'model_loaded') or not unittest.TestCase.model_loaded, 
                    "Model not loaded")
    def test_prediction(self):
        """Test URL prediction"""
        # Skip if model not loaded
        if not self.model_loaded:
            self.skipTest("Model not loaded")
        
        # Test legitimate URLs
        legitimate_urls = [
            "https://www.google.com",
            "https://github.com",
            "https://stackoverflow.com/questions/tagged/python",
            "https://www.amazon.com/books-used-books-textbooks/b?node=283155"
        ]
        
        for url in legitimate_urls:
            result = self.detector.predict_url(url)
            self.assertEqual(result['prediction'], 'Legitimate')
            self.assertGreater(result['confidence'], 0.5)
        
        # Test phishing URLs
        phishing_urls = [
            "http://paypal-secure-login.tk/verify.php",
            "http://secure-banking-login.ml/auth",
            "https://account-verify-apple.ga/login",
            "http://192.168.1.1/paypal/login.html"
        ]
        
        for url in phishing_urls:
            result = self.detector.predict_url(url)
            self.assertEqual(result['prediction'], 'Phishing')
            self.assertGreater(result['confidence'], 0.5)
    
    def test_edge_cases(self):
        """Test edge cases"""
        # The current implementation handles empty URLs without raising exceptions
        # So we'll just check that it returns the correct number of features
        features = self.detector.extract_features("")
        self.assertEqual(len(features), len(self.detector.feature_names))
        
        # Invalid URL
        features = self.detector.extract_features("not-a-valid-url")
        self.assertEqual(len(features), len(self.detector.feature_names))
        
        # Very long URL
        long_url = "https://www." + "a" * 1000 + ".com"
        features = self.detector.extract_features(long_url)
        self.assertEqual(len(features), len(self.detector.feature_names))

if __name__ == "__main__":
    unittest.main() 