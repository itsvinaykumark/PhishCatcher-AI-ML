#!/usr/bin/env python3
"""
Test script for Combined PhishCatcher
This script tests the integration of URL and HTML analysis
"""

import unittest
from ml_models.detection.combined_detector import CombinedPhishingDetector
import time

class TestCombinedPhishingDetector(unittest.TestCase):
    def setUp(self):
        """Set up the test environment"""
        self.detector = CombinedPhishingDetector()
        try:
            # Try to load the models
            self.detector.load_models()
            self.models_loaded = True
        except Exception as e:
            print(f"Warning: Could not load models: {e}")
            print("Some tests will be skipped.")
            self.models_loaded = False
    
    def test_initialization(self):
        """Test detector initialization"""
        self.assertIsNotNone(self.detector.url_detector)
        self.assertIsNotNone(self.detector.html_detector)
    
    @unittest.skipIf(not hasattr(unittest.TestCase, 'models_loaded') or not unittest.TestCase.models_loaded, 
                    "Models not loaded")
    def test_url_analysis(self):
        """Test URL analysis component"""
        # Skip if models not loaded
        if not self.models_loaded:
            self.skipTest("Models not loaded")
        
        # Test legitimate URL
        url = "https://www.google.com"
        result = self.detector.analyze_comprehensive(url)
        
        # Check URL analysis
        self.assertIn('url_analysis', result)
        url_analysis = result['url_analysis']
        self.assertNotIn('error', url_analysis)
        self.assertEqual(url_analysis['prediction'], 'Legitimate')
        
        # Test phishing URL
        url = "http://paypal-secure-login.tk/verify.php"
        result = self.detector.analyze_comprehensive(url)
        
        # Check URL analysis
        self.assertIn('url_analysis', result)
        url_analysis = result['url_analysis']
        self.assertNotIn('error', url_analysis)
        self.assertEqual(url_analysis['prediction'], 'Phishing')
    
    @unittest.skipIf(not hasattr(unittest.TestCase, 'models_loaded') or not unittest.TestCase.models_loaded, 
                    "Models not loaded")
    def test_combined_decision(self):
        """Test combined decision making"""
        # Skip if models not loaded
        if not self.models_loaded:
            self.skipTest("Models not loaded")
        
        # Test with only URL analysis (HTML might fail for non-existent domains)
        url = "http://paypal-secure-login.tk/verify.php"
        result = self.detector.analyze_comprehensive(url)
        
        # Check final decision
        self.assertIn('final_decision', result)
        final = result['final_decision']
        self.assertIn('prediction', final)
        self.assertIn('confidence', final)
        self.assertIn('reasoning', final)
        
        # Test with a real website that should work for both URL and HTML
        url = "https://www.google.com"
        result = self.detector.analyze_comprehensive(url)
        
        # Check both analyses worked
        self.assertNotIn('error', result.get('url_analysis', {}))
        self.assertNotIn('error', result.get('html_analysis', {}))
        
        # Check final decision
        self.assertIn('final_decision', result)
        final = result['final_decision']
        self.assertEqual(final['prediction'], 'Legitimate')
        self.assertGreater(final['confidence'], 0.5)
    
    def test_fallback_mechanisms(self):
        """Test fallback mechanisms when one analysis fails"""
        if not self.models_loaded:
            self.skipTest("Models not loaded")
        
        # Create a mock result with URL analysis but failed HTML analysis
        mock_result = {
            'url': 'https://example.com',
            'url_analysis': {
                'prediction': 'Legitimate',
                'confidence': 0.9,
                'phishing_probability': 0.1,
                'legitimate_probability': 0.9
            },
            'html_analysis': {
                'error': 'Failed to fetch HTML content'
            }
        }
        
        # Test the decision making
        final_decision = self.detector._make_combined_decision(mock_result)
        
        # Should fall back to URL analysis
        self.assertEqual(final_decision['prediction'], 'Legitimate')
        self.assertEqual(final_decision['confidence'], 0.9)
        self.assertIn('URL analysis only', final_decision['reasoning'])
        
        # Test the opposite case: HTML works but URL fails
        mock_result = {
            'url': 'https://example.com',
            'url_analysis': {
                'error': 'Failed to analyze URL'
            },
            'html_analysis': {
                'prediction': 'Phishing',
                'confidence': 0.8,
                'phishing_probability': 0.8,
                'legitimate_probability': 0.2
            }
        }
        
        # Test the decision making
        final_decision = self.detector._make_combined_decision(mock_result)
        
        # Should use HTML analysis
        self.assertEqual(final_decision['prediction'], 'Phishing')
        self.assertEqual(final_decision['confidence'], 0.8)
        self.assertIn('HTML analysis only', final_decision['reasoning'])

if __name__ == "__main__":
    unittest.main() 