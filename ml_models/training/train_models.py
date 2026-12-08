#!/usr/bin/env python3
"""
PhishCatcher Model Training Script
Trains URL, HTML, and combined phishing detection models
"""

import os
import sys
import argparse
from ml_models.detection.url_detector import URLPhishingDetector
from ml_models.detection.html_detector import HTMLPhishingDetector
from ml_models.detection.combined_detector import CombinedPhishingDetector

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

def ensure_model_dir():
    """Ensure model directory exists"""
    os.makedirs('ml_models/models', exist_ok=True)

def train_url_model(use_real_data=True):
    """Train URL phishing detection model"""
    print_section("Training URL Phishing Detection Model")
    
    detector = URLPhishingDetector()
    
    try:
        accuracy = detector.train_model_with_real_data(use_real_data=use_real_data)
        detector.save_model('ml_models/models/url_detector_model.pkl')
        print(f"✅ URL model trained with {accuracy:.4f} accuracy")
        print(f"✅ Model saved to ml_models/models/url_detector_model.pkl")
        return True
    except Exception as e:
        print(f"❌ Error training URL model: {e}")
        return False

def train_html_model():
    """Train HTML phishing detection model"""
    print_section("Training HTML Phishing Detection Model")
    
    detector = HTMLPhishingDetector()
    
    try:
        accuracy = detector.train_model()
        detector.save_model('ml_models/models/html_detector_model.pkl')
        print(f"✅ HTML model trained with {accuracy:.4f} accuracy")
        print(f"✅ Model saved to ml_models/models/html_detector_model.pkl")
        return True
    except Exception as e:
        print(f"❌ Error training HTML model: {e}")
        return False

def train_combined_model(use_real_data=True):
    """Train combined phishing detection model"""
    print_section("Training Combined Phishing Detection Model")
    
    detector = CombinedPhishingDetector()
    
    try:
        success = detector.train_models(use_real_url_data=use_real_data)
        if success:
            print(f"✅ Combined models trained and saved successfully")
            return True
        else:
            print(f"❌ Failed to train combined models")
            return False
    except Exception as e:
        print(f"❌ Error training combined models: {e}")
        return False

def main():
    """Main function"""
    parser = argparse.ArgumentParser(description='Train PhishCatcher models')
    parser.add_argument('--model', choices=['url', 'html', 'combined', 'all'], default='all',
                        help='Which model to train (default: all)')
    parser.add_argument('--use-real-data', action='store_true', default=True,
                        help='Use real phishing data from online sources (default: True)')
    parser.add_argument('--use-synthetic-data', dest='use_real_data', action='store_false',
                        help='Use synthetic generated data instead of real data')
    
    args = parser.parse_args()
    
    print_header("PhishCatcher Model Training")
    print(f"Training model(s): {args.model}")
    print(f"Using real data: {'Yes' if args.use_real_data else 'No'}")
    
    # Ensure model directory exists
    ensure_model_dir()
    
    # Train selected models
    if args.model in ['url', 'all']:
        train_url_model(use_real_data=args.use_real_data)
    
    if args.model in ['html', 'all']:
        train_html_model()
    
    if args.model in ['combined', 'all']:
        train_combined_model(use_real_data=args.use_real_data)
    
    print_header("Training Complete")
    print("You can now use the trained models with the PhishCatcher system.")

if __name__ == "__main__":
    main() 