#!/usr/bin/env python3
"""
PhishCatcher - Client-Side Defense Against Web Spoofing Attacks Using Machine Learning
Main entry point for the PhishCatcher system

Author: Vinay Kumar K (USN: INT23MC112)
Guide: Mr. Channabasava, Assistant Professor
Department: MCA, Semester IV (2024-25)
Project Code: 22MCA403P
"""

import argparse
import sys
import os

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

def main():
    """Main function"""
    parser = argparse.ArgumentParser(
        description='PhishCatcher - ML-based phishing detection system',
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  phishcatcher.py demo                  # Run the interactive demo
  phishcatcher.py analyze https://example.com  # Analyze a specific URL
  phishcatcher.py train --model url     # Train the URL detection model
  phishcatcher.py test                  # Run tests
        """
    )
    
    # Main command argument
    parser.add_argument('command', choices=['demo', 'analyze', 'train', 'test', 'interactive'],
                       help='Command to execute')
    
    # URL argument for analyze command
    parser.add_argument('url', nargs='?', help='URL to analyze (required for analyze command)')
    
    # Training arguments
    parser.add_argument('--model', choices=['url', 'html', 'combined', 'all'], default='all',
                       help='Which model to train (default: all)')
    parser.add_argument('--use-synthetic-data', action='store_true',
                       help='Use synthetic data instead of real data for training')
    
    # Testing arguments
    parser.add_argument('--test-module', choices=['url', 'html', 'combined', 'all'], default='all',
                       help='Which module to test (default: all)')
    
    args = parser.parse_args()
    
    # Print banner
    print_header("PhishCatcher")
    print("Client-Side Defense Against Web Spoofing Attacks Using Machine Learning")
    print("Project by Vinay Kumar K (USN: 1NT23MC112)")
    
    # Execute the selected command
    if args.command == 'demo':
        print_section("Running PhishCatcher Demo")
        from demos.demo_phishcatcher import main as demo_main
        demo_main()
        
    elif args.command == 'analyze':
        if not args.url:
            print("❌ Error: URL is required for analyze command")
            print("Example: phishcatcher.py analyze https://example.com")
            sys.exit(1)
            
        print_section(f"Analyzing URL: {args.url}")
        from ml_models.detection.combined_detector import CombinedPhishingDetector
        
        detector = CombinedPhishingDetector()
        try:
            detector.load_models()
            result = detector.analyze_comprehensive(args.url)
            # Result display is handled by the detector
        except Exception as e:
            print(f"❌ Error: {e}")
            sys.exit(1)
            
    elif args.command == 'train':
        print_section(f"Training {args.model} model(s)")
        from ml_models.training.train_models import main as train_main
        
        # Build training arguments
        train_args = ['--model', args.model]
        if args.use_synthetic_data:
            train_args.append('--use-synthetic-data')
            
        # Override sys.argv for the training script
        sys.argv = ['train_models.py'] + train_args
        train_main()
        
    elif args.command == 'test':
        print_section(f"Running tests for {args.test_module} module(s)")
        import unittest
        
        test_modules = []
        
        if args.test_module in ['url', 'all']:
            from tests.test_url_detection import TestURLPhishingDetector
            test_modules.append(TestURLPhishingDetector)
            
        if args.test_module in ['combined', 'all']:
            from tests.test_combined_detection import TestCombinedPhishingDetector
            test_modules.append(TestCombinedPhishingDetector)
            
        # Create test suite
        suite = unittest.TestSuite()
        for module in test_modules:
            suite.addTest(unittest.makeSuite(module))
            
        # Run tests
        runner = unittest.TextTestRunner(verbosity=2)
        result = runner.run(suite)
        
        if not result.wasSuccessful():
            sys.exit(1)
            
    elif args.command == 'interactive':
        print_section("Starting Interactive URL Tester")
        from demos.interactive_url_tester import main as interactive_main
        interactive_main()
        
    else:
        parser.print_help()

if __name__ == "__main__":
    main() 