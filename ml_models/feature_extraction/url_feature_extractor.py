"""
URL Feature Extractor for PhishCatcher
Extracts URL-based features for phishing detection
"""

import re
import numpy as np
from urllib.parse import urlparse

class URLFeatureExtractor:
    def __init__(self):
        self.feature_names = [
            'url_length', 'num_dots', 'num_hyphens', 'num_underscores',
            'num_slashes', 'num_questionmarks', 'num_equal', 'num_at',
            'num_and', 'num_exclamation', 'num_space', 'num_tilde',
            'num_comma', 'num_plus', 'num_asterisk', 'num_hashtag',
            'num_dollar', 'num_percent', 'is_https', 'num_subdomains',
            'domain_length', 'has_ip', 'suspicious_tld', 'num_digits',
            'num_params', 'domain_in_path', 'shortening_service'
        ]
        
    def extract_features(self, url):
        """Extract features from a given URL"""
        features = {}
        
        # Basic URL characteristics
        features['url_length'] = len(url)
        features['num_dots'] = url.count('.')
        features['num_hyphens'] = url.count('-')
        features['num_underscores'] = url.count('_')
        features['num_slashes'] = url.count('/')
        features['num_questionmarks'] = url.count('?')
        features['num_equal'] = url.count('=')
        features['num_at'] = url.count('@')
        features['num_and'] = url.count('&')
        features['num_exclamation'] = url.count('!')
        features['num_space'] = url.count(' ')
        features['num_tilde'] = url.count('~')
        features['num_comma'] = url.count(',')
        features['num_plus'] = url.count('+')
        features['num_asterisk'] = url.count('*')
        features['num_hashtag'] = url.count('#')
        features['num_dollar'] = url.count('$')
        features['num_percent'] = url.count('%')
        
        # Parse URL
        try:
            parsed_url = urlparse(url)
            
            # HTTPS check
            features['is_https'] = 1 if parsed_url.scheme == 'https' else 0
            
            # Domain analysis
            domain = parsed_url.netloc
            features['domain_length'] = len(domain)
            
            # Subdomain count
            domain_parts = domain.split('.')
            features['num_subdomains'] = len(domain_parts) - 2 if len(domain_parts) > 2 else 0
            
            # Check if domain contains IP address
            features['has_ip'] = self._has_ip_address(domain)
            
            # Suspicious TLD
            suspicious_tlds = ['.tk', '.ml', '.ga', '.cf', '.click', '.download', '.get', '.link']
            features['suspicious_tld'] = 1 if any(tld in url.lower() for tld in suspicious_tlds) else 0
            
            # Number of digits in URL
            features['num_digits'] = sum(c.isdigit() for c in url)
            
            # Number of parameters
            features['num_params'] = len(parsed_url.params.split('&')) if parsed_url.params else 0
            
            # Domain in path (suspicious)
            path = parsed_url.path.lower()
            features['domain_in_path'] = 1 if any(domain_name in path for domain_name in 
                                                ['paypal', 'amazon', 'google', 'facebook', 'microsoft', 'apple']) else 0
            
            # URL shortening service
            shortening_services = ['bit.ly', 'tinyurl', 'goo.gl', 't.co', 'short.link', 'tiny.cc']
            features['shortening_service'] = 1 if any(service in domain for service in shortening_services) else 0
            
        except Exception as e:
            # If URL parsing fails, set default values
            for feature in ['is_https', 'domain_length', 'num_subdomains', 'has_ip', 
                          'suspicious_tld', 'num_digits', 'num_params', 'domain_in_path', 
                          'shortening_service']:
                if feature not in features:
                    features[feature] = 0
        
        return [features[name] for name in self.feature_names]
    
    def _has_ip_address(self, domain):
        """Check if domain contains IP address"""
        ip_pattern = re.compile(r'\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}')
        return 1 if ip_pattern.search(domain) else 0 