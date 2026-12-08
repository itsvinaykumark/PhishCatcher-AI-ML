"""
HTML Feature Extractor for PhishCatcher
Extracts HTML-based features for phishing detection
"""

import requests
from bs4 import BeautifulSoup
import re
from urllib.parse import urlparse

class HTMLFeatureExtractor:
    def __init__(self):
        self.feature_names = [
            # Form analysis features
            'num_forms', 'num_input_fields', 'num_password_fields', 'num_hidden_fields',
            'has_suspicious_form_action', 'form_posts_to_external_domain', 'num_submit_buttons',
            
            # Link analysis features
            'num_external_links', 'num_internal_links', 'suspicious_link_ratio',
            
            # Script analysis features
            'num_scripts', 'num_external_scripts', 'has_obfuscated_js', 'has_javascript_redirects',
            'has_suspicious_scripts',
            
            # Content analysis features
            'title_length', 'has_suspicious_keywords', 'has_urgency_words', 'has_brand_names',
            'text_to_html_ratio', 'page_size_kb',
            
            # Structure analysis features
            'num_iframes', 'num_external_iframes', 'num_images', 'num_external_images',
            
            # Meta and security features
            'has_meta_refresh', 'num_meta_tags', 'has_favicon', 'has_https_forms',
            'has_mixed_content', 'num_suspicious_domains'
        ]
    
    def fetch_html_content(self, url, timeout=10):
        """Fetch HTML content from URL"""
        try:
            headers = {
                'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36'
            }
            response = requests.get(url, headers=headers, timeout=timeout, verify=False)
            response.raise_for_status()
            return response.text, response.url
        except Exception as e:
            print(f"Error fetching {url}: {e}")
            return None, None
    
    def extract_features(self, html_content, url):
        """Extract features from HTML content"""
        if not html_content:
            return [0] * len(self.feature_names)
        
        try:
            soup = BeautifulSoup(html_content, 'html.parser')
            parsed_url = urlparse(url)
            features = {}
            
            # Form analysis
            forms = soup.find_all('form')
            features['num_forms'] = len(forms)
            features['num_input_fields'] = len(soup.find_all('input'))
            features['num_password_fields'] = len(soup.find_all('input', {'type': 'password'}))
            features['num_hidden_fields'] = len(soup.find_all('input', {'type': 'hidden'}))
            features['num_submit_buttons'] = len(soup.find_all(['input', 'button'], {'type': 'submit'}))
            
            # Form action analysis
            suspicious_form_action = 0
            external_form_posts = 0
            https_forms = 0
            
            for form in forms:
                action = form.get('action', '')
                if action:
                    if action.startswith('http'):
                        form_domain = urlparse(action).netloc
                        if form_domain != parsed_url.netloc:
                            external_form_posts += 1
                        if action.startswith('https'):
                            https_forms += 1
                    elif action in ['javascript:', 'mailto:', '#']:
                        suspicious_form_action += 1
            
            features['has_suspicious_form_action'] = 1 if suspicious_form_action > 0 else 0
            features['form_posts_to_external_domain'] = 1 if external_form_posts > 0 else 0
            features['has_https_forms'] = 1 if https_forms > 0 else 0
            
            # Link analysis
            all_links = soup.find_all('a', href=True)
            external_links = 0
            internal_links = 0
            
            for link in all_links:
                href = link['href']
                if href.startswith('http'):
                    link_domain = urlparse(href).netloc
                    if link_domain != parsed_url.netloc:
                        external_links += 1
                    else:
                        internal_links += 1
                else:
                    internal_links += 1
            
            features['num_external_links'] = external_links
            features['num_internal_links'] = internal_links
            total_links = external_links + internal_links
            features['suspicious_link_ratio'] = external_links / max(total_links, 1)
            
            # Script analysis
            scripts = soup.find_all('script')
            features['num_scripts'] = len(scripts)
            
            external_scripts = 0
            obfuscated_js = 0
            suspicious_scripts = 0
            js_redirects = 0
            
            for script in scripts:
                src = script.get('src', '')
                script_content = script.string or ''
                
                if src and src.startswith('http'):
                    script_domain = urlparse(src).netloc
                    if script_domain != parsed_url.netloc:
                        external_scripts += 1
                
                if script_content:
                    if any(pattern in script_content.lower() for pattern in 
                          ['eval(', 'unescape(', 'fromcharcode']):
                        obfuscated_js += 1
                    
                    if any(pattern in script_content.lower() for pattern in 
                          ['window.location', 'document.location', 'location.href']):
                        js_redirects += 1
                    
                    if any(pattern in script_content.lower() for pattern in 
                          ['keylogger', 'password', 'document.cookie']):
                        suspicious_scripts += 1
            
            features['num_external_scripts'] = external_scripts
            features['has_obfuscated_js'] = 1 if obfuscated_js > 0 else 0
            features['has_javascript_redirects'] = 1 if js_redirects > 0 else 0
            features['has_suspicious_scripts'] = 1 if suspicious_scripts > 0 else 0
            
            # iframe analysis
            iframes = soup.find_all('iframe')
            features['num_iframes'] = len(iframes)
            
            external_iframes = 0
            for iframe in iframes:
                src = iframe.get('src', '')
                if src and src.startswith('http'):
                    iframe_domain = urlparse(src).netloc
                    if iframe_domain != parsed_url.netloc:
                        external_iframes += 1
            
            features['num_external_iframes'] = external_iframes
            
            # Content analysis
            title = soup.find('title')
            features['title_length'] = len(title.get_text()) if title else 0
            
            text_content = soup.get_text()
            html_size = len(html_content)
            text_size = len(text_content)
            features['text_to_html_ratio'] = text_size / max(html_size, 1)
            features['page_size_kb'] = html_size / 1024
            
            # Suspicious keywords
            suspicious_keywords = [
                'verify', 'suspended', 'confirm', 'update', 'secure', 'account',
                'login', 'password', 'urgent', 'expire', 'limited', 'restore'
            ]
            
            text_lower = text_content.lower()
            suspicious_keyword_count = sum(1 for keyword in suspicious_keywords if keyword in text_lower)
            features['has_suspicious_keywords'] = 1 if suspicious_keyword_count >= 3 else 0
            
            # Urgency words
            urgency_words = ['urgent', 'immediately', 'expire', 'suspend', 'limited time', 'act now']
            urgency_count = sum(1 for word in urgency_words if word in text_lower)
            features['has_urgency_words'] = 1 if urgency_count > 0 else 0
            
            # Brand names
            brand_names = ['paypal', 'amazon', 'google', 'facebook', 'microsoft', 'apple']
            brand_count = sum(1 for brand in brand_names if brand in text_lower)
            features['has_brand_names'] = 1 if brand_count > 0 else 0
            
            # Image analysis
            images = soup.find_all('img')
            features['num_images'] = len(images)
            
            external_images = 0
            for img in images:
                src = img.get('src', '')
                if src and src.startswith('http'):
                    img_domain = urlparse(src).netloc
                    if img_domain != parsed_url.netloc:
                        external_images += 1
            
            features['num_external_images'] = external_images
            
            # Meta tags
            meta_tags = soup.find_all('meta')
            features['num_meta_tags'] = len(meta_tags)
            
            has_meta_refresh = 0
            for meta in meta_tags:
                if meta.get('http-equiv', '').lower() == 'refresh':
                    has_meta_refresh = 1
                    break
            
            features['has_meta_refresh'] = has_meta_refresh
            
            # Favicon
            features['has_favicon'] = 1 if soup.find('link', rel='icon') or soup.find('link', rel='shortcut icon') else 0
            
            # Mixed content
            features['has_mixed_content'] = 0
            if url.startswith('https'):
                # Check for http resources in https page
                http_resources = 0
                for resource in soup.find_all(['img', 'script', 'link', 'iframe'], src=True):
                    if resource.get('src', '').startswith('http:'):
                        http_resources += 1
                
                for link in soup.find_all('link', href=True):
                    if link.get('href', '').startswith('http:'):
                        http_resources += 1
                
                features['has_mixed_content'] = 1 if http_resources > 0 else 0
            
            # Suspicious domains
            suspicious_domains = 0
            all_domains = []
            
            # Collect all domains from links
            for link in soup.find_all(['a', 'img', 'script', 'iframe', 'form'], href=True):
                href = link.get('href', '')
                if href.startswith('http'):
                    domain = urlparse(href).netloc
                    all_domains.append(domain)
            
            for link in soup.find_all(['img', 'script', 'iframe'], src=True):
                src = link.get('src', '')
                if src.startswith('http'):
                    domain = urlparse(src).netloc
                    all_domains.append(domain)
            
            # Count unique domains
            unique_domains = set(all_domains)
            suspicious_tlds = ['.tk', '.ml', '.ga', '.cf', '.gq', '.click', '.link', '.xyz']
            
            for domain in unique_domains:
                if any(domain.endswith(tld) for tld in suspicious_tlds):
                    suspicious_domains += 1
            
            features['num_suspicious_domains'] = suspicious_domains
            
            return [features[name] for name in self.feature_names]
            
        except Exception as e:
            print(f"Error extracting HTML features: {e}")
            return [0] * len(self.feature_names) 