"""
HTML Content Analyzer for PhishCatcher
Analyzes HTML content for phishing indicators
"""

import requests
from bs4 import BeautifulSoup
import re
from urllib.parse import urlparse, urljoin
from collections import Counter
import time

class HTMLContentAnalyzer:
    def __init__(self):
        self.user_agent = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36'
        
    def fetch_content(self, url, timeout=10):
        """Fetch HTML content from URL"""
        try:
            headers = {'User-Agent': self.user_agent}
            response = requests.get(url, headers=headers, timeout=timeout, verify=False)
            response.raise_for_status()
            return response.text, response.url
        except Exception as e:
            print(f"Error fetching {url}: {e}")
            return None, None
    
    def analyze_content(self, html_content, url):
        """Analyze HTML content for phishing indicators"""
        if not html_content:
            return {
                'url': url,
                'error': 'No HTML content available'
            }
        
        soup = BeautifulSoup(html_content, 'html.parser')
        parsed_url = urlparse(url)
        
        # Analysis results
        results = {
            'url': url,
            'domain': parsed_url.netloc,
            'content_length': len(html_content),
            'title': self._get_title(soup),
            'forms': self._analyze_forms(soup, parsed_url),
            'links': self._analyze_links(soup, parsed_url),
            'scripts': self._analyze_scripts(soup, parsed_url),
            'iframes': self._analyze_iframes(soup, parsed_url),
            'images': self._analyze_images(soup, parsed_url),
            'security_indicators': self._analyze_security(soup, parsed_url, url),
            'content_analysis': self._analyze_text_content(soup),
            'suspicious_elements': []
        }
        
        # Add suspicious elements based on analysis
        self._identify_suspicious_elements(results)
        
        return results
    
    def _get_title(self, soup):
        """Get page title"""
        title_tag = soup.find('title')
        if title_tag:
            return title_tag.get_text().strip()
        return None
    
    def _analyze_forms(self, soup, parsed_url):
        """Analyze forms for phishing indicators"""
        forms = soup.find_all('form')
        
        form_analysis = {
            'count': len(forms),
            'has_password_field': False,
            'external_actions': [],
            'suspicious_actions': []
        }
        
        for form in forms:
            # Check for password fields
            password_fields = form.find_all('input', {'type': 'password'})
            if password_fields:
                form_analysis['has_password_field'] = True
            
            # Check form action
            action = form.get('action', '')
            if action:
                if action.startswith('http'):
                    action_domain = urlparse(action).netloc
                    if action_domain != parsed_url.netloc:
                        form_analysis['external_actions'].append(action)
                elif action in ['javascript:', 'mailto:', '#']:
                    form_analysis['suspicious_actions'].append(action)
        
        return form_analysis
    
    def _analyze_links(self, soup, parsed_url):
        """Analyze links for phishing indicators"""
        links = soup.find_all('a', href=True)
        
        link_analysis = {
            'count': len(links),
            'external_count': 0,
            'internal_count': 0,
            'suspicious_domains': [],
            'masked_links': []
        }
        
        suspicious_tlds = ['.tk', '.ml', '.ga', '.cf', '.gq', '.click', '.link', '.xyz']
        external_domains = []
        
        for link in links:
            href = link.get('href', '')
            
            # Skip empty links
            if not href or href == '#':
                continue
                
            # Check for absolute URLs
            if href.startswith('http'):
                link_domain = urlparse(href).netloc
                
                # External link
                if link_domain != parsed_url.netloc:
                    link_analysis['external_count'] += 1
                    external_domains.append(link_domain)
                    
                    # Check for suspicious TLDs
                    if any(link_domain.endswith(tld) for tld in suspicious_tlds):
                        link_analysis['suspicious_domains'].append(link_domain)
                else:
                    link_analysis['internal_count'] += 1
            else:
                link_analysis['internal_count'] += 1
            
            # Check for masked links
            link_text = link.get_text().strip().lower()
            if link_text and href.startswith('http'):
                link_domain = urlparse(href).netloc.lower()
                
                # Check if link text contains a different domain than href
                for domain in ['paypal', 'amazon', 'apple', 'microsoft', 'google', 'facebook', 'bank']:
                    if domain in link_text and domain not in link_domain:
                        link_analysis['masked_links'].append({
                            'text': link_text,
                            'href': href
                        })
                        break
        
        # Count unique external domains
        link_analysis['unique_external_domains'] = len(set(external_domains))
        
        return link_analysis
    
    def _analyze_scripts(self, soup, parsed_url):
        """Analyze scripts for phishing indicators"""
        scripts = soup.find_all('script')
        
        script_analysis = {
            'count': len(scripts),
            'external_count': 0,
            'obfuscated_scripts': 0,
            'suspicious_functions': []
        }
        
        suspicious_patterns = [
            'eval\\(', 'unescape\\(', 'fromCharCode', 'document\\.cookie',
            'document\\.location', 'window\\.location', 'location\\.href',
            'keylogger', 'password', 'credentials', 'login'
        ]
        
        for script in scripts:
            # Check for external scripts
            src = script.get('src', '')
            if src and src.startswith('http'):
                script_domain = urlparse(src).netloc
                if script_domain != parsed_url.netloc:
                    script_analysis['external_count'] += 1
            
            # Check script content
            content = script.string
            if content:
                # Check for obfuscated code
                if re.search(r'eval\s*\(', content) or re.search(r'unescape\s*\(', content):
                    script_analysis['obfuscated_scripts'] += 1
                
                # Check for suspicious functions
                for pattern in suspicious_patterns:
                    if re.search(pattern, content, re.IGNORECASE):
                        script_analysis['suspicious_functions'].append(pattern)
        
        # Remove duplicates
        script_analysis['suspicious_functions'] = list(set(script_analysis['suspicious_functions']))
        
        return script_analysis
    
    def _analyze_iframes(self, soup, parsed_url):
        """Analyze iframes for phishing indicators"""
        iframes = soup.find_all('iframe')
        
        iframe_analysis = {
            'count': len(iframes),
            'hidden_iframes': 0,
            'external_iframes': []
        }
        
        for iframe in iframes:
            # Check for hidden iframes
            style = iframe.get('style', '')
            if 'display: none' in style or 'visibility: hidden' in style:
                iframe_analysis['hidden_iframes'] += 1
            
            # Check for external sources
            src = iframe.get('src', '')
            if src and src.startswith('http'):
                iframe_domain = urlparse(src).netloc
                if iframe_domain != parsed_url.netloc:
                    iframe_analysis['external_iframes'].append(src)
        
        return iframe_analysis
    
    def _analyze_images(self, soup, parsed_url):
        """Analyze images for brand logos and other indicators"""
        images = soup.find_all('img')
        
        image_analysis = {
            'count': len(images),
            'external_images': 0,
            'potential_logos': []
        }
        
        # Brand names to look for in image alt text or src
        brands = ['paypal', 'amazon', 'apple', 'microsoft', 'google', 'facebook', 'visa', 'mastercard']
        
        for img in images:
            src = img.get('src', '')
            alt = img.get('alt', '').lower()
            
            # Check for external images
            if src and src.startswith('http'):
                img_domain = urlparse(src).netloc
                if img_domain != parsed_url.netloc:
                    image_analysis['external_images'] += 1
            
            # Check for brand logos
            for brand in brands:
                if (brand in alt) or (src and brand in src.lower()):
                    image_analysis['potential_logos'].append({
                        'brand': brand,
                        'src': src,
                        'alt': alt
                    })
                    break
        
        return image_analysis
    
    def _analyze_security(self, soup, parsed_url, url):
        """Analyze security indicators"""
        security = {
            'https': url.startswith('https'),
            'has_mixed_content': False,
            'has_meta_refresh': False,
            'has_favicon': False
        }
        
        # Check for mixed content
        if url.startswith('https'):
            for tag in soup.find_all(['img', 'script', 'link', 'iframe'], src=True):
                src = tag.get('src', '')
                if src.startswith('http:'):
                    security['has_mixed_content'] = True
                    break
        
        # Check for meta refresh
        meta_refresh = soup.find('meta', {'http-equiv': 'refresh'})
        if meta_refresh:
            security['has_meta_refresh'] = True
        
        # Check for favicon
        favicon = soup.find('link', {'rel': ['icon', 'shortcut icon']})
        if favicon:
            security['has_favicon'] = True
        
        return security
    
    def _analyze_text_content(self, soup):
        """Analyze text content for suspicious patterns"""
        # Get all text
        text = soup.get_text().lower()
        
        content_analysis = {
            'text_length': len(text),
            'urgency_words': 0,
            'security_words': 0,
            'brand_mentions': [],
            'common_words': []
        }
        
        # Check for urgency words
        urgency_words = ['urgent', 'immediately', 'alert', 'warning', 'limited time', 
                        'expire', 'suspended', 'verify', 'authenticate', 'required']
        
        for word in urgency_words:
            if word in text:
                content_analysis['urgency_words'] += 1
        
        # Check for security-related words
        security_words = ['password', 'account', 'login', 'secure', 'security', 'verify', 
                         'authentication', 'unauthorized', 'access', 'identity']
        
        for word in security_words:
            if word in text:
                content_analysis['security_words'] += 1
        
        # Check for brand mentions
        brands = ['paypal', 'amazon', 'apple', 'microsoft', 'google', 'facebook', 
                 'bank of america', 'chase', 'wells fargo', 'citibank']
        
        for brand in brands:
            if brand in text:
                content_analysis['brand_mentions'].append(brand)
        
        # Get most common words
        words = re.findall(r'\b\w+\b', text)
        word_counts = Counter(words).most_common(10)
        content_analysis['common_words'] = word_counts
        
        return content_analysis
    
    def _identify_suspicious_elements(self, results):
        """Identify suspicious elements based on analysis results"""
        suspicious = []
        
        # Check forms
        forms = results['forms']
        if forms['has_password_field'] and forms['external_actions']:
            suspicious.append('Password form submits to external domain')
        
        # Check links
        links = results['links']
        if links['masked_links']:
            suspicious.append('Contains masked links (text doesn\'t match URL)')
        if links['suspicious_domains']:
            suspicious.append(f"Links to suspicious domains: {', '.join(links['suspicious_domains'][:3])}")
        
        # Check scripts
        scripts = results['scripts']
        if scripts['obfuscated_scripts'] > 0:
            suspicious.append('Contains obfuscated JavaScript')
        if scripts['suspicious_functions']:
            suspicious.append(f"Uses suspicious JS functions: {', '.join(scripts['suspicious_functions'][:3])}")
        
        # Check iframes
        iframes = results['iframes']
        if iframes['hidden_iframes'] > 0:
            suspicious.append('Contains hidden iframes')
        
        # Check security indicators
        security = results['security_indicators']
        if not security['https']:
            suspicious.append('Not using HTTPS')
        if security['has_mixed_content']:
            suspicious.append('Contains mixed content (HTTP resources on HTTPS page)')
        if security['has_meta_refresh']:
            suspicious.append('Uses meta refresh (possible automatic redirect)')
        
        # Check content
        content = results['content_analysis']
        if content['urgency_words'] >= 3:
            suspicious.append('Uses urgency language')
        
        # Brand spoofing indicators
        if content['brand_mentions'] and results['title']:
            title = results['title'].lower()
            domain = results['domain'].lower()
            
            for brand in content['brand_mentions']:
                if brand in title and brand not in domain:
                    suspicious.append(f"Possible {brand.title()} spoofing (mentioned in title but not in domain)")
        
        # Add suspicious elements to results
        results['suspicious_elements'] = suspicious
    
    def comprehensive_analysis(self, url):
        """Perform comprehensive analysis of a URL"""
        start_time = time.time()
        
        print(f"🔍 Analyzing {url}...")
        
        # Fetch content
        html_content, final_url = self.fetch_content(url)
        
        if not html_content:
            return {
                'url': url,
                'error': 'Failed to fetch content',
                'analysis_time': time.time() - start_time
            }
        
        # Analyze content
        results = self.analyze_content(html_content, final_url or url)
        results['analysis_time'] = time.time() - start_time
        
        # Calculate suspicion score
        suspicion_score = len(results['suspicious_elements'])
        
        if results['forms']['has_password_field'] and results['forms']['external_actions']:
            suspicion_score += 3  # Extra weight for password forms with external actions
        
        if not results['security_indicators']['https']:
            suspicion_score += 2  # Extra weight for non-HTTPS
        
        results['suspicion_score'] = suspicion_score
        results['is_suspicious'] = suspicion_score >= 3
        
        return results 