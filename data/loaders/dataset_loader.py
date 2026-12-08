"""
PhishCatcher Dataset Loader
Utilities for loading and preprocessing phishing datasets
"""

import pandas as pd
import numpy as np
import requests
import json
import csv
from urllib.parse import urlparse
import os
from datetime import datetime
import time
import zipfile
import io

class PhishingDatasetLoader:
    def __init__(self):
        self.datasets = {}
        self.combined_dataset = None
        
    def download_phishtank_dataset(self, save_path="data/raw/phishtank_dataset.csv"):
        """
        Download PhishTank dataset
        Note: PhishTank requires API key for full access, this uses their public feed
        """
        print("Downloading PhishTank dataset...")
        
        try:
            # PhishTank public feed (limited but free)
            url = "http://data.phishtank.com/data/online-valid.csv"
            
            response = requests.get(url, timeout=30)
            response.raise_for_status()
            
            # Ensure directory exists
            os.makedirs(os.path.dirname(save_path), exist_ok=True)
            
            # Save raw data
            with open(save_path, 'wb') as f:
                f.write(response.content)
            
            # Load into pandas
            df = pd.read_csv(save_path)
            df['label'] = 1  # All PhishTank URLs are phishing
            df = df.rename(columns={'url': 'url'})
            
            print(f"Downloaded {len(df)} phishing URLs from PhishTank")
            self.datasets['phishtank'] = df[['url', 'label']]
            
            return df[['url', 'label']]
            
        except Exception as e:
            print(f"Error downloading PhishTank dataset: {e}")
            return None
    
    def download_openphish_dataset(self, save_path="data/raw/openphish_dataset.txt"):
        """
        Download OpenPhish dataset
        """
        print("Downloading OpenPhish dataset...")
        
        try:
            # OpenPhish free feed
            url = "https://openphish.com/feed.txt"
            
            response = requests.get(url, timeout=30)
            response.raise_for_status()
            
            # Ensure directory exists
            os.makedirs(os.path.dirname(save_path), exist_ok=True)
            
            # Save raw data
            with open(save_path, 'w') as f:
                f.write(response.text)
            
            # Parse URLs
            urls = response.text.strip().split('\n')
            urls = [url.strip() for url in urls if url.strip()]
            
            # Create DataFrame
            df = pd.DataFrame({
                'url': urls,
                'label': [1] * len(urls)  # All are phishing
            })
            
            print(f"Downloaded {len(df)} phishing URLs from OpenPhish")
            self.datasets['openphish'] = df
            
            return df
            
        except Exception as e:
            print(f"Error downloading OpenPhish dataset: {e}")
            return None
    
    def load_uci_phishing_dataset(self):
        """
        Load UCI Phishing Websites Dataset
        This is a feature-based dataset, we'll extract URLs if available
        """
        print("Attempting to load UCI Phishing Dataset...")
        
        try:
            # UCI dataset URL (if available)
            url = "https://archive.ics.uci.edu/ml/machine-learning-databases/00327/Phishing%20Websites%20Features.csv"
            
            response = requests.get(url, timeout=30)
            if response.status_code == 200:
                df = pd.read_csv(io.StringIO(response.text))
                print(f"Loaded UCI dataset with {len(df)} samples")
                return df
            else:
                print("UCI dataset not directly accessible")
                return None
                
        except Exception as e:
            print(f"Error loading UCI dataset: {e}")
            return None
    
    def create_legitimate_dataset(self, num_urls=1000):
        """
        Create legitimate URLs dataset from popular websites
        """
        print("Creating legitimate URLs dataset...")
        
        # Popular legitimate domains
        legitimate_domains = [
            # Search engines
            "google.com", "bing.com", "yahoo.com", "duckduckgo.com",
            
            # Social media
            "facebook.com", "twitter.com", "instagram.com", "linkedin.com",
            "youtube.com", "tiktok.com", "snapchat.com", "pinterest.com",
            
            # E-commerce
            "amazon.com", "ebay.com", "walmart.com", "target.com",
            "bestbuy.com", "costco.com", "homedepot.com", "lowes.com",
            
            # Technology
            "microsoft.com", "apple.com", "google.com", "github.com",
            "stackoverflow.com", "mozilla.org", "adobe.com", "nvidia.com",
            
            # Financial
            "paypal.com", "chase.com", "bankofamerica.com", "wellsfargo.com",
            "americanexpress.com", "visa.com", "mastercard.com",
            
            # News and media
            "cnn.com", "bbc.com", "reuters.com", "nytimes.com",
            "washingtonpost.com", "theguardian.com", "forbes.com",
            
            # Educational
            "wikipedia.org", "mit.edu", "stanford.edu", "harvard.edu",
            "coursera.org", "khanacademy.org", "edx.org",
            
            # Government
            "gov.uk", "usa.gov", "irs.gov", "fbi.gov",
            
            # Entertainment
            "netflix.com", "spotify.com", "twitch.tv", "reddit.com",
            "imgur.com", "discord.com"
        ]
        
        legitimate_urls = []
        protocols = ["https://", "https://www."]
        paths = ["", "/", "/home", "/about", "/login", "/contact", "/products", "/services"]
        
        for _ in range(num_urls):
            domain = np.random.choice(legitimate_domains)
            protocol = np.random.choice(protocols)
            path = np.random.choice(paths)
            
            url = f"{protocol}{domain}{path}"
            legitimate_urls.append(url)
        
        df = pd.DataFrame({
            'url': legitimate_urls,
            'label': [0] * len(legitimate_urls)  # 0 for legitimate
        })
        
        print(f"Created {len(df)} legitimate URLs")
        self.datasets['legitimate'] = df
        
        return df
    
    def load_malware_urls_dataset(self):
        """
        Load malware URLs dataset from public sources
        """
        print("Loading malware URLs dataset...")
        
        try:
            # URLVoid malware URLs (example - may need different source)
            # This is a placeholder - you might need to find specific sources
            malware_patterns = [
                "http://malicious-site-{}.tk/malware",
                "https://virus-download-{}.ml/file.exe",
                "http://fake-antivirus-{}.ga/scan",
                "https://trojan-{}.cf/download",
                "http://malware-{}.click/install"
            ]
            
            malware_urls = []
            for i in range(500):
                pattern = np.random.choice(malware_patterns)
                url = pattern.format(np.random.randint(1, 9999))
                malware_urls.append(url)
            
            df = pd.DataFrame({
                'url': malware_urls,
                'label': [1] * len(malware_urls)  # 1 for malicious
            })
            
            print(f"Generated {len(df)} malware URLs")
            self.datasets['malware'] = df
            
            return df
            
        except Exception as e:
            print(f"Error loading malware URLs: {e}")
            return None
    
    def load_all_datasets(self):
        """
        Load all available datasets and combine them
        """
        print("Loading all phishing datasets...")
        
        # Try to download PhishTank dataset
        phishtank_df = self.download_phishtank_dataset()
        if phishtank_df is not None:
            phishtank_df['source'] = 'phishtank'
            print(f"Added {len(phishtank_df)} PhishTank URLs")
        
        # Try to download OpenPhish dataset
        openphish_df = self.download_openphish_dataset()
        if openphish_df is not None:
            openphish_df['source'] = 'openphish'
            print(f"Added {len(openphish_df)} OpenPhish URLs")
        
        # Generate malware URLs
        malware_df = self.load_malware_urls_dataset()
        if malware_df is not None:
            malware_df['source'] = 'malware'
            print(f"Added {len(malware_df)} malware URLs")
        
        # Generate legitimate URLs
        legitimate_df = self.create_legitimate_dataset(num_urls=5000)
        if legitimate_df is not None:
            legitimate_df['source'] = 'legitimate'
            print(f"Added {len(legitimate_df)} legitimate URLs")
        
        # Combine all available datasets
        dfs = []
        
        if phishtank_df is not None:
            dfs.append(phishtank_df)
        
        if openphish_df is not None:
            dfs.append(openphish_df)
        
        if malware_df is not None:
            dfs.append(malware_df)
        
        if legitimate_df is not None:
            dfs.append(legitimate_df)
        
        if not dfs:
            print("❌ No datasets available")
            return None
        
        combined_df = pd.concat(dfs, ignore_index=True)
        
        # Remove duplicates
        combined_df = combined_df.drop_duplicates(subset=['url'])
        
        print(f"✅ Combined dataset created with {len(combined_df)} URLs")
        print(f"   Legitimate: {sum(combined_df['label'] == 0)}")
        print(f"   Phishing: {sum(combined_df['label'] == 1)}")
        
        self.combined_dataset = combined_df
        return combined_df
    
    def save_combined_dataset(self, filename="data/processed/combined_phishing_dataset.csv"):
        """Save the combined dataset to a CSV file"""
        if self.combined_dataset is None:
            print("❌ No combined dataset available. Call load_all_datasets() first.")
            return False
        
        # Ensure directory exists
        os.makedirs(os.path.dirname(filename), exist_ok=True)
        
        self.combined_dataset.to_csv(filename, index=False)
        print(f"✅ Combined dataset saved to {filename}")
        return True
    
    def get_balanced_dataset(self, max_samples_per_class=5000):
        """Get a balanced dataset with equal number of legitimate and phishing URLs"""
        if self.combined_dataset is None:
            print("❌ No combined dataset available. Call load_all_datasets() first.")
            return None
        
        # Split by label
        legitimate = self.combined_dataset[self.combined_dataset['label'] == 0]
        phishing = self.combined_dataset[self.combined_dataset['label'] == 1]
        
        # Determine sample size
        sample_size = min(max_samples_per_class, len(legitimate), len(phishing))
        
        # Sample from each class
        if len(legitimate) > sample_size:
            legitimate = legitimate.sample(sample_size, random_state=42)
        
        if len(phishing) > sample_size:
            phishing = phishing.sample(sample_size, random_state=42)
        
        # Combine and shuffle
        balanced_df = pd.concat([legitimate, phishing], ignore_index=True)
        balanced_df = balanced_df.sample(frac=1, random_state=42).reset_index(drop=True)
        
        print(f"✅ Balanced dataset created with {len(balanced_df)} URLs")
        print(f"   Legitimate: {len(legitimate)}")
        print(f"   Phishing: {len(phishing)}")
        
        # Save to file
        balanced_file = "data/processed/balanced_phishing_dataset.csv"
        os.makedirs(os.path.dirname(balanced_file), exist_ok=True)
        balanced_df.to_csv(balanced_file, index=False)
        print(f"✅ Balanced dataset saved to {balanced_file}")
        
        return balanced_df 