"""
URL Phishing Detector for PhishCatcher
Detects phishing URLs using machine learning
"""

import pandas as pd
import numpy as np
import re
import urllib.parse
from urllib.parse import urlparse
from sklearn.model_selection import train_test_split
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import accuracy_score, classification_report, confusion_matrix
from sklearn.preprocessing import StandardScaler
import joblib
import warnings
warnings.filterwarnings('ignore')

# Import feature extractor and dataset loader
from ml_models.feature_extraction.url_feature_extractor import URLFeatureExtractor
from data.loaders.dataset_loader import PhishingDatasetLoader

class URLPhishingDetector:
    def __init__(self):
        self.model = None
        self.scaler = StandardScaler()
        self.feature_extractor = URLFeatureExtractor()
        self.feature_names = self.feature_extractor.feature_names
        self.dataset_loader = PhishingDatasetLoader()
        
    def extract_features(self, url):
        """Extract features from a given URL"""
        return self.feature_extractor.extract_features(url)
    
    def load_real_datasets(self, use_balanced=True):
        """
        Load real phishing datasets from various sources
        """
        print("🌐 Loading real phishing datasets...")
        
        # Load all available datasets
        combined_data = self.dataset_loader.load_all_datasets()
        
        if combined_data is not None:
            # Save combined dataset
            self.dataset_loader.save_combined_dataset()
            
            if use_balanced:
                # Create balanced dataset
                balanced_data = self.dataset_loader.get_balanced_dataset()
                if balanced_data is not None:
                    balanced_data.to_csv("data/processed/balanced_phishing_dataset.csv", index=False)
                    return balanced_data
                else:
                    return combined_data
            else:
                return combined_data
        else:
            print("❌ Failed to load real datasets, falling back to generated data")
            return None
    
    def train_model_with_real_data(self, use_real_data=True, dataset_path=None):
        """Train the phishing detection model with real or generated data"""
        
        if dataset_path:
            print(f"📁 Loading dataset from {dataset_path}")
            df = pd.read_csv(dataset_path)
        elif use_real_data:
            print("🌐 Using real datasets...")
            df = self.load_real_datasets()
            if df is None:
                print("⚠️  Falling back to generated sample data...")
                df = self._generate_sample_dataset()
        else:
            print("🔧 Using generated sample data...")
            df = self._generate_sample_dataset()
        
        if df is None or len(df) == 0:
            raise ValueError("No data available for training")
        
        print(f"📊 Dataset Statistics:")
        print(f"  Total URLs: {len(df)}")
        print(f"  Legitimate URLs: {sum(df['label'] == 0)}")
        print(f"  Phishing URLs: {sum(df['label'] == 1)}")
        
        if 'source' in df.columns:
            print(f"  Data Sources:")
            source_counts = df['source'].value_counts()
            for source, count in source_counts.items():
                print(f"    {source}: {count} URLs")
        
        print("\n🔧 Extracting features...")
        # Extract features for all URLs
        X = []
        y = df['label'].values
        
        valid_indices = []
        for i, url in enumerate(df['url']):
            try:
                features = self.extract_features(url)
                X.append(features)
                valid_indices.append(i)
            except Exception as e:
                print(f"⚠️  Skipping invalid URL: {url}")
                continue
        
        X = np.array(X)
        y = y[valid_indices]
        
        print(f"✅ Successfully extracted features from {len(X)} URLs")
        
        # Split the data
        X_train, X_test, y_train, y_test = train_test_split(
            X, y, test_size=0.2, random_state=42, stratify=y
        )
        
        # Scale features
        X_train_scaled = self.scaler.fit_transform(X_train)
        X_test_scaled = self.scaler.transform(X_test)
        
        # Train Random Forest model
        print("🤖 Training Random Forest model...")
        self.model = RandomForestClassifier(
            n_estimators=100,
            max_depth=10,
            random_state=42,
            class_weight='balanced'
        )
        
        self.model.fit(X_train_scaled, y_train)
        
        # Evaluate model
        y_pred = self.model.predict(X_test_scaled)
        accuracy = accuracy_score(y_test, y_pred)
        
        print(f"✅ Model trained with {accuracy:.4f} accuracy")
        print("\n📊 Classification Report:")
        print(classification_report(y_test, y_pred, target_names=['Legitimate', 'Phishing']))
        
        return accuracy
    
    def _generate_sample_dataset(self, num_samples=2000):
        """Generate a sample dataset for testing and development"""
        print("🔧 Generating sample dataset...")
        
        # Create legitimate URLs
        legitimate_urls = self.dataset_loader.create_legitimate_dataset(num_samples // 2)
        
        # Create phishing URLs
        phishing_patterns = [
            "http://secure-{}.{}/login.php",
            "https://account-verify-{}.{}/secure",
            "http://banking-secure-{}.{}/confirm",
            "https://{}-verification.{}/account",
            "http://login-secure-{}.{}/auth"
        ]
        
        suspicious_domains = ['tk', 'ml', 'ga', 'cf', 'gq', 'xyz', 'top', 'club']
        
        phishing_urls = []
        for i in range(num_samples // 2):
            pattern = np.random.choice(phishing_patterns)
            domain = np.random.choice(suspicious_domains)
            rand_num = np.random.randint(1000, 9999)
            brand = np.random.choice(['paypal', 'amazon', 'apple', 'microsoft', 'google', 'facebook'])
            url = pattern.format(brand, domain)
            phishing_urls.append(url)
        
        phishing_df = pd.DataFrame({
            'url': phishing_urls,
            'label': [1] * len(phishing_urls)
        })
        
        # Combine datasets
        combined_df = pd.concat([legitimate_urls, phishing_df], ignore_index=True)
        combined_df = combined_df.sample(frac=1).reset_index(drop=True)  # Shuffle
        
        print(f"✅ Generated sample dataset with {len(combined_df)} URLs")
        print(f"   Legitimate: {len(legitimate_urls)}")
        print(f"   Phishing: {len(phishing_df)}")
        
        return combined_df
    
    def predict_url(self, url):
        """Predict if a URL is phishing or legitimate"""
        if self.model is None:
            raise ValueError("Model not trained. Call train_model_with_real_data() first.")
        
        # Extract features
        features = self.extract_features(url)
        
        # Scale features
        scaled_features = self.scaler.transform([features])
        
        # Get prediction probabilities
        probs = self.model.predict_proba(scaled_features)[0]
        
        # Get class prediction
        prediction = 'Legitimate' if probs[0] > probs[1] else 'Phishing'
        confidence = max(probs)
        
        return {
            'url': url,
            'prediction': prediction,
            'confidence': confidence,
            'legitimate_probability': probs[0],
            'phishing_probability': probs[1]
        }
    
    def save_model(self, model_path='ml_models/models/url_detector_model.pkl'):
        """Save the trained model to disk"""
        if self.model is None:
            raise ValueError("No model to save. Train the model first.")
        
        # Save model, scaler, and feature names
        joblib.dump({
            'model': self.model,
            'scaler': self.scaler,
            'feature_names': self.feature_names
        }, model_path)
        
        print(f"✅ Model saved to {model_path}")
    
    def load_model(self, model_path='ml_models/models/url_detector_model.pkl'):
        """Load a trained model from disk"""
        try:
            data = joblib.load(model_path)
            self.model = data['model']
            self.scaler = data['scaler']
            self.feature_names = data['feature_names']
            print(f"✅ Model loaded from {model_path}")
            return True
        except Exception as e:
            print(f"❌ Error loading model: {e}")
            return False 