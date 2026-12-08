"""
Detection Module
URL, HTML, and Combined phishing detection models
"""

from .url_detector import URLPhishingDetector
from .html_detector import HTMLPhishingDetector
from .combined_detector import CombinedPhishingDetector

__all__ = ['URLPhishingDetector', 'HTMLPhishingDetector', 'CombinedPhishingDetector'] 