# PhishCatcher: Client-Side Defense Against Web Spoofing Attacks

PhishCatcher is a machine learning-based security tool for real-time phishing detection, operating entirely on the client side without external server dependencies.

## Project Information Section


## Features

- **URL-Based Phishing Detection**
  - 27 URL structure features
  - Real dataset integration (PhishTank, OpenPhish)
  - 95% accuracy on real data
  - Real-time URL classification

- **HTML Content Analysis**
  - 31 HTML/DOM features
  - Form analysis and suspicious patterns
  - Script and content inspection
  - 100% accuracy on test data

- **Combined Detection System**
  - Integrated decision making
  - Confidence-weighted results
  - Fallback mechanisms
  - Comprehensive threat assessment

## Directory Structure

```
PhishCatcher/
├── ml_models/            # Machine learning components
│   ├── feature_extraction/ # Feature extraction modules
│   │   ├── url_feature_extractor.py
│   │   └── html_feature_extractor.py
│   ├── detection/        # Detection models
│   │   ├── url_detector.py
│   │   ├── html_detector.py
│   │   └── combined_detector.py
│   ├── training/         # Model training scripts
│   │   └── train_models.py
│   └── models/           # Trained model files
│       ├── url_detector_model.pkl
│       ├── html_detector_model.pkl
│       ├── combined_url_detector.pkl
│       └── combined_html_detector.pkl
├── data/                 # Datasets and preprocessing
│   ├── raw/              # Raw datasets
│   │   ├── phishtank_dataset.csv
│   │   └── openphish_dataset.txt
│   ├── processed/        # Processed datasets
│   │   ├── combined_phishing_dataset.csv
│   │   └── balanced_phishing_dataset.csv
│   └── loaders/          # Dataset loading utilities
│       └── dataset_loader.py
├── utils/                # Shared utilities
│   └── analyzer.py       # HTML content analyzer
├── demos/                # Demonstration scripts
│   ├── demo_phishcatcher.py
│   └── interactive_url_tester.py
├── tests/                # Unit and integration tests
│   ├── test_url_detection.py
│   └── test_combined_detection.py
├── extension/            # Browser extension (future)
├── desktop_app/          # Desktop application (future)
├── docs/                 # Documentation (future)
├── phishcatcher.py       # Main entry point
└── requirements.txt      # Python dependencies
```

## Installation

1. Clone the repository:
   ```
   git clone https://github.com/yourusername/phishcatcher.git
   cd phishcatcher
   ```

2. Create and activate a virtual environment:
   ```
   python -m venv phvenv
   source phvenv/bin/activate  # On Windows: phvenv\Scripts\activate
   ```

3. Install dependencies:
   ```
   pip install -r requirements.txt
   ```

## Usage

### Main Commands

```
python phishcatcher.py demo                  # Run the interactive demo
python phishcatcher.py analyze https://example.com  # Analyze a specific URL
python phishcatcher.py train --model url     # Train the URL detection model
python phishcatcher.py test                  # Run tests
python phishcatcher.py interactive           # Start interactive URL tester
```

### Demo

The demo provides an interactive way to explore PhishCatcher's capabilities:

```
python phishcatcher.py demo
```

This will present a menu with options to:
1. Show system overview
2. Demonstrate individual modules
3. Demonstrate the combined system

### URL Analysis

To analyze a specific URL:

```
python phishcatcher.py analyze https://example.com
```

This will provide a comprehensive analysis of the URL, including:
- URL structure analysis
- HTML content analysis (if available)
- Combined decision with confidence score

### Interactive URL Tester

For testing multiple URLs in an interactive session:

```
python phishcatcher.py interactive
```

### Training Models

To train the models:

```
python phishcatcher.py train --model all  # Train all models
python phishcatcher.py train --model url  # Train only URL model
python phishcatcher.py train --model html # Train only HTML model
```

Use `--use-synthetic-data` to train with synthetic data instead of real data:

```
python phishcatcher.py train --model all --use-synthetic-data
```

### Running Tests

To run the tests:

```
python phishcatcher.py test  # Run all tests
python phishcatcher.py test --test-module url  # Test URL detection
python phishcatcher.py test --test-module combined  # Test combined detection
```

## Technical Specifications

- **Machine Learning:** Random Forest Classifier
- **Data Sources:** PhishTank, OpenPhish, Generated datasets
- **Feature Engineering:** URL + HTML structure analysis
- **Model Persistence:** Trained models saved and loadable
- **Real-time Analysis:** Both URL and content inspection

## Future Work

- Browser extension implementation
- Desktop application development
- Visual similarity analysis
- Behavioral analysis
- Continuous model updates

## License

This project is for educational purposes only. Not for commercial use. 