# 🛡️ AI-Based Cyberattack Detection System

A real-time cyberattack detection system that uses Machine Learning techniques to identify malicious URLs, suspicious IP addresses, and common cyber threats such as phishing, malware, and DDoS attacks.

The system focuses on fast threat analysis, feature extraction, and intelligent risk prediction using AI models.

---

# 📌 Project Objective

The main objective of this project is to improve cybersecurity by detecting potentially harmful activities using machine learning models instead of only relying on traditional rule-based security systems.

The system analyzes:
- URLs
- IP addresses
- Network behavior patterns

and predicts whether they are safe or malicious.

---

# 🚀 Features

## 🔍 Threat Detection
- Phishing URL detection
- Malware link analysis
- Suspicious IP analysis
- DDoS pattern identification
- Basic anomaly detection

## 🤖 Machine Learning Models

The project uses multiple ML algorithms for classification:
- Random Forest
- Logistic Regression
- Support Vector Machine (SVM)
- XGBoost

## ⚡ Real-Time Analysis
- Fast URL/IP analysis
- Risk score generation
- Threat category prediction

## 📊 Dashboard & Monitoring
- Interactive dashboard using Streamlit
- Live analysis reports
- Visualization of threat statistics

---

# 🏗️ System Architecture

## Frontend
- Streamlit Dashboard

## Backend
- FastAPI

## Database
- MongoDB

## Caching
- Redis

## Deployment
- Docker

---

# 🧠 Working of the System

1. User submits a URL or IP address  
2. System extracts important security-related features  
3. ML models analyze the extracted data  
4. Threat score and attack type are predicted  
5. Results are displayed on the dashboard

---

# 🔑 Feature Extraction

## URL Features
- URL length
- Number of special characters
- HTTPS usage
- Number of dots/subdomains
- Suspicious keywords

## IP Features
- IP reputation
- Request behavior
- Geographic information

---

# 🎯 Attack Types Covered

## Phishing
Detects fake websites designed to steal user credentials.

## Malware
Identifies malicious links and suspicious files.

## DDoS Attacks
Detects abnormal traffic behavior and request flooding.

## Probe Attacks
Detects scanning and reconnaissance activities.

---

# 📈 Performance

- High detection accuracy for known attacks
- Low false positive rate
- Fast response time for analysis

---

# 🛠️ Technologies Used

| Category | Technologies |
|---|---|
| Programming Language | Python |
| Backend Framework | FastAPI |
| Database | MongoDB |
| Cache | Redis |
| Dashboard | Streamlit |
| ML Libraries | Scikit-learn, XGBoost |
| Deployment | Docker |

---

# 📂 Project Structure

```bash
project/
│
├── api/
├── models/
├── dashboard/
├── database/
├── scripts/
├── tests/
├── requirements.txt
└── README.md
```

---

# ⚙️ Installation

## Clone Repository

```bash
git clone <repository-url>
cd cyberattack-detection-system
```

## Install Dependencies

```bash
pip install -r requirements.txt
```

## Run the System

```bash
python scripts/start_system.py
```

---

# 📊 API Example

```python
import requests

response = requests.post(
    "http://localhost:8000/analyze",
    json={
        "target": "https://example.com",
        "type": "url"
    }
)

print(response.json())
```

---

# 🧪 Testing

Run test cases using:

```bash
pytest
```

---

# 🔒 Security Features

- API authentication
- Secure data storage
- Threat logging
- Role-based access handling

---

# 🌟 Future Improvements

- Deep learning integration
- Better anomaly detection
- Cloud deployment
- Advanced threat intelligence APIs
- Real-time traffic monitoring

---

# 📚 Conclusion

This project demonstrates how Machine Learning can improve cybersecurity by automatically detecting malicious activities and reducing dependency on traditional static security rules.

The system provides faster analysis, better scalability, and intelligent threat prediction for modern cyber threats.
