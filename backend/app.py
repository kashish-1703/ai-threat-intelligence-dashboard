from flask import Flask, request, jsonify
from flask_cors import CORS
import json
import math
import re
import numpy as np
from urllib.parse import urlparse

app = Flask(__name__)
CORS(app)

with open("backend/phishing_model_data.json", "r") as f:
    ml_model_data = json.load(f)

vocabulary = ml_model_data["vocabulary"]
idf_values = ml_model_data["idf"]
coef = np.array(ml_model_data["coef"])
intercept = ml_model_data["intercept"]

def predict_phishing_ml(text):
    """
    Uses exported TF-IDF + Logistic Regression model data to predict
    whether a message is phishing.
    """
    
    words = re.findall(r"\b\w+\b", text.lower())
    
    term_counts = {}
    for word in words:
        if word in vocabulary:
            term_counts[word] = term_counts.get(word, 0) + 1
    
    features = np.zeros(len(vocabulary))
    
    for word, count in term_counts.items():
        index = vocabulary[word]
        tf = count / len(words)
        features[index] = tf * idf_values[index]
    
    raw_score = np.dot(features, coef) + intercept
    
    phishing_probability = 1 / (1 + math.exp(-raw_score))
    
    prediction = "Phishing" if phishing_probability >= 0.5 else "Legitimate"
    
    return {
        "ml_prediction": prediction,
        "ml_confidence": round(phishing_probability * 100, 2)
    }

# Dictionary = keyword -> risk points
THREAT_KEYWORDS = {
    "urgent": 10,
    "verify": 12,
    "password": 15,
    "account suspended": 20,
    "click here": 12,
    "login": 10,
    "bank": 10,
    "payment": 8,
    "security alert": 15,
    "limited time": 8,
}

# Set = fast lookup for suspicious domains/extensions
SUSPICIOUS_TLDS = {".xyz", ".tk", ".zip", ".top", ".club"}

scan_history = []

def analyze_text(text):
    """
    Analyzes message/email text for phishing - like language.
    Returns risk score and flagged words.
    """
    
    text_lower = text.lower()
    score = 0
    flagged_keywords = []
    
    for keyword, points in THREAT_KEYWORDS.items():
        if keyword in text_lower:
            score += points
            flagged_keywords.append(keyword)
    
    return score, flagged_keywords

def analyze_url(url):
    """
    Analyzes a URL for suspicious patterns.
    Returns risk score and URL warning reasons.
    """
    
    score = 0
    warnings = []
    
    parsed_url = urlparse(url)
    domain = parsed_url.netloc.lower()
    
    # Check for suspicious top - level domains
    for tld in SUSPICIOUS_TLDS:
        if domain.endswith(tld):
            score += 20
            warnings.append(f"Suspicious domain ending: {tld}")
    
    # Check if URL uses an IP address instead of a normal domain
    if re.search(r"\d+\.\d+\.\d+\.\d+", domain):
        score += 25
        warnings.append("URL uses an IP address instead of a domain")
    
    # Check for too many subdomains
    if domain.count(".") >= 3:
        score += 15
        warnings.append("URL has many subdomains")
    
    # Check for suspicious words in URL
    suspicious_url_words = ["login", "verify", "secure", "account", "bank"]
    for word in suspicious_url_words:
        if word in url.lower():
            score += 10
            warnings.append(f"Suspicious URL keyword: {word}")
    
    return score, warnings

def get_risk_level(score):
    """
    Converts numeric score into a readable risk level.
    """
    
    if score >= 60:
        return "High Risk"
    elif score >= 30:
        return "Medium Risk"
    else:
        return "Low Risk"

@app.route("/")
def home():
    return jsonify({
        "message": "AI Threat Dashboard backend is running"
    })

@app.route("/analyze", methods=["POST"])
def analyze():
    """
    Main API route.
    Expects JSON like:
    {
        "text": "Your account is suspended. Click here to verify.",
        "url": "http://tdbank-login.xyz"
    }
    """
    
    data = request.get_json()
    
    text = data.get("text", "")
    url = data.get("url", "")
    
    text_score, flagged_keywords = analyze_text(text)
    ml_result = predict_phishing_ml(text) if text else {
        "ml_prediction": "Unknown",
        "ml_confidence": 0
    }
    url_score, url_warnings = analyze_url(url) if url else (0, [])
    
    total_score = text_score + url_score
    
    result = {
        "id": len(scan_history) + 1,
        "input_text": text,
        "input_url": url,
        "risk_score": total_score,
        "risk_level": get_risk_level(total_score),
        "ml_prediction": ml_result["ml_prediction"],
        "ml_confidence": ml_result["ml_confidence"],
        "flagged_keywords": flagged_keywords,
        "url_warnings": url_warnings
    }
    
    scan_history.append(result)
    
    return jsonify(result)

@app.route("/history", methods=["GET"])
def history():
    """
    Returns all previous scan results.
    """
    return jsonify(scan_history)

@app.route("/stats", methods=["GET"])
def stats():
    """
    Returns summary statistics for the dashboard.
    """
    
    total_scans = len(scan_history)
    
    if total_scans == 0:
        return jsonify({
            "total_scans": 0,
            "high_risk_scans": 0,
            "medium_risk_scans": 0,
            "low_risk_scans": 0,
            "average_risk_score": 0
        })
    
    high_risk_scans = 0
    medium_risk_scans = 0
    low_risk_scans = 0
    total_score = 0
    
    for scan in scan_history:
        total_score += scan["risk_score"]
        if scan["risk_level"] == "High Risk":
            high_risk_scans += 1
        elif scan["risk_level"] == "Medium risk":
            medium_risk_scans += 1
        else:
            low_risk_scans += 1
    
    average_risk_score = total_score / total_scans
    
    return jsonify({
        "total_scans": total_scans,
        "high_risk_scans": high_risk_scans,
        "medium_risk_scans": medium_risk_scans,
        "low_risk_scans": low_risk_scans,
        "average_risk_score": round(average_risk_score, 2)
    })

@app.route("/stats")
def get_stats():
    total_scans = len(scan_history)
    
    high_risk = sum(
        1 for scan in scan_history
        if scan["risk_level"] == "High Risk"
    )
    
    medium_risk = sum(
        1 for scan in scan_history
        if scan["risk_level"] == "Medium Risk"
    )
    
    low_risk = sum(
        1 for scan in scan_history
        if scan["risk_level"] == "Low Risk"
    )
    
    return jsonify({
        "total_scans": total_scans,
        "high_risk": high_risk,
        "medium_risk": medium_risk,
        "low_risk": low_risk
    })

if __name__ == "__main__":
    app.run(debug=True)