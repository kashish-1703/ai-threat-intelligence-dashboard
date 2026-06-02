# AI Threat Intelligence Dashboard

## Overview

AI Threat Intelligence Dashboard is a full-stack cybersecurity application that analyzes suspicious messages and
URLs to identify potential phishing threats. The platform combines traditional rule-based threat detection
techniques with machine learning-powered phishing classification to provide risk assessments, confidence scores,
and threat analytics.
The project was built to explore the intersection of cybersecurity, artificial intelligence, and full-stack
software engineering.

## Features

### Threat Analysis
- Analyze suspicious messages and emails for phishing indicators
- Detect high-risk keywords commonly used in phishing attacks
- Calculate the overall threat risk scores
- Categorize threats as Low Risk, Medium Risk, or High Risk

### URL Analysis
- Detect susipicious top-level domains (TLDs)
- Identify phishing-related URL keywords
- Flag URLs that use IP addresses instead of domain names
- Detect excessive subdomain usage

### Machine Learning Detection
- NLP-based phishing classification using TF-IDF feature extraction
- Logistic Regression machine learning model
- Phishing prediction output
- Confidence score generation

### Dashboard Analytics
- Historical scan tracking
- Threat statistics dashboard
- Average risk score calculations
- Risk category distribution

### System Architecture
React Frontent -> Rest API Requests -> Flask Backend -> Rule-Based Engine (Keyword + URL analysis) + ML Classifier
(TF-IDF NLP + Logistic Regression) -> Threat Assessment -> Dashboard Results

## Tech Stack

### Frontend
- React
- Javascript
- CSS
- Vite

### Backend
- Python
- Flask
- Flask-CORS
- REST APIs

### Machine Learning
- Scikit-learn
- TF-IDF Vectorization
- Logistic Regression
- NLP (Natural Language Processing)

### Development Tools
- Git
- GitHub
- Google Colab

## Future Improvements
- Larger phishing email training dataset
- Additional machine learning models
- Real-time threat intelligence feeds
- User authentication system
- Threat report exports
- Database-backend scan history
- Cloud deployment
- LLM-powered threat explanations

## Key Learning Outcomes
- Full-stack software development
- REST API design
- Client-server architecture
- Cybersecurity threat analysis
- Natural Language Processing (NLP)
- Machine Learning integration
- React state management
- Python backend development
- Data-driven threat intelligence workflows
