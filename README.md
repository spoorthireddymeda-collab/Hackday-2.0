# ScamShield

> **Live Demo:** [Launch ScamShield Web App](https://scamshield-security.streamlit.app)  
> **Hackathon:** Hackday 2.0 by Decodep Community (December 2026)  
> **Team Members:** Jhansi (`@jhansi977`) & Spoorthi Reddy (`@spoorthireddymeda-collab`)

Regional Language Scam Detection and Protection Platform supporting English and Telugu scam analysis, suspicious URL screening, and user-specific scan history.

## Problem Statement
Digital fraud and phishing messages increasingly target regional language speakers in Telugu and English, making it difficult for everyday users to verify suspicious links and messages before falling victim.

## Key Features
* **Multi-Language Scam Detection:** Analyzes suspicious messages in both English and Telugu.
* **URL Threat Screening:** Evaluates links for phishing patterns and high-risk indicators.
* **Risk Scoring Engine:** Classifies threats with clear risk levels and actionable safety guidance.
* **User Accounts & History:** Password-protected login with individual SQLite scan histories and downloadable reports.

## Tech Stack
* **Frontend & UI:** Streamlit
* **Backend & Detection Logic:** Python, Pandas
* **Database:** SQLite (`database/scamshield.db`)

## Project Structure
* `main.py` — Main Streamlit application and user interface
* `detection_engine/` — Message analysis, URL screening, and risk scoring modules
* `database/` — SQLite database initialization and user scan history storage
* `requirements.txt` — Python dependencies

## Run Locally
1. Clone the repository:
   ```bash
   git clone https://github.com
   cd Hackday-2.0
