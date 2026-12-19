# ScamShield

Regional Language Scam Detection and Protection Platform.

## Features

- Individual account registration
- Password-protected login
- Support for 200+ registered accounts
- Separate user scan histories
- English and Telugu scam detection
- Suspicious URL screening
- Personal dashboard
- Scan history download

## Technologies

- Python
- Streamlit
- SQLite
- Pandas

## Installation

Install Python 3.10 or later.

Install dependencies:

python -m pip install -r requirements.txt

## Run the application

python -m streamlit run main.py

## Database

The application automatically creates:

database/scamshield.db

User accounts and scan histories are stored in this database.

Do not delete this file if you want to preserve user data.