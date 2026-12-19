import streamlit as st
import pandas as pd
from datetime import datetime

from detection_engine.risk_analyzer import analyze
from database.storage import (
    initialise_database,
    create_user,
    authenticate_user,
    save_scan,
    get_history
)

# =========================================================
# PAGE CONFIGURATION
# =========================================================

st.set_page_config(
    page_title="ScamShield | Digital Safety",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded"
)

initialise_database()

# =========================================================
# MULTILINGUAL TRANSLATIONS
# =========================================================

LANGUAGES = {
    "English": "en",
    "తెలుగు": "te",
    "हिन्दी": "hi",
    "தமிழ்": "ta",
    "ಕನ್ನಡ": "kn",
    "मराठी": "mr"
}

T = {
    "en": {
        "app": "SCAMSHIELD",
        "tagline": "Your Digital Safety Companion",
        "language": "Choose Your Language",
        "login": "Login",
        "register": "Create Account",
        "username": "Username",
        "password": "Password",
        "confirm": "Confirm Password",
        "welcome": "Welcome to ScamShield",
        "login_help": "Sign in to access your personal security dashboard.",
        "create": "Create Account",
        "logout": "Logout",
        "dashboard": "Fraud Overview",
        "scanner": "Message Scanner",
        "history": "My Scan History",
        "assistant": "AI Assistant",
        "settings": "Settings",
        "about": "About ScamShield",
        "overview": "System Overview",
        "overview_sub": "Monitor suspicious messages and your digital safety.",
        "total": "Events Processed",
        "high": "High Risk",
        "medium": "Medium Risk",
        "low": "Low Risk",
        "signals": "Fraud Signals",
        "recent": "Recent Activity",
        "risk_signals": "Risk Signal Distribution",
        "scan_title": "Analyse a Suspicious Message",
        "scan_help": "Paste a message in English or an Indian language.",
        "message": "Enter or paste your message",
        "analyse": "Analyse Message",
        "score": "Risk Score",
        "level": "Risk Level",
        "warnings": "Warning Signs",
        "recommendation": "Recommended Action",
        "url_analysis": "URL Analysis",
        "no_url": "No URLs detected.",
        "no_warning": "No known warning patterns detected.",
        "empty_history": "No scan history yet. Start by analysing a message.",
        "date": "Date",
        "message_col": "Message",
        "download": "Download My History",
        "ask": "Ask ScamShield",
        "ask_hint": "Ask a question about scams, suspicious links, OTPs or online safety...",
        "send": "Send",
        "assistant_intro": "Hello! I am ScamShield Assistant. Ask me how to identify suspicious messages and protect yourself online.",
        "assistant_note": "This assistant uses built-in safety guidance. It is not a substitute for official cybercrime support.",
        "settings_title": "Personal Settings",
        "language_saved": "Your preferred language is selected.",
        "privacy": "Privacy and Security",
        "privacy_text": "Your scan history is associated with your account. Do not enter real OTPs, passwords, PINs or confidential information.",
        "about_text": "ScamShield helps identify suspicious loan messages, phishing patterns and potentially misleading URLs.",
        "high_msg": "High-risk indicators detected. Do not pay or share sensitive information. Verify independently.",
        "medium_msg": "Some suspicious indicators were found. Verify the sender before taking action.",
        "low_msg": "No major known warning patterns were detected. This does not guarantee safety.",
        "login_error": "Invalid username or password.",
        "fill_fields": "Please complete all required fields.",
        "password_mismatch": "Passwords do not match.",
        "scan_success": "Analysis completed and saved to your history.",
        "registered": "Account created. Please log in.",
        "logout_success": "You have logged out.",
        "why": "Why was this message flagged?",
        "source": "Source",
        "risk_chart": "Your Risk Overview",
        "all_scans": "All Scans",
        "welcome_user": "Welcome back",
        "choose_page": "Choose a section from the sidebar.",
        "assistant_title": "ScamShield Help Centre",
        "unknown": "Please enter a message.",
    },
    "te": {
        "app": "స్కామ్‌షీల్డ్",
        "tagline": "మీ డిజిటల్ భద్రతా సహాయకుడు",
        "language": "మీ భాషను ఎంచుకోండి",
        "login": "లాగిన్",
        "register": "ఖాతా సృష్టించండి",
        "username": "వినియోగదారు పేరు",
        "password": "పాస్‌వర్డ్",
        "confirm": "పాస్‌వర్డ్ నిర్ధారించండి",
        "welcome": "స్కామ్‌షీల్డ్‌కు స్వాగతం",
        "login_help": "మీ వ్యక్తిగత భద్రతా డ్యాష్‌బోర్డ్‌లోకి ప్రవేశించండి.",
        "create": "ఖాతా సృష్టించండి",
        "logout": "లాగ్ అవుట్",
        "dashboard": "మోసాల అవలోకనం",
        "scanner": "సందేశ స్కానర్",
        "history": "నా స్కాన్ చరిత్ర",
        "assistant": "AI సహాయకుడు",
        "settings": "సెట్టింగ్‌లు",
        "about": "స్కామ్‌షీల్డ్ గురించి",
        "overview": "సిస్టమ్ అవలోకనం",
        "overview_sub": "అనుమానాస్పద సందేశాలను మరియు మీ భద్రతను పర్యవేక్షించండి.",
        "total": "మొత్తం స్కాన్‌లు",
        "high": "అధిక ప్రమాదం",
        "medium": "మధ్యస్థ ప్రమాదం",
        "low": "తక్కువ ప్రమాదం",
        "signals": "మోస సూచనలు",
        "recent": "ఇటీవలి కార్యకలాపాలు",
        "risk_signals": "ప్రమాద స్థాయిల పంపిణీ",
        "scan_title": "అనుమానాస్పద సందేశాన్ని విశ్లేషించండి",
        "scan_help": "ఇంగ్లీష్ లేదా భారతీయ భాషలో సందేశాన్ని నమోదు చేయండి.",
        "message": "మీ సందేశాన్ని ఇక్కడ నమోదు చేయండి",
        "analyse": "సందేశాన్ని విశ్లేషించండి",
        "score": "ప్రమాద స్కోర్",
        "level": "ప్రమాద స్థాయి",
        "warnings": "హెచ్చరిక సూచనలు",
        "recommendation": "సూచించిన చర్య",
        "url_analysis": "లింక్ విశ్లేషణ",
        "no_url": "లింక్‌లు కనుగొనబడలేదు.",
        "no_warning": "తెలిసిన హెచ్చరిక సూచనలు కనుగొనబడలేదు.",
        "empty_history": "ఇంకా స్కాన్ చరిత్ర లేదు.",
        "date": "తేదీ",
        "message_col": "సందేశం",
        "download": "నా చరిత్రను డౌన్‌లోడ్ చేయండి",
        "ask": "స్కామ్‌షీల్డ్‌ను అడగండి",
        "ask_hint": "మోసాలు, అనుమానాస్పద లింక్‌లు లేదా OTPల గురించి అడగండి...",
        "send": "పంపండి",
        "assistant_intro": "నమస్కారం! నేను స్కామ్‌షీల్డ్ సహాయకుడిని. ఆన్‌లైన్ మోసాల గురించి నన్ను అడగండి.",
        "assistant_note": "ఈ సహాయకుడు ప్రాథమిక భద్రతా సూచనలు అందిస్తుంది.",
        "settings_title": "వ్యక్తిగత సెట్టింగ్‌లు",
        "language_saved": "మీకు ఇష్టమైన భాష ఎంపిక చేయబడింది.",
        "privacy": "గోప్యత మరియు భద్రత",
        "privacy_text": "మీ స్కాన్ చరిత్ర మీ ఖాతాకు అనుసంధానించబడి ఉంటుంది. నిజమైన OTPలు, పాస్‌వర్డ్‌లు లేదా PINలు నమోదు చేయవద్దు.",
        "about_text": "సందేహాస్పద రుణ సందేశాలు, ఫిషింగ్ మరియు ప్రమాదకర లింక్‌లను గుర్తించడంలో స్కామ్‌షీల్డ్ సహాయపడుతుంది.",
        "high_msg": "అధిక ప్రమాద సూచనలు కనుగొనబడ్డాయి. డబ్బు చెల్లించవద్దు లేదా రహస్య వివరాలు పంచుకోవద్దు.",
        "medium_msg": "కొన్ని అనుమానాస్పద సూచనలు ఉన్నాయి. చర్య తీసుకునే ముందు పంపినవారిని నిర్ధారించండి.",
        "low_msg": "తెలిసిన ముఖ్యమైన హెచ్చరికలు కనుగొనబడలేదు. ఇది భద్రతకు హామీ కాదు.",
        "login_error": "వినియోగదారు పేరు లేదా పాస్‌వర్డ్ తప్పు.",
        "fill_fields": "దయచేసి అన్ని వివరాలను నమోదు చేయండి.",
        "password_mismatch": "పాస్‌వర్డ్‌లు సరిపోలడం లేదు.",
        "scan_success": "విశ్లేషణ పూర్తయింది. చరిత్రలో భద్రపరచబడింది.",
        "registered": "ఖాతా సృష్టించబడింది. లాగిన్ అవ్వండి.",
        "logout_success": "మీరు లాగ్ అవుట్ అయ్యారు.",
        "why": "ఈ సందేశం ఎందుకు గుర్తించబడింది?",
        "source": "మూలం",
        "risk_chart": "మీ ప్రమాద అవలోకనం",
        "all_scans": "అన్ని స్కాన్‌లు",
        "welcome_user": "మళ్లీ స్వాగతం",
        "choose_page": "సైడ్‌బార్‌లో విభాగాన్ని ఎంచుకోండి.",
        "assistant_title": "స్కామ్‌షీల్డ్ సహాయ కేంద్రం",
        "unknown": "దయచేసి సందేశాన్ని నమోదు చేయండి.",
    },
    "hi": {
        "app": "स्कैमशील्ड",
        "tagline": "आपका डिजिटल सुरक्षा साथी",
        "language": "अपनी भाषा चुनें",
        "login": "लॉगिन",
        "register": "खाता बनाएं",
        "username": "उपयोगकर्ता नाम",
        "password": "पासवर्ड",
        "confirm": "पासवर्ड की पुष्टि करें",
        "welcome": "स्कैमशील्ड में आपका स्वागत है",
        "login_help": "अपने व्यक्तिगत सुरक्षा डैशबोर्ड में प्रवेश करें।",
        "create": "खाता बनाएं",
        "logout": "लॉग आउट",
        "dashboard": "धोखाधड़ी अवलोकन",
        "scanner": "संदेश स्कैनर",
        "history": "मेरा स्कैन इतिहास",
        "assistant": "AI सहायक",
        "settings": "सेटिंग्स",
        "about": "स्कैमशील्ड के बारे में",
        "overview": "सिस्टम अवलोकन",
        "overview_sub": "संदिग्ध संदेशों और अपनी डिजिटल सुरक्षा पर नज़र रखें।",
        "total": "कुल स्कैन",
        "high": "उच्च जोखिम",
        "medium": "मध्यम जोखिम",
        "low": "कम जोखिम",
        "signals": "धोखाधड़ी संकेत",
        "recent": "हाल की गतिविधि",
        "risk_signals": "जोखिम वितरण",
        "scan_title": "संदिग्ध संदेश का विश्लेषण करें",
        "scan_help": "अंग्रेज़ी या भारतीय भाषा में संदेश दर्ज करें।",
        "message": "अपना संदेश दर्ज करें",
        "analyse": "संदेश का विश्लेषण करें",
        "score": "जोखिम स्कोर",
        "level": "जोखिम स्तर",
        "warnings": "चेतावनी संकेत",
        "recommendation": "सुझाई गई कार्रवाई",
        "url_analysis": "URL विश्लेषण",
        "no_url": "कोई URL नहीं मिला।",
        "no_warning": "कोई ज्ञात चेतावनी संकेत नहीं मिला।",
        "empty_history": "अभी कोई स्कैन इतिहास नहीं है।",
        "date": "तारीख",
        "message_col": "संदेश",
        "download": "मेरा इतिहास डाउनलोड करें",
        "ask": "स्कैमशील्ड से पूछें",
        "ask_hint": "धोखाधड़ी, संदिग्ध लिंक या OTP के बारे में पूछें...",
        "send": "भेजें",
        "assistant_intro": "नमस्ते! मैं स्कैमशील्ड सहायक हूँ। ऑनलाइन सुरक्षा के बारे में पूछें।",
        "assistant_note": "यह सहायक बुनियादी सुरक्षा मार्गदर्शन देता है।",
        "settings_title": "व्यक्तिगत सेटिंग्स",
        "language_saved": "आपकी पसंदीदा भाषा चुनी गई है।",
        "privacy": "गोपनीयता और सुरक्षा",
        "privacy_text": "आपका स्कैन इतिहास आपके खाते से जुड़ा है। असली OTP, पासवर्ड या PIN दर्ज न करें।",
        "about_text": "स्कैमशील्ड संदिग्ध ऋण संदेशों, फ़िशिंग और खतरनाक लिंक की पहचान करने में मदद करता है।",
        "high_msg": "उच्च जोखिम के संकेत मिले। भुगतान न करें और निजी जानकारी साझा न करें।",
        "medium_msg": "कुछ संदिग्ध संकेत मिले। कार्रवाई से पहले भेजने वाले की पुष्टि करें।",
        "low_msg": "कोई प्रमुख ज्ञात चेतावनी नहीं मिली। यह सुरक्षा की गारंटी नहीं है।",
        "login_error": "गलत उपयोगकर्ता नाम या पासवर्ड।",
        "fill_fields": "कृपया सभी आवश्यक जानकारी भरें।",
        "password_mismatch": "पासवर्ड मेल नहीं खाते।",
        "scan_success": "विश्लेषण पूरा हुआ और इतिहास में सहेजा गया।",
        "registered": "खाता बन गया। कृपया लॉगिन करें।",
        "why": "इस संदेश को क्यों चिह्नित किया गया?",
        "source": "स्रोत",
        "risk_chart": "आपका जोखिम अवलोकन",
        "all_scans": "सभी स्कैन",
        "welcome_user": "वापस स्वागत है",
        "choose_page": "साइडबार से अनुभाग चुनें।",
        "assistant_title": "स्कैमशील्ड सहायता केंद्र",
        "unknown": "कृपया संदेश दर्ज करें।",
    },
    "ta": {
        "app": "ஸ்கேம்ஷீல்ட்",
        "tagline": "உங்கள் டிஜிட்டல் பாதுகாப்பு துணை",
        "language": "உங்கள் மொழியைத் தேர்ந்தெடுக்கவும்",
        "login": "உள்நுழை",
        "register": "கணக்கை உருவாக்கு",
        "username": "பயனர் பெயர்",
        "password": "கடவுச்சொல்",
        "confirm": "கடவுச்சொல்லை உறுதிப்படுத்து",
        "welcome": "ஸ்கேம்ஷீல்டுக்கு வரவேற்கிறோம்",
        "login_help": "உங்கள் தனிப்பட்ட பாதுகாப்பு டாஷ்போர்டில் நுழையவும்.",
        "create": "கணக்கை உருவாக்கு",
        "logout": "வெளியேறு",
        "dashboard": "மோசடி கண்ணோட்டம்",
        "scanner": "செய்தி ஸ்கேனர்",
        "history": "எனது ஸ்கேன் வரலாறு",
        "assistant": "AI உதவியாளர்",
        "settings": "அமைப்புகள்",
        "about": "ஸ்கேம்ஷீல்ட் பற்றி",
        "overview": "கணினி கண்ணோட்டம்",
        "overview_sub": "சந்தேகமான செய்திகளையும் உங்கள் பாதுகாப்பையும் கண்காணிக்கவும்.",
        "total": "மொத்த ஸ்கேன்கள்",
        "high": "அதிக ஆபத்து",
        "medium": "நடுத்தர ஆபத்து",
        "low": "குறைந்த ஆபத்து",
        "signals": "மோசடி அறிகுறிகள்",
        "recent": "சமீபத்திய செயல்பாடு",
        "risk_signals": "ஆபத்து பகிர்வு",
        "scan_title": "சந்தேகமான செய்தியை ஆய்வு செய்யவும்",
        "scan_help": "ஆங்கிலம் அல்லது இந்திய மொழியில் செய்தியை உள்ளிடவும்.",
        "message": "செய்தியை உள்ளிடவும்",
        "analyse": "செய்தியை ஆய்வு செய்",
        "score": "ஆபத்து மதிப்பெண்",
        "level": "ஆபத்து நிலை",
        "warnings": "எச்சரிக்கை அறிகுறிகள்",
        "recommendation": "பரிந்துரைக்கப்பட்ட செயல்",
        "url_analysis": "URL ஆய்வு",
        "no_url": "URL எதுவும் இல்லை.",
        "no_warning": "அறியப்பட்ட எச்சரிக்கை அறிகுறிகள் இல்லை.",
        "empty_history": "ஸ்கேன் வரலாறு இன்னும் இல்லை.",
        "date": "தேதி",
        "message_col": "செய்தி",
        "download": "எனது வரலாற்றைப் பதிவிறக்கு",
        "ask": "ஸ்கேம்ஷீல்டிடம் கேளுங்கள்",
        "ask_hint": "மோசடி, சந்தேகமான இணைப்புகள் அல்லது OTP பற்றி கேளுங்கள்...",
        "send": "அனுப்பு",
        "assistant_intro": "வணக்கம்! நான் ஸ்கேம்ஷீல்ட் உதவியாளர். ஆன்லைன் பாதுகாப்பு பற்றி கேளுங்கள்.",
        "assistant_note": "இந்த உதவியாளர் அடிப்படை பாதுகாப்பு வழிகாட்டுதலை வழங்குகிறார்.",
        "settings_title": "தனிப்பட்ட அமைப்புகள்",
        "language_saved": "உங்கள் விருப்ப மொழி தேர்ந்தெடுக்கப்பட்டது.",
        "privacy": "தனியுரிமை மற்றும் பாதுகாப்பு",
        "privacy_text": "உங்கள் ஸ்கேன் வரலாறு உங்கள் கணக்குடன் இணைக்கப்பட்டுள்ளது. உண்மையான OTP, கடவுச்சொல் அல்லது PIN உள்ளிட வேண்டாம்.",
        "about_text": "சந்தேகமான கடன் செய்திகள் மற்றும் மோசடி இணைப்புகளை அடையாளம் காண ஸ்கேம்ஷீல்ட் உதவுகிறது.",
        "high_msg": "அதிக ஆபத்து அறிகுறிகள் கண்டறியப்பட்டன. பணம் செலுத்தவோ ரகசிய விவரங்களைப் பகிரவோ வேண்டாம்.",
        "medium_msg": "சில சந்தேக அறிகுறிகள் உள்ளன. செயல்படுவதற்கு முன் அனுப்புநரைச் சரிபார்க்கவும்.",
        "low_msg": "முக்கியமான அறியப்பட்ட எச்சரிக்கைகள் இல்லை. இது பாதுகாப்புக்கான உத்தரவாதம் அல்ல.",
        "login_error": "தவறான பயனர் பெயர் அல்லது கடவுச்சொல்.",
        "fill_fields": "தேவையான அனைத்து விவரங்களையும் உள்ளிடவும்.",
        "password_mismatch": "கடவுச்சொற்கள் பொருந்தவில்லை.",
        "scan_success": "ஆய்வு முடிந்தது; வரலாற்றில் சேமிக்கப்பட்டது.",
        "registered": "கணக்கு உருவாக்கப்பட்டது. உள்நுழையவும்.",
        "why": "இந்தச் செய்தி ஏன் குறிக்கப்பட்டது?",
        "source": "மூலம்",
        "risk_chart": "உங்கள் ஆபத்து கண்ணோட்டம்",
        "all_scans": "அனைத்து ஸ்கேன்கள்",
        "welcome_user": "மீண்டும் வரவேற்கிறோம்",
        "choose_page": "பக்கப்பட்டியில் ஒரு பகுதியைத் தேர்ந்தெடுக்கவும்.",
        "assistant_title": "ஸ்கேம்ஷீல்ட் உதவி மையம்",
        "unknown": "செய்தியை உள்ளிடவும்.",
    },
    "kn": {
        "app": "ಸ್ಕ್ಯಾಮ್‌ಶೀಲ್ಡ್",
        "tagline": "ನಿಮ್ಮ ಡಿಜಿಟಲ್ ಸುರಕ್ಷತಾ ಸಹಾಯಕ",
        "language": "ನಿಮ್ಮ ಭಾಷೆಯನ್ನು ಆಯ್ಕೆಮಾಡಿ",
        "login": "ಲಾಗಿನ್",
        "register": "ಖಾತೆ ರಚಿಸಿ",
        "username": "ಬಳಕೆದಾರ ಹೆಸರು",
        "password": "ಪಾಸ್‌ವರ್ಡ್",
        "confirm": "ಪಾಸ್‌ವರ್ಡ್ ದೃಢೀಕರಿಸಿ",
        "welcome": "ಸ್ಕ್ಯಾಮ್‌ಶೀಲ್ಡ್‌ಗೆ ಸ್ವಾಗತ",
        "login_help": "ನಿಮ್ಮ ವೈಯಕ್ತಿಕ ಸುರಕ್ಷತಾ ಡ್ಯಾಶ್‌ಬೋರ್ಡ್‌ಗೆ ಪ್ರವೇಶಿಸಿ.",
        "create": "ಖಾತೆ ರಚಿಸಿ",
        "logout": "ಲಾಗ್ ಔಟ್",
        "dashboard": "ವಂಚನೆ ಅವಲೋಕನ",
        "scanner": "ಸಂದೇಶ ಸ್ಕ್ಯಾನರ್",
        "history": "ನನ್ನ ಸ್ಕ್ಯಾನ್ ಇತಿಹಾಸ",
        "assistant": "AI ಸಹಾಯಕ",
        "settings": "ಸೆಟ್ಟಿಂಗ್‌ಗಳು",
        "about": "ಸ್ಕ್ಯಾಮ್‌ಶೀಲ್ಡ್ ಬಗ್ಗೆ",
        "overview": "ಸಿಸ್ಟಮ್ ಅವಲೋಕನ",
        "overview_sub": "ಸಂದೇಹಾಸ್ಪದ ಸಂದೇಶಗಳು ಮತ್ತು ನಿಮ್ಮ ಸುರಕ್ಷತೆಯನ್ನು ಗಮನಿಸಿ.",
        "total": "ಒಟ್ಟು ಸ್ಕ್ಯಾನ್‌ಗಳು",
        "high": "ಹೆಚ್ಚಿನ ಅಪಾಯ",
        "medium": "ಮಧ್ಯಮ ಅಪಾಯ",
        "low": "ಕಡಿಮೆ ಅಪಾಯ",
        "signals": "ವಂಚನೆ ಸೂಚನೆಗಳು",
        "recent": "ಇತ್ತೀಚಿನ ಚಟುವಟಿಕೆ",
        "risk_signals": "ಅಪಾಯ ವಿತರಣೆ",
        "scan_title": "ಸಂದೇಹಾಸ್ಪದ ಸಂದೇಶವನ್ನು ವಿಶ್ಲೇಷಿಸಿ",
        "scan_help": "ಇಂಗ್ಲಿಷ್ ಅಥವಾ ಭಾರತೀಯ ಭಾಷೆಯಲ್ಲಿ ಸಂದೇಶ ನಮೂದಿಸಿ.",
        "message": "ನಿಮ್ಮ ಸಂದೇಶವನ್ನು ನಮೂದಿಸಿ",
        "analyse": "ಸಂದೇಶ ವಿಶ್ಲೇಷಿಸಿ",
        "score": "ಅಪಾಯ ಸ್ಕೋರ್",
        "level": "ಅಪಾಯ ಮಟ್ಟ",
        "warnings": "ಎಚ್ಚರಿಕೆ ಸೂಚನೆಗಳು",
        "recommendation": "ಶಿಫಾರಸು ಮಾಡಿದ ಕ್ರಮ",
        "url_analysis": "URL ವಿಶ್ಲೇಷಣೆ",
        "no_url": "URL ಕಂಡುಬಂದಿಲ್ಲ.",
        "no_warning": "ತಿಳಿದಿರುವ ಎಚ್ಚರಿಕೆ ಸೂಚನೆಗಳು ಕಂಡುಬಂದಿಲ್ಲ.",
        "empty_history": "ಇನ್ನೂ ಸ್ಕ್ಯಾನ್ ಇತಿಹಾಸವಿಲ್ಲ.",
        "date": "ದಿನಾಂಕ",
        "message_col": "ಸಂದೇಶ",
        "download": "ನನ್ನ ಇತಿಹಾಸ ಡೌನ್‌ಲೋಡ್ ಮಾಡಿ",
        "ask": "ಸ್ಕ್ಯಾಮ್‌ಶೀಲ್ಡ್ ಅನ್ನು ಕೇಳಿ",
        "ask_hint": "ವಂಚನೆ, ಅನುಮಾನಾಸ್ಪದ ಲಿಂಕ್ ಅಥವಾ OTP ಕುರಿತು ಕೇಳಿ...",
        "send": "ಕಳುಹಿಸಿ",
        "assistant_intro": "ನಮಸ್ಕಾರ! ನಾನು ಸ್ಕ್ಯಾಮ್‌ಶೀಲ್ಡ್ ಸಹಾಯಕ. ಆನ್‌ಲೈನ್ ಸುರಕ್ಷತೆ ಬಗ್ಗೆ ಕೇಳಿ.",
        "assistant_note": "ಈ ಸಹಾಯಕ ಮೂಲಭೂತ ಸುರಕ್ಷತಾ ಮಾರ್ಗದರ್ಶನ ನೀಡುತ್ತದೆ.",
        "settings_title": "ವೈಯಕ್ತಿಕ ಸೆಟ್ಟಿಂಗ್‌ಗಳು",
        "language_saved": "ನಿಮ್ಮ ಆದ್ಯತೆಯ ಭಾಷೆ ಆಯ್ಕೆಮಾಡಲಾಗಿದೆ.",
        "privacy": "ಗೌಪ್ಯತೆ ಮತ್ತು ಸುರಕ್ಷತೆ",
        "privacy_text": "ನಿಮ್ಮ ಸ್ಕ್ಯಾನ್ ಇತಿಹಾಸ ನಿಮ್ಮ ಖಾತೆಗೆ ಸಂಬಂಧಿಸಿದೆ. ನಿಜವಾದ OTP, ಪಾಸ್‌ವರ್ಡ್ ಅಥವಾ PIN ನಮೂದಿಸಬೇಡಿ.",
        "about_text": "ಸಂದೇಹಾಸ್ಪದ ಸಾಲ ಸಂದೇಶಗಳು ಮತ್ತು ಅಪಾಯಕಾರಿ ಲಿಂಕ್‌ಗಳನ್ನು ಗುರುತಿಸಲು ಸ್ಕ್ಯಾಮ್‌ಶೀಲ್ಡ್ ಸಹಾಯ ಮಾಡುತ್ತದೆ.",
        "high_msg": "ಹೆಚ್ಚಿನ ಅಪಾಯದ ಸೂಚನೆಗಳು ಕಂಡುಬಂದಿವೆ. ಹಣ ಪಾವತಿಸಬೇಡಿ ಅಥವಾ ರಹಸ್ಯ ಮಾಹಿತಿ ಹಂಚಿಕೊಳ್ಳಬೇಡಿ.",
        "medium_msg": "ಕೆಲವು ಅನುಮಾನಾಸ್ಪದ ಸೂಚನೆಗಳಿವೆ. ಕ್ರಮ ಕೈಗೊಳ್ಳುವ ಮೊದಲು ಕಳುಹಿಸಿದವರನ್ನು ಪರಿಶೀಲಿಸಿ.",
        "low_msg": "ಪ್ರಮುಖ ಎಚ್ಚರಿಕೆಗಳು ಕಂಡುಬಂದಿಲ್ಲ. ಇದು ಸುರಕ್ಷತೆಯ ಭರವಸೆ ಅಲ್ಲ.",
        "login_error": "ತಪ್ಪಾದ ಬಳಕೆದಾರ ಹೆಸರು ಅಥವಾ ಪಾಸ್‌ವರ್ಡ್.",
        "fill_fields": "ದಯವಿಟ್ಟು ಎಲ್ಲಾ ವಿವರಗಳನ್ನು ನಮೂದಿಸಿ.",
        "password_mismatch": "ಪಾಸ್‌ವರ್ಡ್‌ಗಳು ಹೊಂದಿಕೆಯಾಗುತ್ತಿಲ್ಲ.",
        "scan_success": "ವಿಶ್ಲೇಷಣೆ ಪೂರ್ಣಗೊಂಡಿದೆ ಮತ್ತು ಇತಿಹಾಸದಲ್ಲಿ ಉಳಿಸಲಾಗಿದೆ.",
        "registered": "ಖಾತೆ ರಚಿಸಲಾಗಿದೆ. ದಯವಿಟ್ಟು ಲಾಗಿನ್ ಮಾಡಿ.",
        "why": "ಈ ಸಂದೇಶವನ್ನು ಏಕೆ ಗುರುತಿಸಲಾಗಿದೆ?",
        "source": "ಮೂಲ",
        "risk_chart": "ನಿಮ್ಮ ಅಪಾಯ ಅವಲೋಕನ",
        "all_scans": "ಎಲ್ಲಾ ಸ್ಕ್ಯಾನ್‌ಗಳು",
        "welcome_user": "ಮತ್ತೆ ಸ್ವಾಗತ",
        "choose_page": "ಸೈಡ್‌ಬಾರ್‌ನಲ್ಲಿ ವಿಭಾಗ ಆಯ್ಕೆಮಾಡಿ.",
        "assistant_title": "ಸ್ಕ್ಯಾಮ್‌ಶೀಲ್ಡ್ ಸಹಾಯ ಕೇಂದ್ರ",
        "unknown": "ದಯವಿಟ್ಟು ಸಂದೇಶ ನಮೂದಿಸಿ.",
    },
    "mr": {
        "app": "स्कॅमशील्ड",
        "tagline": "तुमचा डिजिटल सुरक्षा साथीदार",
        "language": "तुमची भाषा निवडा",
        "login": "लॉगिन",
        "register": "खाते तयार करा",
        "username": "वापरकर्ता नाव",
        "password": "पासवर्ड",
        "confirm": "पासवर्डची पुष्टी करा",
        "welcome": "स्कॅमशील्डमध्ये आपले स्वागत आहे",
        "login_help": "तुमच्या वैयक्तिक सुरक्षा डॅशबोर्डमध्ये प्रवेश करा.",
        "create": "खाते तयार करा",
        "logout": "लॉग आउट",
        "dashboard": "फसवणूक आढावा",
        "scanner": "संदेश स्कॅनर",
        "history": "माझा स्कॅन इतिहास",
        "assistant": "AI सहाय्यक",
        "settings": "सेटिंग्ज",
        "about": "स्कॅमशील्ड बद्दल",
        "overview": "सिस्टम आढावा",
        "overview_sub": "संशयास्पद संदेश आणि तुमच्या डिजिटल सुरक्षिततेवर लक्ष ठेवा.",
        "total": "एकूण स्कॅन",
        "high": "उच्च धोका",
        "medium": "मध्यम धोका",
        "low": "कमी धोका",
        "signals": "फसवणूक संकेत",
        "recent": "अलीकडील क्रियाकलाप",
        "risk_signals": "धोका वितरण",
        "scan_title": "संशयास्पद संदेशाचे विश्लेषण करा",
        "scan_help": "इंग्रजी किंवा भारतीय भाषेत संदेश टाका.",
        "message": "तुमचा संदेश टाका",
        "analyse": "संदेशाचे विश्लेषण करा",
        "score": "धोका गुण",
        "level": "धोका पातळी",
        "warnings": "चेतावणी संकेत",
        "recommendation": "शिफारस केलेली कृती",
        "url_analysis": "URL विश्लेषण",
        "no_url": "URL आढळले नाहीत.",
        "no_warning": "ज्ञात चेतावणी संकेत आढळले नाहीत.",
        "empty_history": "अद्याप स्कॅन इतिहास नाही.",
        "date": "तारीख",
        "message_col": "संदेश",
        "download": "माझा इतिहास डाउनलोड करा",
        "ask": "स्कॅमशील्डला विचारा",
        "ask_hint": "फसवणूक, संशयास्पद लिंक किंवा OTP बद्दल विचारा...",
        "send": "पाठवा",
        "assistant_intro": "नमस्कार! मी स्कॅमशील्ड सहाय्यक आहे. ऑनलाइन सुरक्षिततेबद्दल विचारा.",
        "assistant_note": "हा सहाय्यक मूलभूत सुरक्षा मार्गदर्शन देतो.",
        "settings_title": "वैयक्तिक सेटिंग्ज",
        "language_saved": "तुमची पसंतीची भाषा निवडली आहे.",
        "privacy": "गोपनीयता आणि सुरक्षा",
        "privacy_text": "तुमचा स्कॅन इतिहास तुमच्या खात्याशी जोडलेला आहे. खरे OTP, पासवर्ड किंवा PIN टाकू नका.",
        "about_text": "संशयास्पद कर्ज संदेश, फिशिंग आणि धोकादायक लिंक ओळखण्यास स्कॅमशील्ड मदत करते.",
        "high_msg": "उच्च धोक्याचे संकेत आढळले. पैसे देऊ नका किंवा गोपनीय माहिती शेअर करू नका.",
        "medium_msg": "काही संशयास्पद संकेत आढळले. कृती करण्यापूर्वी पाठवणाऱ्याची खात्री करा.",
        "low_msg": "मुख्य ज्ञात चेतावणी आढळली नाही. ही सुरक्षिततेची हमी नाही.",
        "login_error": "चुकीचे वापरकर्ता नाव किंवा पासवर्ड.",
        "fill_fields": "कृपया सर्व आवश्यक माहिती भरा.",
        "password_mismatch": "पासवर्ड जुळत नाहीत.",
        "scan_success": "विश्लेषण पूर्ण झाले आणि इतिहासात जतन केले.",
        "registered": "खाते तयार झाले. कृपया लॉगिन करा.",
        "why": "हा संदेश का चिन्हांकित केला?",
        "source": "स्रोत",
        "risk_chart": "तुमचा धोका आढावा",
        "all_scans": "सर्व स्कॅन",
        "welcome_user": "पुन्हा स्वागत आहे",
        "choose_page": "साइडबारमधून विभाग निवडा.",
        "assistant_title": "स्कॅमशील्ड मदत केंद्र",
        "unknown": "कृपया संदेश टाका.",
    }
}

# =========================================================
# SESSION STATE
# =========================================================

defaults = {
    "logged_in": False,
    "user_id": None,
    "username": None,
    "language": "English",
    "chat_messages": [],
    "last_result": None
}

for key, value in defaults.items():
    if key not in st.session_state:
        st.session_state[key] = value

lang_code = LANGUAGES[st.session_state.language]
tr = T[lang_code]


def txt(key):
    return tr.get(key, T["en"].get(key, key))


# =========================================================
# MODERN CSS DESIGN
# =========================================================

st.markdown("""
<style>
@import url('https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700;800&display=swap');

html, body, [class*="css"] {
    font-family: 'Inter', sans-serif;
}

.stApp {
    background: #f4f7fb;
    color: #17233b;
}

[data-testid="stHeader"] {
    background: rgba(244,247,251,0.95);
}

[data-testid="stSidebar"] {
    background: #172541;
}

[data-testid="stSidebar"] * {
    color: #f7f9ff !important;
}

[data-testid="stSidebar"] .stRadio label {
    padding: 8px 10px;
    border-radius: 8px;
}

h1, h2, h3 {
    color: #172541;
    font-weight: 750;
}

h1 {
    letter-spacing: -1px;
}

div[data-testid="stMetric"] {
    background: white;
    padding: 20px;
    border: 1px solid #e7ebf2;
    border-radius: 14px;
    box-shadow: 0 3px 12px rgba(20,40,75,0.04);
}

div[data-testid="stMetricLabel"] {
    color: #65728a;
    font-weight: 600;
}

div[data-testid="stMetricValue"] {
    color: #1c3765;
    font-weight: 800;
}

div.stButton > button {
    border-radius: 9px;
    min-height: 42px;
    font-weight: 650;
    border: 1px solid #dce3ed;
}

div.stButton > button[kind="primary"] {
    background: #25477c;
    border-color: #25477c;
    color: white;
}

div[data-testid="stForm"] {
    background: white;
    padding: 22px;
    border: 1px solid #e7ebf2;
    border-radius: 14px;
}

div[data-testid="stVerticalBlockBorderWrapper"] {
    background: white;
    border-radius: 14px;
}

div[data-testid="stDataFrame"] {
    border: 1px solid #e7ebf2;
    border-radius: 12px;
}

div[data-testid="stChatMessage"] {
    border-radius: 14px;
}

.small-muted {
    color: #78859a;
    font-size: 13px;
}

.hero {
    background: linear-gradient(120deg, #172541, #294c7e);
    color: white;
    border-radius: 17px;
    padding: 26px 30px;
    margin-bottom: 22px;
}

.hero h2, .hero p {
    color: white !important;
}

.section-label {
    font-size: 14px;
    font-weight: 800;
    color: #344a6b;
    letter-spacing: .5px;
    margin-top: 12px;
    margin-bottom: 12px;
}

.login-card {
    max-width: 650px;
    margin: auto;
    background: white;
    padding: 30px;
    border-radius: 18px;
    border: 1px solid #e7ebf2;
}


/* ScamShield risk-management dashboard */
.dashboard-heading{display:flex;justify-content:space-between;align-items:center;gap:16px;margin:2px 0 5px;}
.dashboard-heading h1{font-size:29px;margin:0;color:#172541;letter-spacing:-.7px;}
.dashboard-subtitle{color:#718096;font-size:13px;margin-top:5px;}
.dashboard-status{display:inline-flex;align-items:center;gap:7px;background:#e9f8ef;color:#287348;border:1px solid #d2efdc;border-radius:20px;padding:7px 12px;font-size:11px;font-weight:750;white-space:nowrap;}
.dashboard-status:before{content:'';width:7px;height:7px;border-radius:50%;background:#35a66a;}
.kpi-card{background:#fff;border:1px solid #e7ebf2;border-radius:14px;padding:16px 17px;min-height:112px;box-shadow:0 4px 14px rgba(24,42,70,.045);}
.kpi-label{font-size:11px;font-weight:750;letter-spacing:.45px;color:#718096;text-transform:uppercase;}
.kpi-value{font-size:30px;line-height:1.2;font-weight:800;color:#172541;margin-top:8px;}
.kpi-foot{font-size:11px;color:#8390a3;margin-top:5px;}
.dashboard-panel{background:#fff;border:1px solid #e6ebf2;border-radius:15px;padding:17px 19px;box-shadow:0 4px 16px rgba(24,42,70,.045);margin-bottom:15px;}
.dashboard-panel h3{font-size:16px;margin:0 0 12px;color:#172541;}
.risk-banner{padding:13px 15px;border-radius:11px;background:#fff5f3;border:1px solid #ffe0db;margin:8px 0 14px;}
.risk-banner strong{font-size:25px;color:#b93838;}
.risk-pill{display:inline-block;border-radius:20px;padding:3px 9px;font-size:11px;font-weight:700;}
.risk-high{background:#fde8e8;color:#a52b2b;}.risk-medium{background:#fff4d6;color:#946200;}.risk-low{background:#e7f8ee;color:#267345;}
.dashboard-small{font-size:12px;color:#718096;}
.factor-row{display:flex;justify-content:space-between;gap:12px;font-size:12px;color:#475569;margin:9px 0 4px;}
.factor-track{height:6px;background:#edf1f6;border-radius:8px;overflow:hidden;}
.factor-fill{height:100%;background:#e58b35;border-radius:8px;}
@media(max-width:800px){.dashboard-heading{display:block}.dashboard-heading h1{font-size:24px}.dashboard-status{margin-top:10px}}


/* Shared visual language for all navigation pages */
.page-heading{display:flex;align-items:center;gap:15px;padding:20px 22px;margin:2px 0 18px;background:linear-gradient(115deg,#172541,#294c7e);border-radius:16px;box-shadow:0 8px 22px rgba(23,37,65,.10);}
.page-heading-icon{width:52px;height:52px;display:flex;align-items:center;justify-content:center;border-radius:14px;background:rgba(255,255,255,.13);font-size:25px;flex:0 0 auto;}
.page-heading-copy{min-width:0;flex:1;}
.page-eyebrow{font-size:10px;letter-spacing:1.3px;font-weight:800;color:#a9c2e8;margin-bottom:4px;}
.page-heading h1{font-size:25px!important;line-height:1.2;margin:0!important;color:#fff!important;letter-spacing:-.5px;}
.page-heading p{font-size:12px;margin:5px 0 0;color:#d5e0f0!important;}
.page-live{font-size:10px;letter-spacing:.4px;font-weight:750;color:#dff7e8;background:rgba(54,166,106,.20);border:1px solid rgba(192,239,208,.28);padding:8px 11px;border-radius:20px;white-space:nowrap;}
.page-live span{display:inline-block;width:7px;height:7px;border-radius:50%;background:#5dd18a;margin-right:6px;}
.page-intro{padding:12px 15px;margin-bottom:14px;border:1px solid #dfe7f1;background:#eef4fb;border-radius:10px;color:#4e6079;font-size:13px;}
.feature-line{display:flex;gap:12px;align-items:flex-start;padding:12px 0;border-bottom:1px solid #edf1f6;}
.feature-line:last-child{border-bottom:0;}
.feature-line>span{font-size:20px;width:27px;text-align:center;}
.feature-line b{display:block;color:#253957;font-size:13px;}
.feature-line small{display:block;color:#7a8799;font-size:11px;line-height:1.5;margin-top:3px;}
.result-item{padding:10px 12px;margin:7px 0;border:1px solid #e8edf4;background:#f8fafd;border-radius:9px;color:#34445d;font-size:13px;}
.assistant-notice{padding:12px 15px;margin:0 0 15px;border:1px solid #f0dfb4;background:#fff9e9;border-radius:10px;color:#785b1c;font-size:12px;}
.account-tile{display:flex;align-items:center;gap:12px;padding:14px;border:1px solid #e8edf4;background:#f8fafd;border-radius:11px;margin:10px 0;}
.account-avatar{width:42px;height:42px;border-radius:50%;display:flex;align-items:center;justify-content:center;background:#294c7e;color:white;font-weight:800;font-size:17px;}
.account-tile b{display:block;color:#253957;font-size:14px;}
.account-tile small{display:block;color:#8190a4;font-size:11px;margin-top:3px;}
.privacy-point{padding:9px 0;border-bottom:1px solid #edf1f6;color:#52647c;font-size:12px;}
.privacy-point:last-child{border-bottom:0;}
.about-hero{display:flex;align-items:center;gap:18px;padding:22px;margin:0 0 20px;border-radius:15px;background:linear-gradient(110deg,#eaf1fb,#f6f9fd);border:1px solid #dce6f3;}
.about-shield{font-size:36px;width:62px;height:62px;display:flex;align-items:center;justify-content:center;background:white;border-radius:15px;box-shadow:0 3px 12px rgba(30,55,90,.08);}
.about-hero h2{font-size:20px;margin:0 0 5px;color:#1c3458;}
.about-hero p{font-size:12px;color:#687991;margin:0;}
.about-feature{min-height:145px;padding:16px;margin:5px 0 14px;background:white;border:1px solid #e5ebf3;border-radius:13px;box-shadow:0 3px 12px rgba(24,42,70,.035);}
.about-feature>div{font-size:23px;margin-bottom:9px;}
.about-feature b{font-size:13px;color:#253957;}
.about-feature p{font-size:11px;line-height:1.5;color:#7a8799;margin:6px 0 0;}
@media(max-width:760px){.page-heading{align-items:flex-start;flex-wrap:wrap;padding:16px}.page-heading h1{font-size:21px!important}.page-live{margin-left:66px}.about-hero{align-items:flex-start}.about-hero h2{font-size:17px;}}


/* Premium authentication screen */
.auth-shell{max-width:1120px;margin:12px auto 30px;}
.auth-brand{display:flex;align-items:center;gap:16px;padding:27px 32px;margin:0 0 22px;border-radius:20px;background:linear-gradient(115deg,#142744 0%,#234b7b 58%,#2f6594 100%);box-shadow:0 14px 35px rgba(22,48,83,.16);color:#fff;}
.auth-brand-mark{width:58px;height:58px;display:flex;align-items:center;justify-content:center;border-radius:17px;background:rgba(255,255,255,.14);border:1px solid rgba(255,255,255,.2);font-size:32px;flex:0 0 auto;}
.auth-brand h1{color:#fff!important;font-size:27px!important;letter-spacing:.2px;margin:0!important;}
.auth-brand p{color:#dce8f7!important;font-size:13px;margin:5px 0 0!important;}
.auth-language{padding:12px 15px;margin:0 0 22px;background:#fff;border:1px solid #e5ebf3;border-radius:13px;}
.auth-grid{display:grid;grid-template-columns:minmax(0,1fr) minmax(390px,1.08fr);gap:24px;align-items:stretch;}
.auth-intro{min-height:440px;padding:34px;border-radius:20px;background:linear-gradient(145deg,#172b4b,#254d7c);color:#fff;display:flex;flex-direction:column;justify-content:space-between;box-shadow:0 12px 30px rgba(25,49,82,.12);}
.auth-intro h2{font-size:30px!important;line-height:1.2;color:#fff!important;margin:0 0 13px!important;}
.auth-intro p{font-size:14px;line-height:1.75;color:#d8e4f4!important;}
.auth-shield{font-size:56px;margin-bottom:24px;}
.auth-benefit{display:flex;gap:12px;align-items:flex-start;padding:13px 0;border-top:1px solid rgba(255,255,255,.16);color:#edf4ff;font-size:13px;}
.auth-benefit span{font-size:19px;}
.auth-panel{padding:25px 26px 22px;background:#fff;border:1px solid #e4eaf2;border-radius:20px;box-shadow:0 12px 32px rgba(26,47,77,.07);}
.auth-panel h2{font-size:24px!important;margin:0 0 5px!important;color:#172541!important;}
.auth-panel .auth-subtitle{font-size:13px;color:#78869a;margin:0 0 19px;}
.auth-panel div[data-testid="stForm"]{padding:20px!important;border:1px solid #edf0f5!important;border-radius:14px!important;background:#fbfcfe!important;}
.auth-panel div[data-testid="stTextInput"] label{font-size:12px;font-weight:650;color:#40516b;}
.auth-panel div[data-testid="stTextInput"] input{min-height:44px;border-radius:9px;border:1px solid #dce4ee;background:#fff;}
.auth-panel div[data-testid="stTextInput"] input:focus{border-color:#426da4;box-shadow:0 0 0 2px rgba(66,109,164,.12);}
.auth-panel div.stFormSubmitButton>button{min-height:46px;border-radius:10px;background:#bd3548;border-color:#bd3548;color:white;font-weight:750;}
.auth-panel div.stFormSubmitButton>button:hover{background:#a92d40;border-color:#a92d40;}
.auth-panel button[data-baseweb="tab"]{font-weight:700;}
.auth-footer{text-align:center;color:#8a96a8;font-size:11px;margin-top:18px;}
@media(max-width:850px){.auth-grid{grid-template-columns:1fr}.auth-intro{min-height:250px;padding:25px}.auth-intro h2{font-size:24px!important}.auth-benefit{padding:9px 0}.auth-brand{padding:21px}.auth-brand h1{font-size:23px!important}}

</style>
""", unsafe_allow_html=True)


# =========================================================
# LANGUAGE SELECTOR
# =========================================================

# =========================================================
# LANGUAGE SELECTOR - FIXED
# =========================================================

def language_selector(widget_key="language_choice", in_sidebar=False):
    """Display the language selector and update the selected interface language."""
    options = list(LANGUAGES.keys())
    current = st.session_state.get("language", "English")

    if current not in options:
        current = "English"

    container = st.sidebar if in_sidebar else st
    selected = container.selectbox(
        "🌐 " + txt("language"),
        options=options,
        index=options.index(current),
        key=widget_key
    )

    if selected != st.session_state.language:
        st.session_state.language = selected
        st.rerun()

    return selected


# =========================================================
# LOGIN AND REGISTRATION
# =========================================================

def show_authentication():
    """Render the refreshed ScamShield sign-in and registration experience."""
    st.markdown('<div class="auth-shell">', unsafe_allow_html=True)

    st.markdown(
        f"""
        <div class="auth-brand">
            <div class="auth-brand-mark">🛡️</div>
            <div>
                <h1>{txt('app')}</h1>
                <p>{txt('tagline')}</p>
            </div>
        </div>
        """,
        unsafe_allow_html=True
    )

    with st.container():
        st.markdown('<div class="auth-language">', unsafe_allow_html=True)
        language_selector("auth_language_choice", in_sidebar=False)
        st.markdown('</div>', unsafe_allow_html=True)

    intro_col, form_col = st.columns([0.92, 1.08], gap="large")

    with intro_col:
        st.markdown(
            """
            <div class="auth-intro">
                <div>
                    <div class="auth-shield">🔐</div>
                    <h2>Your digital life deserves a safer first step.</h2>
                    <p>Sign in to review suspicious messages, understand potential warning signs
                    and keep your personal scan history in one secure workspace.</p>
                </div>
                <div>
                    <div class="auth-benefit"><span>🧠</span><div><b>Smarter message checks</b><br>Review suspicious wording and risky links.</div></div>
                    <div class="auth-benefit"><span>📊</span><div><b>Your personal overview</b><br>Track saved scans and risk trends.</div></div>
                    <div class="auth-benefit"><span>🌐</span><div><b>Multilingual experience</b><br>Use the interface in your preferred language.</div></div>
                </div>
            </div>
            """,
            unsafe_allow_html=True
        )

    with form_col:
        st.markdown('<div class="auth-panel">', unsafe_allow_html=True)
        st.markdown(f"<h2>{txt('welcome')}</h2>", unsafe_allow_html=True)
        st.markdown(
            f'<p class="auth-subtitle">{txt("login_help")}</p>',
            unsafe_allow_html=True
        )

        login_tab, register_tab = st.tabs([
            "🔐 " + txt("login"),
            "👤 " + txt("register")
        ])

        with login_tab:
            with st.form("login_form"):
                username = st.text_input(txt("username"), key="login_username")
                password = st.text_input(
                    txt("password"), type="password", key="login_password"
                )
                submitted = st.form_submit_button(
                    txt("login"), type="primary", use_container_width=True
                )

            if submitted:
                if not username.strip() or not password:
                    st.warning(txt("fill_fields"))
                else:
                    user = authenticate_user(username.strip(), password)
                    if user:
                        st.session_state.logged_in = True
                        st.session_state.user_id = user["id"]
                        st.session_state.username = user["username"]
                        st.session_state.chat_messages = []
                        st.session_state.last_result = None
                        st.rerun()
                    else:
                        st.error(txt("login_error"))

        with register_tab:
            with st.form("register_form"):
                new_username = st.text_input(txt("username"), key="register_username")
                new_password = st.text_input(
                    txt("password"), type="password", key="register_password"
                )
                confirm_password = st.text_input(
                    txt("confirm"), type="password", key="register_confirm_password"
                )
                submitted = st.form_submit_button(
                    txt("create"), type="primary", use_container_width=True
                )

            if submitted:
                if not new_username.strip() or not new_password or not confirm_password:
                    st.warning(txt("fill_fields"))
                elif new_password != confirm_password:
                    st.error(txt("password_mismatch"))
                else:
                    success, message = create_user(new_username.strip(), new_password)
                    if success:
                        st.success(txt("registered"))
                    else:
                        st.error(message)

        st.markdown(
            '<div class="auth-footer">🛡️ ScamShield · Stay alert. Verify first. Stay protected.</div>',
            unsafe_allow_html=True
        )
        st.markdown('</div>', unsafe_allow_html=True)

    st.markdown('</div>', unsafe_allow_html=True)


# =========================================================
# HISTORY HELPERS
# =========================================================

def load_user_history():
    rows = get_history(st.session_state.user_id)

    return pd.DataFrame(
        rows,
        columns=[
            "ID",
            "Message",
            "Risk Score",
            "Risk Level",
            "Warnings",
            "Date"
        ]
    )


# =========================================================
# DASHBOARD
# =========================================================

def _dashboard_warning_items(value):
    """Normalize the warning field returned by the existing scan database."""
    if isinstance(value, (list, tuple, set)):
        return [str(item).strip() for item in value if str(item).strip()]
    if value is None or (isinstance(value, float) and pd.isna(value)):
        return []
    raw = str(value).strip()
    if not raw:
        return []
    # Older database versions store warnings as comma-separated text.
    return [item.strip() for item in raw.split(",") if item.strip()]


def show_dashboard():
    """Modern personal risk dashboard using only the signed-in user's real scans."""
    df = load_user_history()
    total = len(df)
    if total:
        df["Risk Score"] = pd.to_numeric(df["Risk Score"], errors="coerce").fillna(0).clip(0, 100)
        df["Risk Level"] = df["Risk Level"].fillna("UNKNOWN").astype(str).str.upper()
        high = int((df["Risk Level"] == "HIGH").sum())
        medium = int((df["Risk Level"] == "MEDIUM").sum())
        low = int((df["Risk Level"] == "LOW").sum())
        avg_score = float(df["Risk Score"].mean())
    else:
        high = medium = low = 0
        avg_score = 0.0

    # Header and report export
    title_col, action_col = st.columns([5, 1.35], vertical_alignment="center")
    with title_col:
        st.markdown(
            f"""<div class="dashboard-heading"><div>
            <h1>🛡️ Fraud Detection Dashboard</h1>
            <div class="dashboard-subtitle">Real-time message monitoring and personal risk analysis</div>
            </div><span class="dashboard-status">SYSTEM ACTIVE</span></div>""",
            unsafe_allow_html=True
        )
        st.caption(f"{txt('welcome_user')}, {st.session_state.username} · Your private scan overview")
    with action_col:
        if total:
            st.download_button(
                "⬇ Export Report", data=df.to_csv(index=False).encode("utf-8-sig"),
                file_name="scamshield_report.csv", mime="text/csv",
                use_container_width=True, key="dashboard_top_export"
            )
        else:
            st.button("⬇ Export Report", disabled=True, use_container_width=True,
                      key="dashboard_top_export_disabled")

    # Four executive summary cards. These are actual scan metrics, not synthetic transactions.
    cards = st.columns(4)
    card_data = [
        ("MESSAGES SCANNED", str(total), "Total analyses saved to your account", "📄"),
        ("HIGH-RISK ALERTS", str(high), "Messages requiring immediate caution", "⚠️"),
        ("UNDER REVIEW", str(medium), "Messages with suspicious indicators", "◷"),
        ("AVERAGE RISK SCORE", f"{avg_score:.0f}%", "Mean heuristic score across scans", "↗"),
    ]
    for col, (label, value, foot, symbol) in zip(cards, card_data):
        with col:
            st.markdown(
                f'<div class="kpi-card"><div class="kpi-label">{symbol} &nbsp;{label}</div>'
                f'<div class="kpi-value">{value}</div><div class="kpi-foot">{foot}</div></div>',
                unsafe_allow_html=True
            )

    st.markdown("<div style='height:14px'></div>", unsafe_allow_html=True)

    # Build a timeline from actual scan timestamps.
    trend = df.copy()
    if total:
        trend["Parsed Date"] = pd.to_datetime(trend["Date"], errors="coerce")
        valid_dates = trend.dropna(subset=["Parsed Date"])
    else:
        valid_dates = pd.DataFrame()

    left, right = st.columns([1.55, 1], gap="large")
    with left:
        with st.container(border=True):
            st.markdown("### 📈 Risk Trend Timeline")
            if not valid_dates.empty:
                daily = (valid_dates.assign(Day=valid_dates["Parsed Date"].dt.strftime("%d %b"))
                         .groupby(["Day", "Risk Level"]).size().unstack(fill_value=0))
                for level in ["HIGH", "MEDIUM", "LOW"]:
                    if level not in daily.columns:
                        daily[level] = 0
                st.line_chart(daily[["HIGH", "MEDIUM", "LOW"]], height=235)
                st.caption("Daily saved scan counts by risk level. The chart updates as you analyse messages.")
            elif total:
                st.info("Your scans are saved, but their date values could not be parsed for the timeline.")
            else:
                st.info("Your risk trend will appear here after your first message scan.")

    with right:
        with st.container(border=True):
            st.markdown("### 🧭 Risk Health Overview")
            st.markdown(
                f'<div class="risk-banner"><div class="dashboard-small">AVERAGE RISK SCORE</div>'
                f'<strong>{avg_score:.0f}%</strong><div class="dashboard-small">'
                f'{"Higher scores indicate more detected warning signals." if total else "No scans available yet."}</div></div>',
                unsafe_allow_html=True
            )
            st.progress(int(max(0, min(100, round(avg_score)))))
            distribution = [("High risk", high, "#c94a4a"),
                            ("Medium risk", medium, "#d7a832"),
                            ("Low risk", low, "#3b9b6b")]
            for label, count, _ in distribution:
                pct = (count / total * 100) if total else 0
                st.markdown(
                    f'<div class="factor-row"><span>{label}</span><b>{count} &nbsp;({pct:.0f}%)</b></div>'
                    f'<div class="factor-track"><div class="factor-fill" style="width:{pct:.1f}%;'
                    f'background:{_};"></div></div>', unsafe_allow_html=True
                )
            st.caption("This is a rule-based screening score, not a probability that fraud has occurred.")

    # Alerts table and investigation panel.
    st.markdown("### 🚨 Recent Alerts & Scans")
    if not total:
        st.info(txt("empty_history"))
        st.markdown("Use **Message Scanner** in the sidebar to analyse your first message. Your personal dashboard will populate automatically.")
        return

    filter_col, sort_col = st.columns([1, 3], vertical_alignment="bottom")
    with filter_col:
        risk_filter = st.selectbox("Alert status", ["All", "HIGH", "MEDIUM", "LOW"], key="dashboard_risk_filter")
    with sort_col:
        st.caption("Showing scans saved under your account. Select a row below to inspect its warning signals.")

    visible = df.copy()
    if risk_filter != "All":
        visible = visible[visible["Risk Level"] == risk_filter]
    if visible.empty:
        st.info("No saved scans match this risk filter.")
        return

    table = visible.copy()
    table["Status"] = table["Risk Level"].map({
        "HIGH": "FLAGGED", "MEDIUM": "UNDER REVIEW", "LOW": "LOW RISK"
    }).fillna("CHECK")
    table["Message"] = table["Message"].fillna("").astype(str).str.replace(r"\s+", " ", regex=True).str.slice(0, 105)
    table = table.rename(columns={"Risk Score": "Score", "Risk Level": "Risk"})
    st.dataframe(
        table[["ID", "Message", "Score", "Risk", "Status", "Date"]].head(15),
        use_container_width=True, hide_index=True,
        column_config={
            "ID": st.column_config.TextColumn("Scan ID", width="small"),
            "Message": st.column_config.TextColumn("Scanned message", width="large"),
            "Score": st.column_config.ProgressColumn("Risk score", min_value=0, max_value=100, format="%d/100"),
            "Risk": st.column_config.TextColumn("Risk level", width="small"),
            "Status": st.column_config.TextColumn("Status", width="medium"),
            "Date": st.column_config.TextColumn("Date", width="medium"),
        }
    )

    st.markdown("### 🔎 Scan Investigation")
    options = visible["ID"].astype(str).tolist()
    selected_id = st.selectbox("Choose a scan to view its details", options,
                               key="dashboard_selected_scan")
    selected_row = visible[visible["ID"].astype(str) == selected_id].iloc[0]
    score = int(selected_row["Risk Score"])
    risk = str(selected_row["Risk Level"])
    detail_col, signal_col = st.columns([1.25, 1], gap="large")
    with detail_col:
        with st.container(border=True):
            st.markdown("#### Transaction / Message Analysis")
            st.markdown(
                f'<div class="risk-banner"><div class="dashboard-small">RISK ASSESSMENT</div>'
                f'<strong>{score}%</strong><div class="dashboard-small">{risk} RISK · SCAMSHIELD SCORE</div></div>',
                unsafe_allow_html=True
            )
            st.progress(max(0, min(score, 100)))
            st.markdown("**Scanned message**")
            st.write(str(selected_row["Message"]))
            st.markdown("**Scan date**")
            st.write(str(selected_row["Date"]))
    with signal_col:
        with st.container(border=True):
            st.markdown("#### Detected Risk Factors")
            warning_items = _dashboard_warning_items(selected_row["Warnings"])
            if warning_items:
                for warning in warning_items:
                    st.warning(warning)
            else:
                st.success("No warning signals were stored for this scan.")
            if risk == "HIGH":
                st.error("High risk: do not click links, pay unexpected fees, or share OTPs/PINs. Verify independently.")
            elif risk == "MEDIUM":
                st.warning("Review the sender and request using contact details obtained independently.")
            else:
                st.info("No major known warning patterns were detected. This is not a safety guarantee.")


def render_page_header(title, subtitle, icon="🛡️", eyebrow="SCAMSHIELD WORKSPACE"):
    """Consistent page heading used by every section outside the dashboard."""
    st.markdown(
        f"""
        <div class="page-heading">
            <div class="page-heading-icon">{icon}</div>
            <div class="page-heading-copy">
                <div class="page-eyebrow">{eyebrow}</div>
                <h1>{title}</h1>
                <p>{subtitle}</p>
            </div>
            <div class="page-live"><span></span> PERSONAL WORKSPACE</div>
        </div>
        """,
        unsafe_allow_html=True
    )


# =========================================================
# MESSAGE SCANNER
# =========================================================

def show_scanner():
    render_page_header(
        "Message Risk Analysis",
        "Inspect suspicious messages, identify warning signs and review detected URLs.",
        "🔍", "THREAT DETECTION"
    )

    st.markdown(
        "<div class='page-intro'>Paste the complete message below. ScamShield will check its wording, "
        "risk indicators and any URLs it contains.</div>",
        unsafe_allow_html=True
    )

    input_col, guide_col = st.columns([1.55, 1], gap="large")
    with input_col:
        with st.container(border=True):
            st.markdown("### 📝 Message to analyse")
            message = st.text_area(
                txt("message"),
                height=205,
                placeholder="Example: Your instant loan is approved. Pay a processing fee immediately...",
                key="message_input",
                label_visibility="collapsed"
            )
            action_col, hint_col = st.columns([1, 2], vertical_alignment="center")
            with action_col:
                analyse_clicked = st.button(
                    "🔍 " + txt("analyse"),
                    type="primary",
                    use_container_width=True,
                    key="run_message_analysis"
                )
            with hint_col:
                st.caption("Do not paste real passwords, OTPs, PINs or banking credentials.")

    with guide_col:
        with st.container(border=True):
            st.markdown("### 🛡️ What gets checked?")
            checks = [
                ("🚩", "Urgency and pressure", "Threats, deadlines and immediate-payment demands."),
                ("💳", "Financial requests", "Unexpected fees, loan offers and payment requests."),
                ("🔗", "Suspicious URLs", "Links and known risky URL patterns."),
                ("🔐", "Sensitive information", "Requests for OTPs, PINs or credentials.")
            ]
            for symbol, title, description in checks:
                st.markdown(
                    f"<div class='feature-line'><span>{symbol}</span><div><b>{title}</b>"
                    f"<small>{description}</small></div></div>",
                    unsafe_allow_html=True
                )

    if analyse_clicked:
        if not message.strip():
            st.warning(txt("unknown"))
        else:
            try:
                result = analyze(message)
                save_scan(
                    st.session_state.user_id,
                    message,
                    result["score"],
                    result["risk"],
                    result["warnings"]
                )
                st.session_state.last_result = result
                st.success(txt("scan_success"))
            except Exception as exc:
                st.error(f"Analysis could not be completed: {exc}")

    result = st.session_state.last_result
    if result:
        st.markdown("### 📊 Analysis result")
        score = max(0, min(100, int(result.get("score", 0))))
        risk = str(result.get("risk", "UNKNOWN")).upper()
        metric_cols = st.columns(3)
        metric_cols[0].metric(txt("score"), f"{score}/100")
        metric_cols[1].metric(txt("level"), risk)
        metric_cols[2].metric(txt("warnings"), len(result.get("warnings", [])))

        if risk == "HIGH":
            st.error("🚨 " + txt("high_msg"))
        elif risk == "MEDIUM":
            st.warning("⚠️ " + txt("medium_msg"))
        else:
            st.success("✅ " + txt("low_msg"))

        details_col, url_col = st.columns([1.2, 1], gap="large")
        with details_col:
            with st.container(border=True):
                st.markdown("#### 🚩 " + txt("why"))
                warnings = result.get("warnings", [])
                if warnings:
                    for warning in warnings:
                        st.markdown(f"<div class='result-item'>• {warning}</div>", unsafe_allow_html=True)
                else:
                    st.info(txt("no_warning"))
                st.markdown("#### 💡 " + txt("recommendation"))
                st.write(result.get("recommendation", "Verify the sender independently before taking action."))
        with url_col:
            with st.container(border=True):
                st.markdown("#### 🔗 " + txt("url_analysis"))
                urls = result.get("urls", [])
                if urls:
                    for index, url_info in enumerate(urls, start=1):
                        st.markdown(f"**URL {index}**")
                        st.code(url_info.get("url", ""), language=None)
                        flags = url_info.get("flags", [])
                        if flags:
                            for flag in flags:
                                st.warning(flag)
                        else:
                            st.success(txt("no_warning"))
                else:
                    st.info(txt("no_url"))

        st.caption("ScamShield uses rule-based detection. A low score does not prove that a message is safe.")


# =========================================================
# HISTORY PAGE
# =========================================================

def show_history():
    df = load_user_history()
    render_page_header(
        txt("history"),
        "Review previous message checks, filter risk levels and export your scan records.",
        "📚", "YOUR ACTIVITY"
    )

    if df.empty:
        with st.container(border=True):
            st.markdown("### Your scan history is empty")
            st.info(txt("empty_history"))
            st.markdown("Open **Message Scanner** to analyse your first suspicious message.")
        return

    df["Risk Score"] = pd.to_numeric(df["Risk Score"], errors="coerce").fillna(0)
    df["Risk Level"] = df["Risk Level"].fillna("UNKNOWN").astype(str).str.upper()
    high = int((df["Risk Level"] == "HIGH").sum())
    medium = int((df["Risk Level"] == "MEDIUM").sum())
    low = int((df["Risk Level"] == "LOW").sum())

    metrics = st.columns(4)
    metrics[0].metric("TOTAL SCANS", len(df))
    metrics[1].metric("HIGH RISK", high)
    metrics[2].metric("MEDIUM RISK", medium)
    metrics[3].metric("LOW RISK", low)

    st.markdown("<div style='height:8px'></div>", unsafe_allow_html=True)
    with st.container(border=True):
        st.markdown("### 📋 Scan records")
        filter_col, search_col, download_col = st.columns([1, 1.5, 1.1], vertical_alignment="bottom")
        with filter_col:
            risk_filter = st.selectbox("Risk level", ["All", "HIGH", "MEDIUM", "LOW"], key="history_risk_filter")
        with search_col:
            search_text = st.text_input("Search message", placeholder="Type a word or phrase...", key="history_search")
        filtered = df.copy()
        if risk_filter != "All":
            filtered = filtered[filtered["Risk Level"] == risk_filter]
        if search_text.strip():
            filtered = filtered[filtered["Message"].astype(str).str.contains(search_text.strip(), case=False, na=False)]
        with download_col:
            st.download_button(
                "⬇ Export CSV",
                data=filtered.to_csv(index=False).encode("utf-8-sig"),
                file_name="scamshield_history.csv",
                mime="text/csv",
                use_container_width=True,
                key="history_export_csv"
            )
        st.caption(f"Showing {len(filtered)} of {len(df)} saved scans.")
        st.dataframe(
            filtered,
            use_container_width=True,
            hide_index=True,
            column_config={
                "Risk Score": st.column_config.ProgressColumn("Risk score", min_value=0, max_value=100, format="%d/100"),
                "Message": st.column_config.TextColumn("Message", width="large"),
                "Warnings": st.column_config.TextColumn("Warning signals", width="large")
            }
        )

    chart_col, summary_col = st.columns([1.25, 1], gap="large")
    with chart_col:
        with st.container(border=True):
            st.markdown("### 📈 Risk distribution")
            counts = df["Risk Level"].value_counts().reindex(["HIGH", "MEDIUM", "LOW"], fill_value=0)
            st.bar_chart(counts)
    with summary_col:
        with st.container(border=True):
            st.markdown("### 🧭 Risk score summary")
            average = float(df["Risk Score"].mean())
            st.metric("Average risk score", f"{average:.0f}/100")
            st.progress(max(0, min(100, int(round(average)))))
            st.caption("Scores are screening indicators based on detected message patterns, not confirmed fraud rates.")


# =========================================================
# AI ASSISTANT
# =========================================================

def assistant_answer(question):

    q = question.lower()

    if any(word in q for word in [
        "otp", "one time password", "ఓటీపీ", "ओटीपी",
        "ஒருமுறை கடவுச்சொல்", "ಒಟಿಪಿ"
    ]):

        return (
            "Never share your OTP with anyone. Banks and legitimate "
            "services do not need you to tell them your OTP over a call "
            "or message. If you shared it, contact your bank immediately."
        )

    if any(word in q for word in [
        "loan", "లొన్", "లోన్", "ऋण", "கடன்", "ಸಾಲ", "कर्ज"
    ]):

        return (
            "Be careful with instant or guaranteed loan offers. "
            "Unexpected advance fees, pressure to pay immediately, "
            "and requests for OTPs or PINs are warning signs. "
            "Verify the lender through its official website or regulator."
        )

    if any(word in q for word in [
        "link", "url", "లింక్", "लिंक", "இணைப்பு", "ಲಿಂಕ್"
    ]):

        return (
            "Do not open unexpected links. Check the exact domain name, "
            "avoid shortened links from unknown senders, and never enter "
            "bank credentials through a link received in a message."
        )

    if any(word in q for word in [
        "report", "complaint", "మోసం", "शिकायत",
        "புகார்", "ದೂರು", "तक्रार"
    ]):

        return (
            "In India, you can report cyber financial fraud through "
            "the National Cyber Crime Reporting Portal at "
            "https://cybercrime.gov.in. For urgent financial fraud, "
            "contact your bank immediately and call 1930."
        )

    if any(word in q for word in [
        "safe", "genuine", "real", "నిజమైన", "सुरक्षित",
        "பாதுகாப்பு", "ಸುರಕ್ಷಿತ", "सुरक्षित"
    ]):

        return (
            "Check the sender using independently obtained contact "
            "details. Do not rely only on a logo, caller ID, message "
            "format or a low ScamShield score. If uncertain, do not pay "
            "or share personal information."
        )

    return (
        "I can help with suspicious loan messages, OTP fraud, phishing "
        "links, fake KYC alerts, payment requests and online safety. "
        "Describe the situation without sharing real passwords, OTPs, "
        "PINs or confidential information."
    )


def show_assistant():
    render_page_header(
        txt("assistant_title"),
        "Get practical guidance about suspicious messages, phishing links and online safety.",
        "🤖", "SCAMSHIELD SUPPORT"
    )
    st.markdown(
        "<div class='assistant-notice'>🔒 Avoid sharing actual OTPs, passwords, PINs, account numbers or other confidential details in this chat.</div>",
        unsafe_allow_html=True
    )

    chat_col, tips_col = st.columns([1.55, 1], gap="large")
    with chat_col:
        with st.container(border=True):
            st.markdown("### 💬 Ask ScamShield")
            if not st.session_state.chat_messages:
                st.session_state.chat_messages.append({
                    "role": "assistant",
                    "content": txt("assistant_intro")
                })
            chat_area = st.container()
            with chat_area:
                for item in st.session_state.chat_messages:
                    with st.chat_message(item["role"]):
                        st.write(item["content"])
            prompt = st.chat_input(txt("ask_hint"))
            if prompt:
                st.session_state.chat_messages.append({"role": "user", "content": prompt})
                answer = assistant_answer(prompt)
                st.session_state.chat_messages.append({"role": "assistant", "content": answer})
                st.rerun()

            if st.button("🧹 Clear conversation", key="clear_assistant_chat"):
                st.session_state.chat_messages = []
                st.rerun()

    with tips_col:
        with st.container(border=True):
            st.markdown("### 🧠 Safety topics")
            topics = [
                ("🔐", "OTP and account safety", "Never disclose OTPs or PINs to callers or message senders."),
                ("💸", "Loan and payment scams", "Treat advance-fee demands and guaranteed-loan claims carefully."),
                ("🔗", "Suspicious links", "Check the exact domain and avoid unexpected login pages."),
                ("🚨", "Reporting fraud", "Contact your bank quickly and use official cybercrime reporting channels.")
            ]
            for icon, title, body in topics:
                st.markdown(
                    f"<div class='feature-line'><span>{icon}</span><div><b>{title}</b><small>{body}</small></div></div>",
                    unsafe_allow_html=True
                )
            st.markdown("---")
            st.caption(txt("assistant_note"))


# =========================================================
# SETTINGS PAGE
# =========================================================

def show_settings():
    render_page_header(
        txt("settings_title"),
        "Manage your interface preference and review how ScamShield handles your scan data.",
        "⚙️", "PREFERENCES & ACCOUNT"
    )

    left, right = st.columns([1.15, 1], gap="large")
    with left:
        with st.container(border=True):
            st.markdown("### 🌐 Language preference")
            st.write("Choose the language used across the ScamShield interface.")
            language_selector("settings_language_choice", in_sidebar=False)
            st.success(txt("language_saved"))

        with st.container(border=True):
            st.markdown("### 👤 Account details")
            st.markdown(
                f"<div class='account-tile'><div class='account-avatar'>"
                f"{str(st.session_state.username or 'U')[:1].upper()}</div><div>"
                f"<b>{st.session_state.username}</b><small>ScamShield user account</small></div></div>",
                unsafe_allow_html=True
            )
            st.caption("Your scan history is stored against this signed-in account.")

    with right:
        with st.container(border=True):
            st.markdown("### 🔐 " + txt("privacy"))
            st.write(txt("privacy_text"))
            st.markdown(
                "<div class='privacy-point'>✓ Scan records are associated with your user account.</div>"
                "<div class='privacy-point'>✓ Do not enter real OTPs, passwords or PINs.</div>"
                "<div class='privacy-point'>✓ Verify financial requests through official channels.</div>",
                unsafe_allow_html=True
            )
        with st.container(border=True):
            st.markdown("### 🛡️ Security reminder")
            st.info("ScamShield provides screening guidance. It does not access your bank account or independently verify a sender's identity.")


# =========================================================
# ABOUT PAGE
# =========================================================

def show_about():
    render_page_header(
        txt("about"),
        "A personal digital-safety workspace for spotting suspicious messages and risky links.",
        "🛡️", "ABOUT THE PLATFORM"
    )
    st.markdown(
        "<div class='about-hero'><div class='about-shield'>🛡️</div><div>"
        "<h2>Stay alert. Verify first. Stay protected.</h2>"
        "<p>ScamShield helps you review suspicious communications before you respond, click or pay.</p>"
        "</div></div>",
        unsafe_allow_html=True
    )

    st.markdown("### ✨ Core capabilities")
    features = [
        ("👤", "Personal accounts", "Individual registration, login and user-specific scan history."),
        ("🔍", "Message screening", "Rule-based checks for suspicious wording and fraud indicators."),
        ("🔗", "URL inspection", "Highlights potentially risky links found in submitted messages."),
        ("📊", "Risk dashboard", "Summarises saved scans, risk levels and recent activity."),
        ("🌐", "Multilingual interface", "Interface support for English and selected Indian languages."),
        ("🤖", "Safety assistant", "Built-in guidance for OTP, loan, phishing and reporting questions.")
    ]
    feature_cols = st.columns(3)
    for index, (icon, title, description) in enumerate(features):
        with feature_cols[index % 3]:
            st.markdown(
                f"<div class='about-feature'><div>{icon}</div><b>{title}</b><p>{description}</p></div>",
                unsafe_allow_html=True
            )

    st.markdown("### 🧩 Development roadmap")
    roadmap = st.columns(3)
    roadmap[0].markdown("**📱 Mobile protection**\n\nAndroid notification monitoring with user permission.")
    roadmap[1].markdown("**🧠 Improved detection**\n\nMore advanced multilingual NLP and threat-intelligence feeds.")
    roadmap[2].markdown("**🔌 Integrations**\n\nOptional, authorised email and reporting integrations.")

    st.warning(
        "ScamShield is a screening tool, not a fraud-proof guarantee. "
        "Always verify financial requests independently."
    )


# =========================================================
# MAIN APPLICATION NAVIGATION
# =========================================================

def show_application():

    st.sidebar.markdown(
        f"""
        <h2 style="color:white">🛡️ {txt('app')}</h2>
        <p style="color:#c5d2e8">{txt('tagline')}</p>
        """,
        unsafe_allow_html=True
    )

    st.sidebar.markdown("---")

    st.sidebar.write(
        f"👤 {st.session_state.username}"
    )

    # Language selector
    language_selector("sidebar_language_choice", in_sidebar=True)

    st.sidebar.markdown("---")

    pages = {
        "dashboard": txt("dashboard"),
        "scanner": txt("scanner"),
        "history": txt("history"),
        "assistant": txt("assistant"),
        "settings": txt("settings"),
        "about": txt("about")
    }

    selected_page = st.sidebar.radio(
        "Navigation",
        options=list(pages.keys()),
        format_func=lambda page: pages[page],
        key="main_navigation"
    )

    st.sidebar.markdown("---")

    if st.sidebar.button(txt("logout"), use_container_width=True):
        st.session_state.logged_in = False
        st.session_state.user_id = None
        st.session_state.username = None
        st.session_state.chat_messages = []
        st.session_state.last_result = None
        st.rerun()

    if selected_page == "dashboard":
        show_dashboard()
    elif selected_page == "scanner":
        show_scanner()
    elif selected_page == "history":
        show_history()
    elif selected_page == "assistant":
        show_assistant()
    elif selected_page == "settings":
        show_settings()
    elif selected_page == "about":
        show_about()


# =========================================================
# APPLICATION ENTRY POINT
# =========================================================

if st.session_state.logged_in:
    show_application()
else:
    show_authentication()
