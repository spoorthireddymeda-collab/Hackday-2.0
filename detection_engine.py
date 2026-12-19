import re

SCAM_PATTERNS = {
    "Advance payment request": {
        "weight": 25,
        "patterns": [
            r"processing fee",
            r"registration fee",
            r"pay.*advance",
            r"upfront payment",
            r"loan release fee",
            r"advance payment",
            r"ముందుగా.*చెల్లించ",
            r"ముందస్తు.*చెల్లించ",
            r"ప్రాసెసింగ్ ఫీజు",
            r"రిజిస్ట్రేషన్ ఫీజు",
            r"లోన్ విడుదల.*ఫీజు",
            r"రుణం విడుదల.*డబ్బు",
            r"ఫీజు.*చెల్లించ",
            r"డబ్బులు.*చెల్లించ",
            r"మొదట.*డబ్బు",
        ],
    },

    "Urgent payment pressure": {
        "weight": 15,
        "patterns": [
            r"immediately",
            r"urgent",
            r"within \d+ hours?",
            r"limited time",
            r"pay now",
            r"act now",
            r"ఇప్పుడే",
            r"వెంటనే",
            r"తక్షణమే",
            r"ఆలస్యం చేయకండి",
            r"కొన్ని గంటల్లో",
            r"ఈరోజే చెల్లించ",
            r"చివరి అవకాశం",
            r"త్వరగా చెల్లించ",
        ],
    },

    "Unrealistic loan promise": {
        "weight": 20,
        "patterns": [
            r"guaranteed approval",
            r"instant loan",
            r"no credit check",
            r"100%\s*approved",
            r"loan approved for everyone",
            r"గ్యారంటీ లోన్",
            r"హామీతో రుణం",
            r"తక్షణ రుణం",
            r"క్రెడిట్ స్కోర్ అవసరం లేదు",
            r"ఎటువంటి పత్రాలు లేకుండా",
            r"100\s*శాతం.*ఆమోదం",
            r"లోన్ మంజూరు",
            r"రుణం మంజూరు",
        ],
    },

    "Sensitive information request": {
        "weight": 25,
        "patterns": [
            r"\botp\b",
            r"\bpin\b",
            r"share.*password",
            r"share.*bank details",
            r"send.*otp",
            r"provide.*aadhaar",
            r"upi pin",
            r"కేవైసి.*otp",
            r"ఓటీపీ",
            r"ఒటిపి",
            r"పిన్ నంబర్",
            r"పాస్‌వర్డ్",
            r"బ్యాంక్ వివరాలు",
            r"ఆధార్ నంబర్",
            r"మీ వివరాలు.*పంప",
            r"కేవైసీ.*పంప",
            r"ఓటీపీ.*చెప్ప",
            r"బ్యాంక్ ఖాతా వివరాలు",
        ],
    },

    "Suspicious reward or prize": {
        "weight": 15,
        "patterns": [
            r"you have won",
            r"claim your prize",
            r"free money",
            r"cash prize",
            r"మీరు గెలుచుకున్నారు",
            r"బహుమతి పొంద",
            r"ఉచిత డబ్బు",
            r"నగదు బహుమతి",
            r"బహుమతి కోసం",
            r"ప్రైజ్ క్లెయిమ్",
        ],
    },

    "Account or KYC threat": {
        "weight": 20,
        "patterns": [
            r"account.*blocked",
            r"account.*suspended",
            r"kyc.*update",
            r"verify.*kyc",
            r"account.*deactivated",
            r"ఖాతా.*బ్లాక్",
            r"ఖాతా.*నిలిపివేయ",
            r"ఖాతా.*రద్దు",
            r"కేవైసీ.*అప్‌డేట్",
            r"కెవైసి.*నవీకరించ",
            r"కేవైసీ.*ధృవీకర",
            r"వెంటనే వివరాలు.*పంప",
            r"సిమ్.*బ్లాక్",
        ],
    },
}


def analyze_message(message):
    message = message.strip()

    if not message:
        return {
            "score": 0,
            "risk": "UNKNOWN",
            "warnings": [],
            "recommendation": "Please enter a message."
        }

    warnings = []
    score = 0

    for category, details in SCAM_PATTERNS.items():
        for pattern in details["patterns"]:
            if re.search(pattern, message, re.IGNORECASE):
                warnings.append(category)
                score += details["weight"]
                break

    score = min(score, 100)

    if score >= 60:
        risk = "HIGH"
        recommendation = (
            "Do not pay, click links or share sensitive information. "
            "Verify the organisation independently."
        )
    elif score >= 30:
        risk = "MEDIUM"
        recommendation = (
            "Be cautious. Verify the lender and payment request "
            "using independently obtained contact details."
        )
    else:
        risk = "LOW"
        recommendation = (
            "No major known warning patterns were detected. "
            "This does not guarantee that the message is safe."
        )

    return {
        "score": score,
        "risk": risk,
        "warnings": warnings,
        "recommendation": recommendation
    }
