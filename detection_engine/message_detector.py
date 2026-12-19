
import re

# Scam indicators and their risk weights.
SCAM_PATTERNS = {
    "Advance payment request": {
        "weight": 25,
        "patterns": [
            r"processing fee",
            r"registration fee",
            r"pay.*advance",
            r"upfront payment",
            r"loan release fee",
            r"ముందుగా.*చెల్లించ",
            r"ప్రాసెసింగ్ ఫీజు",
        ],
    },
    "Urgent payment pressure": {
        "weight": 15,
        "patterns": [
            r"immediately",
            r"urgent",
            r"within \d+ hours?",
            r"limited time",
            r"ఇప్పుడే చెల్లించ",
            r"వెంటనే చెల్లించ",
        ],
    },
    "Unrealistic loan promise": {
        "weight": 20,
        "patterns": [
            r"guaranteed approval",
            r"instant loan",
            r"no credit check",
            r"100% approved",
            r"గ్యారంటీ లోన్",
            r"తక్షణ రుణం",
        ],
    },
    "Sensitive information request": {
        "weight": 25,
        "patterns": [
            r"\botp\b",
            r"\bpin\b",
            r"share.*password",
            r"share.*bank details",
            r"కేవైసి.*otp",
            r"ఓటీపీ",
        ],
    },
    "Suspicious reward or prize": {
        "weight": 15,
        "patterns": [
            r"you have won",
            r"claim your prize",
            r"free money",
            r"మీరు గెలుచుకున్నారు",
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
