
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
            r"pay.*before.*loan",
            r"transfer.*fee",
            r"ముందుగా.*చెల్లించ",
            r"ప్రాసెసింగ్ ఫీజు",
            r"లోన్ కోసం.*డబ్బు",
        ],
    },

    "Urgent payment pressure": {
        "weight": 15,
        "patterns": [
            r"immediately",
            r"urgent",
            r"within \d+ hours?",
            r"limited time",
            r"act now",
            r"right away",
            r"ఇప్పుడే చెల్లించ",
            r"వెంటనే చెల్లించ",
            r"తక్షణమే",
        ],
    },

    "Unrealistic loan promise": {
        "weight": 20,
        "patterns": [
            r"guaranteed approval",
            r"instant loan",
            r"no credit check",
            r"100% approved",
            r"loan approved instantly",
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
            r"send.*otp",
            r"tell.*otp",
            r"కేవైసి.*otp",
            r"ఓటీపీ",
            r"పిన్ నంబర్",
        ],
    },

    "Suspicious reward or prize": {
        "weight": 15,
        "patterns": [
            r"you have won",
            r"claim your prize",
            r"free money",
            r"claim.*reward",
            r"cash prize",
            r"మీరు గెలుచుకున్నారు",
            r"బహుమతి పొందారు",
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
            "High risk indicators detected. Do not pay, "
            "click suspicious links or share private information. "
            "Verify independently."
        )

    elif score >= 30:
        risk = "MEDIUM"
        recommendation = (
            "Be cautious. Verify the sender and payment request "
            "through official contact details."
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

