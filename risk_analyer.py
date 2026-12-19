
from detection_engine.message_detector import analyze_message
from detection_engine.url_detector import analyze_urls


def analyze(message):
    message_result = analyze_message(message)
    url_results = analyze_urls(message)

    if message_result["risk"] == "UNKNOWN":
        return {
            "score": 0,
            "risk": "UNKNOWN",
            "warnings": [],
            "urls": [],
            "recommendation": "Please enter a message."
        }

    score = message_result["score"]
    warnings = list(message_result["warnings"])

    for url in url_results:
        if url["suspicious"]:
            warnings.extend(url["flags"])

    if any(url["suspicious"] for url in url_results):
        score = min(score + 15, 100)

    if score >= 60:
        risk = "HIGH"
        recommendation = (
            "Do not pay, click suspicious links or share OTPs, "
            "PINs or passwords. Verify the organisation independently."
        )

    elif score >= 30:
        risk = "MEDIUM"
        recommendation = (
            "Be cautious. Check the lender and link independently "
            "before taking action."
        )

    else:
        risk = "LOW"
        recommendation = (
            "No major known warning patterns were detected. "
            "This does not guarantee that the message or link is safe."
        )

    return {
        "score": score,
        "risk": risk,
        "warnings": list(dict.fromkeys(warnings)),
        "urls": url_results,
        "recommendation": recommendation
    }