
from detection_engine.message_detector import analyze_message
from detection_engine.url_detector import analyze_urls


def analyze(message):

    message_result = analyze_message(message)
    url_results = analyze_urls(message)

    score = message_result["score"]
    warnings = list(message_result["warnings"])

    for url in url_results:
        if url["suspicious"]:
            warnings.extend(url["flags"])

    # Add a modest URL warning contribution.
    if any(url["suspicious"] for url in url_results):
        score = min(score + 15, 100)

    if score >= 60:
        risk = "HIGH"
    elif score >= 30:
        risk = "MEDIUM"
    else:
        risk = "LOW"

    return {
        "score": score,
        "risk": risk,
        "warnings": list(dict.fromkeys(warnings)),
        "urls": url_results,
        "recommendation": message_result["recommendation"]
    }
