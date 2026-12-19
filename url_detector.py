import re
from urllib.parse import urlparse

SHORTENERS = {
    "bit.ly",
    "tinyurl.com",
    "t.co",
    "cutt.ly",
    "is.gd",
    "shorturl.at",
}

SUSPICIOUS_WORDS = [
    "verify",
    "claim",
    "free",
    "reward",
    "loan",
    "update",
    "kyc",
    "secure",
    "login",
    "payment",
]


def analyze_urls(message):
    urls = re.findall(
        r'https?://[^\s<>"\']+|www\.[^\s<>"\']+',
        message,
        re.IGNORECASE
    )

    results = []

    for url in urls:
        url = url.rstrip(".,!?;:)")

        parsed = urlparse(
            url if url.lower().startswith(("http://", "https://"))
            else "https://" + url
        )

        host = (parsed.hostname or "").lower()
        flags = []

        if not host:
            flags.append("Invalid or unrecognised hostname")
        else:
            if host in SHORTENERS:
                flags.append("URL shortening service")

            if re.fullmatch(r"\d{1,3}(\.\d{1,3}){3}", host):
                flags.append("IP address used instead of a domain")

            if host.startswith("xn--") or ".xn--" in host:
                flags.append("Internationalised domain name")

            if host.count("-") >= 3:
                flags.append("Unusual number of hyphens in hostname")

            if any(word in url.lower() for word in SUSPICIOUS_WORDS):
                flags.append("Contains a potentially misleading keyword")

            if parsed.username or parsed.password:
                flags.append("URL contains embedded login credentials")

        results.append({
            "url": url,
            "flags": flags,
            "suspicious": bool(flags)
        })

    return results