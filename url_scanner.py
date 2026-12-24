from urllib.parse import urlparse, unquote
import ipaddress
import re

SHORTENED_DOMAINS = {
    "bit.ly",
    "tinyurl.com",
    "t.co",
    "is.gd",
    "cutt.ly",
    "rb.gy"
}

SUSPICIOUS_WORDS = [
    "login",
    "verify",
    "password",
    "banking",
    "account",
    "secure",
    "update",
    "free",
    "prize",
    "claim"
]


def analyze_url(url):

    score = 0
    reasons = []

    url = url.strip()

    if not url:
        return {
            "url": url,
            "risk_score": 0,
            "risk_level": "Invalid",
            "reasons": ["Please enter a URL."]
        }

    # Add scheme if missing
    if not re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", url):
        url = "https://" + url

    try:
        parsed = urlparse(url)
        hostname = parsed.hostname

        if parsed.scheme not in ("http", "https"):
            return {
                "url": url,
                "risk_score": 100,
                "risk_level": "Invalid",
                "reasons": ["Unsupported URL protocol."]
            }

        if not hostname or "." not in hostname:
            return {
                "url": url,
                "risk_score": 100,
                "risk_level": "Invalid",
                "reasons": ["Invalid or incomplete domain name."]
            }

        hostname = hostname.lower()

        # Check HTTPS
        if parsed.scheme != "https":
            score += 15
            reasons.append("URL does not use HTTPS.")

        # Check IP address
        try:
            ipaddress.ip_address(hostname)
            score += 25
            reasons.append("URL uses an IP address instead of a domain.")
        except ValueError:
            pass

        # Check shortened URLs
        if hostname in SHORTENED_DOMAINS:
            score += 20
            reasons.append("URL uses a shortened link.")

        # Check suspicious keywords
        decoded_url = unquote(url).lower()

        found_words = [
            word for word in SUSPICIOUS_WORDS
            if word in decoded_url
        ]

        if found_words:
            score += min(len(found_words) * 8, 24)
            reasons.append(
                "Suspicious keywords found: " +
                ", ".join(found_words)
            )

        # Check @ symbol
        if "@" in parsed.netloc:
            score += 25
            reasons.append("URL contains an unusual @ symbol.")

        # Check excessive subdomains
        if len(hostname.split(".")) > 4:
            score += 15
            reasons.append("URL contains many subdomains.")

        # Check unusually long URLs
        if len(url) > 100:
            score += 10
            reasons.append("URL is unusually long.")

        # Check suspicious characters
        if "%" in url:
            score += 10
            reasons.append("URL contains encoded characters.")

        # Check unusual port
        try:
            port = parsed.port
            if port and port not in (80, 443):
                score += 15
                reasons.append("URL uses an unusual port.")
        except ValueError:
            score += 20
            reasons.append("URL contains an invalid port.")

        score = min(score, 100)

        if score >= 60:
            level = "High Risk"
        elif score >= 30:
            level = "Medium Risk"
        else:
            level = "Low Risk"

        if not reasons:
            reasons.append("No suspicious URL patterns detected.")

        return {
            "url": url,
            "risk_score": score,
            "risk_level": level,
            "reasons": reasons
        }

    except Exception:
        return {
            "url": url,
            "risk_score": 100,
            "risk_level": "Invalid",
            "reasons": ["Unable to analyze this URL."]
        }