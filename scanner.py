import re

def analyze_message(message):

    suspicious_words = [
        "urgent",
        "verify your account",
        "click here",
        "claim your prize",
        "free gift",
        "account blocked",
        "limited time",
        "otp",
        "password",
        "bank details"
    ]

    reasons = []
    score = 0

    text = message.lower()

    # Check suspicious words
    for word in suspicious_words:
        if word in text:
            score += 10
            reasons.append(
                f"Suspicious phrase detected: {word}"
            )

    # Check shortened URLs
    if re.search(r"bit\.ly|tinyurl\.com|t\.co", text):
        score += 25
        reasons.append("Shortened URL detected")

    # Check HTTP links
    if "http://" in text:
        score += 15
        reasons.append("Unencrypted HTTP link detected")

    # Check requests for sensitive information
    if "share your otp" in text or "send your password" in text:
        score += 30
        reasons.append("Request for sensitive information")

    score = min(score, 100)

    if score >= 60:
        risk = "High Risk"
    elif score >= 30:
        risk = "Medium Risk"
    else:
        risk = "Low Risk"

    if not reasons:
        reasons.append("No known suspicious patterns detected")

    return {
        "score": score,
        "risk": risk,
        "reasons": reasons
    }