
from urllib.parse import urlsplit
import ipaddress

SUSPICIOUS_WORDS = [
    "login",
    "verify",
    "update",
    "secure",
    "account",
    "password",
    "banking",
    "signin",
    "confirm"
]


def analyse_url(url):

    url = url.strip()

    # Add a scheme if the user did not enter one
    if "://" not in url:
        url = "http://" + url

    try:
        parts = urlsplit(url)
        hostname = parts.hostname

        if parts.scheme not in ("http", "https") or not hostname:
            return 0, ["Invalid or unsupported URL"]

    except ValueError:
        return 0, ["Invalid URL format"]

    score = 0
    reasons = []

    # Check HTTPS
    if parts.scheme != "https":
        score += 1
        reasons.append("Does not use HTTPS")

    # Check whether hostname is an IP address
    try:
        ipaddress.ip_address(hostname)
        score += 2
        reasons.append("Uses an IP address instead of a domain")
    except ValueError:
        pass

    # Check URL length
    if len(url) > 75:
        score += 1
        reasons.append("Unusually long URL")

    # Check suspicious words
    for word in SUSPICIOUS_WORDS:
        if word in url.lower():
            score += 1
            reasons.append("Contains suspicious word: " + word)

    # Check @ symbol
    if "@" in url:
        score += 2
        reasons.append("Contains an @ symbol")

    # Check multiple subdomains
    if hostname.count(".") >= 3:
        score += 1
        reasons.append("Contains multiple subdomains")

    return score, reasons


def main():

    print("=" * 45)
    print("       PHISHING URL DETECTOR")
    print("=" * 45)

    url = input("Enter website URL: ")

    score, reasons = analyse_url(url)

    print("\nRisk Score:", score)

    if score >= 4:
        print("Result: SUSPICIOUS")
    elif score >= 2:
        print("Result: NEEDS MANUAL REVIEW")
    else:
        print("Result: NO BASIC WARNING SIGNS FOUND")

    print("\nAnalysis Details:")

    if reasons:
        for reason in reasons:
            print("-", reason)
    else:
        print("- No basic warning signs detected.")


if __name__ == "__main__":
    main()
    
