import re
from urllib.parse import urlparse

# Lists of warning signs. You can add more words later.
SHORTENERS = ["bit.ly", "tinyurl.com", "t.co", "goo.gl", "is.gd", "cutt.ly", "rb.gy"]
BAD_TLDS = [".xyz", ".top", ".click", ".tk", ".gq", ".ml", ".cf", ".work", ".loan", ".icu"]
URL_WORDS = ["login", "verify", "update", "secure", "account", "bank", "kyc", "confirm", "wallet", "reward"]

# famous brand -> its real website
BRANDS = {
    "paypal": "paypal.com", "sbi": "sbi.co.in", "hdfc": "hdfcbank.com",
    "icici": "icicibank.com", "paytm": "paytm.com", "phonepe": "phonepe.com",
    "amazon": "amazon.in", "flipkart": "flipkart.com", "google": "google.com",
    "facebook": "facebook.com", "instagram": "instagram.com", "netflix": "netflix.com",
}


def analyze_url(url):
    score = 0     # total risk points, starts at 0
    flags = []    # the reasons we will show to the user

    if not url.startswith(("http://", "https://")):
        url = "http://" + url
    parsed = urlparse(url)
    host = (parsed.hostname or "").lower()   # only the website name part

    if parsed.scheme == "http":
        score += 10
        flags.append("Does not use HTTPS (connection is not encrypted)")

    if len(url) > 75:
        score += 10
        flags.append("Very long URL (scammers hide the real address in long links)")

    if re.fullmatch(r"\d{1,3}(\.\d{1,3}){3}", host):
        score += 30
        flags.append("Uses a raw IP address instead of a website name")

    if "@" in url:
        score += 25
        flags.append("Contains an '@' symbol, which can hide the real destination")

    if host.count(".") >= 4:
        score += 15
        flags.append("Too many subdomains (looks like a fake nested address)")

    if host in SHORTENERS:
        score += 15
        flags.append("Shortened link: you cannot see where it really goes")

    if any(host.endswith(t) for t in BAD_TLDS):
        score += 15
        flags.append("Uses a domain ending often seen in scam websites")

    if "xn--" in host:
        score += 25
        flags.append("Uses look-alike characters (punycode) to imitate a real site")

    if host.count("-") >= 2:
        score += 10
        flags.append("Many hyphens in the domain name")

    found = [w for w in URL_WORDS if w in url.lower()]
    if found:
        score += min(10 * len(found), 20)
        flags.append("Contains words like: " + ", ".join(found))

    # Fake brand check: has a famous brand name but is not the real website
    cleaned = host.replace("0", "o").replace("1", "l").replace("3", "e").replace("5", "s")
    for brand, real in BRANDS.items():
        if brand in cleaned and not (host == real or host.endswith("." + real)):
            score += 35
            flags.append("Pretends to be '" + brand + "' but the real website is " + real)
            break

    return {"score": min(score, 100), "flags": flags}


# Warning-sign rules for messages.
# Each rule has 3 parts: (words to look for, points to add, reason to show)
TEXT_RULES = [
    (r"urgent|immediately|act now|within \d+ (hours|minutes)|last chance|expires today",
     15, "Creates false urgency or time pressure"),
    (r"\botp\b|one.?time password|\bcvv\b|\bpin\b|password",
     25, "Asks for an OTP, PIN, CVV or password (real banks never do this)"),
    (r"account.{0,20}(blocked|suspended|locked|closed|deactivated)",
     20, "Claims your account is blocked or suspended"),
    (r"\bkyc\b|aadhaar|aadhar",
     15, "Asks you to update KYC or Aadhaar details"),
    (r"congratulations|you (have )?won|lottery|prize|lucky draw|free gift|cashback",
     20, "Promises a prize, lottery win or free reward"),
    (r"send money|transfer|pay (a )?(fee|charge|deposit)|processing fee|gift card",
     20, "Asks you to send money or pay a fee"),
    (r"click (here|the link|below)|tap (here|the link)",
     10, "Pushes you to click a link"),
    (r"work from home|part.?time job|investment.{0,15}(double|guaranteed)",
     15, "Offers easy money or a guaranteed-return job or investment"),
]

# A pattern that finds links inside a message
URL_PATTERN = re.compile(
    r"(https?://[^\s]+|www\.[^\s]+|\b[\w-]+(\.[\w-]+)*\.(com|in|net|org|xyz|top|click|tk|co|info|ly)/[^\s]*)",
    re.I)


def analyze_text(text):
    score = 0
    flags = []

    # 1. Check every rule against the message
    for pattern, points, message in TEXT_RULES:
        if re.search(pattern, text, re.I):
            score += points
            flags.append(message)

    # 2. Find links in the message and check each one with analyze_url
    links = [m[0].rstrip(".,)") for m in URL_PATTERN.findall(text)]
    worst = 0
    for link in links:
        result = analyze_url(link)
        worst = max(worst, result["score"])
        for f in result["flags"]:
            flags.append("Link " + link[:40] + ": " + f)
    if links:
        score += 10           # a message with a link is riskier
        score += worst // 2   # plus half of the worst link's score

    return {"score": min(score, 100), "flags": flags}


def analyze_app(link):
    score = 0
    flags = []
    lower = link.lower()

    if ".apk" in lower:
        score += 50
        flags.append("Direct .apk download: installing apps outside Google Play is risky")
    elif "play.google.com" in lower or "apps.apple.com" in lower:
        flags.append("Official app store link (still check the developer name)")
    else:
        score += 25
        flags.append("Not an official app store link")

    # also run the normal link checks and add half of that score
    url_part = analyze_url(link)
    score += url_part["score"] // 2
    flags += url_part["flags"]

    return {"score": min(score, 100), "flags": flags}


def detect_type(content):
    c = content.strip()
    lower = c.lower()

    # An email usually has a line starting with "From:" or "Subject:"
    if re.search(r"^(from|subject):", c, re.I | re.M):
        return "email"

    # One single word that contains a dot is a link
    if " " not in c and "." in c:
        if ".apk" in lower or "play.google.com" in lower or "apps.apple.com" in lower:
            return "app"
        return "url"

    # Everything else is treated as a message
    return "text"


def verdict_for(score):
    if score >= 60:
        return "Dangerous"
    if score >= 30:
        return "Suspicious"
    return "Low risk"