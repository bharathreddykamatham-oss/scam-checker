import json
import urllib.request
from datetime import datetime, timezone
from urllib.parse import urlparse

# A small memory so we do not look up the same website twice
_cache = {}


def registered_domain(host):
    """Gets the main part of a website name.
    mail.shop.example.com -> example.com
    www.sbi.co.in        -> sbi.co.in"""
    parts = host.split(".")
    if len(parts) >= 3 and len(parts[-1]) == 2 and parts[-2] in ("co", "com", "org", "net", "gov", "ac", "edu", "nic"):
        return ".".join(parts[-3:])
    return ".".join(parts[-2:])


def get_domain_age_days(url):
    """Returns how many days old the website is, or None if we could not find out."""
    if not url.startswith(("http://", "https://")):
        url = "http://" + url
    host = (urlparse(url).hostname or "").lower()

    # Skip empty names and raw IP addresses (they have no registration date)
    if host == "" or host.replace(".", "").isdigit():
        return None

    domain = registered_domain(host)
    if domain in _cache:
        return _cache[domain]

    age = None
    for attempt in range(2):          # try up to 2 times
        try:
            request = urllib.request.Request(
                "https://rdap.org/domain/" + domain,
                headers={"User-Agent": "ScamCheckerStudentProject"},
            )
            with urllib.request.urlopen(request, timeout=8) as response:
                data = json.loads(response.read().decode("utf-8"))

            for event in data.get("events", []):
                if event.get("eventAction") == "registration":
                    created = datetime.fromisoformat(event["eventDate"].replace("Z", "+00:00"))
                    age = (datetime.now(timezone.utc) - created).days
                    break
            break                      # got an answer, stop trying
        except Exception as e:
            print("RDAP error for", domain, "(try", attempt + 1, "):", e)

    if age is not None:
        _cache[domain] = age
    return age