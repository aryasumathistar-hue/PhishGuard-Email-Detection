
import re
import ipaddress
from urllib.parse import urlparse


SUSPICIOUS_KEYWORDS = [
    "urgent",
    "verify your account",
    "password",
    "account suspended",
    "click here",
    "bank details",
    "login immediately",
    "confirm your identity",
    "claim your prize",
    "limited time",
    "unusual activity",
    "update your payment",
    "act now",
    "immediate action",
    "account will be closed",
    "unauthorized access",
    "security alert",
    "payment failed",
    "wire transfer",
    "send money",
    "processing fee",
    "inheritance",
    "guaranteed returns",
    "risk free investment",
    "confidential proposal",
    "million dollars",
    "dear beneficiary",
    "kindly respond",
    "verify immediately",
    "suspended account",
    "free gift"
]


SHORTENED_DOMAINS = {
    "bit.ly",
    "tinyurl.com",
    "t.co",
    "is.gd",
    "cutt.ly",
    "shorturl.at"
}


def detect_suspicious_keywords(email_text):

    text = email_text.lower()

    return [
        keyword for keyword in SUSPICIOUS_KEYWORDS
        if keyword in text
    ]


def extract_urls(email_text):

    return re.findall(
        r'https?://[^\s<>"\']+',
        email_text,
        re.IGNORECASE
    )


def detect_suspicious_links(email_text):

    suspicious_links = []

    for url in extract_urls(email_text):

        try:
            domain = urlparse(url).hostname

            if domain and domain.lower().rstrip(".") in SHORTENED_DOMAINS:
                suspicious_links.append(url)

        except ValueError:
            continue

    return suspicious_links


def detect_suspicious_sender(sender_email):

    warnings = []

    sender_email = sender_email.lower().strip()

    if not sender_email:
        return warnings

    if not re.fullmatch(
        r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}",
        sender_email
    ):
        return ["Invalid sender email format"]

    return warnings


def analyze_url_structure(email_text):

    warnings = []

    for url in extract_urls(email_text):

        try:
            parsed = urlparse(url)
            domain = parsed.hostname

            if not domain:
                continue

            try:
                ipaddress.ip_address(domain)

                warnings.append(
                    f"URL uses an IP address instead of a domain: {domain}"
                )

            except ValueError:
                pass

            if len(domain.split(".")) > 4:
                warnings.append(
                    f"URL contains many subdomains: {domain}"
                )

            if "@" in parsed.netloc:
                warnings.append(
                    f"URL contains an @ symbol: {url}"
                )

        except ValueError:
            continue

    return warnings


def analyze_domain_patterns(email_text):

    warnings = []

    suspicious_words = [
        "verify",
        "secure",
        "login",
        "account",
        "update",
        "confirm",
        "signin"
    ]

    suspicious_extensions = [
        ".xyz",
        ".top",
        ".click",
        ".buzz",
        ".support"
    ]

    for url in extract_urls(email_text):

        try:
            parsed = urlparse(url)
            domain = parsed.hostname

            if not domain:
                continue

            domain = domain.lower()

            if len(domain) > 50:
                warnings.append(
                    f"Unusually long domain name: {domain}"
                )

            if domain.count("-") >= 3:
                warnings.append(
                    f"Domain contains excessive hyphens: {domain}"
                )

            if any(word in domain for word in suspicious_words):
                warnings.append(
                    f"Domain contains security-related keywords: {domain}"
                )

            if any(domain.endswith(ext) for ext in suspicious_extensions):
                warnings.append(
                    f"Domain uses an extension requiring additional review: {domain}"
                )

        except ValueError:
            continue

    return warnings


def detect_brand_impersonation(email_text):

    warnings = []

    legitimate_domains = {
        "google": ["google.com"],
        "microsoft": ["microsoft.com"],
        "amazon": ["amazon.com"],
        "paypal": ["paypal.com"],
        "facebook": ["facebook.com"],
        "instagram": ["instagram.com"],
        "apple": ["apple.com"],
        "netflix": ["netflix.com"]
    }

    for url in extract_urls(email_text):

        try:
            domain = urlparse(url).hostname

            if not domain:
                continue

            domain = domain.lower().rstrip(".")

            for brand, trusted_domains in legitimate_domains.items():

                if brand in domain:

                    legitimate = any(
                        domain == trusted
                        or domain.endswith("." + trusted)
                        for trusted in trusted_domains
                    )

                    if not legitimate:
                        warnings.append(
                            f"Possible brand impersonation involving "
                            f"{brand}: {domain}"
                        )

        except ValueError:
            continue

    return list(dict.fromkeys(warnings))


def analyze_email_headers(headers=None):

    warnings = []

    if not headers:
        return warnings

    sender = headers.get("From", "").strip().lower()
    reply_to = headers.get("Reply-To", "").strip().lower()
    return_path = headers.get("Return-Path", "").strip().lower()

    if sender and reply_to and sender != reply_to:
        warnings.append(
            f"Sender and Reply-To addresses do not match: "
            f"{sender} vs {reply_to}"
        )

    if sender and return_path and sender != return_path:
        warnings.append(
            "Return-Path differs from the sender address."
        )

    return warnings


def analyze_email_content_patterns(email_text):

    warnings = []

    text = email_text.lower()

    patterns = {
        "Financial solicitation": [
            r"wire transfer",
            r"send money",
            r"processing fee",
            r"advance payment"
        ],

        "Prize or reward solicitation": [
            r"you have won",
            r"claim your prize",
            r"winner notification",
            r"congratulations.*winner"
        ],

        "Credential solicitation": [
            r"enter your password",
            r"confirm your login",
            r"verify your credentials",
            r"submit your account details"
        ],

        "Suspicious financial promise": [
            r"guaranteed returns",
            r"risk free investment",
            r"double your money"
        ]
    }

    for category, expressions in patterns.items():

        if any(re.search(pattern, text) for pattern in expressions):
            warnings.append(category)

    return warnings
