"""
app/models/url_analyzer.py — PHASE 3 UPGRADE
Advanced URL & domain analysis:
• Domain age via WHOIS (python-whois optional)
• IP-based URL detection
• Suspicious patterns (TLD, shorteners, @ trick, long URLs)
• HTTPS presence check
• Subdomain abuse detection
• Returns risk score + detailed flags
"""
from __future__ import annotations
import re
from urllib.parse import urlparse

_SUSPICIOUS_TLDS = re.compile(
    r"\.(ru|cn|tk|top|xyz|click|loan|gq|ml|cf|ga|pw|work|download|zip|phish|bank|secure)$",
    re.IGNORECASE,
)
_URL_SHORTENERS = re.compile(
    r"(?:^|\.)(?:bit\.ly|tinyurl\.com|goo\.gl|t\.co|ow\.ly|is\.gd|buff\.ly|adf\.ly|rebrand\.ly|cutt\.ly)$",
    re.IGNORECASE,
)
_IP_URL    = re.compile(r"https?://\d{1,3}(?:\.\d{1,3}){3}")
_BRAND_IMPERSONATION = re.compile(
    r"paypa1|paypai|g00gle|rn1crosoft|arnazon|faceb00k|netf1ix|app1e",
    re.IGNORECASE,
)


def extract_urls(text: str) -> list[str]:
    return re.findall(r"https?://[^\s\"'<>\)]+", text)


def _get_domain_age_days(domain: str) -> int | None:
    """Returns domain age in days, or None if WHOIS unavailable/fails."""
    try:
        import whois
        from datetime import datetime
        w = whois.whois(domain)
        creation = w.creation_date
        if isinstance(creation, list):
            creation = creation[0]
        if creation:
            return (datetime.now() - creation).days
    except Exception:
        pass
    return None


def _score_single_url(url: str) -> tuple[float, list[str]]:
    score, reasons = 0.0, []
    try:
        parsed = urlparse(url)
        domain = parsed.netloc.lower().split(":")[0]
        path   = parsed.path
    except Exception:
        return 15.0, ["⚠️ Could not parse URL structure"]

    # No HTTPS
    if not url.startswith("https://"):
        score += 10
        reasons.append("🔓 Uses HTTP (not HTTPS) — unencrypted")

    # IP-based URL
    if re.match(r"\d{1,3}(?:\.\d{1,3}){3}", domain):
        score += 35
        reasons.append(f"🛑 IP-address URL: {domain} — no legitimate domain")

    # Suspicious TLD
    if _SUSPICIOUS_TLDS.search(domain):
        score += 28
        reasons.append(f"🌐 Suspicious TLD in: {domain}")

    # URL shortener
    if _URL_SHORTENERS.search(domain):
        score += 22
        reasons.append(f"🔀 URL shortener ({domain}) — hides true destination")

    # Very long URL (obfuscation)
    if len(url) > 120:
        score += 12
        reasons.append(f"📏 Unusually long URL ({len(url)} chars) — possible obfuscation")

    # @ sign trick
    if "@" in domain:
        score += 30
        reasons.append("🎭 '@' sign in URL — browser redirects to hidden host")

    # Brand impersonation in domain
    if _BRAND_IMPERSONATION.search(domain):
        score += 35
        reasons.append(f"🏴‍☠️ Brand impersonation detected in: {domain}")

    # Subdomain stacking (paypal.legit.fake-site.ru)
    dot_count = domain.count(".")
    if dot_count >= 4:
        score += 18
        reasons.append(f"🔁 {dot_count} subdomains — brand impersonation pattern")

    # Hyphen abuse
    if domain.count("-") >= 3:
        score += 12
        reasons.append(f"➖ Hyphen abuse in domain: {domain}")

    # Suspicious keywords in domain
    susp_kws = ["secure", "login", "verify", "update", "account", "bank", "paypal",
                "apple", "google", "microsoft", "amazon"]
    found_kw = [k for k in susp_kws if k in domain.lower()]
    if found_kw and dot_count >= 2:
        score += 15
        reasons.append(f"🔑 Brand keyword(s) in suspicious domain: {', '.join(found_kw)}")

    # Domain age (WHOIS)
    root_domain = ".".join(domain.split(".")[-2:]) if dot_count >= 1 else domain
    age_days = _get_domain_age_days(root_domain)
    if age_days is not None:
        if age_days < 30:
            score += 25
            reasons.append(f"🆕 Domain registered only {age_days} days ago — very new, high risk")
        elif age_days < 90:
            score += 12
            reasons.append(f"📅 Domain is only {age_days} days old — relatively new")

    return min(score, 100.0), reasons


def analyze_urls(email_text: str) -> dict:
    urls = extract_urls(email_text)
    if not urls:
        return {"urls_found": [], "url_details": [], "url_score": 0.0, "url_flags": []}

    details, all_flags = [], []
    for url in urls[:10]:
        score, reasons = _score_single_url(url)
        details.append({"url": url, "score": score, "reasons": reasons})
        all_flags.extend(reasons)

    max_score    = max(d["score"] for d in details)
    volume_bonus = min((len(urls) - 1) * 3, 15)
    aggregate    = min(max_score + volume_bonus, 100.0)

    seen, unique_flags = set(), []
    for f in all_flags:
        if f not in seen:
            seen.add(f); unique_flags.append(f)

    return {
        "urls_found":  urls,
        "url_details": details,
        "url_score":   round(aggregate, 1),
        "url_flags":   unique_flags,
    }
