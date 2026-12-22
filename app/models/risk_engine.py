"""
app/models/risk_engine.py — FALSE POSITIVE FIX
Changes vs previous version:
  • Weights: NLP 35% / URL 40% / Heuristic 25%
  • Three-tier label: Safe (<40) / Suspicious (40–69) / Malicious (≥70)
  • Marketing/newsletter dampening of NLP + heuristic over-firing
  • Credential-request detection for strong positive signals
  • Improved explanation text per tier
"""
from __future__ import annotations
import re
from app.models.nlp_model    import get_nlp_score, get_heuristic_flags, get_heuristic_score
from app.models.url_analyzer import analyze_urls

NLP_WEIGHT       = 0.35
URL_WEIGHT       = 0.40
HEURISTIC_WEIGHT = 0.25


def _severity(risk: float) -> str:
    if risk >= 70: return "HIGH"
    if risk >= 40: return "MEDIUM"
    return "LOW"


def _label(risk: float) -> str:
    if risk >= 70: return "Malicious"
    if risk >= 40: return "Suspicious"
    return "Safe"


# ── Marketing / newsletter detection ──────────────────────
_MARKETING_RE = re.compile(
    r"\b(unsubscribe|opt.?out|newsletter|promotional|promotion|recipes?"
    r"|contest|giveaway|weekly\s+digest|monthly\s+update|no.?reply"
    r"|email\s+preferences|mailing\s+list|shop\s+now|order\s+now"
    r"|discount|coupon|deal|sale|offer\s+valid|terms\s+apply"
    r"|copyright\s+\d{4}|all\s+rights\s+reserved)\b",
    re.IGNORECASE,
)
_MARKETING_DOMAINS_RE = re.compile(
    r"\b(bigbasket|amazon|flipkart|myntra|zomato|swiggy|paytm|phonepe"
    r"|nykaa|meesho|ajio|snapdeal|shopclues|grofers|blinkit"
    r"|mailchimp|sendgrid|constantcontact|hubspot|klaviyo|brevo)\b",
    re.IGNORECASE,
)


def _marketing_signals(email_text: str) -> tuple[bool, int]:
    """Returns (is_marketing, total_signal_count). Needs ≥2 signals."""
    mkt   = len(_MARKETING_RE.findall(email_text))
    brand = len(_MARKETING_DOMAINS_RE.findall(email_text))
    total = mkt + brand
    return total >= 2, total


# ── Credential-request detection ──────────────────────────
_CREDENTIAL_RE = re.compile(
    r"\b(enter\s+(?:your\s+)?password|your\s+otp|one.?time\s+password"
    r"|bank\s+details|account\s+blocked|account\s+suspended"
    r"|payment\s+fail(?:ed|ure)|card\s+declined|login\s+verif"
    r"|verify\s+(?:your\s+)?(?:account|identity|payment)"
    r"|confirm\s+(?:your\s+)?(?:password|card|bank|details)"
    r"|update\s+(?:your\s+)?(?:password|billing|payment|card)"
    r"|click\s+(?:here\s+)?to\s+(?:reset|verify|confirm|restore)"
    r"|(?:reset|change)\s+your\s+password)\b",
    re.IGNORECASE,
)


def _credential_boost(email_text: str) -> tuple[float, list]:
    hits = _CREDENTIAL_RE.findall(email_text)
    if not hits:
        return 0.0, []
    boost = min(len(hits) * 12, 30)
    flags = [f"🔐 Credential/account-threat phrase: '{hits[0]}'"]
    if len(hits) > 1:
        flags.append(f"🔐 {len(hits)} credential-request phrases total")
    return float(boost), flags


# ── Header analysis (imported lazily to avoid circular) ───
def _run_header_analysis(raw_headers: str) -> dict:
    empty = {
        "from_domain": None, "reply_to_domain": None, "mismatch": False,
        "spf": "not_checked", "dmarc": "not_checked", "flags": [], "score": 0.0
    }
    if not raw_headers.strip():
        return empty
    try:
        from app.models.risk_engine_headers import analyze_headers
        return analyze_headers(raw_headers)
    except Exception:
        return empty


# ── Explanation builder ────────────────────────────────────
def _build_explanation(label, risk, nlp, url, heuristic,
                       flags, is_marketing, has_credentials):
    if label == "Safe":
        parts = [f"This email appears safe (risk score: {risk:.0f}/100)."]
        if is_marketing:
            parts += ["Promotional/newsletter pattern detected.",
                      "No credential request found."]
        if url == 0:
            parts.append("No suspicious URL detected.")
        return " ".join(parts)

    if label == "Suspicious":
        parts = [f"This email has borderline characteristics (risk score: {risk:.0f}/100)."]
        if is_marketing:
            parts.append("Promotional/newsletter pattern detected — "
                         "some marketing terms overlap with phishing vocabulary.")
        reasons = []
        if nlp >= 50:       reasons.append("suspicious language patterns")
        if url >= 30:       reasons.append("URL risk signals")
        if heuristic >= 35: reasons.append("keyword pressure tactics")
        if reasons:
            parts.append(f"Elevated signals: {', '.join(reasons)}.")
        if not has_credentials:
            parts.append("No direct credential request detected.")
        return " ".join(parts)

    # Malicious
    reasons = []
    if nlp >= 50:        reasons.append("suspicious language")
    if url >= 40:        reasons.append("high-risk URLs")
    if heuristic >= 40:  reasons.append("urgency tactics")
    if has_credentials:  reasons.append("credential-theft requests")
    if not reasons:      reasons.append("multiple overlapping risk signals")
    return (
        f"This email is flagged as {_severity(risk)} risk (score: {risk:.0f}/100) "
        f"because it contains {' and '.join(reasons)}. "
        f"{len(flags)} red flag(s) identified. "
        "Do not click links or download attachments."
    )


# ── Main public function ───────────────────────────────────
def analyze_email(email_text: str, nlp_backend: str = "tfidf",
                  raw_headers: str = "") -> dict:
    # Individual scores
    nlp_score       = get_nlp_score(email_text, backend=nlp_backend)
    url_result      = analyze_urls(email_text)
    url_score       = url_result["url_score"]
    heuristic_score = get_heuristic_score(email_text)
    heuristic_flags = get_heuristic_flags(email_text)
    header_info     = _run_header_analysis(raw_headers)

    # Context checks
    is_marketing, mkt_count = _marketing_signals(email_text)
    cred_boost, cred_flags  = _credential_boost(email_text)
    has_credentials          = cred_boost > 0

    # Marketing dampening (NLP + heuristic only; URL is not dampened)
    adj_nlp       = nlp_score
    adj_heuristic = heuristic_score
    if is_marketing and not has_credentials:
        damp          = min(mkt_count * 6, 28)
        adj_nlp       = max(nlp_score - damp, 0)
        adj_heuristic = max(heuristic_score - damp * 0.5, 0)

    # Weighted risk score
    header_bonus = header_info["score"] * 0.10
    risk_score   = min(
        adj_nlp       * NLP_WEIGHT
        + url_score   * URL_WEIGHT
        + adj_heuristic * HEURISTIC_WEIGHT
        + header_bonus
        + cred_boost,
        100.0
    )
    risk_score = round(risk_score, 1)

    label    = _label(risk_score)
    severity = _severity(risk_score)

    # Merge flags
    all_flags = heuristic_flags + url_result["url_flags"] + header_info["flags"] + cred_flags
    if is_marketing:
        all_flags.insert(0, f"📧 Promotional/newsletter pattern detected ({mkt_count} signals)")
    if not has_credentials and label != "Safe":
        all_flags.append("✅ No direct credential or account-threat request found")
    if url_score == 0 and label != "Safe":
        all_flags.append("✅ No suspicious URLs detected")

    seen, flags = set(), []
    for f in all_flags:
        if f not in seen:
            seen.add(f); flags.append(f)

    explanation = _build_explanation(
        label, risk_score, adj_nlp, url_score, adj_heuristic,
        flags, is_marketing, has_credentials
    )

    return {
        "label":           label,
        "severity":        severity,
        "risk_score":      risk_score,
        "nlp_score":       round(adj_nlp, 1),
        "url_score":       round(url_score, 1),
        "heuristic_score": round(adj_heuristic, 1),
        "header_analysis": header_info,
        "flags":           flags,
        "urls_found":      url_result["urls_found"],
        "url_details":     url_result["url_details"],
        "explanation":     explanation,
        "is_marketing":    is_marketing,
    }
