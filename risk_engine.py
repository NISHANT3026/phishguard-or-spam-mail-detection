"""
app/models/risk_engine.py — PHASE 4 UPGRADE
Orchestrates: NLP + URL + Heuristic + Header Analysis
"""
from __future__ import annotations
import re
from app.models.nlp_model    import get_nlp_score, get_heuristic_flags, get_heuristic_score
from app.models.url_analyzer import analyze_urls

NLP_WEIGHT       = 0.45
URL_WEIGHT       = 0.30
HEURISTIC_WEIGHT = 0.25


def _severity(risk: float) -> str:
    if risk >= 65: return "HIGH"
    if risk >= 35: return "MEDIUM"
    return "LOW"


# ── Phase 4: Email Header Analysis ────────────────────────
def analyze_headers(raw_headers: str) -> dict:
    """
    Analyze raw email headers for:
    - SPF / DMARC simulation
    - From vs Reply-To mismatch
    - Suspicious routing hops
    - Domain mismatch
    """
    result = {
        "from_domain": None,
        "reply_to_domain": None,
        "mismatch": False,
        "spf": "not_checked",
        "dmarc": "not_checked",
        "flags": [],
        "score": 0.0,
    }
    if not raw_headers.strip():
        return result

    # Extract From domain
    from_match = re.search(r"From:.*?@([\w.\-]+)", raw_headers, re.I)
    if from_match:
        result["from_domain"] = from_match.group(1).lower()

    # Extract Reply-To domain
    reply_match = re.search(r"Reply-To:.*?@([\w.\-]+)", raw_headers, re.I)
    if reply_match:
        result["reply_to_domain"] = reply_match.group(1).lower()

    # Domain mismatch check
    if result["from_domain"] and result["reply_to_domain"]:
        if result["from_domain"] != result["reply_to_domain"]:
            result["mismatch"] = True
            result["flags"].append(
                f"⚠️ Reply-To ({result['reply_to_domain']}) ≠ From ({result['from_domain']})"
            )
            result["score"] += 25

    # SPF via DNS (real lookup)
    if result["from_domain"]:
        try:
            import dns.resolver
            answers = dns.resolver.resolve(result["from_domain"], "TXT", lifetime=3)
            for rdata in answers:
                txt = str(rdata)
                if "v=spf1" in txt:
                    if "-all" in txt:
                        result["spf"] = "pass"
                    elif "~all" in txt:
                        result["spf"] = "softfail"
                        result["flags"].append("🔴 SPF softfail — sender may be spoofed")
                        result["score"] += 15
                    else:
                        result["spf"] = "neutral"
                    break
        except Exception:
            result["spf"] = "lookup_failed"

        # DMARC via DNS
        try:
            import dns.resolver
            answers = dns.resolver.resolve(f"_dmarc.{result['from_domain']}", "TXT", lifetime=3)
            for rdata in answers:
                txt = str(rdata)
                if "v=DMARC1" in txt:
                    if "p=reject" in txt:
                        result["dmarc"] = "reject"
                    elif "p=quarantine" in txt:
                        result["dmarc"] = "quarantine"
                    else:
                        result["dmarc"] = "none_policy"
                        result["flags"].append("🟡 DMARC policy: none — weak email authentication")
                        result["score"] += 10
                    break
        except Exception:
            result["dmarc"] = "not_found"
            result["flags"].append("🔴 No DMARC record found — domain lacks email authentication")
            result["score"] += 15

    # Suspicious routing hops
    hops = len(re.findall(r"^Received:", raw_headers, re.M))
    if hops > 8:
        result["flags"].append(f"🔀 Email routed through {hops} servers — unusual path")
        result["score"] += 10

    # Suspicious sender domains
    if result["from_domain"] and re.search(
        r"\.(ru|cn|tk|top|xyz|click|loan)$", result["from_domain"], re.I
    ):
        result["flags"].append(f"🌐 Sender domain is high-risk TLD: {result['from_domain']}")
        result["score"] += 20

    result["score"] = min(result["score"], 100.0)
    return result


def _build_explanation(label, risk, nlp, url, heuristic, flags) -> str:
    if label == "Safe":
        return (f"This email appears safe (risk score: {risk:.0f}/100). "
                "No significant phishing indicators detected.")
    reasons = []
    if nlp >= 50:       reasons.append("suspicious language and phrasing")
    if url >= 40:       reasons.append("risky or deceptive URLs")
    if heuristic >= 40: reasons.append("urgency and pressure tactics")
    if not reasons:     reasons.append("multiple low-level signals")
    sev = _severity(risk)
    return (
        f"This email is flagged as {sev} risk (score: {risk:.0f}/100) "
        f"because it contains {' and '.join(reasons)}. "
        f"{len(flags)} red flag(s) were identified. "
        "Do not click links or download attachments."
    )


def analyze_email(email_text: str, nlp_backend: str = "tfidf",
                  raw_headers: str = "") -> dict:
    nlp_score       = get_nlp_score(email_text, backend=nlp_backend)
    url_result      = analyze_urls(email_text)
    url_score       = url_result["url_score"]
    heuristic_score = get_heuristic_score(email_text)
    heuristic_flags = get_heuristic_flags(email_text)
    header_info     = analyze_headers(raw_headers) if raw_headers.strip() else {
        "from_domain": None, "reply_to_domain": None, "mismatch": False,
        "spf": "not_checked", "dmarc": "not_checked", "flags": [], "score": 0.0
    }

    header_bonus = header_info["score"] * 0.15   # header adds up to 15 pts
    risk_score   = min(
        nlp_score * NLP_WEIGHT + url_score * URL_WEIGHT
        + heuristic_score * HEURISTIC_WEIGHT + header_bonus,
        100.0
    )
    risk_score = round(risk_score, 1)
    label      = "Malicious" if risk_score >= 40 else "Safe"
    severity   = _severity(risk_score)

    all_flags  = heuristic_flags + url_result["url_flags"] + header_info["flags"]
    seen, flags = set(), []
    for f in all_flags:
        if f not in seen: seen.add(f); flags.append(f)

    explanation = _build_explanation(label, risk_score, nlp_score,
                                     url_score, heuristic_score, flags)
    return {
        "label":           label,
        "severity":        severity,
        "risk_score":      risk_score,
        "nlp_score":       round(nlp_score, 1),
        "url_score":       round(url_score, 1),
        "heuristic_score": round(heuristic_score, 1),
        "header_analysis": header_info,
        "flags":           flags,
        "urls_found":      url_result["urls_found"],
        "url_details":     url_result["url_details"],
        "explanation":     explanation,
    }
