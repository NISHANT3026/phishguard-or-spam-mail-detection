"""
app/models/risk_engine_headers.py
Email header analysis: SPF/DMARC DNS lookup, From vs Reply-To mismatch.
Extracted from risk_engine to avoid circular imports.
"""
from __future__ import annotations
import re


def analyze_headers(raw_headers: str) -> dict:
    result = {
        "from_domain":    None,
        "reply_to_domain":None,
        "mismatch":       False,
        "spf":            "not_checked",
        "dmarc":          "not_checked",
        "flags":          [],
        "score":          0.0,
    }
    if not raw_headers.strip():
        return result

    from_match  = re.search(r"From:.*?@([\w.\-]+)", raw_headers, re.I)
    reply_match = re.search(r"Reply-To:.*?@([\w.\-]+)", raw_headers, re.I)

    if from_match:
        result["from_domain"] = from_match.group(1).lower()
    if reply_match:
        result["reply_to_domain"] = reply_match.group(1).lower()

    if result["from_domain"] and result["reply_to_domain"]:
        if result["from_domain"] != result["reply_to_domain"]:
            result["mismatch"] = True
            result["flags"].append(
                f"⚠️ Reply-To ({result['reply_to_domain']}) ≠ From ({result['from_domain']})"
            )
            result["score"] += 25

    if result["from_domain"]:
        try:
            import dns.resolver
            for rdata in dns.resolver.resolve(result["from_domain"], "TXT", lifetime=3):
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

        try:
            import dns.resolver
            for rdata in dns.resolver.resolve(f"_dmarc.{result['from_domain']}", "TXT", lifetime=3):
                txt = str(rdata)
                if "v=DMARC1" in txt:
                    if "p=reject" in txt:
                        result["dmarc"] = "reject"
                    elif "p=quarantine" in txt:
                        result["dmarc"] = "quarantine"
                    else:
                        result["dmarc"] = "none_policy"
                        result["flags"].append("🟡 DMARC policy: none — weak email auth")
                        result["score"] += 10
                    break
        except Exception:
            result["dmarc"] = "not_found"

    hops = len(re.findall(r"^Received:", raw_headers, re.M))
    if hops > 8:
        result["flags"].append(f"🔀 Email routed through {hops} servers")
        result["score"] += 10

    if result["from_domain"] and re.search(
        r"\.(ru|cn|tk|top|xyz|click|loan)$", result["from_domain"], re.I
    ):
        result["flags"].append(f"🌐 High-risk sender TLD: {result['from_domain']}")
        result["score"] += 20

    result["score"] = min(result["score"], 100.0)
    return result
