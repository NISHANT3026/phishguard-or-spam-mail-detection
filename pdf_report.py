"""
app/utils/pdf_report.py — PHASE 8 UPGRADE
Professional PDF with risk breakdown, explanation, highlighted flags.
"""
from __future__ import annotations
import io
from datetime import datetime
from reportlab.lib.pagesizes import letter
from reportlab.platypus import (SimpleDocTemplate, Paragraph, Spacer, Table,
                                 TableStyle, HRFlowable, KeepTogether)
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib import colors
from reportlab.lib.units import inch

_DARK  = colors.HexColor("#0f172a")
_BLUE  = colors.HexColor("#3b82f6")
_CYAN  = colors.HexColor("#06b6d4")
_RED   = colors.HexColor("#ef4444")
_GREEN = colors.HexColor("#22c55e")
_AMBER = colors.HexColor("#f59e0b")
_GREY  = colors.HexColor("#e2e8f0")
_LIGHT = colors.HexColor("#f8fafc")


def generate_pdf_report(result: dict, email_snippet: str) -> bytes:
    buf = io.BytesIO()
    doc = SimpleDocTemplate(buf, pagesize=letter,
                            rightMargin=0.75*inch, leftMargin=0.75*inch,
                            topMargin=0.75*inch,   bottomMargin=0.75*inch)
    styles = getSampleStyleSheet()
    ts = datetime.now().strftime("%B %d, %Y at %H:%M:%S")

    # ── Styles ───────────────────────────────────────────────
    title_s = ParagraphStyle("T", parent=styles["Title"],  fontSize=20, textColor=_DARK, spaceAfter=4)
    h2_s    = ParagraphStyle("H2",parent=styles["Heading2"],fontSize=12,textColor=_DARK, spaceBefore=14,spaceAfter=6)
    body_s  = ParagraphStyle("B", parent=styles["Normal"], fontSize=10, leading=15,      textColor=colors.HexColor("#374151"))
    flag_s  = ParagraphStyle("F", parent=styles["Normal"], fontSize=9,  leading=14,      textColor=_RED)
    safe_s  = ParagraphStyle("S", parent=styles["Normal"], fontSize=9,  leading=14,      textColor=_GREEN)
    mono_s  = ParagraphStyle("M", parent=styles["Normal"], fontSize=8,  leading=13,      fontName="Courier", textColor=colors.HexColor("#475569"))
    foot_s  = ParagraphStyle("Ft",parent=styles["Normal"], fontSize=8,  textColor=colors.grey)

    label    = result.get("label",    "Unknown")
    severity = result.get("severity", "LOW")
    risk     = result.get("risk_score", 0)
    nlp      = result.get("nlp_score", 0)
    url_s    = result.get("url_score", 0)
    heur     = result.get("heuristic_score", 0)
    flags    = result.get("flags", [])
    expl     = result.get("explanation", "")
    header   = result.get("header_analysis", {})

    is_mal  = label == "Malicious"
    v_color = _RED if is_mal else _GREEN

    verdict_s = ParagraphStyle("V", parent=styles["Normal"], fontSize=16,
                               textColor=v_color, fontName="Helvetica-Bold")

    story = []

    # ── Header ───────────────────────────────────────────────
    story.append(Paragraph("🛡️ PhishGuard v4 — Email Threat Report", title_s))
    story.append(Paragraph(f"Generated: {ts}", body_s))
    story.append(Spacer(1, 8))
    story.append(HRFlowable(width="100%", thickness=2, color=_DARK))
    story.append(Spacer(1, 12))

    # ── Verdict ──────────────────────────────────────────────
    icon = "🚨 MALICIOUS EMAIL DETECTED" if is_mal else "✅ EMAIL APPEARS SAFE"
    story.append(Paragraph(f"Verdict: {icon}", verdict_s))
    story.append(Paragraph(f"Severity Level: <b>{severity}</b>", body_s))
    story.append(Spacer(1, 10))

    # ── Score breakdown table ─────────────────────────────────
    story.append(Paragraph("Risk Score Breakdown", h2_s))
    sev_color = _RED if risk >= 65 else _AMBER if risk >= 35 else _GREEN
    score_data = [
        ["Signal",              "Score", "Weight", "Contribution"],
        ["🧠 NLP Language Model", f"{nlp:.0f} / 100",  "45%", f"{nlp * 0.45:.1f}"],
        ["🔗 URL Risk Analysis",  f"{url_s:.0f} / 100", "30%", f"{url_s * 0.30:.1f}"],
        ["⚡ Heuristic Rules",   f"{heur:.0f} / 100",   "25%", f"{heur * 0.25:.1f}"],
        ["📊 COMBINED RISK SCORE", f"{risk:.0f} / 100", "—",   f"{risk:.1f}"],
    ]
    tbl = Table(score_data, colWidths=[2.8*inch, 1.5*inch, 1.0*inch, 1.2*inch])
    tbl.setStyle(TableStyle([
        ("BACKGROUND",   (0, 0), (-1, 0), _DARK),
        ("TEXTCOLOR",    (0, 0), (-1, 0), colors.white),
        ("FONTNAME",     (0, 0), (-1, 0), "Helvetica-Bold"),
        ("BACKGROUND",   (0, 4), (-1, 4), sev_color),
        ("TEXTCOLOR",    (0, 4), (-1, 4), colors.white),
        ("FONTNAME",     (0, 4), (-1, 4), "Helvetica-Bold"),
        ("ROWBACKGROUNDS", (0, 1), (-1, 3), [_LIGHT, colors.white]),
        ("GRID",         (0, 0), (-1, -1), 0.5, _GREY),
        ("FONTSIZE",     (0, 0), (-1, -1), 10),
        ("PADDING",      (0, 0), (-1, -1), 8),
        ("ALIGN",        (1, 0), (-1, -1), "CENTER"),
    ]))
    story.append(tbl)
    story.append(Spacer(1, 10))

    # ── Explanation ──────────────────────────────────────────
    story.append(Paragraph("AI Explanation", h2_s))
    story.append(Paragraph(expl, body_s))
    story.append(Spacer(1, 8))

    # ── Email preview ─────────────────────────────────────────
    story.append(Paragraph("Email Content Preview", h2_s))
    snippet = email_snippet[:500] + "…" if len(email_snippet) > 500 else email_snippet
    safe_snip = snippet.replace("&","&amp;").replace("<","&lt;").replace(">","&gt;")
    story.append(Paragraph(safe_snip, mono_s))
    story.append(Spacer(1, 8))

    # ── Flags ─────────────────────────────────────────────────
    story.append(Paragraph(f"Detected Red Flags ({len(flags)})", h2_s))
    if flags:
        for f in flags:
            story.append(Paragraph(f"• {f}", flag_s))
    else:
        story.append(Paragraph("• No significant red flags detected.", safe_s))
    story.append(Spacer(1, 8))

    # ── Header analysis ───────────────────────────────────────
    if header.get("from_domain"):
        story.append(Paragraph("Email Header Analysis", h2_s))
        h_data = [
            ["Field", "Value"],
            ["From Domain",    header.get("from_domain") or "—"],
            ["Reply-To",       header.get("reply_to_domain") or "—"],
            ["Domain Mismatch","⚠️ YES" if header.get("mismatch") else "No"],
            ["SPF Record",     header.get("spf", "—")],
            ["DMARC Policy",   header.get("dmarc", "—")],
        ]
        htbl = Table(h_data, colWidths=[2.5*inch, 4.0*inch])
        htbl.setStyle(TableStyle([
            ("BACKGROUND",     (0, 0), (-1, 0), _BLUE),
            ("TEXTCOLOR",      (0, 0), (-1, 0), colors.white),
            ("FONTNAME",       (0, 0), (-1, 0), "Helvetica-Bold"),
            ("ROWBACKGROUNDS", (0, 1), (-1, -1), [_LIGHT, colors.white]),
            ("GRID",           (0, 0), (-1, -1), 0.5, _GREY),
            ("FONTSIZE",       (0, 0), (-1, -1), 9),
            ("PADDING",        (0, 0), (-1, -1), 7),
        ]))
        story.append(htbl)

    # ── Footer ────────────────────────────────────────────────
    story.append(Spacer(1, 20))
    story.append(HRFlowable(width="100%", thickness=1, color=_GREY))
    story.append(Spacer(1, 6))
    story.append(Paragraph(
        "This report was generated by PhishGuard v4. "
        "AI results are for guidance only — always verify with your security team.",
        foot_s))

    doc.build(story)
    return buf.getvalue()
