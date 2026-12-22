"""
app/routes/scanner.py
TASK 3: highlight_keywords() — wraps suspicious words in HTML spans.
TASK 7: Loading state is handled in the template (button disabling on submit).
"""
from __future__ import annotations
import os, io, json, re, html as html_module
from flask import (Blueprint, render_template, request, flash,
                   redirect, url_for, session, send_file, current_app)
from app.models.risk_engine  import analyze_email
from app.database.db         import save_scan
from app.utils.file_parser   import parse_file
from app.utils.pdf_report    import generate_pdf_report

scanner_bp = Blueprint("scanner", __name__)

# ── TASK 3: Keyword highlighting ──────────────────────────
_HIGHLIGHT_WORDS = [
    "urgent", "urgently", "immediately", "expire", "expires", "expiring",
    "suspended", "suspend", "suspension", "limited", "verify", "verification",
    "click", "download", "login", "password", "credential", "credentials",
    "account", "otp", "pin", "bank", "payment", "invoice", "wire",
    "transfer", "bitcoin", "crypto", "gift card", "winner", "won",
    "congratulations", "free", "claim", "refund", "prize", "lottery",
    "arrest", "legal action", "threat", "breach", "hacked", "compromised",
    "unusual activity", "unauthorized", "locked", "blocked", "action required",
    "security alert", "final warning", "last chance",
]

# Colour mapping: urgency = red, credential = amber, financial = orange
_WORD_CLASS = {
    "urgent": "red", "urgently": "red", "immediately": "red",
    "expire": "red", "expires": "red", "expiring": "red",
    "suspended": "red", "suspend": "red", "suspension": "red",
    "final warning": "red", "last chance": "red", "arrest": "red",
    "legal action": "red", "action required": "red", "security alert": "red",
    "locked": "red", "blocked": "red", "breach": "red", "hacked": "red",
    "verify": "amber", "verification": "amber", "login": "amber",
    "password": "amber", "credential": "amber", "credentials": "amber",
    "account": "amber", "otp": "amber", "pin": "amber",
    "unauthorized": "amber", "unusual activity": "amber", "compromised": "amber",
    "payment": "orange", "invoice": "orange", "wire": "orange",
    "transfer": "orange", "bitcoin": "orange", "crypto": "orange",
    "gift card": "orange", "winner": "orange", "won": "orange",
    "congratulations": "orange", "free": "orange", "claim": "orange",
    "refund": "orange", "prize": "orange", "lottery": "orange",
    "bank": "orange", "click": "orange", "download": "orange",
}

_STYLE_MAP = {
    "red":    "background:#fecaca;color:#991b1b;padding:1px 4px;border-radius:3px;font-weight:600;",
    "amber":  "background:#fde68a;color:#92400e;padding:1px 4px;border-radius:3px;font-weight:600;",
    "orange": "background:#fed7aa;color:#9a3412;padding:1px 4px;border-radius:3px;font-weight:600;",
}


def highlight_keywords(email_text: str) -> str:
    """
    Escape HTML then wrap suspicious keywords in coloured spans.
    Returns HTML string safe for Jinja2 |safe filter.
    """
    # Escape HTML characters first
    safe = html_module.escape(email_text)

    # Sort phrases longest-first to avoid partial-word conflicts
    phrases = sorted(_HIGHLIGHT_WORDS, key=len, reverse=True)

    for phrase in phrases:
        colour = _WORD_CLASS.get(phrase, "amber")
        style  = _STYLE_MAP[colour]
        span   = f'<span style="{style}" title="Suspicious: {phrase}">{phrase}</span>'
        # Case-insensitive whole-word match (use word boundaries for single words)
        if " " in phrase:
            pattern = re.compile(re.escape(phrase), re.IGNORECASE)
        else:
            pattern = re.compile(r"\b" + re.escape(phrase) + r"\b", re.IGNORECASE)
        safe = pattern.sub(span, safe)

    return safe


def _user(): return session.get("username", "guest")
def _allowed(fn): return fn.rsplit(".", 1)[-1].lower() in current_app.config["ALLOWED_EXTENSIONS"]


@scanner_bp.route("/", methods=["GET", "POST"])
def index():
    result, email_text, highlighted_text = None, "", ""

    if request.method == "POST":
        raw_headers = request.form.get("raw_headers", "")
        email_text  = request.form.get("email_text", "").strip()

        if not email_text and "eml_file" in request.files:
            file = request.files["eml_file"]
            if file and file.filename and _allowed(file.filename):
                save_path = os.path.join(current_app.config["UPLOAD_FOLDER"], file.filename)
                file.save(save_path)
                email_text, raw_headers = parse_file(save_path, file.filename)
            elif file and file.filename:
                flash("Unsupported file type.", "error")
                return redirect(url_for("scanner.index"))

        if not email_text:
            flash("Email content is empty.", "error")
            return redirect(url_for("scanner.index"))

        nlp_backend = current_app.config.get("NLP_BACKEND", "tfidf")
        result      = analyze_email(email_text, nlp_backend=nlp_backend,
                                    raw_headers=raw_headers)

        # TASK 3: generate highlighted version
        highlighted_text = highlight_keywords(email_text)

        # Add confidence as display string to result
        result["confidence_display"] = f"{result['risk_score']:.1f}%"

        scan_id = save_scan(
            label=result["label"], severity=result["severity"],
            confidence=result["risk_score"], risk_score=result["risk_score"],
            nlp_score=result["nlp_score"],   url_score=result["url_score"],
            heuristic_score=result["heuristic_score"], flags=result["flags"],
            email_text=email_text, explanation=result["explanation"],
            username=_user(),
        )
        session["last_scan_id"] = scan_id
        session["last_email"]   = email_text
        session["last_result"]  = json.dumps(result, default=str)

    return render_template("index.html",
                           result=result,
                           email_text=email_text,
                           highlighted_text=highlighted_text,
                           username=_user())


@scanner_bp.route("/export-pdf")
def export_pdf():
    scan_id = session.get("last_scan_id")
    if not scan_id:
        flash("No recent scan to export.", "error")
        return redirect(url_for("scanner.index"))
    result     = json.loads(session.get("last_result", "{}"))
    email_text = session.get("last_email", "")
    pdf_bytes  = generate_pdf_report(result, email_text)
    return send_file(io.BytesIO(pdf_bytes), mimetype="application/pdf",
                     as_attachment=True, download_name="phishguard_report.pdf")
