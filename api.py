"""
app/routes/api.py
REST API — POST /api/analyze-email
Returns JSON result for external integrations.
"""
from flask import Blueprint, request, jsonify, current_app
from app.models   import analyze_email
from app.database import save_scan

api_bp = Blueprint("api", __name__)


@api_bp.route("/analyze-email", methods=["POST"])
def api_analyze():
    """
    POST /api/analyze-email
    Body (JSON): { "email": "<email text>", "username": "optional" }
    Returns full risk analysis as JSON.
    """
    data       = request.get_json(silent=True) or {}
    email_text = data.get("email", "").strip()

    if not email_text:
        return jsonify({"error": "'email' field is required"}), 400

    nlp_backend = current_app.config.get("NLP_BACKEND", "tfidf")
    result      = analyze_email(email_text, nlp_backend=nlp_backend)

    save_scan(
        label           = result["label"],
        severity        = result["severity"],
        confidence      = result["risk_score"],
        risk_score      = result["risk_score"],
        nlp_score       = result["nlp_score"],
        url_score       = result["url_score"],
        heuristic_score = result["heuristic_score"],
        flags           = result["flags"],
        email_text      = email_text,
        explanation     = result["explanation"],
        username        = data.get("username", "api"),
    )

    return jsonify(result), 200


@api_bp.route("/health", methods=["GET"])
def health():
    return jsonify({"status": "ok", "service": "PhishGuard v4"}), 200
