"""app/routes/evaluation.py — Phase 9: model evaluation metrics page"""
from flask import Blueprint, render_template
from app.models.nlp_model import get_model_metrics

evaluation_bp = Blueprint("evaluation", __name__)

@evaluation_bp.route("/evaluation")
def evaluation():
    metrics = get_model_metrics()
    cm = metrics.get("confusion_matrix", [[0,0],[0,0]])
    return render_template("evaluation.html", metrics=metrics, cm=cm)
