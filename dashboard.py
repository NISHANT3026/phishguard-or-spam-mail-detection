"""app/routes/dashboard.py — TASK 4: seeds demo data when DB is empty"""
from flask import Blueprint, render_template, session
from app.database.db import get_stats, seed_demo_data

dashboard_bp = Blueprint("dashboard", __name__)

@dashboard_bp.route("/dashboard")
def dashboard():
    seed_demo_data()          # no-op if data already exists
    stats    = get_stats()
    username = session.get("username", "guest")
    return render_template("dashboard.html", stats=stats, username=username)
