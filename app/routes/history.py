"""app/routes/history.py"""
from flask import Blueprint, render_template, session, redirect, url_for, flash
from app.database import get_user_history

history_bp = Blueprint("history", __name__)

@history_bp.route("/history")
def history():
    username = session.get("username")
    if not username:
        flash("Please log in to view your scan history.", "warning")
        return redirect(url_for("auth.login"))
    scans = get_user_history(username)
    return render_template("history.html", scans=scans, username=username)
