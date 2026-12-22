"""app/routes/auth.py — PHASE 2 UPGRADE: secure auth with werkzeug + validation"""
from flask import (Blueprint, render_template, request, redirect,
                   url_for, flash, session)
from app.database.db import register_user, verify_password, validate_username, validate_password

auth_bp = Blueprint("auth", __name__)


@auth_bp.route("/register", methods=["GET", "POST"])
def register():
    if session.get("username"):
        return redirect(url_for("scanner.index"))
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")
        confirm  = request.form.get("confirm_password", "")
        if password != confirm:
            flash("Passwords do not match.", "error")
            return render_template("auth.html", mode="register", username=username)
        ok, msg = register_user(username, password)
        if ok:
            flash("Account created! Please log in.", "success")
            return redirect(url_for("auth.login"))
        flash(msg, "error")
        return render_template("auth.html", mode="register", username=username)
    return render_template("auth.html", mode="register")


@auth_bp.route("/login", methods=["GET", "POST"])
def login():
    if session.get("username"):
        return redirect(url_for("scanner.index"))
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")
        if not username or not password:
            flash("Username and password are required.", "error")
            return render_template("auth.html", mode="login", username=username)
        if verify_password(username, password):
            session.permanent = True
            session["username"] = username
            flash(f"Welcome back, {username}! 👋", "success")
            return redirect(url_for("scanner.index"))
        flash("Invalid username or password.", "error")
        return render_template("auth.html", mode="login", username=username)
    return render_template("auth.html", mode="login")


@auth_bp.route("/logout")
def logout():
    session.clear()
    flash("You have been logged out.", "info")
    return redirect(url_for("scanner.index"))
