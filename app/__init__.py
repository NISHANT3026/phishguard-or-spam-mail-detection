"""
app/__init__.py — UPGRADED app factory
Phase 2: session protection + permanent sessions
Phase 9: evaluation blueprint registered
"""
from datetime import timedelta
from flask import Flask
from app.config      import get_config
from app.database.db import init_db
import os


def create_app(config_name: str = "development") -> Flask:
    app = Flask(__name__, template_folder="templates", static_folder="static")
    app.config.from_object(get_config(config_name))

    # ── Phase 2: session security ──────────────────────────
    app.config["SESSION_COOKIE_HTTPONLY"]  = True
    app.config["SESSION_COOKIE_SAMESITE"] = "Lax"
    app.config["PERMANENT_SESSION_LIFETIME"] = timedelta(days=7)
    if config_name == "production":
        app.config["SESSION_COOKIE_SECURE"] = True

    os.makedirs(app.config["UPLOAD_FOLDER"],                exist_ok=True)
    os.makedirs(os.path.dirname(app.config["DB_PATH"]),     exist_ok=True)

    with app.app_context():
        init_db()

    # ── Register blueprints ────────────────────────────────
    from app.routes.auth       import auth_bp
    from app.routes.scanner    import scanner_bp
    from app.routes.dashboard  import dashboard_bp
    from app.routes.history    import history_bp
    from app.routes.api        import api_bp
    from app.routes.evaluation import evaluation_bp

    app.register_blueprint(auth_bp)
    app.register_blueprint(scanner_bp)
    app.register_blueprint(dashboard_bp)
    app.register_blueprint(history_bp)
    app.register_blueprint(api_bp, url_prefix="/api")
    app.register_blueprint(evaluation_bp)

    return app
