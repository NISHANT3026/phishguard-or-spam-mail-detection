"""
app/config.py
Configuration classes for different environments.
Reads secrets from .env via python-dotenv.
"""

import os
from dotenv import load_dotenv

load_dotenv()  # loads variables from .env file automatically

BASE_DIR = os.path.abspath(os.path.dirname(os.path.dirname(__file__)))


class BaseConfig:
    """Shared settings across all environments."""
    SECRET_KEY          = os.environ.get("SECRET_KEY", "phishguard-dev-secret-change-in-prod")
    UPLOAD_FOLDER       = os.path.join(BASE_DIR, "uploads")
    MAX_CONTENT_LENGTH  = 16 * 1024 * 1024   # 16 MB max upload
    ALLOWED_EXTENSIONS  = {"eml", "pdf", "png", "jpg", "jpeg"}
    DB_PATH             = os.path.join(BASE_DIR, "instance", "phishguard.db")

    # ── AI Model settings ──────────────────────────────────
    # Options: "tfidf" (fast, no GPU needed) | "distilbert" (accurate, needs ~1 GB RAM)
    NLP_BACKEND         = os.environ.get("NLP_BACKEND", "tfidf")
    HF_MODEL_NAME       = "distilbert-base-uncased"     # used when NLP_BACKEND=distilbert

    # ── External API keys (optional) ──────────────────────
    NEWS_API_KEY        = os.environ.get("NEWS_API_KEY", "")
    GMAIL_CLIENT_ID     = os.environ.get("GMAIL_CLIENT_ID", "")
    GMAIL_CLIENT_SECRET = os.environ.get("GMAIL_CLIENT_SECRET", "")


class DevelopmentConfig(BaseConfig):
    DEBUG   = True
    TESTING = False


class ProductionConfig(BaseConfig):
    DEBUG   = False
    TESTING = False
    # In production always set SECRET_KEY via environment variable!


class TestingConfig(BaseConfig):
    TESTING = True
    DEBUG   = True
    DB_PATH = ":memory:"


# ── Config selector ───────────────────────────────────────
_CONFIG_MAP = {
    "development": DevelopmentConfig,
    "production":  ProductionConfig,
    "testing":     TestingConfig,
}


def get_config(name: str = "development"):
    return _CONFIG_MAP.get(name, DevelopmentConfig)
