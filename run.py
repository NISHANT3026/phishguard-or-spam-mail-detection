"""
run.py — PhishGuard v4 Entry Point
Auto-opens browser when run in development mode.
Usage: python run.py
"""
import os, threading, webbrowser, time
from app import create_app

env = os.environ.get("FLASK_ENV", "development")
app = create_app(env)


def _open_browser():
    """Wait 1.2s for Flask to start, then open browser."""
    time.sleep(1.2)
    webbrowser.open("http://127.0.0.1:5000")


if __name__ == "__main__":
    port = int(os.environ.get("PORT", 5000))
    debug = (env == "development")

    if debug:
        # Only open browser on first run (not reloader restart)
        if os.environ.get("WERKZEUG_RUN_MAIN") != "true":
            t = threading.Thread(target=_open_browser, daemon=True)
            t.start()
            print("\n🛡️  PhishGuard v4 starting…")
            print(f"🌐  Opening http://127.0.0.1:{port} in your browser")
            print("⏹️  Press Ctrl+C to stop\n")

    app.run(debug=debug, host="0.0.0.0", port=port)
