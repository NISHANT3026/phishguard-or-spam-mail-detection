"""
app/database/db.py
TASK 4: seed_demo_data() — populates dashboard when empty for demo/viva.
Security: werkzeug hashing, input validation.
"""
import sqlite3, json, os, re
from datetime import datetime, timedelta
from flask import current_app
from werkzeug.security import generate_password_hash, check_password_hash


def get_connection() -> sqlite3.Connection:
    db_path = current_app.config["DB_PATH"]
    os.makedirs(os.path.dirname(db_path), exist_ok=True)
    conn = sqlite3.connect(db_path)
    conn.row_factory = sqlite3.Row
    return conn


def init_db():
    conn = get_connection()
    conn.executescript("""
        CREATE TABLE IF NOT EXISTS users (
            id         INTEGER PRIMARY KEY AUTOINCREMENT,
            username   TEXT    UNIQUE NOT NULL,
            password   TEXT    NOT NULL,
            created_at TEXT    NOT NULL
        );
        CREATE TABLE IF NOT EXISTS scans (
            id              INTEGER PRIMARY KEY AUTOINCREMENT,
            username        TEXT    NOT NULL DEFAULT 'guest',
            timestamp       TEXT    NOT NULL,
            label           TEXT    NOT NULL,
            severity        TEXT    NOT NULL DEFAULT 'LOW',
            confidence      REAL    NOT NULL DEFAULT 0,
            risk_score      REAL    NOT NULL DEFAULT 0,
            nlp_score       REAL    DEFAULT 0,
            url_score       REAL    DEFAULT 0,
            heuristic_score REAL    DEFAULT 0,
            flags           TEXT,
            email_snippet   TEXT,
            explanation     TEXT
        );
    """)
    conn.commit()
    conn.close()


# ── Input validation ───────────────────────────────────────
_USERNAME_RE = re.compile(r"^[a-zA-Z0-9_\-]{3,32}$")

def validate_username(username: str) -> tuple:
    if not username or not username.strip():
        return False, "Username is required."
    if not _USERNAME_RE.match(username.strip()):
        return False, "Username must be 3–32 chars: letters, numbers, _ or -"
    return True, ""

def validate_password(password: str) -> tuple:
    if not password:
        return False, "Password is required."
    if len(password) < 8:
        return False, "Password must be at least 8 characters."
    if not re.search(r"[A-Za-z]", password):
        return False, "Password must contain at least one letter."
    if not re.search(r"\d", password):
        return False, "Password must contain at least one number."
    return True, ""


# ── User helpers ───────────────────────────────────────────
def register_user(username: str, password: str) -> tuple:
    ok, msg = validate_username(username)
    if not ok: return False, msg
    ok, msg = validate_password(password)
    if not ok: return False, msg
    try:
        conn = get_connection()
        conn.execute(
            "INSERT INTO users (username, password, created_at) VALUES (?,?,?)",
            (username.strip(), generate_password_hash(password), datetime.now().isoformat()),
        )
        conn.commit(); conn.close()
        return True, ""
    except sqlite3.IntegrityError:
        return False, "Username already taken."

def get_user(username: str):
    conn = get_connection()
    row  = conn.execute("SELECT * FROM users WHERE username=?", (username,)).fetchone()
    conn.close()
    return dict(row) if row else None

def verify_password(username: str, password: str) -> bool:
    user = get_user(username)
    if not user: return False
    return check_password_hash(user["password"], password)


# ── Scan helpers ───────────────────────────────────────────
def save_scan(label, severity, confidence, risk_score, nlp_score,
              url_score, heuristic_score, flags, email_text, explanation,
              username="guest") -> int:
    conn    = get_connection()
    snippet = email_text[:160] + "…" if len(email_text) > 160 else email_text
    cur = conn.execute(
        """INSERT INTO scans
           (username,timestamp,label,severity,confidence,risk_score,
            nlp_score,url_score,heuristic_score,flags,email_snippet,explanation)
           VALUES (?,?,?,?,?,?,?,?,?,?,?,?)""",
        (username, datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
         label, severity, round(confidence,1), round(risk_score,1),
         round(nlp_score,1), round(url_score,1), round(heuristic_score,1),
         json.dumps(flags), snippet, explanation),
    )
    scan_id = cur.lastrowid
    conn.commit(); conn.close()
    return scan_id

def get_scan_by_id(scan_id: int):
    conn = get_connection()
    row  = conn.execute("SELECT * FROM scans WHERE id=?", (scan_id,)).fetchone()
    conn.close()
    if not row: return None
    d = dict(row); d["flags"] = json.loads(d["flags"] or "[]")
    return d

def get_user_history(username: str, limit: int = 50) -> list:
    conn = get_connection()
    rows = conn.execute(
        "SELECT * FROM scans WHERE username=? ORDER BY id DESC LIMIT ?",
        (username, limit)).fetchall()
    conn.close()
    result = []
    for r in rows:
        d = dict(r); d["flags"] = json.loads(d["flags"] or "[]")
        result.append(d)
    return result

def get_stats() -> dict:
    conn      = get_connection()
    total     = conn.execute("SELECT COUNT(*) FROM scans").fetchone()[0]
    malicious = conn.execute("SELECT COUNT(*) FROM scans WHERE label='Malicious'").fetchone()[0]
    safe      = total - malicious
    high      = conn.execute("SELECT COUNT(*) FROM scans WHERE severity='HIGH'").fetchone()[0]
    medium    = conn.execute("SELECT COUNT(*) FROM scans WHERE severity='MEDIUM'").fetchone()[0]
    recent    = conn.execute("SELECT * FROM scans ORDER BY id DESC LIMIT 10").fetchall()
    trend     = conn.execute("""
        SELECT DATE(timestamp) as day,
               COUNT(*) as total,
               SUM(CASE WHEN label='Malicious' THEN 1 ELSE 0 END) as malicious
        FROM scans GROUP BY day ORDER BY day DESC LIMIT 7
    """).fetchall()
    conn.close()
    return {
        "total": total, "malicious": malicious, "safe": safe,
        "high_risk": high, "medium_risk": medium,
        "pct_malicious": round(malicious / total * 100, 1) if total else 0,
        "recent": [dict(r) for r in recent],
        "trend":  [dict(r) for r in trend],
    }


# ── TASK 4: Demo seed data ─────────────────────────────────
def seed_demo_data():
    """
    Insert realistic-looking demo scan records when DB is empty.
    Spread across last 7 days for meaningful trend chart.
    Only runs once (checks count first).
    """
    conn  = get_connection()
    count = conn.execute("SELECT COUNT(*) FROM scans").fetchone()[0]
    if count > 0:
        conn.close()
        return   # already has data

    import random
    random.seed(42)
    base = datetime.now()

    demo_rows = [
        # (label, severity, risk, nlp, url, heur, snippet, days_ago)
        ("Malicious","HIGH",   84, 91, 78, 72, "URGENT: Your PayPal account is limited. Verify now at http://paypal-secure.tk",       0),
        ("Safe",     "LOW",     8,  5,  0,  6, "Hi team, here are the minutes from today's standup meeting.",                         0),
        ("Malicious","HIGH",   77, 83, 65, 60, "IRS NOTICE: Tax refund of $890 ready. Claim here: http://irs-refund.xyz/claim",       0),
        ("Safe",     "LOW",    12,  8,  0,  9, "Your AWS bill for November: $142.38. View breakdown in the console.",                  1),
        ("Malicious","MEDIUM", 52, 58, 45, 38, "Please verify your account details to continue using our services.",                   1),
        ("Safe",     "LOW",     6,  3,  0,  4, "Reminder: sprint planning tomorrow at 10 AM in Room B.",                              1),
        ("Malicious","HIGH",   91, 96, 88, 85, "WINNER! You have been selected for $10,000 prize. Click http://prize.cn/claim",       2),
        ("Safe",     "LOW",    10,  7,  0,  8, "Can you review the Q4 report before the board meeting? [report.pdf]",                 2),
        ("Malicious","HIGH",   79, 85, 70, 66, "CEO REQUEST: Transfer $8,000 immediately. Keep confidential. Urgent!!!",               2),
        ("Safe",     "LOW",     9,  4,  0,  7, "Your GitHub Actions build #1204 passed. All 312 tests green.",                        3),
        ("Malicious","MEDIUM", 48, 52, 38, 34, "Your account requires verification. Click to confirm: http://verify-account.net",     3),
        ("Safe",     "LOW",    14, 10,  5, 10, "New invoice from Supplier Co. for November services. [invoice.pdf]",                  3),
        ("Malicious","HIGH",   88, 92, 82, 80, "ALERT: Virus detected on your PC! Call +1-800-555-FAKE immediately!!!",               4),
        ("Safe",     "LOW",     7,  2,  0,  5, "Looking forward to catching up at the conference next week!",                         4),
        ("Malicious","MEDIUM", 55, 60, 48, 42, "Your Netflix subscription is about to expire. Renew at http://netfl1x-renew.top",    4),
        ("Safe",     "LOW",    11,  6,  0,  8, "Please complete your annual compliance training by Dec 31.",                          5),
        ("Malicious","HIGH",   73, 79, 62, 58, "Bank ALERT: Suspicious $4,999 transaction. Dispute at http://bank-dispute.ru",       5),
        ("Safe",     "LOW",     8,  3,  0,  6, "Your dentist appointment is confirmed for Thursday at 2:30 PM.",                     5),
        ("Malicious","LOW",    31, 35, 18, 22, "Please update your subscription payment details at your earliest convenience.",       6),
        ("Safe",     "LOW",     5,  2,  0,  3, "Great job on the presentation! The client signed the contract.",                      6),
    ]

    for label, severity, risk, nlp, url, heur, snippet, days_ago in demo_rows:
        ts = (base - timedelta(days=days_ago, hours=random.randint(0,10),
                               minutes=random.randint(0,59))).strftime("%Y-%m-%d %H:%M:%S")
        conn.execute(
            """INSERT INTO scans
               (username,timestamp,label,severity,confidence,risk_score,
                nlp_score,url_score,heuristic_score,flags,email_snippet,explanation)
               VALUES (?,?,?,?,?,?,?,?,?,?,?,?)""",
            ("demo", ts, label, severity, float(risk), float(risk),
             float(nlp), float(url), float(heur),
             json.dumps([]),
             snippet,
             f"Demo scan — {label} ({severity} risk, {risk}% score)")
        )

    conn.commit()
    conn.close()
