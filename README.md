# 🛡️ PhishGuard v4 — AI-Powered Email Phishing Detection

[Open the browser demo](https://nishant3026.github.io/phishguard-or-spam-mail-detection/) · The demo runs in your browser. Server features require the local setup below.

> A production-ready Flask application that detects phishing emails using
> multi-signal AI analysis: NLP scoring, URL risk analysis, and heuristic rules.

---

## 📁 Project Structure

```
phishguard_v4/
├── run.py                      ← Entry point (run this)
├── requirements.txt
├── .env.example                ← Copy to .env and fill in
├── .gitignore
│
├── app/
│   ├── __init__.py             ← Flask app factory
│   ├── config.py               ← Config classes (dev / prod / test)
│   │
│   ├── models/                 ← AI / Analysis layer
│   │   ├── nlp_model.py        ← TF-IDF + DistilBERT scoring
│   │   ├── url_analyzer.py     ← URL/domain risk scoring
│   │   └── risk_engine.py      ← Combines all signals → final score
│   │
│   ├── routes/                 ← Flask blueprints
│   │   ├── auth.py             ← /register  /login  /logout
│   │   ├── scanner.py          ← /           /export-pdf
│   │   ├── dashboard.py        ← /dashboard
│   │   ├── history.py          ← /history
│   │   └── api.py              ← /api/analyze-email  /api/health
│   │
│   ├── utils/
│   │   ├── file_parser.py      ← EML + PDF + OCR parsers
│   │   └── pdf_report.py       ← ReportLab PDF export
│   │
│   ├── database/
│   │   └── db.py               ← SQLite schema + helpers
│   │
│   ├── templates/              ← Jinja2 + Tailwind CSS
│   │   ├── base.html
│   │   ├── index.html          ← Scanner page
│   │   ├── dashboard.html      ← Analytics + charts
│   │   ├── history.html        ← User scan history
│   │   └── auth.html           ← Login / Register
│   │
│   └── static/                 ← CSS, JS, images
│
├── instance/                   ← SQLite DB (auto-created, gitignored)
└── uploads/                    ← Uploaded EML/PDF files (gitignored)
```

---

## ⚡ Quick Start — VS Code Setup

### Step 1 — Open project in VS Code

1. Download and extract `phishguard_v4.zip`
2. Open VS Code
3. **File → Open Folder** → select the `phishguard_v4` folder
4. You should see all files in the Explorer panel on the left

### Step 2 — Create & activate a virtual environment

Open the **VS Code terminal** (`` Ctrl+` `` or **Terminal → New Terminal**):

```bash
# Create virtual environment
python -m venv venv

# Activate it:
# Windows:
venv\Scripts\activate

# macOS / Linux:
source venv/bin/activate
```

> After activation you'll see `(venv)` at the start of the terminal prompt.

### Step 3 — Install dependencies

```bash
pip install -r requirements.txt
```

> This installs Flask, scikit-learn, ReportLab, and all other core deps.
> Takes ~1–2 minutes.

### Step 4 — Create your .env file

```bash
# Windows:
copy .env.example .env

# macOS / Linux:
cp .env.example .env
```

Open `.env` in VS Code and update `SECRET_KEY` if desired.

### Step 5 — Run the app

```bash
python run.py
```

Open your browser at: **http://localhost:5000**

---

## 🔧 VS Code Tips

### Select the Python interpreter

- Press `Ctrl+Shift+P` → "Python: Select Interpreter"
- Choose the one inside `venv/` (shown as `./venv/Scripts/python.exe` on Windows)

### launch.json (optional — run via F5)

Create `.vscode/launch.json`:

```json
{
  "version": "0.2.0",
  "configurations": [
    {
      "name": "PhishGuard",
      "type": "python",
      "request": "launch",
      "program": "${workspaceFolder}/run.py",
      "console": "integratedTerminal",
      "env": { "FLASK_ENV": "development" }
    }
  ]
}
```

Now press **F5** to start the app with the debugger.

---

## 🔗 REST API

### POST `/api/analyze-email`

```bash
curl -X POST http://localhost:5000/api/analyze-email \
  -H "Content-Type: application/json" \
  -d '{"email": "URGENT: Your account has been suspended. Click http://phish.tk/verify"}'
```

**Response:**
```json
{
  "label": "Malicious",
  "severity": "HIGH",
  "risk_score": 78.4,
  "nlp_score": 82.1,
  "url_score": 75.0,
  "heuristic_score": 65.0,
  "flags": ["🚨 4 phishing keywords triggered", "🌐 Suspicious TLD in phish.tk"],
  "urls_found": ["http://phish.tk/verify"],
  "explanation": "This email is flagged as HIGH risk because it contains suspicious language patterns and risky URLs..."
}
```

### GET `/api/health`
Returns `{"status": "ok"}`.

---

## 🧠 NLP Backends

| Backend     | Speed  | RAM   | Accuracy | How to enable           |
|-------------|--------|-------|----------|-------------------------|
| `tfidf`     | Fast   | ~50MB | Good     | Default (no config)     |
| `distilbert`| Slower | ~1GB  | Better   | `NLP_BACKEND=distilbert` in `.env`, then `pip install torch transformers` |

---

## 📦 Deployment (Render / Railway)

1. Push to GitHub
2. Set environment variables in the platform dashboard:
   - `SECRET_KEY`, `NLP_BACKEND`, `FLASK_ENV=production`
3. Start command: `gunicorn "run:app" --bind 0.0.0.0:$PORT`

---

## 🗺️ Phases

| Phase | Status      | Contents                                    |
|-------|-------------|---------------------------------------------|
| 1     | ✅ Complete  | Project structure, config, DB, skeleton     |
| 2     | ⏳ Next      | Complete scanner + all templates polished   |
| 3     | 🔜 Planned   | DistilBERT fine-tuning integration          |
| 4     | 🔜 Planned   | Header analysis, WHOIS, DNS checks          |
| 5     | 🔜 Planned   | Gmail API, news trends, browser extension   |
