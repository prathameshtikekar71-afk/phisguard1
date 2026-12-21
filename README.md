# SENTRIX AI backend prototype

Frontend-agnostic FastAPI backend for phishing URL, message, and screenshot analysis.

## Run locally

```powershell
cd sentrix-backend
py -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
Copy-Item .env.example .env
uvicorn app.main:app --host 127.0.0.1 --port 8001
```

Open `http://localhost:8001/` for the SENTRIX AI interface. If port 8001 is unavailable, choose another free port with `--port 8010`.

## API endpoints

- `GET /health`
- `POST /api/analyze/text` with `{ "text": "..." }`
- `POST /api/analyze/url` with `{ "url": "https://...", "claimed_brand": "SBI" }`
- `POST /api/analyze/screenshot` as multipart image upload
- `POST /api/rescue/guide` with `{ "incident": "shared_otp" }`

## URL safety behavior

The prototype parses URLs and checks structure, brand mismatch, and optional Google Web Risk / VirusTotal integrations. It does not open submitted URLs. Missing threat-intelligence configuration is reported as `not_configured`, never as `safe`.

Set API keys in `.env` to enable provider checks:

```text
GOOGLE_WEB_RISK_API_KEY=...
VIRUSTOTAL_API_KEY=...
```

## Optional API-key setup

The prototype works without either key. Without keys, the local URL-structure checks, brand mismatch checks, risk scoring, Scam DNA, What-If simulator, and rescue guidance still work. The report will show `not_configured` for external providers.

### Google Web Risk

1. Sign in to [Google Cloud Console](https://console.cloud.google.com/).
2. Create or select a project and make sure billing is enabled.
3. Open **APIs & Services → Library**, search for **Web Risk API**, and enable it.
4. Open **APIs & Services → Credentials → Create credentials → API key**.
5. Copy the generated key. Restrict it to the Web Risk API and, when deployed, restrict it by server IP where practical.
6. Put it in `.env` as `GOOGLE_WEB_RISK_API_KEY=your_key` and restart Uvicorn.

Google's current documentation describes the same project, billing, API enablement, and credentials flow in its [Web Risk URL detection guide](https://docs.cloud.google.com/web-risk/docs/detect-malicious-urls). The Lookup API currently includes a free monthly allowance, with paid usage above that allowance; check Google's pricing before public deployment.

### VirusTotal

1. Create a free account at [VirusTotal](https://www.virustotal.com/).
2. Open the account menu and choose **API key**, or visit [My API key](https://www.virustotal.com/gui/my-apikey).
3. Copy the personal public API key.
4. Put it in `.env` as `VIRUSTOTAL_API_KEY=your_key` and restart Uvicorn.

The integration sends URL lookups from the backend using the `x-apikey` header. VirusTotal's [official authentication documentation](https://docs.virustotal.com/reference/authentication) says to keep the key secret. Public API limits and terms apply; do not expose this key in frontend JavaScript or commit `.env` to source control.

The frontend is served by the same FastAPI process, so no separate frontend build is required. It includes dashboard, message/email analysis, URL verification, screenshot OCR, Scam DNA, What-If education, community intelligence, and Victim Rescue Mode. Developer documentation endpoints are disabled in the product build.

Screenshot analysis uses Tesseract when it is installed. If it is unavailable, the interface provides a text fallback so the same analysis pipeline can still be used.

Analysis reports are persisted in `sentrix.db` using SQLite. Set `DATABASE_PATH` in `.env` to move the database file. For a multi-user deployment, replace this local SQLite file with PostgreSQL or Supabase and add authentication before exposing the service publicly.

This is an advisory prototype. Risk thresholds and rules need calibration with a labelled dataset before production use.
