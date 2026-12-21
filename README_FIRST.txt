PHISHGUARD AI — ELITE EDITION
=============================

RUN LOCALLY
1. Extract the ZIP.
2. Open index.html in Chrome or Edge.
3. It works without installing anything and without an API key.

FEATURES
- URL inspector: HTTPS/HTTP, punycode, IP host, deep/long host, suspicious security-themed host, credential-in-URL, URL shortener, sensitive-action words, long path/query.
- Email/SMS inspector: urgency, threats, credential/OTP requests, action links, reward bait, unusual payments, generic greetings, attachments, secrecy, possible sender mismatch, HTTP links.
- Animated scan sequence, animated threat console, risk score and LOW/MEDIUM/HIGH band.
- Explanation for every matched indicator, recommended response, copy report, print/save PDF, recent session history.
- Responsive desktop/mobile interface.
- No submitted link is opened; analysis runs locally in the browser.

IMPORTANT HONEST LIMITATIONS
This is an explainable rule-based awareness prototype, not a trained AI/ML classifier and not a live threat-intelligence or URL reputation service. It cannot confirm a website is safe or malicious. A low score is not proof of safety. The current version does not contact a backend or send submitted text to a server. Do not paste passwords, OTPs, banking details or confidential content.

OPTIONAL PUBLIC HOSTING
For a public demo URL, use Netlify Drop:
https://app.netlify.com/drop
Sign in if prompted, then drag the extracted folder containing index.html onto the page. Netlify should provide a public HTTPS URL. This is static hosting only; it does not add live threat intelligence.

JUDGE DEMO FLOW (2–3 MINUTES)
1. Open the console and introduce the phishing-awareness problem.
2. Load LOOKALIKE URL, run scan and explain the URL indicators.
3. Switch to MESSAGE / EMAIL, load BANK SMS and run scan.
4. Explain urgency, account threat, OTP request and embedded link signals.
5. Show recommended response and print/copy report.
6. Load ROUTINE MESSAGE to show a lower score; explain that no pattern match is not proof of safety.

SUGGESTED FUTURE WORK
- Integrate a trusted URL reputation service server-side (API key stored as server environment variable).
- Add a trained and evaluated ML text classifier with a labelled dataset.
- Add multilingual support, safe redirect expansion in a sandbox, domain age/certificate intelligence, feedback and analyst dashboard.
- Evaluate precision, recall, false positives and false negatives on a held-out dataset before making accuracy claims.

PROJECT: PhishGuard AI
EVENT: SRIJAN 2026 HACKFORGE
PROBLEM: PS02 — Phishing Detection & Digital Threat Awareness Platform
