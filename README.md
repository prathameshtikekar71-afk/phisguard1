# 🛡️ PhishGuard AI — Elite Edition

> A local, explainable phishing-awareness prototype for inspecting suspicious URLs and messages.

**Event:** SRIJAN 2026 HACKFORGE  
**Problem Statement:** PS02 — Phishing Detection & Digital Threat Awareness Platform

---

## ✨ Features

### 🔗 URL Inspector
Checks for potential warning signs, including:

- HTTP or HTTPS usage
- Punycode and IP-address hosts
- Unusually deep or long hostnames
- Security-themed words in the hostname
- Credentials embedded in the URL
- URL shorteners
- Sensitive-action words
- Long paths or queries

### 💬 Email & SMS Inspector
Looks for patterns often used in scam messages:

- Urgency and threats
- Requests for passwords or one-time codes
- Links that prompt the user to take action
- Prize or reward bait
- Unusual payment requests
- Generic greetings
- Attachment mentions
- Requests for secrecy
- Possible sender mismatch
- HTTP links

### 📊 Scan Results
- Animated scan sequence and threat console
- Risk score with **LOW**, **MEDIUM**, or **HIGH** band
- Explanation for each matched indicator
- Recommended response
- Copyable report
- Print or save as PDF
- Recent scan history

### 📱 Runs Locally
- Works in Chrome or Edge
- No installation or API key required
- Responsive desktop and mobile layout
- Submitted links are **not opened**
- Analysis runs locally in the browser

---

## 🚀 Run Locally

1. Extract the ZIP file.
2. Open `index.html` in Chrome or Edge.
3. Start inspecting URLs or messages.

No server setup or API key is needed.

---

## 🎬 Judge Demo Flow

**Suggested duration: 2–3 minutes**

1. Introduce the phishing-awareness problem.
2. Load **LOOKALIKE URL**, run the scan, and explain its URL indicators.
3. Switch to **MESSAGE / EMAIL**, load **BANK SMS**, and run the scan.
4. Explain the urgency, account threat, OTP request, and embedded link signals.
5. Show the recommended response and copy or print the report.
6. Load **ROUTINE MESSAGE** to show a lower score. Explain that no detected warning signs do not prove a message is safe.

---

## ⚠️ Limitations

PhishGuard AI is an **explainable, rule-based awareness prototype**. It is not a trained AI/ML classifier and does not use live threat-intelligence or URL-reputation services.

It cannot confirm that a website is safe or malicious. A low score is **not proof of safety**.

The current version does not contact a backend or send submitted text to a server. Even so, avoid pasting passwords, OTPs, banking details, or confidential content.

---

## 🌐 Optional Public Demo

To host a static public demo with Netlify Drop:

1. Open [Netlify Drop](https://app.netlify.com/drop).
2. Sign in if prompted.
3. Drag the extracted project folder containing `index.html` onto the page.
4. Use the HTTPS URL provided by Netlify.

Static hosting does not add live threat intelligence.

---

## 🔮 Suggested Future Work

- Integrate a trusted URL-reputation service through a server-side API.
- Store any API key in a server environment variable.
- Add a trained text classifier and evaluate it using a labelled dataset.
- Add multilingual support.
- Explore safe redirect analysis in a sandbox.
- Add domain-age and certificate intelligence.
- Add user feedback and an analyst dashboard.
- Measure precision, recall, false positives, and false negatives on a held-out dataset before making accuracy claims.

---

## 🧭 Responsible Use

Use PhishGuard AI to support awareness and careful decision-making. Treat its results as indicators for review, not as a guarantee that a link or message is safe.

---

**Project:** PhishGuard AI  
**Event:** SRIJAN 2026 HACKFORGE  
**Problem:** PS02 — Phishing Detection & Digital Threat Awareness Platform
