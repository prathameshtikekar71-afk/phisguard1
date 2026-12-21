const $ = (selector) => document.querySelector(selector);
const $$ = (selector) => [...document.querySelectorAll(selector)];
const state = { mode: "message" };

function initializeTheme() {
  const saved = localStorage.getItem("sentrix-theme");
  const theme = saved || (window.matchMedia("(prefers-color-scheme: light)").matches ? "light" : "dark");
  document.documentElement.dataset.theme = theme;
  updateThemeButton(theme);
}

function updateThemeButton(theme) {
  $("#theme-icon").textContent = theme === "light" ? "☀" : "☾";
  $("#theme-label").textContent = theme === "light" ? "Light" : "Dark";
  $("#theme-toggle").setAttribute("aria-label", `Switch to ${theme === "light" ? "dark" : "light"} theme`);
}

function toggleTheme() {
  const theme = document.documentElement.dataset.theme === "light" ? "dark" : "light";
  document.documentElement.dataset.theme = theme;
  localStorage.setItem("sentrix-theme", theme);
  updateThemeButton(theme);
}

function setView(view) {
  $$(".view").forEach((node) => node.classList.remove("active-view"));
  $(`#view-${view}`).classList.add("active-view");
  $$(".nav-item").forEach((node) => node.classList.toggle("active", node.dataset.view === view));
  const titles = { dashboard: "How can we protect you today?", analyze: "Analyze a suspicious message safely", intelligence: "Scam intelligence overview", rescue: "Protection does not end after a click" };
  $("#page-title").textContent = titles[view];
  if (view === "intelligence") loadClusters();
}

function setMode(mode) {
  state.mode = mode;
  $$(".mode-tab").forEach((node) => node.classList.toggle("active", node.dataset.mode === mode));
  ["message", "url", "screenshot"].forEach((name) => $(`#${name}-form`).classList.toggle("hidden", name !== mode));
}

function loading(on) { $("#loading").classList.toggle("hidden", !on); }
function showError(message) { const node = $("#error"); node.textContent = message; node.classList.toggle("hidden", !message); }

async function request(path, options) {
  const response = await fetch(path, options);
  const data = await response.json().catch(() => ({}));
  if (!response.ok) { const error = new Error(data.detail || "The analysis could not be completed."); error.status = response.status; throw error; }
  return data;
}

function escapeHtml(value) { return String(value ?? "").replace(/[&<>'"]/g, (char) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", "'": "&#39;", '"': "&quot;" }[char])); }

function renderReport(report, sourceText = "") {
  const riskClass = report.classification === "LOW_RISK" ? "low" : report.classification === "SUSPICIOUS" ? "suspicious" : "";
  const indicators = (report.indicators || []).map((item) => `<div class="indicator"><strong>${escapeHtml(item.label)} <span class="chip">+${item.points}</span></strong><small>${escapeHtml(item.explanation)}</small></div>`).join("");
  const dna = (report.scam_dna || []).map((item) => `<span class="chip">${escapeHtml(item)}</span>`).join("");
  const urls = (report.url_verifications || []).map((item) => `<div class="url-box"><code>${escapeHtml(item.normalized_url)}</code><div class="url-meta"><span>${escapeHtml(item.classification.replaceAll("_", " "))}</span><span>score ${item.score}/100</span><span>domain: ${escapeHtml(item.domain)}</span></div><small>${escapeHtml(item.brand_check?.explanation || "No brand claim supplied.")}</small></div>`).join("");
  const list = (items) => `<ul>${(items || []).map((item) => `<li>${escapeHtml(item)}</li>`).join("")}</ul>`;
  $("#result-panel").className = "panel result-panel";
  $("#result-panel").innerHTML = `<div class="report-header"><div><div class="risk-score">${report.risk_score}<small>/100</small></div><span class="risk-pill ${riskClass}">${escapeHtml(report.classification.replaceAll("_", " "))}</span></div><div><p class="eyebrow">SCAM TYPE</p><strong>${escapeHtml(report.scam_type)}</strong></div></div><div class="result-block"><h4>SCAM DNA</h4>${dna}</div><div class="result-block"><h4>WHY THIS IS SUSPICIOUS</h4>${indicators || "<p class='muted'>No strong rule-based indicators found.</p>"}</div>${urls ? `<div class="result-block"><h4>URL VERIFICATION</h4>${urls}</div>` : ""}<div class="result-block"><h4>POSSIBLE CONSEQUENCES</h4>${list(report.possible_consequences)}</div><div class="result-block"><h4>RECOMMENDED ACTIONS</h4>${list(report.recommended_actions)}</div>${sourceText ? `<div class="result-block"><h4>EDUCATIONAL SIMULATION</h4><p class="muted">See the possible scam journey before taking action.</p><button id="what-if-button" class="primary">Show What-If journey</button></div>` : ""}<p class="tiny">${escapeHtml(report.disclaimer)}</p>`;
  if (sourceText) $("#what-if-button").addEventListener("click", () => runWhatIf(sourceText));
}

async function runWhatIf(sourceText) {
  const button = $("#what-if-button");
  button.disabled = true; button.textContent = "Building simulation…";
  try {
    const data = await request("/api/what-if", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ text: sourceText }) });
    const list = (items) => `<ul>${items.map((item) => `<li>${escapeHtml(item)}</li>`).join("")}</ul>`;
    const block = document.createElement("div"); block.className = "result-block what-if-result";
    block.innerHTML = `<h4>WHAT-IF SCAM JOURNEY</h4>${list(data.journey)}<h4>POTENTIAL CONSEQUENCES</h4>${list(data.consequences)}<p><strong>Safe alternative:</strong> ${escapeHtml(data.safe_alternative)}</p>`;
    button.closest(".result-block").after(block); button.remove();
  } catch (error) { button.disabled = false; button.textContent = "Try again"; showError(error.message); }
}

async function analyzeMessage() {
  const text = $("#message-input").value.trim();
  if (!text) return showError("Paste a message or email first.");
  loading(true); showError("");
  try { renderReport(await request("/api/analyze/text", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ text }) }), text); } catch (error) { showError(error.message); } finally { loading(false); }
}

async function analyzeUrl() {
  const url = $("#url-input").value.trim();
  if (!url) return showError("Enter a URL first.");
  loading(true); showError("");
  try {
    const result = await request("/api/analyze/url", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ url, claimed_brand: $("#brand-input").value.trim() || null, context: $("#url-context").value.trim() || null }) });
    renderReport({ ...result, input_type: "url", risk_score: result.score, scam_type: "URL verification", scam_dna: result.brand_check?.status === "mismatch" ? ["Brand impersonation"] : [], indicators: result.indicators, possible_consequences: ["The destination could collect credentials or payment information.", "A trusted brand identity could be misused."], recommended_actions: ["Do not open the link to test it.", "Verify through the official app or manually typed website."], disclaimer: result.caveat }, `${$("#url-context").value.trim()} ${url}`.trim());
  } catch (error) { showError(error.message); } finally { loading(false); }
}

async function analyzeScreenshot() {
  const file = $("#screenshot-input").files[0];
  const fallbackText = $("#screenshot-text").value.trim();
  if (!file && !fallbackText) return showError("Choose an image or enter fallback text first.");
  const body = new FormData(); body.append("file", file); loading(true); showError("");
  try {
    if (file) {
      try { renderReport(await request("/api/analyze/screenshot", { method: "POST", body }), fallbackText); }
      catch (error) {
        if (error.status !== 503 || !fallbackText) throw error;
        renderReport(await request("/api/analyze/text", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ text: fallbackText }) }), fallbackText);
      }
    } else {
      renderReport(await request("/api/analyze/text", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ text: fallbackText }) }), fallbackText);
    }
  } catch (error) { showError(error.message); } finally { loading(false); }
}

async function loadClusters() {
  const data = await request("/api/intelligence/overview");
  $("#clusters").innerHTML = data.clusters.map((cluster) => `<article class="cluster"><p class="eyebrow">POTENTIAL CLUSTER</p><h3>${escapeHtml(cluster.name)}</h3><div class="cluster-count">${cluster.reports}<small> reports</small></div><div class="cluster-signals">${cluster.signals.map((signal) => `<span class="chip">${escapeHtml(signal)}</span>`).join("")}</div></article>`).join("") + `<p class="tiny">${escapeHtml(data.note)}</p>`;
}

async function loadRescue(incident) {
  const data = await request("/api/rescue/guide", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ incident }) });
  $("#rescue-result").classList.remove("hidden");
  $("#rescue-result").innerHTML = `<h3>Immediate checklist</h3><ol>${data.actions.map((action) => `<li>${escapeHtml(action)}</li>`).join("")}</ol><div class="help-box"><strong>India cybercrime helpline: ${escapeHtml(data.helpline)}</strong><br/><a href="${escapeHtml(data.portal)}" target="_blank">Open the National Cyber Crime Reporting Portal ↗</a></div><p class="tiny">${escapeHtml(data.disclaimer)}</p>`;
}

$$('[data-view]').forEach((node) => node.addEventListener("click", () => setView(node.dataset.view)));
$$('[data-go]').forEach((node) => node.addEventListener("click", () => { setView(node.dataset.go); if (node.dataset.mode) setMode(node.dataset.mode); }));
$$('.mode-tab').forEach((node) => node.addEventListener("click", () => setMode(node.dataset.mode)));
$("#analyze-message").addEventListener("click", analyzeMessage); $("#analyze-url").addEventListener("click", analyzeUrl); $("#analyze-screenshot").addEventListener("click", analyzeScreenshot);
$$('[data-incident]').forEach((node) => node.addEventListener("click", () => loadRescue(node.dataset.incident)));
$("#theme-toggle").addEventListener("click", toggleTheme);
initializeTheme();
setMode("message");
