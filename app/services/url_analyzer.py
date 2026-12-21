import base64
import ipaddress
import re
from urllib.parse import parse_qs, unquote, urlparse

import httpx

from app.config import settings
from app.schemas import Indicator, ThreatIntelResult, UrlVerification

KNOWN_BRANDS = {
    "sbi": {"sbi.co.in", "onlinesbi.sbi"},
    "hdfc": {"hdfcbank.com"},
    "icici": {"icicibank.com"},
    "paytm": {"paytm.com", "paytm.in"},
    "phonepe": {"phonepe.com"},
    "amazon": {"amazon.in", "amazon.com"},
    "flipkart": {"flipkart.com"},
    "irctc": {"irctc.co.in"},
}


def _registrable_domain(host: str) -> str:
    parts = host.lower().strip(".").split(".")
    if len(parts) <= 2:
        return ".".join(parts)
    # Good enough for the prototype; replace with Public Suffix List handling in production.
    return ".".join(parts[-2:])


def _brand_check(domain: str, claimed_brand: str | None) -> dict:
    if not claimed_brand:
        return {"status": "not_requested", "claimed_brand": None, "official_domains": []}
    key = claimed_brand.lower().strip()
    official = sorted(KNOWN_BRANDS.get(key, set()))
    registrable = _registrable_domain(domain)
    exact = registrable in official
    return {
        "status": "match" if exact else "mismatch" if official else "unknown_brand",
        "claimed_brand": claimed_brand,
        "official_domains": official,
        "observed_domain": registrable,
        "explanation": (
            "The domain matches a configured official domain."
            if exact else "The claimed brand and destination domain do not match."
            if official else "No official domain is configured for this brand."
        ),
    }


def _inspect_structure(parsed) -> list[Indicator]:
    host = (parsed.hostname or "").lower()
    raw = parsed.geturl()
    indicators: list[Indicator] = []
    try:
        ipaddress.ip_address(host)
        indicators.append(Indicator(code="IP_HOST", label="IP address host", explanation="The URL uses an IP address instead of a recognizable domain.", points=20))
    except ValueError:
        pass
    if parsed.scheme != "https":
        indicators.append(Indicator(code="NO_HTTPS", label="No HTTPS", explanation="The URL does not use encrypted HTTPS transport.", points=10))
    if len(raw) > 180:
        indicators.append(Indicator(code="LONG_URL", label="Unusually long URL", explanation="Long URLs can hide tracking, redirects, or encoded destinations.", points=8))
    if host.count(".") >= 3:
        indicators.append(Indicator(code="MANY_SUBDOMAINS", label="Many subdomains", explanation="Multiple subdomains can obscure the actual registrable domain.", points=8))
    if "@" in parsed.netloc:
        indicators.append(Indicator(code="AT_SYMBOL", label="Embedded user information", explanation="An @ symbol can make a destination appear to be a trusted host.", points=15))
    decoded = unquote(raw).lower()
    if any(token in decoded for token in ("login", "verify", "kyc", "otp", "password", "wallet", "upi")):
        indicators.append(Indicator(code="SENSITIVE_PATH", label="Sensitive action in URL", explanation="The path suggests login, verification, payment, or credential collection.", points=12))
    if re.search(r"xn--|%[0-9a-f]{2}", raw, re.I):
        indicators.append(Indicator(code="ENCODED_HOST_OR_PATH", label="Encoded URL content", explanation="Encoded or internationalized content deserves additional scrutiny.", points=8))
    return indicators


async def _check_web_risk(url: str) -> ThreatIntelResult:
    if not settings.google_web_risk_api_key:
        return ThreatIntelResult(provider="google_web_risk", status="not_configured", detail="Set GOOGLE_WEB_RISK_API_KEY to enable this check.")
    endpoint = "https://webrisk.googleapis.com/v1/uris:search"
    params = {"key": settings.google_web_risk_api_key, "uri": url, "threatTypes": "MALWARE, SOCIAL_ENGINEERING, UNWANTED_SOFTWARE"}
    try:
        async with httpx.AsyncClient(timeout=settings.request_timeout_seconds) as client:
            response = await client.get(endpoint, params=params)
        if response.status_code == 200:
            data = response.json()
            matched = bool(data.get("threat"))
            return ThreatIntelResult(provider="google_web_risk", status="matched" if matched else "clear", malicious=matched, detail=str(data.get("threat", "No listed threat found.")))
        return ThreatIntelResult(provider="google_web_risk", status="error", detail=f"Provider returned HTTP {response.status_code}.")
    except httpx.HTTPError as exc:
        return ThreatIntelResult(provider="google_web_risk", status="error", detail=f"Provider unavailable: {exc.__class__.__name__}.")


async def _check_virustotal(url: str) -> ThreatIntelResult:
    if not settings.virustotal_api_key:
        return ThreatIntelResult(provider="virustotal", status="not_configured", detail="Set VIRUSTOTAL_API_KEY to enable this check.")
    encoded = base64.urlsafe_b64encode(url.encode()).decode().strip("=")
    endpoint = f"https://www.virustotal.com/api/v3/urls/{encoded}"
    try:
        async with httpx.AsyncClient(timeout=settings.request_timeout_seconds) as client:
            response = await client.get(endpoint, headers={"x-apikey": settings.virustotal_api_key})
        if response.status_code == 200:
            stats = response.json().get("data", {}).get("attributes", {}).get("last_analysis_stats", {})
            malicious = (stats.get("malicious", 0) + stats.get("suspicious", 0)) > 0
            return ThreatIntelResult(provider="virustotal", status="matched" if malicious else "clear", malicious=malicious, detail=f"Analysis stats: {stats}")
        return ThreatIntelResult(provider="virustotal", status="error", detail=f"Provider returned HTTP {response.status_code}.")
    except httpx.HTTPError as exc:
        return ThreatIntelResult(provider="virustotal", status="error", detail=f"Provider unavailable: {exc.__class__.__name__}.")


async def verify_url(url: str, context: str | None = None, claimed_brand: str | None = None) -> UrlVerification:
    parsed = urlparse(str(url).strip())
    indicators = _inspect_structure(parsed)
    brand_check = _brand_check(parsed.hostname or "", claimed_brand)
    if brand_check["status"] == "mismatch":
        indicators.append(Indicator(code="BRAND_MISMATCH", label="Brand/domain mismatch", explanation=brand_check["explanation"], points=25))
    intel = await __import__("asyncio").gather(_check_web_risk(str(url)), _check_virustotal(str(url)))
    score = sum(i.points for i in indicators)
    for result in intel:
        if result.malicious is True:
            score += 40
    score = min(100, score)
    classification = "CRITICAL_RISK" if score >= 80 else "HIGH_RISK" if score >= 60 else "SUSPICIOUS" if score >= 30 else "LOW_RISK"
    return UrlVerification(normalized_url=str(url), domain=parsed.hostname or "", scheme=parsed.scheme, indicators=indicators, threat_intelligence=intel, brand_check=brand_check, score=score, classification=classification, caveat="No known listing does not prove a URL is safe. Do not open suspicious links to test them.")

