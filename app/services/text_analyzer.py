import re
from urllib.parse import urlparse

from app.schemas import Indicator

URL_RE = re.compile(r"https?://[^\s<>()\[\]\"']+", re.I)


def extract_urls(text: str) -> list[str]:
    return [match.rstrip(".,;:!?)]}") for match in URL_RE.findall(text)]


def analyze_text_rules(text: str) -> tuple[list[Indicator], list[str], str]:
    lower = text.lower()
    indicators: list[Indicator] = []
    dna: list[str] = []
    if re.search(r"urgent|immediately|within \d+ (minutes?|hours?)|act now|last warning", lower):
        indicators.append(Indicator(code="URGENCY", label="Artificial urgency", explanation="The message pressures the recipient to act before verifying it.", points=15)); dna.append("Urgency")
    if re.search(r"blocked|suspended|legal action|penalty|disconnected|account will be closed", lower):
        indicators.append(Indicator(code="THREAT", label="Threat or fear appeal", explanation="The message uses a negative consequence to influence the recipient.", points=15)); dna.append("Fear")
    if re.search(r"otp|one[- ]time password|upi pin|password|cvv|card number|kyc", lower):
        indicators.append(Indicator(code="CREDENTIAL_REQUEST", label="Sensitive information request", explanation="The message asks for credentials, payment secrets, or identity information.", points=25)); dna.append("Credential harvesting")
    if re.search(r"won|winner|cashback|reward|prize|investment profit|double your money", lower):
        indicators.append(Indicator(code="REWARD_BAIT", label="Reward or greed bait", explanation="The message offers an unrealistic reward or financial gain.", points=15)); dna.append("Greed")
    if re.search(r"bank|sbi|hdfc|icici|paytm|phonepe|government|police|income tax|amazon|flipkart", lower):
        indicators.append(Indicator(code="IMPERSONATION", label="Authority or brand impersonation", explanation="The message invokes a trusted organization to gain compliance.", points=15)); dna.append("Authority")
    if not dna:
        dna.append("No strong manipulation pattern detected")
    scam_type = "KYC / credential phishing" if any(i.code == "CREDENTIAL_REQUEST" for i in indicators) else "Prize or investment scam" if any(i.code == "REWARD_BAIT" for i in indicators) else "Suspicious communication"
    return indicators, sorted(set(dna)), scam_type

