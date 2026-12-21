from enum import Enum
from pydantic import BaseModel, Field, HttpUrl


class InputType(str, Enum):
    text = "text"
    url = "url"
    screenshot = "screenshot"


class AnalyzeTextRequest(BaseModel):
    text: str = Field(min_length=3, max_length=20_000)


class AnalyzeUrlRequest(BaseModel):
    url: HttpUrl
    context: str | None = Field(default=None, max_length=20_000)
    claimed_brand: str | None = Field(default=None, max_length=120)


class RescueRequest(BaseModel):
    incident: str = Field(min_length=2, max_length=80)


class Indicator(BaseModel):
    code: str
    label: str
    explanation: str
    points: int = 0


class ThreatIntelResult(BaseModel):
    provider: str
    status: str
    malicious: bool | None = None
    detail: str


class UrlVerification(BaseModel):
    normalized_url: str
    domain: str
    scheme: str
    indicators: list[Indicator]
    threat_intelligence: list[ThreatIntelResult]
    brand_check: dict
    score: int
    classification: str
    caveat: str


class AnalysisResponse(BaseModel):
    request_id: str
    input_type: InputType
    risk_score: int
    classification: str
    scam_type: str
    indicators: list[Indicator]
    scam_dna: list[str]
    extracted_urls: list[str]
    url_verifications: list[UrlVerification]
    possible_consequences: list[str]
    recommended_actions: list[str]
    disclaimer: str

