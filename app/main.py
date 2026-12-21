from contextlib import asynccontextmanager
from pathlib import Path
from uuid import uuid4

from fastapi import FastAPI, File, HTTPException, UploadFile
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles

from app.config import settings
from app.database import initialize_database, list_analyses, save_analysis
from app.schemas import AnalysisResponse, AnalyzeTextRequest, AnalyzeUrlRequest, RescueRequest, InputType
from app.services.rescue import get_rescue_guide
from app.services.text_analyzer import analyze_text_rules, extract_urls
from app.services.url_analyzer import verify_url


@asynccontextmanager
async def lifespan(_: FastAPI):
    initialize_database()
    yield


app = FastAPI(
    title=settings.app_name,
    version="1.0.0",
    description="SENTRIX AI digital self-defense service.",
    docs_url=None,
    redoc_url=None,
    openapi_url=None,
    lifespan=lifespan,
)
app.add_middleware(CORSMiddleware, allow_origins=settings.origins, allow_credentials=True, allow_methods=["*"], allow_headers=["*"])
STATIC_DIR = Path(__file__).parent / "static"
app.mount("/static", StaticFiles(directory=STATIC_DIR), name="static")


def _classification(score: int) -> str:
    return "CRITICAL_RISK" if score >= 80 else "HIGH_RISK" if score >= 60 else "SUSPICIOUS" if score >= 30 else "LOW_RISK"


def _consequences(indicators):
    consequences = []
    codes = {indicator.code for indicator in indicators}
    if "CREDENTIAL_REQUEST" in codes: consequences.append("Credential or identity information could be exposed.")
    if "REWARD_BAIT" in codes: consequences.append("The recipient could be redirected to a payment or data-collection scam.")
    if "IMPERSONATION" in codes or "BRAND_MISMATCH" in codes: consequences.append("A trusted brand identity may be used to obtain compliance.")
    return consequences or ["The communication may be unsafe; verify it through an independent official channel."]


def _actions(score: int):
    actions = ["Do not click links or share OTPs, passwords, UPI PINs, or card details.", "Verify independently using the official app or a manually typed website address."]
    if score >= 60: actions.append("Report the message and preserve screenshots, sender details, and URLs.")
    return actions


async def _analyze(text: str, input_type: InputType) -> AnalysisResponse:
    indicators, dna, scam_type = analyze_text_rules(text)
    urls = extract_urls(text)
    verifications = [await verify_url(url, context=text) for url in urls]
    score = sum(item.points for item in indicators)
    for verification in verifications:
        score += min(45, verification.score // 2)
        indicators.extend(verification.indicators)
    score = min(100, score)
    if any(item.code == "BRAND_MISMATCH" for item in indicators): dna.append("Brand impersonation")
    report = AnalysisResponse(request_id=str(uuid4()), input_type=input_type, risk_score=score, classification=_classification(score), scam_type=scam_type, indicators=indicators, scam_dna=sorted(set(dna)), extracted_urls=urls, url_verifications=verifications, possible_consequences=_consequences(indicators), recommended_actions=_actions(score), disclaimer="Prototype analysis is advisory. A URL with no known threat listing is not guaranteed to be safe.")
    save_analysis(report.model_dump(mode="json"))
    return report


@app.get("/health")
async def health():
    return {"status": "ok", "service": settings.app_name, "version": "1.0.0"}


@app.post("/api/analyze/text", response_model=AnalysisResponse)
async def analyze_text(request: AnalyzeTextRequest):
    return await _analyze(request.text, InputType.text)


@app.post("/api/analyze/url", response_model=dict)
async def analyze_url(request: AnalyzeUrlRequest):
    result = (await verify_url(str(request.url), request.context, request.claimed_brand)).model_dump(mode="json")
    request_id = str(uuid4())
    result["request_id"] = request_id
    save_analysis({"request_id": request_id, "input_type": "url", "classification": result["classification"], "risk_score": result["score"], "scam_type": "URL verification", "report_json": result})
    return result


@app.post("/api/analyze/screenshot", response_model=AnalysisResponse)
async def analyze_screenshot(file: UploadFile = File(...)):
    if not file.content_type or not file.content_type.startswith("image/"):
        raise HTTPException(status_code=415, detail="Upload an image file.")
    data = await file.read()
    if len(data) > 8 * 1024 * 1024:
        raise HTTPException(status_code=413, detail="Image must be 8 MB or smaller.")
    try:
        from PIL import Image
        import io
        import pytesseract
        possible_tesseract = Path(r"C:\Program Files\Tesseract-OCR\tesseract.exe")
        if possible_tesseract.exists():
            pytesseract.pytesseract.tesseract_cmd = str(possible_tesseract)
        text = pytesseract.image_to_string(Image.open(io.BytesIO(data)))
    except Exception as exc:
        raise HTTPException(status_code=503, detail="OCR is unavailable. Install Tesseract and its language data.") from exc
    if len(text.strip()) < 3:
        raise HTTPException(status_code=422, detail="No readable text was found in the image.")
    return await _analyze(text, InputType.screenshot)


@app.post("/api/rescue/guide")
async def rescue_guide(request: RescueRequest):
    return get_rescue_guide(request.incident)


@app.post("/api/what-if")
async def what_if(request: AnalyzeTextRequest):
    indicators, dna, scam_type = analyze_text_rules(request.text)
    lower = request.text.lower()
    if "electricity" in lower or "bill" in lower:
        journey = ["Fake bill or disconnection warning", "User is pushed to a payment link", "Fake payment page requests details", "Sensitive information may be exposed", "Potential financial loss or account takeover"]
    elif "job" in lower or "recruit" in lower:
        journey = ["Fake recruiter promises an opportunity", "User is asked for a fee or identity documents", "Payment or documents are collected", "The recruiter disappears", "Potential financial or identity fraud"]
    else:
        journey = ["Suspicious message creates pressure", "User follows the embedded instruction", "A fake login or payment page may appear", "Credentials or payment details may be requested", "Potential account takeover or financial loss"]
    return {"scam_type": scam_type, "scam_dna": sorted(set(dna)), "journey": journey, "consequences": ["Credential theft", "Financial fraud", "Unauthorized account access"], "safe_alternative": "Verify independently through the official app, website, or phone number printed on a trusted statement. This is an educational simulation and does not execute an attack."}


@app.get("/api/intelligence/overview")
async def intelligence_overview():
    return {"clusters": [{"name": "Bank KYC messages", "reports": 30, "signals": ["repeated urgency", "brand impersonation", "credential request"]}, {"name": "Electricity disconnection scams", "reports": 25, "signals": ["payment pressure", "short deadline", "fake bill link"]}, {"name": "Recruitment fee scams", "reports": 20, "signals": ["job promise", "upfront fee", "identity document request"]}, {"name": "Investment fraud messages", "reports": 25, "signals": ["guaranteed return", "social proof", "payment request"]}], "note": "Prototype examples represent potential scam clusters and require verification before being treated as confirmed campaigns."}


@app.get("/api/history")
async def analysis_history(limit: int = 20):
    return {"items": list_analyses(max(1, min(limit, 100)))}


@app.get("/", include_in_schema=False)
async def frontend():
    return FileResponse(STATIC_DIR / "index.html")

