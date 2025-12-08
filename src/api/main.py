from fastapi import FastAPI
from pydantic import BaseModel

class DetectRequest(BaseModel):
    url: str

class DetectResponse(BaseModel):
    attack_type: str
    severity: str
    risk_score: float
    confidence: float

app = FastAPI()

@app.get("/health")
def health_check():
    return {"status": "ok"}

@app.post("/detect", response_model=DetectResponse)
def detect(req: DetectRequest):
    url = req.url.lower()
    if "login" in url or "bank" in url:
        return DetectResponse(
            attack_type="phishing",
            severity="high",
            risk_score=85.0,
            confidence=0.9
        )
    else:
        return DetectResponse(
            attack_type="benign",
            severity="low",
            risk_score=15.0,
            confidence=0.7
        )
