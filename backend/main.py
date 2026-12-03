import os
import re
from pathlib import Path
from typing import List, Dict, Any
from dotenv import load_dotenv

# Load .env BEFORE importing remediate so GEMINI_API_KEY is available
load_dotenv()

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel
from ml_engine.predictor import VulnerabilityTriagePredictor
from backend.routes import remediate

app = FastAPI(title="SecurePipeline AI")

# Allow your React frontend to talk to this backend
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)

predictor = VulnerabilityTriagePredictor()
app.include_router(remediate.router)


class ScanRequest(BaseModel):
    code_text: str
    file_path: str = "src/app.py"


def run_builtin_scanner(code_text: str, file_path: str) -> List[Dict[str, Any]]:
    """Lightweight pattern scanner for hardcoded secrets & unsafe code."""
    rules = [
        {
            "rule_id": "SEC-001",
            "pattern": r"""['"](AKIA[0-9A-Z]{16}|ghp_[A-Za-z0-9]{20,}|sk_[a-zA-Z0-9_]{16,}|[A-Za-z0-9_\-]{12,})['"]""",
            "severity": "HIGH",
            "scanner_confidence": "HIGH",
            "message": "Potential hardcoded secret or API key detected.",
        },
        {
            "rule_id": "SQL-002",
            "pattern": r"""(SELECT|INSERT|UPDATE|DELETE).*(\+|f['"])""",
            "severity": "CRITICAL",
            "scanner_confidence": "HIGH",
            "message": "Possible SQL injection via string concatenation.",
        },
        {
            "rule_id": "EXEC-003",
            "pattern": r"""\b(eval|exec)\s*\(""",
            "severity": "HIGH",
            "scanner_confidence": "MEDIUM",
            "message": "Dangerous dynamic code execution detected.",
        },
    ]

    raw_findings = []
    lines = code_text.splitlines()
    for idx, line in enumerate(lines, start=1):
        for rule in rules:
            match = re.search(rule["pattern"], line, re.IGNORECASE)
            if match:
                snippet = "\n".join(lines[max(0, idx - 2) : min(len(lines), idx + 2)])
                raw_findings.append(
                    {
                        "rule_id": rule["rule_id"],
                        "file_path": f"{file_path}:{idx}",
                        "matched_string": match.group(0).strip("'\""),
                        "code_snippet": snippet,
                        "severity": rule["severity"],
                        "scanner_confidence": rule["scanner_confidence"],
                        "message": rule["message"],
                    }
                )
    return raw_findings


@app.post("/api/scan")
def scan_code(req: ScanRequest):
    raw_findings = run_builtin_scanner(req.code_text, req.file_path)
    scored_findings = [predictor.score_finding(f) for f in raw_findings]
    # Sort highest AI Confidence Score to the top
    scored_findings.sort(key=lambda x: x["ai_confidence_score"], reverse=True)
    return {"findings": scored_findings}