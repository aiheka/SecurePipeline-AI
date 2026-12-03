import os
from fastapi import APIRouter, HTTPException
from pydantic import BaseModel
from google import genai

router = APIRouter()
client = genai.Client(api_key=os.environ.get("GEMINI_API_KEY"))

class PatchRequest(BaseModel):
    rule_id: str
    file_path: str
    code_snippet: str
    vulnerability_description: str

@router.post("/api/remediate")
async def generate_patch(req: PatchRequest):
    prompt = f"""You are an AppSec engineer. Fix the security vulnerability below.
Rule: {req.rule_id}
File: {req.file_path}
Issue: {req.vulnerability_description}

Vulnerable Code:
{req.code_snippet}

Return ONLY:
1. A brief 2-sentence explanation of the fix.
2. The secure, drop-in replacement code block (use environment variables for hardcoded secrets)."""

    try:
        response = client.models.generate_content(
            model="gemini-3.5-flash-lite",
            contents=prompt,
            )
        return {"patch_suggestion": response.text}
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))