import httpx
import os
from typing import Dict

HUNTER_BASE_URL = "https://api.hunter.io/v2/email-verifier"

async def scan(email: str) -> Dict:
    """
    Verifies email deliverability and score using Hunter.io.
    """
    api_key = os.getenv("HUNTER_API_KEY", "")
    if not api_key:
        return {"provider": "hunter", "error": "Missing API key"}

    params = {
        "email": email,
        "api_key": api_key
    }

    async with httpx.AsyncClient(timeout=10.0) as client:
        response = await client.get(HUNTER_BASE_URL, params=params)
        if response.status_code != 200:
            return {"provider": "hunter", "status": response.status_code, "data": {}}
        
        data = response.json().get("data", {})

    return {
        "provider": "hunter",
        "result": data.get("result"), # deliverable, risky, undeliverable
        "score": data.get("score", 0),
        "disposable": data.get("disposable", False),
        "webmail": data.get("webmail", False),
        "mx_records": data.get("mx_records", False)
    }
