import httpx
import os
from typing import Dict
from urllib.parse import urlparse


def _build_gsb_urls(target: str) -> list[dict]:
    t = (target or "").strip()
    if not t:
        return []

    parsed = urlparse(t)
    if parsed.scheme in {"http", "https"}:
        return [{"url": t}]

    host = t.split("/", 1)[0]
    return [{"url": f"http://{host}"}, {"url": f"https://{host}"}]

GSB_URL = "https://safebrowsing.googleapis.com/v4/threatMatches:find"

async def scan(target: str) -> dict:
    threat_entries = _build_gsb_urls(target)
    if not threat_entries:
        raise ValueError("No target provided")

    payload = {
        "client": {
            "clientId": "ReconXplorer",
            "clientVersion": "1.0"
        },
        "threatInfo": {
            "threatTypes": [
                "MALWARE",
                "SOCIAL_ENGINEERING",
                "UNWANTED_SOFTWARE",
                "POTENTIALLY_HARMFUL_APPLICATION"
            ],
            "platformTypes": ["ANY_PLATFORM"],
            "threatEntryTypes": ["URL"],
            "threatEntries": threat_entries
        }
    }

    api_key = os.getenv("GOOGLE_SAFE_BROWSING_API_KEY", "")
    async with httpx.AsyncClient(timeout=10.0) as client:
        response = await client.post(f"{GSB_URL}?key={api_key}", json=payload)
        response.raise_for_status()
        data = response.json()

    return {
        "provider": "google_safe_browsing",
        "matches": data.get("matches", []),
        "hit": bool(data.get("matches")),
        "raw": data,
    }
