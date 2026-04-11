import httpx
import os
from typing import Dict

HYBRID_ANALYSIS_API_URL = "https://www.hybrid-analysis.com/api/v2"

async def scan(sha256_hash: str) -> Dict:
    """
    Looks up file hash in Hybrid Analysis sandbox database.
    """
    api_key = os.getenv("HYBRID_ANALYSIS_API_KEY", "")
    if not api_key:
        return {"provider": "hybrid_analysis", "error": "Missing API key"}

    headers = {
        "api-key": api_key,
        "user-agent": "Falcon Sandbox"
    }

    url = f"{HYBRID_ANALYSIS_API_URL}/search/hash"
    data = {"hash": sha256_hash}

    async with httpx.AsyncClient(timeout=10.0) as client:
        # Note: Hybrid Analysis hash search uses POST
        response = await client.post(url, data=data, headers=headers)
        
        if response.status_code == 404:
            return {"provider": "hybrid_analysis", "not_found": True}
        
        if response.status_code != 200:
            return {"provider": "hybrid_analysis", "error": f"HTTP {response.status_code}"}

        results = response.json()
        if not results:
            return {"provider": "hybrid_analysis", "not_found": True}
        
        # Take the most recent/relevant report
        report = results[0]

    return {
        "provider": "hybrid_analysis",
        "found": True,
        "verdict": report.get("verdict"),
        "threat_score": report.get("threat_score"),
        "malware_family": report.get("vx_family"),
        "av_detection": report.get("av_detect")
    }
