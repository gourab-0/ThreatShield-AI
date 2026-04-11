import httpx
import os
from typing import Dict

ABUSEIPDB_URL = "https://api.abuseipdb.com/api/v2/check"

async def scan(ip: str) -> Dict:
    if not ip:
        raise ValueError("No IP provided")
    
    headers = {
        "Key": os.getenv("ABUSEIPDB_API_KEY", ""),
        "Accept": "application/json"
    }

    params = {
        "ipAddress": ip,
        "maxAgeInDays": 90,
        "verbose": ""
    }

    async with httpx.AsyncClient(timeout=10.0) as client:
        response = await client.get(ABUSEIPDB_URL, headers=headers, params=params)
        response.raise_for_status()
        data = response.json().get("data", {})

    return {
        "provider": "abuseipdb",
        "abuseConfidenceScore": data.get("abuseConfidenceScore"),
        "countryCode": data.get("countryCode"),
        "usageType": data.get("usageType"),
        "isp": data.get("isp"),
        "domain": data.get("domain"),
        "totalReports": data.get("totalReports"),
        "lastReportedAt": data.get("lastReportedAt")
    }
