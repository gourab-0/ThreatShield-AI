import httpx
import os
from typing import Dict

async def scan(ip: str) -> dict:
    if not ip:
        raise ValueError("No IP provided")

    api_key = os.getenv("IPHUB_API_KEY", "")
    if not api_key:
        raise ValueError("IPHub API key not configured")

    url = f"http://v2.api.iphub.info/ip/{ip}"
    headers = {
        "X-Key": api_key
    }

    async with httpx.AsyncClient(timeout=10.0) as client:
        response = await client.get(url, headers=headers)
        response.raise_for_status()
        data = response.json()

    return {
        "provider": "iphub",
        "country": data.get("countryName"),
        "isp": data.get("isp"),
        "block": data.get("block"),
        "asn": data.get("asn"),
    }
