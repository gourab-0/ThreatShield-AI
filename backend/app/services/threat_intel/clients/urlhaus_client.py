import httpx
from typing import Dict
from urllib.parse import urlparse

URLHAUS_API = "https://urlhaus-api.abuse.ch/v1/host/"


def _normalize_host(value: str) -> str:
    raw = (value or "").strip()
    if not raw:
        return ""
    parsed = urlparse(raw if "://" in raw else f"//{raw}", scheme="")
    return (parsed.hostname or raw.split("/", 1)[0]).strip()

async def scan(host: str) -> Dict:
    normalized_host = _normalize_host(host)
    if not normalized_host:
        raise ValueError("No host provided")

    async with httpx.AsyncClient(timeout=10.0) as client:
        response = await client.post(URLHAUS_API, data={"host": normalized_host})
        response.raise_for_status()
        data = response.json()

    return {
        "provider": "urlhaus",
        "query_status": data.get("query_status"),
        "urls": data.get("urls", [])
    }
