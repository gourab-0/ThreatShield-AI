import httpx
import os
from typing import Dict
from urllib.parse import quote, urlparse

BASE_URL = "https://ipqualityscore.com/api/json"

def _normalize_url_or_domain(value: str) -> str:
    raw = (value or "").strip()
    if not raw:
        return ""
    parsed = urlparse(raw)
    if parsed.scheme in {"http", "https"}:
        return raw
    host = raw.split("/", 1)[0]
    return f"http://{host}"


async def _scan(path_kind: str, target: str, params: dict) -> dict:
    if not target:
        raise ValueError("No target provided")

    api_key = os.getenv("IPQUALITYSCORE_API_KEY", "")
    encoded_target = quote(target, safe="")
    url = f"{BASE_URL}/{path_kind}/{api_key}/{encoded_target}"

    async with httpx.AsyncClient(timeout=10.0) as client:
        response = await client.get(url, params=params)
        response.raise_for_status()
        data = response.json()

    return {
        "provider": "ipqualityscore",
        "success": data.get("success"),
        "risk_score": data.get("risk_score", 0),
        "is_proxy": data.get("proxy"),
        "is_vpn": data.get("vpn"),
        "is_tor": data.get("tor"),
        "is_crawler": data.get("is_crawler"),
        "fraud_score": data.get("fraud_score", 0),
        "country": data.get("country_code"),
        "asn": data.get("ASN"),
        "organization": data.get("organization"),
        "raw": data,
    }


async def scan_ip(target: str) -> dict:
    return await _scan(
        "ip",
        target,
        {
            "strictness": 1,
            "allow_public_access_points": "true",
            "lighter_penalties": "false",
        },
    )


async def scan_url_or_domain(target: str) -> dict:
    normalized = _normalize_url_or_domain(target)
    return await _scan(
        "url",
        normalized,
        {
            "strictness": 1,
            "fast": "true",
        },
    )


async def scan(target: str) -> dict:
    # Backward-compatible default route for existing callers.
    return await scan_ip(target)
