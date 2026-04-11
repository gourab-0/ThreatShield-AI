import httpx
import os
from typing import Dict

VT_BASE_URL = "https://www.virustotal.com/api/v3"

async def scan(target: str) -> Dict:
    headers = {
        "x-apikey": os.getenv("VIRUSTOTAL_API_KEY", "")
    }

    import re
    is_ip = re.match(r"^\d{1,3}(\.\d{1,3}){3}$", target)
    if is_ip:
        url = f"{VT_BASE_URL}/ip_addresses/{target}"
    else:
        clean_target = target.replace("http://", "").replace("https://", "").split("/")[0]
        url = f"{VT_BASE_URL}/domains/{clean_target}"

    async with httpx.AsyncClient(timeout=10.0) as client:
        response = await client.get(url, headers=headers)
        response.raise_for_status()
        data = response.json()

    attributes = data.get("data", {}).get("attributes", {})
    stats = attributes.get("last_analysis_stats", {})
    results = attributes.get("last_analysis_results", {})
    
    file_hashes = []
    for h in ["sha256", "sha1", "md5"]:
        if attributes.get(h):
            file_hashes.append(attributes.get(h))

    return {
        "provider": "virustotal",
        "stats": stats,
        "results": results,
        "file_hashes": file_hashes
    }
async def scan_file_hash(sha256: str) -> Dict:
    headers = {
        "x-apikey": os.getenv("VIRUSTOTAL_API_KEY", "")
    }
    url = f"{VT_BASE_URL}/files/{sha256}"
    
    async with httpx.AsyncClient(timeout=10.0) as client:
        response = await client.get(url, headers=headers)
        if response.status_code == 404:
            return {"provider": "virustotal", "not_found": True}
        response.raise_for_status()
        data = response.json()

    attributes = data.get("data", {}).get("attributes", {})
    return {
        "provider": "virustotal",
        "stats": attributes.get("last_analysis_stats", {}),
        "results": attributes.get("last_analysis_results", {}),
        "type": attributes.get("type_description"),
        "size": attributes.get("size")
    }
