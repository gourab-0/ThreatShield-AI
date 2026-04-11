import httpx
import os
from typing import Dict, Optional

ANTIDEO_BASE_URL = "https://check.antideo.com"

async def scan(email: str) -> Dict:
    """
    Checks email for disposability and reputation using Antideo.
    """
    api_key = os.getenv("ANTIDEO_API_KEY", "")
    
    # Extract domain for domain-level check
    domain = email.split('@')[-1] if '@' in email else email
    
    async with httpx.AsyncClient(timeout=10.0) as client:
        # 1. Check specific email
        email_url = f"{ANTIDEO_BASE_URL}/mail/{email}"
        params = {"apitoken": api_key} if api_key else {}
        
        email_resp = await client.get(email_url, params=params)
        email_data = email_resp.json() if email_resp.status_code == 200 else {}
        
        # 2. Check domain blacklisting (optional but helpful)
        domain_url = f"{ANTIDEO_BASE_URL}/?ip={domain}"
        domain_resp = await client.get(domain_url, params=params)
        domain_data = domain_resp.json() if domain_resp.status_code == 200 else {}

    return {
        "provider": "antideo",
        "email_data": email_data,
        "domain_data": domain_data,
        "is_disposable": email_data.get("disposable", False),
        "is_blacklisted": email_data.get("blacklisted", False),
        "spam_score": email_data.get("spam_score", 0)
    }
