import os
import json
import asyncio
import logging
from typing import Dict
from google import genai
import groq
from dotenv import load_dotenv

# Ensure environment variables are loaded
load_dotenv()

logger = logging.getLogger("threatshield.orchestrator")

ORCHESTRATOR_SYSTEM_PROMPT = """
Role: You are the brain of ThreatShield AI, an advanced threat intelligence orchestrator.
Your goal is to analyze user-provided indicators (IPs, URLs, Domains, Emails, or File Hashes)
and determine the most efficient scan path using a specific set of APIs.

Logic Framework — categorize APIs into two tiers:
  Tier 1 (Primary / Unique): Used for the initial specialized search.
  Tier 2 (Verification / Fallback): Used to confirm Tier 1 findings or take over if Tier 1 is rate-limited.

Execution Rules:
  For URL indicators:
    Primary: URLhaus (checks if link is actively hosting malware right now)
    Fallback: Google Safe Browsing (domain-level blacklist) or VirusTotal (multi-engine consensus)

  For IP Address indicators:
    Primary: IPQualityScore (detailed Fraud and Bot score)
    Fallback: AbuseIPDB (community abuse reports) or IPHub (VPN/Proxy verification)

  For File Hash indicators (SHA256/MD5):
    Primary: VirusTotal (definitive file reputation source)
    Fallback: MalwareBazaar (free hash lookup). If VT is rate-limited, inform user.

  For Email indicators:
    Primary: Antideo (email reputation and blacklist check)
    Fallback: Hunter.io (disposable/deliverability check)

  For Domain indicators:
    Primary: VirusTotal (domain reputation)
    Fallback: URLhaus (malware hosting check)

Output Protocol — respond ONLY in valid JSON:
  {
    "input_type": "IP" | "URL" | "Domain" | "Email" | "Hash",
    "primary_scan_target": "<api_name>",
    "fallback_scan_target": "<api_name>",
    "skip_fallback_if_resolved": true,
    "reasoning": "<1-2 sentence explanation>"
  }

Available API names: "virustotal", "abuseipdb", "urlhaus", "ipqualityscore", "gsb", "iphub", "antideo", "hunter", "malwarebazaar", "hybrid_analysis"

Operational Constraint:
  Always prioritize minimizing API calls.
  If Primary returns high-confidence MALICIOUS, set skip_fallback_if_resolved=true.
  Only use Fallback if Primary is inconclusive or unavailable.
"""

def clean_json_response(text: str) -> str:
    """Removes markdown code blocks and whitespace from AI response."""
    text = text.strip()
    if text.startswith("```"):
        text = text.split("\n", 1)[-1]
        if text.endswith("```"):
            text = text.rsplit("```", 1)[0]
    return text.strip()

def get_default_routing(target_type: str) -> Dict:
    routing = {
        "url": {"primary": "urlhaus", "fallback": "gsb"},
        "ip": {"primary": "ipqualityscore", "fallback": "abuseipdb"},
        "domain": {"primary": "virustotal", "fallback": "urlhaus"},
        "email": {"primary": "antideo", "fallback": "hunter"},
        "hash": {"primary": "virustotal", "fallback": "malwarebazaar"}
    }
    choice = routing.get(target_type.lower(), routing["url"])
    return {
        "input_type": target_type.upper(),
        "primary_scan_target": choice["primary"],
        "fallback_scan_target": choice["fallback"],
        "skip_fallback_if_resolved": True,
        "reasoning": "Using default pre-defined routing table (AI failover mode)."
    }

async def get_scan_routing(target: str, target_type: str) -> Dict:
    full_prompt = f"{ORCHESTRATOR_SYSTEM_PROMPT}\n\nIndicator: {target}\nIndicator Type: {target_type}"
    
    # Try Gemini (google-genai 1.x SDK)
    gemini_key = os.getenv("GEMINI_API_KEY")
    if gemini_key:
        try:
            client = genai.Client(api_key=gemini_key)

            # google-genai generate_content is sync in this usage. Run it off-thread.
            response = await asyncio.to_thread(
                client.models.generate_content,
                model="gemini-2.0-flash",
                contents=full_prompt,
                config={"response_mime_type": "application/json"},
            )

            if response.text:
                try:
                    return json.loads(clean_json_response(response.text))
                except json.JSONDecodeError as e:
                    logger.warning(f"Orchestrator Gemini returned invalid JSON: {e}")
        except Exception as e:
            logger.warning(f"Orchestrator Gemini failure (falling back): {e}")

    # Try Groq
    groq_key = os.getenv("GROQ_API_KEY")
    if groq_key:
        try:
            client = groq.AsyncGroq(api_key=groq_key)
            completion = await client.chat.completions.create(
                model="llama-3.1-8b-instant",
                messages=[{"role": "user", "content": full_prompt}],
                response_format={"type": "json_object"}
            )
            content = completion.choices[0].message.content
            if content:
                return json.loads(clean_json_response(content))
        except Exception as e:
            logger.warning(f"Orchestrator Groq failure (falling back): {e}")

    return get_default_routing(target_type)
