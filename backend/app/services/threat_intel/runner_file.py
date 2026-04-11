import asyncio
import hashlib
import logging
from typing import Dict
from app.services.threat_intel.clients import (
    virustotal_client,
    malwarebazaar_client,
    hybrid_analysis_client
)
from app.services.threat_intel.normalizer import normalize_file_threat_intel
from app.services.threat_intel.ai_explainer import generate_ai_summary
from app.services.threat_intel.runner import build_mitre_tactics, build_recommended_actions

logger = logging.getLogger("threatshield.runner_file")

async def secure_call(provider, func, arg):
    try:
        return await func(arg)
    except Exception as e:
        logger.error(f"{provider} client failed: {e}")
        return None

async def run_file_scan(file_bytes: bytes, filename: str) -> Dict:
    # 1. Calculate Hashes
    sha256 = hashlib.sha256(file_bytes).hexdigest()
    
    logger.info(f"Initiating file threat scan for {filename} (SHA256: {sha256})")

    # 2. Primary Scan: VirusTotal Hash Lookup + MalwareBazaar
    results = await asyncio.gather(
        secure_call("virustotal", virustotal_client.scan_file_hash, sha256),
        secure_call("malwarebazaar", malwarebazaar_client.scan, sha256)
    )
    vt_data, mb_data = results

    # 3. Fallback: If VT has no prior analysis, try Hybrid Analysis
    hybrid_data = None
    if vt_data and vt_data.get("not_found"):
        logger.info(f"VT has no prior analysis for {sha256}, trying Hybrid Analysis fallback.")
        hybrid_data = await secure_call("hybrid_analysis", hybrid_analysis_client.scan, sha256)

    # 4. Normalize
    normalized = normalize_file_threat_intel(
        sha256=sha256,
        filename=filename,
        vt_data=vt_data,
        mb_data=mb_data,
        hybrid_data=hybrid_data
    )

    # 5. AI Summary
    ai_summary = await generate_ai_summary(normalized)

    # 6. Format Final Result
    severity = normalized.get("verdict", "clean").upper()
    if severity == "CLEAN": severity = "SAFE"
    tags = normalized.get("tags", [])

    # Verdicts collection
    verdicts = {}
    if vt_data and not vt_data.get("not_found"):
        mal = vt_data.get("stats", {}).get("malicious", 0)
        verdicts["virustotal"] = {
            "verdict": "malicious" if mal > 0 else "clean",
            "detail": f"{mal} engines flagged this hash"
        }
    
    if mb_data and mb_data.get("found"):
        verdicts["malwarebazaar"] = {
            "verdict": "malicious",
            "detail": f"Known malware sample: {mb_data.get('signature', 'Unknown')}"
        }

    if hybrid_data and hybrid_data.get("found"):
        v = hybrid_data.get("verdict", "unknown")
        verdicts["hybrid_analysis"] = {
            "verdict": "malicious" if v in ["malicious", "suspicious"] else "clean",
            "detail": f"Sandbox Verdict: {v} (Score: {hybrid_data.get('threat_score')})"
        }

    return {
        "target": filename,
        "target_type": "file",
        "risk_score": normalized.get("risk_score", 0),
        "severity": severity,
        "verdicts": verdicts,
        "mitre_tactics": build_mitre_tactics(tags),
        "iocs": {
            "ips": [],
            "domains": [],
            "hashes": [sha256]
        },
        "recommended_actions": build_recommended_actions(tags, severity, normalized.get("risk_score", 0)),
        "ai_summary": ai_summary,
        "file_info": {
            "sha256": sha256,
            "size": len(file_bytes)
        }
    }
