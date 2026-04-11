from typing import Dict, Optional, List
from datetime import datetime, timezone

def normalize_threat_intel(
    target: str,
    resolved_ip: Optional[str],
    vt_data: Optional[Dict],
    abuse_data: Optional[Dict],
    urlhaus_data: Optional[Dict],
    ipqs_data: Optional[Dict],
    gsb_data: Optional[Dict],
    iphub_data: Optional[Dict],
) -> Dict:
    risk_score = 0
    signals = {}
    tags = []

    # 1. IPHub Scoring
    if iphub_data and "block" in iphub_data:
        block_level = iphub_data.get("block")
        if block_level == 1: tags.append("hosting-or-proxy")
        elif block_level == 2:
            tags.append("vpn-or-tor")
            risk_score += 10

    # 2. VirusTotal Scoring
    vt_stats = vt_data.get("stats", {}) if vt_data else {}
    if "malicious" in vt_stats:
        vt_detections = vt_stats.get("malicious", 0)
        signals["virustotal_detections"] = vt_detections
        if vt_detections >= 10:
            risk_score += 50
            tags.append("high-vt-detections")
        elif vt_detections >= 5:
            risk_score += 30
            tags.append("medium-vt-detections")
        elif vt_detections > 0:
            risk_score += 15
            tags.append("low-vt-detections")

    # 3. AbuseIPDB Scoring
    if abuse_data and "abuseConfidenceScore" in abuse_data:
        abuse_score = abuse_data.get("abuseConfidenceScore", 0)
        if abuse_score >= 80:
            risk_score += 40
            tags.append("high-abuse-score")
        elif abuse_score >= 50:
            risk_score += 25
            tags.append("medium-abuse-score")
        elif abuse_score >= 20:
            risk_score += 10
            tags.append("low-abuse-score")

    # 4. URLhaus Scoring
    if urlhaus_data and urlhaus_data.get("query_status") == "ok" and urlhaus_data.get("urls"):
        risk_score += 40
        tags.append("malware-hosting")

    # 5. IPQualityScore Scoring
    ipqs_score = ipqs_data.get("risk_score", 0) if ipqs_data else 0
    if ipqs_score >= 75:
        risk_score += 30
        tags.append("high-ip-risk")
    elif ipqs_score >= 50:
        risk_score += 15
        tags.append("medium-ip-risk")

    # 6. GSB Scoring
    if gsb_data and gsb_data.get("hit"):
        risk_score += 40
        tags.append("gsb-hit")

    risk_score = min(risk_score, 100)
    verdict = "malicious" if risk_score >= 60 else "suspicious" if risk_score >= 30 else "clean"

    return {
        "target": target,
        "risk_score": risk_score,
        "verdict": verdict,
        "tags": tags,
        "timestamp": datetime.now(timezone.utc).isoformat(),
    }

def normalize_email_threat_intel(
    email: str,
    antideo_data: Optional[Dict],
    hunter_data: Optional[Dict],
    vt_domain_data: Optional[Dict]
) -> Dict:
    risk_score = 0
    tags = []
    signals = {}

    # Email Reputation (Antideo)
    if antideo_data:
        if antideo_data.get("is_blacklisted"):
            risk_score += 40
            tags.append("blacklisted-email-domain")
        if antideo_data.get("is_disposable"):
            risk_score += 25
            tags.append("disposable-email")
        if antideo_data.get("spam_score", 0) >= 80:
            risk_score += 30
            tags.append("high-email-spam")

    # Email Deliverability (Hunter)
    if hunter_data:
        res = hunter_data.get("result")
        if res == "undeliverable":
            risk_score += 15
            tags.append("undeliverable-email")
        elif res == "risky":
            risk_score += 10
            tags.append("risky-email")
        if hunter_data.get("disposable"):
            if "disposable-email" not in tags:
                risk_score += 25
                tags.append("disposable-email")

    # Domain context from VT
    if vt_domain_data:
        stats = vt_domain_data.get("stats", {})
        if stats.get("malicious", 0) > 0:
            risk_score += 30
            tags.append("malicious-email-domain")

    risk_score = min(risk_score, 100)
    verdict = "malicious" if risk_score >= 60 else "suspicious" if risk_score >= 30 else "clean"

    return {
        "target": email,
        "risk_score": risk_score,
        "verdict": verdict,
        "tags": tags,
        "timestamp": datetime.now(timezone.utc).isoformat(),
    }

def normalize_file_threat_intel(
    sha256: str,
    filename: str,
    vt_data: Optional[Dict],
    mb_data: Optional[Dict],
    hybrid_data: Optional[Dict]
) -> Dict:
    risk_score = 0
    tags = []
    
    # VirusTotal Detections
    if vt_data and not vt_data.get("not_found"):
        mal = vt_data.get("stats", {}).get("malicious", 0)
        if mal >= 10:
            risk_score += 60
            tags.append("high-vt-detections")
        elif mal >= 5:
            risk_score += 40
            tags.append("medium-vt-detections")
        elif mal > 0:
            risk_score += 20
            tags.append("low-vt-detections")

    # MalwareBazaar
    if mb_data and mb_data.get("found"):
        risk_score += 50
        tags.append("known-malware-hash")
        if mb_data.get("signature"):
            tags.append(f"signature:{mb_data['signature']}")

    # Hybrid Analysis
    if hybrid_data and hybrid_data.get("found"):
        v = hybrid_data.get("verdict", "unknown")
        score = hybrid_data.get("threat_score", 0)
        if v == "malicious" or score >= 75:
            risk_score += 50
            tags.append("hybrid-high-confidence-malicious")
        elif v == "suspicious" or score >= 50:
            risk_score += 25
            tags.append("hybrid-suspicious")

    risk_score = min(risk_score, 100)
    verdict = "malicious" if risk_score >= 60 else "suspicious" if risk_score >= 30 else "clean"

    return {
        "target": filename,
        "sha256": sha256,
        "risk_score": risk_score,
        "verdict": verdict,
        "tags": tags,
        "timestamp": datetime.now(timezone.utc).isoformat(),
    }
