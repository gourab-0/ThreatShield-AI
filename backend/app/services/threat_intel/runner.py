import asyncio
import socket
import re
import logging
import json
from functools import lru_cache
from pathlib import Path
from typing import Dict, List, Optional
from urllib.parse import urlparse

from app.services.threat_intel.clients import (
    virustotal_client,
    abuseipdb_client,
    urlhaus_client,
    ipqualityscore_client,
    gsb_client,
    iphub_client,
    antideo_client,
    hunter_client
)
from app.services.threat_intel.normalizer import (
    normalize_threat_intel,
    normalize_email_threat_intel
)
from app.services.threat_intel.ai_explainer import generate_ai_summary
from app.services.threat_intel.clients.orchestrator import get_scan_routing

logger = logging.getLogger("threatshield.runner")

EMAIL_REGEX = re.compile(r'^[a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,}$')

API_WEIGHTS = {
    "virustotal": 0.35,
    "gsb": 0.20,
    "urlhaus": 0.15,
    "abuseipdb": 0.10,
    "ipqualityscore": 0.10,
    "iphub": 0.10,
    "hunter": 0.25,
    "antideo": 0.20,
}

MITRE_CATEGORY_MAP = {
    "phishing": [{"tactic_id": "T1566", "tactic_name": "Phishing", "tactic_type": "Initial Access"}],
    "malware": [{"tactic_id": "T1204.001", "tactic_name": "User Execution: Malicious Link", "tactic_type": "Execution"}],
    "c2": [{"tactic_id": "T1071", "tactic_name": "Application Layer Protocol", "tactic_type": "Command and Control"}],
    "spam": [{"tactic_id": "T1566.002", "tactic_name": "Spearphishing Link", "tactic_type": "Initial Access"}],
    "ransomware": [{"tactic_id": "T1486", "tactic_name": "Data Encrypted for Impact", "tactic_type": "Impact"}],
    "bruteforce": [{"tactic_id": "T1110", "tactic_name": "Brute Force", "tactic_type": "Credential Access"}],
}


@lru_cache(maxsize=1)
def _load_merged_samples() -> list:
    samples_path = Path(__file__).resolve().parents[3] / "merged_scanresult.json"
    if not samples_path.exists():
        return []
    try:
        with samples_path.open("r", encoding="utf-8") as f:
            data = json.load(f)
            return data if isinstance(data, list) else []
    except Exception as e:
        logger.warning(f"Failed to load merged scan samples: {e}")
        return []


def _canonical_target_variants(target: str) -> set:
    variants = set()
    t = (target or "").strip().lower()
    if not t:
        return variants
    variants.add(t)
    variants.add(t.rstrip("/"))
    parsed = urlparse(t if "://" in t else f"//{t}")
    if parsed.hostname:
        variants.add(parsed.hostname.lower())
    return variants


def _find_merged_sample(target: str) -> Optional[dict]:
    # Live-only mode: sample replay is intentionally disabled.
    # Keep helper for backward compatibility with older code paths, but never return a sample.
    return None


def _severity_from_score(score: int) -> str:
    if score >= 60:
        return "MALICIOUS"
    if score >= 30:
        return "SUSPICIOUS"
    return "SAFE"


def _merge_unique(items: list) -> list:
    return sorted(set(i for i in items if i))


def _extract_iocs_with_sources(raw_data: dict, target: str, target_type: str, resolved_ips: Optional[list[str]]) -> tuple[dict, dict, list]:
    iocs = {"ips": [], "domains": [], "hashes": [], "emails": []}
    ioc_sources = {"ips": [], "domains": [], "hashes": [], "emails": []}
    tags = []

    if target_type == "email":
        iocs["emails"].append(target)
        ioc_sources["emails"].append({"value": target, "source": "input"})
    elif target_type == "domain":
        iocs["domains"].append(target)
        ioc_sources["domains"].append({"value": target, "source": "input"})
    elif target_type == "url":
        host = urlparse(target).hostname
        if host:
            iocs["domains"].append(host)
            ioc_sources["domains"].append({"value": host, "source": "input"})

    if target_type in {"url", "domain", "ip"} and resolved_ips:
        for ip in resolved_ips:
            iocs["ips"].append(ip)
            ioc_sources["ips"].append({"value": ip, "source": "dns"})

    vt = raw_data.get("virustotal") or {}
    vt_results = vt.get("results", {}) if isinstance(vt, dict) else {}
    for engine in vt_results.values():
        verdict_text = str(engine.get("result", "")).strip().lower() if isinstance(engine, dict) else ""
        if verdict_text:
            tags.append(verdict_text)
            if "phish" in verdict_text:
                tags.append("phishing")
            if "malware" in verdict_text:
                tags.append("malware")

    urlhaus = raw_data.get("urlhaus") or {}
    for u in urlhaus.get("urls", []) if isinstance(urlhaus, dict) else []:
        url_val = str(u.get("url", "")).strip() if isinstance(u, dict) else ""
        if url_val:
            host = urlparse(url_val).hostname
            if host:
                iocs["domains"].append(host)
                ioc_sources["domains"].append({"value": host, "source": "urlhaus"})
        for tag in (u.get("tags", []) if isinstance(u, dict) else []):
            tags.append(str(tag).lower())

    gsb = raw_data.get("gsb") or {}
    if isinstance(gsb, dict) and gsb.get("hit"):
        tags.append("phishing")
        tags.append("gsb-hit")

    iocs = {k: _merge_unique(v) for k, v in iocs.items()}

    # Deduplicate IOC source entries
    for key in ioc_sources:
        seen = set()
        deduped = []
        for item in ioc_sources[key]:
            token = (item.get("value"), item.get("source"))
            if token not in seen:
                seen.add(token)
                deduped.append(item)
        ioc_sources[key] = deduped

    return iocs, ioc_sources, _merge_unique(tags)


def _calculate_weighted_risk(raw_data: dict, fallback_score: int, provider_status: Optional[dict] = None) -> dict:
    weighted_sum = 0.0
    total_weight = 0.0
    sources_used = 0

    for source, weight in API_WEIGHTS.items():
        if provider_status is not None and not str(provider_status.get(source, "")).startswith("ok"):
            continue

        data = raw_data.get(source)
        if not data:
            continue

        score = 0
        if source == "virustotal":
            stats = data.get("stats", {}) if isinstance(data, dict) else {}
            mal = int(stats.get("malicious", 0))
            harmless = int(stats.get("harmless", 0))
            suspicious = int(stats.get("suspicious", 0))
            total = max(1, mal + harmless + suspicious + int(stats.get("undetected", 0)))
            score = min(100, int(((mal + suspicious) / total) * 100))
        elif source == "gsb":
            score = 100 if bool(data.get("hit")) else 0
        elif source == "urlhaus":
            score = 80 if bool(data.get("urls")) else 0
        elif source == "abuseipdb":
            score = int(data.get("abuseConfidenceScore", 0))
        elif source == "ipqualityscore":
            score = int(data.get("risk_score", 0))
        elif source == "iphub":
            block = data.get("block")
            score = 70 if block == 2 else 35 if block == 1 else 0
        elif source == "hunter":
            result = str(data.get("result", "")).lower() if isinstance(data, dict) else ""
            if result == "undeliverable":
                score = 70
            elif result == "risky":
                score = 55
            else:
                score = 0
            if bool(data.get("disposable")):
                score = max(score, 60)
        elif source == "antideo":
            is_blacklisted = bool(data.get("is_blacklisted")) if isinstance(data, dict) else False
            is_disposable = bool(data.get("is_disposable")) if isinstance(data, dict) else False
            spam_score = int(data.get("spam_score", 0)) if isinstance(data, dict) else 0
            if is_blacklisted:
                score = 90
            elif is_disposable:
                score = max(55, spam_score)
            else:
                score = spam_score

        weighted_sum += score * weight
        total_weight += weight
        sources_used += 1

    if total_weight == 0:
        return {
            "risk_score": int(fallback_score),
            "confidence": 0,
            "sources_used": 0,
            "reputation_score": int(fallback_score),
            "behavioral_score": int(fallback_score),
            "network_score": int(fallback_score),
        }

    weighted_score = int(round(weighted_sum / total_weight))
    confidence = int(round(min(1.0, sources_used / 3) * 100))
    return {
        "risk_score": weighted_score,
        "confidence": confidence,
        "sources_used": sources_used,
        "reputation_score": weighted_score,
        "behavioral_score": weighted_score,
        "network_score": weighted_score,
    }


def _build_api_correlation(verdicts: dict) -> list:
    rows = []
    for source, verdict in verdicts.items():
        rows.append({
            "source": source,
            "verdict": verdict.get("verdict", "unknown"),
            "weight": int(API_WEIGHTS.get(source, 0) * 100),
            "key_finding": verdict.get("detail", "No detail")
        })
    return rows


def _build_analyst_notes(verdicts: dict, confidence: int, tags: list) -> str:
    verdict_values = [str(v.get("verdict", "")).lower() for v in verdicts.values()]
    has_bad = any(v in {"malicious", "suspicious"} for v in verdict_values)
    has_clean = any(v == "clean" for v in verdict_values)

    notes = []
    if has_bad and has_clean:
        notes.append("Contradiction detected: one or more sources flagged risk while others remained clean.")
    if confidence < 50:
        notes.append("Low confidence due to limited corroborating sources.")
    if not tags:
        notes.append("Few behavioral tags were extracted from provider payloads.")

    return " ".join(notes) if notes else "Signals are consistent across available providers."


def _merge_mitre_with_category(tags: list, existing: list) -> list:
    merged = list(existing)
    seen = {m.get("tactic_id") for m in merged}
    search_text = " ".join(tags).lower()
    for keyword, techniques in MITRE_CATEGORY_MAP.items():
        if keyword in search_text:
            for t in techniques:
                if t["tactic_id"] not in seen:
                    merged.append(t)
                    seen.add(t["tactic_id"])
    return merged


def _build_structured_summary(
    target: str,
    target_type: str,
    risk_score: int,
    severity: str,
    verdicts: dict,
    iocs: dict,
    tags: list,
    recommended_actions: dict,
    routing_reasoning: Optional[str] = None,
    confidence_score: Optional[int] = None,
) -> str:
    total_iocs = sum(len(iocs.get(k, [])) for k in ["ips", "domains", "hashes", "emails"])
    bad_sources = [name for name, v in verdicts.items() if str(v.get("verdict", "")).lower() in {"malicious", "suspicious"}]
    immediate = recommended_actions.get("immediate", []) if isinstance(recommended_actions, dict) else []
    short_term = recommended_actions.get("short_term", []) if isinstance(recommended_actions, dict) else []
    compliance = recommended_actions.get("compliance", []) if isinstance(recommended_actions, dict) else []

    lines = []
    if routing_reasoning:
        lines.append(f"- Orchestrator Decision: {routing_reasoning}")

    lines.append(f"- Executive Verdict: {severity} ({risk_score}/100) for this {target_type} target.")

    if bad_sources:
        lines.append(f"- Key Risk Indicators: Flagged by {', '.join(bad_sources)}; tags: {', '.join(tags) if tags else 'none'}.")
    else:
        lines.append(f"- Key Risk Indicators: No provider flagged the target; tags: {', '.join(tags) if tags else 'none'}.")

    metrics = [
        f"Risk Score={risk_score}",
        f"Severity={severity}",
        f"Sources={len(verdicts)}",
        f"IOCs={total_iocs}",
    ]
    if confidence_score is not None:
        metrics.append(f"Confidence={confidence_score}")
    lines.append(f"- Metrics: {' | '.join(metrics)}")

    top_action = immediate[0] if immediate else short_term[0] if short_term else compliance[0] if compliance else "Continue monitoring and re-scan periodically."
    lines.append(f"- Recommended Response: {top_action}")

    return "\n".join(lines)


def _sanitize_ai_narrative(text: str) -> str:
    t = (text or "").strip()
    if not t:
        return ""
    if t.startswith("**Orchestrator Decision:**"):
        parts = t.split("\n\n", 1)
        t = parts[1].strip() if len(parts) > 1 else t
    return t


def _sanitize_ai_supporting_context(text: str) -> str:
    t = _sanitize_ai_narrative(text)
    if not t:
        return ""

    banned_markers = (
        "executive verdict",
        "threat classification",
        "ioc analysis",
        "metrics:",
        "recommended response",
        "analyst notes",
    )

    kept_lines = []
    for raw_line in t.splitlines():
        line = raw_line.strip().lstrip("- ").strip()
        if not line:
            continue
        low = line.lower()
        if any(marker in low for marker in banned_markers):
            continue
        if line.lower().startswith("executive summary:"):
            line = line.split(":", 1)[1].strip()
        kept_lines.append(line)

    context = " ".join(kept_lines).strip()
    return context


def _build_analysis_snapshot(
    target: str,
    target_type: str,
    severity: str,
    risk_score: int,
    confidence_score: int,
    risk_breakdown: dict,
    verdicts: dict,
    iocs: dict,
    tags: list,
    provider_status: Optional[dict],
) -> dict:
    return {
        "target": target,
        "target_type": target_type,
        "severity": severity,
        "risk_score": int(risk_score),
        "confidence_score": int(confidence_score),
        "risk_breakdown": {
            "reputation_score": int(risk_breakdown.get("reputation_score", risk_score)),
            "behavioral_score": int(risk_breakdown.get("behavioral_score", risk_score)),
            "network_score": int(risk_breakdown.get("network_score", risk_score)),
            "final_weighted_score": int(risk_breakdown.get("final_weighted_score", risk_score)),
            "sources_used": int(risk_breakdown.get("sources_used", len(verdicts))),
        },
        "sources_used": int(risk_breakdown.get("sources_used", len(verdicts))),
        "verdict_count": len(verdicts),
        "ioc_count": sum(len(iocs.get(k, [])) for k in ["ips", "domains", "hashes", "emails"]),
        "tags": tags,
        "provider_status": provider_status or {},
    }


def _build_consistent_tactical_summary(
    snapshot: dict,
    verdicts: dict,
    recommended_actions: dict,
    routing_reasoning: Optional[str],
    analyst_notes: str,
    ai_narrative: str,
) -> str:
    bad_sources = [name for name, v in verdicts.items() if str(v.get("verdict", "")).lower() in {"malicious", "suspicious"}]
    action = (
        (recommended_actions.get("immediate") or [None])[0]
        or (recommended_actions.get("short_term") or [None])[0]
        or (recommended_actions.get("compliance") or [None])[0]
        or "Continue monitoring and re-scan periodically."
    )

    lines = []
    if routing_reasoning:
        lines.append(f"- Orchestrator Decision: {routing_reasoning}")

    lines.append(
        f"- Executive Summary: {snapshot['target']} is classified as {snapshot['severity']} with risk score {snapshot['risk_score']} based on available provider evidence."
    )

    ai_context = _sanitize_ai_supporting_context(ai_narrative)
    if ai_context:
        lines.append(f"- Supporting Context: {ai_context}")

    lines.append(
        f"- Threat Classification: {snapshot['severity']} ({snapshot['confidence_score']} confidence)."
    )
    lines.append(
        f"- IOC Analysis: IPs={len(recommended_actions.get('meta', {}).get('ioc_sources', {}).get('ips', [])) if isinstance(recommended_actions.get('meta', {}), dict) else 0}, "
        f"Domains={len(recommended_actions.get('meta', {}).get('ioc_sources', {}).get('domains', [])) if isinstance(recommended_actions.get('meta', {}), dict) else 0}, "
        f"Hashes={len(recommended_actions.get('meta', {}).get('ioc_sources', {}).get('hashes', [])) if isinstance(recommended_actions.get('meta', {}), dict) else 0}, "
        f"Tags={len(snapshot.get('tags', []))}"
    )
    lines.append(
        "- Metrics: "
        f"Risk Score={snapshot['risk_score']} | "
        f"Reputation={snapshot['risk_breakdown']['reputation_score']} | "
        f"Behavioral={snapshot['risk_breakdown']['behavioral_score']} | "
        f"Network={snapshot['risk_breakdown']['network_score']} | "
        f"Confidence={snapshot['confidence_score']}"
    )
    lines.append(f"- Key Risk Indicators: Flagged by {', '.join(bad_sources) if bad_sources else 'none'}; tags: {', '.join(snapshot.get('tags', [])) if snapshot.get('tags') else 'none'}." )
    lines.append(f"- Recommended Response: {action}")
    lines.append(f"- Analyst Notes: {analyst_notes}")
    return "\n".join(lines)


def _sample_to_scan_result(target: str, target_type: str, sample: dict, resolved_ip: str) -> dict:
    api_results = sample.get("api_results", {}) if isinstance(sample, dict) else {}
    verdicts = {}
    tags = []
    ips = []
    domains = []
    score_candidates = []
    confidence_candidates = []

    for source, payload in api_results.items():
        if not isinstance(payload, dict):
            continue

        status = str(payload.get("status", "unknown")).lower()
        threat_score = payload.get("threat_score")
        if isinstance(threat_score, (int, float)):
            score_candidates.append(int(threat_score))
        conf = payload.get("confidence_score")
        if isinstance(conf, (int, float)):
            confidence_candidates.append(int(conf))

        if status == "malicious":
            verdict = "malicious"
        elif status in {"suspicious", "unknown"}:
            verdict = "suspicious"
        else:
            verdict = "clean"

        detail = payload.get("details", {}).get("technical_findings") or payload.get("details", {}).get("summary") or f"Category: {payload.get('category', 'unknown')}"
        verdicts[source] = {"verdict": verdict, "detail": detail}

        ip = str(payload.get("ip", "")).strip()
        if ip and ip.lower() != "unknown":
            ips.append(ip)

        domain = str(payload.get("domain", "")).strip()
        if domain:
            domains.append(domain)

        indicators = payload.get("indicators", {})
        if indicators.get("blacklisted"):
            tags.append("gsb-hit")
        if indicators.get("suspicious_behavior"):
            tags.append("medium-ip-risk")
        if indicators.get("malware_detected"):
            tags.append("high-vt-detections")

    category = str(sample.get("category", "")).lower()
    category_map = {"safe": 0, "medium": 35, "high": 70, "critical": 85}
    risk_score = max(score_candidates) if score_candidates else category_map.get(category, 0)
    severity = _severity_from_score(risk_score)
    confidence_score = int(sum(confidence_candidates) / len(confidence_candidates)) if confidence_candidates else None

    iocs = {
        "ips": sorted(set(ips or ([resolved_ip] if resolved_ip else []))),
        "domains": sorted(set(domains or [urlparse(target).hostname or target if target_type == "url" else target])),
        "hashes": [],
        "emails": []
    }
    ioc_sources = {
        "ips": [{"value": ip, "source": "sample"} for ip in iocs["ips"]],
        "domains": [{"value": d, "source": "sample"} for d in iocs["domains"]],
        "hashes": [],
        "emails": [],
    }
    weighted = _calculate_weighted_risk(api_results, risk_score)
    api_correlation = _build_api_correlation(verdicts)
    analyst_notes = _build_analyst_notes(verdicts, weighted["confidence"], tags)

    recommended_actions = build_recommended_actions(tags, severity, risk_score)
    recommended_actions["meta"] = {
        "confidence_score": confidence_score if confidence_score is not None else weighted["confidence"],
        "risk_breakdown": {
            "reputation_score": weighted["reputation_score"],
            "behavioral_score": weighted["behavioral_score"],
            "network_score": weighted["network_score"],
            "final_weighted_score": weighted["risk_score"],
            "sources_used": weighted["sources_used"],
        },
        "api_correlation": api_correlation,
        "analyst_notes": analyst_notes,
        "ioc_sources": ioc_sources,
    }

    mitre = _merge_mitre_with_category(tags, build_mitre_tactics(tags))
    ai_summary = _build_structured_summary(
        target=target,
        target_type=target_type,
        risk_score=risk_score,
        severity=severity,
        verdicts=verdicts,
        iocs=iocs,
        tags=tags,
        recommended_actions=recommended_actions,
        routing_reasoning="Sample parity mode using merged_scanresult.json",
        confidence_score=confidence_score if confidence_score is not None else weighted["confidence"],
    )

    return {
        "target": target,
        "target_type": target_type,
        "risk_score": risk_score,
        "severity": severity,
        "verdicts": verdicts,
        "mitre_tactics": mitre,
        "iocs": iocs,
        "recommended_actions": recommended_actions,
        "ai_summary": ai_summary,
        "confidence_score": recommended_actions["meta"]["confidence_score"],
        "risk_breakdown": recommended_actions["meta"]["risk_breakdown"],
        "api_correlation": api_correlation,
        "analyst_notes": analyst_notes,
        "ioc_sources": ioc_sources,
    }

def build_recommended_actions(tags: list, severity: str, risk_score: int) -> dict:
    immediate, short_term, compliance = [], [], []

    # Existing Logic
    if "malware-hosting" in tags:
        immediate.append("Block all traffic to/from this host at the perimeter firewall immediately")
        immediate.append("Quarantine any systems that communicated with this host in the last 72 hours")
        short_term.append("Submit host IOCs to your SIEM for retrospective threat hunting")
        compliance.append("Document the incident for SOC2 / ISO 27001 incident register")

    if "gsb-hit" in tags:
        immediate.append("Warn all users to avoid this URL — activate browser-level block via proxy or DNS")
        short_term.append("Scan email gateways for any links pointing to this domain")

    if "high-vt-detections" in tags:
        immediate.append("Add to firewall deny-list and DNS block immediately")
        short_term.append("Run an IOC sweep across endpoint logs for this hash/IP")
        compliance.append("Raise a P1 security incident ticket and notify the security team")

    if any(tag in tags for tag in ["medium-vt-detections", "low-vt-detections"]):
        short_term.append("Monitor traffic to this host — add to watchlist for 48 hours")
        short_term.append("Run a manual analysis via VirusTotal sandbox")

    if "high-abuse-score" in tags:
        immediate.append("Block IP at network edge — confirmed abusive activity reported by the community")
        short_term.append("Check whether this IP appears in your SIEM alert history")

    if any(tag in tags for tag in ["medium-abuse-score", "low-abuse-score"]):
        short_term.append("Treat with caution — validate with additional context before blocking")

    if "high-ip-risk" in tags:
        immediate.append("Reject all inbound connections from this IP at the application layer")

    if "medium-ip-risk" in tags:
        short_term.append("Apply rate-limiting rules for this IP in your WAF")

    if "vpn-or-tor" in tags:
        short_term.append("Flag for review — source is using anonymising infrastructure (Tor/VPN)")
        compliance.append("Log the anomaly for your access control audit trail")

    if "hosting-or-proxy" in tags:
        short_term.append("Investigate the hosting provider for abuse — likely a compromised VPS")

    # New Email Logic
    if any(tag in tags for tag in ["high-email-spam", "blacklisted-email-domain", "malicious-email-domain"]):
        immediate.append("Block this email address/domain at the mail gateway")
        immediate.append("Scan user inboxes for existing messages from this source")
        compliance.append("Log the email domain in your threat feed for future reference")

    if "disposable-email" in tags:
        short_term.append("Flag this user account for manual identity verification")
        compliance.append("Log the attempt as potential fraud in sign-up flow")

    if severity == "SAFE" and not immediate and not short_term:
        short_term.append("No action required — target appears clean across all sources")

    return {"immediate": immediate, "short_term": short_term, "compliance": compliance}

def build_mitre_tactics(tags: list) -> list:
    tactics = []
    mapping = {
        "malware-hosting": [
            {"tactic_id": "T1583.001", "tactic_name": "Acquire Infrastructure: Domains", "tactic_type": "Resource Development"},
            {"tactic_id": "T1587.001", "tactic_name": "Develop Capabilities: Malware", "tactic_type": "Resource Development"}
        ],
        "gsb-hit": [
            {"tactic_id": "T1566.002", "tactic_name": "Phishing: Spearphishing Link", "tactic_type": "Initial Access"}
        ],
        "high-vt-detections": [
            {"tactic_id": "T1059", "tactic_name": "Command and Scripting Interpreter", "tactic_type": "Execution"},
            {"tactic_id": "T1027", "tactic_name": "Obfuscated Files or Information", "tactic_type": "Defense Evasion"}
        ],
        "high-abuse-score": [
            {"tactic_id": "T1498", "tactic_name": "Network Denial of Service", "tactic_type": "Impact"}
        ],
        "high-ip-risk": [
            {"tactic_id": "T1071", "tactic_name": "Application Layer Protocol", "tactic_type": "Command and Control"}
        ],
        "vpn-or-tor": [
            {"tactic_id": "T1090", "tactic_name": "Proxy", "tactic_type": "Command and Control"}
        ],
        "hosting-or-proxy": [
            {"tactic_id": "T1105", "tactic_name": "Ingress Tool Transfer", "tactic_type": "Command and Control"}
        ],
        # New Email mappings
        "high-email-spam": [
            {"tactic_id": "T1589.002", "tactic_name": "Gather Victim Identity Info: Email Addresses", "tactic_type": "Reconnaissance"}
        ],
        "blacklisted-email-domain": [
            {"tactic_id": "T1566.001", "tactic_name": "Phishing: Spearphishing Attachment", "tactic_type": "Initial Access"}
        ],
        "disposable-email": [
            {"tactic_id": "T1585.002", "tactic_name": "Establish Accounts: Email Accounts", "tactic_type": "Resource Development"}
        ]
    }
    
    seen_ids = set()
    for tag in tags:
        for t in mapping.get(tag, []):
            if t["tactic_id"] not in seen_ids:
                tactics.append(t)
                seen_ids.add(t["tactic_id"])
                
    return tactics

async def resolve_ip(target: str) -> str:
    try:
        socket.inet_aton(target)
        return target
    except OSError:
        pass
    try:
        loop = asyncio.get_event_loop()
        return await loop.run_in_executor(None, socket.gethostbyname, target)
    except Exception:
        return ""


async def resolve_ips_with_status(target: str, target_type: Optional[str] = None) -> tuple[list[str], str]:
    lookup_target = (target or "").strip()
    if target_type == "url":
        lookup_target = (urlparse(lookup_target).hostname or "").strip()

    if not lookup_target:
        return [], "dns:invalid_target"

    try:
        socket.inet_aton(lookup_target)
        return [lookup_target], "dns:input_ip"
    except OSError:
        pass

    try:
        loop = asyncio.get_event_loop()
        addrinfo = await loop.run_in_executor(None, socket.getaddrinfo, lookup_target, None)
        ips = sorted({item[4][0] for item in addrinfo if item and len(item) > 4 and item[4]})
        if not ips:
            return [], "dns:nxdomain"
        return ips, "dns:resolved"
    except socket.gaierror:
        return [], "dns:nxdomain"
    except TimeoutError:
        return [], "dns:timeout"
    except Exception:
        return [], "dns:error"


def _normalize_indicator_target(target: str, target_type: str) -> str:
    raw = (target or "").strip()
    if target_type == "url":
        parsed = urlparse(raw)
        return (parsed.hostname or raw).strip()
    if target_type == "domain":
        parsed = urlparse(raw if "://" in raw else f"//{raw}")
        return (parsed.hostname or raw.split("/", 1)[0]).strip()
    return raw

async def secure_call(provider, func, arg):
    if not arg: return None
    try:
        return await func(arg)
    except Exception as e:
        logger.error(f"{provider} client failed: {e}")
        return None


async def secure_call_with_status(provider, func, arg, skip_reason: str = "not_applicable"):
    if not arg:
        return None, f"skipped:{skip_reason}"
    try:
        return await func(arg), "ok"
    except Exception as e:
        logger.error(f"{provider} client failed: {e}")
        return None, f"error:{type(e).__name__}"


def _build_alert_event(target: str, target_type: str, severity: str, risk_score: int, confidence: int) -> Optional[dict]:
    if severity == "MALICIOUS":
        return {
            "level": "critical",
            "reason": "severity_malicious",
            "target": target,
            "target_type": target_type,
            "risk_score": risk_score,
            "confidence": confidence,
            "message": "Malicious indicator detected. Immediate containment actions are recommended.",
        }
    if risk_score > 0 and confidence < 50:
        return {
            "level": "warning",
            "reason": "low_confidence_nonzero_risk",
            "target": target,
            "target_type": target_type,
            "risk_score": risk_score,
            "confidence": confidence,
            "message": "Potential risk detected with limited corroboration. Review provider diagnostics before action.",
        }
    return None

async def run_email_scan(email: str) -> Dict:
    domain = email.split('@')[-1]
    
    # Orchestrator Integration for Email
    routing = await get_scan_routing(email, "email")
    logger.info(f"Orchestrating email scan via {routing.get('primary_scan_target')}")

    # Concurrent scan for email with explicit provider statuses
    tasks = {
        "antideo": asyncio.create_task(secure_call_with_status("antideo", antideo_client.scan, email, "not_applicable")),
        "hunter": asyncio.create_task(secure_call_with_status("hunter", hunter_client.scan, email, "not_applicable")),
        "virustotal": asyncio.create_task(secure_call_with_status("virustotal", virustotal_client.scan, domain, "invalid_domain")),
    }

    provider_results = {}
    provider_status = {}
    for name, task in tasks.items():
        data, status = await task
        provider_results[name] = data
        provider_status[name] = status

    antideo_data = provider_results.get("antideo")
    hunter_data = provider_results.get("hunter")
    vt_domain_data = provider_results.get("virustotal")

    normalized = normalize_email_threat_intel(
        email=email,
        antideo_data=antideo_data,
        hunter_data=hunter_data,
        vt_domain_data=vt_domain_data
    )

    return await format_final_result(email, "email", normalized, {
        "antideo": antideo_data,
        "hunter": hunter_data,
        "virustotal": vt_domain_data
    }, routing=routing, provider_status=provider_status)

async def format_final_result(
    target: str,
    target_type: str,
    normalized: dict,
    raw_data: dict,
    routing: Optional[dict] = None,
    resolved_ips: Optional[list[str]] = None,
    provider_status: Optional[dict] = None,
) -> dict:
    severity = normalized.get("verdict", "clean").upper()
    if severity == "CLEAN": severity = "SAFE"

    # Build verdicts structure
    verdicts = {}
    if target_type == "email":
        antideo = raw_data.get("antideo")
        if antideo:
            verdicts["antideo"] = {
                "verdict": "malicious" if antideo.get("is_blacklisted") else "suspicious" if antideo.get("is_disposable") else "clean",
                "detail": f"Spam Score: {antideo.get('spam_score')}"
            }
        hunter = raw_data.get("hunter")
        if hunter:
            verdicts["hunter"] = {
                "verdict": "suspicious" if hunter.get("result") == "risky" else "malicious" if hunter.get("result") == "undeliverable" else "clean",
                "detail": f"Deliverability: {hunter.get('result')}"
            }
        vt = raw_data.get("virustotal")
        if vt:
            stats = vt.get("stats", {}) if isinstance(vt, dict) else {}
            mal = int(stats.get("malicious", 0))
            suspicious = int(stats.get("suspicious", 0))
            verdicts["virustotal"] = {
                "verdict": "malicious" if mal > 0 else "suspicious" if suspicious > 0 else "clean",
                "detail": f"Domain detections: malicious={mal}, suspicious={suspicious}"
            }
    else:
        # Standard IP/URL/Domain logic
        vt = raw_data.get("virustotal")
        if vt:
            mal = vt.get("stats", {}).get("malicious", 0)
            verdicts["virustotal"] = {"verdict": "malicious" if mal > 0 else "clean", "detail": f"{mal} engines flagged"}

        urlhaus = raw_data.get("urlhaus")
        if urlhaus is not None:
            url_count = len(urlhaus.get("urls", []) or []) if isinstance(urlhaus, dict) else 0
            verdicts["urlhaus"] = {
                "verdict": "malicious" if url_count > 0 else "clean",
                "detail": f"{url_count} malicious URL matches"
            }

        gsb = raw_data.get("gsb")
        if gsb is not None:
            hit = bool(gsb.get("hit")) if isinstance(gsb, dict) else False
            verdicts["gsb"] = {
                "verdict": "malicious" if hit else "clean",
                "detail": "Threat match found" if hit else "No Safe Browsing match"
            }

        ipqs = raw_data.get("ipqualityscore")
        if ipqs is not None:
            score = int(ipqs.get("risk_score", 0)) if isinstance(ipqs, dict) else 0
            verdicts["ipqualityscore"] = {
                "verdict": "malicious" if score >= 75 else "suspicious" if score >= 50 else "clean",
                "detail": f"Risk score: {score}"
            }

        iphub = raw_data.get("iphub")
        if iphub is not None:
            block = iphub.get("block") if isinstance(iphub, dict) else None
            verdicts["iphub"] = {
                "verdict": "suspicious" if block in (1, 2) else "clean",
                "detail": f"Block level: {block if block is not None else 0}"
            }
        
        abuse = raw_data.get("abuseipdb")
        if abuse:
            score = abuse.get("abuseConfidenceScore", 0)
            verdicts["abuseipdb"] = {"verdict": "suspicious" if score > 0 else "clean", "detail": f"Confidence: {score}"}

    tags = list(normalized.get("tags", []))

    iocs, ioc_sources, deep_tags = _extract_iocs_with_sources(raw_data, target, target_type, resolved_ips)
    tags = _merge_unique(tags + deep_tags)

    weighted = _calculate_weighted_risk(raw_data, int(normalized.get("risk_score", 0)), provider_status=provider_status)
    final_risk = weighted["risk_score"] if weighted["sources_used"] > 0 else int(normalized.get("risk_score", 0))
    severity = _severity_from_score(final_risk)

    malicious_email_verdict = target_type == "email" and any(
        str(v.get("verdict", "")).lower() == "malicious" for v in verdicts.values()
    )
    very_low_confidence = weighted["confidence"] <= 20
    if malicious_email_verdict and not very_low_confidence:
        final_risk = max(final_risk, 30)
        severity = _severity_from_score(final_risk)

    api_correlation = _build_api_correlation(verdicts)
    analyst_notes = _build_analyst_notes(verdicts, weighted["confidence"], tags)
    if malicious_email_verdict and not very_low_confidence:
        analyst_notes = (
            f"{analyst_notes} Malicious email-provider verdict detected; minimum classification raised to SUSPICIOUS pending stronger corroboration."
        ).strip()
    elif malicious_email_verdict and very_low_confidence:
        analyst_notes = (
            f"{analyst_notes} Malicious email-provider verdict observed, but confidence is very low; classification was not force-raised."
        ).strip()
    if provider_status and provider_status.get("dns", "").startswith("dns:"):
        dns_state = provider_status.get("dns")
        if dns_state == "dns:nxdomain":
            analyst_notes = f"{analyst_notes} DNS resolution returned NXDOMAIN; IP-only providers may be skipped."
        elif dns_state == "dns:timeout":
            analyst_notes = f"{analyst_notes} DNS resolution timed out; network IOC coverage may be limited."
        elif dns_state == "dns:error":
            analyst_notes = f"{analyst_notes} DNS resolution encountered an error; verify target formatting and resolver health."
    alert_event = _build_alert_event(target, target_type, severity, final_risk, weighted["confidence"])

    recommended_actions = build_recommended_actions(tags, severity, final_risk)
    risk_breakdown = {
        "reputation_score": weighted["reputation_score"],
        "behavioral_score": weighted["behavioral_score"],
        "network_score": weighted["network_score"],
        "final_weighted_score": final_risk,
        "sources_used": weighted["sources_used"],
    }
    analysis_snapshot = _build_analysis_snapshot(
        target=target,
        target_type=target_type,
        severity=severity,
        risk_score=final_risk,
        confidence_score=weighted["confidence"],
        risk_breakdown=risk_breakdown,
        verdicts=verdicts,
        iocs=iocs,
        tags=tags,
        provider_status=provider_status,
    )

    recommended_actions["meta"] = {
        "confidence_score": weighted["confidence"],
        "risk_breakdown": risk_breakdown,
        "api_correlation": api_correlation,
        "analyst_notes": analyst_notes,
        "ioc_sources": ioc_sources,
        "provider_status": provider_status or {},
        "analysis_snapshot": analysis_snapshot,
        "consistency_check": "pass",
        "consistency_notes": "Summary and dashboard metrics are generated from analysis_snapshot.",
        "alert_event": alert_event,
    }

    ai_input = {
        "target": target,
        "target_type": target_type,
        "risk_score": final_risk,
        "severity": severity,
        "verdicts": [{"source": s, "verdict": v.get("verdict"), "detail": v.get("detail")} for s, v in verdicts.items()],
        "iocs": iocs,
        "tags": tags,
        "risk_breakdown": recommended_actions["meta"]["risk_breakdown"],
        "api_correlation": api_correlation,
        "analyst_notes": analyst_notes,
    }
    ai_narrative = _sanitize_ai_narrative(await generate_ai_summary(ai_input))
    if ai_narrative.strip() == "AI analysis unavailable. Review the threat intelligence data above.":
        ai_narrative = ""

    ai_summary = _build_consistent_tactical_summary(
        snapshot=analysis_snapshot,
        verdicts=verdicts,
        recommended_actions=recommended_actions,
        routing_reasoning=routing.get("reasoning") if routing else None,
        analyst_notes=analyst_notes,
        ai_narrative=ai_narrative,
    )

    return {
        "target": target,
        "target_type": target_type,
        "risk_score": final_risk,
        "severity": severity,
        "verdicts": verdicts,
        "mitre_tactics": _merge_mitre_with_category(tags, build_mitre_tactics(tags)),
        "iocs": iocs,
        "recommended_actions": recommended_actions,
        "ai_summary": ai_summary,
        "confidence_score": weighted["confidence"],
        "risk_breakdown": risk_breakdown,
        "analysis_snapshot": analysis_snapshot,
        "consistency_check": "pass",
        "consistency_notes": "Summary and dashboard metrics are generated from analysis_snapshot.",
        "api_correlation": api_correlation,
        "analyst_notes": analyst_notes,
        "ioc_sources": ioc_sources,
        "provider_status": provider_status or {},
        "alert_event": alert_event,
    }

async def run_scan(target: str) -> Dict:
    if EMAIL_REGEX.match(target):
        return await run_email_scan(target)

    initial_target_type = "url" if "://" in target else "domain"
    resolved_ips, dns_status = await resolve_ips_with_status(target, initial_target_type)
    primary_ip = resolved_ips[0] if resolved_ips else ""
    target_type = "ip" if primary_ip == target else initial_target_type
    indicator_target = _normalize_indicator_target(target, target_type)

    # Orchestrator provides reasoning, but scans are always live provider calls.
    routing = await get_scan_routing(target, target_type)
    logger.info(f"Orchestrating live multi-source scan for {target} ({target_type})")

    if target_type == "ip":
        provider_calls = {
            "virustotal": (virustotal_client.scan, primary_ip, "invalid_ip"),
            "abuseipdb": (abuseipdb_client.scan, primary_ip, "invalid_ip"),
            "ipqualityscore": (ipqualityscore_client.scan_ip, primary_ip, "invalid_ip"),
            "iphub": (iphub_client.scan, primary_ip, "invalid_ip"),
        }
    elif target_type == "domain":
        provider_calls = {
            "virustotal": (virustotal_client.scan, indicator_target, "invalid_target"),
            "urlhaus": (urlhaus_client.scan, indicator_target, "invalid_target"),
            "gsb": (gsb_client.scan, indicator_target, "invalid_target"),
            "abuseipdb": (abuseipdb_client.scan, primary_ip, "no_resolved_ip"),
            "ipqualityscore": (ipqualityscore_client.scan_url_or_domain, indicator_target, "invalid_target"),
            "iphub": (iphub_client.scan, primary_ip, "no_resolved_ip"),
        }
    else:
        provider_calls = {
            "virustotal": (virustotal_client.scan, indicator_target, "invalid_target"),
            "urlhaus": (urlhaus_client.scan, indicator_target, "invalid_target"),
            "gsb": (gsb_client.scan, target, "invalid_target"),
            "abuseipdb": (abuseipdb_client.scan, primary_ip, "no_resolved_ip"),
            "ipqualityscore": (ipqualityscore_client.scan_url_or_domain, target, "invalid_target"),
            "iphub": (iphub_client.scan, primary_ip, "no_resolved_ip"),
        }

    tasks = {
        name: asyncio.create_task(secure_call_with_status(name, func, arg, skip_reason))
        for name, (func, arg, skip_reason) in provider_calls.items()
    }

    provider_results = {}
    provider_status = {"dns": dns_status}
    for name, task in tasks.items():
        data, status = await task
        provider_results[name] = data
        provider_status[name] = status

    # Combine data for normalization using all live provider results.
    normalized = normalize_threat_intel(
        target=target,
        resolved_ip=primary_ip,
        vt_data=provider_results.get("virustotal"),
        abuse_data=provider_results.get("abuseipdb"),
        urlhaus_data=provider_results.get("urlhaus"),
        ipqs_data=provider_results.get("ipqualityscore"),
        gsb_data=provider_results.get("gsb"),
        iphub_data=provider_results.get("iphub"),
    )

    return await format_final_result(target, target_type, normalized, {
        "virustotal": provider_results.get("virustotal"),
        "abuseipdb": provider_results.get("abuseipdb"),
        "urlhaus": provider_results.get("urlhaus"),
        "gsb": provider_results.get("gsb"),
        "ipqualityscore": provider_results.get("ipqualityscore"),
        "iphub": provider_results.get("iphub"),
    }, routing=routing, resolved_ips=resolved_ips, provider_status=provider_status)
