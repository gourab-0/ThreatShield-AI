import logging
import json
import base64
from flask import Blueprint, jsonify, request
from sqlalchemy import func, text
from sqlalchemy.orm import Session

from app.database import get_db, engine
from app.models.scan import Scan, ScanVerdict, ScanIOC, ScanMitre
from app.services.threat_intel.runner import run_scan
from app.services.threat_intel.runner_file import run_file_scan

logger = logging.getLogger("threatshield.scans")
scans_bp = Blueprint("scans", __name__)

def _json_error(message: str, status_code: int, code: str | None = None):
    payload = {"error": message}
    if code:
        payload["code"] = code
    return jsonify(payload), status_code


def _extract_user_id_from_token() -> str | None:
    auth = request.headers.get("Authorization", "")
    if not auth.lower().startswith("bearer "):
        return None

    token = auth.split(" ", 1)[1].strip()
    parts = token.split(".")
    if len(parts) < 2:
        return None

    payload = parts[1]
    payload += "=" * (-len(payload) % 4)
    try:
        decoded = base64.urlsafe_b64decode(payload.encode("utf-8")).decode("utf-8")
        claims = json.loads(decoded)
        sub = claims.get("sub")
        return str(sub) if sub else None
    except Exception:
        return None


def _extract_scan_owner(scan: Scan) -> str | None:
    rec = scan.recommended_actions or {}
    if not isinstance(rec, dict):
        return None
    meta = rec.get("meta", {})
    if not isinstance(meta, dict):
        return None
    user_id = meta.get("user_id")
    return str(user_id) if user_id else None


def _with_user_metadata(result: dict, user_id: str | None) -> dict:
    if not user_id:
        return result
    rec = result.get("recommended_actions")
    if not isinstance(rec, dict):
        rec = {"immediate": [], "short_term": [], "compliance": [], "meta": {}}
        result["recommended_actions"] = rec
    meta = rec.get("meta")
    if not isinstance(meta, dict):
        meta = {}
        rec["meta"] = meta
    meta["user_id"] = user_id
    return result


def _persist_observability_artifacts(scan_id: str, result: dict, file_info: dict | None = None):
    provider_status = result.get("provider_status") or (result.get("recommended_actions") or {}).get("meta", {}).get("provider_status", {})
    if not isinstance(provider_status, dict):
        provider_status = {}

    try:
        with engine.begin() as conn:
            for provider, status in provider_status.items():
                conn.execute(
                    text(
                        """
                        INSERT INTO scan_provider_results (scan_id, provider, status, created_at)
                        VALUES (:scan_id, :provider, :status, now())
                        """
                    ),
                    {"scan_id": scan_id, "provider": str(provider), "status": str(status)},
                )

            if isinstance(file_info, dict) and file_info:
                conn.execute(
                    text(
                        """
                        INSERT INTO scan_files (scan_id, sha256, filename, size_bytes, created_at)
                        VALUES (:scan_id, :sha256, :filename, :size_bytes, now())
                        """
                    ),
                    {
                        "scan_id": scan_id,
                        "sha256": file_info.get("sha256"),
                        "filename": result.get("target"),
                        "size_bytes": file_info.get("size"),
                    },
                )
    except Exception as exc:
        logger.info(f"Observability tables not available or insert failed (non-blocking): {exc}")

def _serialize_scan(scan: Scan):
    rec = scan.recommended_actions or {}
    meta = rec.get("meta", {}) if isinstance(rec, dict) else {}
    snapshot = meta.get("analysis_snapshot", {}) if isinstance(meta, dict) else {}
    return {
        "id": str(scan.id),
        "target": scan.target,
        "target_type": scan.target_type,
        "risk_score": snapshot.get("risk_score", scan.risk_score),
        "severity": snapshot.get("severity", scan.severity),
        "ai_summary": scan.ai_summary,
        "recommended_actions": scan.recommended_actions,
        "confidence_score": meta.get("confidence_score"),
        "risk_breakdown": meta.get("risk_breakdown"),
        "analysis_snapshot": snapshot,
        "consistency_check": meta.get("consistency_check", "unknown"),
        "consistency_notes": meta.get("consistency_notes", "No consistency information available."),
        "api_correlation": meta.get("api_correlation", []),
        "analyst_notes": meta.get("analyst_notes"),
        "ioc_sources": meta.get("ioc_sources", {"ips": [], "domains": [], "hashes": [], "emails": []}),
        "provider_status": meta.get("provider_status", {}),
        "user_id": meta.get("user_id"),
        "scanned_at": str(scan.scanned_at),
    }

def _serialize_iocs(scan: Scan):
    iocs = {"ips": [], "domains": [], "hashes": [], "emails": []}
    type_map = {"ip": "ips", "domain": "domains", "hash": "hashes", "email": "emails"}
    for ioc in scan.iocs:
        key = type_map.get(ioc.ioc_type)
        if key:
            iocs[key].append(ioc.value)
    return iocs

async def _save_scan_result(db: Session, result: dict) -> Scan:
    scan_record = Scan(
        target=result["target"],
        target_type=result["target_type"],
        risk_score=result["risk_score"],
        severity=result["severity"],
        ai_summary=result.get("ai_summary"),
        recommended_actions=result.get("recommended_actions")
    )
    db.add(scan_record)
    db.flush()
    
    for source, v in result.get("verdicts", {}).items():
        db.add(ScanVerdict(
            scan_id=scan_record.id,
            source=source,
            verdict=v["verdict"],
            detail=v["detail"]
        ))
        
    iocs = result.get("iocs", {})
    for ip in iocs.get("ips", []):
        db.add(ScanIOC(scan_id=scan_record.id, ioc_type="ip", value=ip))
    for dom in iocs.get("domains", []):
        db.add(ScanIOC(scan_id=scan_record.id, ioc_type="domain", value=dom))
    for h in iocs.get("hashes", []):
        db.add(ScanIOC(scan_id=scan_record.id, ioc_type="hash", value=h))
    for email in iocs.get("emails", []):
        db.add(ScanIOC(scan_id=scan_record.id, ioc_type="email", value=email))
        
    for m in result.get("mitre_tactics", []):
        db.add(ScanMitre(
            scan_id=scan_record.id,
            tactic_id=m["tactic_id"],
            tactic_name=m["tactic_name"],
            tactic_type=m["tactic_type"]
        ))
        
    db.commit()
    return scan_record

@scans_bp.route("/scan", methods=["POST"])
async def create_scan():
    db: Session = get_db()
    user_id = _extract_user_id_from_token()
    try:
        payload = request.get_json(force=True) or {}
    except Exception:
        return _json_error("Invalid JSON payload", 400)

    target = str(payload.get("target", "")).strip()
    if not target:
        return _json_error("Target cannot be empty", 400)

    try:
        result = await run_scan(target)
        result = _with_user_metadata(result, user_id)
        scan_record = await _save_scan_result(db, result)
        _persist_observability_artifacts(str(scan_record.id), result)
        
        result["id"] = str(scan_record.id)
        result["scanned_at"] = str(scan_record.scanned_at)
        return jsonify(result)
    except Exception:
        db.rollback()
        logger.exception("Failed to create scan")
        return _json_error("Scan failed. Please retry and review provider diagnostics.", 500, "SCAN_CREATE_FAILED")

@scans_bp.route("/scan/file", methods=["POST"])
async def create_file_scan():
    db: Session = get_db()
    user_id = _extract_user_id_from_token()
    if "file" not in request.files:
        return _json_error("No file provided", 400)

    f = request.files["file"]
    file_bytes = f.read()

    MAX_BYTES = 25 * 1024 * 1024  # 25 MB
    if len(file_bytes) > MAX_BYTES:
        return _json_error("File too large (max 25MB)", 400)

    try:
        result = await run_file_scan(file_bytes, f.filename)
        result = _with_user_metadata(result, user_id)
        scan_record = await _save_scan_result(db, result)
        _persist_observability_artifacts(str(scan_record.id), result, result.get("file_info"))
        
        result["id"] = str(scan_record.id)
        result["scanned_at"] = str(scan_record.scanned_at)
        return jsonify(result)
    except Exception:
        db.rollback()
        logger.exception("Failed to create file scan")
        return _json_error("File scan failed. Please retry and review provider diagnostics.", 500, "FILE_SCAN_CREATE_FAILED")

@scans_bp.route("/scans/recent", methods=["GET"])
async def get_recent_scans():
    db: Session = get_db()
    user_id = _extract_user_id_from_token()
    try:
        limit = int(request.args.get("limit", 10))
    except (TypeError, ValueError):
        limit = 10

    limit = max(1, min(500, limit))
    scans = db.query(Scan).order_by(Scan.scanned_at.desc()).all()
    if user_id:
        scans = [s for s in scans if _extract_scan_owner(s) == user_id]
    scans = scans[:limit]
    return jsonify([_serialize_scan(scan) for scan in scans])

@scans_bp.route("/scans/stats", methods=["GET"])
async def get_scan_stats():
    db: Session = get_db()
    user_id = _extract_user_id_from_token()

    if user_id:
        scans = db.query(Scan).order_by(Scan.scanned_at.desc()).all()
        scans = [s for s in scans if _extract_scan_owner(s) == user_id]
        total_scans = len(scans)
        malicious_count = sum(1 for s in scans if s.severity == "MALICIOUS")
        suspicious_count = sum(1 for s in scans if s.severity == "SUSPICIOUS")
        safe_count = sum(1 for s in scans if s.severity == "SAFE")
        avg_risk = (sum(float(s.risk_score or 0) for s in scans) / total_scans) if total_scans else None
        latest_scanned_at = scans[0].scanned_at if scans else None
    else:
        total_scans = db.query(func.count(Scan.id)).scalar() or 0
        malicious_count = db.query(func.count(Scan.id)).filter(Scan.severity == "MALICIOUS").scalar() or 0
        suspicious_count = db.query(func.count(Scan.id)).filter(Scan.severity == "SUSPICIOUS").scalar() or 0
        safe_count = db.query(func.count(Scan.id)).filter(Scan.severity == "SAFE").scalar() or 0
        avg_risk = db.query(func.avg(Scan.risk_score)).scalar()
        latest_scanned_at = db.query(func.max(Scan.scanned_at)).scalar()

    return jsonify({
        "total_scans": int(total_scans),
        "malicious_count": int(malicious_count),
        "suspicious_count": int(suspicious_count),
        "safe_count": int(safe_count),
        "average_risk_score": round(float(avg_risk), 2) if avg_risk is not None else 0,
        "latest_scanned_at": str(latest_scanned_at) if latest_scanned_at else None,
    })

@scans_bp.route("/scan/<scan_id>", methods=["GET"])
async def get_scan(scan_id: str):
    db: Session = get_db()
    user_id = _extract_user_id_from_token()
    scan = db.query(Scan).filter(Scan.id == scan_id).first()
    if not scan:
        return _json_error("Scan not found", 404)
    if user_id and _extract_scan_owner(scan) != user_id:
        return _json_error("Scan not found", 404)

    verdicts = {v.source: {"verdict": v.verdict, "detail": v.detail} for v in scan.verdicts}
    mitre_tactics = [{"tactic_id": m.tactic_id, "tactic_name": m.tactic_name, "tactic_type": m.tactic_type} for m in scan.mitre_tactics]

    payload = _serialize_scan(scan)
    payload["verdicts"] = verdicts
    payload["iocs"] = _serialize_iocs(scan)
    payload["mitre_tactics"] = mitre_tactics
    return jsonify(payload)

@scans_bp.route("/scan/<scan_id>/iocs", methods=["GET"])
async def get_scan_iocs(scan_id: str):
    db: Session = get_db()
    user_id = _extract_user_id_from_token()
    scan = db.query(Scan).filter(Scan.id == scan_id).first()
    if not scan:
        return _json_error("Scan not found", 404)
    if user_id and _extract_scan_owner(scan) != user_id:
        return _json_error("Scan not found", 404)

    return jsonify(_serialize_iocs(scan))
