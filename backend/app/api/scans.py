
from __future__ import annotations

import asyncio
import inspect
import logging
import math
from collections import Counter
from datetime import datetime

from fastapi import (
    APIRouter,
    BackgroundTasks,
    Depends,
    HTTPException,
)
from sqlalchemy.orm import Session

from app.database import get_db
from app.models.user import User
from app.models.scan import Scan
from app.models.finding import Finding
from app.core.deps import (
    get_current_user,
    require_premium,
)
from app.schemas.scan import ScanIn

from app.scanner.orchestrator import run_scan
from app.scanner.deep_scanner import DeepScanner
from app.scanner.url_validator import validate_url
from app.scanner.evidence_report import (
    build_evidence_report,
    normalize_modules,
)
from app.services.ai_service import (
    generate_premium_assessment,
    build_local_report,
)

logger = logging.getLogger(__name__)

router = APIRouter(
    prefix="/api/scans",
    tags=["scans"],
)

SCAN_TIMEOUT = 180
AI_TIMEOUT = 150


def get_owned_scan(db, scan_id, user_id):
    scan = (
        db.query(Scan)
        .filter(
            Scan.id == scan_id,
            Scan.user_id == user_id,
        )
        .first()
    )

    if scan is None:
        raise HTTPException(
            status_code=404,
            detail="Scan not found",
        )

    return scan


def serialize_finding(finding):
    return {
        "id": finding.id,
        "title": finding.title,
        "category": finding.category,
        "owasp": finding.owasp_category,
        "severity": finding.severity,
        "status": finding.status,
        "confidence": finding.confidence,
        "evidence": finding.evidence,
        "recommendation": finding.recommendation,
        "cvss_score": None,
        "cvss_vector": None,
    }


def normalize_finding(item):
    status = str(
        item.get("status", "POTENTIAL")
    ).upper()

    if status not in {
        "CONFIRMED", "POTENTIAL", "OBSERVED"
    }:
        status = "POTENTIAL"

    # Current scanner does not provide independent
    # exploitation proof for CONFIRMED findings.
    if status == "CONFIRMED":
        status = "POTENTIAL"

    severity = str(
        item.get("severity", "INFO")
    ).upper()

    if severity not in {
        "CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"
    }:
        severity = "INFO"

    try:
        confidence = float(
            item.get("confidence", 0.5)
        )

        if not math.isfinite(confidence):
            confidence = 0.5

        confidence = max(
            0.0,
            min(1.0, confidence),
        )

    except (ValueError, TypeError):
        confidence = 0.5

    return {
        "title": str(
            item.get("title")
            or "Security observation"
        )[:255],
        "category": str(
            item.get("category")
            or "Security"
        )[:120],
        "owasp": str(
            item.get("owasp")
            or item.get("owasp_category")
            or "Unknown"
        )[:80],
        "severity": severity,
        "status": status,
        "confidence": confidence,
        "evidence": str(
            item.get("evidence") or ""
        )[:20000],
        "recommendation": str(
            item.get("recommendation") or ""
        )[:5000],
    }


def persist_findings(db, scan_id, findings):
    existing = {
        (row.title, row.evidence)
        for row in (
            db.query(Finding)
            .filter(Finding.scan_id == scan_id)
            .all()
        )
    }

    saved = 0

    try:
        for item in findings:
            key = (
                item["title"],
                item["evidence"],
            )

            if key in existing:
                continue

            existing.add(key)

            db.add(Finding(
                scan_id=scan_id,
                title=item["title"],
                category=item["category"],
                owasp_category=item["owasp"],
                severity=item["severity"],
                status=item["status"],
                confidence=item["confidence"],
                evidence=item["evidence"],
                recommendation=item["recommendation"],
            ))

            saved += 1

        db.commit()

    except Exception:
        db.rollback()
        raise

    return saved


def basic_scan_worker(scan_id):
    generator = get_db()
    db = None

    try:
        db = next(generator)

        result = run_scan(
            db,
            scan_id,
        )

        if inspect.isawaitable(result):
            asyncio.run(result)

    except Exception:
        logger.exception(
            "Basic scan worker failed"
        )

        if db is not None:
            db.rollback()

            try:
                scan = (
                    db.query(Scan)
                    .filter(Scan.id == scan_id)
                    .first()
                )

                if scan:
                    scan.status = "FAILED"
                    scan.error_message = (
                        "Basic scan failed. "
                        "Check backend logs."
                    )
                    scan.completed_at = (
                        datetime.utcnow()
                    )
                    db.commit()

            except Exception:
                db.rollback()
                logger.exception(
                    "Could not update scan status"
                )

    finally:
        generator.close()


@router.post("")
async def create_scan(
    payload: ScanIn,
    background: BackgroundTasks,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
):
    try:
        target = validate_url(
            payload.url
        )

    except ValueError as exc:
        raise HTTPException(
            status_code=422,
            detail="Invalid target URL",
        ) from exc

    scan = Scan(
        user_id=user.id,
        target_url=target,
        status="QUEUED",
    )

    try:
        db.add(scan)
        db.commit()
        db.refresh(scan)

    except Exception:
        db.rollback()
        raise HTTPException(
            status_code=500,
            detail="Could not create scan",
        )

    background.add_task(
        basic_scan_worker,
        scan.id,
    )

    return {
        "scan_id": scan.id,
        "status": "QUEUED",
    }


@router.get("")
def list_scans(
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
):
    scans = (
        db.query(Scan)
        .filter(Scan.user_id == user.id)
        .order_by(Scan.id.desc())
        .all()
    )

    return [
        {
            "id": scan.id,
            "url": scan.target_url,
            "status": scan.status,
            "score": scan.score,
            "risk": scan.risk_level,
            "created_at": scan.created_at,
        }
        for scan in scans
    ]


@router.get("/{scan_id}")
def get_scan(
    scan_id: int,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
):
    scan = get_owned_scan(
        db,
        scan_id,
        user.id,
    )

    findings = (
        db.query(Finding)
        .filter(Finding.scan_id == scan.id)
        .order_by(Finding.id.asc())
        .all()
    )

    return {
        "id": scan.id,
        "url": scan.target_url,
        "status": scan.status,
        "score": scan.score,
        "score_type": "HEADER_SECURITY_SCORE",
        "risk": scan.risk_level,
        "error": scan.error_message,
        "created_at": scan.created_at,
        "completed_at": scan.completed_at,
        "findings": [
            serialize_finding(item)
            for item in findings
        ],
    }


@router.post("/{scan_id}/deep-scan-ai")
async def deep_scan_with_ai(
    scan_id: int,
    db: Session = Depends(get_db),
    user: User = Depends(require_premium),
):
    scan = get_owned_scan(
        db,
        scan_id,
        user.id,
    )

    if scan.status != "COMPLETED":
        raise HTTPException(
            status_code=409,
            detail=(
                "Basic scan must complete "
                "before Premium Deep Scan."
            ),
        )

    target_url = scan.target_url

    # The existing DeepScanner remains responsible
    # for actual network security testing.
    scanner = DeepScanner(
        target_url=target_url
    )

    try:
        raw_findings = await asyncio.wait_for(
            scanner.scan_all(),
            timeout=SCAN_TIMEOUT,
        )

    except asyncio.TimeoutError as exc:
        raise HTTPException(
            status_code=504,
            detail="Premium scan timed out",
        ) from exc

    except Exception as exc:
        logger.exception(
            "Premium scanner failed"
        )
        raise HTTPException(
            status_code=502,
            detail="Premium scanner failed",
        ) from exc

    if not isinstance(raw_findings, list):
        raise HTTPException(
            status_code=502,
            detail="Invalid scanner result",
        )

    findings = [
        normalize_finding(item)
        for item in raw_findings
        if isinstance(item, dict)
    ]

    modules = normalize_modules(
        scanner.module_results
    )

    errors = list(scanner.errors)
    inventory = scanner.inventory

    summary = dict(
        Counter(
            item["status"]
            for item in findings
        )
    )

    coverage = dict(
        Counter(
            item["status"]
            for item in modules
        )
    )

    technical_report = build_evidence_report(
        target_url=target_url,
        findings=findings,
        module_results=modules,
        errors=errors,
        inventory=inventory,
    )

    try:
        saved_count = persist_findings(
            db,
            scan.id,
            findings,
        )

    except Exception as exc:
        logger.exception(
            "Could not persist findings"
        )
        raise HTTPException(
            status_code=500,
            detail="Could not save findings",
        ) from exc

    # AI is analysis/reporting only.
    # It must not modify scanner findings.
    try:
        assessment = await asyncio.wait_for(
            generate_premium_assessment(
                target_url=target_url,
                findings=findings,
                module_results=modules,
            ),
            timeout=AI_TIMEOUT,
        )

    except asyncio.TimeoutError:
        assessment = {
            "ai_status": "TIMEOUT",
            "report_source": "LOCAL_FALLBACK",
            "model_results": {},
            "independent_reviews": {},
            "report": build_local_report(
                target_url,
                findings,
                "AI assessment timed out.",
            ),
            "models_completed": 0,
            "models_total": 3,
        }

    except Exception:
        logger.exception(
            "Premium AI assessment failed"
        )

        assessment = {
            "ai_status": "FAILED",
            "report_source": "LOCAL_FALLBACK",
            "model_results": {},
            "independent_reviews": {},
            "report": build_local_report(
                target_url,
                findings,
                "AI assessment failed.",
            ),
            "models_completed": 0,
            "models_total": 3,
        }

    # Keep technical evidence independent of
    # AI-generated interpretation.
    display_report = (
        technical_report
        + "\n\n---\n\n"
        + "## AI Assessment\n\n"
        + assessment["report"]
    )

    scanner_status = "COMPLETED"

    if (
        errors
        or coverage.get("ERROR", 0)
        or coverage.get("SKIPPED", 0)
        or coverage.get("PARTIAL", 0)
    ):
        scanner_status = "PARTIAL"

    return {
        "status": "success",
        "scanner_status": scanner_status,
        "scan_id": scan.id,
        "target_url": target_url,
        "scan_type": "PREMIUM_DEEP_SCAN",

        "findings_found": len(findings),
        "new_findings_saved": saved_count,

        "summary": {
            "confirmed": summary.get(
                "CONFIRMED", 0
            ),
            "potential": summary.get(
                "POTENTIAL", 0
            ),
            "observed": summary.get(
                "OBSERVED", 0
            ),
        },

        "coverage": {
            "total": len(modules),
            "completed": coverage.get(
                "COMPLETED", 0
            ),
            "partial": coverage.get(
                "PARTIAL", 0
            ),
            "skipped": coverage.get(
                "SKIPPED", 0
            ),
            "errors": coverage.get(
                "ERROR", 0
            ),
        },

        "module_results": modules,
        "findings": findings,
        "scanner_errors": errors[:30],

        "inventory_summary": {
            key: len(
                inventory.get(key, [])
            )
            for key in (
                "pages",
                "forms",
                "parameters",
                "scripts",
            )
        },

        "technical_report": technical_report,

        # Accurate AI execution metadata.
        "ai_status": assessment["ai_status"],
        "ai_report_source": assessment["report_source"],
        "ai_models": assessment["model_results"],
        "ai_models_completed": assessment[
            "models_completed"
        ],
        "ai_models_total": assessment[
            "models_total"
        ],
        "ai_independent_reviews": assessment[
            "independent_reviews"
        ],

        # Preserve the original frontend field.
        "ai_report": display_report,

        "cvss_available": False,
        "message": (
            "Assessment finished. Review real "
            "scanner evidence, module coverage, "
            "AI model status and limitations."
        ),
    }
