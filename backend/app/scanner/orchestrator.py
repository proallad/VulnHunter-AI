
from __future__ import annotations

import asyncio
import logging
from datetime import datetime
from typing import Any

from sqlalchemy.orm import Session

from app.models.scan import Scan
from app.models.finding import Finding

from app.scanner.url_validator import validate_url
from app.scanner.header_analyzer import analyze_headers


logger = logging.getLogger(__name__)

# Maximum time allowed for the header analyzer.
# This bounds asynchronous execution, provided the
# analyzer uses non-blocking I/O.
HEADER_SCAN_TIMEOUT = 15.0

VALID_SEVERITIES = {
    "INFO",
    "LOW",
    "MEDIUM",
    "HIGH",
    "CRITICAL",
}

VALID_FINDING_STATUSES = {
    "CONFIRMED",
    "POTENTIAL",
    "OBSERVED",
}


def _now() -> datetime:
    """
    Use naive UTC to match the existing Scan model,
    which already uses datetime.utcnow().
    """
    return datetime.utcnow()


def _safe_text(
    value: Any,
    fallback: str = "",
    limit: int = 5000,
) -> str:
    if value is None:
        return fallback

    text = str(value).strip()

    return text[:limit] if text else fallback


def _normalize_finding(
    raw: dict,
) -> dict:
    """
    Normalize scanner output before persistence.

    Header observations must not be promoted to
    confirmed exploitable vulnerabilities.
    """
    severity = _safe_text(
        raw.get("severity"),
        "INFO",
    ).upper()

    if severity not in VALID_SEVERITIES:
        severity = "INFO"

    # Header analysis is observational.
    status = "OBSERVED"

    try:
        confidence = float(
            raw.get("confidence", 0.9)
        )
    except (TypeError, ValueError):
        confidence = 0.9

    if not 0.0 <= confidence <= 1.0:
        confidence = 0.9

    return {
        "title": _safe_text(
            raw.get("title"),
            "Security configuration observation",
            255,
        ),
        "category": _safe_text(
            raw.get("category"),
            "Security Configuration",
            120,
        ),
        "owasp_category": _safe_text(
            raw.get(
                "owasp_category",
                raw.get("owasp", "A05:2021"),
            ),
            "A05:2021",
            50,
        ),
        "severity": severity,
        "status": status,
        "confidence": confidence,
        "evidence": _safe_text(
            raw.get("evidence"),
            "No technical evidence supplied.",
            20000,
        ),
        "recommendation": _safe_text(
            raw.get("recommendation"),
            "Review the configuration.",
            5000,
        ),
    }


async def run_scan(
    db: Session,
    scan_id: int,
) -> None:
    """
    ThreatGuard AI - Basic Security Assessment

    Workflow:
      1. Load scan
      2. Mark RUNNING
      3. Validate target URL
      4. Execute bounded header analysis
      5. Validate scanner response
      6. Save findings
      7. Persist score and COMPLETED status
      8. Persist FAILED status on errors

    This is a Basic HTTP security assessment,
    not an active exploit verification engine.
    """

    scan = (
        db.query(Scan)
        .filter(Scan.id == scan_id)
        .first()
    )

    if scan is None:
        logger.error(
            "Scan not found: scan_id=%s",
            scan_id,
        )
        return

    logger.info(
        "ThreatGuard Basic Scan started: id=%s",
        scan_id,
    )

    try:
        # --------------------------------------------------
        # 1. MARK RUNNING
        # --------------------------------------------------

        scan.status = "RUNNING"
        scan.error_message = None
        scan.completed_at = None

        db.commit()

        # --------------------------------------------------
        # 2. VALIDATE TARGET
        # --------------------------------------------------

        target_url = validate_url(
            scan.target_url
        )

        logger.info(
            "Target validation completed: scan_id=%s",
            scan_id,
        )

        # --------------------------------------------------
        # 3. ANALYZE HTTP SECURITY
        # --------------------------------------------------

        scan.status = "ANALYZING"
        db.commit()

        result = await asyncio.wait_for(
            analyze_headers(target_url),
            timeout=HEADER_SCAN_TIMEOUT,
        )

        # --------------------------------------------------
        # 4. VALIDATE RESULT
        # --------------------------------------------------

        if not isinstance(result, dict):
            raise ValueError(
                "Header analyzer returned invalid data"
            )

        if result.get("error"):
            raise RuntimeError(
                _safe_text(
                    result["error"],
                    "Header analysis failed",
                    500,
                )
            )

        raw_findings = result.get(
            "findings", []
        )

        if not isinstance(raw_findings, list):
            raise ValueError(
                "Header analyzer returned "
                "an invalid findings list"
            )

        score = result.get("score")

        if score is None:
            raise ValueError(
                "Header analyzer did not return a score"
            )

        try:
            score = float(score)
        except (ValueError, TypeError):
            raise ValueError(
                "Invalid header security score"
            )

        if not 0 <= score <= 100:
            raise ValueError(
                "Header security score out of range"
            )

        risk_level = _safe_text(
            result.get("risk_level"),
            "UNKNOWN",
            50,
        )

        # --------------------------------------------------
        # 5. SAVE FINDINGS
        # --------------------------------------------------

        # Prevent duplicate header findings if this
        # basic scan is executed again.
        existing_findings = (
            db.query(Finding)
            .filter(Finding.scan_id == scan_id)
            .all()
        )

        existing_keys = {
            (
                item.title,
                item.evidence,
            )
            for item in existing_findings
        }

        saved_count = 0

        for raw in raw_findings:
            if not isinstance(raw, dict):
                logger.warning(
                    "Invalid finding skipped: scan_id=%s",
                    scan_id,
                )
                continue

            item = _normalize_finding(raw)

            key = (
                item["title"],
                item["evidence"],
            )

            if key in existing_keys:
                continue

            db.add(
                Finding(
                    scan_id=scan_id,
                    title=item["title"],
                    category=item["category"],
                    owasp_category=item[
                        "owasp_category"
                    ],
                    severity=item["severity"],
                    status=item["status"],
                    confidence=item["confidence"],
                    evidence=item["evidence"],
                    recommendation=item[
                        "recommendation"
                    ],
                )
            )

            existing_keys.add(key)
            saved_count += 1

        # --------------------------------------------------
        # 6. SAVE FINAL RESULT
        # --------------------------------------------------

        scan.score = score
        scan.risk_level = risk_level
        scan.status = "COMPLETED"
        scan.error_message = None
        scan.completed_at = _now()

        db.commit()

        logger.info(
            "ThreatGuard Basic Scan completed: "
            "id=%s score=%s findings=%s",
            scan_id,
            score,
            saved_count,
        )

    except asyncio.TimeoutError:
        logger.error(
            "Basic Scan timed out: id=%s",
            scan_id,
        )

        db.rollback()

        _mark_failed(
            db,
            scan_id,
            (
                "HTTP header analysis exceeded "
                f"{HEADER_SCAN_TIMEOUT:.0f} seconds."
            ),
        )

    except Exception as exc:
        logger.exception(
            "Basic Scan failed: id=%s",
            scan_id,
        )

        db.rollback()

        _mark_failed(
            db,
            scan_id,
            (
                f"{type(exc).__name__}: "
                f"{_safe_text(exc, 'Scan failed', 500)}"
            ),
        )


def _mark_failed(
    db: Session,
    scan_id: int,
    error_message: str,
) -> None:
    """
    Persist failure after rolling back any
    unsuccessful transaction.
    """
    try:
        scan = (
            db.query(Scan)
            .filter(Scan.id == scan_id)
            .first()
        )

        if scan is None:
            return

        scan.status = "FAILED"
        scan.error_message = _safe_text(
            error_message,
            "Scan failed",
            1000,
        )
        scan.completed_at = _now()

        db.commit()

        logger.warning(
            "Scan marked FAILED: id=%s",
            scan_id,
        )

    except Exception:
        db.rollback()

        logger.exception(
            "Unable to persist failure: id=%s",
            scan_id,
        )
