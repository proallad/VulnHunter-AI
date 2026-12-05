from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session
from sqlalchemy import func

from app.database import get_db
from app.models.user import User
from app.models.scan import Scan
from app.models.finding import Finding
from app.core.deps import get_current_user

router = APIRouter(prefix="/api/dashboard", tags=["dashboard"])


@router.get("/summary")
def summary(
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
):
    """Return dashboard summary stats for the current user."""
    scans_query = db.query(Scan).filter(Scan.user_id == user.id)

    total_scans = scans_query.count()
    completed = scans_query.filter(Scan.status == "COMPLETED").count()
    failed = scans_query.filter(Scan.status == "FAILED").count()

    avg_score = (
        db.query(func.avg(Scan.score))
        .filter(Scan.user_id == user.id, Scan.score.isnot(None))
        .scalar()
        or 0
    )

    # Severity counts across all findings of this user's scans
    scan_ids = [s.id for s in scans_query.all()]
    severity_counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "INFO": 0}

    if scan_ids:
        findings = (
            db.query(Finding.severity, func.count(Finding.id))
            .filter(Finding.scan_id.in_(scan_ids))
            .group_by(Finding.severity)
            .all()
        )
        for severity, count in findings:
            if severity in severity_counts:
                severity_counts[severity] = count

    return {
        "total_scans": total_scans,
        "completed": completed,
        "failed": failed,
        "average_score": round(float(avg_score), 1),
        "severity_counts": severity_counts,
    }


@router.get("/recent")
def recent_scans(
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
):
    """Return the 10 most recent scans for the current user."""
    scans = (
        db.query(Scan)
        .filter(Scan.user_id == user.id)
        .order_by(Scan.id.desc())
        .limit(10)
        .all()
    )

    return [
        {
            "id": s.id,
            "url": s.target_url,
            "status": s.status,
            "score": s.score,
            "risk": s.risk_level,
            "created_at": s.created_at,
        }
        for s in scans
    ]