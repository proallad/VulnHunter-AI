
from datetime import datetime, timedelta, timezone
from urllib.parse import urlsplit, urlunsplit

from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy import func
from sqlalchemy.orm import Session

from app.database import get_db
from app.models.user import User
from app.models.scan import Scan
from app.models.audit_log import AuditLog
from app.core.deps import require_admin

router = APIRouter(prefix="/api/admin", tags=["admin"])


def record(db, user_id, action, detail):
    db.add(AuditLog(
        user_id=user_id,
        action=action,
        detail=detail,
    ))
    db.commit()


def safe_target(url):
    """Hide credentials and query parameters in admin scan listings."""
    try:
        parts = urlsplit(url or "")
        hostname = parts.hostname or ""
        if not hostname:
            return "[invalid target]"

        host = f"[{hostname}]" if ":" in hostname else hostname
        if parts.port:
            host += f":{parts.port}"

        return urlunsplit((
            parts.scheme,
            host,
            parts.path,
            "",
            "",
        ))
    except ValueError:
        return "[invalid target]"


@router.get("/stats")
def admin_stats(
    db: Session = Depends(get_db),
    admin: User = Depends(require_admin),
):
    since = datetime.now(timezone.utc).replace(
        tzinfo=None
    ) - timedelta(hours=24)

    return {
        "total_users": db.query(func.count(User.id)).scalar() or 0,
        "active_users": db.query(func.count(User.id)).filter(
            User.is_active.is_(True)
        ).scalar() or 0,
        "premium_users": db.query(func.count(User.id)).filter(
            User.plan == "PREMIUM",
            User.is_active.is_(True),
        ).scalar() or 0,
        "total_scans": db.query(func.count(Scan.id)).scalar() or 0,
        "completed_scans": db.query(func.count(Scan.id)).filter(
            Scan.status == "COMPLETED"
        ).scalar() or 0,
        "logins_24h": db.query(func.count(AuditLog.id)).filter(
            AuditLog.action == "LOGIN_SUCCESS",
            AuditLog.created_at >= since,
        ).scalar() or 0,
        "failed_logins_24h": db.query(func.count(AuditLog.id)).filter(
            AuditLog.action == "LOGIN_FAILED",
            AuditLog.created_at >= since,
        ).scalar() or 0,
    }


@router.get("/users")
def get_users(
    limit: int = Query(100, ge=1, le=500),
    offset: int = Query(0, ge=0),
    db: Session = Depends(get_db),
    admin: User = Depends(require_admin),
):
    users = (
        db.query(User)
        .order_by(User.id.desc())
        .offset(offset)
        .limit(limit)
        .all()
    )

    return [
        {
            "id": u.id,
            "name": u.name,
            "email": u.email,
            "role": u.role,
            "plan": u.plan,
            "is_active": u.is_active,
            "joined_at": u.created_at,
        }
        for u in users
    ]


@router.get("/scans")
def get_scans(
    limit: int = Query(100, ge=1, le=500),
    offset: int = Query(0, ge=0),
    db: Session = Depends(get_db),
    admin: User = Depends(require_admin),
):
    scans = (
        db.query(Scan, User.email)
        .outerjoin(User, Scan.user_id == User.id)
        .order_by(Scan.id.desc())
        .offset(offset)
        .limit(limit)
        .all()
    )

    return [
        {
            "id": scan.id,
            "user_id": scan.user_id,
            "user_email": email,
            "url": safe_target(scan.target_url),
            "status": scan.status,
            "score": scan.score,
            "risk": scan.risk_level,
            "created_at": scan.created_at,
            "completed_at": scan.completed_at,
        }
        for scan, email in scans
    ]


@router.get("/activity")
def get_activity(
    limit: int = Query(100, ge=1, le=500),
    offset: int = Query(0, ge=0),
    db: Session = Depends(get_db),
    admin: User = Depends(require_admin),
):
    rows = (
        db.query(AuditLog, User.email)
        .outerjoin(User, AuditLog.user_id == User.id)
        .order_by(AuditLog.id.desc())
        .offset(offset)
        .limit(limit)
        .all()
    )

    return [
        {
            "id": log.id,
            "user_id": log.user_id,
            "email": email,
            "action": log.action,
            "detail": log.detail,
            "created_at": log.created_at,
        }
        for log, email in rows
    ]


@router.get("/users/{user_id}/activity")
def user_activity(
    user_id: int,
    limit: int = Query(100, ge=1, le=500),
    db: Session = Depends(get_db),
    admin: User = Depends(require_admin),
):
    user = db.get(User, user_id)
    if not user:
        raise HTTPException(404, "User not found")

    logs = (
        db.query(AuditLog)
        .filter(AuditLog.user_id == user_id)
        .order_by(AuditLog.id.desc())
        .limit(limit)
        .all()
    )

    return {
        "user_id": user.id,
        "email": user.email,
        "events": [
            {
                "action": log.action,
                "detail": log.detail,
                "created_at": log.created_at,
            }
            for log in logs
        ],
    }


@router.post("/users/{user_id}/upgrade")
def upgrade_user(
    user_id: int,
    db: Session = Depends(get_db),
    admin: User = Depends(require_admin),
):
    user = db.get(User, user_id)
    if not user:
        raise HTTPException(404, "User not found")

    if user.role == "ADMIN":
        raise HTTPException(
            403,
            "Admin accounts cannot be changed here",
        )

    if user.plan == "PREMIUM":
        return {
            "status": "success",
            "message": "User already has PREMIUM plan",
        }

    user.plan = "PREMIUM"
    record(
        db,
        admin.id,
        "ADMIN_UPGRADE",
        f"Upgraded user ID {user_id} to PREMIUM",
    )

    return {
        "status": "success",
        "message": "User upgraded to PREMIUM",
    }


@router.post("/users/{user_id}/toggle-status")
def toggle_user_status(
    user_id: int,
    db: Session = Depends(get_db),
    admin: User = Depends(require_admin),
):
    user = db.get(User, user_id)
    if not user:
        raise HTTPException(404, "User not found")

    if user.id == admin.id:
        raise HTTPException(
            403,
            "You cannot block your own admin account",
        )

    if user.role == "ADMIN":
        raise HTTPException(
            403,
            "Admin accounts cannot be blocked here",
        )

    user.is_active = not user.is_active
    status = "Active" if user.is_active else "Blocked"

    record(
        db,
        admin.id,
        "ADMIN_USER_STATUS",
        f"User ID {user_id} changed to {status}",
    )

    return {
        "status": "success",
        "message": f"User is now {status}",
    }
