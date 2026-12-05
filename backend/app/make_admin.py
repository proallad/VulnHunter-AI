from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session
from app.database import get_db
from app.models.user import User
from app.models.scan import Scan
from app.core.deps import get_current_user

router = APIRouter(prefix="/api/admin", tags=["admin"])

# ১. অ্যাডমিন অ্যাক্সেস কন্ট্রোল (গার্ড)
def require_admin(current_user: User = Depends(get_current_user)) -> User:
    if current_user.role != "ADMIN":
        raise HTTPException(status_code=403, detail="Admin access required")
    return current_user

# ২. গ্লোবাল স্ট্যাটস (ড্যাশবোর্ডের জন্য)
@router.get("/stats")
def get_admin_stats(
    db: Session = Depends(get_db), 
    admin: User = Depends(require_admin)
):
    total_users = db.query(User).count()
    total_scans = db.query(Scan).count()
    premium_users = db.query(User).filter(User.plan == "PREMIUM").count()
    
    return {
        "total_users": total_users,
        "total_scans": total_scans,
        "premium_users": premium_users
    }

# ৩. সব ইউজারের লিস্ট
@router.get("/users")
def get_all_users(
    db: Session = Depends(get_db), 
    admin: User = Depends(require_admin)
):
    users = db.query(User).all()
    return [
        {
            "id": u.id,
            "name": u.name,
            "email": u.email,
            "role": u.role,
            "plan": u.plan,
            "is_active": u.is_active,
            "joined_at": u.created_at
        }
        for u in users
    ]

# ৪. প্ল্যাটফর্মের সব স্ক্যান (শেষ ১০০টি)
@router.get("/scans")
def get_all_scans(
    db: Session = Depends(get_db), 
    admin: User = Depends(require_admin)
):
    scans = db.query(Scan).order_by(Scan.id.desc()).limit(100).all()
    return [
        {
            "id": s.id,
            "user_id": s.user_id,
            "url": s.target_url,
            "status": s.status,
            "score": s.score,
            "risk": s.risk_level,
            "created_at": s.created_at
        }
        for s in scans
    ]

# ৫. ইউজারকে প্রিমিয়াম বানানো
@router.post("/users/{user_id}/upgrade")
def upgrade_user(
    user_id: int,
    db: Session = Depends(get_db),
    admin: User = Depends(require_admin)
):
    user = db.query(User).filter(User.id == user_id).first()
    if not user:
        raise HTTPException(status_code=404, detail="User not found")
    
    user.plan = "PREMIUM"
    db.commit()
    return {"status": "success", "message": f"{user.email} upgraded to PREMIUM"}

# ৬. ইউজারকে ব্লক/আনব্লক করা
@router.post("/users/{user_id}/toggle-status")
def toggle_user_status(
    user_id: int,
    db: Session = Depends(get_db),
    admin: User = Depends(require_admin)
):
    user = db.query(User).filter(User.id == user_id).first()
    if not user:
        raise HTTPException(status_code=404, detail="User not found")
    
    user.is_active = not user.is_active
    db.commit()
    status = "Active" if user.is_active else "Blocked"
    return {"status": "success", "message": f"{user.email} is now {status}"}