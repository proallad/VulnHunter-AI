
from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session

from app.database import get_db
from app.models.user import User
from app.models.audit_log import AuditLog
from app.schemas.auth import RegisterIn, LoginIn, TokenOut, UserOut
from app.core.security import (
    hash_password,
    verify_password,
    create_access_token,
)
from app.core.deps import get_current_user

router = APIRouter(prefix="/api/auth", tags=["auth"])


def log_event(db, user_id, action, detail=None):
    db.add(AuditLog(
        user_id=user_id,
        action=action,
        detail=detail,
    ))
    db.commit()


@router.post("/register", response_model=TokenOut)
def register(payload: RegisterIn, db: Session = Depends(get_db)):
    if db.query(User).filter(User.email == payload.email).first():
        raise HTTPException(
            status_code=400,
            detail="Email already registered",
        )

    user = User(
        name=payload.name,
        email=payload.email,
        password_hash=hash_password(payload.password),
        role="USER",
        plan="FREE",
        is_active=True,
    )

    db.add(user)
    db.commit()
    db.refresh(user)

    log_event(db, user.id, "REGISTER", "New account registered")

    token = create_access_token({"sub": str(user.id)})
    return {"access_token": token, "user": user}


@router.post("/login", response_model=TokenOut)
def login(payload: LoginIn, db: Session = Depends(get_db)):
    user = db.query(User).filter(
        User.email == payload.email
    ).first()

    if not user:
        # Avoid storing attempted passwords or unknown emails.
        log_event(db, None, "LOGIN_FAILED", "Unknown account")
        raise HTTPException(
            status_code=401,
            detail="Invalid credentials",
        )

    if not verify_password(payload.password, user.password_hash):
        log_event(
            db,
            user.id,
            "LOGIN_FAILED",
            "Invalid credentials",
        )
        raise HTTPException(
            status_code=401,
            detail="Invalid credentials",
        )

    if not user.is_active:
        log_event(
            db,
            user.id,
            "LOGIN_BLOCKED",
            "Inactive account attempted login",
        )
        raise HTTPException(
            status_code=403,
            detail="Account is disabled",
        )

    log_event(db, user.id, "LOGIN_SUCCESS", "User authenticated")

    token = create_access_token({"sub": str(user.id)})
    return {"access_token": token, "user": user}


@router.get("/me", response_model=UserOut)
def me(user: User = Depends(get_current_user)):
    return user
