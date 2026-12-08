"""Authentication, RBAC user management, and login audit endpoints."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import List

from fastapi import APIRouter, Depends, HTTPException, Request, status
from sqlalchemy.orm import Session

from app.config import get_settings
from app.database import get_db
from app.models import User
from app.schemas import LoginRequest, TokenResponse, UserCreate, UserOut
from app.security import (
    create_access_token,
    get_client_ip,
    get_current_user,
    hash_password,
    rate_limiter,
    record_audit_log,
    require_roles,
    verify_password,
)

router = APIRouter(prefix="/api/auth", tags=["Authentication"])


@router.post("/login", response_model=TokenResponse)
def login(payload: LoginRequest, request: Request, db: Session = Depends(get_db)):
    """Authenticate user with scrypt verification and issue a signed JWT."""
    settings = get_settings()
    ip = get_client_ip(request)
    rate_limiter.check(f"login:{ip}", settings.LOGIN_RATE_LIMIT, settings.LOGIN_RATE_WINDOW_SECONDS)

    user = db.query(User).filter(User.username == payload.username.strip()).first()
    if not user or not verify_password(payload.password, user.password_hash):
        record_audit_log(
            db,
            actor_username=payload.username.strip()[:64] or "anonymous",
            actor_role="anonymous",
            action="USER_LOGIN_FAILED",
            resource_type="auth",
            resource_id=payload.username.strip()[:64],
            details={"reason": "invalid_credentials"},
            ip_address=ip,
        )
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid username or password.",
        )

    if not user.is_active:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="User account is disabled.",
        )

    user.last_login_at = datetime.now(timezone.utc)
    db.flush()
    record_audit_log(
        db,
        actor_username=user.username,
        actor_role=user.role,
        action="USER_LOGIN",
        resource_type="auth",
        resource_id=str(user.id),
        details={"role": user.role},
        ip_address=ip,
    )

    token = create_access_token(user)
    return TokenResponse(
        access_token=token,
        expires_in_minutes=settings.JWT_EXPIRE_MINUTES,
        user=UserOut.model_validate(user),
    )


@router.get("/me", response_model=UserOut)
def get_me(current_user: User = Depends(get_current_user)):
    """Return authenticated user profile."""
    return UserOut.model_validate(current_user)


@router.get("/users", response_model=List[UserOut])
def list_users(
    _admin: User = Depends(require_roles("admin")),
    db: Session = Depends(get_db),
):
    """List platform users (admin only)."""
    users = db.query(User).order_by(User.id.asc()).all()
    return [UserOut.model_validate(u) for u in users]


@router.post("/users", response_model=UserOut, status_code=status.HTTP_201_CREATED)
def create_user(
    payload: UserCreate,
    request: Request,
    admin: User = Depends(require_roles("admin")),
    db: Session = Depends(get_db),
):
    """Create a new RBAC user (admin only)."""
    existing = (
        db.query(User)
        .filter((User.username == payload.username) | (User.email == payload.email))
        .first()
    )
    if existing:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Username or email already exists.",
        )

    user = User(
        username=payload.username,
        email=payload.email,
        full_name=payload.full_name,
        password_hash=hash_password(payload.password),
        role=payload.role,
        is_active=True,
    )
    db.add(user)
    db.flush()
    record_audit_log(
        db,
        actor_username=admin.username,
        actor_role=admin.role,
        action="USER_CREATED",
        resource_type="user",
        resource_id=str(user.id),
        details={"created_username": user.username, "role": user.role},
        ip_address=get_client_ip(request),
    )
    return UserOut.model_validate(user)
