"""Security primitives: scrypt password hashing, JWT auth, RBAC dependencies, rate limiting, and tamper-evident audit logging."""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import threading
import time
from collections import defaultdict, deque
from datetime import datetime, timedelta, timezone
from typing import Any, Callable, Deque, Dict, Optional

import jwt
from fastapi import Depends, HTTPException, Request, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from sqlalchemy.orm import Session

from app.config import get_settings
from app.database import get_db
from app.models import AuditLog, User


bearer_scheme = HTTPBearer(auto_error=False)
GENESIS_HASH = "0" * 64


def hash_password(password: str) -> str:
    """Hash a password with a per-user random salt using scrypt."""
    salt = os.urandom(16)
    derived = hashlib.scrypt(password.encode("utf-8"), salt=salt, n=2**14, r=8, p=1, dklen=32)
    return f"scrypt${salt.hex()}${derived.hex()}"


def verify_password(password: str, stored_hash: str) -> bool:
    """Constant-time verification against a stored scrypt hash."""
    try:
        algo, salt_hex, key_hex = stored_hash.split("$", 2)
        if algo != "scrypt":
            return False
        salt = bytes.fromhex(salt_hex)
        expected = bytes.fromhex(key_hex)
        candidate = hashlib.scrypt(password.encode("utf-8"), salt=salt, n=2**14, r=8, p=1, dklen=32)
        return hmac.compare_digest(candidate, expected)
    except Exception:
        return False


def create_access_token(user: User) -> str:
    """Issue a signed HS256 JWT containing user identity and role."""
    settings = get_settings()
    now = datetime.now(timezone.utc)
    payload = {
        "sub": user.username,
        "uid": user.id,
        "role": user.role,
        "iat": int(now.timestamp()),
        "exp": int((now + timedelta(minutes=settings.JWT_EXPIRE_MINUTES)).timestamp()),
    }
    return jwt.encode(payload, settings.get_jwt_secret(), algorithm=settings.JWT_ALGORITHM)


def decode_access_token(token: str) -> Dict[str, Any]:
    """Verify and decode a JWT."""
    settings = get_settings()
    try:
        return jwt.decode(
            token,
            settings.get_jwt_secret(),
            algorithms=[settings.JWT_ALGORITHM],
            options={"require": ["sub", "uid", "role", "exp"]},
        )
    except jwt.ExpiredSignatureError as exc:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authentication token has expired.",
        ) from exc
    except jwt.InvalidTokenError as exc:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid authentication token.",
        ) from exc


def get_client_ip(request: Request) -> str:
    """Extract client IP safely for audit logs and rate limiting."""
    forwarded = request.headers.get("x-forwarded-for")
    if forwarded:
        return forwarded.split(",")[0].strip()[:64]
    if request.client and request.client.host:
        return request.client.host[:64]
    return "unknown"


def get_current_user(
    credentials: Optional[HTTPAuthorizationCredentials] = Depends(bearer_scheme),
    db: Session = Depends(get_db),
) -> User:
    """Authenticate current user from Bearer JWT."""
    if credentials is None or credentials.scheme.lower() != "bearer":
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Missing Bearer authentication token.",
        )
    payload = decode_access_token(credentials.credentials)
    user = db.query(User).filter(User.id == payload["uid"], User.username == payload["sub"]).first()
    if not user or not user.is_active:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="User account is inactive or does not exist.",
        )
    return user


def require_roles(*allowed_roles: str) -> Callable[[User], User]:
    """RBAC dependency factory enforcing allowed roles."""

    def _checker(current_user: User = Depends(get_current_user)) -> User:
        if current_user.role not in allowed_roles:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"Role '{current_user.role}' is not authorized for this action. Required: {', '.join(allowed_roles)}.",
            )
        return current_user

    return _checker


class SlidingWindowRateLimiter:
    """Thread-safe in-memory sliding-window rate limiter."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._buckets: Dict[str, Deque[float]] = defaultdict(deque)

    def check(self, key: str, limit: int, window_seconds: int) -> None:
        now = time.monotonic()
        cutoff = now - window_seconds
        with self._lock:
            bucket = self._buckets[key]
            while bucket and bucket[0] < cutoff:
                bucket.popleft()
            if len(bucket) >= limit:
                raise HTTPException(
                    status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                    detail="Rate limit exceeded. Please wait before retrying.",
                )
            bucket.append(now)

    def reset(self) -> None:
        with self._lock:
            self._buckets.clear()


rate_limiter = SlidingWindowRateLimiter()


def _canonical_ts(ts: datetime) -> str:
    if ts.tzinfo is not None:
        ts = ts.astimezone(timezone.utc).replace(tzinfo=None)
    return ts.isoformat(timespec="microseconds")


def compute_audit_hash(
    timestamp: datetime,
    actor_username: str,
    actor_role: str,
    action: str,
    resource_type: str,
    resource_id: str,
    details: Dict[str, Any],
    ip_address: str,
    prev_hash: str,
) -> str:
    """Compute SHA-256 hash over canonical audit entry fields."""
    canonical = json.dumps(
        {
            "timestamp": _canonical_ts(timestamp),
            "actor_username": actor_username,
            "actor_role": actor_role,
            "action": action,
            "resource_type": resource_type,
            "resource_id": resource_id,
            "details": details,
            "ip_address": ip_address,
            "prev_hash": prev_hash,
        },
        sort_keys=True,
        separators=(",", ":"),
        default=str,
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def record_audit_log(
    db: Session,
    *,
    actor_username: str,
    actor_role: str,
    action: str,
    resource_type: str,
    resource_id: str,
    details: Optional[Dict[str, Any]] = None,
    ip_address: str = "system",
    commit: bool = True,
) -> AuditLog:
    """Append a hash-chained audit event to the database."""
    last_entry = db.query(AuditLog).order_by(AuditLog.id.desc()).first()
    prev_hash = last_entry.entry_hash if last_entry else GENESIS_HASH
    ts = datetime.now(timezone.utc).replace(tzinfo=None)
    safe_details = details or {}
    entry_hash = compute_audit_hash(
        timestamp=ts,
        actor_username=actor_username,
        actor_role=actor_role,
        action=action,
        resource_type=resource_type,
        resource_id=str(resource_id),
        details=safe_details,
        ip_address=ip_address,
        prev_hash=prev_hash,
    )
    entry = AuditLog(
        timestamp=ts,
        actor_username=actor_username,
        actor_role=actor_role,
        action=action,
        resource_type=resource_type,
        resource_id=str(resource_id),
        details=safe_details,
        ip_address=ip_address,
        prev_hash=prev_hash,
        entry_hash=entry_hash,
    )
    db.add(entry)
    if commit:
        db.commit()
        db.refresh(entry)
    else:
        db.flush()
    return entry


def verify_audit_chain(db: Session) -> Dict[str, Any]:
    """Verify cryptographic continuity and integrity of the entire audit log chain."""
    entries = db.query(AuditLog).order_by(AuditLog.id.asc()).all()
    if not entries:
        return {
            "valid": True,
            "total_entries": 0,
            "broken_at_id": None,
            "message": "Audit log is empty; genesis state intact.",
        }

    expected_prev = GENESIS_HASH
    for entry in entries:
        if entry.prev_hash != expected_prev:
            return {
                "valid": False,
                "total_entries": len(entries),
                "broken_at_id": entry.id,
                "message": f"Chain linkage mismatch at audit entry #{entry.id}.",
            }
        recomputed = compute_audit_hash(
            timestamp=entry.timestamp,
            actor_username=entry.actor_username,
            actor_role=entry.actor_role,
            action=entry.action,
            resource_type=entry.resource_type,
            resource_id=entry.resource_id,
            details=entry.details or {},
            ip_address=entry.ip_address,
            prev_hash=entry.prev_hash,
        )
        if not hmac.compare_digest(recomputed, entry.entry_hash):
            return {
                "valid": False,
                "total_entries": len(entries),
                "broken_at_id": entry.id,
                "message": f"Tampering detected: payload hash mismatch at audit entry #{entry.id}.",
            }
        expected_prev = entry.entry_hash

    return {
        "valid": True,
        "total_entries": len(entries),
        "broken_at_id": None,
        "message": f"All {len(entries)} audit log entries verified with intact SHA-256 chain.",
    }
