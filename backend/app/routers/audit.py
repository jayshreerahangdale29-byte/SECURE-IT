"""Tamper-evident audit log viewer and cryptographic chain verification endpoints."""

from __future__ import annotations

from typing import List, Optional

from fastapi import APIRouter, Depends, Query
from sqlalchemy.orm import Session

from app.database import get_db
from app.models import AuditLog, User
from app.schemas import AuditLogOut, AuditVerifyOut
from app.security import require_roles, verify_audit_chain

router = APIRouter(prefix="/api/audit", tags=["Security & Audit"])


@router.get("/logs", response_model=List[AuditLogOut])
def list_audit_logs(
    action: Optional[str] = None,
    actor: Optional[str] = None,
    limit: int = Query(default=100, ge=1, le=500),
    _user: User = Depends(require_roles("admin", "analyst")),
    db: Session = Depends(get_db),
):
    """Return latest tamper-evident audit events (admin/analyst only)."""
    q = db.query(AuditLog)
    if action:
        q = q.filter(AuditLog.action == action)
    if actor:
        q = q.filter(AuditLog.actor_username == actor)
    rows = q.order_by(AuditLog.id.desc()).limit(limit).all()
    return [AuditLogOut.model_validate(r) for r in rows]


@router.get("/verify", response_model=AuditVerifyOut)
def verify_chain(
    _user: User = Depends(require_roles("admin", "analyst")),
    db: Session = Depends(get_db),
):
    """Cryptographically verify SHA-256 chain continuity across all audit entries."""
    return AuditVerifyOut(**verify_audit_chain(db))
