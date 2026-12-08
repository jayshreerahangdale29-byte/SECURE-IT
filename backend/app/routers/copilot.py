"""AI Security Copilot query and conversation history endpoints."""

from __future__ import annotations

from typing import Any, Dict, List

from fastapi import APIRouter, Depends, Query, Request
from sqlalchemy.orm import Session

from app.config import get_settings
from app.copilot import handle_copilot_query
from app.database import get_db
from app.models import CopilotMessage, User
from app.schemas import CopilotQueryRequest, CopilotQueryResponse
from app.security import get_client_ip, get_current_user, rate_limiter

router = APIRouter(prefix="/api/copilot", tags=["AI Security Copilot"])


@router.post("/query", response_model=CopilotQueryResponse)
def query_copilot(
    payload: CopilotQueryRequest,
    request: Request,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """Run a guarded natural-language query against IT assets and vulnerability findings."""
    settings = get_settings()
    ip = get_client_ip(request)
    rate_limiter.check(
        f"copilot:{current_user.username}:{ip}",
        settings.COPILOT_RATE_LIMIT,
        settings.COPILOT_RATE_WINDOW_SECONDS,
    )
    result = handle_copilot_query(
        db,
        query=payload.query,
        session_id=payload.session_id,
        user=current_user,
        ip_address=ip,
    )
    return CopilotQueryResponse(**result)


@router.get("/history")
def get_copilot_history(
    session_id: str = Query(default="default", max_length=64),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> List[Dict[str, Any]]:
    """Return current user's copilot history for a session (strictly tenant/user-scoped)."""
    messages = (
        db.query(CopilotMessage)
        .filter(
            CopilotMessage.user_id == current_user.id,
            CopilotMessage.session_id == session_id,
        )
        .order_by(CopilotMessage.id.asc())
        .limit(50)
        .all()
    )
    return [
        {
            "id": m.id,
            "role": m.role,
            "content": m.content,
            "structured_data": m.structured_data,
            "mode": m.mode,
            "created_at": m.created_at,
        }
        for m in messages
    ]


@router.get("/suggestions")
def get_suggestions(_user: User = Depends(get_current_user)) -> List[str]:
    """Return curated security analyst prompt suggestions."""
    return [
        "What should we patch first across production internet-facing assets?",
        "Which assets have CISA KEV vulnerabilities?",
        "Show all overdue SLA findings",
        "How do I remediate CVE-2024-6387?",
        "Inspect asset AST-API-003 and its highest risk findings",
        "Verify audit log chain integrity and security posture",
    ]
