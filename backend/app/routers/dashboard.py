"""Executive security posture dashboard metrics endpoint."""

from __future__ import annotations

from collections import defaultdict
from typing import Dict

from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session, joinedload

from app.database import get_db
from app.models import Asset, AssetVulnerability, User
from app.risk_engine import ACTIVE_FINDING_STATUSES, is_finding_overdue
from app.routers.assets import serialize_asset, serialize_finding
from app.schemas import DashboardSummaryOut
from app.security import get_current_user

router = APIRouter(prefix="/api/dashboard", tags=["Dashboard"])


@router.get("/summary", response_model=DashboardSummaryOut)
def get_dashboard_summary(
    _user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """Compute aggregated asset posture, KEV exposure, SLA status, and top risks."""
    assets = (
        db.query(Asset)
        .options(joinedload(Asset.findings).joinedload(AssetVulnerability.vulnerability))
        .all()
    )
    findings = (
        db.query(AssetVulnerability)
        .options(joinedload(AssetVulnerability.asset), joinedload(AssetVulnerability.vulnerability))
        .all()
    )

    active_findings = [f for f in findings if f.status in ACTIVE_FINDING_STATUSES]
    kev_open = sum(1 for f in active_findings if f.vulnerability.is_kev)
    overdue_count = sum(1 for f in active_findings if is_finding_overdue(f))

    sev_counts: Dict[str, int] = {"critical": 0, "high": 0, "medium": 0, "low": 0}
    for f in active_findings:
        sev = f.vulnerability.severity
        sev_counts[sev] = sev_counts.get(sev, 0) + 1

    env_counts: Dict[str, int] = {"production": 0, "staging": 0, "development": 0}
    for a in assets:
        env_counts[a.environment] = env_counts.get(a.environment, 0) + 1

    status_counts: Dict[str, int] = defaultdict(int)
    for f in findings:
        status_counts[f.status] += 1

    avg_asset_risk = (sum(a.risk_score for a in assets) / len(assets)) if assets else 0.0
    posture_score = round(max(5.0, min(100.0, 100.0 - avg_asset_risk)), 1)

    sorted_assets = sorted(assets, key=lambda a: a.risk_score, reverse=True)
    sorted_findings = sorted(active_findings, key=lambda f: f.ai_priority_score, reverse=True)

    team_stats: Dict[str, Dict[str, float]] = {}
    for a in assets:
        entry = team_stats.setdefault(a.owner_team, {"team": a.owner_team, "asset_count": 0, "avg_risk": 0.0, "open_findings": 0})
        entry["asset_count"] += 1
        entry["avg_risk"] += a.risk_score
        entry["open_findings"] += sum(1 for f in a.findings if f.status in ACTIVE_FINDING_STATUSES)
    team_summary = []
    for entry in team_stats.values():
        entry["avg_risk"] = round(entry["avg_risk"] / entry["asset_count"], 1)
        team_summary.append(entry)
    team_summary.sort(key=lambda x: x["avg_risk"], reverse=True)

    return DashboardSummaryOut(
        posture_score=posture_score,
        total_assets=len(assets),
        active_assets=sum(1 for a in assets if a.status == "active"),
        quarantined_assets=sum(1 for a in assets if a.status == "quarantined"),
        internet_facing_assets=sum(1 for a in assets if a.exposure == "internet_facing"),
        total_open_findings=len(active_findings),
        kev_open_findings=kev_open,
        overdue_findings=overdue_count,
        severity_breakdown=sev_counts,
        environment_breakdown=env_counts,
        status_breakdown=dict(status_counts),
        top_risky_assets=[serialize_asset(a) for a in sorted_assets[:5]],
        top_priority_findings=[serialize_finding(f) for f in sorted_findings[:6]],
        team_risk_summary=team_summary,
    )
