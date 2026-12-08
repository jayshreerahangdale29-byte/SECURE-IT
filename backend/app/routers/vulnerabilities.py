"""Vulnerability catalog, prioritized findings triage, remediation playbooks, and fleet scan endpoints."""

from __future__ import annotations

from typing import List, Optional

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from sqlalchemy.orm import Session, joinedload

from app.database import get_db
from app.models import Asset, AssetVulnerability, User, Vulnerability
from app.risk_engine import build_remediation_playbook, is_finding_overdue, recalculate_asset_and_findings
from app.routers.assets import scan_asset_against_catalog, serialize_finding
from app.schemas import FindingOut, FindingUpdate, RemediationPlaybookOut, VulnerabilityOut
from app.security import get_client_ip, get_current_user, record_audit_log, require_roles

router = APIRouter(prefix="/api/vulnerabilities", tags=["Vulnerabilities"])


@router.get("/cves", response_model=List[VulnerabilityOut])
def list_cves(
    _user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """List known CVE definitions enriched with CVSS, EPSS, and CISA KEV flags."""
    vulns = db.query(Vulnerability).order_by(Vulnerability.cvss_score.desc()).all()
    return [VulnerabilityOut.model_validate(v) for v in vulns]


@router.get("/findings", response_model=List[FindingOut])
def list_findings(
    severity: Optional[str] = None,
    status_filter: Optional[str] = Query(default=None, alias="status"),
    is_kev: Optional[bool] = None,
    exposure: Optional[str] = None,
    environment: Optional[str] = None,
    overdue_only: bool = False,
    search: Optional[str] = Query(default=None, max_length=120),
    _user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """List asset-vulnerability findings sorted by AI Priority Score."""
    findings = (
        db.query(AssetVulnerability)
        .options(joinedload(AssetVulnerability.asset), joinedload(AssetVulnerability.vulnerability))
        .order_by(AssetVulnerability.ai_priority_score.desc(), AssetVulnerability.id.asc())
        .all()
    )

    results: List[AssetVulnerability] = []
    term = search.strip().lower() if search else None
    for f in findings:
        if severity and f.vulnerability.severity != severity:
            continue
        if status_filter and f.status != status_filter:
            continue
        if is_kev is not None and f.vulnerability.is_kev != is_kev:
            continue
        if exposure and f.asset.exposure != exposure:
            continue
        if environment and f.asset.environment != environment:
            continue
        if overdue_only and not is_finding_overdue(f):
            continue
        if term:
            haystack = " ".join(
                [
                    f.vulnerability.cve_id,
                    f.vulnerability.title,
                    f.vulnerability.affected_package,
                    f.asset.asset_tag,
                    f.asset.hostname,
                ]
            ).lower()
            if term not in haystack:
                continue
        results.append(f)

    return [serialize_finding(f) for f in results]


@router.patch("/findings/{finding_id}", response_model=FindingOut)
def update_finding(
    finding_id: int,
    payload: FindingUpdate,
    request: Request,
    actor: User = Depends(require_roles("admin", "analyst")),
    db: Session = Depends(get_db),
):
    """Update remediation status, assignee, or triage notes for a finding."""
    finding = (
        db.query(AssetVulnerability)
        .options(joinedload(AssetVulnerability.asset), joinedload(AssetVulnerability.vulnerability))
        .filter(AssetVulnerability.id == finding_id)
        .first()
    )
    if not finding:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Finding not found.")

    changes = payload.model_dump(exclude_unset=True)
    prev_status = finding.status
    for k, v in changes.items():
        setattr(finding, k, v)

    db.flush()
    recalculate_asset_and_findings(db, finding.asset)
    record_audit_log(
        db,
        actor_username=actor.username,
        actor_role=actor.role,
        action="FINDING_UPDATED",
        resource_type="finding",
        resource_id=f"{finding.asset.asset_tag}:{finding.vulnerability.cve_id}",
        details={
            "finding_id": finding.id,
            "previous_status": prev_status,
            "new_status": finding.status,
            "assigned_to": finding.assigned_to,
        },
        ip_address=get_client_ip(request),
    )

    return serialize_finding(finding)


@router.get("/findings/{finding_id}/playbook", response_model=RemediationPlaybookOut)
def get_finding_playbook(
    finding_id: int,
    _user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """Generate tailored remediation commands, compensating controls, and verification steps."""
    finding = (
        db.query(AssetVulnerability)
        .options(joinedload(AssetVulnerability.asset), joinedload(AssetVulnerability.vulnerability))
        .filter(AssetVulnerability.id == finding_id)
        .first()
    )
    if not finding:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Finding not found.")

    return RemediationPlaybookOut(**build_remediation_playbook(finding))


@router.post("/scan-all")
def scan_all_assets(
    request: Request,
    actor: User = Depends(require_roles("admin", "analyst")),
    db: Session = Depends(get_db),
):
    """Run fleet-wide vulnerability scan and AI risk recalculation across all active assets."""
    assets = db.query(Asset).filter(Asset.status != "decommissioned").all()
    total_added = 0
    for asset in assets:
        total_added += scan_asset_against_catalog(db, asset)

    record_audit_log(
        db,
        actor_username=actor.username,
        actor_role=actor.role,
        action="FLEET_SCAN_EXECUTED",
        resource_type="scan",
        resource_id="fleet-all",
        details={"assets_scanned": len(assets), "new_findings_detected": total_added},
        ip_address=get_client_ip(request),
    )
    return {"assets_scanned": len(assets), "new_findings_detected": total_added}
