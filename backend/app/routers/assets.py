"""IT Asset inventory (CMDB), package-level vulnerability scanning, and quarantine endpoints."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import List, Optional

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from sqlalchemy.orm import Session, joinedload

from app.database import get_db
from app.models import Asset, AssetVulnerability, User, Vulnerability
from app.risk_engine import (
    ACTIVE_FINDING_STATUSES,
    compute_finding_ai_priority,
    is_finding_overdue,
    recalculate_asset_and_findings,
)
from app.schemas import AssetCreate, AssetDetailOut, AssetOut, AssetUpdate, FindingOut
from app.security import get_client_ip, get_current_user, record_audit_log, require_roles

router = APIRouter(prefix="/api/assets", tags=["Assets"])


def serialize_finding(f: AssetVulnerability) -> FindingOut:
    return FindingOut(
        id=f.id,
        asset_id=f.asset_id,
        asset_tag=f.asset.asset_tag,
        hostname=f.asset.hostname,
        environment=f.asset.environment,
        exposure=f.asset.exposure,
        asset_criticality=f.asset.criticality,
        vulnerability_id=f.vulnerability_id,
        cve_id=f.vulnerability.cve_id,
        cve_title=f.vulnerability.title,
        severity=f.vulnerability.severity,
        cvss_score=f.vulnerability.cvss_score,
        epss_score=f.vulnerability.epss_score,
        is_kev=f.vulnerability.is_kev,
        exploit_available=f.vulnerability.exploit_available,
        affected_package=f.vulnerability.affected_package,
        fixed_version=f.vulnerability.fixed_version,
        remediation_summary=f.vulnerability.remediation_summary,
        status=f.status,
        detected_at=f.detected_at,
        due_date=f.due_date,
        is_overdue=is_finding_overdue(f),
        assigned_to=f.assigned_to,
        ai_priority_score=f.ai_priority_score,
        ai_priority_reason=f.ai_priority_reason,
        notes=f.notes,
        updated_at=f.updated_at,
    )


def serialize_asset(a: Asset) -> AssetOut:
    active_findings = [f for f in a.findings if f.status in ACTIVE_FINDING_STATUSES]
    crit_count = sum(1 for f in active_findings if f.vulnerability and f.vulnerability.severity == "critical")
    kev_count = sum(1 for f in active_findings if f.vulnerability and f.vulnerability.is_kev)
    return AssetOut(
        id=a.id,
        asset_tag=a.asset_tag,
        hostname=a.hostname,
        ip_address=a.ip_address,
        asset_type=a.asset_type,
        environment=a.environment,
        criticality=a.criticality,
        os_name=a.os_name,
        os_version=a.os_version,
        owner_team=a.owner_team,
        business_unit=a.business_unit,
        exposure=a.exposure,
        status=a.status,
        software_stack=a.software_stack or [],
        tags=a.tags or [],
        risk_score=a.risk_score,
        open_findings_count=len(active_findings),
        critical_findings_count=crit_count,
        kev_findings_count=kev_count,
        last_seen_at=a.last_seen_at,
        created_at=a.created_at,
    )


def _version_tuple(ver: str) -> tuple:
    parts = []
    for chunk in ver.replace("-", ".").replace("p", ".").replace("r", ".").split("."):
        digits = "".join(ch for ch in chunk if ch.isdigit())
        parts.append(int(digits) if digits else 0)
    return tuple(parts)


def scan_asset_against_catalog(db: Session, asset: Asset) -> int:
    """Match an asset's installed software stack against known CVEs and add new findings."""
    vulns = db.query(Vulnerability).all()
    existing_vuln_ids = {
        f.vulnerability_id
        for f in db.query(AssetVulnerability).filter(AssetVulnerability.asset_id == asset.id).all()
    }
    stack_map = {
        str(item.get("name", "")).lower(): str(item.get("version", ""))
        for item in (asset.software_stack or [])
    }

    added = 0
    now = datetime.now(timezone.utc)
    for vuln in vulns:
        pkg = vuln.affected_package.lower()
        if pkg not in stack_map or vuln.id in existing_vuln_ids:
            continue
        installed_ver = stack_map[pkg]
        if _version_tuple(installed_ver) < _version_tuple(vuln.fixed_version):
            score, reason = compute_finding_ai_priority(asset, vuln)
            sla_days = 3 if vuln.is_kev or vuln.severity == "critical" else (14 if vuln.severity == "high" else 30)
            db.add(
                AssetVulnerability(
                    asset_id=asset.id,
                    vulnerability_id=vuln.id,
                    status="open",
                    detected_at=now,
                    due_date=now + timedelta(days=sla_days),
                    assigned_to=asset.owner_team.lower() + "-sec",
                    ai_priority_score=score,
                    ai_priority_reason=reason,
                    notes=f"Auto-detected installed {vuln.affected_package} {installed_ver} (< {vuln.fixed_version}).",
                )
            )
            added += 1

    asset.last_seen_at = now
    db.flush()
    recalculate_asset_and_findings(db, asset)
    return added


@router.get("", response_model=List[AssetOut])
def list_assets(
    search: Optional[str] = Query(default=None, max_length=120),
    asset_type: Optional[str] = None,
    environment: Optional[str] = None,
    exposure: Optional[str] = None,
    criticality: Optional[str] = None,
    status_filter: Optional[str] = Query(default=None, alias="status"),
    _user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """List and filter IT assets sorted by descending composite risk score."""
    query = db.query(Asset).options(
        joinedload(Asset.findings).joinedload(AssetVulnerability.vulnerability)
    )
    if asset_type:
        query = query.filter(Asset.asset_type == asset_type)
    if environment:
        query = query.filter(Asset.environment == environment)
    if exposure:
        query = query.filter(Asset.exposure == exposure)
    if criticality:
        query = query.filter(Asset.criticality == criticality)
    if status_filter:
        query = query.filter(Asset.status == status_filter)

    assets = query.order_by(Asset.risk_score.desc(), Asset.id.asc()).all()
    if search:
        term = search.strip().lower()
        assets = [
            a for a in assets
            if term in a.asset_tag.lower()
            or term in a.hostname.lower()
            or term in a.ip_address.lower()
            or term in a.owner_team.lower()
            or any(term in str(t).lower() for t in (a.tags or []))
        ]
    return [serialize_asset(a) for a in assets]


@router.get("/{asset_id}", response_model=AssetDetailOut)
def get_asset_detail(
    asset_id: int,
    _user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """Retrieve full asset profile including prioritized vulnerability findings."""
    asset = (
        db.query(Asset)
        .options(joinedload(Asset.findings).joinedload(AssetVulnerability.vulnerability))
        .filter(Asset.id == asset_id)
        .first()
    )
    if not asset:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Asset not found.")

    base = serialize_asset(asset)
    sorted_findings = sorted(asset.findings, key=lambda f: f.ai_priority_score, reverse=True)
    return AssetDetailOut(
        **base.model_dump(),
        findings=[serialize_finding(f) for f in sorted_findings],
    )


@router.post("", response_model=AssetOut, status_code=status.HTTP_201_CREATED)
def create_asset(
    payload: AssetCreate,
    request: Request,
    actor: User = Depends(require_roles("admin", "analyst")),
    db: Session = Depends(get_db),
):
    """Register a new IT asset and run baseline CVE stack matching."""
    existing = db.query(Asset).filter(Asset.asset_tag == payload.asset_tag).first()
    if existing:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=f"Asset tag '{payload.asset_tag}' already exists.",
        )

    asset = Asset(
        asset_tag=payload.asset_tag,
        hostname=payload.hostname,
        ip_address=payload.ip_address,
        asset_type=payload.asset_type,
        environment=payload.environment,
        criticality=payload.criticality,
        os_name=payload.os_name,
        os_version=payload.os_version,
        owner_team=payload.owner_team,
        business_unit=payload.business_unit,
        exposure=payload.exposure,
        status=payload.status,
        software_stack=[item.model_dump() for item in payload.software_stack],
        tags=payload.tags,
    )
    db.add(asset)
    db.flush()

    detected = scan_asset_against_catalog(db, asset)
    record_audit_log(
        db,
        actor_username=actor.username,
        actor_role=actor.role,
        action="ASSET_CREATED",
        resource_type="asset",
        resource_id=asset.asset_tag,
        details={"hostname": asset.hostname, "environment": asset.environment, "auto_detected_findings": detected},
        ip_address=get_client_ip(request),
    )

    asset = (
        db.query(Asset)
        .options(joinedload(Asset.findings).joinedload(AssetVulnerability.vulnerability))
        .filter(Asset.id == asset.id)
        .first()
    )
    return serialize_asset(asset)


@router.patch("/{asset_id}", response_model=AssetOut)
def update_asset(
    asset_id: int,
    payload: AssetUpdate,
    request: Request,
    actor: User = Depends(require_roles("admin", "analyst")),
    db: Session = Depends(get_db),
):
    """Update IT asset metadata and recalculate composite risk scores."""
    asset = db.query(Asset).filter(Asset.id == asset_id).first()
    if not asset:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Asset not found.")

    changes = payload.model_dump(exclude_unset=True)
    if "software_stack" in changes and changes["software_stack"] is not None:
        changes["software_stack"] = [
            item.model_dump() if hasattr(item, "model_dump") else item
            for item in changes["software_stack"]
        ]
    for field, value in changes.items():
        setattr(asset, field, value)

    db.flush()
    recalculate_asset_and_findings(db, asset)
    record_audit_log(
        db,
        actor_username=actor.username,
        actor_role=actor.role,
        action="ASSET_UPDATED",
        resource_type="asset",
        resource_id=asset.asset_tag,
        details={"updated_fields": sorted(changes.keys()), "new_risk_score": asset.risk_score},
        ip_address=get_client_ip(request),
    )

    asset = (
        db.query(Asset)
        .options(joinedload(Asset.findings).joinedload(AssetVulnerability.vulnerability))
        .filter(Asset.id == asset.id)
        .first()
    )
    return serialize_asset(asset)


@router.post("/{asset_id}/quarantine", response_model=AssetOut)
def toggle_quarantine_asset(
    asset_id: int,
    request: Request,
    actor: User = Depends(require_roles("admin", "analyst")),
    db: Session = Depends(get_db),
):
    """Toggle network quarantine on an asset to contain critical exposure."""
    asset = db.query(Asset).filter(Asset.id == asset_id).first()
    if not asset:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Asset not found.")

    new_status = "active" if asset.status == "quarantined" else "quarantined"
    asset.status = new_status
    db.flush()
    recalculate_asset_and_findings(db, asset)
    record_audit_log(
        db,
        actor_username=actor.username,
        actor_role=actor.role,
        action="ASSET_QUARANTINE_TOGGLED",
        resource_type="asset",
        resource_id=asset.asset_tag,
        details={"new_status": new_status, "new_risk_score": asset.risk_score},
        ip_address=get_client_ip(request),
    )

    asset = (
        db.query(Asset)
        .options(joinedload(Asset.findings).joinedload(AssetVulnerability.vulnerability))
        .filter(Asset.id == asset.id)
        .first()
    )
    return serialize_asset(asset)


@router.post("/{asset_id}/scan", response_model=AssetDetailOut)
def scan_single_asset(
    asset_id: int,
    request: Request,
    actor: User = Depends(require_roles("admin", "analyst")),
    db: Session = Depends(get_db),
):
    """Run targeted vulnerability scan against an asset's software stack."""
    asset = db.query(Asset).filter(Asset.id == asset_id).first()
    if not asset:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Asset not found.")

    added = scan_asset_against_catalog(db, asset)
    record_audit_log(
        db,
        actor_username=actor.username,
        actor_role=actor.role,
        action="ASSET_SCANNED",
        resource_type="asset",
        resource_id=asset.asset_tag,
        details={"new_findings_detected": added, "risk_score": asset.risk_score},
        ip_address=get_client_ip(request),
    )

    asset = (
        db.query(Asset)
        .options(joinedload(Asset.findings).joinedload(AssetVulnerability.vulnerability))
        .filter(Asset.id == asset.id)
        .first()
    )
    base = serialize_asset(asset)
    sorted_findings = sorted(asset.findings, key=lambda f: f.ai_priority_score, reverse=True)
    return AssetDetailOut(
        **base.model_dump(),
        findings=[serialize_finding(f) for f in sorted_findings],
    )


@router.delete("/{asset_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_asset(
    asset_id: int,
    request: Request,
    admin: User = Depends(require_roles("admin")),
    db: Session = Depends(get_db),
):
    """Delete an asset from CMDB (admin only)."""
    asset = db.query(Asset).filter(Asset.id == asset_id).first()
    if not asset:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Asset not found.")

    tag = asset.asset_tag
    hostname = asset.hostname
    db.delete(asset)
    db.flush()
    record_audit_log(
        db,
        actor_username=admin.username,
        actor_role=admin.role,
        action="ASSET_DELETED",
        resource_type="asset",
        resource_id=tag,
        details={"hostname": hostname},
        ip_address=get_client_ip(request),
    )
