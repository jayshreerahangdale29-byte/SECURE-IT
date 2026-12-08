"""Explainable AI risk scoring, asset posture computation, and remediation playbook engine."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Dict, List, Tuple

from sqlalchemy.orm import Session

from app.models import Asset, AssetVulnerability, Vulnerability


CRITICALITY_WEIGHTS: Dict[str, float] = {
    "critical": 1.25,
    "high": 1.12,
    "medium": 1.0,
    "low": 0.85,
}

EXPOSURE_WEIGHTS: Dict[str, float] = {
    "internet_facing": 1.28,
    "internal": 1.0,
    "isolated": 0.78,
}

ENV_WEIGHTS: Dict[str, float] = {
    "production": 1.15,
    "staging": 0.95,
    "development": 0.80,
}

ACTIVE_FINDING_STATUSES = {"open", "in_progress"}


def compute_finding_ai_priority(asset: Asset, vuln: Vulnerability) -> Tuple[float, str]:
    """Compute an explainable 0-100 AI priority score and rationale for a finding."""
    base_cvss = (vuln.cvss_score / 10.0) * 52.0
    epss_component = vuln.epss_score * 22.0
    kev_bonus = 16.0 if vuln.is_kev else (6.0 if vuln.exploit_available else 0.0)

    raw_score = base_cvss + epss_component + kev_bonus
    crit_mult = CRITICALITY_WEIGHTS.get(asset.criticality, 1.0)
    exp_mult = EXPOSURE_WEIGHTS.get(asset.exposure, 1.0)
    env_mult = ENV_WEIGHTS.get(asset.environment, 1.0)

    composite = raw_score * crit_mult * exp_mult * env_mult
    if asset.status == "quarantined":
        composite *= 0.65
    elif asset.status == "decommissioned":
        composite *= 0.25

    score = round(min(max(composite, 1.0), 100.0), 1)

    reasons: List[str] = [f"CVSS {vuln.cvss_score:.1f}"]
    if vuln.is_kev:
        reasons.append("CISA KEV actively exploited")
    elif vuln.exploit_available:
        reasons.append("public exploit available")
    if vuln.epss_score >= 0.5:
        reasons.append(f"high EPSS ({vuln.epss_score:.0%})")
    if asset.exposure == "internet_facing":
        reasons.append("internet-facing exposure")
    if asset.environment == "production":
        reasons.append("production tier")
    if asset.criticality in ("critical", "high"):
        reasons.append(f"{asset.criticality} asset criticality")
    if asset.status == "quarantined":
        reasons.append("mitigated by quarantine")

    return score, " + ".join(reasons)


def compute_asset_risk_score(asset: Asset, findings: List[AssetVulnerability]) -> float:
    """Compute composite 0-100 risk score for an asset based on its active findings."""
    active = [f for f in findings if f.status in ACTIVE_FINDING_STATUSES]
    if not active:
        base = 8.0 if asset.exposure == "internet_facing" else 3.0
        return round(base, 1)

    top_scores = sorted((f.ai_priority_score for f in active), reverse=True)
    peak = top_scores[0]
    breadth_bonus = sum(s * 0.14 for s in top_scores[1:5])
    total = min(100.0, peak * 0.82 + breadth_bonus)
    if asset.status == "quarantined":
        total *= 0.60
    elif asset.status == "decommissioned":
        total = 2.0
    return round(total, 1)


def recalculate_asset_and_findings(db: Session, asset: Asset) -> float:
    """Recalculate AI priority scores for all findings on an asset and update asset risk score."""
    findings = db.query(AssetVulnerability).filter(AssetVulnerability.asset_id == asset.id).all()
    for f in findings:
        score, reason = compute_finding_ai_priority(asset, f.vulnerability)
        f.ai_priority_score = score
        f.ai_priority_reason = reason
    asset.risk_score = compute_asset_risk_score(asset, findings)
    db.flush()
    return asset.risk_score


def build_remediation_playbook(finding: AssetVulnerability) -> Dict[str, object]:
    """Generate actionable, asset-specific remediation playbook for a finding."""
    asset = finding.asset
    vuln = finding.vulnerability
    pkg = vuln.affected_package.lower()
    os_lower = asset.os_name.lower()

    patch_commands: List[str] = []
    if "ubuntu" in os_lower or "debian" in os_lower:
        patch_commands.append(f"sudo apt-get update && sudo apt-get install --only-upgrade -y {vuln.affected_package}")
    elif "rhel" in os_lower or "rocky" in os_lower or "amazon" in os_lower:
        patch_commands.append(f"sudo dnf upgrade -y {vuln.affected_package}")
    elif "windows" in os_lower:
        patch_commands.append(f"Install-WindowsUpdate -AcceptAll -AutoReboot  # Target fixed build >= {vuln.fixed_version}")
    else:
        patch_commands.append(f"Upgrade {vuln.affected_package} to >= {vuln.fixed_version} via Golden Image / CI pipeline")

    if "docker" in asset.asset_type or asset.asset_type == "container":
        patch_commands.append(f"Rebuild container base image pinning {vuln.affected_package}>={vuln.fixed_version} and redeploy via rolling update")
    elif "log4j" in pkg or "spring" in pkg:
        patch_commands.append(f"Update Maven/Gradle dependency for {vuln.affected_package} to {vuln.fixed_version} and redeploy artifact")

    compensating_controls: List[str] = []
    if asset.exposure == "internet_facing":
        compensating_controls.append("Enable virtual patching / strict WAF signature blocking exploit payloads at edge proxy")
        compensating_controls.append("Restrict ingress CIDR allowlists on security group / firewall where feasible")
    else:
        compensating_controls.append("Enforce micro-segmentation ACLs limiting lateral movement to this host")

    if vuln.is_kev:
        compensating_controls.append("Activate EDR threat-hunting rule for post-exploitation IOCs and verify no active compromise")
    if asset.status == "active" and finding.ai_priority_score >= 85:
        compensating_controls.append("Consider temporary network quarantine until patch window completes")

    verification_steps = [
        f"Confirm installed {vuln.affected_package} version reports >= {vuln.fixed_version} on {asset.hostname} ({asset.ip_address})",
        f"Run targeted vulnerability rescan on {asset.asset_tag} to verify {vuln.cve_id} transitions to 'resolved'",
        "Review service health checks and authentication/error logs for 15 minutes post-change",
    ]

    effort = "15-30 mins (Urgent Emergency Change)" if finding.ai_priority_score >= 80 else "1-2 hours (Standard Maintenance Window)"
    rollback = f"Snapshot VM/container digest prior to upgrade; revert to pre-patch image or downgrade {vuln.affected_package} if health checks fail."

    return {
        "finding_id": finding.id,
        "cve_id": vuln.cve_id,
        "asset_tag": asset.asset_tag,
        "hostname": asset.hostname,
        "ai_priority_score": finding.ai_priority_score,
        "estimated_effort": effort,
        "patch_commands": patch_commands,
        "compensating_controls": compensating_controls,
        "verification_steps": verification_steps,
        "rollback_guidance": rollback,
    }


def is_finding_overdue(finding: AssetVulnerability) -> bool:
    """Check if an active finding has passed its SLA due date."""
    if finding.status not in ACTIVE_FINDING_STATUSES or finding.due_date is None:
        return False
    due = finding.due_date
    if due.tzinfo is None:
        due = due.replace(tzinfo=timezone.utc)
    return datetime.now(timezone.utc) > due
