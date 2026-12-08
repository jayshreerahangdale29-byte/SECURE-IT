"""Pydantic schemas for request validation and response serialization."""

from __future__ import annotations

from datetime import datetime
from typing import Any, Dict, List, Literal, Optional

from pydantic import BaseModel, Field, field_validator


RoleType = Literal["admin", "analyst", "viewer"]
AssetType = Literal["server", "workstation", "cloud_vm", "container", "network_device", "saas"]
EnvironmentType = Literal["production", "staging", "development"]
CriticalityType = Literal["critical", "high", "medium", "low"]
ExposureType = Literal["internet_facing", "internal", "isolated"]
AssetStatusType = Literal["active", "quarantined", "decommissioned"]
FindingStatusType = Literal["open", "in_progress", "mitigated", "accepted_risk", "resolved"]


class SoftwareItem(BaseModel):
    name: str = Field(min_length=1, max_length=100)
    version: str = Field(min_length=1, max_length=64)


class LoginRequest(BaseModel):
    username: str = Field(min_length=2, max_length=64)
    password: str = Field(min_length=4, max_length=128)


class UserOut(BaseModel):
    id: int
    username: str
    email: str
    full_name: str
    role: RoleType
    is_active: bool
    created_at: datetime
    last_login_at: Optional[datetime] = None

    model_config = {"from_attributes": True}


class UserCreate(BaseModel):
    username: str = Field(min_length=3, max_length=64, pattern=r"^[a-zA-Z0-9_.-]+$")
    email: str = Field(min_length=5, max_length=128)
    full_name: str = Field(min_length=2, max_length=128)
    password: str = Field(min_length=8, max_length=128)
    role: RoleType = "viewer"


class TokenResponse(BaseModel):
    access_token: str
    token_type: str = "bearer"
    expires_in_minutes: int
    user: UserOut


class AssetBase(BaseModel):
    asset_tag: str = Field(min_length=2, max_length=64, pattern=r"^[a-zA-Z0-9_.-]+$")
    hostname: str = Field(min_length=2, max_length=128)
    ip_address: str = Field(min_length=3, max_length=64)
    asset_type: AssetType
    environment: EnvironmentType
    criticality: CriticalityType
    os_name: str = Field(min_length=1, max_length=64)
    os_version: str = Field(min_length=1, max_length=64)
    owner_team: str = Field(min_length=1, max_length=64)
    business_unit: str = Field(min_length=1, max_length=64)
    exposure: ExposureType
    status: AssetStatusType = "active"
    software_stack: List[SoftwareItem] = Field(default_factory=list)
    tags: List[str] = Field(default_factory=list)

    @field_validator("tags")
    @classmethod
    def sanitize_tags(cls, v: List[str]) -> List[str]:
        return [t.strip()[:32] for t in v if t.strip()][:20]


class AssetCreate(AssetBase):
    pass


class AssetUpdate(BaseModel):
    hostname: Optional[str] = Field(default=None, min_length=2, max_length=128)
    ip_address: Optional[str] = Field(default=None, min_length=3, max_length=64)
    asset_type: Optional[AssetType] = None
    environment: Optional[EnvironmentType] = None
    criticality: Optional[CriticalityType] = None
    os_name: Optional[str] = Field(default=None, min_length=1, max_length=64)
    os_version: Optional[str] = Field(default=None, min_length=1, max_length=64)
    owner_team: Optional[str] = Field(default=None, min_length=1, max_length=64)
    business_unit: Optional[str] = Field(default=None, min_length=1, max_length=64)
    exposure: Optional[ExposureType] = None
    status: Optional[AssetStatusType] = None
    software_stack: Optional[List[SoftwareItem]] = None
    tags: Optional[List[str]] = None


class VulnerabilityOut(BaseModel):
    id: int
    cve_id: str
    title: str
    description: str
    severity: str
    cvss_score: float
    epss_score: float
    is_kev: bool
    exploit_available: bool
    affected_package: str
    fixed_version: str
    remediation_summary: str
    published_at: datetime

    model_config = {"from_attributes": True}


class FindingOut(BaseModel):
    id: int
    asset_id: int
    asset_tag: str
    hostname: str
    environment: str
    exposure: str
    asset_criticality: str
    vulnerability_id: int
    cve_id: str
    cve_title: str
    severity: str
    cvss_score: float
    epss_score: float
    is_kev: bool
    exploit_available: bool
    affected_package: str
    fixed_version: str
    remediation_summary: str
    status: FindingStatusType
    detected_at: datetime
    due_date: Optional[datetime] = None
    is_overdue: bool = False
    assigned_to: Optional[str] = None
    ai_priority_score: float
    ai_priority_reason: str
    notes: str
    updated_at: datetime


class AssetOut(BaseModel):
    id: int
    asset_tag: str
    hostname: str
    ip_address: str
    asset_type: str
    environment: str
    criticality: str
    os_name: str
    os_version: str
    owner_team: str
    business_unit: str
    exposure: str
    status: str
    software_stack: List[Dict[str, Any]]
    tags: List[str]
    risk_score: float
    open_findings_count: int = 0
    critical_findings_count: int = 0
    kev_findings_count: int = 0
    last_seen_at: datetime
    created_at: datetime


class AssetDetailOut(AssetOut):
    findings: List[FindingOut] = Field(default_factory=list)


class FindingUpdate(BaseModel):
    status: Optional[FindingStatusType] = None
    assigned_to: Optional[str] = Field(default=None, max_length=64)
    notes: Optional[str] = Field(default=None, max_length=2000)


class RemediationPlaybookOut(BaseModel):
    finding_id: int
    cve_id: str
    asset_tag: str
    hostname: str
    ai_priority_score: float
    estimated_effort: str
    patch_commands: List[str]
    compensating_controls: List[str]
    verification_steps: List[str]
    rollback_guidance: str


class CopilotQueryRequest(BaseModel):
    query: str = Field(min_length=2, max_length=1000)
    session_id: str = Field(default="default", min_length=1, max_length=64)


class CopilotCitation(BaseModel):
    assets: List[str] = Field(default_factory=list)
    cves: List[str] = Field(default_factory=list)


class CopilotQueryResponse(BaseModel):
    session_id: str
    answer: str
    mode: str
    guardrail_status: str
    query_intent: str
    citations: CopilotCitation
    structured_rows: List[Dict[str, Any]] = Field(default_factory=list)
    suggested_followups: List[str] = Field(default_factory=list)
    execution_ms: int


class AuditLogOut(BaseModel):
    id: int
    timestamp: datetime
    actor_username: str
    actor_role: str
    action: str
    resource_type: str
    resource_id: str
    details: Dict[str, Any]
    ip_address: str
    prev_hash: str
    entry_hash: str

    model_config = {"from_attributes": True}


class AuditVerifyOut(BaseModel):
    valid: bool
    total_entries: int
    broken_at_id: Optional[int] = None
    message: str


class DashboardSummaryOut(BaseModel):
    posture_score: float
    total_assets: int
    active_assets: int
    quarantined_assets: int
    internet_facing_assets: int
    total_open_findings: int
    kev_open_findings: int
    overdue_findings: int
    severity_breakdown: Dict[str, int]
    environment_breakdown: Dict[str, int]
    status_breakdown: Dict[str, int]
    top_risky_assets: List[AssetOut]
    top_priority_findings: List[FindingOut]
    team_risk_summary: List[Dict[str, Any]]
