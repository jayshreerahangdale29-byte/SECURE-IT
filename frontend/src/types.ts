export type UserRole = "admin" | "analyst" | "viewer";

export interface User {
  id: number;
  username: string;
  email: string;
  full_name: string;
  role: UserRole;
  is_active: boolean;
  created_at: string;
  last_login_at?: string | null;
}

export interface TokenResponse {
  access_token: string;
  token_type: string;
  expires_in_minutes: number;
  user: User;
}

export interface SoftwareItem {
  name: string;
  version: string;
}

export interface Asset {
  id: number;
  asset_tag: string;
  hostname: string;
  ip_address: string;
  asset_type: string;
  environment: string;
  criticality: string;
  os_name: string;
  os_version: string;
  owner_team: string;
  business_unit: string;
  exposure: string;
  status: string;
  software_stack: SoftwareItem[];
  tags: string[];
  risk_score: number;
  open_findings_count: number;
  critical_findings_count: number;
  kev_findings_count: number;
  last_seen_at: string;
  created_at: string;
}

export interface Finding {
  id: number;
  asset_id: number;
  asset_tag: string;
  hostname: string;
  environment: string;
  exposure: string;
  asset_criticality: string;
  vulnerability_id: number;
  cve_id: string;
  cve_title: string;
  severity: string;
  cvss_score: number;
  epss_score: number;
  is_kev: boolean;
  exploit_available: boolean;
  affected_package: string;
  fixed_version: string;
  remediation_summary: string;
  status: string;
  detected_at: string;
  due_date?: string | null;
  is_overdue: boolean;
  assigned_to?: string | null;
  ai_priority_score: number;
  ai_priority_reason: string;
  notes: string;
  updated_at: string;
}

export interface AssetDetail extends Asset {
  findings: Finding[];
}

export interface RemediationPlaybook {
  finding_id: number;
  cve_id: string;
  asset_tag: string;
  hostname: string;
  ai_priority_score: number;
  estimated_effort: string;
  patch_commands: string[];
  compensating_controls: string[];
  verification_steps: string[];
  rollback_guidance: string;
}

export interface CopilotResponse {
  session_id: string;
  answer: string;
  mode: string;
  guardrail_status: string;
  query_intent: string;
  citations: {
    assets: string[];
    cves: string[];
  };
  structured_rows: Record<string, unknown>[];
  suggested_followups: string[];
  execution_ms: number;
}

export interface CopilotHistoryItem {
  id: number;
  role: "user" | "assistant";
  content: string;
  structured_data: {
    intent?: string;
    citations?: { assets: string[]; cves: string[] };
    structured_rows?: Record<string, unknown>[];
    suggested_followups?: string[];
    guardrail_status?: string;
  };
  mode: string;
  created_at: string;
}

export interface AuditLogEntry {
  id: number;
  timestamp: string;
  actor_username: string;
  actor_role: string;
  action: string;
  resource_type: string;
  resource_id: string;
  details: Record<string, unknown>;
  ip_address: string;
  prev_hash: string;
  entry_hash: string;
}

export interface AuditVerifyResult {
  valid: boolean;
  total_entries: number;
  broken_at_id?: number | null;
  message: string;
}

export interface DashboardSummary {
  posture_score: number;
  total_assets: number;
  active_assets: number;
  quarantined_assets: number;
  internet_facing_assets: number;
  total_open_findings: number;
  kev_open_findings: number;
  overdue_findings: number;
  severity_breakdown: Record<string, number>;
  environment_breakdown: Record<string, number>;
  status_breakdown: Record<string, number>;
  top_risky_assets: Asset[];
  top_priority_findings: Finding[];
  team_risk_summary: {
    team: string;
    asset_count: number;
    avg_risk: number;
    open_findings: number;
  }[];
}
