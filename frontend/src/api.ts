import type {
  Asset,
  AssetDetail,
  AuditLogEntry,
  AuditVerifyResult,
  CopilotHistoryItem,
  CopilotResponse,
  DashboardSummary,
  Finding,
  RemediationPlaybook,
  SoftwareItem,
  TokenResponse,
} from "./types";

const TOKEN_STORAGE_KEY = "aegis_jwt_token";

export function getStoredToken(): string | null {
  return sessionStorage.getItem(TOKEN_STORAGE_KEY);
}

export function setStoredToken(token: string | null): void {
  if (token) {
    sessionStorage.setItem(TOKEN_STORAGE_KEY, token);
  } else {
    sessionStorage.removeItem(TOKEN_STORAGE_KEY);
  }
}

async function request<T>(path: string, options: RequestInit = {}): Promise<T> {
  const token = getStoredToken();
  const headers: Record<string, string> = {
    "Content-Type": "application/json",
    ...(options.headers as Record<string, string> | undefined),
  };
  if (token) {
    headers["Authorization"] = `Bearer ${token}`;
  }

  const res = await fetch(path, { ...options, headers });
  if (res.status === 204) {
    return undefined as T;
  }
  const data = await res.json().catch(() => ({}));
  if (!res.ok) {
    const detail = (data && (data.detail || data.message)) || `Request failed (${res.status})`;
    throw new Error(detail);
  }
  return data as T;
}

export const api = {
  health: () => request<{ status: string; app: string; version: string; llm_mode: string }>("/api/health"),

  login: (username: string, password: string) =>
    request<TokenResponse>("/api/auth/login", {
      method: "POST",
      body: JSON.stringify({ username, password }),
    }),

  me: () => request<TokenResponse["user"]>("/api/auth/me"),

  dashboardSummary: () => request<DashboardSummary>("/api/dashboard/summary"),

  listAssets: (params: Record<string, string> = {}) => {
    const qs = new URLSearchParams(
      Object.entries(params).filter(([, v]) => v !== "" && v !== undefined)
    ).toString();
    return request<Asset[]>(`/api/assets${qs ? `?${qs}` : ""}`);
  },

  getAsset: (id: number) => request<AssetDetail>(`/api/assets/${id}`),

  createAsset: (payload: {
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
    software_stack: SoftwareItem[];
    tags: string[];
  }) =>
    request<Asset>("/api/assets", {
      method: "POST",
      body: JSON.stringify(payload),
    }),

  toggleQuarantine: (id: number) =>
    request<Asset>(`/api/assets/${id}/quarantine`, { method: "POST" }),

  scanAsset: (id: number) =>
    request<AssetDetail>(`/api/assets/${id}/scan`, { method: "POST" }),

  deleteAsset: (id: number) =>
    request<void>(`/api/assets/${id}`, { method: "DELETE" }),

  listFindings: (params: Record<string, string> = {}) => {
    const qs = new URLSearchParams(
      Object.entries(params).filter(([, v]) => v !== "" && v !== undefined)
    ).toString();
    return request<Finding[]>(`/api/vulnerabilities/findings${qs ? `?${qs}` : ""}`);
  },

  updateFinding: (id: number, payload: { status?: string; assigned_to?: string; notes?: string }) =>
    request<Finding>(`/api/vulnerabilities/findings/${id}`, {
      method: "PATCH",
      body: JSON.stringify(payload),
    }),

  getPlaybook: (id: number) =>
    request<RemediationPlaybook>(`/api/vulnerabilities/findings/${id}/playbook`),

  scanAll: () =>
    request<{ assets_scanned: number; new_findings_detected: number }>("/api/vulnerabilities/scan-all", {
      method: "POST",
    }),

  queryCopilot: (query: string, sessionId = "default") =>
    request<CopilotResponse>("/api/copilot/query", {
      method: "POST",
      body: JSON.stringify({ query, session_id: sessionId }),
    }),

  copilotHistory: (sessionId = "default") =>
    request<CopilotHistoryItem[]>(`/api/copilot/history?session_id=${encodeURIComponent(sessionId)}`),

  copilotSuggestions: () => request<string[]>("/api/copilot/suggestions"),

  listAuditLogs: (limit = 100) =>
    request<AuditLogEntry[]>(`/api/audit/logs?limit=${limit}`),

  verifyAuditChain: () => request<AuditVerifyResult>("/api/audit/verify"),
};
