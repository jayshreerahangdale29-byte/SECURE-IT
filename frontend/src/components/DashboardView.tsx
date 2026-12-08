import { useState, type FormEvent } from "react";
import {
  AlertTriangle,
  Clock,
  Globe,
  RefreshCw,
  Server,
  ShieldAlert,
  ShieldCheck,
  Sparkles,
} from "lucide-react";
import type { DashboardSummary } from "../types";
import { ExposureBadge, RiskBar, SeverityBadge, StatusBadge } from "./Badges";

interface DashboardViewProps {
  summary: DashboardSummary | null;
  loading: boolean;
  onRefresh: () => void;
  onAskCopilot: (prompt: string) => void;
  onOpenAsset: (assetId: number) => void;
  onOpenFindings: () => void;
}

export function DashboardView({
  summary,
  loading,
  onRefresh,
  onAskCopilot,
  onOpenAsset,
  onOpenFindings,
}: DashboardViewProps) {
  const [quickQuery, setQuickQuery] = useState("");

  function submitQuick(e: FormEvent) {
    e.preventDefault();
    if (!quickQuery.trim()) return;
    onAskCopilot(quickQuery.trim());
    setQuickQuery("");
  }

  if (!summary) {
    return (
      <div className="card" style={{ padding: 32, textAlign: "center", color: "var(--text-secondary)" }}>
        {loading ? "Loading security posture telemetry..." : "No dashboard data available."}
      </div>
    );
  }

  const totalSev =
    Object.values(summary.severity_breakdown).reduce((acc, v) => acc + v, 0) || 1;

  return (
    <div style={{ display: "flex", flexDirection: "column", gap: 18 }}>
      {/* Quick AI Copilot Bar */}
      <div
        className="card"
        style={{
          background:
            "linear-gradient(135deg, rgba(14, 165, 233, 0.12), rgba(99, 102, 241, 0.08))",
          borderColor: "rgba(56, 189, 248, 0.35)",
        }}
      >
        <form onSubmit={submitQuick} style={{ display: "flex", flexWrap: "wrap", gap: 10, alignItems: "center" }}>
          <div style={{ display: "flex", alignItems: "center", gap: 8, fontWeight: 600, fontSize: 13.5 }}>
            <Sparkles size={17} color="#38bdf8" />
            Ask AI Security Copilot
          </div>
          <input
            className="input"
            style={{ flex: 1, minWidth: 260 }}
            placeholder="e.g. 'What should we patch first?' or 'Show overdue SLA findings'"
            value={quickQuery}
            onChange={(e) => setQuickQuery(e.target.value)}
          />
          <button type="submit" className="btn btn-primary">
            Query
          </button>
          <button type="button" className="btn" onClick={onRefresh} disabled={loading}>
            <RefreshCw size={14} /> Refresh
          </button>
        </form>
      </div>

      {/* KPI Grid */}
      <div className="kpi-grid">
        <div className="kpi-card">
          <div className="kpi-label">
            <span>Security Posture Score</span>
            <ShieldCheck size={16} color="#10b981" />
          </div>
          <div
            className="kpi-value"
            style={{ color: summary.posture_score >= 70 ? "#10b981" : summary.posture_score >= 45 ? "#f59e0b" : "#ef4444" }}
          >
            {summary.posture_score}/100
          </div>
          <div className="kpi-sub">Composite across {summary.total_assets} tracked assets</div>
        </div>

        <div className="kpi-card">
          <div className="kpi-label">
            <span>Tracked IT Assets</span>
            <Server size={16} color="#38bdf8" />
          </div>
          <div className="kpi-value">{summary.total_assets}</div>
          <div className="kpi-sub">
            {summary.internet_facing_assets} internet-facing • {summary.quarantined_assets} quarantined
          </div>
        </div>

        <div className="kpi-card">
          <div className="kpi-label">
            <span>Active Open Findings</span>
            <ShieldAlert size={16} color="#f97316" />
          </div>
          <div className="kpi-value">{summary.total_open_findings}</div>
          <div className="kpi-sub">
            {summary.severity_breakdown.critical || 0} critical • {summary.severity_breakdown.high || 0} high
          </div>
        </div>

        <div className="kpi-card">
          <div className="kpi-label">
            <span>CISA KEV Exposure</span>
            <Globe size={16} color="#ef4444" />
          </div>
          <div className="kpi-value" style={{ color: summary.kev_open_findings > 0 ? "#fca5a5" : "#6ee7b7" }}>
            {summary.kev_open_findings}
          </div>
          <div className="kpi-sub">Known exploited vulnerabilities active</div>
        </div>

        <div className="kpi-card">
          <div className="kpi-label">
            <span>Overdue SLA Breaches</span>
            <Clock size={16} color="#f59e0b" />
          </div>
          <div className="kpi-value" style={{ color: summary.overdue_findings > 0 ? "#fcd34d" : "#6ee7b7" }}>
            {summary.overdue_findings}
          </div>
          <div className="kpi-sub">Require immediate triage escalation</div>
        </div>
      </div>

      {/* Breakdown Row */}
      <div className="grid-2">
        <div className="card">
          <div className="card-header">
            <h3 className="card-title">
              <AlertTriangle size={16} color="#f59e0b" /> Active Findings by Severity
            </h3>
            <button type="button" className="btn btn-sm" onClick={onOpenFindings}>
              View All Triage
            </button>
          </div>
          <div style={{ display: "flex", flexDirection: "column", gap: 12 }}>
            {(["critical", "high", "medium", "low"] as const).map((sev) => {
              const count = summary.severity_breakdown[sev] || 0;
              const pct = Math.round((count / totalSev) * 100);
              const color =
                sev === "critical"
                  ? "#ef4444"
                  : sev === "high"
                    ? "#f97316"
                    : sev === "medium"
                      ? "#f59e0b"
                      : "#38bdf8";
              return (
                <div key={sev}>
                  <div style={{ display: "flex", justifyContent: "space-between", fontSize: 12.5, marginBottom: 4 }}>
                    <span style={{ textTransform: "capitalize", fontWeight: 500 }}>{sev}</span>
                    <span className="mono" style={{ color: "var(--text-secondary)" }}>
                      {count} ({pct}%)
                    </span>
                  </div>
                  <div style={{ height: 8, background: "var(--bg-root)", borderRadius: 999, overflow: "hidden" }}>
                    <div style={{ width: `${pct}%`, height: "100%", background: color, borderRadius: 999 }} />
                  </div>
                </div>
              );
            })}
          </div>
        </div>

        <div className="card">
          <div className="card-header">
            <h3 className="card-title">Team Risk Ownership</h3>
          </div>
          <div className="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>Owner Team</th>
                  <th>Assets</th>
                  <th>Open Findings</th>
                  <th>Avg Risk</th>
                </tr>
              </thead>
              <tbody>
                {summary.team_risk_summary.slice(0, 6).map((t) => (
                  <tr key={t.team}>
                    <td style={{ fontWeight: 500 }}>{t.team}</td>
                    <td className="mono">{t.asset_count}</td>
                    <td className="mono">{t.open_findings}</td>
                    <td>
                      <RiskBar score={t.avg_risk} />
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      </div>

      {/* Top Risky Assets & Top Findings */}
      <div className="grid-2">
        <div className="card">
          <div className="card-header">
            <h3 className="card-title">Top Riskiest Assets</h3>
          </div>
          <div className="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>Asset</th>
                  <th>Exposure</th>
                  <th>Status</th>
                  <th>Risk Score</th>
                </tr>
              </thead>
              <tbody>
                {summary.top_risky_assets.map((a) => (
                  <tr key={a.id} className="clickable-row" onClick={() => onOpenAsset(a.id)}>
                    <td>
                      <div className="mono" style={{ fontWeight: 600, color: "#7dd3fc" }}>
                        {a.asset_tag}
                      </div>
                      <div style={{ fontSize: 11.5, color: "var(--text-muted)" }}>{a.hostname}</div>
                    </td>
                    <td>
                      <ExposureBadge exposure={a.exposure} />
                    </td>
                    <td>
                      <StatusBadge status={a.status} />
                    </td>
                    <td>
                      <RiskBar score={a.risk_score} />
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>

        <div className="card">
          <div className="card-header">
            <h3 className="card-title">AI Top-Prioritized Findings</h3>
          </div>
          <div className="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>CVE</th>
                  <th>Asset</th>
                  <th>Severity</th>
                  <th>AI Priority</th>
                </tr>
              </thead>
              <tbody>
                {summary.top_priority_findings.map((f) => (
                  <tr key={f.id} className="clickable-row" onClick={onOpenFindings}>
                    <td>
                      <div className="mono" style={{ fontWeight: 600 }}>
                        {f.cve_id}
                      </div>
                      <div style={{ fontSize: 11.5, color: "var(--text-muted)" }}>
                        {f.is_kev ? "CISA KEV" : `CVSS ${f.cvss_score}`}
                      </div>
                    </td>
                    <td className="mono">{f.asset_tag}</td>
                    <td>
                      <SeverityBadge severity={f.severity} />
                    </td>
                    <td>
                      <RiskBar score={f.ai_priority_score} />
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      </div>
    </div>
  );
}
