import { useEffect, useState, type FormEvent } from "react";
import { CheckCircle2, Search, Shield, Terminal, X } from "lucide-react";
import { api } from "../api";
import type { Finding, RemediationPlaybook, User } from "../types";
import { ExposureBadge, RiskBar, SeverityBadge, StatusBadge } from "./Badges";

interface VulnerabilitiesViewProps {
  user: User;
  onDataChanged: () => void;
}

export function VulnerabilitiesView({ user, onDataChanged }: VulnerabilitiesViewProps) {
  const [findings, setFindings] = useState<Finding[]>([]);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [banner, setBanner] = useState<string | null>(null);

  const [search, setSearch] = useState("");
  const [severity, setSeverity] = useState("");
  const [statusFilter, setStatusFilter] = useState("");
  const [kevOnly, setKevOnly] = useState(false);
  const [overdueOnly, setOverdueOnly] = useState(false);

  const [selected, setSelected] = useState<Finding | null>(null);
  const [playbook, setPlaybook] = useState<RemediationPlaybook | null>(null);
  const [editStatus, setEditStatus] = useState("open");
  const [editAssignee, setEditAssignee] = useState("");
  const [editNotes, setEditNotes] = useState("");

  const canMutate = user.role === "admin" || user.role === "analyst";

  async function loadFindings() {
    setLoading(true);
    setError(null);
    try {
      const params: Record<string, string> = {};
      if (search) params.search = search;
      if (severity) params.severity = severity;
      if (statusFilter) params.status = statusFilter;
      if (kevOnly) params.is_kev = "true";
      if (overdueOnly) params.overdue_only = "true";
      const list = await api.listFindings(params);
      setFindings(list);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to load findings");
    } finally {
      setLoading(false);
    }
  }

  useEffect(() => {
    void loadFindings();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [severity, statusFilter, kevOnly, overdueOnly]);

  async function openFindingModal(f: Finding) {
    setSelected(f);
    setEditStatus(f.status);
    setEditAssignee(f.assigned_to || "");
    setEditNotes(f.notes || "");
    setPlaybook(null);
    try {
      const pb = await api.getPlaybook(f.id);
      setPlaybook(pb);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to generate playbook");
    }
  }

  async function handleUpdateFinding(e: FormEvent) {
    e.preventDefault();
    if (!selected) return;
    try {
      const updated = await api.updateFinding(selected.id, {
        status: editStatus,
        assigned_to: editAssignee,
        notes: editNotes,
      });
      setSelected(updated);
      setBanner(`Updated ${updated.cve_id} on ${updated.asset_tag} to '${updated.status}'.`);
      await loadFindings();
      onDataChanged();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Update failed");
    }
  }

  return (
    <div style={{ display: "flex", flexDirection: "column", gap: 16 }}>
      {banner && <div className="alert-banner alert-success">{banner}</div>}
      {error && <div className="alert-banner alert-error">{error}</div>}

      <div className="card">
        <div className="toolbar">
          <div style={{ position: "relative", flex: 1, minWidth: 220 }}>
            <Search size={14} style={{ position: "absolute", left: 10, top: 11, color: "var(--text-muted)" }} />
            <input
              className="input"
              style={{ width: "100%", paddingLeft: 32 }}
              placeholder="Filter CVE ID, package, asset tag, hostname..."
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              onKeyDown={(e) => {
                if (e.key === "Enter") void loadFindings();
              }}
            />
          </div>

          <select className="select" value={severity} onChange={(e) => setSeverity(e.target.value)}>
            <option value="">All Severities</option>
            <option value="critical">Critical</option>
            <option value="high">High</option>
            <option value="medium">Medium</option>
            <option value="low">Low</option>
          </select>

          <select className="select" value={statusFilter} onChange={(e) => setStatusFilter(e.target.value)}>
            <option value="">All Statuses</option>
            <option value="open">Open</option>
            <option value="in_progress">In Progress</option>
            <option value="mitigated">Mitigated</option>
            <option value="accepted_risk">Accepted Risk</option>
            <option value="resolved">Resolved</option>
          </select>

          <label style={{ display: "inline-flex", alignItems: "center", gap: 6, fontSize: 12.5, cursor: "pointer" }}>
            <input type="checkbox" checked={kevOnly} onChange={(e) => setKevOnly(e.target.checked)} />
            CISA KEV Only
          </label>

          <label style={{ display: "inline-flex", alignItems: "center", gap: 6, fontSize: 12.5, cursor: "pointer" }}>
            <input type="checkbox" checked={overdueOnly} onChange={(e) => setOverdueOnly(e.target.checked)} />
            Overdue SLA
          </label>

          <button type="button" className="btn" onClick={() => void loadFindings()} disabled={loading}>
            Filter
          </button>
        </div>

        <div className="table-wrap">
          <table>
            <thead>
              <tr>
                <th>CVE & Package</th>
                <th>Asset & Exposure</th>
                <th>Severity / Threat</th>
                <th>Status / SLA</th>
                <th>AI Priority</th>
              </tr>
            </thead>
            <tbody>
              {findings.map((f) => (
                <tr key={f.id} className="clickable-row" onClick={() => void openFindingModal(f)}>
                  <td>
                    <div style={{ display: "flex", alignItems: "center", gap: 6 }}>
                      <span className="mono" style={{ fontWeight: 600, color: "#f8fafc" }}>
                        {f.cve_id}
                      </span>
                      {f.is_kev && <span className="badge badge-critical">CISA KEV</span>}
                    </div>
                    <div style={{ fontSize: 12, color: "var(--text-secondary)", marginTop: 2 }}>
                      {f.affected_package} → <span className="mono">{f.fixed_version}</span>
                    </div>
                  </td>
                  <td>
                    <div className="mono" style={{ color: "#7dd3fc", fontWeight: 500 }}>
                      {f.asset_tag}
                    </div>
                    <div style={{ display: "flex", alignItems: "center", gap: 6, marginTop: 3 }}>
                      <ExposureBadge exposure={f.exposure} />
                      <span style={{ fontSize: 11.5, color: "var(--text-muted)" }}>{f.environment}</span>
                    </div>
                  </td>
                  <td>
                    <SeverityBadge severity={f.severity} />
                    <div className="mono" style={{ fontSize: 11.5, color: "var(--text-muted)", marginTop: 4 }}>
                      CVSS {f.cvss_score} • EPSS {(f.epss_score * 100).toFixed(0)}%
                    </div>
                  </td>
                  <td>
                    <StatusBadge status={f.status} />
                    {f.is_overdue && (
                      <div style={{ marginTop: 4 }}>
                        <span className="badge badge-critical">SLA Overdue</span>
                      </div>
                    )}
                  </td>
                  <td>
                    <RiskBar score={f.ai_priority_score} />
                    <div style={{ fontSize: 11, color: "var(--text-muted)", maxWidth: 240, marginTop: 3 }}>
                      {f.ai_priority_reason}
                    </div>
                  </td>
                </tr>
              ))}
              {findings.length === 0 && (
                <tr>
                  <td colSpan={5} style={{ textAlign: "center", color: "var(--text-muted)", padding: 28 }}>
                    No vulnerability findings match these filters.
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
      </div>

      {/* Finding Triage & Playbook Modal */}
      {selected && (
        <div className="overlay" onClick={() => setSelected(null)}>
          <div className="modal" onClick={(e) => e.stopPropagation()}>
            <div style={{ display: "flex", alignItems: "flex-start", justifyContent: "space-between", gap: 12, marginBottom: 14 }}>
              <div>
                <div style={{ display: "flex", alignItems: "center", gap: 8 }}>
                  <span className="mono" style={{ fontSize: 18, fontWeight: 700 }}>
                    {selected.cve_id}
                  </span>
                  <SeverityBadge severity={selected.severity} />
                  {selected.is_kev && <span className="badge badge-critical">CISA KEV</span>}
                </div>
                <div style={{ fontSize: 13.5, color: "var(--text-secondary)", marginTop: 4 }}>
                  {selected.cve_title} — on <strong className="mono">{selected.asset_tag}</strong> ({selected.hostname})
                </div>
              </div>
              <button type="button" className="btn btn-sm" onClick={() => setSelected(null)}>
                <X size={15} />
              </button>
            </div>

            <div className="card" style={{ background: "var(--bg-root)", marginBottom: 16 }}>
              <div style={{ fontSize: 12.5, fontWeight: 600, marginBottom: 6 }}>AI Priority Rationale ({selected.ai_priority_score}/100)</div>
              <div style={{ fontSize: 13, color: "var(--text-secondary)" }}>{selected.ai_priority_reason}</div>
              <div style={{ fontSize: 12.5, color: "var(--text-muted)", marginTop: 6 }}>{selected.remediation_summary}</div>
            </div>

            {playbook && (
              <div className="card" style={{ background: "var(--bg-elevated)", marginBottom: 16 }}>
                <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", marginBottom: 10 }}>
                  <div style={{ display: "flex", alignItems: "center", gap: 8, fontWeight: 600, fontSize: 13.5 }}>
                    <Terminal size={15} color="#38bdf8" /> AI Remediation Playbook
                  </div>
                  <span className="badge badge-info">{playbook.estimated_effort}</span>
                </div>

                <div style={{ fontSize: 12, fontWeight: 600, color: "var(--text-secondary)", marginBottom: 6 }}>
                  Patch Commands
                </div>
                {playbook.patch_commands.map((cmd, idx) => (
                  <pre
                    key={idx}
                    className="mono"
                    style={{
                      background: "var(--bg-root)",
                      border: "1px solid var(--border)",
                      padding: "8px 10px",
                      borderRadius: 8,
                      fontSize: 12,
                      overflowX: "auto",
                      margin: "0 0 8px",
                      color: "#7dd3fc",
                    }}
                  >
                    {cmd}
                  </pre>
                ))}

                <div style={{ fontSize: 12, fontWeight: 600, color: "var(--text-secondary)", margin: "10px 0 6px" }}>
                  Compensating Controls
                </div>
                <ul style={{ margin: 0, paddingLeft: 18, fontSize: 12.5, color: "var(--text-secondary)", lineHeight: 1.6 }}>
                  {playbook.compensating_controls.map((c, idx) => (
                    <li key={idx}>{c}</li>
                  ))}
                </ul>

                <div style={{ fontSize: 12, fontWeight: 600, color: "var(--text-secondary)", margin: "10px 0 6px" }}>
                  Verification Steps
                </div>
                <ul style={{ margin: 0, paddingLeft: 18, fontSize: 12.5, color: "var(--text-secondary)", lineHeight: 1.6 }}>
                  {playbook.verification_steps.map((v, idx) => (
                    <li key={idx}>{v}</li>
                  ))}
                </ul>
              </div>
            )}

            <form onSubmit={handleUpdateFinding} style={{ display: "flex", flexDirection: "column", gap: 12 }}>
              <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr", gap: 12 }}>
                <div>
                  <label style={{ fontSize: 12, color: "var(--text-secondary)", display: "block", marginBottom: 4 }}>
                    Workflow Status
                  </label>
                  <select
                    className="select"
                    style={{ width: "100%" }}
                    value={editStatus}
                    onChange={(e) => setEditStatus(e.target.value)}
                    disabled={!canMutate}
                  >
                    <option value="open">Open</option>
                    <option value="in_progress">In Progress</option>
                    <option value="mitigated">Mitigated</option>
                    <option value="accepted_risk">Accepted Risk</option>
                    <option value="resolved">Resolved</option>
                  </select>
                </div>
                <div>
                  <label style={{ fontSize: 12, color: "var(--text-secondary)", display: "block", marginBottom: 4 }}>
                    Assignee
                  </label>
                  <input
                    className="input"
                    style={{ width: "100%" }}
                    value={editAssignee}
                    onChange={(e) => setEditAssignee(e.target.value)}
                    disabled={!canMutate}
                  />
                </div>
              </div>
              <div>
                <label style={{ fontSize: 12, color: "var(--text-secondary)", display: "block", marginBottom: 4 }}>
                  Triage Notes
                </label>
                <textarea
                  className="textarea"
                  style={{ width: "100%", minHeight: 68 }}
                  value={editNotes}
                  onChange={(e) => setEditNotes(e.target.value)}
                  disabled={!canMutate}
                />
              </div>

              <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center" }}>
                <span style={{ fontSize: 12, color: "var(--text-muted)", display: "flex", alignItems: "center", gap: 6 }}>
                  <Shield size={14} /> {canMutate ? "Changes are hash-chained to the audit log." : "Viewer role is read-only."}
                </span>
                {canMutate && (
                  <button type="submit" className="btn btn-primary">
                    <CheckCircle2 size={14} /> Save Triage Update
                  </button>
                )}
              </div>
            </form>
          </div>
        </div>
      )}
    </div>
  );
}
